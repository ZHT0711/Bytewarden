#!/usr/bin/env python3
"""
Cross-browser & Self-Signed WebExtension Packager for Bytewarden.

Produces deterministic, self-distributed artifacts for Windows & Linux:
  1. Firefox (MV3 Event Page + AMO Unlisted / Self-Distributed ready):
     - dist/firefox/
     - bytewarden-firefox.zip
     - bytewarden-firefox.xpi
     - firefox-updates.json (with SHA-256 update_hash)
  2. Chromium / Chrome / Edge / Brave (MV3 Service Worker + RSA-2048 Self-Signed CRX3):
     - dist/chromium/ (Unpacked directory with pinned RSA public `key` -> permanent 32-char ID)
     - bytewarden-chromium-unpacked.zip
     - bytewarden-chromium.crx (Spec-compliant CRX3 v3 signed archive)
     - chromium-updates.xml (Omaha gupdate self-hosted manifest)
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

CRX3_MAGIC = b"Cr24"
CRX3_SIGNED_DATA_PREFIX = b"CRX3 SignedData\x00"
DEFAULT_RELEASE_BASE_URL = "https://github.com/ZHT0711/Bytewarden/releases/latest/download"
EXTENSION_FILES = [
    "background.js",
    "content.js",
    "popup.html",
    "popup.css",
    "popup.js",
]


def find_openssl() -> str:
    env_override = os.environ.get("OPENSSL_BIN")
    if env_override and Path(env_override).is_file():
        return env_override
    found = shutil.which("openssl")
    if found:
        return found
    if os.name == "nt":
        candidates = [
            r"C:\msys64\ucrt64\bin\openssl.exe",
            r"C:\msys64\mingw64\bin\openssl.exe",
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"D:\Program Files\Git\usr\bin\openssl.exe",
        ]
        for c in candidates:
            if Path(c).is_file():
                return c
    raise RuntimeError("openssl executable not found; install openssl or set OPENSSL_BIN.")


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint must be non-negative")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def pb_bytes_field(field_number: int, payload: bytes) -> bytes:
    tag = (field_number << 3) | 2  # wire type 2 = length-delimited
    return encode_varint(tag) + encode_varint(len(payload)) + payload


def parse_pb_fields(buf: bytes) -> list[tuple[int, int, bytes | int]]:
    idx = 0
    end = len(buf)
    items: list[tuple[int, int, bytes | int]] = []
    while idx < end:
        tag = 0
        shift = 0
        while True:
            b = buf[idx]
            idx += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 2:
            length = 0
            shift = 0
            while True:
                b = buf[idx]
                idx += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            items.append((field_num, wire_type, buf[idx : idx + length]))
            idx += length
        elif wire_type == 0:
            val = 0
            shift = 0
            while True:
                b = buf[idx]
                idx += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            items.append((field_num, wire_type, val))
        else:
            raise ValueError(f"Unsupported protobuf wire_type={wire_type}")
    return items


def compute_chromium_id_from_spki(spki_der: bytes) -> tuple[str, bytes]:
    digest = hashlib.sha256(spki_der).digest()
    crx_id_bytes = digest[:16]
    alphabet = "abcdefghijklmnop"
    ext_id = "".join(alphabet[(b >> 4) & 0x0F] + alphabet[b & 0x0F] for b in crx_id_bytes)
    return ext_id, crx_id_bytes


def ensure_rsa_key(openssl: str, key_path: Path) -> Path:
    env_pem = os.environ.get("BYTEWARDEN_CHROMIUM_PEM", "").strip()
    if env_pem:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if Path(env_pem).is_file():
            return Path(env_pem)
        key_path.write_text(env_pem + "\n", encoding="utf-8")
        try:
            os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        return key_path

    if not key_path.is_file():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                openssl,
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                str(key_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    return key_path


def extract_spki_der(openssl: str, key_path: Path) -> bytes:
    proc = subprocess.run(
        [openssl, "rsa", "-in", str(key_path), "-pubout", "-outform", "DER"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout


def sign_rs256(openssl: str, key_path: Path, message: bytes) -> bytes:
    proc = subprocess.run(
        [openssl, "dgst", "-sha256", "-sign", str(key_path), "-binary"],
        input=message,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout


def verify_rs256_spki(openssl: str, spki_der: bytes, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        pub_pem = Path(tmp) / "pub.pem"
        sig_file = Path(tmp) / "sig.bin"
        b64_lines = "\n".join(
            base64.b64encode(spki_der).decode("ascii")[i : i + 64]
            for i in range(0, len(base64.b64encode(spki_der)), 64)
        )
        pub_pem.write_text(
            f"-----BEGIN PUBLIC KEY-----\n{b64_lines}\n-----END PUBLIC KEY-----\n",
            encoding="ascii",
        )
        sig_file.write_bytes(signature)
        proc = subprocess.run(
            [
                openssl,
                "dgst",
                "-sha256",
                "-verify",
                str(pub_pem),
                "-signature",
                str(sig_file),
            ],
            input=message,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return proc.returncode == 0


def build_crx3_bytes(openssl: str, key_path: Path, spki_der: bytes, zip_bytes: bytes) -> bytes:
    _, crx_id_bytes = compute_chromium_id_from_spki(spki_der)
    # SignedData { bytes crx_id = 1; }
    signed_header_data = pb_bytes_field(1, crx_id_bytes)
    to_sign = (
        CRX3_SIGNED_DATA_PREFIX
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_bytes
    )
    signature = sign_rs256(openssl, key_path, to_sign)
    # AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
    proof = pb_bytes_field(1, spki_der) + pb_bytes_field(2, signature)
    # CrxFileHeader { repeated AsymmetricKeyProof sha256_with_rsa = 2; bytes signed_header_data = 10000; }
    header = pb_bytes_field(2, proof) + pb_bytes_field(10000, signed_header_data)
    return CRX3_MAGIC + struct.pack("<II", 3, len(header)) + header + zip_bytes


def verify_crx3_file(openssl: str, crx_path: Path, expected_ext_id: str) -> None:
    raw = crx_path.read_bytes()
    if len(raw) < 16 or raw[:4] != CRX3_MAGIC:
        raise RuntimeError("Invalid CRX3 magic header")
    version, header_len = struct.unpack("<II", raw[4:12])
    if version != 3 or 12 + header_len >= len(raw):
        raise RuntimeError(f"Invalid CRX3 version={version} or header_len={header_len}")
    header_bytes = raw[12 : 12 + header_len]
    zip_bytes = raw[12 + header_len :]

    proofs: list[bytes] = []
    signed_header_data: bytes | None = None
    for field_num, wire_type, val in parse_pb_fields(header_bytes):
        if field_num == 2 and wire_type == 2 and isinstance(val, bytes):
            proofs.append(val)
        elif field_num == 10000 and wire_type == 2 and isinstance(val, bytes):
            signed_header_data = val

    if not proofs or signed_header_data is None:
        raise RuntimeError("CRX3 header missing RSA proof or signed_header_data")

    crx_id = None
    for field_num, wire_type, val in parse_pb_fields(signed_header_data):
        if field_num == 1 and wire_type == 2 and isinstance(val, bytes):
            crx_id = val

    pub_key = None
    sig = None
    for field_num, wire_type, val in parse_pb_fields(proofs[0]):
        if field_num == 1 and wire_type == 2 and isinstance(val, bytes):
            pub_key = val
        elif field_num == 2 and wire_type == 2 and isinstance(val, bytes):
            sig = val

    if pub_key is None or sig is None or crx_id is None:
        raise RuntimeError("Incomplete CRX3 proof fields")

    derived_id, derived_crx_id = compute_chromium_id_from_spki(pub_key)
    if crx_id != derived_crx_id or derived_id != expected_ext_id:
        raise RuntimeError(f"CRX3 extension ID mismatch: {derived_id} != {expected_ext_id}")

    to_verify = (
        CRX3_SIGNED_DATA_PREFIX
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_bytes
    )
    if not verify_rs256_spki(openssl, pub_key, to_verify, sig):
        raise RuntimeError("CRX3 RSA-SHA256 signature verification failed")

    with tempfile.TemporaryDirectory() as tmp:
        zp = Path(tmp) / "payload.zip"
        zp.write_bytes(zip_bytes)
        with zipfile.ZipFile(zp, "r") as zf:
            if "manifest.json" not in zf.namelist():
                raise RuntimeError("CRX3 ZIP payload missing manifest.json")


def stage_directory(ext_root: Path, target_dir: Path, manifest_obj: dict) -> None:
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    for rel in EXTENSION_FILES:
        shutil.copy2(ext_root / rel, target_dir / rel)
    shutil.copytree(ext_root / "icons", target_dir / "icons")
    (target_dir / "manifest.json").write_text(
        json.dumps(manifest_obj, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def create_deterministic_zip(source_dir: Path, out_zip: Path) -> bytes:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in source_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in files:
            rel = file_path.relative_to(source_dir).as_posix()
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, file_path.read_bytes())
    return out_zip.read_bytes()


def check_js_syntax(ext_root: Path) -> None:
    node = shutil.which("node")
    if not node:
        return
    for js_name in ("background.js", "content.js", "popup.js"):
        subprocess.run([node, "--check", str(ext_root / js_name)], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Package self-signed Bytewarden browser extensions")
    parser.add_argument(
        "--release-base-url",
        default=os.environ.get("BYTEWARDEN_RELEASE_BASE_URL", DEFAULT_RELEASE_BASE_URL),
        help="Base URL hosting self-distributed .xpi, .crx, updates.json, and updates.xml",
    )
    parser.add_argument(
        "--key",
        default=None,
        help="Path to RSA-2048 PEM private key for Chromium CRX3 signing",
    )
    parser.add_argument(
        "--update-pinned-id",
        action="store_true",
        help="Overwrite extension-ids.json even if it already exists",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run full cryptographic CRX3 verification and JS syntax checks",
    )
    parser.add_argument(
        "--amo-version",
        help="Stage a Firefox browser extension for AMO using this release version",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    ext_root = repo_root / "apps" / "Bytewarden.Extension"
    base_manifest = json.loads((ext_root / "manifest.json").read_text(encoding="utf-8"))
    version = base_manifest["version"]
    firefox_id = base_manifest["browser_specific_settings"]["gecko"]["id"]
    base_url = args.release_base_url.rstrip("/")

    check_js_syntax(ext_root)
    if args.amo_version is not None:
        if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,3}", args.amo_version):
            parser.error("--amo-version must contain one to four numeric components")
        base_manifest["version"] = args.amo_version
        base_manifest["browser_specific_settings"]["gecko"].pop("update_url", None)
        stage = ext_root / "dist" / "firefox-amo"
        if not stage.resolve().is_relative_to(ext_root.resolve()):
            parser.error("AMO staging path must be inside the extension directory")
        stage_directory(ext_root, stage, base_manifest)
        print(f"Prepared Firefox {args.amo_version} for AMO in {stage.relative_to(repo_root)}")
        return 0

    openssl = find_openssl()

    default_key_path = repo_root / "work" / "keys" / "bytewarden-chromium.pem"
    key_path = ensure_rsa_key(openssl, Path(args.key) if args.key else default_key_path)
    signing_spki = extract_spki_der(openssl, key_path)
    signing_pub_b64 = base64.b64encode(signing_spki).decode("ascii")
    signing_ext_id, _ = compute_chromium_id_from_spki(signing_spki)

    ids_file = ext_root / "extension-ids.json"
    if ids_file.is_file() and not args.update_pinned_id and not os.environ.get("BYTEWARDEN_CHROMIUM_PEM"):
        pinned = json.loads(ids_file.read_text(encoding="utf-8"))
        unpacked_pub_b64 = pinned["chromiumPublicKey"]
        unpacked_ext_id = pinned["chromiumExtensionId"]
    else:
        unpacked_pub_b64 = signing_pub_b64
        unpacked_ext_id = signing_ext_id
        ids_payload = {
            "firefoxExtensionId": firefox_id,
            "chromiumExtensionId": unpacked_ext_id,
            "chromiumPublicKey": unpacked_pub_b64,
        }
        ids_file.write_text(
            json.dumps(ids_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    dist_root = ext_root / "dist"
    ff_dir = dist_root / "firefox"
    cr_unpacked_dir = dist_root / "chromium"
    cr_crx_stage_dir = dist_root / "chromium-crx-stage"

    # 1. Firefox self-distributed build (MV3 Event Page + update_url)
    ff_manifest = copy.deepcopy(base_manifest)
    ff_manifest["browser_specific_settings"]["gecko"]["update_url"] = (
        f"{base_url}/firefox-updates.json"
    )
    stage_directory(ext_root, ff_dir, ff_manifest)
    ff_zip_path = ext_root / "bytewarden-firefox.zip"
    ff_xpi_path = ext_root / "bytewarden-firefox.xpi"
    ff_bytes = create_deterministic_zip(ff_dir, ff_zip_path)
    shutil.copy2(ff_zip_path, ff_xpi_path)
    ff_sha256 = hashlib.sha256(ff_bytes).hexdigest()

    ff_updates = {
        "addons": {
            firefox_id: {
                "updates": [
                    {
                        "version": version,
                        "update_link": f"{base_url}/bytewarden-firefox.xpi",
                        "update_hash": f"sha256:{ff_sha256}",
                        "applications": {
                            "gecko": {
                                "strict_min_version": ff_manifest["browser_specific_settings"][
                                    "gecko"
                                ]["strict_min_version"]
                            }
                        },
                    }
                ]
            }
        }
    }
    (ext_root / "firefox-updates.json").write_text(
        json.dumps(ff_updates, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # 2. Chromium (Chrome / Edge / Brave / Chromium) MV3 Service Worker builds
    cr_base_manifest = copy.deepcopy(base_manifest)
    cr_base_manifest.pop("browser_specific_settings", None)
    if "action" in cr_base_manifest:
        cr_base_manifest["action"].pop("theme_icons", None)
    cr_base_manifest["background"] = {"service_worker": "background.js"}
    cr_base_manifest["minimum_chrome_version"] = "116"

    # 2a. Unpacked / Developer-mode permanent package (uses pinned public key)
    cr_unpacked_manifest = copy.deepcopy(cr_base_manifest)
    cr_unpacked_manifest["key"] = unpacked_pub_b64
    stage_directory(ext_root, cr_unpacked_dir, cr_unpacked_manifest)
    cr_unpacked_zip = ext_root / "bytewarden-chromium-unpacked.zip"
    create_deterministic_zip(cr_unpacked_dir, cr_unpacked_zip)

    # 2b. Self-signed CRX3 package (signed with active RSA-2048 key + Omaha update_url)
    cr_crx_manifest = copy.deepcopy(cr_base_manifest)
    cr_crx_manifest["key"] = signing_pub_b64
    cr_crx_manifest["update_url"] = f"{base_url}/chromium-updates.xml"
    stage_directory(ext_root, cr_crx_stage_dir, cr_crx_manifest)
    with tempfile.TemporaryDirectory() as tmp:
        crx_payload_zip = Path(tmp) / "chromium-crx.zip"
        crx_zip_bytes = create_deterministic_zip(cr_crx_stage_dir, crx_payload_zip)
    shutil.rmtree(cr_crx_stage_dir, ignore_errors=True)

    crx_path = ext_root / "bytewarden-chromium.crx"
    crx_bytes = build_crx3_bytes(openssl, key_path, signing_spki, crx_zip_bytes)
    crx_path.write_bytes(crx_bytes)

    updates_xml = (
        "<?xml version='1.0' encoding='UTF-8'?>\n"
        "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
        f"  <app appid='{signing_ext_id}'>\n"
        f"    <updatecheck codebase='{base_url}/bytewarden-chromium.crx' version='{version}' />\n"
        "  </app>\n"
        "</gupdate>\n"
    )
    (ext_root / "chromium-updates.xml").write_text(updates_xml, encoding="utf-8")

    verify_crx3_file(openssl, crx_path, signing_ext_id)

    summary = {
        "version": version,
        "firefoxId": firefox_id,
        "firefoxSha256": ff_sha256,
        "chromiumPinnedId": unpacked_ext_id,
        "chromiumCrxSignedId": signing_ext_id,
        "chromiumCrxSha256": hashlib.sha256(crx_bytes).hexdigest(),
        "artifacts": [
            str(ff_xpi_path.relative_to(repo_root)),
            str(ff_zip_path.relative_to(repo_root)),
            str((ext_root / "firefox-updates.json").relative_to(repo_root)),
            str(crx_path.relative_to(repo_root)),
            str(cr_unpacked_zip.relative_to(repo_root)),
            str((ext_root / "chromium-updates.xml").relative_to(repo_root)),
        ],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
