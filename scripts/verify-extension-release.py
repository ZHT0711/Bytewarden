#!/usr/bin/env python3
"""Fail-closed source/payload checks before an extension publication (no secrets)."""
from __future__ import annotations

import argparse
import copy
import json
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read valid manifest metadata: {path.name}") from error
    if not isinstance(value, dict):
        raise ValueError(f"Expected a metadata object: {path.name}")
    return value


def verify_source(repo: Path, version: str, main_ref: str = "refs/remotes/origin/main") -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

    if git("rev-parse", "HEAD") != git("rev-parse", main_ref):
        raise ValueError("Publication must use the current default-branch tip; integrate and validate fixes first")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("Publication requires clean tracked source")
    manifest = read_json(repo / "apps/Bytewarden.Extension/manifest.json")
    if version != manifest["version"]:
        raise ValueError("Requested version differs from the committed manifest; commit the version change first")


def verify_payload(extension: Path, payload: Path, flavor: str) -> None:
    manifest = read_json(extension / "manifest.json")
    actual = read_json(payload / "manifest.json")
    expected = copy.deepcopy(manifest)
    if flavor == "firefox-amo":
        expected["browser_specific_settings"]["gecko"].pop("update_url", None)
    elif flavor == "firefox":
        url = actual.get("browser_specific_settings", {}).get("gecko", {}).get("update_url", "")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Self-hosted update URL must be credential-free HTTPS")
        expected["browser_specific_settings"]["gecko"]["update_url"] = url
    elif flavor == "chromium":
        expected.pop("browser_specific_settings", None)
        expected.get("action", {}).pop("theme_icons", None)
        expected["background"] = {"service_worker": "background.js"}
        expected["minimum_chrome_version"] = "116"
        ids = read_json(extension / "extension-ids.json")
        expected["key"] = ids["chromiumPublicKey"]
    else:
        raise ValueError("Unknown payload flavor")
    if actual != expected:
        raise ValueError("Packaged manifest differs from the permitted source transformation")

    names = {"background.js", "content.js", "popup.js", "popup.html", "popup.css"}
    names.update(p.relative_to(extension).as_posix() for p in (extension / "icons").rglob("*") if p.is_file())
    for name in names:
        source = extension / name
        target = payload / name
        if target.is_symlink() or not target.is_file() or source.read_bytes() != target.read_bytes():
            raise ValueError(f"Packaged resource does not match tested source: {name}")
    entries = list(payload.rglob("*"))
    if any(p.is_symlink() for p in entries):
        raise ValueError("Payload must not contain symlinks")
    packaged_names = {p.relative_to(payload).as_posix() for p in entries if p.is_file()}
    if packaged_names != names | {"manifest.json"}:
        raise ValueError("Payload contains missing or unexpected files")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--source-policy", action="store_true")
    parser.add_argument("--main-ref", default="refs/remotes/origin/main")
    parser.add_argument("--version")
    parser.add_argument("--payload", type=Path)
    parser.add_argument("--flavor", choices=("firefox-amo", "firefox", "chromium"))
    args = parser.parse_args()
    if not args.source_policy and args.payload is None:
        parser.error("Select source policy, payload verification, or both")
    try:
        if args.source_policy:
            if not args.version:
                parser.error("Source policy requires --version")
            verify_source(args.repo, args.version, args.main_ref)
        if args.payload is not None:
            if not args.flavor:
                parser.error("Payload verification requires --flavor")
            verify_payload(args.repo / "apps/Bytewarden.Extension", args.payload, args.flavor)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Release verification failed: {error}\n")
    print("Extension release source/payload checks passed (not a signature or runtime certification).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
