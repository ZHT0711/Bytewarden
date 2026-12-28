#!/usr/bin/env bash
set -euo pipefail

# Universal Linux Self-Distributed Bundle Builder for Bytewarden GPUI + Extensions.
# Produces a distro-agnostic portable tarball (works on Ubuntu, Debian, Arch, Fedora,
# openSUSE, NixOS) with user-level XDG desktop integration + SHA256SUMS (+ optional GPG .asc).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BIN_PATH="${1:-apps/Bytewarden.Gpui/target/release/bytewarden-gpui-preview}"
if [[ ! -f "$BIN_PATH" ]]; then
  echo "Error: release binary not found at $BIN_PATH" >&2
  exit 1
fi

python3 scripts/package-extensions.py --self-test
python3 scripts/verify-extension-release.py --payload apps/Bytewarden.Extension/dist/firefox --flavor firefox
python3 scripts/verify-extension-release.py --payload apps/Bytewarden.Extension/dist/chromium --flavor chromium
BYTEWARDEN_EXTENSION_URL="file://$REPO_ROOT/apps/Bytewarden.Extension/dist/firefox/" node --test scripts/test-extension-security.mjs
BYTEWARDEN_EXTENSION_URL="file://$REPO_ROOT/apps/Bytewarden.Extension/dist/chromium/" node --test scripts/test-extension-security.mjs

OUT_DIR="$REPO_ROOT/work/linux-dist"
BUNDLE_NAME="Bytewarden-GPUI-linux-x86_64"
STAGE_DIR="$OUT_DIR/$BUNDLE_NAME"
rm -rf "$STAGE_DIR"
mkdir -p \
  "$STAGE_DIR/bin" \
  "$STAGE_DIR/share/bytewarden/extension" \
  "$STAGE_DIR/share/applications" \
  "$STAGE_DIR/share/icons/hicolor/128x128/apps"

install -m 0755 "$BIN_PATH" "$STAGE_DIR/bin/bytewarden-gpui-preview"
cp -R apps/Bytewarden.Extension/* "$STAGE_DIR/share/bytewarden/extension/"
rm -rf "$STAGE_DIR/share/bytewarden/extension/dist/chromium-crx-stage"
install -m 0644 apps/Bytewarden.Extension/icons/icon-128.png \
  "$STAGE_DIR/share/icons/hicolor/128x128/apps/com.bytewarden.desktop.png"

cat > "$STAGE_DIR/share/applications/com.bytewarden.desktop.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=Bytewarden
GenericName=Password Manager
Comment=Native Rust & GPUI Bitwarden-compatible Vault Client
Exec=bytewarden-gpui-preview
Icon=com.bytewarden.desktop
Terminal=false
Categories=Utility;Security;
StartupWMClass=com.bytewarden.desktop
EOF

cat > "$STAGE_DIR/install-user.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="$HOME/.local/bin"

mkdir -p "$BIN_DIR" \
  "$PREFIX/bytewarden/extension" \
  "$PREFIX/applications" \
  "$PREFIX/icons/hicolor/128x128/apps"

install -m 0755 "$SELF_DIR/bin/bytewarden-gpui-preview" "$BIN_DIR/bytewarden-gpui-preview"
cp -R "$SELF_DIR/share/bytewarden/extension/"* "$PREFIX/bytewarden/extension/"
install -m 0644 "$SELF_DIR/share/icons/hicolor/128x128/apps/com.bytewarden.desktop.png" \
  "$PREFIX/icons/hicolor/128x128/apps/com.bytewarden.desktop.png"

sed "s|^Exec=.*|Exec=\"$BIN_DIR/bytewarden-gpui-preview\"|" \
  "$SELF_DIR/share/applications/com.bytewarden.desktop.desktop" \
  > "$PREFIX/applications/com.bytewarden.desktop.desktop"

echo "Installed Bytewarden to $BIN_DIR/bytewarden-gpui-preview"
echo "Open Bytewarden -> Settings -> Browser Integration to register Firefox / Chrome / Edge / Brave in 1 click."
EOF
chmod 0755 "$STAGE_DIR/install-user.sh"

mkdir -p "$OUT_DIR"
TAR_PATH="$OUT_DIR/${BUNDLE_NAME}.tar.gz"
tar -C "$OUT_DIR" -czf "$TAR_PATH" "$BUNDLE_NAME"

EXT_BUNDLE="$OUT_DIR/Bytewarden-Extensions-self-signed.zip"
python3 - "$REPO_ROOT/apps/Bytewarden.Extension" "$EXT_BUNDLE" <<'PY'
import sys, zipfile
from pathlib import Path

ext_dir = Path(sys.argv[1])
out_zip = Path(sys.argv[2])
items = [
    "bytewarden-firefox.xpi",
    "bytewarden-firefox.zip",
    "firefox-updates.json",
    "bytewarden-chromium.crx",
    "bytewarden-chromium-unpacked.zip",
    "chromium-updates.xml",
    "extension-ids.json",
    "README.md",
]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for name in items:
        p = ext_dir / name
        if p.is_file():
            zf.write(p, arcname=name)
PY

(
  cd "$OUT_DIR"
  rm -f SHA256SUMS.asc
  sha256sum "${BUNDLE_NAME}.tar.gz" "Bytewarden-Extensions-self-signed.zip" > SHA256SUMS
  if [[ -n "${BYTEWARDEN_GPG_PRIVATE_KEY:-}" ]]; then
    GNUPGHOME="$(mktemp -d)"
    export GNUPGHOME
    trap 'rm -rf "$GNUPGHOME"' EXIT
    chmod 0700 "$GNUPGHOME"
    printf '%s\n' "$BYTEWARDEN_GPG_PRIVATE_KEY" | gpg --batch --import
    if [[ -n "${BYTEWARDEN_GPG_PASSPHRASE:-}" ]]; then
      printf '%s\n' "$BYTEWARDEN_GPG_PASSPHRASE" | gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 \
        --armor --detach-sign -o SHA256SUMS.asc SHA256SUMS
    else
      gpg --batch --yes --armor --detach-sign -o SHA256SUMS.asc SHA256SUMS
    fi
  fi
)

echo "Linux self-distributed artifacts staged in $OUT_DIR:"
ls -lh "$OUT_DIR"
