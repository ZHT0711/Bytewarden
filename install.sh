#!/usr/bin/env bash
set -euo pipefail

suite="stable"
repo_url="https://zht0711.github.io/Bytewarden"
keyring_path="/usr/share/keyrings/bytewarden-archive-keyring.gpg"
sources_path="/etc/apt/sources.list.d/bytewarden.sources"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --stable) suite="stable"; shift ;;
    --nightly) suite="nightly"; shift ;;
    -h|--help)
      echo "Usage: install.sh [--stable | --nightly]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (expected --stable or --nightly)" >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  echo "Please run as root or install sudo." >&2
  exit 1
fi

tmp_key=$(mktemp)
trap 'rm -f "$tmp_key"' EXIT

curl -fsSL "${repo_url}/bytewarden-archive-keyring.gpg" -o "$tmp_key"
$SUDO install -D -m 644 "$tmp_key" "$keyring_path"

$SUDO tee "$sources_path" >/dev/null <<SRC
Types: deb
URIs: ${repo_url}
Suites: ${suite}
Components: main
Architectures: amd64 arm64
Signed-By: ${keyring_path}
SRC

$SUDO apt-get update
$SUDO apt-get install -y bytewarden-gpui
