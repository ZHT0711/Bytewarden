#!/usr/bin/env bash
set -euo pipefail

platform=$1
arch=$2
root=$(cd "$(dirname "$0")/.." && pwd)
binary="$root/apps/Bytewarden.Gpui/target/release/bytewarden-gpui-preview"
extension="$root/apps/Bytewarden.Extension"
icon="$extension/icons/icon-128.png"
version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$root/apps/Bytewarden.Gpui/Cargo.toml")
output="$root/dist/gpui"
font_license="$root/apps/Bytewarden.Gpui/assets/fonts/LICENSE-Font-Awesome.txt"
xattr_licenses=("$root/vendor/xattr-0.2.3/LICENSE-APACHE" "$root/vendor/xattr-0.2.3/LICENSE-MIT")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$output"
name="Bytewarden-GPUI-$version-$platform-$arch"
app_id=io.github.zht0711.Bytewarden

case "$platform" in
  linux)
    package="$work/$name"
    mkdir -p "$package"
    install -m 755 "$binary" "$package/bytewarden"
    cp -R "$extension" "$package/Extension"
    install -m 644 "$root/LICENSE" "$root/THIRD_PARTY_NOTICES.md" "$font_license" "${xattr_licenses[@]}" "$package/"
    ldd "$package/bytewarden" | tee "$work/libraries"
    if grep -q 'not found' "$work/libraries"; then
      exit 1
    fi
    tar -czf "$output/$name.tar.gz" -C "$work" "$name"
    tar -tzf "$output/$name.tar.gz" > "$work/tar-files"
    grep -Fx "$name/bytewarden" "$work/tar-files"
    grep -Fx "$name/Extension/manifest.json" "$work/tar-files"

    deb="$work/deb"
    deb_arch=$(dpkg --print-architecture)
    mkdir -p "$deb/DEBIAN" "$deb/usr/bin" "$deb/usr/share/applications" \
      "$deb/usr/share/icons/hicolor/128x128/apps" "$deb/usr/share/doc/bytewarden-gpui"
    install -m 755 "$binary" "$deb/usr/bin/bytewarden"
    mkdir -p "$deb/usr/share/bytewarden-gpui"
    cp -R "$extension" "$deb/usr/share/bytewarden-gpui/Extension"
    install -m 644 "$icon" "$deb/usr/share/icons/hicolor/128x128/apps/$app_id.png"
    install -m 644 "$root/LICENSE" "$deb/usr/share/doc/bytewarden-gpui/copyright"
    install -m 644 "$root/THIRD_PARTY_NOTICES.md" "$font_license" "${xattr_licenses[@]}" "$deb/usr/share/doc/bytewarden-gpui/"
    cat > "$deb/usr/share/applications/$app_id.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Bytewarden
Exec=bytewarden
Icon=$app_id
Terminal=false
Categories=Utility;Security;
EOF
    desktop-file-validate "$deb/usr/share/applications/$app_id.desktop"
    cat > "$deb/DEBIAN/control" <<EOF
Package: bytewarden-gpui
Version: $version
Architecture: $deb_arch
Maintainer: Bytewarden contributors <189448288+ZHT0711@users.noreply.github.com>
Depends: libc6 (>= 2.39), libfontconfig1, libfreetype6, libgcc-s1, libvulkan1, libwayland-client0, libxcb1, libxkbcommon0, libxkbcommon-x11-0
Recommends: fonts-dejavu-core, fonts-noto-cjk, mesa-vulkan-drivers
Section: utils
Priority: optional
Description: Bytewarden GPUI desktop preview
 A native Bitwarden-compatible password vault client.
EOF
    dpkg-deb --root-owner-group --build "$deb" "$output/$name.deb"
    dpkg-deb -x "$output/$name.deb" "$work/deb-check"
    cmp "$binary" "$work/deb-check/usr/bin/bytewarden"
    cmp "$extension/manifest.json" "$work/deb-check/usr/share/bytewarden-gpui/Extension/manifest.json"
    ;;
  macos)
    bundle="$work/Bytewarden.app"
    mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"
    install -m 755 "$binary" "$bundle/Contents/MacOS/bytewarden"
    cp -R "$extension" "$bundle/Contents/Resources/Extension"
    install -m 644 "$root/LICENSE" "$root/THIRD_PARTY_NOTICES.md" "$font_license" "${xattr_licenses[@]}" "$bundle/Contents/Resources/"
    mkdir -p "$work/Bytewarden.iconset"
    for size in 16 32 128 256 512; do
      sips -z "$size" "$size" "$icon" --out "$work/Bytewarden.iconset/icon_${size}x${size}.png" >/dev/null
      retina=$((size * 2))
      sips -z "$retina" "$retina" "$icon" --out "$work/Bytewarden.iconset/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "$work/Bytewarden.iconset" -o "$bundle/Contents/Resources/Bytewarden.icns"
    cat > "$bundle/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Bytewarden</string>
  <key>CFBundleDisplayName</key><string>Bytewarden</string>
  <key>CFBundleExecutable</key><string>bytewarden</string>
  <key>CFBundleIconFile</key><string>Bytewarden</string>
  <key>CFBundleIdentifier</key><string>$app_id</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
    plutil -lint "$bundle/Contents/Info.plist"
    codesign --force --sign - "$bundle"
    codesign --verify --strict "$bundle"
    ditto -c -k --keepParent "$bundle" "$output/$name.zip"
    ditto -x -k "$output/$name.zip" "$work/zip-check"
    codesign --verify --strict "$work/zip-check/Bytewarden.app"
    cmp "$extension/manifest.json" "$work/zip-check/Bytewarden.app/Contents/Resources/Extension/manifest.json"
    ;;
  *)
    printf 'Unsupported package platform: %s\n' "$platform" >&2
    exit 1
    ;;
esac
