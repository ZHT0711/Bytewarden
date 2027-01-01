#!/usr/bin/env bash
set -euo pipefail

repo_dir=""
suite=""
deb_dir=""
gpg_key_id=""
gpg_passphrase_file=""
keep_versions=""
base_url="https://zht0711.github.io/Bytewarden"
arches=("amd64" "arm64")

usage() {
  cat <<'EOF' >&2
Usage: build-apt-repo.sh --repo-dir <dir> --suite <stable|nightly> --deb-dir <dir> \
         --gpg-key-id <id> [--gpg-passphrase-file <file>] [--keep-versions <N>] [--base-url <url>]
EOF
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo-dir) repo_dir="${2:-}"; shift 2 ;;
    --suite) suite="${2:-}"; shift 2 ;;
    --deb-dir) deb_dir="${2:-}"; shift 2 ;;
    --gpg-key-id) gpg_key_id="${2:-}"; shift 2 ;;
    --gpg-passphrase-file) gpg_passphrase_file="${2:-}"; shift 2 ;;
    --keep-versions) keep_versions="${2:-}"; shift 2 ;;
    --base-url) base_url="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage ;;
  esac
done

case "$suite" in
  stable) keep_versions="${keep_versions:-10}" ;;
  nightly) keep_versions="${keep_versions:-5}" ;;
  *) printf 'Invalid --suite: %s (expected stable or nightly)\n' "$suite" >&2; exit 2 ;;
esac

if [ -z "$repo_dir" ] || [ -z "$deb_dir" ] || [ -z "$gpg_key_id" ]; then
  usage
fi

if ! [[ "$keep_versions" =~ ^[1-9][0-9]*$ ]]; then
  printf 'Invalid --keep-versions: %s (expected positive integer)\n' "$keep_versions" >&2
  exit 2
fi

if [ -n "$gpg_passphrase_file" ] && [ ! -r "$gpg_passphrase_file" ]; then
  printf 'Passphrase file is not readable: %s\n' "$gpg_passphrase_file" >&2
  exit 2
fi

base_url="${base_url%/}"

for cmd in dpkg dpkg-deb dpkg-scanpackages apt-ftparchive gpg gzip python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'Required command not found: %s\n' "$cmd" >&2
    exit 1
  fi
done

mkdir -p "$repo_dir/pool/$suite" "$repo_dir/dists/$suite"
repo_dir=$(cd "$repo_dir" && pwd)
deb_dir=$(cd "$deb_dir" && pwd)

# Validate every incoming .deb before copying any into pool/<suite>
allowed_package="bytewarden-gpui"
deb_files=()
while IFS= read -r -d '' deb_file; do
  deb_files+=("$deb_file")
done < <(find "$deb_dir" -type f -name '*.deb' -print0 | sort -z)

if [ "${#deb_files[@]}" -eq 0 ]; then
  printf 'No .deb files found under %s\n' "$deb_dir" >&2
  exit 1
fi

for deb_file in "${deb_files[@]}"; do
  pkg=$(dpkg-deb -f "$deb_file" Package)
  ver=$(dpkg-deb -f "$deb_file" Version)
  arch=$(dpkg-deb -f "$deb_file" Architecture)

  if [ -z "$pkg" ] || [ -z "$ver" ] || [ -z "$arch" ]; then
    printf 'Invalid deb control metadata in %s\n' "$deb_file" >&2
    exit 1
  fi

  if [ "$pkg" != "$allowed_package" ]; then
    printf 'Unexpected package name "%s" in %s (expected %s)\n' "$pkg" "$deb_file" "$allowed_package" >&2
    exit 1
  fi

  arch_allowed=false
  for allowed_arch in "${arches[@]}"; do
    if [ "$arch" = "$allowed_arch" ]; then
      arch_allowed=true
      break
    fi
  done
  if [ "$arch_allowed" != true ]; then
    printf 'Unsupported architecture "%s" in %s (expected one of: %s)\n' "$arch" "$deb_file" "${arches[*]}" >&2
    exit 1
  fi
done

# Copy validated .deb packages into pool/<suite>/<prefix>/<pkg>/<pkg>_<version>_<arch>.deb
for deb_file in "${deb_files[@]}"; do
  pkg=$(dpkg-deb -f "$deb_file" Package)
  ver=$(dpkg-deb -f "$deb_file" Version)
  arch=$(dpkg-deb -f "$deb_file" Architecture)

  case "$pkg" in
    lib*) prefix="${pkg:0:4}" ;;
    *) prefix="${pkg:0:1}" ;;
  esac

  target_dir="$repo_dir/pool/$suite/$prefix/$pkg"
  mkdir -p "$target_dir"
  safe_ver="${ver//\//-}"
  target_file="$target_dir/${pkg}_${safe_ver}_${arch}.deb"
  cp -f "$deb_file" "$target_file"
  chmod 644 "$target_file"
  printf 'Added %s (%s, %s) -> %s\n' "$pkg" "$ver" "$arch" "${target_file#"$repo_dir/"}"
done

# Prune older versions per (Package, Architecture) in pool/<suite>
python3 - "$repo_dir/pool/$suite" "$keep_versions" <<'PY'
import os
import subprocess
import sys
from collections import defaultdict
from functools import cmp_to_key

pool_suite = sys.argv[1]
keep = int(sys.argv[2])

groups = defaultdict(list)
for root, _, files in os.walk(pool_suite):
    for name in files:
        if not name.endswith(".deb"):
            continue
        path = os.path.join(root, name)
        out = subprocess.check_output(
            ["dpkg-deb", "-f", path, "Package", "Version", "Architecture"],
            text=True,
        )
        fields = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
        pkg = fields.get("Package", "")
        ver = fields.get("Version", "")
        arch = fields.get("Architecture", "")
        if pkg and ver and arch:
            groups[(pkg, arch)].append((ver, path))

def cmp_ver(a, b):
    va, vb = a[0], b[0]
    if va == vb:
        return 0
    if subprocess.call(["dpkg", "--compare-versions", va, "gt", vb]) == 0:
        return -1
    return 1

for (pkg, arch), items in sorted(groups.items()):
    items.sort(key=cmp_to_key(cmp_ver))
    for ver, path in items[keep:]:
        print(f"Pruning old package {pkg} ({ver}, {arch}): {path}")
        os.remove(path)
PY

# Generate Packages and Packages.gz for each architecture
(
  cd "$repo_dir"
  for arch in "${arches[@]}"; do
    bin_dir="dists/$suite/main/binary-$arch"
    mkdir -p "$bin_dir"
    dpkg-scanpackages --multiversion --arch "$arch" "pool/$suite" > "$bin_dir/Packages"
    gzip -9nc "$bin_dir/Packages" > "$bin_dir/Packages.gz"
  done

  dist_dir="dists/$suite"
  rm -f "$dist_dir/Release" "$dist_dir/Release.gpg" "$dist_dir/InRelease"

  apt-ftparchive \
    -o "APT::FTPArchive::Release::Origin=Bytewarden" \
    -o "APT::FTPArchive::Release::Label=Bytewarden APT Repository" \
    -o "APT::FTPArchive::Release::Suite=$suite" \
    -o "APT::FTPArchive::Release::Codename=$suite" \
    -o "APT::FTPArchive::Release::Architectures=${arches[*]}" \
    -o "APT::FTPArchive::Release::Components=main" \
    -o "APT::FTPArchive::Release::Description=Bytewarden GPUI native desktop APT repository ($suite)" \
    release "$dist_dir" > "$dist_dir/Release"
)

# Sign Release -> Release.gpg and InRelease
gpg_sign_args=(--batch --yes --digest-algo SHA256 -u "$gpg_key_id")
if [ -n "$gpg_passphrase_file" ]; then
  gpg_sign_args+=(--pinentry-mode loopback --passphrase-file "$gpg_passphrase_file")
fi

gpg "${gpg_sign_args[@]}" -abs \
  -o "$repo_dir/dists/$suite/Release.gpg" \
  "$repo_dir/dists/$suite/Release"

gpg "${gpg_sign_args[@]}" --clearsign \
  -o "$repo_dir/dists/$suite/InRelease" \
  "$repo_dir/dists/$suite/Release"

# Export public keys
gpg --batch --yes --armor --export "$gpg_key_id" > "$repo_dir/gpg.asc"
gpg --batch --yes --export "$gpg_key_id" > "$repo_dir/bytewarden-archive-keyring.gpg"

# Ensure GitHub Pages serves raw static files without Jekyll filtering
touch "$repo_dir/.nojekyll"

# Generate one-line installer script
cat > "$repo_dir/install.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail

suite="stable"
repo_url="${base_url}"
keyring_path="/usr/share/keyrings/bytewarden-archive-keyring.gpg"
sources_path="/etc/apt/sources.list.d/bytewarden.sources"

while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --stable) suite="stable"; shift ;;
    --nightly) suite="nightly"; shift ;;
    -h|--help)
      echo "Usage: install.sh [--stable | --nightly]"
      exit 0
      ;;
    *)
      echo "Unknown option: \$1 (expected --stable or --nightly)" >&2
      exit 2
      ;;
  esac
done

if [ "\$(id -u)" -eq 0 ]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  echo "Please run as root or install sudo." >&2
  exit 1
fi

tmp_key=\$(mktemp)
trap 'rm -f "\$tmp_key"' EXIT

curl -fsSL "\${repo_url}/bytewarden-archive-keyring.gpg" -o "\$tmp_key"
\$SUDO install -D -m 644 "\$tmp_key" "\$keyring_path"

\$SUDO tee "\$sources_path" >/dev/null <<SRC
Types: deb
URIs: \${repo_url}
Suites: \${suite}
Components: main
Architectures: amd64 arm64
Signed-By: \${keyring_path}
SRC

\$SUDO apt-get update
\$SUDO apt-get install -y bytewarden-gpui
EOF
chmod 755 "$repo_dir/install.sh"

# Generate clean landing page
fingerprint=$(gpg --batch --with-colons --fingerprint "$gpg_key_id" | awk -F: '$1 == "fpr" {print $10; exit}')
cat > "$repo_dir/index.html" <<EOF
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Bytewarden APT Repository</title>
  <style>
    :root {
      color-scheme: light dark;
      font-family: system-ui, -apple-system, sans-serif;
      --bg: #ffffff;
      --fg: #1f2328;
      --muted: #57606a;
      --link: #0969da;
      --pre-bg: #f6f8fa;
      --pre-border: #d0d7de;
      --focus: #0969da;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0d1117;
        --fg: #e6edf3;
        --muted: #9198a1;
        --link: #58a6ff;
        --pre-bg: #161b22;
        --pre-border: #30363d;
        --focus: #58a6ff;
      }
    }
    body {
      max-width: 820px;
      margin: 2.5rem auto;
      padding: 0 1.25rem;
      line-height: 1.6;
      background-color: var(--bg);
      color: var(--fg);
    }
    h1, h2 { margin-top: 1.8rem; }
    a { color: var(--link); }
    pre {
      padding: 0.9rem 1rem;
      border-radius: 8px;
      overflow-x: auto;
      background-color: var(--pre-bg);
      border: 1px solid var(--pre-border);
    }
    a:focus-visible, pre[tabindex]:focus-visible {
      outline: 2px solid var(--focus);
      outline-offset: 2px;
    }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.92em; }
    .meta { color: var(--muted); font-size: 0.92em; }
    .meta code { overflow-wrap: anywhere; }
  </style>
</head>
<body>
  <main>
    <h1 lang="en">Bytewarden APT Repository</h1>
    <p>Ubuntu / Debian 第三方 APT 源（支持 <code>amd64</code> 与 <code>arm64</code>），由 GitHub Actions 自动构建并 GPG 签名发布。</p>
    <p class="meta" lang="en">Source: <a href="https://github.com/ZHT0711/Bytewarden">ZHT0711/Bytewarden</a> · GPG Fingerprint: <code>${fingerprint}</code></p>

    <h2>一键安装 / <span lang="en">Quick Install</span></h2>
    <p>正式版（<code>stable</code>）：</p>
    <pre tabindex="0" role="region" aria-label="Stable install command" lang="en"><code>curl -fsSL ${base_url}/install.sh | bash</code></pre>
    <p>每晚预览版（<code>nightly</code>）：</p>
    <pre tabindex="0" role="region" aria-label="Nightly install command" lang="en"><code>curl -fsSL ${base_url}/install.sh | bash -s -- --nightly</code></pre>

    <h2>手动配置（DEB822） / <span lang="en">Manual Setup</span></h2>
    <pre tabindex="0" role="region" aria-label="Manual DEB822 setup commands" lang="en"><code>sudo curl -fsSL ${base_url}/bytewarden-archive-keyring.gpg \\
  -o /usr/share/keyrings/bytewarden-archive-keyring.gpg

sudo tee /etc/apt/sources.list.d/bytewarden.sources &gt;/dev/null &lt;&lt;'SRC'
Types: deb
URIs: ${base_url}
Suites: stable
Components: main
Architectures: amd64 arm64
Signed-By: /usr/share/keyrings/bytewarden-archive-keyring.gpg
SRC

sudo apt-get update
sudo apt-get install bytewarden-gpui</code></pre>
    <p>将 <code>Suites: stable</code> 改为 <code>Suites: nightly</code> 即可切换至每晚预览通道。</p>

    <h2>验证公钥 / <span lang="en">Public Keys</span></h2>
    <ul lang="en">
      <li><a href="bytewarden-archive-keyring.gpg">bytewarden-archive-keyring.gpg</a> (binary keyring)</li>
      <li><a href="gpg.asc">gpg.asc</a> (ASCII-armored)</li>
      <li><a href="install.sh">install.sh</a> (installer script)</li>
      <li><a href="dists/stable/InRelease">dists/stable/InRelease</a> · <a href="dists/nightly/InRelease">dists/nightly/InRelease</a></li>
    </ul>
  </main>
</body>
</html>
EOF

printf 'Successfully built APT suite "%s" in %s\n' "$suite" "$repo_dir"
