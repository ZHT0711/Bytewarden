# Bytewarden · GPUI 原生桌面预览

这是 Bytewarden 的独立 Rust / GPUI 桌面原型。界面由 GPUI 在本地渲染，不需要 WebView2、浏览器、Node.js 或前端开发服务器。外观按现有 WinUI 客户端重做：深色 Fluent 风格、左侧导航、顶部命令区、分栏列表与详情。保险库页面按 WinUI 的 720 DIP 宽度阈值切换分栏；侧栏遵循 `NavigationView.Auto` 的 1008／641／640 DIP 断点：宽窗展开、中窗默认图标栏、小窗用可覆盖内容的抽屉并支持遮罩关闭。左上角或 `Ctrl+B` 控制侧栏。过渡使用 Fluent 进入／退出缓动；关闭 Windows「动画效果」后跳过动画。

**尚未达到 WinUI 功能完整度，不建议用于主要保险库。** 该版本已静态链接现有 Rust 核心，支持主密码登录、同步、加密缓存、离线解锁和真实保险库读取，不再使用内置演示条目。GPUI 数据目录独立，不覆盖或迁移 WinUI 安装和账户。已接入与已验证的区别见 [迁移验收矩阵](../../docs/GPUI-MIGRATION.md)。

## macOS 和 Linux 桌面预览

[GPUI desktop packages](https://github.com/ZHT0711/Bytewarden/actions/workflows/gpui-desktop.yml) 为 macOS 和 Linux 各构建两种架构（x86_64、ARM64）。从成功运行的 Artifacts 下载对应平台和架构的包。

- macOS 13 及以上使用 `.zip` 中的 `Bytewarden.app`。预览包使用临时签名，尚无 Developer ID 签名与 Apple 公证。
- Ubuntu 24.04 和兼容的 Linux 发行版可通过第三方 APT 源安装（见下方），也可直接安装 `.deb` 或运行 `.tar.gz` 中的 `bytewarden`。图形界面支持 Wayland 和 X11，需要 Vulkan 驱动。中文显示依赖系统具备中文字体。

### Ubuntu / Debian 第三方 APT 源（amd64 / arm64）

仓库通过 GitHub Pages 提供 GPG 签名的 APT 源（`https://zht0711.github.io/Bytewarden`），支持 `stable`（正式版）与 `nightly`（每晚预览版）：

```bash
# 安装正式版（stable）
curl -fsSL https://zht0711.github.io/Bytewarden/install.sh | bash

# 或安装每晚预览版（nightly）
curl -fsSL https://zht0711.github.io/Bytewarden/install.sh | bash -s -- --nightly
```

也可以手动配置 DEB822 源：

```bash
sudo curl -fsSL https://zht0711.github.io/Bytewarden/bytewarden-archive-keyring.gpg \
  -o /usr/share/keyrings/bytewarden-archive-keyring.gpg

sudo tee /etc/apt/sources.list.d/bytewarden.sources >/dev/null <<'SRC'
Types: deb
URIs: https://zht0711.github.io/Bytewarden
Suites: stable
Components: main
Architectures: amd64 arm64
Signed-By: /usr/share/keyrings/bytewarden-archive-keyring.gpg
SRC

sudo apt-get update && sudo apt-get install bytewarden-gpui
```

安装后即可通过 `sudo apt-get update && sudo apt-get upgrade` 自动更新。将 `Suites: stable` 改为 `Suites: nightly` 可切换至每晚预览通道。

两种平台均复用 GPUI 界面和 Rust 保险库核心，支持在线登录、同步、本次进程内的锁定和主密码解锁。跨重启离线缓存、Windows Hello、PIN、原生通行密钥提供程序、Firefox 桌面联动和托盘自启仍由 Windows 版提供。

## 在 Windows x64 运行

安装 Rust stable（MSVC x64）、MSVC x64 工具和 Windows SDK，从仓库根目录执行：

```powershell
cargo run --locked --manifest-path apps/Bytewarden.Gpui/Cargo.toml
cargo test --locked --manifest-path apps/Bytewarden.Gpui/Cargo.toml
```

如需生成本机自签名代码签名证书并对可执行文件签名：

```powershell
./scripts/self-sign-windows.ps1
```

## 在各个 Linux 发行版（Wayland / X11）构建与运行

GPUI 原生支持 Wayland 与 X11（基于 Vulkan 硬件加速渲染），本地加密缓存优先接入 FreeDesktop Secret Service（GNOME Keyring / KDE KWallet / KeePassXC）并回退至 `0600` 权限 `AES-256-GCM` 密封密钥，同时支持 PIN 快速解锁、安全剪贴板自动清理、XDG 开机自启与全浏览器 Unix Domain Socket 原生通信联动。

- **Debian / Ubuntu / Mint 依赖**：
  ```bash
  sudo apt install pkg-config libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libvulkan-dev libfontconfig1-dev glslang-tools spirv-tools
  ```
- **Fedora / RHEL 依赖**：
  ```bash
  sudo dnf install pkgconf-pkg-config libxcb-devel libxkbcommon-devel libxkbcommon-x11-devel wayland-devel vulkan-loader-devel fontconfig-devel glslang spirv-tools
  ```
- **Arch Linux 依赖**：
  ```bash
  sudo pacman -S --needed pkgconf libxcb libxkbcommon libxkbcommon-x11 wayland vulkan-icd-loader fontconfig glslang spirv-tools
  ```

构建全发行版通用便携包与自签名浏览器扩展：

```bash
cargo build --locked --release --manifest-path apps/Bytewarden.Gpui/Cargo.toml
bash scripts/package-linux-release.sh
```

解压生成的 `Bytewarden-GPUI-linux-x86_64.tar.gz` 后执行 `./install-user.sh` 即可无 `root` 安装至 `~/.local/bin` 并注册桌面图标。

## 登录与解锁

首次登录或重新连接账户时，GPUI 会在同一流程中完成服务器认证和同步。重启后恢复的账户可选「解锁并同步」或「仅离线解锁」。服务器认证成功但同步失败时，已有快照以只读方式打开，之后可直接重试同步。

Windows Hello 在「设置 → 安全」按账户启用。先同步一次保险库，再用主密码和 Windows Hello 完成设置。锁定后可用 Windows Hello 解锁本机快照，也可使用主密码。自动提示可在同一设置页开启。

## 开发者密钥与智能粘贴

### 存入保险库

1. 解锁可写的保险库，在正文按 `Ctrl+V`（macOS 用 `Cmd+V`），或从新建菜单打开「智能粘贴」。编辑安全笔记或 SSH 密钥时，也可以使用编辑器内的入口。普通文本框仍会照常插入文本。
2. 检查预览中的类型和变量名。识别在本机完成，仅在主动粘贴时读取一次剪贴板。部分 GitHub、OpenAI 和 Anthropic 令牌会建议变量名，其他单项令牌需手动命名。不要把令牌写在名称或备注里。
3. 确认后检查草稿，再单独保存。导入只新增隐藏字段或填入同名空字段。重名、已有值、超限或类型不兼容会阻止整批合并。取消预览保留原草稿。

`.env` 支持 UTF-8、可选的 `export`、单行字面量和注释，最多 64 KiB、64 个变量。请使用 LF 或 Windows 的 CRLF 换行。单独的回车符、垂直制表符、换页符和 Unicode 换行符（U+0085、U+2028、U+2029）可能让下一行变量被当成注释。遇到这些字符会取消整批导入或导出，避免漏掉变量。

变量名由英文字母、数字和下划线组成，不能以数字开头，最长 128 字节。含空格或 `#` 的值建议加单引号。不执行命令、变量替换或转义。若单行空赋值看起来像带填充的令牌，可写成 `NAME=''` 消除歧义。导入文件不会修改源文件。主动复制整份 `.env` 会把所有可导出的值写到剪贴板。

SSH 密钥可本机生成 Ed25519、RSA 3072 或 RSA 4096，也可导入 OpenSSH 和 PKCS#8。临时口令只用于本机解密。保存前请核对公钥指纹。更换已有私钥需要单独确认。Windows SSH Agent 的主机信息与密钥指纹不同，自建主机需要填写从可信渠道核对的 SHA256 主机指纹。

### 向外粘贴单个字段

打开 `Ctrl+K`，搜索并选中安全笔记或 SSH 条目，按 `Ctrl+C` 打开字段选择器。需要主密码复验的条目会先要求确认。浮动快捷窗口使用同一套选择逻辑。

| 输入或操作 | 结果 |
| --- | --- |
| `DB_PASSWORD`、`DB_PASSWORD=`、`export DB_PASSWORD=`、`${DB_PASSWORD}` | 推荐同名字段，忽略大小写 |
| PowerShell 的 `$env:DB_PASSWORD`、`${env:DB_PASSWORD}`、`$env:DB_PASSWORD =`，或 CMD 的 `%DB_PASSWORD%` | 仅匹配本条目中名称唯一的变量，输入框显示条目中的原名 |
| 键入 `DB_PASS` | 过滤候选，按 ↑ 或 ↓ 选择 |
| 粘贴含有值的赋值或未知字段名 | 拒绝显示该内容，并取消原来的推荐 |
| SSH 条目 | 默认推荐已校验的公钥，可选择密钥指纹 |

选择器只解析变量名，不读取系统环境变量，也不执行命令。引用中含有值、命令或多行内容时，粘贴会被拒绝。到期提醒按整条安全笔记计算。若条目要求复验，提醒会在复验通过后显示。多条公开的 `到期日 (UTC)` 取最早的有效日期，隐藏日期不参与。提醒不改变复制权限。

核对高亮行后按 Enter，或点击对应行。返回目标应用自行粘贴。选择器不会读取目标应用、模拟按键或自动提交，也不会提供私钥、主机指纹和整份备注。Windows 复制时请求排除剪贴板历史和云同步，并按设置尝试清理仍属于本程序的内容。其他程序仍可能即时读取剪贴板，请只在可信环境使用。

「设置 → 安全」中的自动清除时间默认为 15 秒。复制后缩短时限会计入已经过去的时间。例如，复制 4 秒后改为 10 秒，还剩 6 秒。若新时限已过，程序会立即尝试清除。重复选择或延长时限不会推迟这次清除。再次成功复制会重新计时，旧计时器和重试任务随之取消。

### 跨端保存与恢复

在另一台设备上使用相同服务器与账户，保存后同步。API 密钥和 `.env` 变量保存在普通安全笔记的自定义字段中，公开文本字段 `到期日 (UTC)` 使用 `YYYY-MM-DD`，提前 30 天提醒。SSH 使用原生 SSH 类型，主机配置是附加自定义字段。其他客户端可按其支持的标准类型读写。模板、提醒界面、Windows Hello 和代理运行状态属于本机功能。仅离线解锁时快照只读。

使用逐字段加密时，名称最多 687 个 UTF-8 字节，文本值和标准化后的 SSH 公钥、私钥各最多 3695 字节，备注最多 7439 字节。具名隐藏字段的名称与值合计最多 3693 字节，为轮换历史预留分隔符空间。整项加密的个人条目不套用这组逐字段上限。服务器还可能有单独的配额和策略。超限时不会截断。

建议使用密码保护的 Bitwarden JSON 做跨账户备份。CSV 无法完整保留隐藏字段类型、SSH 条目或历史记录。旧版客户端可能看不到 SSH 类型，升级或换用能识别该类型的客户端后再核对。

## 快捷键

`Ctrl+B` 切换侧栏，`Ctrl+F` 搜索，`Ctrl+N` 新增，`Ctrl+E` 编辑，`Ctrl+R` 同步，`Ctrl+L` 锁定。可用性随当前页面、登录、锁定和离线只读状态变化。
