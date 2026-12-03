# Bytewarden · GPUI 原生桌面预览

这是 Bytewarden 的独立 Rust / GPUI 桌面原型。界面由 GPUI 在本地渲染，不需要 WebView2、浏览器、Node.js 或前端开发服务器。外观按现有 WinUI 客户端重做：深色 Fluent 风格、左侧导航、顶部命令区、分栏列表与详情。保险库页面按 WinUI 的 720 DIP 宽度阈值切换分栏；侧栏遵循 `NavigationView.Auto` 的 1008／641／640 DIP 断点：宽窗展开、中窗默认图标栏、小窗用可覆盖内容的抽屉并支持遮罩关闭。左上角或 `Ctrl+B` 控制侧栏。过渡使用 Fluent 进入／退出缓动；关闭 Windows「动画效果」后跳过动画。

**尚未达到 WinUI 功能完整度，不建议用于主要保险库。** 该版本已静态链接现有 Rust 核心，支持主密码登录、同步、加密缓存、离线解锁和真实保险库读取，不再使用内置演示条目。GPUI 数据目录独立，不覆盖或迁移 WinUI 安装和账户。已接入与已验证的区别见 [迁移验收矩阵](../../docs/GPUI-MIGRATION.md)。

## macOS 和 Linux 桌面预览

[GPUI desktop packages](https://github.com/ZHT0711/Bytewarden/actions/workflows/gpui-desktop.yml) 为 macOS 和 Linux 各构建两种架构（x86_64、ARM64）。从成功运行的 Artifacts 下载对应平台和架构的包。

- macOS 13 及以上使用 `.zip` 中的 `Bytewarden.app`。预览包使用临时签名，尚无 Developer ID 签名与 Apple 公证。
- Ubuntu 24.04 和兼容的 Linux 发行版可安装 `.deb`，也可直接运行 `.tar.gz` 中的 `bytewarden`。图形界面支持 Wayland 和 X11，需要 Vulkan 驱动。中文显示依赖系统具备中文字体。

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

## 快捷键

`Ctrl+B` 切换侧栏，`Ctrl+F` 搜索，`Ctrl+N` 新增，`Ctrl+E` 编辑，`Ctrl+R` 同步，`Ctrl+L` 锁定。可用性随当前页面、登录、锁定和离线只读状态变化。
