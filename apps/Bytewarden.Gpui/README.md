# Bytewarden · GPUI 原生桌面预览

这是 Bytewarden 的独立 Rust / GPUI 桌面原型。界面由 GPUI 在本地渲染，不需要 WebView2、浏览器、Node.js 或前端开发服务器。外观按现有 WinUI 客户端重做：深色 Fluent 风格、左侧导航、顶部命令区、分栏列表与详情。保险库页面按 WinUI 的 720 DIP 宽度阈值切换分栏；侧栏遵循 `NavigationView.Auto` 的 1008／641／640 DIP 断点：宽窗展开、中窗默认图标栏、小窗用可覆盖内容的抽屉并支持遮罩关闭。左上角或 `Ctrl+B` 控制侧栏。过渡使用 Fluent 进入／退出缓动；关闭 Windows「动画效果」后跳过动画。

**尚未达到 WinUI 功能完整度，不建议用于主要保险库。** 该版本已静态链接现有 Rust 核心，支持主密码登录、同步、加密缓存、离线解锁和真实保险库读取，不再使用内置演示条目。GPUI 数据目录独立，不覆盖或迁移 WinUI 安装和账户。已接入与已验证的区别见 [迁移验收矩阵](../../docs/GPUI-MIGRATION.md)。

## macOS 和 Linux 桌面预览

[GPUI desktop packages](https://github.com/ZHT0711/Bytewarden/actions/workflows/gpui-desktop.yml) 为 macOS 和 Linux 各构建两种架构（x86_64、ARM64）。从成功运行的 Artifacts 下载对应平台和架构的包。

- macOS 13 及以上使用 `.zip` 中的 `Bytewarden.app`。预览包使用临时签名，尚无 Developer ID 签名与 Apple 公证。
- Ubuntu 24.04 和兼容的 Linux 发行版可安装 `.deb`，也可直接运行 `.tar.gz` 中的 `bytewarden`。图形界面支持 Wayland 和 X11，需要 Vulkan 驱动。中文显示依赖系统具备中文字体。

两种平台均复用 GPUI 界面和 Rust 保险库核心，支持在线登录、同步和重启后的主密码离线解锁。首次在线同步后，macOS 用钥匙串保护本地快照密钥，Linux 用桌面会话的 Secret Service（如 GNOME Keyring）。系统密钥存储不可用时可继续联网使用。本机快照跨进程启动时保持锁定，离线解锁后只读，写入前需重新登录并同步。显式登出会撤销该账户的本机快照。

### Firefox 桌面联动

1. 在桌面端「设置 → 安全与超时」开启 Firefox 浏览器扩展联动，然后点击「注册到 Firefox」。
2. 点击「扩展目录」找到随安装包提供的文件。在 Firefox 的 about:debugging#/runtime/this-firefox 页面临时载入该目录的 manifest.json。
3. 在 Firefox 打开需要登录的网站，再从扩展选择对应条目。macOS 和 Linux 在填充密码、验证码、银行卡、身份信息或保存登录项前会在桌面端请求确认。

该预览适用于可直接访问系统原生通信清单的 Firefox 安装。扩展当前提供未签名的源目录。移动便携包或 macOS 应用后，在桌面设置里重新注册清单。

## 在 Windows x64 运行

安装 Rust stable（MSVC x64）、MSVC x64 工具和 Windows SDK，从仓库根目录执行：

```powershell
cargo run --locked --manifest-path apps/Bytewarden.Gpui/Cargo.toml
cargo test --locked --manifest-path apps/Bytewarden.Gpui/Cargo.toml
```

## 登录与解锁

首次登录或重新连接账户时，GPUI 会在同一流程中完成服务器认证和同步。重启后恢复的账户可选「解锁并同步」或「仅离线解锁」。服务器认证成功但同步失败时，已有快照以只读方式打开，之后可直接重试同步。

Windows Hello 在「设置 → 安全」按账户启用。先同步一次保险库，再用主密码和 Windows Hello 完成设置。锁定后可用 Windows Hello 解锁本机快照，也可使用主密码。自动提示可在同一设置页开启。

## 快捷键

`Ctrl+B` 切换侧栏，`Ctrl+F` 搜索，`Ctrl+N` 新增，`Ctrl+E` 编辑，`Ctrl+R` 同步，`Ctrl+L` 锁定。可用性随当前页面、登录、锁定和离线只读状态变化。
