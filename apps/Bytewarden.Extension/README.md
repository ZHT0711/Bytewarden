# Bytewarden 轻量级多浏览器扩展（Firefox & Chrome / Edge / Brave / Chromium）

与 Bytewarden GPUI 原生桌面端联动的 WebExtension（Manifest V3），提供 Windows 与 Linux 预览集成。Firefox 正式版需要 Mozilla 签名；Chromium 解压开发包与企业自托管安装是不同渠道。当前尚无覆盖所有发行版与浏览器的完整运行验收。

## 架构特点

- **共用原生核心**：扩展不保存加密保险库快照，不重复加载 WASM 加密核心；密钥管理与加解密由 Rust 桌面核心处理。桌面、native-host、浏览器后台及各标签内容脚本的总内存与长期 CPU 尚待实测，不能称为“零常驻”或保证小于某个数值。
- **状态联动**：通过 `com.bytewarden.desktop` 原生通信通道与桌面端全双工 IPC（Windows 命名管道 / Linux Unix Domain Socket）连接。锁定、账户变化和异步响应丢弃已有自动回归；真实浏览器的通知延迟、断连和重启仍需验收。
- **生物识别与安全剪贴板联动**：支持 PIN 码解锁、系统生物识别解锁、可选的「填充前要求生物识别或手动授权」、条目主密码复验（Reprompt），以及由桌面端统一托管的自动过期安全剪贴板。
- **按需网页内填充**：内容脚本不挂载全局 `MutationObserver`，仅在聚焦登录框时通过隔离的 Shadow DOM 渲染轻量级填充盾牌图标；同时支持 `Alt+Shift+L` 快捷键与右键菜单一键填充。

## 一键生成自签名包

```bash
python3 scripts/package-extensions.py --self-test
```

默认使用本机持久化的 `work/keys/bytewarden-chromium.pem`（未提交至 Git；CI 中可通过 `BYTEWARDEN_CHROMIUM_PEM` Secret 注入同一把私钥）生成固定 32 位扩展 ID 并签名产出：

- **Firefox 自托管产物**：`bytewarden-firefox.xpi`、`bytewarden-firefox.zip`、`firefox-updates.json`
- **Chrome / Edge / Brave / Chromium 自签名产物**：`bytewarden-chromium.crx`（CRX3 v3 签名包）、`bytewarden-chromium-unpacked.zip`、`chromium-updates.xml` 及 `dist/chromium/`（含固定公钥 `key` 的永久解压目录）

## 安装与自托管分发指南

### 1. 先在桌面端一键注册原生通信清单
打开 Bytewarden GPUI 桌面端 → **设置 → 安全与超时 → 浏览器扩展联动**，点击 **一键注册全部浏览器**（自动写入 Firefox、Chrome、Edge、Chromium、Brave 的本机通信清单，并将固定 ID 的 Chromium 扩展同步释放至 `~/.bytewarden/chromium-extension`）。

### 2. Chrome / Edge / Brave / Chromium（Windows & Linux）
- **通用永久安装（推荐，免商店、重启不失效）**：
  1. 打开 `chrome://extensions` 或 `edge://extensions`，开启右上角 **开发者模式**。
  2. 点击 **加载已解压的扩展程序（Load unpacked）**，选择 `~/.bytewarden/chromium-extension`（Windows 为 `%USERPROFILE%\.bytewarden\chromium-extension`，或仓库 `apps/Bytewarden.Extension/dist/chromium`）。由于清单内置固定 RSA 公钥，扩展 ID 与桌面端白名单永久一致。
- **Linux / 企业策略 CRX3 自托管安装**：
  - Linux 下 Chromium 系浏览器可在开发者模式下直接拖入 `bytewarden-chromium.crx`，或通过 `/etc/chromium/policies/managed/` / `/etc/opt/chrome/policies/managed/` 配置 `ExtensionInstallForcelist` 指向自托管 `chromium-updates.xml` 实现静默安装与自动更新。

### 3. Firefox / LibreWolf / Zen Browser（Windows & Linux）
- **Firefox 正式版**：从 Firefox 扩展商店安装 Bytewarden。Mozilla 批准新版后，Firefox 会自动获取更新。
- **发布更新**：先把修复与版本号变更合入当前 main，并通过验证；然后为同一提交推送 `firefox-v版本号` 标签，或手动运行 **Publish Firefox extension** 并填写与已提交 manifest 完全一致且高于已发布版本的版本号。工作流拒绝未合入/过旧的源码和临时版本覆盖，并核对打包资源后运行相同安全回归。工作流使用 `firefox-publish` 环境中的 `AMO_JWT_ISSUER` 和 `AMO_JWT_SECRET`，将 Firefox 桌面版提交至 Mozilla 审核。
- **开发版 / 免 AMO 本地安装**：
  - Firefox Developer Edition / Nightly / LibreWolf：在 `about:config` 将 `xpinstall.signatures.required` 设为 `false`，直接拖入 `bytewarden-firefox.xpi` 永久安装。
  - 普通正式版临时调试：打开 `about:debugging#/runtime/this-firefox` → **临时载入附加组件** → 选择 `dist/firefox/manifest.json`。
