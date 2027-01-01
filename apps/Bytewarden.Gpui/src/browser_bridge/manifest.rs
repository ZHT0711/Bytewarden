//! Native-messaging host manifest installation, binary staging, and CLI entrypoint.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

#[cfg(windows)]
use super::win_pipe;
use super::{DEFAULT_CHROMIUM_EXTENSION_ID, FIREFOX_EXTENSION_ID, NATIVE_HOST_NAME, extension};
#[cfg(any(windows, unix))]
use super::{ipc_pipe, matching::default_pipe_name, peer};

pub(super) fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Opens the staged unpacked extension, restoring it first if it is missing.
pub fn open_staged_extension_directory() -> Result<(), String> {
    let dir = extension::restage().map_err(|e| {
        eprintln!("[bytewarden-bridge] restage extension failed: {e}");
        "无法释放浏览器扩展文件，请检查应用数据目录权限后重试。".to_owned()
    })?;
    open_directory_in_file_manager(&dir);
    Ok(())
}

pub fn open_directory_in_file_manager(dir: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
    }
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

#[cfg(windows)]
pub fn native_manifest_path() -> Option<PathBuf> {
    let home = user_home_dir()?;
    Some(
        home.join(".bytewarden")
            .join("native-messaging")
            .join(format!("{NATIVE_HOST_NAME}.json")),
    )
}

#[cfg(windows)]
pub fn chromium_native_manifest_path() -> Option<PathBuf> {
    let home = user_home_dir()?;
    Some(
        home.join(".bytewarden")
            .join("native-messaging")
            .join(format!("{NATIVE_HOST_NAME}.chromium.json")),
    )
}

pub fn build_firefox_host_manifest(host_exe: &Path) -> Value {
    json!({
        "name": NATIVE_HOST_NAME,
        "description": "Bytewarden Desktop Native Messaging Bridge",
        "path": host_exe.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID]
    })
}

/// Only the extension compiled into this executable may talk to the bridge.
/// Its ID is fixed by the public key written into the staged manifest.
pub fn build_chromium_host_manifest(host_exe: &Path) -> Value {
    json!({
        "name": NATIVE_HOST_NAME,
        "description": "Bytewarden Desktop Native Messaging Bridge",
        "path": host_exe.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{DEFAULT_CHROMIUM_EXTENSION_ID}/")]
    })
}

#[cfg(windows)]
pub fn is_firefox_host_registered() -> bool {
    let (Some(ff_manifest), Some(cr_manifest)) =
        (native_manifest_path(), chromium_native_manifest_path())
    else {
        return false;
    };
    ff_manifest.is_file()
        && cr_manifest.is_file()
        && win_pipe::registry_points_to(&ff_manifest)
        && win_pipe::chromium_registry_points_to(&cr_manifest)
}

#[cfg(unix)]
pub fn is_firefox_host_registered() -> bool {
    let Some(home) = user_home_dir() else {
        return false;
    };
    let ff_path = home
        .join(".mozilla")
        .join("native-messaging-hosts")
        .join(format!("{NATIVE_HOST_NAME}.json"));
    let cr_path = home
        .join(".config")
        .join("chromium")
        .join("NativeMessagingHosts")
        .join(format!("{NATIVE_HOST_NAME}.json"));
    ff_path.is_file() && cr_path.is_file()
}

#[cfg(not(any(windows, unix)))]
pub fn is_firefox_host_registered() -> bool {
    false
}

#[cfg(windows)]
pub fn register_firefox_native_host() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| {
        eprintln!("[bytewarden-bridge] current_exe failed: {e}");
        "无法获取当前应用路径，请重试。".to_owned()
    })?;
    let ff_manifest_path =
        native_manifest_path().ok_or_else(|| "无法定位当前用户主目录。".to_owned())?;
    let cr_manifest_path =
        chromium_native_manifest_path().ok_or_else(|| "无法定位当前用户主目录。".to_owned())?;
    if let Some(parent) = ff_manifest_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            eprintln!("[bytewarden-bridge] create manifest dir failed: {e}");
            "无法创建浏览器原生通信目录，请检查目录权限后重试。".to_owned()
        })?;
    }
    let host_exe = create_or_update_native_host_binary(&exe, ff_manifest_path.parent().unwrap())?;
    // Best effort as before; the Settings page reports a failed release.
    let _ = extension::restage();

    let ff_manifest = build_firefox_host_manifest(&host_exe);
    let ff_bytes = serde_json::to_vec_pretty(&ff_manifest).map_err(|e| {
        eprintln!("[bytewarden-bridge] serialize Firefox manifest failed: {e}");
        "生成浏览器原生通信配置失败，请重试。".to_owned()
    })?;
    std::fs::write(&ff_manifest_path, ff_bytes).map_err(|e| {
        eprintln!("[bytewarden-bridge] write Firefox manifest failed: {e}");
        "写入 Firefox 原生通信清单失败，请检查目录权限后重试。".to_owned()
    })?;

    let cr_manifest = build_chromium_host_manifest(&host_exe);
    let cr_bytes = serde_json::to_vec_pretty(&cr_manifest).map_err(|e| {
        eprintln!("[bytewarden-bridge] serialize Chromium manifest failed: {e}");
        "生成浏览器原生通信配置失败，请重试。".to_owned()
    })?;
    std::fs::write(&cr_manifest_path, cr_bytes).map_err(|e| {
        eprintln!("[bytewarden-bridge] write Chromium manifest failed: {e}");
        "写入 Chromium 原生通信清单失败，请检查目录权限后重试。".to_owned()
    })?;

    win_pipe::write_firefox_registry_key(&ff_manifest_path)?;
    win_pipe::write_chromium_registry_keys(&cr_manifest_path)?;
    Ok(ff_manifest_path)
}

#[cfg(unix)]
pub fn register_firefox_native_host() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| {
        eprintln!("[bytewarden-bridge] current_exe failed: {e}");
        "无法获取当前应用路径，请重试。".to_owned()
    })?;
    let home = user_home_dir().ok_or_else(|| "无法定位当前用户主目录。".to_owned())?;
    let shim_dir = home.join(".bytewarden").join("native-messaging");
    std::fs::create_dir_all(&shim_dir).map_err(|e| {
        eprintln!("[bytewarden-bridge] create shim dir failed: {e}");
        "无法创建浏览器原生通信目录，请检查目录权限后重试。".to_owned()
    })?;
    let host_exe = create_or_update_native_host_binary(&exe, &shim_dir)?;
    // Best effort as before; the Settings page reports a failed release.
    let _ = extension::restage();

    let ff_bytes =
        serde_json::to_vec_pretty(&build_firefox_host_manifest(&host_exe)).map_err(|e| {
            eprintln!("[bytewarden-bridge] serialize Firefox manifest failed: {e}");
            "生成浏览器原生通信配置失败，请重试。".to_owned()
        })?;
    let cr_bytes =
        serde_json::to_vec_pretty(&build_chromium_host_manifest(&host_exe)).map_err(|e| {
            eprintln!("[bytewarden-bridge] serialize Chromium manifest failed: {e}");
            "生成浏览器原生通信配置失败，请重试。".to_owned()
        })?;

    let primary_ff = home
        .join(".mozilla")
        .join("native-messaging-hosts")
        .join(format!("{NATIVE_HOST_NAME}.json"));
    if let Some(p) = primary_ff.parent() {
        std::fs::create_dir_all(p).map_err(|e| {
            eprintln!("[bytewarden-bridge] create Mozilla manifest dir failed: {e}");
            "无法创建 Firefox 清单目录，请检查目录权限后重试。".to_owned()
        })?;
    }
    std::fs::write(&primary_ff, &ff_bytes).map_err(|e| {
        eprintln!("[bytewarden-bridge] write Firefox manifest failed: {e}");
        "写入 Firefox 原生通信清单失败，请检查目录权限后重试。".to_owned()
    })?;

    let librewolf_root = home.join(".librewolf");
    if librewolf_root.is_dir() {
        let lw_dir = librewolf_root.join("native-messaging-hosts");
        if std::fs::create_dir_all(&lw_dir).is_ok() {
            let _ = std::fs::write(lw_dir.join(format!("{NATIVE_HOST_NAME}.json")), &ff_bytes);
        }
    }

    let config_root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    for rel in [
        "google-chrome/NativeMessagingHosts",
        "chromium/NativeMessagingHosts",
        "microsoft-edge/NativeMessagingHosts",
        "BraveSoftware/Brave-Browser/NativeMessagingHosts",
    ] {
        let dir = config_root.join(rel);
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = std::fs::write(dir.join(format!("{NATIVE_HOST_NAME}.json")), &cr_bytes);
        }
    }
    Ok(primary_ff)
}

#[cfg(not(any(windows, unix)))]
pub fn register_firefox_native_host() -> Result<PathBuf, String> {
    Err("当前平台暂不支持注册浏览器原生通信清单".into())
}

#[cfg(any(windows, unix))]
fn create_or_update_native_host_binary(
    current_exe: &Path,
    target_dir: &Path,
) -> Result<PathBuf, String> {
    #[cfg(windows)]
    let host_exe = target_dir.join("bytewarden-native-host.exe");
    #[cfg(unix)]
    let host_exe = target_dir.join("bytewarden-native-host");

    // A hard link is the running file itself. A copy made across volumes is
    // kept only while it is byte-identical: size and timestamps can coincide
    // after an upgrade, and the relay refuses to serve a different build.
    if !running_image().matches(&host_exe) {
        let _ = std::fs::remove_file(&host_exe);
        // Try zero-disk-space hard link first, falling back to file copy across drives.
        if std::fs::hard_link(current_exe, &host_exe).is_err() {
            std::fs::copy(current_exe, &host_exe).map_err(|e| {
                eprintln!("[bytewarden-bridge] copy native host binary failed: {e}");
                "无法创建原生通信宿主程序，请检查磁盘空间和目录权限后重试。".to_owned()
            })?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&host_exe, std::fs::Permissions::from_mode(0o755));
        }
    }
    Ok(host_exe)
}

/// The image this process runs from; its digest is computed at most once.
#[cfg(any(windows, unix))]
fn running_image() -> &'static peer::ReferenceImage {
    static IMAGE: std::sync::OnceLock<peer::ReferenceImage> = std::sync::OnceLock::new();
    IMAGE.get_or_init(peer::ReferenceImage::current_exe)
}

/// Check at line 1 of `main()` whether this process was invoked by Browser Native Messaging
/// (either via `--native-messaging` flag OR via the `bytewarden-native-host` binary name).
/// Runs with zero GPUI/DirectX/Vulkan/core initialization (< 2 MB private working set).
pub fn maybe_run_native_messaging_cli() -> bool {
    let explicit_flag = std::env::args_os().any(|arg| arg == "--native-messaging");
    let by_exe_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .is_some_and(|stem| stem.eq_ignore_ascii_case("bytewarden-native-host"));
    if !explicit_flag && !by_exe_name {
        return false;
    }
    #[cfg(any(windows, unix))]
    {
        let _ = ipc_pipe::run_stdio_relay(&default_pipe_name());
    }
    true
}
