//! Firefox WebExtension <-> Bytewarden Desktop Native Messaging bridge.
//!
//! Architecture (zero duplicate vault core in browser, < 2 MB relay footprint):
//! 1. Firefox spawns `Bytewarden-GPUI-Preview.exe --native-messaging` via standard
//!    WebExtension Native Messaging (`com.bytewarden.desktop`).
//! 2. `maybe_run_native_messaging_cli()` runs at line 1 of `main()` before GPUI,
//!    DirectX, or `bytewarden-core` initialize, forwarding 4-byte LE length-prefixed
//!    JSON frames over a session-scoped Win32 Named Pipe (`\\.\pipe\LOCAL\Bytewarden.BrowserBridge.<tag>`).
//! 3. Inside Bytewarden Desktop, `BrowserBridgeState` listens on the Named Pipe on a
//!    single OS thread (0 polling, 0 idle CPU), verifies client session ownership,
//!    broadcasts real-time `state_changed` events whenever Desktop locks/unlocks/syncs,
//!    and gates credential autofill/copy behind Windows Hello or an in-app approval modal
//!    when configured or when an item requires master-password reprompt.

use std::{
    io::{self, Read, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytewarden_core::desktop::{self, Draft, DraftUri, Item, Request, Session, Totp};
use futures::{
    StreamExt,
    channel::{mpsc, oneshot},
};
use gpui::{Context, Div, Entity, FontWeight, Task, Window, div, prelude::*, px};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::{VaultPreview, input::Input, theme, ui};

use self::peer::{PeerVerdict, inspect_process, judge_client, judge_server};

mod extension;
mod peer;

pub const NATIVE_HOST_NAME: &str = "com.bytewarden.desktop";
pub const FIREFOX_EXTENSION_ID: &str = "bytewarden@zht0711.github.io";
pub const DEFAULT_CHROMIUM_EXTENSION_ID: &str = "ngeifpkgffpohaikdeghckojcppkblmn";
pub const DEFAULT_CHROMIUM_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyoXYnBob2p8rYPolUEA/8sguodlSKPUqvqC4qgKEm7fY2XCpbFenbL7qlpzFFrN3Bt6pkwP4FiULgf8IJ5r+RHz6PSab9XVAVORUoM93LWRkV/l06fSkwsHBlbUj4bNeNTKHrTMCWplltmlRooFAYI+/8OiW2I70yKV1HyMue6q48YEhxQXDJiDU/jK4EncTV/syXKehrohQ8+wKy7DesD8P4kZj4COBoKybdR96A5tsfuAMqCdracXV0qTg8smHbe+h+wH2GYDlMCaEUKAy7hE6whRLxhbtBC6HI4Indv38Z+XDRmHUxO10qOfKZZqJH5ovQJHKlXcx5quqFqsqTQIDAQAB";
const MAX_FRAME_BYTES: usize = 256 * 1024;
/// Each connected relay owns a reader thread. One browser profile connects
/// once, so this is far above any legitimate count.
const MAX_BRIDGE_CLIENTS: usize = 16;

#[cfg(unix)]
use unix_pipe as ipc_pipe;
#[cfg(windows)]
use win_pipe as ipc_pipe;
#[cfg(windows)]
pub(crate) use win_pipe::ssh_pipe;

pub fn read_native_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid native messaging frame length",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn write_native_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid native messaging frame length",
        ));
    }
    let len = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(payload)?;
    writer.flush()
}

pub fn pipe_name_for_scope(scope_tag: &str) -> String {
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\LOCAL\Bytewarden.BrowserBridge.{scope_tag}")
    }
    #[cfg(unix)]
    {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| {
                let uid = unsafe { libc::geteuid() };
                std::env::temp_dir().join(format!("bytewarden-uid-{uid}"))
            });
        base.join("bytewarden")
            .join(format!("bridge-{scope_tag}.sock"))
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(not(any(windows, unix)))]
    {
        format!("bytewarden-bridge-{scope_tag}")
    }
}

fn default_pipe_name() -> String {
    pipe_name_for_scope(&crate::tray::current_scope_tag())
}

/// Extract normalized DNS host (lowercase, without port or trailing dot) from a URL or bare host.
pub fn extract_url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let s = scheme.to_ascii_lowercase();
        if !matches!(s.as_str(), "http" | "https") {
            return None;
        }
        rest
    } else if trimmed.contains(':') && !trimmed.starts_with('[') {
        // Reject non-web schemes like `about:debugging` or `moz-extension:...` unless `host:port`
        let (left, right) = trimmed.split_once(':')?;
        if right
            .split('/')
            .next()
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        {
            left
        } else {
            return None;
        }
    } else {
        trimmed
    };
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split_once(']')?.0
    } else {
        host_port.split(':').next()?
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

/// Compute the registrable domain using the SDK's embedded Mozilla PSL, including
/// private suffixes (github.io, appspot.com, ...). Never guess tenant boundaries.
pub fn registrable_domain(host: &str) -> &str {
    use public_suffix::EffectiveTLDProvider;

    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    if !host.is_ascii() {
        return "";
    }
    public_suffix::DEFAULT_PROVIDER
        .effective_tld_plus_one(host)
        .unwrap_or("")
}

/// Zero-allocation ASCII case-insensitive substring check, falling back to Unicode
/// lowercasing only when `haystack` contains non-ASCII characters (`needle_lower` is already lowercase).
#[inline]
fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let nb = needle_lower.as_bytes();
        return haystack
            .as_bytes()
            .windows(nb.len())
            .any(|win| win.eq_ignore_ascii_case(nb));
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Score how well a vault item's `website_host` matches the active browser tab host (`0` = no match).
pub fn domain_match_score(tab_host: &str, item_host: &str, favorite: bool) -> u32 {
    let Some(item_norm) = extract_url_host(item_host).or_else(|| {
        let h = item_host.trim().trim_end_matches('.').to_ascii_lowercase();
        (!h.is_empty()).then_some(h)
    }) else {
        return 0;
    };
    let fav_bonus = if favorite { 5 } else { 0 };
    if tab_host == item_norm {
        return 100 + fav_bonus;
    }
    let tab_base = registrable_domain(tab_host);
    let item_base = registrable_domain(&item_norm);
    if !tab_base.is_empty() && tab_base.contains('.') && tab_base == item_base {
        return 80 + fav_bonus;
    }
    0
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRequest {
    #[serde(default)]
    id: u64,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeItemSummary {
    pub id: String,
    pub name: String,
    pub username: String,
    pub host: Option<String>,
    pub favorite: bool,
    pub reprompt: bool,
}

impl BridgeItemSummary {
    fn from_item(item: &Item) -> Self {
        Self {
            id: item.id.clone(),
            name: item.name.clone(),
            username: item.subtitle.clone(),
            host: item.website_host.clone(),
            favorite: item.favorite,
            reprompt: item.reprompt,
        }
    }
}

struct SecretPayload {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    totp: Option<Zeroizing<String>>,
    totp_remaining: Option<i64>,
    profile_fields: Option<serde_json::Map<String, Value>>,
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        // Card/identity values must also be wiped when an authorization expires.
        if let Some(fields) = self.profile_fields.as_mut() {
            for value in fields.values_mut() {
                if let Value::String(text) = value {
                    text.zeroize();
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BrowserAccessScope {
    account_id: String,
    generation: u64,
    bridge_generation: u64,
    overview_generation: u64,
}

pub struct PendingBrowserApproval {
    scope: BrowserAccessScope,
    pub item_id: String,
    pub item_name: String,
    pub username: String,
    /// Scheme, host and port of the page that asked, taken from its address.
    pub origin: String,
    /// Image name of the browser verified to have started the requesting relay.
    pub browser: String,
    pub action_label: &'static str,
    pub needs_password: bool,
    pub password_input: Entity<Input>,
    pub error: Option<String>,
    pub busy: bool,
    reply: Option<oneshot::Sender<Result<SecretPayload, String>>>,
    /// Set when the request would change the vault rather than read it.
    write: Option<Box<BrowserWrite>>,
}

/// A vault change asked for by the extension. It is carried out only after the
/// user allows it in the approval dialog.
struct BrowserWrite {
    request: BrowserWriteRequest,
    reply: Option<oneshot::Sender<Result<String, (String, String)>>>,
}

#[derive(Clone)]
enum BrowserWriteRequest {
    Create {
        name: String,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        uri: String,
        totp: Zeroizing<String>,
    },
    UpdatePassword {
        item_id: String,
        password: Zeroizing<String>,
    },
}

impl BrowserWriteRequest {
    /// Reads a write request and the address of the page it was made from.
    /// `Err` carries the message for an incomplete request.
    fn parse(kind: &str, payload: &Value) -> Result<(Self, String), &'static str> {
        let field = |key: &str| payload.get(key).and_then(Value::as_str).unwrap_or_default();
        if kind == "create_login" {
            let mut name = field("name").trim().to_owned();
            let uri = field("uri").trim().to_owned();
            if name.is_empty() {
                name = extract_url_host(&uri).unwrap_or_else(|| "新建登录项".into());
            }
            return Ok((
                Self::Create {
                    name,
                    username: Zeroizing::new(field("username").trim().to_owned()),
                    password: Zeroizing::new(field("password").to_owned()),
                    uri: uri.clone(),
                    totp: Zeroizing::new(field("totp").trim().to_owned()),
                },
                uri,
            ));
        }
        let item_id = field("id").trim().to_owned();
        let password = Zeroizing::new(field("password").to_owned());
        let page_url = field("tabUrl").trim().to_owned();
        if item_id.is_empty() || password.is_empty() {
            return Err("缺少保存参数");
        }
        if extract_url_host(&page_url).is_none() {
            return Err("扩展版本过旧，无法确认请求来自哪个网站；请更新扩展后重试");
        }
        Ok((Self::UpdatePassword { item_id, password }, page_url))
    }

    fn perform(
        &self,
        request: Request,
        revision: Option<&str>,
    ) -> Result<desktop::Mutation, (String, String)> {
        let failure = |error: bytewarden_core::desktop::Error| {
            (error.code().to_owned(), crate::client::status_text(&error))
        };
        match self {
            Self::Create {
                name,
                username,
                password,
                uri,
                totp,
            } => {
                let mut draft = Draft::default();
                draft.item_type = 1;
                draft.name = name.clone();
                if !username.is_empty() {
                    draft
                        .values
                        .insert("username".into(), username.as_str().to_owned());
                }
                if !password.is_empty() {
                    draft
                        .values
                        .insert("password".into(), password.as_str().to_owned());
                }
                if !totp.is_empty() {
                    draft.values.insert("totp".into(), totp.as_str().to_owned());
                }
                if !uri.is_empty() {
                    draft.uris.push(DraftUri {
                        uri: Some(uri.clone()),
                        r#match: None,
                    });
                }
                request.save_item(&draft, "").map_err(failure)
            }
            Self::UpdatePassword { item_id, password } => {
                let mut draft = request.editor(item_id, "").map_err(failure)?;
                check_approved_revision(revision, draft.revision_date.as_deref())?;
                if !draft.can_edit || draft.is_deleted {
                    return Err(("validation".into(), "该条目只读或位于回收站中".into()));
                }
                draft
                    .values
                    .insert("password".into(), password.as_str().to_owned());
                request.save_item(&draft, "").map_err(failure)
            }
        }
    }
}

fn check_approved_revision(
    approved: Option<&str>,
    current: Option<&str>,
) -> Result<(), (String, String)> {
    if approved.is_none_or(str::is_empty) || approved != current {
        return Err((
            "conflict".into(),
            format!(
                "登录项版本已变化，已停止更新。确认时 {}，当前 {}。请同步核对。",
                approved.unwrap_or("未知"),
                current.unwrap_or("未知")
            ),
        ));
    }
    Ok(())
}

use bytewarden_core::desktop::BrowserSite as SiteVerdict;

/// Scheme, host and port of a web address, which is what a person compares
/// when asked to trust a page. The host is validated and shown in lowercase,
/// without anything a look-alike address could hide behind. Anything that is
/// not a web address yields `None`.
fn web_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let host = extract_url_host(trimmed)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let port = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split_once(']')?.1.strip_prefix(':')
    } else {
        host_port.rsplit_once(':').map(|(_, port)| port)
    }
    .filter(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()));
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Some(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// Caps how often the desktop compares a submitted password with the stored
/// one for one site. Scripted submissions must not turn the save prompt into
/// a way to test guesses.
#[derive(Default)]
struct SaveCheckLimiter {
    windows: std::collections::HashMap<String, (std::time::Instant, u32)>,
}

const SAVE_CHECK_LIMIT: u32 = 6;
const SAVE_CHECK_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

impl SaveCheckLimiter {
    fn allow(&mut self, host: &str, now: std::time::Instant) -> bool {
        if self.windows.len() > 64 {
            self.windows
                .retain(|_, (start, _)| now.saturating_duration_since(*start) <= SAVE_CHECK_WINDOW);
        }
        let (start, count) = self.windows.entry(host.to_owned()).or_insert((now, 0));
        if now.saturating_duration_since(*start) > SAVE_CHECK_WINDOW {
            *start = now;
            *count = 0;
        }
        if *count >= SAVE_CHECK_LIMIT {
            return false;
        }
        *count += 1;
        true
    }
}

struct HelloFill {
    scope: BrowserAccessScope,
    browser: String,
    page: String,
    ticket: uuid::Uuid,
    item_id: String,
    start: std::time::Instant,
}

impl HelloFill {
    fn permits(
        &self,
        scope: &BrowserAccessScope,
        browser: &str,
        page: &str,
        ticket: &str,
        item: &Item,
    ) -> bool {
        &self.scope == scope
            && self.browser == browser
            && self.page == page
            && self.start.elapsed() < std::time::Duration::from_secs(30)
            && self.item_id == item.id
            && !item.reprompt
            && !item.deleted
            && !item.restricted
            && uuid::Uuid::parse_str(ticket).ok() == Some(self.ticket)
    }
}

fn single_login<'a>(items: &'a [Item], page: &str) -> Option<&'a Item> {
    let host = secure_page_host(page)?;
    let mut candidates = items.iter().filter(|item| {
        item.item_type == 1
            && !item.deleted
            && !item.restricted
            && !item.archived
            && item.website_host.as_deref() == Some(host.as_str())
    });
    let item = candidates.next()?;
    (!item.reprompt && candidates.next().is_none()).then_some(item)
}

fn secure_page_host(page: &str) -> Option<String> {
    let (scheme, rest) = page.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") || rest.split(['/', '?', '#']).next()?.contains('@') {
        return None;
    }
    extract_url_host(page)
}

pub struct BrowserBridgeState {
    hello_fill: Option<HelloFill>,
    pub host_registered: bool,
    pub connected_clients: usize,
    access_generation: u64,
    pub pending_approval: Option<PendingBrowserApproval>,
    save_checks: SaveCheckLimiter,
    #[cfg(any(windows, unix))]
    server: Option<ipc_pipe::BridgeServer>,
    task: Option<Task<()>>,
}

impl Default for BrowserBridgeState {
    fn default() -> Self {
        Self {
            hello_fill: None,
            host_registered: is_firefox_host_registered(),
            connected_clients: 0,
            access_generation: 0,
            pending_approval: None,
            save_checks: SaveCheckLimiter::default(),
            #[cfg(any(windows, unix))]
            server: None,
            task: None,
        }
    }
}

impl BrowserBridgeState {
    pub fn has_modal(&self) -> bool {
        self.pending_approval.is_some()
    }
}

fn user_home_dir() -> Option<PathBuf> {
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
    let dir = extension::restage().map_err(|e| format!("无法释放浏览器扩展文件：{e}"))?;
    open_directory_in_file_manager(&dir);
    Ok(())
}

pub fn open_directory_in_file_manager(dir: &std::path::Path) {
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

pub fn build_firefox_host_manifest(host_exe: &std::path::Path) -> Value {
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
pub fn build_chromium_host_manifest(host_exe: &std::path::Path) -> Value {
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
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    let ff_manifest_path =
        native_manifest_path().ok_or_else(|| "无法读取 USERPROFILE 目录".to_owned())?;
    let cr_manifest_path =
        chromium_native_manifest_path().ok_or_else(|| "无法读取 USERPROFILE 目录".to_owned())?;
    if let Some(parent) = ff_manifest_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("无法创建清单目录：{e}"))?;
    }
    let host_exe = create_or_update_native_host_binary(&exe, ff_manifest_path.parent().unwrap())?;
    // Best effort as before; the Settings page reports a failed release.
    let _ = extension::restage();

    let ff_manifest = build_firefox_host_manifest(&host_exe);
    let ff_bytes = serde_json::to_vec_pretty(&ff_manifest).map_err(|e| e.to_string())?;
    std::fs::write(&ff_manifest_path, ff_bytes)
        .map_err(|e| format!("写入 Firefox 原生通信清单失败：{e}"))?;

    let cr_manifest = build_chromium_host_manifest(&host_exe);
    let cr_bytes = serde_json::to_vec_pretty(&cr_manifest).map_err(|e| e.to_string())?;
    std::fs::write(&cr_manifest_path, cr_bytes)
        .map_err(|e| format!("写入 Chromium 原生通信清单失败：{e}"))?;

    win_pipe::write_firefox_registry_key(&ff_manifest_path)?;
    win_pipe::write_chromium_registry_keys(&cr_manifest_path)?;
    Ok(ff_manifest_path)
}

#[cfg(unix)]
pub fn register_firefox_native_host() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    let home = user_home_dir().ok_or_else(|| "无法读取 HOME 目录".to_owned())?;
    let shim_dir = home.join(".bytewarden").join("native-messaging");
    std::fs::create_dir_all(&shim_dir).map_err(|e| format!("无法创建宿主目录：{e}"))?;
    let host_exe = create_or_update_native_host_binary(&exe, &shim_dir)?;
    // Best effort as before; the Settings page reports a failed release.
    let _ = extension::restage();

    let ff_bytes = serde_json::to_vec_pretty(&build_firefox_host_manifest(&host_exe))
        .map_err(|e| e.to_string())?;
    let cr_bytes = serde_json::to_vec_pretty(&build_chromium_host_manifest(&host_exe))
        .map_err(|e| e.to_string())?;

    let primary_ff = home
        .join(".mozilla")
        .join("native-messaging-hosts")
        .join(format!("{NATIVE_HOST_NAME}.json"));
    if let Some(p) = primary_ff.parent() {
        std::fs::create_dir_all(p).map_err(|e| format!("创建 Mozilla 清单目录失败：{e}"))?;
    }
    std::fs::write(&primary_ff, &ff_bytes).map_err(|e| format!("写入 Firefox 清单失败：{e}"))?;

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
    current_exe: &std::path::Path,
    target_dir: &std::path::Path,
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
            std::fs::copy(current_exe, &host_exe)
                .map_err(|e| format!("创建原生通信宿主程序失败：{e}"))?;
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

enum InboundBridgeEvent {
    ClientCount(usize),
    Request {
        request: WireRequest,
        responder: oneshot::Sender<Vec<u8>>,
        /// Image name of the browser verified to have started the client.
        browser: String,
    },
}

/// Decides whether the process at the other end of a connection may use the
/// bridge. Production uses `desktop_peer_verifier`; tests inject their own.
type PeerVerifier = Arc<dyn Fn(u32) -> PeerVerdict + Send + Sync>;

/// A client has to be this executable and have been started by a known browser.
fn desktop_peer_verifier() -> PeerVerifier {
    let reference = peer::ReferenceImage::current_exe();
    Arc::new(move |pid| match peer::inspect_process(pid, &reference) {
        Ok(facts) => judge_client(&facts),
        Err(reason) => PeerVerdict::Untrusted(reason),
    })
}

fn peer_browser(verdict: PeerVerdict) -> Result<String, &'static str> {
    match verdict {
        PeerVerdict::Trusted { browser } => Ok(browser),
        PeerVerdict::Untrusted(reason) => Err(reason),
    }
}

/// The pipe or socket may have been created first by another program. Nothing
/// is forwarded until its owner runs this same executable.
fn server_is_our_image(pid: u32, reference: &peer::ReferenceImage) -> bool {
    inspect_process(pid, reference)
        .is_ok_and(|facts| matches!(judge_server(&facts), PeerVerdict::Trusted { .. }))
}

impl VaultPreview {
    fn browser_access_scope(&self) -> Option<BrowserAccessScope> {
        if !self.settings.browser_integration
            || self.closing
            || self.lock_queued
            || !self.client.ready()
            || self.client.session_transition_pending
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
        {
            return None;
        }
        Some(BrowserAccessScope {
            account_id: self.client.active()?.id.clone(),
            generation: self.client.generation,
            bridge_generation: self.browser_bridge.access_generation,
            overview_generation: self.client.overview_generation,
        })
    }

    pub(crate) fn sync_browser_bridge_service(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.browser_bridge.host_registered = is_firefox_host_registered();
        if !self.settings.browser_integration || self.closing {
            self.stop_browser_bridge(cx);
            return;
        }
        #[cfg(any(windows, unix))]
        if self.browser_bridge.server.is_some() {
            self.broadcast_browser_state();
            return;
        }
        #[cfg(any(windows, unix))]
        {
            // Keep `bytewarden-native-host` in sync silently if already registered.
            if self.browser_bridge.host_registered {
                let _ = register_firefox_native_host();
            }
            let (tx, mut rx) = mpsc::unbounded::<InboundBridgeEvent>();
            match ipc_pipe::BridgeServer::start(&default_pipe_name(), tx) {
                Ok(server) => {
                    self.browser_bridge.server = Some(server);
                    self.browser_bridge.task = Some(cx.spawn_in(window, async move |weak, app| {
                        while let Some(event) = rx.next().await {
                            match event {
                                InboundBridgeEvent::ClientCount(count) => {
                                    let _ = weak.update(app, |this, cx| {
                                        if this.browser_bridge.connected_clients != count {
                                            this.browser_bridge.connected_clients = count;
                                            cx.notify();
                                        }
                                    });
                                }
                                InboundBridgeEvent::Request {
                                    request,
                                    responder,
                                    browser,
                                } => {
                                    Self::dispatch_browser_request(
                                        &weak, app, request, responder, &browser,
                                    )
                                    .await;
                                }
                            }
                        }
                    }));
                    self.broadcast_browser_state();
                }
                Err(err) => {
                    self.client.notice = format!("浏览器桥接服务启动失败：{err}");
                }
            }
        }
    }

    pub(crate) fn invalidate_browser_access(&mut self, cx: &mut Context<Self>) {
        self.browser_bridge.hello_fill = None;
        self.browser_bridge.access_generation =
            self.browser_bridge.access_generation.wrapping_add(1);
        self.cancel_browser_approval(cx);
    }

    pub(crate) fn stop_browser_bridge(&mut self, cx: &mut Context<Self>) {
        self.invalidate_browser_access(cx);
        self.browser_bridge.task = None;
        self.browser_bridge.connected_clients = 0;
        #[cfg(any(windows, unix))]
        {
            if let Some(server) = self.browser_bridge.server.take() {
                let locked = Self::serialize_event(
                    "state_changed",
                    json!({
                        "desktopRunning": !self.closing,
                        "enabled": self.settings.browser_integration,
                        "session": "locked",
                        "accountEmail": Value::Null,
                        "helloEnabled": false,
                        "biometricGate": self.settings.browser_biometric_gate,
                        "itemCount": 0,
                    }),
                );
                server.broadcast(&locked);
                server.stop();
            }
        }
    }

    pub(crate) fn broadcast_browser_state(&self) {
        #[cfg(any(windows, unix))]
        if let Some(server) = &self.browser_bridge.server {
            if server.client_count() == 0 {
                return;
            }
            let payload = self.current_browser_status_json();
            let frame = Self::serialize_event("state_changed", payload);
            server.broadcast(&frame);
        }
    }

    /// Connections refused for not being this app's native-host relay started by
    /// a known browser: how many, and an explanation of the most recent one.
    #[cfg(any(windows, unix))]
    pub(crate) fn rejected_bridge_peers(&self) -> Option<(usize, &'static str)> {
        self.browser_bridge
            .server
            .as_ref()
            .and_then(ipc_pipe::BridgeServer::rejection_summary)
            .map(|(count, reason)| (count, peer::rejection_text(reason)))
    }

    fn current_browser_status_json(&self) -> Value {
        let session = match self.client.state() {
            Session::Unlocked if self.client.overview.is_some() => "unlocked",
            Session::Unlocked => "unlocked",
            Session::Locked => "locked",
            Session::SignedOut => "signedOut",
        };
        let active = self.client.active();
        let email = active.map(|a| a.email.clone());
        let hello_enabled = active.is_some_and(|a| a.hello_enabled);
        let pin_enabled = active.is_some_and(|a| a.pin_enabled);
        let item_count = self.client.overview.as_ref().map_or(0, |ov| {
            ov.items
                .iter()
                .filter(|i| !i.deleted && i.item_type == 1)
                .count()
        });
        json!({
            "desktopRunning": true,
            "enabled": self.settings.browser_integration,
            "session": session,
            "accountEmail": email,
            "accountId": active.map(|account| account.id.as_str()),
            "helloEnabled": hello_enabled,
            "pinEnabled": pin_enabled,
            "biometricGate": self.settings.browser_biometric_gate,
            "itemCount": item_count,
        })
    }

    fn serialize_ok(id: u64, data: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": id,
            "ok": true,
            "data": data,
        }))
        .unwrap_or_default()
    }

    fn serialize_err(id: u64, code: &str, message: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": id,
            "ok": false,
            "error": code,
            "message": message,
        }))
        .unwrap_or_default()
    }

    fn serialize_event(event: &str, data: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "event",
            "event": event,
            "data": data,
        }))
        .unwrap_or_default()
    }

    async fn dispatch_browser_request(
        weak: &gpui::WeakEntity<Self>,
        app: &mut gpui::AsyncWindowContext,
        req: WireRequest,
        responder: oneshot::Sender<Vec<u8>>,
        browser: &str,
    ) {
        let id = req.id;
        match req.kind.as_str() {
            "ping" | "get_status" => {
                let reply = weak
                    .update(app, |this, _| {
                        Self::serialize_ok(id, this.current_browser_status_json())
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "copy_clipboard" => {
                let text = Zeroizing::new(
                    req.payload
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                );
                let reply = weak
                    .update(app, |this, cx| {
                        if !this.settings.browser_integration {
                            return Self::serialize_err(id, "disabled", "浏览器联动已关闭");
                        }
                        if text.is_empty() {
                            return Self::serialize_err(id, "validation", "复制内容为空");
                        }
                        if !this.clipboard.copy_in(&text, cx) {
                            return Self::serialize_err(
                                id,
                                "clipboardUnavailable",
                                "桌面端安全剪贴板暂不可用",
                            );
                        }
                        let delay = this.settings.clipboard_seconds;
                        this.schedule_clipboard_clear(Duration::from_secs(delay), cx);
                        Self::serialize_ok(id, json!({ "copied": true, "ttlSeconds": delay }))
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "focus_desktop" => {
                let reply = weak
                    .update_in(app, |this, window, cx| {
                        crate::tray::restore_window_to_front(window);
                        window.activate_window();
                        match this.client.state() {
                            Session::Locked => this.open_unlock(window, cx),
                            Session::SignedOut => this.begin_sign_in(window, cx),
                            Session::Unlocked => cx.notify(),
                        }
                        Self::serialize_ok(id, this.current_browser_status_json())
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "lock_vault" => {
                let reply = weak
                    .update(app, |this, cx| {
                        this.request_lock(cx);
                        Self::serialize_ok(id, json!({ "locked": true }))
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "sync_vault" => {
                let reply = weak
                    .update(app, |this, cx| {
                        if this.client.state() != Session::Unlocked {
                            return Self::serialize_err(id, "locked", "请先解锁桌面端保险库");
                        }
                        this.request_sync(cx);
                        Self::serialize_ok(id, json!({ "syncing": true }))
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "unlock_hello" | "unlock_pin" => {
                let response = weak.update_in(app, |this, window, cx| {
                    this.start_browser_unlock(&req, browser, window, cx)
                });
                let reply = match response {
                    Ok(Ok(rx)) => rx
                        .await
                        .unwrap_or_else(|_| Self::serialize_err(id, "cancelled", "解锁已取消")),
                    Ok(Err((code, message))) => Self::serialize_err(id, code, message),
                    Err(_) => Self::serialize_err(id, "closed", "桌面端已关闭"),
                };
                let _ = responder.send(reply);
            }
            "query_logins" => {
                let url = req
                    .payload
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let query = req
                    .payload
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_lowercase();
                let limit = req
                    .payload
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map_or(30usize, |n| (n as usize).clamp(1, 100));

                let reply = weak
                    .update(app, |this, _| {
                        if !this.settings.browser_integration {
                            return Self::serialize_err(id, "disabled", "浏览器联动已关闭");
                        }
                        if this.client.state() != Session::Unlocked {
                            return Self::serialize_err(id, "locked", "保险库已锁定");
                        }
                        let Some(overview) = &this.client.overview else {
                            return Self::serialize_ok(
                                id,
                                json!({ "tabMatches": [], "results": [] }),
                            );
                        };
                        let tab_host = secure_page_host(&url);
                        let mut tab_matches: Vec<(u32, BridgeItemSummary)> = Vec::new();
                        let mut results: Vec<BridgeItemSummary> = Vec::new();

                        for item in &overview.items {
                            if item.deleted || item.restricted || item.item_type != 1 {
                                continue;
                            }
                            if let Some(th) = tab_host.as_deref()
                                && !item.archived
                                && let Some(ih) = item.website_host.as_deref()
                                && ih == th
                            {
                                let score = domain_match_score(th, ih, item.favorite);
                                if score > 0 {
                                    tab_matches.push((score, BridgeItemSummary::from_item(item)));
                                }
                            }
                            if !query.is_empty() && results.len() < limit {
                                let matched = contains_ignore_case(&item.name, &query)
                                    || contains_ignore_case(&item.subtitle, &query)
                                    || item
                                        .website_host
                                        .as_deref()
                                        .is_some_and(|h| contains_ignore_case(h, &query));
                                if matched {
                                    results.push(BridgeItemSummary::from_item(item));
                                }
                            } else if query.is_empty() && url.is_empty() && results.len() < limit {
                                results.push(BridgeItemSummary::from_item(item));
                            }
                        }
                        tab_matches.sort_by(|a, b| {
                            b.0.cmp(&a.0)
                                .then_with(|| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()))
                        });
                        let tab_matches: Vec<BridgeItemSummary> = tab_matches
                            .into_iter()
                            .take(limit)
                            .map(|(_, item)| item)
                            .collect();
                        Self::serialize_ok(
                            id,
                            json!({
                                "tabMatches": tab_matches,
                                "results": results,
                            }),
                        )
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "get_credentials" => {
                Self::handle_get_credentials(weak, app, id, &req.payload, responder, browser).await;
            }
            "generate_password" => {
                let is_phrase = req
                    .payload
                    .get("passphrase")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let Ok((bg, scope)) = weak.update(app, |this, cx| {
                    (
                        cx.background_executor().clone(),
                        this.browser_access_scope(),
                    )
                }) else {
                    let _ = responder.send(Self::serialize_err(id, "closed", "桌面端已关闭"));
                    return;
                };
                let generated = if is_phrase {
                    let words = req
                        .payload
                        .get("words")
                        .and_then(Value::as_u64)
                        .unwrap_or(4)
                        .clamp(3, 20) as u32;
                    let sep = req
                        .payload
                        .get("separator")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_owned();
                    let cap = req
                        .payload
                        .get("capitalize")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let num = req
                        .payload
                        .get("includeNumber")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    bg.spawn(async move { desktop::passphrase(words, &sep, cap, num) })
                        .await
                } else {
                    let length = req
                        .payload
                        .get("length")
                        .and_then(Value::as_u64)
                        .unwrap_or(20)
                        .clamp(8, 128) as u32;
                    let upper = req
                        .payload
                        .get("uppercase")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let lower = req
                        .payload
                        .get("lowercase")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let digits = req
                        .payload
                        .get("numbers")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let symbols = req
                        .payload
                        .get("symbols")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let mut opts = 0u32;
                    if lower {
                        opts |= 1;
                    }
                    if upper {
                        opts |= 2;
                    }
                    if digits {
                        opts |= 4;
                    }
                    if symbols {
                        opts |= 8;
                    }
                    if opts == 0 {
                        opts = 1 | 2 | 4;
                    }
                    bg.spawn(async move {
                        desktop::password(length, opts, u32::from(digits), u32::from(symbols))
                    })
                    .await
                };
                match generated {
                    Ok(val) => {
                        if let Some(scope) = scope {
                            let current = weak
                                .update(app, |this, cx| {
                                    if this.browser_access_scope().as_ref() != Some(&scope) {
                                        return false;
                                    }
                                    this.remember_generated(
                                        &val,
                                        if is_phrase {
                                            "浏览器短语"
                                        } else {
                                            "浏览器密码"
                                        },
                                        cx,
                                    );
                                    true
                                })
                                .unwrap_or(false);
                            if !current {
                                let _ = responder.send(Self::serialize_err(
                                    id,
                                    "cancelled",
                                    "保险库状态已变更",
                                ));
                                return;
                            }
                        }
                        let out = Self::serialize_ok(id, json!({ "value": val.as_str() }));
                        let _ = responder.send(out);
                    }
                    Err(err) => {
                        let msg = crate::client::status_text(&err);
                        let _ = responder.send(Self::serialize_err(id, err.code(), &msg));
                    }
                }
            }
            "create_login" => {
                Self::handle_browser_write(
                    weak,
                    app,
                    id,
                    browser,
                    BrowserWriteRequest::parse("create_login", &req.payload),
                    responder,
                )
                .await;
            }
            "update_login_password" => {
                Self::handle_browser_write(
                    weak,
                    app,
                    id,
                    browser,
                    BrowserWriteRequest::parse("update_login_password", &req.payload),
                    responder,
                )
                .await;
            }
            "check_save_candidate" => {
                let url = req
                    .payload
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let username = req
                    .payload
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                let submitted_pw = Zeroizing::new(
                    req.payload
                        .get("password")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                );
                enum CandidatePlan {
                    Skip,
                    PromptCreate(String),
                    CheckUpdate {
                        item_id: String,
                        item_name: String,
                        bg: gpui::BackgroundExecutor,
                    },
                }
                let plan = weak
                    .update(app, |this, cx| {
                        if !this.settings.browser_integration
                            || this.client.state() != Session::Unlocked
                        {
                            return CandidatePlan::Skip;
                        }
                        let Some(overview) = &this.client.overview else {
                            return CandidatePlan::Skip;
                        };
                        if overview.read_only || this.client.write_guard {
                            return CandidatePlan::Skip;
                        }
                        let Some(tab_host) = secure_page_host(&url) else {
                            return CandidatePlan::Skip;
                        };
                        let existing = overview.items.iter().find(|item| {
                            !item.deleted
                                && !item.restricted
                                && item.item_type == 1
                                && item
                                    .website_host
                                    .as_deref()
                                    .is_some_and(|ih| ih == tab_host)
                                && (username.is_empty()
                                    || item.subtitle.trim().eq_ignore_ascii_case(&username))
                        });
                        // Each comparison of a submitted password with the stored
                        // one is a chance to test a guess, so they are rationed per site.
                        match existing {
                            None => CandidatePlan::PromptCreate(tab_host),
                            Some(item)
                                if !item.reprompt
                                    && !submitted_pw.is_empty()
                                    && this
                                        .browser_bridge
                                        .save_checks
                                        .allow(&tab_host, std::time::Instant::now()) =>
                            {
                                CandidatePlan::CheckUpdate {
                                    item_id: item.id.clone(),
                                    item_name: item.name.clone(),
                                    bg: cx.background_executor().clone(),
                                }
                            }
                            Some(_) => CandidatePlan::Skip,
                        }
                    })
                    .ok();

                let reply = match plan {
                    None => Self::serialize_err(id, "closed", "桌面端已关闭"),
                    Some(CandidatePlan::Skip) => {
                        Self::serialize_ok(id, json!({ "shouldPrompt": false }))
                    }
                    Some(CandidatePlan::PromptCreate(host)) => Self::serialize_ok(
                        id,
                        json!({
                            "shouldPrompt": true,
                            "mode": "create",
                            "suggestedName": host,
                        }),
                    ),
                    Some(CandidatePlan::CheckUpdate {
                        item_id,
                        item_name,
                        bg,
                    }) => {
                        let cid = item_id.clone();
                        let differs = bg
                            .spawn(async move {
                                if !matches!(
                                    Request::begin().browser_site(&cid, &url),
                                    Ok(SiteVerdict::Belongs)
                                ) {
                                    return false;
                                }
                                let Ok(detail) = Request::begin().detail(&cid, "") else {
                                    return false;
                                };
                                let changed = detail
                                    .login_password()
                                    .is_some_and(|stored| stored != submitted_pw.as_str());
                                detail.revoke();
                                changed
                            })
                            .await;
                        if differs {
                            Self::serialize_ok(
                                id,
                                json!({
                                    "shouldPrompt": true,
                                    "mode": "update",
                                    "existingId": item_id,
                                    "suggestedName": item_name,
                                }),
                            )
                        } else {
                            Self::serialize_ok(id, json!({ "shouldPrompt": false }))
                        }
                    }
                };
                let _ = responder.send(reply);
            }
            "query_autofill_profiles" => {
                let reply = weak
                    .update(app, |this, _| {
                        if !this.settings.browser_integration {
                            return Self::serialize_err(id, "disabled", "浏览器联动已关闭");
                        }
                        if this.client.state() != Session::Unlocked {
                            return Self::serialize_err(id, "locked", "保险库已锁定");
                        }
                        let Some(overview) = &this.client.overview else {
                            return Self::serialize_ok(
                                id,
                                json!({ "cards": [], "identities": [] }),
                            );
                        };
                        let mut cards = Vec::new();
                        let mut identities = Vec::new();
                        for item in &overview.items {
                            if item.deleted || item.restricted {
                                continue;
                            }
                            if item.item_type == 3 {
                                cards.push(json!({
                                    "id": item.id,
                                    "name": item.name,
                                    "subtitle": item.subtitle,
                                    "reprompt": item.reprompt,
                                }));
                            } else if item.item_type == 4 {
                                identities.push(json!({
                                    "id": item.id,
                                    "name": item.name,
                                    "subtitle": item.subtitle,
                                    "reprompt": item.reprompt,
                                }));
                            }
                        }
                        Self::serialize_ok(
                            id,
                            json!({
                                "cards": cards,
                                "identities": identities,
                            }),
                        )
                    })
                    .unwrap_or_else(|_| Self::serialize_err(id, "closed", "桌面端已关闭"));
                let _ = responder.send(reply);
            }
            "get_autofill_profile" => {
                Self::handle_get_autofill_profile(weak, app, id, &req.payload, responder, browser)
                    .await;
            }
            _ => {
                let _ = responder.send(Self::serialize_err(
                    id,
                    "unknownCommand",
                    "未知的浏览器联动指令",
                ));
            }
        }
    }

    async fn handle_get_credentials(
        weak: &gpui::WeakEntity<Self>,
        app: &mut gpui::AsyncWindowContext,
        req_id: u64,
        payload: &Value,
        responder: oneshot::Sender<Vec<u8>>,
        browser: &str,
    ) {
        let item_id = payload
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let tab_url = payload
            .get("tabUrl")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let action = payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("fill")
            .to_owned();
        if item_id.is_empty() {
            let _ = responder.send(Self::serialize_err(req_id, "validation", "缺少条目 ID"));
            return;
        }

        // The request is bound to the site it says it comes from, and the
        // item to every site saved in it.
        let Some(tab_host) = secure_page_host(&tab_url) else {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "originRequired",
                "无法确认请求来自哪个网站，已拒绝",
            ));
            return;
        };

        let Some(scope) = weak
            .update(app, |this, _| this.browser_access_scope())
            .ok()
            .flatten()
        else {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "sessionChanged",
                "请等待保险库就绪后重试",
            ));
            return;
        };

        let Some(bg) = weak
            .update(app, |_, cx| cx.background_executor().clone())
            .ok()
        else {
            let _ = responder.send(Self::serialize_err(req_id, "closed", "桌面端已关闭"));
            return;
        };
        let verdict = {
            let item_id = item_id.clone();
            let page = tab_url.clone();
            bg.spawn(async move { Request::begin().browser_site(&item_id, &page) })
                .await
        };
        let verdict = match verdict {
            Ok(site) => site,
            Err(error) => {
                let message = crate::client::status_text(&error);
                let _ = responder.send(Self::serialize_err(req_id, error.code(), &message));
                return;
            }
        };

        enum AuthPlan {
            Direct {
                bg: gpui::BackgroundExecutor,
            },
            HelloThenDirect {
                account_id: String,
                hwnd: usize,
                bg: gpui::BackgroundExecutor,
            },
            Modal(oneshot::Receiver<Result<SecretPayload, String>>),
        }

        let plan = weak
            .update_in(app, |this, window, cx| {
                if this.browser_access_scope().as_ref() != Some(&scope) {
                    return Err(("sessionChanged", "保险库状态已变化，请重试"));
                }
                if !this.settings.browser_integration {
                    return Err(("disabled", "浏览器联动已关闭"));
                }
                if this.client.state() != Session::Unlocked {
                    return Err(("locked", "请先解锁保险库"));
                }
                let Some(overview) = &this.client.overview else {
                    return Err(("notSynced", "保险库尚未加载"));
                };
                let Some(item) = overview
                    .items
                    .iter()
                    .find(|i| i.id == item_id && !i.deleted && !i.restricted && i.item_type == 1)
                    .cloned()
                else {
                    return Err(("notFound", "找不到对应的登录条目"));
                };

                match verdict {
                    SiteVerdict::Foreign => {
                        return Err((
                            "siteMismatch",
                            "当前网址不符合条目的 HTTPS 来源或匹配规则，请核对已保存的网址",
                        ));
                    }
                    // Nothing ties the item to this site, so the user has to
                    // vouch for it in the dialog whatever the gate is set to.
                    SiteVerdict::NoSite => {}
                    SiteVerdict::Belongs => {
                        // Copying non-sensitive username never requires biometric/password reprompt.
                        if action == "copy_username" {
                            return Ok((
                                item,
                                AuthPlan::Direct {
                                    bg: cx.background_executor().clone(),
                                },
                            ));
                        }
                        let needs_reprompt = item.reprompt;
                        let combined = action == "fill"
                            && payload
                                .get("helloTicket")
                                .and_then(Value::as_str)
                                .is_some_and(|ticket| {
                                    this.browser_bridge.hello_fill.take().is_some_and(|grant| {
                                        grant.permits(&scope, browser, &tab_url, ticket, &item)
                                    })
                                });
                        if (!this.settings.browser_biometric_gate || combined) && !needs_reprompt {
                            return Ok((
                                item,
                                AuthPlan::Direct {
                                    bg: cx.background_executor().clone(),
                                },
                            ));
                        }

                        // If biometric gate is active (without master-password reprompt) and Windows Hello is enrolled,
                        // verify hardware TPM Windows Hello signature directly!
                        if !needs_reprompt
                            && let Some(acc) = this.client.active().filter(|a| a.hello_enabled)
                            && let Some(hwnd) = crate::tray::window_hwnd_usize(window)
                        {
                            crate::tray::restore_window_to_front(window);
                            return Ok((
                                item,
                                AuthPlan::HelloThenDirect {
                                    account_id: acc.id.clone(),
                                    hwnd,
                                    bg: cx.background_executor().clone(),
                                },
                            ));
                        }
                    }
                }

                // Otherwise present the in-app approval / master-password reprompt modal.
                crate::tray::restore_window_to_front(window);
                window.activate_window();
                let (tx, rx) = oneshot::channel();
                let password_input =
                    cx.new(|cx| Input::new("输入主密码以授权浏览器读取", true, cx));
                if item.reprompt {
                    password_input.read(cx).focus(window);
                }
                let origin = web_origin(&tab_url).unwrap_or_else(|| tab_host.clone());
                let action_label = match action.as_str() {
                    "copy_password" => "复制密码",
                    "copy_totp" => "复制动态验证码",
                    _ => "自动填充登录凭据",
                };
                this.cancel_browser_approval(cx);
                this.browser_bridge.pending_approval = Some(PendingBrowserApproval {
                    scope: scope.clone(),
                    item_id: item.id.clone(),
                    item_name: item.name.clone(),
                    username: item.subtitle.clone(),
                    origin,
                    browser: browser.to_owned(),
                    action_label,
                    needs_password: item.reprompt,
                    password_input,
                    error: None,
                    busy: false,
                    reply: Some(tx),
                    write: None,
                });
                cx.notify();
                Ok((item, AuthPlan::Modal(rx)))
            })
            .unwrap_or(Err(("closed", "桌面端已关闭")));

        let (item, plan) = match plan {
            Ok(v) => v,
            Err((code, msg)) => {
                let _ = responder.send(Self::serialize_err(req_id, code, msg));
                return;
            }
        };

        let secret_res: Result<SecretPayload, String> = match plan {
            AuthPlan::Direct { bg } => {
                if action == "copy_username" {
                    Ok(SecretPayload {
                        username: Zeroizing::new(item.subtitle.clone()),
                        password: Zeroizing::default(),
                        totp: None,
                        totp_remaining: None,
                        profile_fields: None,
                    })
                } else {
                    let id_clone = item.id.clone();
                    bg.spawn(async move { decrypt_secret_payload(&id_clone, "") })
                        .await
                }
            }
            AuthPlan::HelloThenDirect {
                account_id,
                hwnd,
                bg,
            } => {
                let id_clone = item.id.clone();
                bg.spawn(async move {
                    let req = Request::begin();
                    req.verify_hello(&account_id, hwnd)
                        .map_err(|e| crate::client::status_text(&e))?;
                    decrypt_secret_payload(&id_clone, "")
                })
                .await
            }
            AuthPlan::Modal(rx) => match rx.await {
                Ok(res) => res,
                Err(_) => Err("已取消授权".into()),
            },
        };

        if !matches!(
            weak.update(app, |this, _| this.browser_access_scope().as_ref()
                == Some(&scope)),
            Ok(true)
        ) {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "sessionChanged",
                "保险库状态已变化，请重试",
            ));
            return;
        }

        match secret_res {
            Ok(secret) => {
                let mut body = serde_json::Map::new();
                body.insert("id".into(), Value::String(item.id));
                body.insert("name".into(), Value::String(item.name));
                body.insert(
                    "username".into(),
                    Value::String(secret.username.as_str().to_owned()),
                );
                if matches!(action.as_str(), "fill" | "copy_password") {
                    body.insert(
                        "password".into(),
                        Value::String(secret.password.as_str().to_owned()),
                    );
                }
                if matches!(action.as_str(), "fill" | "copy_totp")
                    && let Some(code) = &secret.totp
                {
                    body.insert("totp".into(), Value::String(code.as_str().to_owned()));
                    if let Some(rem) = secret.totp_remaining {
                        body.insert("totpRemaining".into(), Value::Number(rem.into()));
                    }
                }
                let mut frame = Self::serialize_ok(req_id, Value::Object(body));
                let _ = responder.send(std::mem::take(&mut frame));
            }
            Err(message) => {
                let _ = responder.send(Self::serialize_err(req_id, "denied", &message));
            }
        }
    }

    /// Saves or changes an item for the extension, but only after the user
    /// allows it in the approval dialog.
    async fn handle_browser_write(
        weak: &gpui::WeakEntity<Self>,
        app: &mut gpui::AsyncWindowContext,
        req_id: u64,
        browser: &str,
        parsed: Result<(BrowserWriteRequest, String), &'static str>,
        responder: oneshot::Sender<Vec<u8>>,
    ) {
        let (request, page_url) = match parsed {
            Ok(parsed) => parsed,
            Err(message) => {
                let _ = responder.send(Self::serialize_err(req_id, "validation", message));
                return;
            }
        };

        let Some(scope) = weak
            .update(app, |this, _| this.browser_access_scope())
            .ok()
            .flatten()
        else {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "sessionChanged",
                "请等待保险库就绪后重试",
            ));
            return;
        };

        if secure_page_host(&page_url).is_none() {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "siteMismatch",
                "仅支持 HTTPS 网站写入",
            ));
            return;
        }
        // A password change is bound to the item's sites like a read is.
        if let BrowserWriteRequest::UpdatePassword { item_id, .. } = &request {
            let Some(bg) = weak
                .update(app, |_, cx| cx.background_executor().clone())
                .ok()
            else {
                let _ = responder.send(Self::serialize_err(req_id, "closed", "桌面端已关闭"));
                return;
            };
            let lookup = item_id.clone();
            let page = page_url.clone();
            let verdict = match bg
                .spawn(async move { Request::begin().browser_site(&lookup, &page) })
                .await
            {
                Ok(site) => site,
                Err(error) => {
                    let message = crate::client::status_text(&error);
                    let _ = responder.send(Self::serialize_err(req_id, error.code(), &message));
                    return;
                }
            };
            if verdict == SiteVerdict::Foreign {
                let _ = responder.send(Self::serialize_err(
                    req_id,
                    "siteMismatch",
                    "该条目不属于当前网站，已拒绝修改",
                ));
                return;
            }
        }

        let (tx, rx) = oneshot::channel();
        let opened = weak.update_in(app, |this, window, cx| {
            if !this.settings.browser_integration {
                return Err(("disabled", "浏览器联动已关闭"));
            }
            if this.client.state() != Session::Unlocked {
                return Err(("locked", "请先解锁桌面端保险库"));
            }
            if this.browser_access_scope().as_ref() != Some(&scope) {
                return Err(("sessionChanged", "保险库状态已变化，请重试"));
            }
            if this.client.overview.as_ref().is_none_or(|ov| ov.read_only) {
                return Err(("readOnly", "当前离线只读快照不可写入，请先在桌面端同步"));
            }
            if this.client.write_guard {
                return Err(("notSynced", "上次写入结果尚未确认，请先在桌面端同步核对"));
            }
            // What the dialog says is about to change.
            let (item_id, item_name, username, action_label) = match &request {
                BrowserWriteRequest::Create { name, username, .. } => (
                    String::new(),
                    name.clone(),
                    username.to_string(),
                    "保存新登录项",
                ),
                BrowserWriteRequest::UpdatePassword { item_id, .. } => {
                    let Some(item) = this
                        .client
                        .overview
                        .iter()
                        .flat_map(|overview| &overview.items)
                        .find(|item| {
                            item.id == *item_id
                                && !item.deleted
                                && !item.restricted
                                && item.item_type == 1
                        })
                    else {
                        return Err(("notFound", "找不到对应的登录条目"));
                    };
                    (
                        item.id.clone(),
                        item.name.clone(),
                        item.subtitle.clone(),
                        "更新登录密码",
                    )
                }
            };
            let origin = web_origin(&page_url)
                .or_else(|| extract_url_host(&page_url))
                .unwrap_or_else(|| "未提供网站".into());
            crate::tray::restore_window_to_front(window);
            window.activate_window();
            let password_input = cx.new(|cx| Input::new("输入主密码以授权浏览器读取", true, cx));
            this.cancel_browser_approval(cx);
            this.browser_bridge.pending_approval = Some(PendingBrowserApproval {
                scope: scope.clone(),
                item_id,
                item_name,
                username,
                origin,
                browser: browser.to_owned(),
                action_label,
                needs_password: false,
                password_input,
                error: None,
                busy: false,
                reply: None,
                write: Some(Box::new(BrowserWrite {
                    request: request.clone(),
                    reply: Some(tx),
                })),
            });
            cx.notify();
            Ok(())
        });
        if let Err((code, message)) = opened.unwrap_or(Err(("closed", "桌面端已关闭"))) {
            let _ = responder.send(Self::serialize_err(req_id, code, message));
            return;
        }

        // A dropped sender means the dialog went away without an answer.
        let outcome = rx
            .await
            .unwrap_or(Err(("cancelled".into(), "已取消".into())));
        let reply = weak
            .update(app, |_, _| match outcome {
                Ok(id) => Self::serialize_ok(req_id, json!({ "id": id })),
                Err((code, message)) => Self::serialize_err(req_id, &code, &message),
            })
            .unwrap_or_else(|_| Self::serialize_err(req_id, "closed", "桌面端已关闭"));
        let _ = responder.send(reply);
    }

    pub(crate) fn cancel_browser_approval(&mut self, cx: &mut Context<Self>) {
        if let Some(mut modal) = self.browser_bridge.pending_approval.take() {
            modal
                .password_input
                .update(cx, |input, cx| input.set("", cx));
            if let Some(tx) = modal.reply.take() {
                let _ = tx.send(Err("已在桌面端拒绝填充授权".into()));
            }
            if let Some(mut write) = modal.write.take()
                && let Some(tx) = write.reply.take()
            {
                if modal.busy {
                    if self
                        .client
                        .active()
                        .is_some_and(|a| a.id == modal.scope.account_id)
                    {
                        self.client.write_guard = true;
                        self.client.overview_error =
                            Some("写入结果待核对，请同步后检查条目".into());
                    }
                    let _ = tx.send(Err((
                        "writeUncertain".into(),
                        "写入已开始，请先同步核对结果".into(),
                    )));
                } else {
                    let _ = tx.send(Err(("cancelled".into(), "已在桌面端拒绝写入".into())));
                }
            }
            cx.notify();
        }
    }

    pub(crate) fn approve_browser_request(&mut self, cx: &mut Context<Self>) {
        let current_scope = self.browser_access_scope();
        let Some(modal) = self.browser_bridge.pending_approval.as_mut() else {
            return;
        };
        if current_scope.as_ref() != Some(&modal.scope) {
            self.cancel_browser_approval(cx);
            return;
        }
        if modal.busy {
            return;
        }
        let approval_id = modal.password_input.entity_id();
        let bg = cx.background_executor().clone();

        if modal.write.is_some()
            && (self.client.write_guard
                || self.client.overview.as_ref().is_none_or(|ov| ov.read_only))
        {
            self.reject_unsynced_browser_write("notSynced", cx);
            return;
        }
        // A write is carried out now; a read still has to prove who asked.
        if let Some(write_request) = modal.write.as_ref().map(|write| write.request.clone()) {
            let revision = self
                .client
                .overview
                .as_ref()
                .and_then(|overview| overview.items.iter().find(|item| item.id == modal.item_id))
                .map(|item| item.revision_date.clone());
            modal.busy = true;
            modal.error = None;
            // run() advances the operation generation before the worker is launched.
            modal.scope.generation = self.client.generation.wrapping_add(1);
            let request = Request::begin();
            self.run(
                "正在保存浏览器登录项",
                Some(request),
                cx,
                move || {
                    write_request
                        .perform(request, revision.as_deref())
                        .map(|mutation| (mutation.id.unwrap_or_default(), mutation.overview))
                },
                move |this, result, cx| this.finish_browser_write(approval_id, result, cx),
            );
            return;
        }

        let password = if modal.needs_password {
            let val = Zeroizing::new(modal.password_input.read(cx).value().to_owned());
            if val.is_empty() {
                modal.error = Some("请输入主密码以继续验证".into());
                cx.notify();
                return;
            }
            val
        } else {
            Zeroizing::default()
        };
        modal.busy = true;
        modal.error = None;
        let item_id = modal.item_id.clone();
        cx.notify();

        cx.spawn(async move |weak, app| {
            let res = bg
                .spawn(async move { decrypt_secret_payload(&item_id, &password) })
                .await;
            let _ = weak.update(app, |this, cx| {
                this.finish_browser_approval(approval_id, res, cx);
            });
        })
        .detach();
    }

    /// Completes an allowed write. The vault view is updated before the
    /// extension hears that the change happened.
    fn reject_unsynced_browser_write(&mut self, code: &str, cx: &mut Context<Self>) {
        let message = "写入结果待核对。请先在桌面端同步并检查条目，再决定是否重新保存。";
        if let Some(tx) = self
            .browser_bridge
            .pending_approval
            .as_mut()
            .and_then(|modal| modal.write.as_mut())
            .and_then(|write| write.reply.take())
        {
            let _ = tx.send(Err((code.to_owned(), message.to_owned())));
        }
        self.cancel_browser_approval(cx);
    }

    fn finish_browser_write(
        &mut self,
        approval_id: gpui::EntityId,
        result: Result<(String, desktop::Overview), (String, String)>,
        cx: &mut Context<Self>,
    ) {
        let Some(modal) = self.browser_bridge.pending_approval.as_ref() else {
            return;
        };
        // Work that was cancelled cannot complete a newer approval.
        if modal.password_input.entity_id() != approval_id {
            return;
        }
        if self.browser_access_scope().as_ref() != Some(&modal.scope) {
            self.cancel_browser_approval(cx);
            return;
        }
        let browser = peer::browser_display_name(&modal.browser);
        let created = matches!(
            modal.write.as_ref().map(|write| &write.request),
            Some(BrowserWriteRequest::Create { .. })
        );
        match result {
            Ok((id, overview)) => {
                self.accept_synced_overview(overview);
                if let Some(mut finished) = self.browser_bridge.pending_approval.take() {
                    finished
                        .password_input
                        .update(cx, |input, cx| input.set("", cx));
                    if let Some(mut write) = finished.write.take()
                        && let Some(tx) = write.reply.take()
                    {
                        let _ = tx.send(Ok(id));
                    }
                }
                self.ui.toast.show(
                    ui::toast::ToastKind::Success,
                    if created {
                        format!("已保存来自 {browser} 的新登录项")
                    } else {
                        format!("已更新来自 {browser} 的登录密码")
                    },
                    std::time::Instant::now(),
                    self.animate,
                );
            }
            Err((code, message)) if crate::selection_requires_sync(&code) => {
                self.client.write_guard = true;
                self.client.overview_error = Some(message);
                self.client.notice = "写入结果待核对，请同步后检查条目".into();
                self.reject_unsynced_browser_write(&code, cx);
            }
            // Only a definite failure allows retrying this request.
            Err((_, message)) => {
                if let Some(modal) = self.browser_bridge.pending_approval.as_mut() {
                    modal.busy = false;
                    modal.error = Some(message);
                }
            }
        }
        cx.notify();
    }

    fn finish_browser_approval(
        &mut self,
        approval_id: gpui::EntityId,
        result: Result<SecretPayload, String>,
        cx: &mut Context<Self>,
    ) {
        let Some(modal) = self.browser_bridge.pending_approval.as_ref() else {
            return;
        };
        // Cancelled work cannot complete a newer approval, even for the same item.
        if modal.password_input.entity_id() != approval_id {
            return;
        }
        if self.browser_access_scope().as_ref() != Some(&modal.scope) {
            self.cancel_browser_approval(cx);
            return;
        }
        match result {
            Ok(secret) => {
                if let Some(mut finished) = self.browser_bridge.pending_approval.take() {
                    finished
                        .password_input
                        .update(cx, |input, cx| input.set("", cx));
                    if let Some(tx) = finished.reply.take() {
                        let _ = tx.send(Ok(secret));
                    }
                }
            }
            Err(err) => {
                if let Some(modal) = self.browser_bridge.pending_approval.as_mut() {
                    modal.busy = false;
                    modal.error = Some(err);
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn render_browser_approval_modal(&self, cx: &mut Context<Self>) -> Div {
        let pal = theme::palette();
        let Some(modal) = &self.browser_bridge.pending_approval else {
            return div();
        };
        div()
            .w(px(410.))
            .max_w(px(410.))
            .p(px(22.))
            .rounded(px(ui::tokens::radius::OVERLAY))
            .bg(theme::hex(pal.card))
            .border_1()
            .border_color(theme::hex(pal.border))
            .shadow(ui::components::overlay_shadow())
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .w(px(36.))
                            .h(px(36.))
                            .rounded(px(10.))
                            .bg(pal.tint(pal.accent_fill))
                            .border_1()
                            .border_color(pal.tint_border(pal.accent_fill))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(theme::hex(pal.accent_text))
                            .child(ui::components::glyph_icon(ui::tokens::glyph::SHIELD, 17.)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(ui::tokens::font::SUBTITLE))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::hex(pal.text))
                                    .child(format!(
                                        "{}请求{}",
                                        peer::browser_display_name(&modal.browser),
                                        modal.action_label
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(ui::tokens::font::CAPTION))
                                    .text_color(theme::hex(pal.text_muted))
                                    .child(format!("请求页面：{}", modal.origin)),
                            ),
                    ),
            )
            .child(
                div()
                    .p(px(12.))
                    .rounded(px(ui::tokens::radius::CONTROL))
                    .bg(theme::hex(pal.layer))
                    .border_1()
                    .border_color(theme::hex(pal.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .text_size(px(ui::tokens::font::BODY))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::hex(pal.text))
                            .child(modal.item_name.clone()),
                    )
                    .when(!modal.username.is_empty(), |card| {
                        card.child(
                            div()
                                .text_size(px(ui::tokens::font::CAPTION))
                                .text_color(theme::hex(pal.text_secondary))
                                .child(modal.username.clone()),
                        )
                    }),
            )
            .when(modal.needs_password, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(ui::tokens::font::CAPTION))
                                .text_color(theme::hex(pal.text_secondary))
                                .child("此条目启用了主密码二次确认："),
                        )
                        .child(modal.password_input.clone()),
                )
            })
            .when_some(modal.error.as_ref(), |el, err| {
                el.child(ui::components::info_bar(
                    ui::toast::ToastKind::Error,
                    err.clone(),
                ))
            })
            .child(
                div()
                    .pt(px(2.))
                    .flex()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        ui::components::btn(
                            "browser-approve-cancel",
                            ui::components::BtnVariant::Secondary,
                        )
                        .h(px(34.))
                        .px(px(14.))
                        .child("拒绝")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_browser_approval(cx);
                        })),
                    )
                    .child(
                        ui::components::btn(
                            "browser-approve-ok",
                            ui::components::BtnVariant::Primary,
                        )
                        .h(px(34.))
                        .px(px(16.))
                        .when(modal.busy, |b| b.opacity(0.5))
                        .child(match (modal.write.is_some(), modal.busy) {
                            (true, true) => "保存中…",
                            (true, false) => "允许并保存",
                            (false, true) => "验证中…",
                            (false, false) => "允许并发送",
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.approve_browser_request(cx);
                        })),
                    ),
            )
    }
}

fn decrypt_secret_payload(item_id: &str, master_password: &str) -> Result<SecretPayload, String> {
    let req = Request::begin();
    let detail = req
        .detail(item_id, master_password)
        .map_err(|e| crate::client::status_text(&e))?;
    Ok(browser_payload(detail))
}

fn browser_payload(mut detail: desktop::Detail) -> SecretPayload {
    let mut username = Zeroizing::new(String::new());
    let mut password = Zeroizing::new(String::new());
    let mut profile_map = serde_json::Map::new();
    // Only the SDK's built-in fields belong to the browser's fixed schema.
    // Field::drop wipes values that are not moved into the approved payload.
    for field in detail.fields.iter_mut().filter(|field| !field.custom) {
        if detail.item_type == 1 {
            if field.label == "用户名" && username.is_empty() {
                *username = std::mem::take(&mut field.value);
            } else if field.label == "密码" && field.sensitive && password.is_empty() {
                *password = std::mem::take(&mut field.value);
            }
        } else {
            let key = match (detail.item_type, field.label.as_str()) {
                (3, "持卡人") => Some("cardholderName"),
                (3, "卡组织") => Some("brand"),
                (3, "卡号") => Some("number"),
                (3, "到期月份") => Some("expMonth"),
                (3, "到期年份") => Some("expYear"),
                (3, "安全码") => Some("code"),
                (4, "称谓") => Some("title"),
                (4, "名") => Some("firstName"),
                (4, "中间名") => Some("middleName"),
                (4, "姓") => Some("lastName"),
                (4, "用户名") => Some("username"),
                (4, "公司") => Some("company"),
                (4, "邮箱") => Some("email"),
                (4, "电话") => Some("phone"),
                (4, "地址 1") => Some("address1"),
                (4, "地址 2") => Some("address2"),
                (4, "城市") => Some("city"),
                (4, "省 / 州") => Some("state"),
                (4, "邮编") => Some("postalCode"),
                (4, "国家") => Some("country"),
                _ => None,
            };
            if let Some(k) = key {
                profile_map.insert(k.into(), Value::String(std::mem::take(&mut field.value)));
            }
        }
    }
    let now_unix = chrono::Utc::now().timestamp();
    let (totp, totp_remaining) = match &detail.totp {
        Some(Totp::Ready { value }) => (
            Some(Zeroizing::new(value.code.clone())),
            Some((value.valid_until - now_unix).max(0)),
        ),
        _ => (None, None),
    };
    let item_type = detail.item_type;
    detail.revoke();
    SecretPayload {
        username,
        password,
        totp,
        totp_remaining,
        profile_fields: (item_type != 1).then_some(profile_map),
    }
}

impl VaultPreview {
    /// Browser unlocks share the desktop operation queue, cancellation and timeout handling.
    fn start_browser_unlock(
        &mut self,
        req: &WireRequest,
        browser: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<oneshot::Receiver<Vec<u8>>, (&'static str, &'static str)> {
        let id = req.id;
        let (tx, rx) = oneshot::channel();
        if !self.settings.browser_integration
            || !self.client.ready()
            || self.closing
            || self.lock_queued
            || self.client.session_transition_pending
        {
            return Err(("sessionChanged", "请等待保险库就绪后重试"));
        }
        if self.client.state() == Session::Unlocked {
            let _ = tx.send(Self::serialize_ok(id, self.current_browser_status_json()));
            return Ok(rx);
        }
        let account = self
            .client
            .active()
            .filter(|a| a.session() == Session::Locked)
            .ok_or(("locked", "请先登录"))?;
        let account_id = account.id.clone();
        let hello = req.kind == "unlock_hello";
        let pin = Zeroizing::new(
            req.payload
                .get("pin")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_owned(),
        );
        let hwnd = if hello {
            crate::tray::restore_window_to_front(window);
            window.activate_window();
            if !account.hello_enabled {
                self.open_unlock(window, cx);
                return Err(("helloNotEnabled", "请在桌面端输入主密码解锁"));
            }
            Some(
                crate::tray::window_hwnd_usize(window)
                    .filter(|h| *h != 0)
                    .ok_or(("helloUnavailable", "无法获取桌面窗口句柄"))?,
            )
        } else {
            if !account.pin_enabled {
                return Err(("pinNotEnabled", "当前账户未开启 PIN 码解锁"));
            }
            if pin.is_empty() {
                return Err(("wrongPin", "请输入 PIN 码"));
            }
            None
        };
        let page = req
            .payload
            .get("fillUrl")
            .and_then(Value::as_str)
            .filter(|_| hello)
            .map(str::to_owned);
        let browser = browser.to_owned();
        let bridge = self.browser_bridge.access_generation;
        let form = self.client.form_generation;
        let expected = account_id.clone();
        let token = Request::begin();
        self.client.session_transition_pending = true;
        self.run(
            "正在为浏览器解锁",
            Some(token),
            cx,
            move || {
                let result = match hwnd {
                    Some(hwnd) => token.unlock_hello(&account_id, hwnd),
                    None => token.unlock_pin(&account_id, &pin),
                };
                match result {
                    Ok(()) => crate::client::snapshot().map_err(|err| (err, None, true)),
                    Err(err) => {
                        let refreshed = (err.code() == "pinRevoked")
                            .then(|| desktop::accounts().ok())
                            .flatten();
                        Err((err, refreshed, false))
                    }
                }
            },
            move |this, result, cx| {
                this.client.session_transition_pending = false;
                if this.lock_queued
                    || !this.settings.browser_integration
                    || this.client.form_generation != form
                    || this.browser_bridge.access_generation != bridge
                    || this.client.active().is_none_or(|a| a.id != expected)
                {
                    this.lock_queued = true;
                    let _ = tx.send(Self::serialize_err(
                        id,
                        "sessionChanged",
                        "解锁期间保险库状态已变化",
                    ));
                    return;
                }
                let reply = match result {
                    Ok(snapshot) => {
                        this.close_form(cx);
                        this.apply_snapshot(snapshot, cx);
                        this.session_notice();
                        let mut status = this.current_browser_status_json();
                        if let Some(page) = page
                            && let Some(scope) = this
                                .browser_access_scope()
                                .filter(|s| s.account_id == expected)
                            && let Some(item) = this
                                .client
                                .overview
                                .as_ref()
                                .and_then(|ov| single_login(&ov.items, &page))
                        {
                            let ticket = uuid::Uuid::new_v4();
                            status["helloTicket"] = json!(ticket.to_string());
                            status["fillItem"] = json!(item.id);
                            this.browser_bridge.hello_fill = Some(HelloFill {
                                scope,
                                browser,
                                page,
                                ticket,
                                item_id: item.id.clone(),
                                start: std::time::Instant::now(),
                            });
                        }
                        Self::serialize_ok(id, status)
                    }
                    Err((err, refreshed, committed)) => {
                        if let Some(accounts) = refreshed {
                            this.client.accounts = accounts;
                            this.client.unlock_with_pin = false;
                            this.broadcast_browser_state();
                        }
                        this.lock_queued |= committed;
                        Self::serialize_err(id, err.code(), &crate::client::status_text(&err))
                    }
                };
                let _ = tx.send(reply);
            },
        );
        Ok(rx)
    }

    async fn handle_get_autofill_profile(
        weak: &gpui::WeakEntity<Self>,
        app: &mut gpui::AsyncWindowContext,
        req_id: u64,
        payload: &Value,
        responder: oneshot::Sender<Vec<u8>>,
        browser: &str,
    ) {
        let item_id = payload
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let tab_url = payload
            .get("tabUrl")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if item_id.is_empty() {
            let _ = responder.send(Self::serialize_err(req_id, "validation", "缺少条目 ID"));
            return;
        }

        // A card or an identity has no site to be checked against, so the
        // dialog is the only thing that vouches for the request.
        let Some(tab_host) = secure_page_host(&tab_url) else {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "originRequired",
                "无法确认请求来自哪个网站，已拒绝",
            ));
            return;
        };

        let Some(scope) = weak
            .update(app, |this, _| this.browser_access_scope())
            .ok()
            .flatten()
        else {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "sessionChanged",
                "请等待保险库就绪后重试",
            ));
            return;
        };

        let opened = weak
            .update_in(app, |this, window, cx| {
                if !this.settings.browser_integration {
                    return Err(("disabled", "浏览器联动已关闭"));
                }
                if this.client.state() != Session::Unlocked {
                    return Err(("locked", "保险库已锁定"));
                }
                let Some(overview) = &this.client.overview else {
                    return Err(("notSynced", "保险库尚未加载"));
                };
                let Some(item) = overview
                    .items
                    .iter()
                    .find(|i| {
                        i.id == item_id
                            && !i.deleted
                            && !i.restricted
                            && matches!(i.item_type, 3 | 4)
                    })
                    .cloned()
                else {
                    return Err(("notFound", "找不到对应的填表条目"));
                };

                let (tx, rx) = oneshot::channel();
                let password_input = cx.new(|cx| Input::new("输入主密码以授权填表", true, cx));
                if item.reprompt {
                    password_input.read(cx).focus(window);
                }
                let origin = web_origin(&tab_url).unwrap_or_else(|| tab_host.clone());
                crate::tray::restore_window_to_front(window);
                window.activate_window();
                this.cancel_browser_approval(cx);
                this.browser_bridge.pending_approval = Some(PendingBrowserApproval {
                    scope: scope.clone(),
                    item_id: item.id.clone(),
                    item_name: item.name.clone(),
                    username: item.subtitle.clone(),
                    origin,
                    browser: browser.to_owned(),
                    action_label: if item.item_type == 3 {
                        "填充银行卡信息"
                    } else {
                        "填充身份信息"
                    },
                    needs_password: item.reprompt,
                    password_input,
                    error: None,
                    busy: false,
                    reply: Some(tx),
                    write: None,
                });
                cx.notify();
                Ok((item, rx))
            })
            .unwrap_or(Err(("closed", "桌面端已关闭")));

        let (item, receiver) = match opened {
            Ok(opened) => opened,
            Err((code, msg)) => {
                let _ = responder.send(Self::serialize_err(req_id, code, msg));
                return;
            }
        };

        let res = match receiver.await {
            Ok(result) => result,
            Err(_) => Err("已取消授权".into()),
        };

        if !matches!(
            weak.update(app, |this, _| this.browser_access_scope().as_ref()
                == Some(&scope)),
            Ok(true)
        ) {
            let _ = responder.send(Self::serialize_err(
                req_id,
                "sessionChanged",
                "保险库状态已变化，请重试",
            ));
            return;
        }

        match res {
            Ok(mut secret) => {
                let kind = if item.item_type == 3 {
                    "card"
                } else {
                    "identity"
                };
                let fields = Value::Object(secret.profile_fields.take().unwrap_or_default());
                let out = Self::serialize_ok(
                    req_id,
                    json!({
                        "id": item.id,
                        "kind": kind,
                        "fields": fields,
                    }),
                );
                let _ = responder.send(out);
            }
            Err(msg) => {
                let _ = responder.send(Self::serialize_err(req_id, "denied", &msg));
            }
        }
    }
}

#[cfg(windows)]
mod win_pipe {
    pub(crate) mod ssh_pipe {
        include!("ssh_pipe.rs");
    }
    use super::*;
    use std::{
        ffi::c_void,
        ptr::{null, null_mut},
        sync::atomic::AtomicUsize,
    };

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const ERROR_IO_PENDING: u32 = 997;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_PIPE_BUSY: u32 = 231;
    const WAIT_OBJECT_0: u32 = 0;

    const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: Handle,
    }

    impl Overlapped {
        fn new(event: Handle) -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event,
            }
        }
    }

    struct OwnedHandle(Handle);
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn overlapped_read_exact(
        pipe: Handle,
        event: Handle,
        mut buf: &mut [u8],
    ) -> io::Result<()> {
        while !buf.is_empty() {
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov = Overlapped::new(event);
            let mut got = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut got,
                    &mut ov,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                if unsafe { GetOverlappedResult(pipe, &mut ov, &mut got, 1) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if got == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
            }
            buf = &mut buf[got as usize..];
        }
        Ok(())
    }

    unsafe fn overlapped_write_all(pipe: Handle, event: Handle, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov = Overlapped::new(event);
            let mut sent = 0u32;
            let ok = unsafe {
                WriteFile(
                    pipe,
                    buf.as_ptr() as *const c_void,
                    buf.len() as u32,
                    &mut sent,
                    &mut ov,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                if unsafe { GetOverlappedResult(pipe, &mut ov, &mut sent, 1) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if sent == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write zero"));
            }
            buf = &buf[sent as usize..];
        }
        Ok(())
    }

    unsafe fn read_pipe_frame(pipe: Handle, event: Handle) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        unsafe { overlapped_read_exact(pipe, event, &mut len_buf)? };
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad pipe frame"));
        }
        let mut body = vec![0u8; len];
        unsafe { overlapped_read_exact(pipe, event, &mut body)? };
        Ok(body)
    }

    unsafe fn write_pipe_frame(pipe: Handle, event: Handle, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad pipe frame",
            ));
        }
        let len = (payload.len() as u32).to_le_bytes();
        unsafe {
            overlapped_write_all(pipe, event, &len)?;
            overlapped_write_all(pipe, event, payload)
        }
    }

    struct PipeClientWriter {
        pipe: Arc<OwnedHandle>,
        write_lock: Mutex<OwnedHandle>,
    }

    impl PipeClientWriter {
        fn send(&self, payload: &[u8]) -> bool {
            let Ok(event) = self.write_lock.lock() else {
                return false;
            };
            unsafe { write_pipe_frame(self.pipe.0, event.0, payload).is_ok() }
        }
    }

    pub struct BridgeServer {
        stop_flag: Arc<AtomicBool>,
        stop_event: Arc<OwnedHandle>,
        clients: Arc<Mutex<Vec<Arc<PipeClientWriter>>>>,
        client_count: Arc<AtomicUsize>,
        rejected: Arc<AtomicUsize>,
        last_rejection: Arc<Mutex<Option<&'static str>>>,
    }

    impl BridgeServer {
        pub fn start(
            pipe_name: &str,
            inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
        ) -> Result<Self, String> {
            Self::start_with(pipe_name, inbound, desktop_peer_verifier())
        }

        /// `verifier` decides per connecting PID whether the client may use the
        /// bridge. An untrusted client is disconnected before any of its bytes
        /// are read.
        pub fn start_with(
            pipe_name: &str,
            inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
            verifier: PeerVerifier,
        ) -> Result<Self, String> {
            // Without a descriptor of our own the pipe would get a default DACL.
            let security = peer::PipeSecurity::new()
                .ok_or_else(|| "无法创建浏览器桥接管道的安全描述符".to_owned())?;
            let stop_event_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
            if stop_event_raw.is_null() {
                return Err("CreateEventW failed".into());
            }
            let stop_event = Arc::new(OwnedHandle(stop_event_raw));
            let stop_flag = Arc::new(AtomicBool::new(false));
            let clients: Arc<Mutex<Vec<Arc<PipeClientWriter>>>> = Arc::new(Mutex::new(Vec::new()));
            let client_count = Arc::new(AtomicUsize::new(0));
            let rejected = Arc::new(AtomicUsize::new(0));
            let last_rejection: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));

            let pipe_wide = wide_null(pipe_name);
            let stop_flag_bg = stop_flag.clone();
            let stop_event_bg = stop_event.clone();
            let clients_bg = clients.clone();
            let count_bg = client_count.clone();
            let rejected_bg = rejected.clone();
            let last_rejection_bg = last_rejection.clone();
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);

            std::thread::Builder::new()
                .name("bw-browser-bridge".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let mut ready_signal = Some(ready_tx);
                    let mut own_session = 0u32;
                    unsafe {
                        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut own_session);
                    }
                    while !stop_flag_bg.load(Ordering::Acquire) {
                        let pipe_raw = unsafe {
                            CreateNamedPipeW(
                                pipe_wide.as_ptr(),
                                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                PIPE_TYPE_BYTE
                                    | PIPE_READMODE_BYTE
                                    | PIPE_WAIT
                                    | PIPE_REJECT_REMOTE_CLIENTS,
                                PIPE_UNLIMITED_INSTANCES,
                                64 * 1024,
                                64 * 1024,
                                0,
                                security.attributes().cast(),
                            )
                        };
                        if pipe_raw.is_null() || pipe_raw == INVALID_HANDLE_VALUE {
                            if let Some(tx) = ready_signal.take() {
                                let _ = tx.send(());
                            }
                            std::thread::sleep(Duration::from_millis(200));
                            continue;
                        }
                        if let Some(tx) = ready_signal.take() {
                            let _ = tx.send(());
                        }
                        let pipe = Arc::new(OwnedHandle(pipe_raw));
                        let connect_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                        if connect_ev.0.is_null() {
                            break;
                        }
                        let mut ov = Overlapped::new(connect_ev.0);
                        let connected = unsafe { ConnectNamedPipe(pipe.0, &mut ov) };
                        if connected == 0 {
                            let err = unsafe { GetLastError() };
                            if err == ERROR_IO_PENDING {
                                let handles = [connect_ev.0, stop_event_bg.0];
                                let waited = unsafe {
                                    WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX)
                                };
                                if waited != WAIT_OBJECT_0 || stop_flag_bg.load(Ordering::Acquire) {
                                    unsafe {
                                        let _ = CancelIoEx(pipe.0, &ov);
                                    }
                                    break;
                                }
                                let mut dummy = 0u32;
                                if unsafe { GetOverlappedResult(pipe.0, &mut ov, &mut dummy, 0) }
                                    == 0
                                {
                                    continue;
                                }
                            } else if err != ERROR_PIPE_CONNECTED {
                                continue;
                            }
                        }

                        // The client has to be our native-host relay, started by
                        // a known browser, in the same desktop session. It is
                        // disconnected before any of its bytes are read.
                        let mut client_pid = 0u32;
                        let mut client_session = u32::MAX;
                        let same_session = unsafe {
                            GetNamedPipeClientProcessId(pipe.0, &mut client_pid) != 0
                                && ProcessIdToSessionId(client_pid, &mut client_session) != 0
                                && client_session == own_session
                        };
                        let browser = match peer_browser(if same_session {
                            verifier(client_pid)
                        } else {
                            PeerVerdict::Untrusted("sessionMismatch")
                        }) {
                            Ok(browser) => browser,
                            Err(reason) => {
                                rejected_bg.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut last) = last_rejection_bg.lock() {
                                    *last = Some(reason);
                                }
                                unsafe {
                                    let _ = DisconnectNamedPipe(pipe.0);
                                }
                                continue;
                            }
                        };
                        // Every client owns a thread; a flood must not exhaust them.
                        if clients_bg
                            .lock()
                            .is_ok_and(|clients| clients.len() >= MAX_BRIDGE_CLIENTS)
                        {
                            unsafe {
                                let _ = DisconnectNamedPipe(pipe.0);
                            }
                            continue;
                        }

                        let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                        if write_ev.0.is_null() {
                            continue;
                        }
                        let writer = Arc::new(PipeClientWriter {
                            pipe: pipe.clone(),
                            write_lock: Mutex::new(write_ev),
                        });
                        if let Ok(mut list) = clients_bg.lock() {
                            list.push(writer.clone());
                            let len = list.len();
                            count_bg.store(len, Ordering::Release);
                            let _ = inbound.unbounded_send(InboundBridgeEvent::ClientCount(len));
                        }

                        let inbound_client = inbound.clone();
                        let clients_cleanup = clients_bg.clone();
                        let count_cleanup = count_bg.clone();
                        let stop_client = stop_flag_bg.clone();
                        std::thread::Builder::new()
                            .name("bw-browser-client".into())
                            .stack_size(256 * 1024)
                            .spawn(move || {
                                let read_ev =
                                    OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                                if !read_ev.0.is_null() {
                                    while !stop_client.load(Ordering::Acquire) {
                                        let Ok(frame) =
                                            (unsafe { read_pipe_frame(pipe.0, read_ev.0) })
                                        else {
                                            break;
                                        };
                                        let Ok(req) = serde_json::from_slice::<WireRequest>(&frame)
                                        else {
                                            continue;
                                        };
                                        let (tx, rx) = oneshot::channel::<Vec<u8>>();
                                        if inbound_client
                                            .unbounded_send(InboundBridgeEvent::Request {
                                                request: req,
                                                responder: tx,
                                                browser: browser.clone(),
                                            })
                                            .is_err()
                                        {
                                            break;
                                        }
                                        if let Ok(reply) = futures::executor::block_on(rx)
                                            && !writer.send(&reply)
                                        {
                                            break;
                                        }
                                    }
                                }
                                unsafe {
                                    let _ = DisconnectNamedPipe(pipe.0);
                                }
                                if let Ok(mut list) = clients_cleanup.lock() {
                                    list.retain(|item| !Arc::ptr_eq(item, &writer));
                                    let len = list.len();
                                    count_cleanup.store(len, Ordering::Release);
                                    let _ = inbound_client
                                        .unbounded_send(InboundBridgeEvent::ClientCount(len));
                                }
                            })
                            .ok();
                    }
                })
                .map_err(|e| e.to_string())?;

            let _ = ready_rx.recv_timeout(Duration::from_secs(2));
            Ok(Self {
                stop_flag,
                stop_event,
                clients,
                client_count,
                rejected,
                last_rejection,
            })
        }

        /// How many connections were refused since the server started, and why
        /// the most recent one was. Carries no data about the peer.
        pub fn rejection_summary(&self) -> Option<(usize, &'static str)> {
            let rejected = self.rejected.load(Ordering::Relaxed);
            let last = self.last_rejection.lock().ok().and_then(|last| *last);
            Some((rejected, last?))
        }

        pub fn client_count(&self) -> usize {
            self.client_count.load(Ordering::Acquire)
        }

        pub fn broadcast(&self, payload: &[u8]) {
            let snapshot: Vec<Arc<PipeClientWriter>> = self
                .clients
                .lock()
                .map(|list| list.clone())
                .unwrap_or_default();
            for client in snapshot {
                let _ = client.send(payload);
            }
        }

        pub fn stop(&self) {
            self.stop_flag.store(true, Ordering::Release);
            unsafe {
                let _ = SetEvent(self.stop_event.0);
            }
            if let Ok(mut list) = self.clients.lock() {
                for client in list.drain(..) {
                    unsafe {
                        let _ = CancelIoEx(client.pipe.0, null());
                    }
                }
            }
            self.client_count.store(0, Ordering::Release);
        }
    }

    impl Drop for BridgeServer {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn connect_pipe_once(pipe_wide: &[u16]) -> Option<Arc<OwnedHandle>> {
        for _ in 0..3 {
            let h = unsafe {
                CreateFileW(
                    pipe_wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    null_mut(),
                )
            };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                return Some(Arc::new(OwnedHandle(h)));
            }
            if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
                unsafe {
                    let _ = WaitNamedPipeW(pipe_wide.as_ptr(), 500);
                }
            } else {
                break;
            }
        }
        None
    }

    fn pipe_server_is_our_image(pipe: Handle) -> bool {
        static REFERENCE: std::sync::OnceLock<peer::ReferenceImage> = std::sync::OnceLock::new();
        let mut server_pid = 0u32;
        let known = unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) } != 0;
        known
            && server_pid != 0
            && server_is_our_image(
                server_pid,
                REFERENCE.get_or_init(peer::ReferenceImage::current_exe),
            )
    }

    fn spawn_desktop_app() {
        // Launch MSIX packaged Bytewarden if registered; fallback to sibling Bytewarden-GPUI-Preview.exe.
        let launched_msix = std::process::Command::new("explorer.exe")
            .arg("shell:AppsFolder\\ZHT0711.BytewardenGpui_d8kzwpfsmvz3y!App")
            .spawn()
            .is_ok();
        if !launched_msix
            && let Ok(cur) = std::env::current_exe()
            && let Some(dir) = cur.parent()
        {
            let sibling = dir.join("Bytewarden-GPUI-Preview.exe");
            if sibling.is_file() {
                let _ = std::process::Command::new(sibling).spawn();
            }
        }
    }

    /// Ultra-lightweight stdio <-> Named Pipe relay for Firefox Native Messaging.
    pub fn run_stdio_relay(pipe_name: &str) -> io::Result<()> {
        let pipe_wide = wide_null(pipe_name);
        let stdout_mutex = Arc::new(Mutex::new(io::stdout()));

        let try_attach =
            |stdout_mutex: &Arc<Mutex<io::Stdout>>| -> Option<(Arc<OwnedHandle>, OwnedHandle)> {
                let pipe = connect_pipe_once(&pipe_wide)?;
                // The desktop gets PINs, submitted passwords and clipboard text.
                // A pipe created by some other program must not see any of it.
                if !pipe_server_is_our_image(pipe.0) {
                    return None;
                }
                let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                if write_ev.0.is_null() {
                    return None;
                }
                let pipe_reader = pipe.clone();
                let stdout_reader = stdout_mutex.clone();
                std::thread::Builder::new()
                    .name("bw-relay-reader".into())
                    .stack_size(192 * 1024)
                    .spawn(move || {
                        let read_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                        if read_ev.0.is_null() {
                            return;
                        }
                        while let Ok(frame) = unsafe { read_pipe_frame(pipe_reader.0, read_ev.0) } {
                            let Ok(mut out) = stdout_reader.lock() else {
                                break;
                            };
                            if write_native_frame(&mut *out, &frame).is_err() {
                                break;
                            }
                        }
                        // Notify browser immediately if Desktop exited while Firefox stayed open.
                        if let Ok(mut out) = stdout_reader.lock() {
                            let offline = serde_json::to_vec(&json!({
                                "type": "event",
                                "event": "state_changed",
                                "data": {
                                    "desktopRunning": false,
                                    "enabled": true,
                                    "session": "offline",
                                    "accountEmail": Value::Null,
                                    "helloEnabled": false,
                                    "biometricGate": false,
                                    "itemCount": 0,
                                }
                            }))
                            .unwrap_or_default();
                            let _ = write_native_frame(&mut *out, &offline);
                        }
                    })
                    .ok()?;
                Some((pipe, write_ev))
            };

        let mut active_pipe = try_attach(&stdout_mutex);

        let mut stdin = io::stdin().lock();
        while let Some(frame) = read_native_frame(&mut stdin)? {
            if let Some((pipe, write_ev)) = &active_pipe
                && unsafe { write_pipe_frame(pipe.0, write_ev.0, &frame) }.is_ok()
            {
                continue;
            }
            // Try immediate reconnect in case Desktop was started separately.
            active_pipe = try_attach(&stdout_mutex);
            if let Some((pipe, write_ev)) = &active_pipe
                && unsafe { write_pipe_frame(pipe.0, write_ev.0, &frame) }.is_ok()
            {
                continue;
            }

            // Desktop is offline: answer `get_status` / `launch_desktop` directly from the relay!
            let parsed = serde_json::from_slice::<WireRequest>(&frame).ok();
            let req_id = parsed.as_ref().map_or(0, |r| r.id);
            let kind = parsed.as_ref().map_or("", |r| r.kind.as_str());
            if matches!(kind, "launch_desktop" | "focus_desktop") {
                spawn_desktop_app();
                for _ in 0..25 {
                    std::thread::sleep(Duration::from_millis(200));
                    active_pipe = try_attach(&stdout_mutex);
                    if active_pipe.is_some() {
                        break;
                    }
                }
                if let Some((pipe, write_ev)) = &active_pipe {
                    let focus_req = serde_json::to_vec(&json!({
                        "id": req_id,
                        "type": "focus_desktop",
                        "payload": {}
                    }))
                    .unwrap_or_default();
                    if unsafe { write_pipe_frame(pipe.0, write_ev.0, &focus_req) }.is_ok() {
                        continue;
                    }
                }
            }

            let offline_reply = if matches!(
                kind,
                "ping" | "get_status" | "launch_desktop" | "focus_desktop"
            ) {
                serde_json::to_vec(&json!({
                    "id": req_id,
                    "ok": true,
                    "data": {
                        "desktopRunning": false,
                        "enabled": true,
                        "session": "offline",
                        "accountEmail": Value::Null,
                        "helloEnabled": false,
                        "biometricGate": false,
                        "itemCount": 0,
                    }
                }))
                .unwrap_or_default()
            } else {
                serde_json::to_vec(&json!({
                    "id": req_id,
                    "ok": false,
                    "error": "desktopOffline",
                    "message": "Bytewarden 桌面端未运行，请点击启动桌面端"
                }))
                .unwrap_or_default()
            };
            if let Ok(mut out) = stdout_mutex.lock() {
                write_native_frame(&mut *out, &offline_reply)?;
            }
        }
        Ok(())
    }

    fn write_registry_host_key(
        vendor_prefix: &str,
        manifest_path: &std::path::Path,
    ) -> Result<(), String> {
        let subkey = wide_null(&format!(
            "Software\\{vendor_prefix}\\NativeMessagingHosts\\{NATIVE_HOST_NAME}"
        ));
        let value = wide_null(&manifest_path.to_string_lossy());
        let mut hkey: isize = 0;
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                null(),
                0,
                KEY_WRITE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(format!("RegCreateKeyExW 失败 (code {status})"));
        }
        let set_status = unsafe {
            RegSetValueExW(
                hkey,
                null(),
                0,
                REG_SZ,
                value.as_ptr() as *const u8,
                (value.len() * 2) as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if set_status != 0 {
            return Err(format!("RegSetValueExW 失败 (code {set_status})"));
        }
        Ok(())
    }

    pub fn write_firefox_registry_key(manifest_path: &std::path::Path) -> Result<(), String> {
        write_registry_host_key("Mozilla", manifest_path)
    }

    pub fn write_chromium_registry_keys(manifest_path: &std::path::Path) -> Result<(), String> {
        for vendor in [
            "Google\\Chrome",
            "Microsoft\\Edge",
            "BraveSoftware\\Brave-Browser",
            "Chromium",
        ] {
            write_registry_host_key(vendor, manifest_path)?;
        }
        Ok(())
    }

    fn registry_vendor_points_to(vendor_prefix: &str, expected: &std::path::Path) -> bool {
        let subkey = wide_null(&format!(
            "Software\\{vendor_prefix}\\NativeMessagingHosts\\{NATIVE_HOST_NAME}"
        ));
        let mut hkey: isize = 0;
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } != 0
        {
            return false;
        }
        let mut buf = [0u16; 1024];
        let mut bytes = (buf.len() * 2) as u32;
        let mut kind = 0u32;
        let ok = unsafe {
            RegQueryValueExW(
                hkey,
                null(),
                null_mut(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut bytes,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if ok != 0 || kind != REG_SZ || bytes < 2 {
            return false;
        }
        let len = (bytes as usize / 2).saturating_sub(1);
        let actual = String::from_utf16_lossy(&buf[..len]);
        actual
            .trim_end_matches('\0')
            .eq_ignore_ascii_case(&expected.to_string_lossy())
    }

    pub fn registry_points_to(expected: &std::path::Path) -> bool {
        registry_vendor_points_to("Mozilla", expected)
    }

    pub fn chromium_registry_points_to(expected: &std::path::Path) -> bool {
        registry_vendor_points_to("Google\\Chrome", expected)
            && registry_vendor_points_to("Microsoft\\Edge", expected)
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buf: u32,
            in_buf: u32,
            default_timeout: u32,
            security: *const c_void,
        ) -> Handle;
        fn ConnectNamedPipe(pipe: Handle, overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(pipe: Handle) -> i32;
        fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
        fn GetNamedPipeClientProcessId(pipe: Handle, client_pid: *mut u32) -> i32;
        fn GetNamedPipeServerProcessId(pipe: Handle, server_pid: *mut u32) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn ReadFile(
            file: Handle,
            buf: *mut c_void,
            to_read: u32,
            read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buf: *const c_void,
            to_write: u32,
            written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: Handle, overlapped: *const Overlapped) -> i32;
        fn CreateEventW(
            security: *const c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        fn SetEvent(event: Handle) -> i32;
        fn ResetEvent(event: Handle) -> i32;
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const Handle,
            wait_all: i32,
            millis: u32,
        ) -> u32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(pid: u32, session_id: *mut u32) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            key: isize,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            security: *const c_void,
            result: *mut isize,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            key: isize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegSetValueExW(
            key: isize,
            value_name: *const u16,
            reserved: u32,
            kind: u32,
            data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            key: isize,
            value_name: *const u16,
            reserved: *mut u32,
            kind: *mut u32,
            data: *mut u8,
            cb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(key: isize) -> i32;
    }

    #[cfg(test)]
    pub(super) mod pipe_tests {
        use super::*;

        #[test]
        fn named_pipe_bridge_supports_rpc_and_realtime_broadcast() {
            let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
            let pipe_name = pipe_name_for_scope(&tag);
            let (tx, mut rx) = mpsc::unbounded();
            let server = BridgeServer::start_with(
                &pipe_name,
                tx,
                Arc::new(|_| PeerVerdict::Trusted {
                    browser: "firefox.exe".into(),
                }),
            )
            .expect("bridge server starts");

            // Spawn a responder thread that echoes ping requests.
            let responder_handle = std::thread::spawn(move || {
                while let Some(ev) = futures::executor::block_on(rx.next()) {
                    if let InboundBridgeEvent::Request {
                        request,
                        responder,
                        browser,
                    } = ev
                    {
                        // The verified browser travels with every request.
                        assert_eq!(browser, "firefox.exe");
                        let out = serde_json::to_vec(&json!({
                            "id": request.id,
                            "ok": true,
                            "echo": request.kind,
                        }))
                        .unwrap();
                        let _ = responder.send(out);
                        break;
                    }
                }
            });

            let wide = wide_null(&pipe_name);
            let client = connect_pipe_once(&wide).expect("client connects to named pipe");
            let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            let read_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });

            let req_bytes = serde_json::to_vec(&json!({
                "id": 7,
                "type": "ping",
                "payload": {}
            }))
            .unwrap();
            unsafe {
                write_pipe_frame(client.0, write_ev.0, &req_bytes).expect("client writes request");
            }
            let reply_bytes =
                unsafe { read_pipe_frame(client.0, read_ev.0).expect("client reads reply") };
            let reply: Value = serde_json::from_slice(&reply_bytes).unwrap();
            assert_eq!(reply["id"], 7);
            assert_eq!(reply["echo"], "ping");

            // Verify server-initiated push broadcast (`state_changed`) arrives immediately.
            let push_bytes = serde_json::to_vec(&json!({
                "type": "event",
                "event": "state_changed",
                "data": { "session": "locked" }
            }))
            .unwrap();
            server.broadcast(&push_bytes);
            let pushed =
                unsafe { read_pipe_frame(client.0, read_ev.0).expect("client reads broadcast") };
            let pushed_json: Value = serde_json::from_slice(&pushed).unwrap();
            assert_eq!(pushed_json["event"], "state_changed");
            assert_eq!(pushed_json["data"]["session"], "locked");

            responder_handle.join().unwrap();
            server.stop();
        }

        #[test]
        fn bridge_disconnects_a_client_that_was_not_started_by_a_browser() {
            let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
            let pipe_name = pipe_name_for_scope(&tag);
            let (tx, mut rx) = mpsc::unbounded();
            // The production verifier. This test binary is its own image, so
            // only the "started by a known browser" rule can reject it.
            let server = BridgeServer::start(&pipe_name, tx).expect("bridge server starts");

            // Answer any request that reaches the application, so a regression
            // fails the assertion below instead of blocking the client read.
            let responder_handle = std::thread::spawn(move || {
                while let Some(ev) = futures::executor::block_on(rx.next()) {
                    if let InboundBridgeEvent::Request {
                        request, responder, ..
                    } = ev
                    {
                        let _ = responder.send(
                            serde_json::to_vec(&json!({ "id": request.id, "ok": true })).unwrap(),
                        );
                    }
                }
            });

            let wide = wide_null(&pipe_name);
            let client = connect_pipe_once(&wide).expect("client connects to named pipe");
            let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            let read_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            let req_bytes = serde_json::to_vec(&json!({
                "id": 8,
                "type": "get_credentials",
                "payload": {}
            }))
            .unwrap();
            // The server may disconnect before the request is even written.
            let _ = unsafe { write_pipe_frame(client.0, write_ev.0, &req_bytes) };
            let reply = unsafe { read_pipe_frame(client.0, read_ev.0) };
            assert!(
                reply.is_err(),
                "a client that is not the native-host relay must not be answered"
            );
            assert_eq!(server.rejection_summary(), Some((1, "parentNotBrowser")));
            drop(client);
            server.stop();
            responder_handle.join().unwrap();
        }

        #[test]
        fn relay_shares_the_pipe_only_with_a_server_running_this_image() {
            let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
            let pipe_name = pipe_name_for_scope(&tag);
            let (tx, rx) = mpsc::unbounded();
            // Keep the test pipe connected until the client has checked its
            // owner. Immediate rejection can disconnect it before Windows
            // answers GetNamedPipeServerProcessId, even for our own process.
            let (checked, wait) = std::sync::mpsc::sync_channel::<()>(1);
            let wait = Mutex::new(wait);
            let server = BridgeServer::start_with(
                &pipe_name,
                tx,
                Arc::new(move |_| {
                    let _ = wait
                        .lock()
                        .unwrap()
                        .recv_timeout(std::time::Duration::from_secs(5));
                    PeerVerdict::Untrusted("testPeer")
                }),
            )
            .expect("bridge server starts");

            let client = connect_pipe_once(&wide_null(&pipe_name)).expect("client connects");
            // This test process owns the pipe and is also the reference image.
            assert!(pipe_server_is_our_image(client.0));
            // Anything that is not a pipe owned by a process cannot vouch for it.
            assert!(!pipe_server_is_our_image(null_mut()));
            checked.send(()).unwrap();
            drop(client);
            server.stop();
            drop(rx);
        }
    }
}

#[cfg(unix)]
mod unix_pipe {
    use super::*;
    use std::{
        fs::DirBuilder,
        net::Shutdown,
        os::unix::{
            fs::{DirBuilderExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::Path,
        sync::atomic::AtomicUsize,
    };

    fn ensure_secure_socket_parent(socket_path: &Path) -> Result<(), String> {
        let parent = socket_path
            .parent()
            .ok_or_else(|| "无效的 Unix Socket 路径".to_owned())?;
        if !parent.exists() {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(parent)
                .map_err(|e| format!("无法创建桥接运行时目录：{e}"))?;
        }
        let meta = std::fs::symlink_metadata(parent)
            .map_err(|e| format!("读取桥接运行时目录元数据失败：{e}"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("桥接运行时目录不是合法的独立目录".into());
        }
        let own_uid = unsafe { libc::geteuid() };
        if meta.uid() != own_uid {
            return Err("桥接运行时目录归属 UID 不匹配".into());
        }
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        Ok(())
    }

    /// The client has to belong to this user and pass the injected verifier.
    /// The PID comes from the kernel, not from the peer.
    fn client_verdict(stream: &UnixStream, verifier: &PeerVerifier) -> PeerVerdict {
        match peer::peer_credentials(stream) {
            Some((pid, uid)) if uid == unsafe { libc::geteuid() } => verifier(pid),
            _ => PeerVerdict::Untrusted("uidMismatch"),
        }
    }

    /// The desktop gets PINs, submitted passwords and clipboard text, so a
    /// socket created by some other program must not see any of it.
    fn server_is_our_image(stream: &UnixStream, reference: &peer::ReferenceImage) -> bool {
        peer::peer_credentials(stream)
            .filter(|(_, uid)| *uid == unsafe { libc::geteuid() })
            .and_then(|(pid, _)| inspect_process(pid, reference).ok())
            .is_some_and(|facts| matches!(judge_server(&facts), PeerVerdict::Trusted { .. }))
    }

    struct UnixClientWriter {
        raw: UnixStream,
        write_lock: Mutex<UnixStream>,
    }

    impl UnixClientWriter {
        fn new(stream: UnixStream) -> io::Result<Self> {
            let writer = stream.try_clone()?;
            Ok(Self {
                raw: stream,
                write_lock: Mutex::new(writer),
            })
        }

        fn send(&self, payload: &[u8]) -> bool {
            let Ok(mut guard) = self.write_lock.lock() else {
                return false;
            };
            write_native_frame(&mut *guard, payload).is_ok()
        }

        fn shutdown(&self) {
            let _ = self.raw.shutdown(Shutdown::Both);
        }
    }

    pub struct BridgeServer {
        socket_path: PathBuf,
        stop_flag: Arc<AtomicBool>,
        clients: Arc<Mutex<Vec<Arc<UnixClientWriter>>>>,
        client_count: Arc<AtomicUsize>,
        rejected: Arc<AtomicUsize>,
        last_rejection: Arc<Mutex<Option<&'static str>>>,
    }

    impl BridgeServer {
        pub fn start(
            pipe_name: &str,
            inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
        ) -> Result<Self, String> {
            Self::start_with(pipe_name, inbound, desktop_peer_verifier())
        }

        /// `verifier` decides per connecting PID whether the client may use the
        /// bridge. An untrusted client is disconnected before any of its bytes
        /// are read.
        pub fn start_with(
            pipe_name: &str,
            inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
            verifier: PeerVerifier,
        ) -> Result<Self, String> {
            let socket_path = PathBuf::from(pipe_name);
            ensure_secure_socket_parent(&socket_path)?;
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path)
                .map_err(|e| format!("监听 Unix Socket 失败：{e}"))?;
            let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

            let stop_flag = Arc::new(AtomicBool::new(false));
            let clients: Arc<Mutex<Vec<Arc<UnixClientWriter>>>> = Arc::new(Mutex::new(Vec::new()));
            let client_count = Arc::new(AtomicUsize::new(0));
            let rejected = Arc::new(AtomicUsize::new(0));
            let last_rejection: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));

            let stop_bg = stop_flag.clone();
            let clients_bg = clients.clone();
            let count_bg = client_count.clone();
            let rejected_bg = rejected.clone();
            let last_rejection_bg = last_rejection.clone();

            std::thread::Builder::new()
                .name("bw-browser-bridge".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    for incoming in listener.incoming() {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        let Ok(stream) = incoming else {
                            if stop_bg.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                            continue;
                        };
                        // An untrusted client is shut down before any of its
                        // bytes are read.
                        let browser = match peer_browser(client_verdict(&stream, &verifier)) {
                            Ok(browser) => browser,
                            Err(reason) => {
                                rejected_bg.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut last) = last_rejection_bg.lock() {
                                    *last = Some(reason);
                                }
                                let _ = stream.shutdown(Shutdown::Both);
                                continue;
                            }
                        };
                        // Every client owns a thread; a flood must not exhaust them.
                        if clients_bg
                            .lock()
                            .is_ok_and(|clients| clients.len() >= MAX_BRIDGE_CLIENTS)
                        {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let Ok(mut reader_stream) = stream.try_clone() else {
                            continue;
                        };
                        let Ok(writer_raw) = UnixClientWriter::new(stream) else {
                            continue;
                        };
                        let writer = Arc::new(writer_raw);
                        if let Ok(mut list) = clients_bg.lock() {
                            list.push(writer.clone());
                            let len = list.len();
                            count_bg.store(len, Ordering::Release);
                            let _ = inbound.unbounded_send(InboundBridgeEvent::ClientCount(len));
                        }

                        let inbound_client = inbound.clone();
                        let clients_cleanup = clients_bg.clone();
                        let count_cleanup = count_bg.clone();
                        let stop_client = stop_bg.clone();
                        std::thread::Builder::new()
                            .name("bw-browser-client".into())
                            .stack_size(256 * 1024)
                            .spawn(move || {
                                while !stop_client.load(Ordering::Acquire) {
                                    let Ok(Some(frame)) = read_native_frame(&mut reader_stream)
                                    else {
                                        break;
                                    };
                                    let Ok(req) = serde_json::from_slice::<WireRequest>(&frame)
                                    else {
                                        continue;
                                    };
                                    let (tx, rx) = oneshot::channel::<Vec<u8>>();
                                    if inbound_client
                                        .unbounded_send(InboundBridgeEvent::Request {
                                            request: req,
                                            responder: tx,
                                            browser: browser.clone(),
                                        })
                                        .is_err()
                                    {
                                        break;
                                    }
                                    if let Ok(reply) = futures::executor::block_on(rx)
                                        && !writer.send(&reply)
                                    {
                                        break;
                                    }
                                }
                                writer.shutdown();
                                if let Ok(mut list) = clients_cleanup.lock() {
                                    list.retain(|item| !Arc::ptr_eq(item, &writer));
                                    let len = list.len();
                                    count_cleanup.store(len, Ordering::Release);
                                    let _ = inbound_client
                                        .unbounded_send(InboundBridgeEvent::ClientCount(len));
                                }
                            })
                            .ok();
                    }
                })
                .map_err(|e| e.to_string())?;

            Ok(Self {
                socket_path,
                stop_flag,
                clients,
                client_count,
                rejected,
                last_rejection,
            })
        }

        /// How many connections were refused since the server started, and why
        /// the most recent one was. Carries no data about the peer.
        pub fn rejection_summary(&self) -> Option<(usize, &'static str)> {
            let rejected = self.rejected.load(Ordering::Relaxed);
            let last = self.last_rejection.lock().ok().and_then(|last| *last);
            Some((rejected, last?))
        }

        pub fn client_count(&self) -> usize {
            self.client_count.load(Ordering::Acquire)
        }

        pub fn broadcast(&self, payload: &[u8]) {
            let snapshot: Vec<Arc<UnixClientWriter>> = self
                .clients
                .lock()
                .map(|list| list.clone())
                .unwrap_or_default();
            for client in snapshot {
                let _ = client.send(payload);
            }
        }

        pub fn stop(&self) {
            self.stop_flag.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.socket_path);
            let _ = std::fs::remove_file(&self.socket_path);
            if let Ok(mut list) = self.clients.lock() {
                for client in list.drain(..) {
                    client.shutdown();
                }
            }
            self.client_count.store(0, Ordering::Release);
        }
    }

    impl Drop for BridgeServer {
        impl_drop_stop!();
    }

    macro_rules! impl_drop_stop {
        () => {
            fn drop(&mut self) {
                self.stop();
            }
        };
    }
    use impl_drop_stop;

    fn spawn_desktop_app() {
        if let Ok(cur) = std::env::current_exe()
            && let Some(dir) = cur.parent()
        {
            for candidate in [dir.join("bytewarden-gpui-preview"), dir.join("bytewarden")] {
                if candidate.is_file() {
                    let _ = std::process::Command::new(candidate).spawn();
                    return;
                }
            }
        }
        let _ = std::process::Command::new("bytewarden-gpui-preview").spawn();
    }

    pub fn run_stdio_relay(pipe_name: &str) -> io::Result<()> {
        let sock_path = PathBuf::from(pipe_name);
        let stdout_mutex = Arc::new(Mutex::new(io::stdout()));
        let reference = peer::ReferenceImage::current_exe();

        let try_attach = |stdout_mutex: &Arc<Mutex<io::Stdout>>| -> Option<UnixStream> {
            let stream = UnixStream::connect(&sock_path).ok()?;
            if !server_is_our_image(&stream, &reference) {
                return None;
            }
            let mut reader = stream.try_clone().ok()?;
            let stdout_reader = stdout_mutex.clone();
            std::thread::Builder::new()
                .name("bw-relay-reader".into())
                .stack_size(192 * 1024)
                .spawn(move || {
                    while let Ok(Some(frame)) = read_native_frame(&mut reader) {
                        let Ok(mut out) = stdout_reader.lock() else {
                            break;
                        };
                        if write_native_frame(&mut *out, &frame).is_err() {
                            break;
                        }
                    }
                    if let Ok(mut out) = stdout_reader.lock() {
                        let offline = serde_json::to_vec(&json!({
                            "type": "event",
                            "event": "state_changed",
                            "data": {
                                "desktopRunning": false,
                                "enabled": true,
                                "session": "offline",
                                "accountEmail": Value::Null,
                                "helloEnabled": false,
                                "biometricGate": false,
                                "itemCount": 0,
                            }
                        }))
                        .unwrap_or_default();
                        let _ = write_native_frame(&mut *out, &offline);
                    }
                })
                .ok()?;
            Some(stream)
        };

        let mut active_stream = try_attach(&stdout_mutex);
        let mut stdin = io::stdin().lock();
        while let Some(frame) = read_native_frame(&mut stdin)? {
            if let Some(stream) = active_stream.as_mut()
                && write_native_frame(stream, &frame).is_ok()
            {
                continue;
            }
            active_stream = try_attach(&stdout_mutex);
            if let Some(stream) = active_stream.as_mut()
                && write_native_frame(stream, &frame).is_ok()
            {
                continue;
            }

            let parsed = serde_json::from_slice::<WireRequest>(&frame).ok();
            let req_id = parsed.as_ref().map_or(0, |r| r.id);
            let kind = parsed.as_ref().map_or("", |r| r.kind.as_str());
            if matches!(kind, "launch_desktop" | "focus_desktop") {
                spawn_desktop_app();
                for _ in 0..25 {
                    std::thread::sleep(Duration::from_millis(200));
                    active_stream = try_attach(&stdout_mutex);
                    if active_stream.is_some() {
                        break;
                    }
                }
                if let Some(stream) = active_stream.as_mut() {
                    let focus_req = serde_json::to_vec(&json!({
                        "id": req_id,
                        "type": "focus_desktop",
                        "payload": {}
                    }))
                    .unwrap_or_default();
                    if write_native_frame(stream, &focus_req).is_ok() {
                        continue;
                    }
                }
            }

            let offline_reply = if matches!(
                kind,
                "ping" | "get_status" | "launch_desktop" | "focus_desktop"
            ) {
                serde_json::to_vec(&json!({
                    "id": req_id,
                    "ok": true,
                    "data": {
                        "desktopRunning": false,
                        "enabled": true,
                        "session": "offline",
                        "accountEmail": Value::Null,
                        "helloEnabled": false,
                        "biometricGate": false,
                        "itemCount": 0,
                    }
                }))
                .unwrap_or_default()
            } else {
                serde_json::to_vec(&json!({
                    "id": req_id,
                    "ok": false,
                    "error": "desktopOffline",
                    "message": "Bytewarden 桌面端未运行，请点击启动桌面端"
                }))
                .unwrap_or_default()
            };
            if let Ok(mut out) = stdout_mutex.lock() {
                write_native_frame(&mut *out, &offline_reply)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod pipe_tests {
        use super::*;

        #[test]
        fn unix_socket_bridge_supports_rpc_and_realtime_broadcast() {
            let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
            let sock_path = pipe_name_for_scope(&tag);
            let (tx, mut rx) = mpsc::unbounded();
            let server = BridgeServer::start_with(
                &sock_path,
                tx,
                Arc::new(|_| PeerVerdict::Trusted {
                    browser: "firefox".into(),
                }),
            )
            .expect("unix bridge server starts");

            let responder_handle = std::thread::spawn(move || {
                while let Some(ev) = futures::executor::block_on(rx.next()) {
                    if let InboundBridgeEvent::Request {
                        request,
                        responder,
                        browser,
                    } = ev
                    {
                        // The verified browser travels with every request.
                        assert_eq!(browser, "firefox");
                        let out = serde_json::to_vec(&json!({
                            "id": request.id,
                            "ok": true,
                            "echo": request.kind,
                        }))
                        .unwrap();
                        let _ = responder.send(out);
                        break;
                    }
                }
            });

            let mut client = UnixStream::connect(&sock_path).expect("client connects");
            let req_bytes = serde_json::to_vec(&json!({
                "id": 7,
                "type": "ping",
                "payload": {}
            }))
            .unwrap();
            write_native_frame(&mut client, &req_bytes).unwrap();
            let reply_bytes = read_native_frame(&mut client).unwrap().unwrap();
            let reply: Value = serde_json::from_slice(&reply_bytes).unwrap();
            assert_eq!(reply["id"], 7);
            assert_eq!(reply["echo"], "ping");

            let push_bytes = serde_json::to_vec(&json!({
                "type": "event",
                "event": "state_changed",
                "data": { "session": "locked" }
            }))
            .unwrap();
            server.broadcast(&push_bytes);
            let pushed = read_native_frame(&mut client).unwrap().unwrap();
            let pushed_json: Value = serde_json::from_slice(&pushed).unwrap();
            assert_eq!(pushed_json["event"], "state_changed");
            assert_eq!(pushed_json["data"]["session"], "locked");

            responder_handle.join().unwrap();
            server.stop();
        }
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "browser_bridge_security_tests.rs"]
mod security_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_frame_roundtrip_and_bounds_check() {
        let mut buf = Vec::new();
        let msg = br#"{"id":1,"type":"get_status"}"#;
        write_native_frame(&mut buf, msg).unwrap();
        assert_eq!(buf.len(), 4 + msg.len());

        let mut cursor = io::Cursor::new(buf);
        let decoded = read_native_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_native_frame(&mut cursor).unwrap().is_none());

        // Reject oversized frames (> 256 KB).
        let huge = ((MAX_FRAME_BYTES as u32) + 1).to_le_bytes();
        let mut bad = io::Cursor::new(huge.to_vec());
        assert!(read_native_frame(&mut bad).is_err());
    }

    #[test]
    fn domain_matching_handles_subdomains_and_multipart_tlds_safely() {
        assert_eq!(
            extract_url_host("https://Login.GitHub.com:443/session?x=1").as_deref(),
            Some("login.github.com")
        );
        assert_eq!(extract_url_host("about:debugging"), None);
        assert_eq!(extract_url_host("moz-extension://abc/popup.html"), None);

        // Exact host > subdomain match > unrelated domain.
        assert_eq!(domain_match_score("github.com", "github.com", false), 100);
        assert_eq!(
            domain_match_score("gist.github.com", "login.github.com", true),
            85
        );
        assert_eq!(domain_match_score("evilgithub.com", "github.com", false), 0);

        // Multi-part public suffixes (.co.uk, .com.cn) must NEVER match sibling tenants!
        assert_eq!(domain_match_score("a.co.uk", "b.co.uk", false), 0);
        assert_eq!(
            domain_match_score("login.bbc.co.uk", "bbc.co.uk", false),
            80
        );
        assert_eq!(domain_match_score("a.com.cn", "b.com.cn", false), 0);
        for (left, right) in [
            ("alice.github.io", "bob.github.io"),
            ("alice.appspot.com", "bob.appspot.com"),
            ("alice.vercel.app", "bob.vercel.app"),
            ("alice.s3.amazonaws.com", "bob.s3.amazonaws.com"),
            ("a.k12.ca.us", "b.k12.ca.us"),
        ] {
            assert_eq!(
                domain_match_score(left, right, false),
                0,
                "{left} / {right}"
            );
        }
        assert_eq!(
            domain_match_score("login.alice.github.io", "alice.github.io", false),
            80
        );
        assert_eq!(
            domain_match_score("passport.jd.com.cn", "jd.com.cn", false),
            80
        );
    }

    #[test]
    fn firefox_and_chromium_native_manifests_match_browser_schemas() {
        let shim = std::path::Path::new("/opt/bytewarden/bytewarden-native-host");
        let ff = build_firefox_host_manifest(shim);
        assert_eq!(ff["name"], NATIVE_HOST_NAME);
        assert_eq!(ff["type"], "stdio");
        assert_eq!(ff["allowed_extensions"][0], FIREFOX_EXTENSION_ID);
        assert!(ff.get("allowed_origins").is_none());

        let cr = build_chromium_host_manifest(shim);
        assert_eq!(cr["name"], NATIVE_HOST_NAME);
        assert_eq!(cr["type"], "stdio");
        assert_eq!(
            cr["allowed_origins"],
            json!([format!(
                "chrome-extension://{DEFAULT_CHROMIUM_EXTENSION_ID}/"
            )]),
            "only the built-in extension is allowed"
        );
        assert!(cr.get("allowed_extensions").is_none());
    }
    #[test]
    fn sensitive_requests_need_an_https_host_without_userinfo() {
        assert_eq!(
            secure_page_host("https://login.example:8443/").as_deref(),
            Some("login.example")
        );
        for url in [
            "http://login.example",
            "https://user@login.example",
            "about:blank",
            "login.example",
        ] {
            assert_eq!(secure_page_host(url), None);
        }
    }

    #[test]
    fn the_dialog_shows_the_scheme_host_and_port_of_the_requesting_page() {
        assert_eq!(
            web_origin("HTTPS://Example.COM:8443/Path?query=1#hash").as_deref(),
            Some("https://example.com:8443")
        );
        assert_eq!(
            web_origin("http://192.168.1.5/login").as_deref(),
            Some("http://192.168.1.5")
        );
        assert_eq!(
            web_origin("http://[::1]:8080/login").as_deref(),
            Some("http://[::1]:8080")
        );
        // Credentials in the address are not part of what is shown.
        assert_eq!(
            web_origin("https://user@example.com/").as_deref(),
            Some("https://example.com")
        );
        for raw in [
            "",
            "about:blank",
            "javascript:alert(1)",
            "moz-extension://abc/popup.html",
            "file:///etc/passwd",
            // A bare host is not an address a request can be bound to.
            "example.com",
        ] {
            assert_eq!(web_origin(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn password_checks_are_rationed_per_site() {
        let start = std::time::Instant::now();
        let mut limiter = SaveCheckLimiter::default();
        for _ in 0..SAVE_CHECK_LIMIT {
            assert!(limiter.allow("example.com", start));
        }
        assert!(
            !limiter.allow("example.com", start),
            "the next check inside the minute is refused"
        );
        assert!(
            limiter.allow("other.example", start),
            "another site has its own allowance"
        );
        assert!(
            limiter.allow(
                "example.com",
                start + SAVE_CHECK_WINDOW + std::time::Duration::from_secs(1)
            ),
            "the allowance returns with a new window"
        );
        // A clock that jumps backwards leaves the site throttled rather than reset.
        let mut limiter = SaveCheckLimiter::default();
        for _ in 0..SAVE_CHECK_LIMIT {
            assert!(limiter.allow("example.com", start));
        }
        assert!(!limiter.allow("example.com", start - std::time::Duration::from_secs(3600)));
    }

    #[test]
    fn a_password_change_has_to_name_the_page_it_comes_from() {
        let (request, page) = BrowserWriteRequest::parse(
            "update_login_password",
            &json!({ "id": " item ", "password": "synthetic-new", "tabUrl": "https://example.com/login" }),
        )
        .unwrap();
        assert!(matches!(
            request,
            BrowserWriteRequest::UpdatePassword { ref item_id, .. } if item_id == "item"
        ));
        assert_eq!(page, "https://example.com/login");
        for payload in [
            json!({ "id": "item", "password": "" }),
            json!({ "id": " ", "password": "synthetic-new" }),
            // An extension too old to name the page cannot have its request bound.
            json!({ "id": "item", "password": "synthetic-new" }),
            json!({ "id": "item", "password": "synthetic-new", "tabUrl": "about:blank" }),
        ] {
            assert!(
                BrowserWriteRequest::parse("update_login_password", &payload).is_err(),
                "{payload}"
            );
        }

        // A new login is described by the site it is saved for.
        let (request, page) = BrowserWriteRequest::parse(
            "create_login",
            &json!({ "uri": "example.com", "username": " user " }),
        )
        .unwrap();
        assert!(matches!(
            request,
            BrowserWriteRequest::Create { ref name, .. } if name == "example.com"
        ));
        assert_eq!(page, "example.com");
    }
}
