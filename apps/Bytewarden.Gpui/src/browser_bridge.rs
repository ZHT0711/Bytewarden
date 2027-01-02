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

use std::{sync::Arc, time::Duration};

use bytewarden_core::desktop::{self, Draft, DraftUri, Item, Request, Session, Totp};
use futures::{
    StreamExt,
    channel::{mpsc, oneshot},
};
use gpui::{Context, Entity, Task, Window, prelude::*};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::{VaultPreview, input::Input, ui as app_ui};

#[cfg(test)]
use self::manifest::{build_chromium_host_manifest, build_firefox_host_manifest};
use self::manifest::{is_firefox_host_registered, user_home_dir};
pub use self::manifest::{
    maybe_run_native_messaging_cli, open_staged_extension_directory, register_firefox_native_host,
};
#[cfg(test)]
use self::matching::{contains_ignore_case, pipe_name_for_scope};
use self::matching::{
    domain_match_score, extract_url_host, read_native_frame, secure_page_host, single_login,
    web_origin, write_native_frame,
};
use self::peer::{PeerVerdict, inspect_process, judge_client, judge_server};

mod extension;
mod manifest;
mod matching;
mod peer;
mod pipe_common;
mod ui;
#[cfg(unix)]
mod unix_pipe;
#[cfg(windows)]
mod win_pipe;

pub const NATIVE_HOST_NAME: &str = "com.bytewarden.desktop";
pub const FIREFOX_EXTENSION_ID: &str = "bytewarden@zht0711.github.io";
pub const DEFAULT_CHROMIUM_EXTENSION_ID: &str = "ngeifpkgffpohaikdeghckojcppkblmn";
pub const DEFAULT_CHROMIUM_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyoXYnBob2p8rYPolUEA/8sguodlSKPUqvqC4qgKEm7fY2XCpbFenbL7qlpzFFrN3Bt6pkwP4FiULgf8IJ5r+RHz6PSab9XVAVORUoM93LWRkV/l06fSkwsHBlbUj4bNeNTKHrTMCWplltmlRooFAYI+/8OiW2I70yKV1HyMue6q48YEhxQXDJiDU/jK4EncTV/syXKehrohQ8+wKy7DesD8P4kZj4COBoKybdR96A5tsfuAMqCdracXV0qTg8smHbe+h+wH2GYDlMCaEUKAy7hE6whRLxhbtBC6HI4Indv38Z+XDRmHUxO10qOfKZZqJH5ovQJHKlXcx5quqFqsqTQIDAQAB";
/// Each connected relay owns a reader thread. One browser profile connects
/// once, so this is far above any legitimate count.
const MAX_BRIDGE_CLIENTS: usize = 16;

#[cfg(unix)]
use unix_pipe as ipc_pipe;
#[cfg(windows)]
use win_pipe as ipc_pipe;
#[cfg(windows)]
pub(crate) use win_pipe::ssh_pipe;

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
    pub has_totp: bool,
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
            has_totp: item.has_totp,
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
    pub(super) write: Option<Box<BrowserWrite>>,
}

/// A vault change asked for by the extension. It is carried out only after the
/// user allows it in the approval dialog.
pub(super) struct BrowserWrite {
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
            match ipc_pipe::BridgeServer::start(&matching::default_pipe_name(), tx) {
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
                    eprintln!("[bytewarden-bridge] bridge service startup failed: {err}");
                    self.set_notice(
                        crate::client::Notice::error(err)
                            .with_action(crate::client::NoticeAction::OpenSettings),
                    );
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
                        this.refresh_search_index();
                        let Some(overview) = &this.client.overview else {
                            return Self::serialize_ok(
                                id,
                                json!({ "tabMatches": [], "results": [] }),
                            );
                        };
                        let (tab_matches, results) = query_logins_indexed(
                            &overview.items,
                            &mut this.search_index,
                            &url,
                            &query,
                            limit,
                        );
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
                        .map(|mutation| (mutation.id.clone().unwrap_or_default(), mutation))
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
        result: Result<(String, desktop::Mutation), (String, String)>,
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
            Ok((id, mutation)) => {
                self.accept_mutation(mutation);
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
                    app_ui::toast::ToastKind::Success,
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

/// Pure, indexed login query for the browser bridge. Reuses `vault_list::Index`
/// for O(K) exact-host bucket lookup, allocation-free pre-lowercased slice
/// sorting and matching, and bounded early exit at `limit`.
pub(super) fn query_logins_indexed(
    items: &[Item],
    index: &mut crate::vault_list::Index,
    url: &str,
    query: &str,
    limit: usize,
) -> (Vec<BridgeItemSummary>, Vec<BridgeItemSummary>) {
    let tab_host = secure_page_host(url);
    let tab_matches = if let Some(th) = tab_host.as_deref() {
        let mut matched: Vec<(u32, usize)> = index
            .login_indices_for_host(items, th)
            .iter()
            .filter_map(|&idx| {
                let item = &items[idx];
                let ih = item.website_host.as_deref()?;
                let score = domain_match_score(th, ih, item.favorite);
                (score > 0).then_some((score, idx))
            })
            .collect();
        matched.sort_by(|a, b| {
            b.0.cmp(&a.0).then_with(|| {
                let (name_a, _, _) = index.item_slices(a.1, &items[a.1]);
                let (name_b, _, _) = index.item_slices(b.1, &items[b.1]);
                name_a.cmp(name_b)
            })
        });
        matched
            .into_iter()
            .take(limit)
            .map(|(_, idx)| BridgeItemSummary::from_item(&items[idx]))
            .collect()
    } else {
        Vec::new()
    };

    let mut results = Vec::new();
    if !query.is_empty() {
        for (idx, item) in items.iter().enumerate() {
            if item.deleted || item.restricted || item.item_type != 1 {
                continue;
            }
            let (name, subtitle, host) = index.item_slices(idx, item);
            if name.contains(query)
                || subtitle.contains(query)
                || (!host.is_empty() && host.contains(query))
            {
                results.push(BridgeItemSummary::from_item(item));
                if results.len() >= limit {
                    break;
                }
            }
        }
    } else if url.is_empty() {
        for item in items {
            if item.deleted || item.restricted || item.item_type != 1 {
                continue;
            }
            results.push(BridgeItemSummary::from_item(item));
            if results.len() >= limit {
                break;
            }
        }
    }

    (tab_matches, results)
}

#[cfg(all(test, feature = "test-support"))]
#[path = "browser_bridge_security_tests.rs"]
mod security_tests;

#[cfg(test)]
mod tests;
