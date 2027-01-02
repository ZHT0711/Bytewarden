//! Browser-based 2FA (WebAuthn, Duo, Organization Duo), Enterprise SSO (PKCE S256),
//! and Login with Device support.
//!
//! Security invariants:
//! - Loopback callback listener binds strictly to `127.0.0.1:0` (ephemeral port).
//! - Every callback validates a cryptographic `state` nonce in constant time.
//! - The listener shuts down immediately after one valid response, cancellation, or timeout.
//! - PKCE uses `S256` with `Zeroizing<String>` verifiers; tokens/codes are never logged.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Mutex, OnceLock},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bw_sdk_core::auth::login::NewAuthRequestResponse;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use super::{
    accounts, auth_client_for_server, auth_server, AuthServer, AuthSession, SESSION_UNLOCKED,
};
use crate::auth_request::{self, RequestError};

const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const MAX_SSO_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;
const CALLBACK_PATH: &str = "/callback";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DuoChallengePayload {
    pub(crate) host: String,
    pub(crate) signature: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TwoFactorChallengeData {
    pub(crate) web_authn: Option<HashMap<String, serde_json::Value>>,
    pub(crate) duo: Option<DuoChallengePayload>,
    pub(crate) organization_duo: Option<DuoChallengePayload>,
}

impl TwoFactorChallengeData {
    pub(crate) fn from_providers(
        providers: &bw_sdk_core::auth::login::response::two_factor::TwoFactorProviders,
    ) -> Self {
        Self {
            web_authn: providers.web_authn.as_ref().map(|w| w.data.clone()),
            duo: providers.duo.as_ref().map(|d| DuoChallengePayload {
                host: d.host.clone(),
                signature: d.signature.clone(),
            }),
            organization_duo: providers
                .organization_duo
                .as_ref()
                .map(|d| DuoChallengePayload {
                    host: d.host.clone(),
                    signature: d.signature.clone(),
                }),
        }
    }
}

pub(crate) struct PkcePair {
    pub(crate) verifier: Zeroizing<String>,
    pub(crate) challenge: String,
}

pub(crate) fn generate_pkce() -> PkcePair {
    let mut raw = Zeroizing::new([0u8; 48]);
    rand::rngs::OsRng.fill_bytes(&mut *raw);
    let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw));
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    PkcePair {
        verifier,
        challenge,
    }
}

pub(crate) fn generate_state_nonce() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *raw);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn web_vault_base_url(server: &AuthServer) -> String {
    if !server.self_hosted {
        if server.api_url.contains("bitwarden.eu") {
            return "https://vault.bitwarden.eu".to_owned();
        }
        return "https://vault.bitwarden.com".to_owned();
    }
    server
        .api_url
        .trim_end_matches('/')
        .strip_suffix("/api")
        .unwrap_or_else(|| server.api_url.trim_end_matches('/'))
        .to_owned()
}

pub(crate) fn webauthn_connector_url(
    server: &AuthServer,
    challenge: &HashMap<String, serde_json::Value>,
    callback_uri: &str,
    state: &str,
) -> Result<String, &'static str> {
    let base = web_vault_base_url(server);
    let payload = serde_json::json!({
        "data": serde_json::to_string(challenge).map_err(|_| "internal")?,
        "callbackUri": callback_uri,
        "state": state,
        "btnText": "Authenticate WebAuthn",
        "btnReturnText": "Return to Bytewarden",
    });
    let encoded = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let mut url =
        Url::parse(&format!("{base}/webauthn-connector.html")).map_err(|_| "validation")?;
    url.query_pairs_mut()
        .append_pair("data", &encoded)
        .append_pair("parent", callback_uri)
        .append_pair("v", "2");
    Ok(url.into())
}

pub(crate) fn duo_connector_url(
    server: &AuthServer,
    duo: &DuoChallengePayload,
    callback_uri: &str,
    state: &str,
) -> Result<String, &'static str> {
    let base = web_vault_base_url(server);
    let payload = serde_json::json!({
        "host": duo.host,
        "signature": duo.signature,
        "callbackUri": callback_uri,
        "state": state,
    });
    let encoded = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let mut url = Url::parse(&format!("{base}/duo-connector.html")).map_err(|_| "validation")?;
    url.query_pairs_mut()
        .append_pair("data", &encoded)
        .append_pair("v", "2");
    Ok(url.into())
}

pub(crate) fn sso_authorize_url(
    server: &AuthServer,
    org_identifier: &str,
    code_challenge: &str,
    state: &str,
    callback_uri: &str,
) -> Result<String, &'static str> {
    let org_identifier = org_identifier.trim();
    if org_identifier.is_empty() || org_identifier.len() > 256 {
        return Err("validation");
    }
    let identity = server.identity_url.trim_end_matches('/');
    let mut url = Url::parse(&format!("{identity}/connect/authorize")).map_err(|_| "validation")?;
    url.query_pairs_mut()
        .append_pair("client_id", "desktop")
        .append_pair("redirect_uri", callback_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", "api offline_access")
        .append_pair("state", state)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("domain_hint", org_identifier)
        .append_pair("response_mode", "query");
    Ok(url.into())
}

pub(crate) struct CallbackResult {
    pub(crate) params: HashMap<String, Zeroizing<String>>,
}

pub(crate) struct LoopbackCallback {
    listener: TcpListener,
    pub(crate) callback_uri: String,
    pub(crate) state: Zeroizing<String>,
}

impl LoopbackCallback {
    pub(crate) async fn bind() -> Result<Self, &'static str> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let listener = TcpListener::bind(addr).await.map_err(|_| "network")?;
        let port = listener.local_addr().map_err(|_| "network")?.port();
        let callback_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
        let state = generate_state_nonce();
        Ok(Self {
            listener,
            callback_uri,
            state,
        })
    }

    /// Waits for a single valid callback carrying the expected cryptographic `state` nonce.
    /// Drops the listener immediately once a valid callback is received.
    pub(crate) async fn wait_once(self) -> Result<CallbackResult, &'static str> {
        let expected_state = self.state;
        let listener = self.listener;
        loop {
            let (mut stream, _) = listener.accept().await.map_err(|_| "network")?;
            let mut buf = Zeroizing::new(vec![0u8; MAX_CALLBACK_REQUEST_BYTES]);
            let mut read = 0usize;
            loop {
                let n = stream.read(&mut buf[read..]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                read += n;
                if read >= MAX_CALLBACK_REQUEST_BYTES
                    || buf[..read].windows(4).any(|w| w == b"\r\n\r\n")
                {
                    break;
                }
            }
            let request_line = std::str::from_utf8(&buf[..read])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            if method != "GET" {
                let _ = write_http_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    "Method not allowed.",
                )
                .await;
                continue;
            }
            let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
                let _ =
                    write_http_response(&mut stream, "400 Bad Request", "Invalid request.").await;
                continue;
            };
            if parsed.path() != CALLBACK_PATH {
                let _ = write_http_response(&mut stream, "404 Not Found", "Not found.").await;
                continue;
            }
            let mut params = HashMap::new();
            for (k, v) in parsed.query_pairs() {
                params.insert(k.into_owned(), Zeroizing::new(v.into_owned()));
            }
            let valid_state = params
                .get("state")
                .is_some_and(|s| constant_time_eq(s.as_bytes(), expected_state.as_bytes()));
            if !valid_state {
                let _ = write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "Invalid or expired authentication state.",
                )
                .await;
                continue;
            }
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "Authentication complete. You may close this browser tab and return to Bytewarden.",
            )
            .await;
            drop(stream);
            drop(listener);
            return Ok(CallbackResult { params });
        }
    }
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Bytewarden</title></head>\
         <body style=\"font-family:system-ui,sans-serif;padding:2rem;text-align:center\">\
         <h2>Bytewarden</h2><p>{message}</p></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

pub(crate) fn open_system_browser(url: &str) -> Result<(), &'static str> {
    let parsed = Url::parse(url).map_err(|_| "validation")?;
    let allowed = parsed.scheme() == "https"
        || (parsed.scheme() == "http" && parsed.host_str() == Some("127.0.0.1"));
    if !allowed {
        return Err("validation");
    }
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let status = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    status.map(|_| ()).map_err(|_| "browserOpenFailed")
}

/// Completes a browser-based 2FA challenge (WebAuthn, Duo, or Organization Duo)
/// by binding a single-use loopback listener, opening the connector URL in the
/// system browser, validating the callback state nonce, and returning the signed
/// 2FA token in a `Zeroizing<String>`.
pub(crate) async fn run_browser_two_factor(
    server: &AuthServer,
    provider: u32,
    challenge: &TwoFactorChallengeData,
    request_id: u64,
) -> Result<Zeroizing<String>, &'static str> {
    let listener = LoopbackCallback::bind().await?;
    let url = match provider {
        7 => {
            let data = challenge.web_authn.as_ref().ok_or("validation")?;
            webauthn_connector_url(server, data, &listener.callback_uri, &listener.state)?
        }
        2 => {
            let duo = challenge.duo.as_ref().ok_or("validation")?;
            duo_connector_url(server, duo, &listener.callback_uri, &listener.state)?
        }
        6 => {
            let duo = challenge
                .organization_duo
                .as_ref()
                .or(challenge.duo.as_ref())
                .ok_or("validation")?;
            duo_connector_url(server, duo, &listener.callback_uri, &listener.state)?
        }
        _ => return Err("validation"),
    };
    open_system_browser(&url)?;
    let callback = match auth_request::run_browser_auth(request_id, listener.wait_once()).await {
        Ok(Ok(cb)) => cb,
        Ok(Err(e)) => return Err(e),
        Err(RequestError::Cancelled) => return Err("cancelled"),
        Err(RequestError::TimedOut) => return Err("timedOut"),
    };
    if callback.params.contains_key("error") {
        return Err("authRejected");
    }
    let token = callback
        .params
        .get("data")
        .or_else(|| callback.params.get("token"))
        .or_else(|| callback.params.get("code"))
        .filter(|t| !t.is_empty())
        .cloned()
        .ok_or("invalidTwoFactor")?;
    Ok(token)
}

#[derive(Deserialize)]
struct SsoTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    #[serde(rename = "Key")]
    key: Option<String>,
    #[serde(rename = "PrivateKey")]
    private_key: Option<String>,
    #[serde(rename = "Kdf")]
    kdf: Option<u32>,
    #[serde(rename = "KdfIterations")]
    kdf_iterations: Option<u32>,
    #[serde(rename = "TwoFactorProviders2")]
    two_factor_providers: Option<serde_json::Value>,
    error: Option<String>,
}

impl Drop for SsoTokenResponse {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.key.zeroize();
        self.private_key.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoExchangeOutcome {
    pub requires_master_password: bool,
    pub requires_two_factor: bool,
    pub kdf: Option<u32>,
    pub kdf_iterations: Option<u32>,
}

/// Exchanges an SSO authorization code + PKCE verifier at the Bitwarden Identity
/// `/connect/token` endpoint and stores tokens in the pending `AuthSession`.
pub(crate) async fn exchange_sso_code(
    server: &AuthServer,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    device_identifier: &str,
) -> Result<
    (
        Zeroizing<String>,
        Zeroizing<String>,
        u64,
        SsoExchangeOutcome,
    ),
    &'static str,
> {
    let token_url = format!(
        "{}/connect/token",
        server.identity_url.trim_end_matches('/')
    );
    let _ = super::risk_client();
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "network")?;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", "desktop"),
        ("code", code),
        ("code_verifier", code_verifier),
        ("redirect_uri", redirect_uri),
        ("scope", "api offline_access"),
        ("deviceType", "2"),
        ("deviceIdentifier", device_identifier),
        ("deviceName", "Bytewarden"),
    ];
    let mut resp = http
        .post(&token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "timedOut"
            } else {
                "network"
            }
        })?;
    let status = resp.status();
    if status.is_redirection() {
        return Err("serverError");
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_SSO_TOKEN_RESPONSE_BYTES as u64)
    {
        return Err("serverError");
    }
    let mut raw_body = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| "serverError")? {
        if raw_body.len().saturating_add(chunk.len()) > MAX_SSO_TOKEN_RESPONSE_BYTES {
            return Err("serverError");
        }
        raw_body.extend_from_slice(&chunk);
    }
    let parsed: SsoTokenResponse = serde_json::from_slice(&raw_body).map_err(|_| "serverError")?;
    if parsed.two_factor_providers.is_some() {
        return Ok((
            Zeroizing::new(String::new()),
            Zeroizing::new(String::new()),
            0,
            SsoExchangeOutcome {
                requires_master_password: true,
                requires_two_factor: true,
                kdf: parsed.kdf,
                kdf_iterations: parsed.kdf_iterations,
            },
        ));
    }
    if !status.is_success() || parsed.error.is_some() {
        return Err(if status.as_u16() == 429 {
            "rateLimited"
        } else if status.as_u16() == 400 || status.as_u16() == 401 {
            "authRejected"
        } else {
            "serverError"
        });
    }
    let access = Zeroizing::new(parsed.access_token.clone().ok_or("serverError")?);
    let refresh = Zeroizing::new(parsed.refresh_token.clone().unwrap_or_default());
    let expires_in = parsed.expires_in.unwrap_or(3600);
    let outcome = SsoExchangeOutcome {
        requires_master_password: parsed.key.is_some() || parsed.private_key.is_some(),
        requires_two_factor: false,
        kdf: parsed.kdf,
        kdf_iterations: parsed.kdf_iterations,
    };
    Ok((access, refresh, expires_in, outcome))
}

pub(crate) async fn run_sso_flow(
    server: &AuthServer,
    org_identifier: &str,
    device_identifier: &str,
    request_id: u64,
) -> Result<
    (
        Zeroizing<String>,
        Zeroizing<String>,
        u64,
        SsoExchangeOutcome,
    ),
    &'static str,
> {
    let listener = LoopbackCallback::bind().await?;
    let pkce = generate_pkce();
    let auth_url = sso_authorize_url(
        server,
        org_identifier,
        &pkce.challenge,
        &listener.state,
        &listener.callback_uri,
    )?;
    let redirect_uri = listener.callback_uri.clone();
    open_system_browser(&auth_url)?;
    let callback = match auth_request::run_browser_auth(request_id, listener.wait_once()).await {
        Ok(Ok(cb)) => cb,
        Ok(Err(e)) => return Err(e),
        Err(RequestError::Cancelled) => return Err("cancelled"),
        Err(RequestError::TimedOut) => return Err("timedOut"),
    };
    if callback.params.contains_key("error") {
        return Err("authRejected");
    }
    let code = callback
        .params
        .get("code")
        .filter(|c| !c.is_empty())
        .cloned()
        .ok_or("authRejected")?;
    match auth_request::run(
        request_id,
        exchange_sso_code(
            server,
            &code,
            &pkce.verifier,
            &redirect_uri,
            device_identifier,
        ),
    )
    .await
    {
        Ok(res) => res,
        Err(RequestError::Cancelled) => Err("cancelled"),
        Err(RequestError::TimedOut) => Err("timedOut"),
    }
}

struct PendingDeviceLogin {
    request_id: u64,
    email: String,
    server: AuthServer,
    server_mode: u32,
    server_url: String,
    device_identifier: String,
    auth_req: NewAuthRequestResponse,
}

static PENDING_DEVICE_LOGIN: OnceLock<Mutex<Option<PendingDeviceLogin>>> = OnceLock::new();

fn pending_device_slot() -> &'static Mutex<Option<PendingDeviceLogin>> {
    PENDING_DEVICE_LOGIN.get_or_init(|| Mutex::new(None))
}

pub(crate) fn clear_pending_device_login() {
    *pending_device_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

pub(crate) fn start_device_login(
    email: &str,
    server_mode: u32,
    server_url: &str,
    device_identifier: &str,
    request_id: u64,
) -> Result<String, &'static str> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Err("validation");
    }
    let server = auth_server(server_mode, server_url).ok_or("validation")?;
    let device_identifier = uuid::Uuid::parse_str(device_identifier)
        .map(|id| id.to_string())
        .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
    let runtime = super::runtime().ok_or("internal")?;
    let mut sessions = accounts::sessions();
    if !auth_request::is_current(request_id) {
        return Err("cancelled");
    }
    if let Err(status) = sessions.can_login(&server, &email) {
        return Err(match status {
            super::ACCOUNT_ALREADY_SIGNED_IN => "alreadySignedIn",
            super::ACCOUNT_LIMIT_REACHED => "accountLimit",
            _ => "failed",
        });
    }
    let pending = auth_client_for_server(
        &mut sessions.pending,
        &server,
        (&email, server_mode, server_url.trim()),
        &device_identifier,
    );
    let result = runtime.block_on(auth_request::run(
        request_id,
        pending
            .client
            .auth()
            .login_device(email.clone(), device_identifier.clone()),
    ));
    let auth_req = match result {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            return Err(match super::login_error_status(&err) {
                super::AUTH_RATE_LIMITED => "rateLimited",
                super::AUTH_NETWORK_ERROR => "network",
                super::AUTH_TIMED_OUT => "timedOut",
                super::AUTH_REJECTED => "authRejected",
                _ => "serverError",
            });
        }
        Err(RequestError::Cancelled) => return Err("cancelled"),
        Err(RequestError::TimedOut) => return Err("timedOut"),
    };
    let fingerprint = auth_req.fingerprint.clone();
    *pending_device_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(PendingDeviceLogin {
        request_id,
        email,
        server,
        server_mode,
        server_url: server_url.trim().to_owned(),
        device_identifier,
        auth_req,
    });
    Ok(fingerprint)
}

pub(crate) fn complete_device_login(request_id: u64) -> Result<bool, &'static str> {
    let pending_req = pending_device_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .ok_or("validation")?;
    let runtime = super::runtime().ok_or("internal")?;
    let mut sessions = accounts::sessions();
    if !auth_request::is_current(request_id) {
        return Err("cancelled");
    }
    let pending_session = auth_client_for_server(
        &mut sessions.pending,
        &pending_req.server,
        (
            &pending_req.email,
            pending_req.server_mode,
            &pending_req.server_url,
        ),
        &pending_req.device_identifier,
    );
    let result = runtime.block_on(auth_request::run(
        request_id,
        pending_session
            .client
            .auth()
            .login_device_complete(pending_req.auth_req),
    ));
    match result {
        Ok(Ok(())) => {
            if !auth_request::is_current(request_id) {
                return Err("cancelled");
            }
            let mut authenticated: AuthSession = sessions.pending.take().ok_or("internal")?;
            authenticated.state = SESSION_UNLOCKED;
            #[cfg(any(windows, unix))]
            authenticated.restore_local_vault(runtime);
            #[cfg(any(windows, unix))]
            super::persist_session_tokens_with_runtime(&authenticated, runtime);
            sessions.activate(authenticated);
            Ok(true)
        }
        Ok(Err(bw_sdk_core::auth::login::LoginError::AuthRequestNotApproved)) => {
            // Note: SDK consumes NewAuthRequestResponse on call; caller informs user it was not yet approved.
            let _ = pending_req.request_id;
            Ok(false)
        }
        Ok(Err(err)) => Err(match super::login_error_status(&err) {
            super::AUTH_RATE_LIMITED => "rateLimited",
            super::AUTH_NETWORK_ERROR => "network",
            super::AUTH_TIMED_OUT => "timedOut",
            super::AUTH_REJECTED => "authRejected",
            _ => "serverError",
        }),
        Err(RequestError::Cancelled) => Err("cancelled"),
        Err(RequestError::TimedOut) => Err("timedOut"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_encoding() {
        let pair = generate_pkce();
        assert!(pair.verifier.len() >= 43 && pair.verifier.len() <= 128);
        assert!(!pair.challenge.contains('='));
        assert!(!pair.challenge.contains('+'));
        assert!(!pair.challenge.contains('/'));
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(pair.verifier.as_bytes()));
        assert_eq!(pair.challenge, expected);
    }

    #[test]
    fn connector_and_sso_urls_include_expected_parameters() {
        let server = AuthServer {
            api_url: "https://api.bitwarden.com".into(),
            identity_url: "https://identity.bitwarden.com".into(),
            self_hosted: false,
        };
        let mut challenge = HashMap::new();
        challenge.insert("challenge".into(), serde_json::json!("abc123"));
        challenge.insert("rpId".into(), serde_json::json!("bitwarden.com"));
        let wa_url = webauthn_connector_url(
            &server,
            &challenge,
            "http://127.0.0.1:4242/callback",
            "state-nonce",
        )
        .unwrap();
        assert!(wa_url.starts_with("https://vault.bitwarden.com/webauthn-connector.html?"));
        assert!(wa_url.contains("v=2"));

        let duo = DuoChallengePayload {
            host: "api-1234.duosecurity.com".into(),
            signature: "TX|sig:APP|sig".into(),
        };
        let duo_url = duo_connector_url(
            &server,
            &duo,
            "http://127.0.0.1:4242/callback",
            "state-nonce",
        )
        .unwrap();
        assert!(duo_url.starts_with("https://vault.bitwarden.com/duo-connector.html?"));

        let sso_url = sso_authorize_url(
            &server,
            "acme-corp",
            "challenge-s256",
            "state-nonce",
            "http://127.0.0.1:4242/callback",
        )
        .unwrap();
        assert!(sso_url.starts_with("https://identity.bitwarden.com/connect/authorize?"));
        assert!(sso_url.contains("code_challenge=challenge-s256"));
        assert!(sso_url.contains("code_challenge_method=S256"));
        assert!(sso_url.contains("domain_hint=acme-corp"));
        assert!(sso_url.contains("state=state-nonce"));
    }

    #[test]
    fn loopback_callback_rejects_wrong_state_and_accepts_single_valid_callback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = LoopbackCallback::bind().await.unwrap();
            let uri = listener.callback_uri.clone();
            let state = listener.state.clone();
            assert!(uri.starts_with("http://127.0.0.1:"));

            let _ = super::super::risk_client();
            let handle = tokio::spawn(async move { listener.wait_once().await });
            let client = reqwest::Client::new();

            // Wrong state must be rejected with 400 and listener stays alive for the real callback.
            let bad = client
                .get(format!("{uri}?state=wrong-state&data=evil"))
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
            assert_eq!(
                bad.headers()
                    .get("x-frame-options")
                    .and_then(|v| v.to_str().ok()),
                Some("DENY")
            );
            assert!(bad
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .is_some_and(
                    |v| v.contains("default-src 'none'") && v.contains("frame-ancestors 'none'")
                ));

            // Valid state succeeds with 200 and shuts down listener immediately.
            let ok = client
                .get(format!("{uri}?state={}&data=signed-webauthn-token", *state))
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status(), reqwest::StatusCode::OK);
            assert_eq!(
                ok.headers()
                    .get("x-frame-options")
                    .and_then(|v| v.to_str().ok()),
                Some("DENY")
            );
            assert!(ok
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .is_some_and(
                    |v| v.contains("default-src 'none'") && v.contains("frame-ancestors 'none'")
                ));

            let result = handle.await.unwrap().unwrap();
            assert_eq!(
                result.params.get("data").map(|v| v.as_str()),
                Some("signed-webauthn-token")
            );

            // Listener is closed after single response.
            assert!(client
                .get(format!("{uri}?state={}", *state))
                .send()
                .await
                .is_err());
        });
    }

    #[test]
    fn loopback_callback_terminates_cleanly_on_request_cancellation() {
        let _guard = super::super::AUTH_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let _ = super::super::risk_client();
            let listener = LoopbackCallback::bind().await.unwrap();
            let uri = listener.callback_uri.clone();
            let req_id = auth_request::begin();
            let waiter = auth_request::run_browser_auth(req_id, listener.wait_once());
            let cancel = async {
                tokio::task::yield_now().await;
                auth_request::cancel(req_id);
            };
            let (res, _) = tokio::join!(waiter, cancel);
            assert_eq!(res.err(), Some(RequestError::Cancelled));
            // Port is no longer listening after drop.
            assert!(reqwest::Client::new().get(&uri).send().await.is_err());
        });
    }

    #[test]
    fn sso_code_exchange_against_mock_identity_server() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mock = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/connect/token"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "access_token": "synthetic-access",
                        "refresh_token": "synthetic-refresh",
                        "expires_in": 3600,
                        "Key": "2.enc-key",
                        "Kdf": 0,
                        "KdfIterations": 600000
                    }),
                ))
                .mount(&mock)
                .await;

            let server = AuthServer {
                api_url: format!("{}/api", mock.uri()),
                identity_url: mock.uri(),
                self_hosted: true,
            };
            let (access, refresh, expires, outcome) = exchange_sso_code(
                &server,
                "auth-code-123",
                "pkce-verifier-xyz",
                "http://127.0.0.1:9999/callback",
                "00000000-0000-0000-0000-000000000000",
            )
            .await
            .unwrap();
            assert_eq!(access.as_str(), "synthetic-access");
            assert_eq!(refresh.as_str(), "synthetic-refresh");
            assert_eq!(expires, 3600);
            assert!(outcome.requires_master_password);
            assert!(!outcome.requires_two_factor);
        });
    }

    #[test]
    fn sso_code_exchange_rejects_redirects_and_oversized_responses() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let redirect_server = wiremock::MockServer::start().await;
            let target_server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/connect/token"))
                .respond_with(
                    wiremock::ResponseTemplate::new(302)
                        .insert_header("Location", format!("{}/stolen", target_server.uri())),
                )
                .mount(&redirect_server)
                .await;
            wiremock::Mock::given(wiremock::matchers::any())
                .respond_with(wiremock::ResponseTemplate::new(200))
                .expect(0)
                .mount(&target_server)
                .await;

            let server = AuthServer {
                api_url: format!("{}/api", redirect_server.uri()),
                identity_url: redirect_server.uri(),
                self_hosted: true,
            };
            let err = exchange_sso_code(
                &server,
                "auth-code-123",
                "pkce-verifier-xyz",
                "http://127.0.0.1:9999/callback",
                "00000000-0000-0000-0000-000000000000",
            )
            .await
            .unwrap_err();
            assert_eq!(err, "serverError");
            // wiremock verifies target_server received 0 requests on drop.

            let large_server = wiremock::MockServer::start().await;
            let oversized = "x".repeat(MAX_SSO_TOKEN_RESPONSE_BYTES + 1024);
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::path("/connect/token"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(oversized))
                .mount(&large_server)
                .await;

            let server = AuthServer {
                api_url: format!("{}/api", large_server.uri()),
                identity_url: large_server.uri(),
                self_hosted: true,
            };
            let err = exchange_sso_code(
                &server,
                "auth-code-123",
                "pkce-verifier-xyz",
                "http://127.0.0.1:9999/callback",
                "00000000-0000-0000-0000-000000000000",
            )
            .await
            .unwrap_err();
            assert_eq!(err, "serverError");
        });
    }

    #[test]
    fn webauthn_response_preserves_raw_challenge_parameters() {
        let raw = serde_json::json!({
            "challenge": "dGVzdC1jaGFsbGVuZ2U",
            "rpId": "vault.bitwarden.com",
            "timeout": 60000,
            "userVerification": "discouraged",
            "allowCredentials": [{"id": "cred-1", "type": "public-key"}]
        });
        let login: bw_sdk_core::auth::login::response::two_factor::WebAuthn =
            serde_json::from_value(raw).unwrap();
        assert_eq!(
            login.data.get("challenge").and_then(|v| v.as_str()),
            Some("dGVzdC1jaGFsbGVuZ2U")
        );
        assert_eq!(
            login.data.get("rpId").and_then(|v| v.as_str()),
            Some("vault.bitwarden.com")
        );
    }
}
