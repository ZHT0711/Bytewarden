//! Zeroizing forwarded email alias generator clients.
//!
//! Unlike the upstream `bitwarden-generators` forwarder request structs (which store
//! API tokens in plain `String` fields without `ZeroizeOnDrop`), every API key,
//! authorization header, serialized request body, and persisted credential record in
//! this module lives in `Zeroizing<String>` or `Zeroizing<Vec<u8>>`.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::auth_request;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_KEY_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ForwarderProvider {
    SimpleLogin,
    AddyIo,
    Fastmail,
    FirefoxRelay,
    DuckDuckGo,
    ForwardEmail,
}

impl ForwarderProvider {
    pub const ALL: [Self; 6] = [
        Self::SimpleLogin,
        Self::AddyIo,
        Self::Fastmail,
        Self::FirefoxRelay,
        Self::DuckDuckGo,
        Self::ForwardEmail,
    ];

    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::SimpleLogin => "https://app.simplelogin.io",
            Self::AddyIo => "https://app.addy.io",
            Self::Fastmail => "https://api.fastmail.com",
            Self::FirefoxRelay => "https://relay.firefox.com",
            Self::DuckDuckGo => "https://quack.duckduckgo.com",
            Self::ForwardEmail => "https://api.forwardemail.net",
        }
    }

    pub const fn requires_domain(self) -> bool {
        matches!(self, Self::AddyIo | Self::ForwardEmail)
    }

    pub const fn supports_base_url(self) -> bool {
        matches!(self, Self::SimpleLogin | Self::AddyIo)
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::SimpleLogin => "simpleLogin",
            Self::AddyIo => "addyIo",
            Self::Fastmail => "fastmail",
            Self::FirefoxRelay => "firefoxRelay",
            Self::DuckDuckGo => "duckDuckGo",
            Self::ForwardEmail => "forwardEmail",
        }
    }
}

mod zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// Non-secret metadata + zeroizing API key for a single forwarder provider.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwarderConfig {
    pub provider: ForwarderProvider,
    #[serde(with = "zeroizing_string")]
    pub api_key: Zeroizing<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub base_url: String,
}

impl std::fmt::Debug for ForwarderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwarderConfig")
            .field("provider", &self.provider)
            .field("api_key", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("base_url", &self.base_url)
            .finish()
    }
}

/// Request parameters for generating one forwarded email alias.
pub struct ForwarderRequest<'a> {
    pub provider: ForwarderProvider,
    pub api_key: &'a str,
    pub domain: Option<&'a str>,
    pub base_url: Option<&'a str>,
    pub website: Option<&'a str>,
}

#[derive(Default, Serialize, Deserialize)]
struct StoredForwarderMap {
    entries: BTreeMap<String, StoredForwarderEntry>,
}

#[derive(Serialize, Deserialize)]
struct StoredForwarderEntry {
    #[serde(with = "zeroizing_string")]
    api_key: Zeroizing<String>,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    base_url: String,
}

/// Persist a provider's forwarder credential under OS-protected per-account storage.
pub(crate) fn save_config(account_id: &str, config: &ForwarderConfig) -> Result<(), &'static str> {
    if account_id.trim().is_empty() {
        return Err("notAuthenticated");
    }
    let key = config.api_key.trim();
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err("validation");
    }
    if config.provider.requires_domain() && !valid_domain(config.domain.trim()) {
        return Err("validation");
    }
    if !config.base_url.trim().is_empty() {
        validate_base_url(config.provider, config.base_url.trim())?;
    }
    #[cfg(any(windows, unix))]
    {
        let mut map = load_map(account_id);
        map.entries.insert(
            config.provider.id().to_owned(),
            StoredForwarderEntry {
                api_key: Zeroizing::new(key.to_owned()),
                domain: config.domain.trim().to_owned(),
                base_url: config.base_url.trim().to_owned(),
            },
        );
        let serialized = Zeroizing::new(serde_json::to_vec(&map).map_err(|_| "localStorage")?);
        if !crate::local_cache::save_forwarder_credentials(account_id, &serialized) {
            return Err("localStorage");
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err("localStorage")
    }
}

/// Load a provider's saved forwarder credential for the given account.
pub(crate) fn load_config(
    account_id: &str,
    provider: ForwarderProvider,
) -> Option<ForwarderConfig> {
    if account_id.trim().is_empty() {
        return None;
    }
    #[cfg(any(windows, unix))]
    {
        let mut map = load_map(account_id);
        let entry = map.entries.remove(provider.id())?;
        Some(ForwarderConfig {
            provider,
            api_key: entry.api_key,
            domain: entry.domain,
            base_url: entry.base_url,
        })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = provider;
        None
    }
}

/// Clear either a single provider's saved credential or all forwarder credentials for an account.
pub(crate) fn clear_config(
    account_id: &str,
    provider: Option<ForwarderProvider>,
) -> Result<(), &'static str> {
    if account_id.trim().is_empty() {
        return Err("notAuthenticated");
    }
    #[cfg(any(windows, unix))]
    {
        match provider {
            None => {
                if !crate::local_cache::remove_forwarder_credentials(account_id) {
                    return Err("localStorage");
                }
                Ok(())
            }
            Some(target) => {
                let mut map = load_map(account_id);
                map.entries.remove(target.id());
                if map.entries.is_empty() {
                    if !crate::local_cache::remove_forwarder_credentials(account_id) {
                        return Err("localStorage");
                    }
                    return Ok(());
                }
                let serialized =
                    Zeroizing::new(serde_json::to_vec(&map).map_err(|_| "localStorage")?);
                if !crate::local_cache::save_forwarder_credentials(account_id, &serialized) {
                    return Err("localStorage");
                }
                Ok(())
            }
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = provider;
        Ok(())
    }
}

#[cfg(any(windows, unix))]
fn load_map(account_id: &str) -> StoredForwarderMap {
    crate::local_cache::load_forwarder_credentials(account_id)
        .and_then(|bytes| serde_json::from_slice::<StoredForwarderMap>(&bytes).ok())
        .unwrap_or_default()
}

pub(crate) fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn sanitize_website(website: Option<&str>) -> Option<String> {
    let raw = website?.trim();
    if raw.is_empty() {
        return None;
    }
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(128).collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn validate_base_url(provider: ForwarderProvider, raw: &str) -> Result<Url, &'static str> {
    let parsed = Url::parse(raw).map_err(|_| "validation")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("validation");
    }
    let is_https = parsed.scheme() == "https";
    #[cfg(test)]
    let allow_loopback_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("127.0.0.1") | Some("localhost") | Some("[::1]")
        );
    #[cfg(not(test))]
    let allow_loopback_http = false;

    if !is_https && !allow_loopback_http {
        return Err("insecureUrl");
    }
    if parsed.host_str().is_none() {
        return Err("validation");
    }
    #[cfg(not(test))]
    if !provider.supports_base_url() && raw.trim_end_matches('/') != provider.default_base_url() {
        return Err("validation");
    }
    #[cfg(test)]
    let _ = provider;
    Ok(parsed)
}

fn resolve_base_url(
    provider: ForwarderProvider,
    custom: Option<&str>,
) -> Result<Url, &'static str> {
    match custom.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => validate_base_url(provider, raw),
        None => Url::parse(provider.default_base_url()).map_err(|_| "validation"),
    }
}

fn build_http_client() -> Result<reqwest::Client, &'static str> {
    // Ensure the default rustls crypto provider is installed before creating reqwest::Client.
    let _ = crate::ffi::risk_client();
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Bytewarden")
        .build()
        .map_err(|_| "networkError")
}

fn map_reqwest_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timedOut"
    } else {
        "networkError"
    }
}

fn map_status_error(status: reqwest::StatusCode) -> &'static str {
    match status.as_u16() {
        401 | 403 => "unauthorized",
        429 => "rateLimited",
        400 | 404 | 422 => "validation",
        408 | 504 => "timedOut",
        _ => "providerError",
    }
}

async fn read_json_bounded(response: reqwest::Response) -> Result<Value, &'static str> {
    let status = response.status();
    if !status.is_success() {
        return Err(map_status_error(status));
    }
    if response
        .content_length()
        .is_some_and(|len| len as usize > MAX_RESPONSE_BYTES)
    {
        return Err("providerError");
    }
    let bytes = response.bytes().await.map_err(|e| map_reqwest_error(&e))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err("providerError");
    }
    serde_json::from_slice::<Value>(&bytes).map_err(|_| "providerError")
}

fn valid_email_alias(alias: &str) -> bool {
    let trimmed = alias.trim();
    if trimmed.is_empty() || trimmed.len() > 254 || trimmed.chars().any(char::is_control) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty() && valid_domain(domain)
}

/// Generate a forwarded email alias from the chosen provider.
///
/// Runs under `auth_request::run` so cancellation and bounded timeouts are respected.
pub(crate) async fn generate_alias(
    request: ForwarderRequest<'_>,
    request_id: u64,
) -> Result<Zeroizing<String>, &'static str> {
    let api_key = Zeroizing::new(request.api_key.trim().to_owned());
    if api_key.is_empty() || api_key.len() > MAX_KEY_BYTES || api_key.chars().any(char::is_control)
    {
        return Err("validation");
    }
    let base_url = resolve_base_url(request.provider, request.base_url)?;
    let domain = request.domain.map(str::trim).filter(|s| !s.is_empty());
    if request.provider.requires_domain() {
        let Some(d) = domain else {
            return Err("validation");
        };
        if !valid_domain(d) {
            return Err("validation");
        }
    }
    let website = sanitize_website(request.website);
    let client = build_http_client()?;
    let domain_owned = domain.map(str::to_owned);
    let provider = request.provider;

    auth_request::run(request_id, async move {
        let alias = match provider {
            ForwarderProvider::SimpleLogin => {
                generate_simplelogin(&client, &base_url, &api_key, website.as_deref()).await?
            }
            ForwarderProvider::AddyIo => {
                let d = domain_owned.as_deref().ok_or("validation")?;
                generate_addy(&client, &base_url, &api_key, d, website.as_deref()).await?
            }
            ForwarderProvider::Fastmail => {
                generate_fastmail(&client, &base_url, &api_key, website.as_deref()).await?
            }
            ForwarderProvider::FirefoxRelay => {
                generate_firefox_relay(&client, &base_url, &api_key, website.as_deref()).await?
            }
            ForwarderProvider::DuckDuckGo => {
                generate_duckduckgo(&client, &base_url, &api_key).await?
            }
            ForwarderProvider::ForwardEmail => {
                let d = domain_owned.as_deref().ok_or("validation")?;
                generate_forwardemail(&client, &base_url, &api_key, d, website.as_deref()).await?
            }
        };
        if !valid_email_alias(&alias) {
            return Err("providerError");
        }
        Ok(alias)
    })
    .await
    .map_err(|_| "cancelled")?
}

fn header_value_zeroizing(secret: &Zeroizing<String>) -> Result<HeaderValue, &'static str> {
    let mut hv = HeaderValue::from_str(secret.as_str()).map_err(|_| "validation")?;
    hv.set_sensitive(true);
    Ok(hv)
}

async fn generate_simplelogin(
    client: &reqwest::Client,
    base_url: &Url,
    api_key: &Zeroizing<String>,
    website: Option<&str>,
) -> Result<Zeroizing<String>, &'static str> {
    let url = base_url
        .join("api/alias/random/new")
        .map_err(|_| "validation")?;
    let mut headers = HeaderMap::new();
    headers.insert("Authentication", header_value_zeroizing(api_key)?);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    let body = Zeroizing::new(
        serde_json::to_vec(&match website {
            Some(site) => json!({ "note": format!("Website: {site}") }),
            None => json!({}),
        })
        .map_err(|_| "validation")?,
    );
    let response = client
        .post(url)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let doc = read_json_bounded(response).await?;
    let alias = doc
        .get("alias")
        .and_then(Value::as_str)
        .ok_or("providerError")?;
    Ok(Zeroizing::new(alias.trim().to_owned()))
}

async fn generate_addy(
    client: &reqwest::Client,
    base_url: &Url,
    api_key: &Zeroizing<String>,
    domain: &str,
    website: Option<&str>,
) -> Result<Zeroizing<String>, &'static str> {
    let url = base_url.join("api/v1/aliases").map_err(|_| "validation")?;
    let bearer = Zeroizing::new(format!("Bearer {}", api_key.as_str()));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, header_value_zeroizing(&bearer)?);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(
        "X-Requested-With",
        HeaderValue::from_static("XMLHttpRequest"),
    );
    let description = match website {
        Some(site) => format!("Generated by Bytewarden for {site}"),
        None => "Generated by Bytewarden".to_owned(),
    };
    let body = Zeroizing::new(
        serde_json::to_vec(&json!({
            "domain": domain,
            "description": description,
        }))
        .map_err(|_| "validation")?,
    );
    let response = client
        .post(url)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let doc = read_json_bounded(response).await?;
    let alias = doc
        .pointer("/data/email")
        .and_then(Value::as_str)
        .ok_or("providerError")?;
    Ok(Zeroizing::new(alias.trim().to_owned()))
}

async fn generate_fastmail(
    client: &reqwest::Client,
    base_url: &Url,
    api_key: &Zeroizing<String>,
    website: Option<&str>,
) -> Result<Zeroizing<String>, &'static str> {
    let session_url = base_url.join("jmap/session").map_err(|_| "validation")?;
    let bearer = Zeroizing::new(format!("Bearer {}", api_key.as_str()));
    let mut session_headers = HeaderMap::new();
    session_headers.insert(AUTHORIZATION, header_value_zeroizing(&bearer)?);
    session_headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

    let session_resp = client
        .get(session_url)
        .headers(session_headers)
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let session = read_json_bounded(session_resp).await?;

    let api_url_raw = session
        .get("apiUrl")
        .and_then(Value::as_str)
        .ok_or("providerError")?;
    let api_url = validate_base_url(ForwarderProvider::Fastmail, api_url_raw)?;
    let primary = session.get("primaryAccounts").ok_or("providerError")?;
    let account_id = primary
        .get("https://www.fastmail.com/dev/maskedemail")
        .or_else(|| primary.get("urn:ietf:params:jmap:mail"))
        .and_then(Value::as_str)
        .ok_or("providerError")?;

    let mut api_headers = HeaderMap::new();
    api_headers.insert(AUTHORIZATION, header_value_zeroizing(&bearer)?);
    api_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    api_headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

    let body = Zeroizing::new(
        serde_json::to_vec(&json!({
            "using": [
                "urn:ietf:params:jmap:core",
                "https://www.fastmail.com/dev/maskedemail"
            ],
            "methodCalls": [[
                "MaskedEmail/set",
                {
                    "accountId": account_id,
                    "create": {
                        "bw-alias": {
                            "state": "enabled",
                            "forDomain": website.unwrap_or(""),
                            "description": "Generated by Bytewarden"
                        }
                    }
                },
                "0"
            ]]
        }))
        .map_err(|_| "validation")?,
    );

    let api_resp = client
        .post(api_url)
        .headers(api_headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let doc = read_json_bounded(api_resp).await?;
    let alias = doc
        .pointer("/methodResponses/0/1/created/bw-alias/email")
        .and_then(Value::as_str)
        .ok_or("providerError")?;
    Ok(Zeroizing::new(alias.trim().to_owned()))
}

async fn generate_firefox_relay(
    client: &reqwest::Client,
    base_url: &Url,
    api_key: &Zeroizing<String>,
    website: Option<&str>,
) -> Result<Zeroizing<String>, &'static str> {
    let url = base_url
        .join("api/v1/relayaddresses/")
        .map_err(|_| "validation")?;
    let auth = Zeroizing::new(format!("Token {}", api_key.as_str()));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, header_value_zeroizing(&auth)?);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    let site = website.unwrap_or("");
    let body = Zeroizing::new(
        serde_json::to_vec(&json!({
            "enabled": true,
            "generated_for": site,
            "description": site,
        }))
        .map_err(|_| "validation")?,
    );
    let response = client
        .post(url)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let doc = read_json_bounded(response).await?;
    let alias = doc
        .get("full_address")
        .and_then(Value::as_str)
        .ok_or("providerError")?;
    Ok(Zeroizing::new(alias.trim().to_owned()))
}

async fn generate_duckduckgo(
    client: &reqwest::Client,
    base_url: &Url,
    api_key: &Zeroizing<String>,
) -> Result<Zeroizing<String>, &'static str> {
    let url = base_url
        .join("api/email/addresses")
        .map_err(|_| "validation")?;
    let bearer = Zeroizing::new(format!("Bearer {}", api_key.as_str()));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, header_value_zeroizing(&bearer)?);
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    let response = client
        .post(url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let doc = read_json_bounded(response).await?;
    let raw = doc
        .get("address")
        .and_then(Value::as_str)
        .ok_or("providerError")?
        .trim();
    let full = if raw.contains('@') {
        raw.to_owned()
    } else {
        format!("{raw}@duck.com")
    };
    Ok(Zeroizing::new(full))
}

async fn generate_forwardemail(
    client: &reqwest::Client,
    base_url: &Url,
    api_key: &Zeroizing<String>,
    domain: &str,
    website: Option<&str>,
) -> Result<Zeroizing<String>, &'static str> {
    let url = base_url
        .join(&format!("v1/domains/{domain}/aliases"))
        .map_err(|_| "validation")?;
    let raw_basic = Zeroizing::new(format!("{}:", api_key.as_str()));
    let encoded =
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw_basic.as_bytes()));
    let auth = Zeroizing::new(format!("Basic {}", encoded.as_str()));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, header_value_zeroizing(&auth)?);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

    let payload = match website {
        Some(site) => json!({
            "labels": [site],
            "description": format!("Generated by Bytewarden for {site}"),
        }),
        None => json!({
            "description": "Generated by Bytewarden",
        }),
    };
    let body = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| "validation")?);
    let response = client
        .post(url)
        .headers(headers)
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| map_reqwest_error(&e))?;
    let doc = read_json_bounded(response).await?;
    if let Some(email) = doc.get("email").and_then(Value::as_str) {
        return Ok(Zeroizing::new(email.trim().to_owned()));
    }
    let name = doc
        .get("name")
        .and_then(Value::as_str)
        .ok_or("providerError")?
        .trim();
    let full = if name.contains('@') {
        name.to_owned()
    } else {
        format!("{name}@{domain}")
    };
    Ok(Zeroizing::new(full))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn all_six_providers_generate_aliases_via_wiremock() {
        let _guard = crate::ffi::AUTH_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let server = MockServer::start().await;

                // 1. SimpleLogin
                Mock::given(method("POST"))
                    .and(path("/api/alias/random/new"))
                    .and(header("Authentication", "sl-key-123"))
                    .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                        "alias": "sl-alias@simplelogin.co"
                    })))
                    .mount(&server)
                    .await;

                let req = auth_request::begin();
                let sl = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::SimpleLogin,
                        api_key: "sl-key-123",
                        domain: None,
                        base_url: Some(&server.uri()),
                        website: Some("example.com"),
                    },
                    req,
                )
                .await
                .unwrap();
                assert_eq!(&*sl, "sl-alias@simplelogin.co");

                // 2. Addy.io
                Mock::given(method("POST"))
                    .and(path("/api/v1/aliases"))
                    .and(header("Authorization", "Bearer addy-key-456"))
                    .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                        "data": {"email": "addy-alias@user.anonaddy.com"}
                    })))
                    .mount(&server)
                    .await;

                let addy = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::AddyIo,
                        api_key: "addy-key-456",
                        domain: Some("user.anonaddy.com"),
                        base_url: Some(&server.uri()),
                        website: Some("example.com"),
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap();
                assert_eq!(&*addy, "addy-alias@user.anonaddy.com");

                // 3. Fastmail (2-step JMAP)
                let jmap_api = format!("{}/jmap/api/", server.uri());
                Mock::given(method("GET"))
                    .and(path("/jmap/session"))
                    .and(header("Authorization", "Bearer fm-token-789"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "apiUrl": jmap_api,
                        "primaryAccounts": {
                            "https://www.fastmail.com/dev/maskedemail": "u12345"
                        }
                    })))
                    .mount(&server)
                    .await;
                Mock::given(method("POST"))
                    .and(path("/jmap/api/"))
                    .and(header("Authorization", "Bearer fm-token-789"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "methodResponses": [[
                            "MaskedEmail/set",
                            {
                                "created": {
                                    "bw-alias": {
                                        "email": "masked.word1234@fastmail.com"
                                    }
                                }
                            },
                            "0"
                        ]]
                    })))
                    .mount(&server)
                    .await;

                let fm = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::Fastmail,
                        api_key: "fm-token-789",
                        domain: None,
                        base_url: Some(&server.uri()),
                        website: Some("example.com"),
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap();
                assert_eq!(&*fm, "masked.word1234@fastmail.com");

                // 4. Firefox Relay
                Mock::given(method("POST"))
                    .and(path("/api/v1/relayaddresses/"))
                    .and(header("Authorization", "Token fx-key-abc"))
                    .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                        "full_address": "relay123@mozmail.com"
                    })))
                    .mount(&server)
                    .await;

                let fx = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::FirefoxRelay,
                        api_key: "fx-key-abc",
                        domain: None,
                        base_url: Some(&server.uri()),
                        website: Some("example.com"),
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap();
                assert_eq!(&*fx, "relay123@mozmail.com");

                // 5. DuckDuckGo
                Mock::given(method("POST"))
                    .and(path("/api/email/addresses"))
                    .and(header("Authorization", "Bearer ddg-token-xyz"))
                    .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                        "address": "quack-alias"
                    })))
                    .mount(&server)
                    .await;

                let ddg = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::DuckDuckGo,
                        api_key: "ddg-token-xyz",
                        domain: None,
                        base_url: Some(&server.uri()),
                        website: None,
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap();
                assert_eq!(&*ddg, "quack-alias@duck.com");

                // 6. ForwardEmail
                let expected_basic = format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(b"fe-key-999:")
                );
                Mock::given(method("POST"))
                    .and(path("/v1/domains/example.org/aliases"))
                    .and(header("Authorization", expected_basic.as_str()))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "name": "fe-alias"
                    })))
                    .mount(&server)
                    .await;

                let fe = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::ForwardEmail,
                        api_key: "fe-key-999",
                        domain: Some("example.org"),
                        base_url: Some(&server.uri()),
                        website: Some("shop.example"),
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap();
                assert_eq!(&*fe, "fe-alias@example.org");
            });
    }

    #[test]
    fn error_mapping_for_unauthorized_rate_limited_and_insecure_url() {
        let _guard = crate::ffi::AUTH_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let server = MockServer::start().await;

                Mock::given(method("POST"))
                    .and(path("/api/alias/random/new"))
                    .and(header("Authentication", "bad-key"))
                    .respond_with(ResponseTemplate::new(401).set_body_string("secret-debug-body"))
                    .mount(&server)
                    .await;

                let unauth = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::SimpleLogin,
                        api_key: "bad-key",
                        domain: None,
                        base_url: Some(&server.uri()),
                        website: None,
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap_err();
                assert_eq!(unauth, "unauthorized");

                Mock::given(method("POST"))
                    .and(path("/api/alias/random/new"))
                    .and(header("Authentication", "throttled-key"))
                    .respond_with(ResponseTemplate::new(429))
                    .mount(&server)
                    .await;

                let limited = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::SimpleLogin,
                        api_key: "throttled-key",
                        domain: None,
                        base_url: Some(&server.uri()),
                        website: None,
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap_err();
                assert_eq!(limited, "rateLimited");

                // Non-HTTPS remote URL is rejected
                let insecure = generate_alias(
                    ForwarderRequest {
                        provider: ForwarderProvider::SimpleLogin,
                        api_key: "valid-key",
                        domain: None,
                        base_url: Some("http://evil.example.com"),
                        website: None,
                    },
                    auth_request::begin(),
                )
                .await
                .unwrap_err();
                assert_eq!(insecure, "insecureUrl");
            });
    }

    #[test]
    fn debug_redacts_api_key() {
        let cfg = ForwarderConfig {
            provider: ForwarderProvider::SimpleLogin,
            api_key: Zeroizing::new("super-secret-api-key".to_owned()),
            domain: String::new(),
            base_url: String::new(),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-api-key"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
