//! Native messaging wire framing, IPC pipe naming, and URL/domain/origin matching.

use std::io::{self, Read, Write};
#[cfg(unix)]
use std::path::PathBuf;

use bytewarden_core::desktop::Item;

pub(super) const MAX_FRAME_BYTES: usize = 256 * 1024;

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

#[cfg(any(windows, unix))]
pub(super) fn default_pipe_name() -> String {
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
#[cfg(test)]
#[inline]
pub(super) fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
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

/// Scheme, host and port of a web address, which is what a person compares
/// when asked to trust a page. The host is validated and shown in lowercase,
/// without anything a look-alike address could hide behind. Anything that is
/// not a web address yields `None`.
pub(super) fn web_origin(raw: &str) -> Option<String> {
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

pub(super) fn single_login<'a>(items: &'a [Item], page: &str) -> Option<&'a Item> {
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

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

pub(super) fn secure_page_host(page: &str) -> Option<String> {
    let (scheme, rest) = page.split_once("://")?;
    if rest.split(['/', '?', '#']).next()?.contains('@') {
        return None;
    }
    let host = extract_url_host(page)?;
    if scheme.eq_ignore_ascii_case("https")
        || (scheme.eq_ignore_ascii_case("http") && is_loopback_host(&host))
    {
        Some(host)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_page_host_allows_https_and_loopback_http_only() {
        assert_eq!(
            secure_page_host("https://login.example:8443/").as_deref(),
            Some("login.example")
        );
        assert_eq!(
            secure_page_host("http://localhost/login").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            secure_page_host("HTTP://LOCALHOST:3000/login").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            secure_page_host("http://127.0.0.1:8080/login").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            secure_page_host("http://[::1]:5173/login").as_deref(),
            Some("::1")
        );

        for blocked in [
            "http://example.com/login",
            "http://localhost.evil.com/login",
            "http://127.0.0.2/login",
            "http://127.0.0.1.evil.com/login",
            "http://user@localhost/login",
            "http://user:pass@127.0.0.1:8080/login",
            "http://user@[::1]:8080/login",
            "https://user@login.example/",
            "about:blank",
            "file:///etc/passwd",
            "localhost",
        ] {
            assert_eq!(secure_page_host(blocked), None, "should reject {blocked}");
        }
    }

    #[test]
    fn loopback_domain_match_score_only_matches_exact_loopback_host() {
        assert_eq!(domain_match_score("localhost", "localhost", false), 100);
        assert_eq!(
            domain_match_score("localhost", "http://localhost:3000", true),
            105
        );
        assert_eq!(
            domain_match_score("127.0.0.1", "http://127.0.0.1:8080", false),
            100
        );
        assert_eq!(domain_match_score("::1", "http://[::1]:5173", false), 100);
        assert_eq!(domain_match_score("localhost", "127.0.0.1", false), 0);
        assert_eq!(domain_match_score("localhost", "example.com", false), 0);
    }
}
