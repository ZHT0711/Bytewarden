use std::io;

use super::matching::MAX_FRAME_BYTES;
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
