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

fn test_login(id: &str, name: &str, subtitle: &str, host: Option<&str>, favorite: bool) -> Item {
    Item {
        id: id.into(),
        name: name.into(),
        subtitle: subtitle.into(),
        item_type: 1,
        favorite,
        folder_id: None,
        organization_id: None,
        deleted: false,
        archived: false,
        reprompt: false,
        restricted: false,
        revision_date: "2026-11-25T00:00:00Z".into(),
        website_host: host.map(str::to_owned),
        has_passkey: false,
        has_totp: false,
    }
}

fn legacy_query_logins(
    items: &[Item],
    url: &str,
    query: &str,
    limit: usize,
) -> (Vec<String>, Vec<String>) {
    let tab_host = secure_page_host(url);
    let mut tab_matches: Vec<(u32, BridgeItemSummary)> = Vec::new();
    let mut results: Vec<BridgeItemSummary> = Vec::new();
    for item in items {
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
            let matched = contains_ignore_case(&item.name, query)
                || contains_ignore_case(&item.subtitle, query)
                || item
                    .website_host
                    .as_deref()
                    .is_some_and(|h| contains_ignore_case(h, query));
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
    let tab_ids = tab_matches
        .into_iter()
        .take(limit)
        .map(|(_, item)| item.id)
        .collect();
    let res_ids = results.into_iter().map(|item| item.id).collect();
    (tab_ids, res_ids)
}

#[test]
fn indexed_query_logins_matches_legacy_linear_scan_across_edge_cases() {
    let mut items = vec![
        test_login(
            "1",
            "GitHub Personal",
            "alice@example.com",
            Some("github.com"),
            false,
        ),
        test_login("2", "github Work", "bob@corp.com", Some("github.com"), true),
        test_login("3", "Équipe Portal", "Éditeur", Some("github.com"), false),
        test_login(
            "4",
            "微信企业邮箱",
            "zhang@wechat.cn",
            Some("exmail.qq.com"),
            false,
        ),
        test_login(
            "5",
            "Archived GitHub",
            "old@example.com",
            Some("github.com"),
            true,
        ),
        test_login(
            "6",
            "Deleted GitHub",
            "del@example.com",
            Some("github.com"),
            true,
        ),
        test_login(
            "7",
            "Restricted GitHub",
            "res@example.com",
            Some("github.com"),
            true,
        ),
        test_login("8", "Secure Note", "github.com", Some("github.com"), false),
        test_login("9", "Alpha", "user1", Some("alpha.example"), false),
        test_login("10", "Beta", "user2", None, false),
    ];
    items[4].archived = true;
    items[5].deleted = true;
    items[6].restricted = true;
    items[7].item_type = 2;

    let mut index = crate::vault_list::Index::new(&items);

    let cases = [
        ("https://github.com/login", "", 30),
        ("https://github.com/login", "", 2),
        ("https://github.com/login", "équipe", 30),
        ("https://github.com/login", "微信", 30),
        ("https://github.com/login", "exmail.qq", 30),
        ("http://github.com/login", "", 30),
        ("", "", 3),
        ("", "github", 2),
        ("https://unknown.example/", "alpha", 10),
    ];

    for (url, query, limit) in cases {
        let (tab_indexed, res_indexed) =
            query_logins_indexed(&items, &mut index, url, query, limit);
        let (tab_expected, res_expected) = legacy_query_logins(&items, url, query, limit);
        let tab_ids: Vec<String> = tab_indexed.into_iter().map(|s| s.id).collect();
        let res_ids: Vec<String> = res_indexed.into_iter().map(|s| s.id).collect();
        assert_eq!(
            tab_ids, tab_expected,
            "tabMatches mismatch for url={url} query={query} limit={limit}"
        );
        assert_eq!(
            res_ids, res_expected,
            "results mismatch for url={url} query={query} limit={limit}"
        );
    }

    // Verify favorite tie-breaking and case-insensitive name order on github.com:
    // "2" (favorite) comes first, then "1" ("github personal"), then "3" ("équipe portal").
    let (tabs, _) = query_logins_indexed(&items, &mut index, "https://github.com/", "", 10);
    let tab_ids: Vec<&str> = tabs.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(tab_ids, vec!["2", "1", "3"]);

    // Verify index rebuild after a vault mutation reflects new/updated items.
    items.push(test_login(
        "11",
        "AAAA GitHub",
        "new@example.com",
        Some("github.com"),
        true,
    ));
    let mut rebuilt = crate::vault_list::Index::new(&items);
    let (tabs_after, _) = query_logins_indexed(&items, &mut rebuilt, "https://github.com/", "", 10);
    let tab_ids_after: Vec<&str> = tabs_after.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(tab_ids_after, vec!["11", "2", "1", "3"]);
}

#[test]
#[ignore = "benchmark; run explicitly in release mode with -- --ignored --nocapture"]
fn bench_query_logins_5000_mixed_ascii_cjk() {
    let mut items = Vec::with_capacity(5000);
    for i in 0..5000usize {
        let (name, sub, host) = match i % 4 {
            0 => (
                format!("企业邮箱账户 {i} GitHub"),
                format!("用户{i}@example.cn"),
                Some(format!("site{}.example.com", i % 250)),
            ),
            1 => (
                format!("Équipe Service {i}"),
                format!("Éditeur_{i}@corp.example"),
                Some(format!("app{}.internal.example", i % 250)),
            ),
            2 => (
                format!("GitHub Enterprise {i}"),
                format!("dev{i}@github.com"),
                Some("github.com".to_owned()),
            ),
            _ => (
                format!("Cloud Console {i}"),
                format!("admin{i}@cloud.example"),
                Some(format!("console{}.cloud.example", i % 500)),
            ),
        };
        items.push(test_login(
            &format!("id-{i}"),
            &name,
            &sub,
            host.as_deref(),
            i % 17 == 0,
        ));
    }

    let mut index = crate::vault_list::Index::new(&items);
    // Warm lazy host bucket map once (amortized across queries on the same snapshot).
    let _ = query_logins_indexed(&items, &mut index, "https://github.com/", "", 30);

    let iters = 200u32;

    let t0 = std::time::Instant::now();
    for _ in 0..iters {
        let (tabs, _) = query_logins_indexed(&items, &mut index, "https://github.com/", "", 30);
        std::hint::black_box(tabs.len());
    }
    let indexed_tab_us = t0.elapsed().as_micros() as f64 / f64::from(iters);

    let t1 = std::time::Instant::now();
    for _ in 0..iters {
        let (tabs, _) = legacy_query_logins(&items, "https://github.com/", "", 30);
        std::hint::black_box(tabs.len());
    }
    let legacy_tab_us = t1.elapsed().as_micros() as f64 / f64::from(iters);

    let t2 = std::time::Instant::now();
    for _ in 0..iters {
        let (_, res) = query_logins_indexed(&items, &mut index, "", "équipe", 30);
        std::hint::black_box(res.len());
    }
    let indexed_search_us = t2.elapsed().as_micros() as f64 / f64::from(iters);

    let t3 = std::time::Instant::now();
    for _ in 0..iters {
        let (_, res) = legacy_query_logins(&items, "", "équipe", 30);
        std::hint::black_box(res.len());
    }
    let legacy_search_us = t3.elapsed().as_micros() as f64 / f64::from(iters);

    println!(
        "bench_query_logins_5000_mixed_ascii_cjk: tab_lookup indexed={indexed_tab_us:.1}us vs legacy={legacy_tab_us:.1}us ({:.1}x); cjk_unicode_search indexed={indexed_search_us:.1}us vs legacy={legacy_search_us:.1}us ({:.1}x)",
        legacy_tab_us / indexed_tab_us.max(0.01),
        legacy_search_us / indexed_search_us.max(0.01),
    );
}
