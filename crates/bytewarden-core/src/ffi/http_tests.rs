//! Exercise the actual patched SDK transport in both Debug and Release builds.
use super::*;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn loopback_client(origin: &str, opt_in: bool) -> Client {
    let builder = ClientBuilder::new().with_settings(ClientSettings {
        api_url: format!("{origin}/api"),
        identity_url: format!("{origin}/identity"),
        ..ClientSettings::default()
    });
    if opt_in {
        builder.with_loopback_http().build()
    } else {
        builder.build()
    }
}

#[tokio::test]
async fn self_hosted_sync_advertises_the_ssh_schema_only_for_get_sync() {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(3)
        .mount(&server)
        .await;
    let origin = format!("{}/subpath", server.uri());
    let client = build_auth_client(
        &custom_auth_server(&origin).unwrap(),
        Arc::new(DeviceLoginMiddleware::new("synthetic-device".into())),
    );
    let config = client.internal.get_api_configurations();
    let http = &config.api_config.client;
    for req in [
        http.get(format!("{origin}/api/sync?excludeDomains=true")),
        http.post(format!("{origin}/api/sync")),
        http.get(format!("{origin}/api/ciphers")),
    ] {
        req.send().await.unwrap();
    }
    let requests = server.received_requests().await.unwrap();
    for (index, req) in requests.iter().enumerate() {
        let version = if index == 0 {
            "2024.12.0"
        } else {
            env!("CARGO_PKG_VERSION")
        };
        assert_eq!(req.headers["bitwarden-client-version"], version);
        assert!(req.headers["user-agent"]
            .to_str()
            .unwrap()
            .starts_with("Bytewarden/"));
    }
}

#[tokio::test]
async fn opted_in_loopback_identity_and_api_keep_default_headers_and_reach_the_service() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/probe"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    let client = loopback_client(&server.uri(), true);
    let config = client.internal.get_api_configurations();
    for transport in [&config.identity_config.client, &config.api_config.client] {
        let response = transport
            .get(format!("{}/probe", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(request.headers.contains_key("device-type"));
        assert!(request.headers.contains_key("user-agent"));
    }
}

#[tokio::test]
async fn loopback_transports_reject_requests_to_other_origins_before_network_io() {
    let service = MockServer::start().await;
    let other = MockServer::start().await;
    let client = loopback_client(&service.uri(), true);
    let config = client.internal.get_api_configurations();
    for transport in [&config.identity_config.client, &config.api_config.client] {
        for url in [
            format!("{}/probe", other.uri()),
            "http://example.invalid/probe".to_owned(),
            "https://example.invalid/probe".to_owned(),
        ] {
            let error = transport.get(url).send().await.unwrap_err();
            assert!(matches!(error, reqwest_middleware::Error::Middleware(_)));
        }
    }
    assert!(service.received_requests().await.unwrap().is_empty());
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn loopback_identity_and_api_return_redirects_without_following_them() {
    let service = MockServer::start().await;
    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("{}/probe", other.uri())),
        )
        .expect(2)
        .mount(&service)
        .await;
    let client = loopback_client(&service.uri(), true);
    let config = client.internal.get_api_configurations();
    for transport in [&config.identity_config.client, &config.api_config.client] {
        let response = transport
            .get(format!("{}/redirect", service.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
    }
    assert!(other.received_requests().await.unwrap().is_empty());
}

// Debug permits a plain HTTP mock without the loopback opt-in. This exercises
// the normal Identity transport; the opt-in transport already forbids redirects.
#[cfg(debug_assertions)]
#[tokio::test]
async fn identity_transport_never_replays_credentials_through_redirects() {
    let service = MockServer::start().await;
    let other = MockServer::start().await;
    let client = loopback_client(&service.uri(), false);
    let config = client.internal.get_api_configurations();
    for status in [301, 302, 303, 307, 308] {
        let endpoint = format!("/redirect-{status}");
        Mock::given(method("POST"))
            .and(path(endpoint.as_str()))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Location", format!("{}/capture", other.uri())),
            )
            .expect(1)
            .mount(&service)
            .await;
        let response = config
            .identity_config
            .client
            .post(format!("{}{endpoint}", service.uri()))
            .body("grant_type=password&password=synthetic-secret&twoFactorToken=123456")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
    }
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[test]
fn loopback_transports_bypass_configured_proxies() {
    // Isolate proxy variables in a child process; parallel tests keep their own environment.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ffi::http_tests::opted_in_loopback_identity_and_api_keep_default_headers_and_reach_the_service",
        ])
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env("http_proxy", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("all_proxy", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "proxy-isolated transport test failed"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[cfg(not(debug_assertions))]
#[tokio::test]
async fn release_sdk_without_opt_in_still_rejects_plain_http() {
    let service = MockServer::start().await;
    let client = loopback_client(&service.uri(), false);
    let config = client.internal.get_api_configurations();
    for transport in [&config.identity_config.client, &config.api_config.client] {
        assert!(transport
            .get(format!("{}/probe", service.uri()))
            .send()
            .await
            .is_err());
    }
    assert!(service.received_requests().await.unwrap().is_empty());
}
