//! Authentication state tests and an opt-in GPUI integration with the synthetic server.
use super::*;

#[cfg(all(windows, feature = "test-support"))]
#[gpui::test]
#[ignore = "requires the isolated loopback fixture and a synthetic cache root"]
fn online_and_offline_login_use_the_gpui_form(gpui: &mut gpui::TestAppContext) {
    use std::{
        io::{Read, Write},
        net::{Ipv4Addr, TcpStream},
        time::Duration,
    };

    let port: u16 = std::env::var("BYTEWARDEN_TEST_FIXTURE_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let fixture = |method: &str, path: &str| {
        let mut stream =
            TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(2))
                .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let body = if method == "POST" { "{}" } else { "" };
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ).unwrap();
        let mut response = String::new();
        stream
            .take(32 * 1024)
            .read_to_string(&mut response)
            .unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.lines().next().unwrap().contains(" 200 "));
        serde_json::from_str::<serde_json::Value>(body).unwrap()
    };
    assert_eq!(fixture("GET", "/health")["fixture"], true);
    let counters = || fixture("GET", "/control/snapshot");
    let (view, cx) = crate::workflow_tests::window(gpui);
    let root = std::env::var("BYTEWARDEN_TEST_AUTH_CACHE").unwrap();
    desktop::configure_cache(Path::new(&root)).unwrap();
    let password = "asdfasdfasdf"; // Public synthetic SDK account.
    let before = counters();

    let initial = snapshot().unwrap();
    let active = initial.accounts.iter().find(|account| account.active);
    let restored = active.is_some();
    let offline = active.is_some_and(|account| account.needs_sign_in);
    if let Ok(expected) = std::env::var("BYTEWARDEN_TEST_AUTH_PHASE") {
        let phase = match (restored, offline) {
            (false, _) => "login",
            (true, false) => "resume",
            (true, true) => "offline",
        };
        assert_eq!(phase, expected);
    }
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            view.settings.auto_prompt_hello = false;
            view.client.initialized = true;
            view.client.device = Some(Uuid::nil());
            view.apply_snapshot(initial, cx);
            if restored {
                view.open_unlock(window, cx);
                assert!(view.client.local_unlock_account().is_some());
            } else {
                view.begin_sign_in(window, cx);
                view.client.region = Region::Custom;
                view.client.server.update(cx, |field, cx| {
                    field.set(&format!("http://127.0.0.1:{port}"), cx)
                });
                view.client
                    .email
                    .update(cx, |field, cx| field.set("test@bitwarden.com", cx));
            }
            view.client
                .password
                .update(cx, |field, cx| field.set(password, cx));
            if restored {
                view.request_unlock(cx);
            } else {
                view.submit(cx);
            }
        });
    });
    cx.run_until_parked();
    if restored && !offline {
        // A protected session was restored. Local unlock must sync once without
        // submitting the master password to the identity endpoint again.
        let after = counters();
        assert_eq!(after["passwordRequests"], before["passwordRequests"]);
        assert_eq!(
            after["syncRequests"].as_u64().unwrap(),
            before["syncRequests"].as_u64().unwrap() + 1
        );
    } else if offline {
        assert_eq!(counters()["passwordRequests"], before["passwordRequests"]);
        assert_eq!(counters()["syncRequests"], before["syncRequests"]);
        cx.update(|_, cx| assert!(view.read(cx).client.overview.as_ref().unwrap().read_only));

        if std::env::var("BYTEWARDEN_TEST_DEVELOPER_FIXTURE").as_deref() == Ok("1") {
            let offline_counts = counters();
            crate::workflow_tests::exercise_offline_developer_picker(&view, cx, password);
            assert_eq!(counters(), offline_counts);
        }

        fixture("POST", "/control/fail-next-sync");
        cx.update(|window, cx| {
            view.update(cx, |view, cx| {
                view.sync_or_reconnect(window, cx);
                assert!(view.client.reconnect().is_some());
                view.client
                    .password
                    .update(cx, |field, cx| field.set(password, cx));
                view.submit(cx);
            });
        });
        cx.run_until_parked();
        let after = counters();
        assert_eq!(
            after["passwordRequests"].as_u64().unwrap(),
            before["passwordRequests"].as_u64().unwrap() + 1
        );
        assert_eq!(
            after["syncRequests"].as_u64().unwrap(),
            before["syncRequests"].as_u64().unwrap() + 1
        );
        cx.update(|_, cx| {
            let view = view.read(cx);
            assert!(view.client.overview.as_ref().unwrap().read_only);
            assert!(view.client.notice.contains("同步未完成"));
            assert!(view.client.form.is_none());
        });

        cx.update(|window, cx| {
            view.update(cx, |view, cx| view.sync_or_reconnect(window, cx));
        });
        cx.run_until_parked();
        assert_eq!(counters()["passwordRequests"], after["passwordRequests"]);
    }

    cx.update(|_, cx| {
        let view = view.read(cx);
        assert!(view.client.form.is_none());
        assert_eq!(view.client.state(), Session::Unlocked);
        assert!(!view.client.overview.as_ref().unwrap().read_only);
        assert!(view.client.overview.as_ref().unwrap().items.len() >= 2);
    });
    if std::env::var("BYTEWARDEN_TEST_AUTH_PHASE").as_deref() == Ok("offline") {
        // The fixture contains an attachment that a portable backup cannot carry.
        // Even a valid input must not reach the import endpoint after that omission.
        let dir = Path::new(&root).join("transfer");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("input.json"), r#"{"encrypted":false,"folders":[],"items":[{"type":2,"name":"Synthetic note","secureNote":{"type":0}}]}"#).unwrap();
        let imports = counters()["importRequests"].clone();
        cx.update(|_, cx| view.update(cx, |view, cx| view.test_import_with_backup(&dir, cx)));
        cx.run_until_parked();
        let file = std::fs::read_to_string(dir.join("before.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&file).unwrap()["encrypted"],
            true
        );
        assert!(!file.contains("fixture-user"));
        assert_eq!(counters()["importRequests"], imports);
        cx.update(|_, cx| {
            view.update(cx, |view, cx| {
                assert!(
                    view.client.notice.contains("备份存在遗漏"),
                    "{}",
                    view.client.notice
                );
                view.on_timeout_event(crate::timeout::Event::Emergency, cx);
                assert!(view.client.overview.is_none());
            });
        });
        cx.run_until_parked();
        assert_eq!(desktop::session(), Session::Locked);
        cx.update(|_, cx| assert_eq!(view.read(cx).client.state(), Session::Locked));
    } else if std::env::var("BYTEWARDEN_TEST_DEVELOPER_FIXTURE").as_deref() == Ok("1") {
        crate::workflow_tests::exercise_developer_picker(&view, cx, password, restored);
    }
    desktop::shutdown();
}

#[cfg(feature = "test-support")]
#[gpui::test]
fn login_tab_and_shift_tab_follow_visible_fields_and_add_https(gpui: &mut gpui::TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            view.client.initialized = true;
            view.begin_sign_in(window, cx);
            view.client.region = Region::Custom;
            view.client.server.update(cx, |field, cx| {
                field.set(" vault.example.com:8443/base/ ", cx)
            });
            view.client.server.read(cx).focus(window);
        });
    });
    cx.run_until_parked();
    cx.simulate_keystrokes("tab");
    cx.update(|window, cx| {
        let client = &view.read(cx).client;
        assert!(client.email.read(cx).is_focused(window));
        assert_eq!(
            client.server.read(cx).value(),
            "https://vault.example.com:8443/base"
        );
    });
    cx.simulate_keystrokes("tab");
    cx.update(|window, cx| assert!(view.read(cx).client.password.read(cx).is_focused(window)));
    cx.simulate_keystrokes("shift-tab");
    cx.update(|window, cx| assert!(view.read(cx).client.email.read(cx).is_focused(window)));
    cx.simulate_keystrokes("shift-tab");
    cx.update(|window, cx| assert!(view.read(cx).client.server.read(cx).is_focused(window)));

    // Switching to a cloud region removes the server from keyboard traversal.
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            view.client.region = Region::Us;
            view.client.email.read(cx).focus(window);
            cx.notify();
        });
    });
    cx.run_until_parked();
    cx.simulate_keystrokes("tab");
    cx.update(|window, cx| assert!(view.read(cx).client.password.read(cx).is_focused(window)));
    cx.simulate_keystrokes("tab");
    cx.update(|window, cx| assert!(view.read(cx).client.email.read(cx).is_focused(window)));

    // A verification step exposes only its code input, never the retained password.
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            view.client.login_challenge.device();
            view.client.code.read(cx).focus(window);
            cx.notify();
        });
    });
    cx.run_until_parked();
    for key in ["tab", "shift-tab"] {
        cx.simulate_keystrokes(key);
        cx.update(|window, cx| assert!(view.read(cx).client.code.read(cx).is_focused(window)));
    }
}

fn authenticator_options() -> TwoFactorOptions {
    TwoFactorOptions::new(Region::Us, [true, false, false, false, false, false])
}

fn device_then_two_factor() -> LoginChallenge {
    let mut flow = LoginChallenge::default();
    flow.device();
    let mut code = Zeroizing::new("synthetic-device-otp".to_owned());
    let device_code = flow.device_code(&mut code);
    assert!(code.is_empty());
    flow.two_factor(authenticator_options(), device_code);
    flow
}

#[cfg(feature = "test-support")]
#[gpui::test]
fn restored_account_offers_online_and_local_unlock_in_the_same_form(
    gpui: &mut gpui::TestAppContext,
) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            crate::workflow_tests::ready(view);
            view.client.accounts = vec![
                serde_json::from_value(serde_json::json!({
                    "id": "review-synthetic-account", "email": "review@example.test",
                    "serverMode": 2, "serverUrl": "https://vault.example.test",
                    "state": 2, "active": true, "needsSignIn": true, "helloEnabled": true
                }))
                .unwrap(),
            ];
            view.open_unlock(window, cx);
            assert!(view.client.form == Some(Form::SignIn));
            assert_eq!(
                view.client.reconnect().unwrap().email,
                "review@example.test"
            );
            assert!(view.client.local_unlock_account().unwrap().hello_enabled);
            view.restart_login(cx);
            assert_eq!(
                view.client.reconnect().unwrap().id,
                "review-synthetic-account"
            );

            let generation = view.client.form_generation;
            view.client.local_unlock_pending = true;
            view.client.busy = Some("synthetic unlock");
            view.close_form(cx);
            assert!(view.lock_queued);
            assert!(view.client.form_generation != generation);
            assert!(view.client.form.is_none());
            assert!(view.client.reconnect().is_none());
        });
    });
}

#[test]
fn device_otp_survives_two_factor_transition_and_is_supplied_separately_from_token() {
    let mut flow = device_then_two_factor();
    assert!(matches!(flow.challenge, Some(Challenge::TwoFactor(_))));
    assert_eq!(
        flow.pending_device_otp.as_deref().map(String::as_str),
        Some("synthetic-device-otp")
    );

    let mut token = Zeroizing::new("synthetic-authenticator-token".to_owned());
    let device_code = flow.device_code(&mut token);
    assert_eq!(device_code.as_str(), "synthetic-device-otp");
    assert_eq!(token.as_str(), "synthetic-authenticator-token");
    // Ownership moves to the worker; the UI retains no duplicate OTP buffer.
    assert!(flow.pending_device_otp.is_none());

    // A repeated server challenge retains the same device OTP for the next try.
    flow.two_factor(authenticator_options(), device_code);
    let device_code = flow.device_code(&mut token);
    assert_eq!(device_code.as_str(), "synthetic-device-otp");
}

#[test]
fn base_sign_in_never_sends_an_unrelated_code_as_a_device_otp() {
    let mut flow = LoginChallenge::default();
    let mut token = Zeroizing::new("synthetic-unused-code".to_owned());
    assert!(flow.device_code(&mut token).is_empty());
    assert_eq!(token.as_str(), "synthetic-unused-code");
}

#[test]
fn reset_clears_pending_challenge_and_invalidates_replies() {
    // close_form uses this reset on success, cancel, restart, and account cleanup.
    let mut flow = device_then_two_factor();
    let generation = flow.generation;
    assert!(flow.is_current(generation));
    flow.reset();
    assert!(flow.challenge.is_none());
    assert!(flow.pending_device_otp.is_none());
    assert!(!flow.is_current(generation));
}

#[test]
fn cancellation_during_worker_owned_otp_invalidates_the_late_reply() {
    let mut flow = device_then_two_factor();
    let generation = flow.generation;
    let mut token = Zeroizing::new("synthetic-token".to_owned());
    let worker_device_code = flow.device_code(&mut token);
    flow.reset();
    assert!(!flow.is_current(generation));
    assert!(flow.challenge.is_none());
    assert!(flow.pending_device_otp.is_none());
    // Like the guarded finish callback, discard the worker's zeroizing result.
    drop(worker_device_code);
}

#[test]
fn terminal_failures_return_to_base_form_instead_of_hiding_a_cleared_password() {
    for status in [
        Some(AuthStatus::Failed),
        Some(AuthStatus::Cancelled),
        Some(AuthStatus::AlreadySignedIn),
        Some(AuthStatus::AccountLimit),
        None, // Core argument/transport errors.
    ] {
        let mut flow = device_then_two_factor();
        assert!(flow.failure(status, false)); // Caller clears password and restarts sign-in.
        assert!(flow.challenge.is_none()); // render_form shows password on base sign-in.
        assert!(flow.pending_device_otp.is_none());
    }
}

#[test]
fn failed_final_auth_discards_device_otp_and_restarts_chain_for_retry() {
    for status in [
        AuthStatus::InvalidTwoFactor,
        AuthStatus::TimedOut,
        AuthStatus::RateLimited,
        AuthStatus::Failed,
        AuthStatus::Cancelled,
    ] {
        let mut flow = device_then_two_factor();
        let mut token = Zeroizing::new("synthetic-token".to_owned());
        let worker_device_code = flow.device_code(&mut token);
        assert!(flow.failure(Some(status), !worker_device_code.is_empty()));
        assert!(flow.challenge.is_none());
        assert!(flow.pending_device_otp.is_none());
    }
}

#[test]
fn failed_email_request_also_discards_pending_device_otp_and_restarts_chain() {
    let mut flow = device_then_two_factor();
    // Sending email does not take the pending OTP out of UI state.
    assert!(flow.failure(Some(AuthStatus::TimedOut), false));
    assert!(flow.challenge.is_none());
    assert!(flow.pending_device_otp.is_none());
}

#[test]
fn invalid_device_code_returns_to_device_challenge_and_discards_old_otp() {
    let mut flow = device_then_two_factor();
    assert!(!flow.failure(Some(AuthStatus::InvalidDeviceCode), true));
    assert!(matches!(flow.challenge, Some(Challenge::Device)));
    assert!(flow.pending_device_otp.is_none());
    let mut replacement = Zeroizing::new("synthetic-replacement-otp".to_owned());
    assert_eq!(
        flow.device_code(&mut replacement).as_str(),
        "synthetic-replacement-otp"
    );
    assert!(replacement.is_empty());
}

#[test]
fn ordinary_two_factor_retries_keep_challenge_when_no_device_otp_is_needed() {
    for status in [
        AuthStatus::InvalidTwoFactor,
        AuthStatus::TimedOut,
        AuthStatus::RateLimited,
    ] {
        let mut flow = LoginChallenge::default();
        flow.two_factor(authenticator_options(), Zeroizing::default());
        assert!(!flow.failure(Some(status), false));
        assert!(matches!(flow.challenge, Some(Challenge::TwoFactor(_))));
        assert!(flow.pending_device_otp.is_none());
    }
}

#[test]
fn renewed_device_challenge_discards_previously_accepted_otp() {
    let mut flow = device_then_two_factor();
    flow.device();
    assert!(matches!(flow.challenge, Some(Challenge::Device)));
    assert!(flow.pending_device_otp.is_none());
}

#[test]
fn manual_authenticator_matches_winui_for_every_supported_provider_projection() {
    // Empty metadata and masks containing only unknown/unsupported providers
    // both project to [false; 6]; no raw-mask constructor or core FFI is needed.
    for region in [Region::Us, Region::Eu, Region::Custom] {
        for bits in 0..64 {
            let supported = [
                bits & 1 != 0,
                bits & 2 != 0,
                bits & 4 != 0,
                bits & 8 != 0,
                bits & 16 != 0,
                bits & 32 != 0,
            ];
            let options = TwoFactorOptions::new(region, supported);
            let manual = region == Region::Custom && bits == 0;
            assert_eq!(options.manual_authenticator, manual);
            for (index, (provider, _)) in PROVIDERS.into_iter().enumerate() {
                assert_eq!(
                    options.offers(provider),
                    supported[index] || (provider == Provider::Authenticator && manual)
                );
            }
        }
    }
}

#[test]
fn manual_fallback_replaces_stale_provider_with_authenticator_and_remains_a_challenge() {
    let options = TwoFactorOptions::new(Region::Custom, [false; 6]);
    assert_eq!(
        options.selected(Provider::Email),
        Some(Provider::Authenticator)
    );
    let mut flow = LoginChallenge::default();
    flow.two_factor(options, Zeroizing::default());
    // Offering manual input never changes session/authentication status.
    assert!(matches!(flow.challenge, Some(Challenge::TwoFactor(_))));
    assert!(flow.pending_device_otp.is_none());
}

#[test]
fn advertised_provider_selection_preserves_previous_choice_and_cloud_has_no_fallback() {
    let options = TwoFactorOptions::new(Region::Custom, [true, true, false, false, false, true]);
    assert!(!options.manual_authenticator);
    assert_eq!(options.selected(Provider::Email), Some(Provider::Email));
    assert_eq!(
        options.selected(Provider::WebAuthn),
        Some(Provider::WebAuthn)
    );
    assert_eq!(
        options.selected(Provider::YubiKey),
        Some(Provider::Authenticator)
    );
    assert!(is_browser_provider(Provider::WebAuthn));
    assert!(is_browser_provider(Provider::Duo));
    assert!(is_browser_provider(Provider::OrganizationDuo));
    assert!(!is_browser_provider(Provider::Authenticator));
    for region in [Region::Us, Region::Eu] {
        let unsupported = TwoFactorOptions::new(region, [false; 6]);
        assert!(!unsupported.manual_authenticator);
        assert_eq!(unsupported.selected(Provider::Authenticator), None);
    }
}
