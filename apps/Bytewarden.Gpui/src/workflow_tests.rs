//! Controller and keyboard regressions on GPUI's isolated test platform.
use super::*;

#[gpui::test]
fn native_titlebar_presses_do_not_cancel_windows_default_actions(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(1260.), px(780.)));
    cx.run_until_parked();
    for unlocked in [false, true] {
        if unlocked {
            view.update(cx, |view, cx| {
                ready(view);
                cx.notify();
            });
            cx.run_until_parked();
        }
        for x in [100., 1260. - 115., 1260. - 69., 1260. - 23.] {
            let (propagated, default_prevented) =
                cx.simulate_event_with_result(gpui::MouseDownEvent {
                    position: gpui::point(px(x), px(20.)),
                    button: MouseButton::Left,
                    modifiers: gpui::Modifiers::none(),
                    click_count: 1,
                    first_mouse: false,
                });
            assert!(propagated, "caption press at {x} must propagate");
            assert!(
                !default_prevented,
                "caption press at {x} must preserve the Windows default action"
            );
        }
    }
}

#[gpui::test]
fn titlebar_hit_test_uses_platform_controls_at_requested_coordinates_after_repaint(
    cx: &mut TestAppContext,
) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(1260.), px(780.)));
    cx.run_until_parked();
    for unlocked in [false, true] {
        if unlocked {
            view.update(cx, |view, cx| {
                ready(view);
                cx.notify();
            });
            cx.run_until_parked();
        }
        // Windows draws caption buttons at the right edge. On other platforms
        // that space belongs to the shortcut button, which must not start a drag.
        let titlebar_points: &[(f32, Option<WindowControlArea>)] = if cfg!(windows) {
            &[
                (40., Some(WindowControlArea::Drag)),
                (1260. - 115., Some(WindowControlArea::Min)),
                (1260. - 69., Some(WindowControlArea::Max)),
                (1260. - 23., Some(WindowControlArea::Close)),
            ]
        } else {
            &[(40., Some(WindowControlArea::Drag)), (1260. - 23., None)]
        };
        for round in 0..3 {
            for &(x, expected) in titlebar_points {
                assert_eq!(
                    cx.window_control_area_at(gpui::point(px(x), px(20.))),
                    expected,
                    "requested area at {x}, repaint {round}, unlocked {unlocked}"
                );
            }
            assert_eq!(
                cx.window_control_area_at(gpui::point(px(600.), px(500.))),
                None
            );
            // Leave the cached mouse position over Min, then repaint. Subsequent
            // queries must still use their own positions and the new frame IDs.
            cx.simulate_mouse_move(
                gpui::point(px(1260. - 115.), px(20.)),
                None,
                gpui::Modifiers::none(),
            );
            view.update(cx, |_, cx| cx.notify());
            cx.run_until_parked();
        }
    }
}

#[gpui::test]
fn body_clicks_still_focus_the_shortcut_scope(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(1260.), px(780.)));
    view.update(cx, |view, cx| {
        ready(view);
        cx.notify();
    });
    cx.run_until_parked();
    cx.update(|window, cx| {
        view.read(cx).client.search.read(cx).focus(window);
        assert!(!view.read(cx).focus.is_focused(window));
    });
    cx.simulate_mouse_down(
        gpui::point(px(1000.), px(740.)),
        MouseButton::Left,
        gpui::Modifiers::none(),
    );
    cx.update(|window, cx| {
        assert!(view.read(cx).focus.is_focused(window));
    });
    cx.simulate_keystrokes("ctrl-k");
    view.read_with(cx, |view, _| assert!(view.ui.palette_open));
}

use bytewarden_core::desktop::{Account, Detail, Overview};
use gpui::{Entity, EntityInputHandler, TestAppContext, VisualTestContext, WindowControlArea};

pub(super) fn window(cx: &mut TestAppContext) -> (Entity<VaultPreview>, &mut VisualTestContext) {
    cx.update(bind_shortcuts);
    cx.add_window_view(|window, cx| {
        let focus = cx.focus_handle();
        focus.focus(window);
        let mut view =
            VaultPreview::initial_state(window, settings::Settings::default(), focus, cx);
        view.animate = false;
        view.settings.website_icons = false;
        view
    })
}

pub(super) fn ready(view: &mut VaultPreview) {
    view.client.initialized = true;
    view.client.accounts = vec![
        serde_json::from_value::<Account>(serde_json::json!({
            "id": "review-synthetic-account", "email": "review@example.test", "serverMode": 0,
            "serverUrl": "", "state": 1, "active": true, "needsSignIn": false
        }))
        .unwrap(),
    ];
    view.client.set_overview(Overview {
        items: vec![item("alpha", false), item("beta", true)],
        folders: Vec::new(),
        last_sync: String::new(),
        failures: 0,
        read_only: false,
        personal_blob_encryption: false,
    });
}

fn item(name: &str, archived: bool) -> Item {
    Item {
        id: name.into(),
        name: name.into(),
        subtitle: String::new(),
        item_type: 1,
        favorite: false,
        folder_id: None,
        organization_id: None,
        deleted: false,
        archived,
        reprompt: false,
        restricted: false,
        revision_date: "synthetic-revision".into(),
        website_host: None,
        has_passkey: false,
        has_totp: false,
    }
}

pub(super) fn detail() -> Detail {
    Detail {
        name: "synthetic".into(),
        fields: Vec::new(),
        item_type: 1,
        revision_date: String::new(),
        creation_date: String::new(),
        restricted: false,
        password_hidden: false,
        totp_request_id: None,
        attachment_request_id: None,
        totp: None,
        passkeys: Vec::new(),
        attachment_files: Vec::new(),
        can_upload_attachments: false,
        can_delete_attachments: false,
        attachment_failures: 0,
        password_revision_date: None,
        password_strength: None,
        password_history: Vec::new(),
    }
}

pub(super) fn field(label: &str, value: &str, sensitive: bool, custom: bool) -> desktop::Field {
    desktop::Field {
        label: label.into(),
        value: value.into(),
        sensitive,
        custom,
        launch_uri: None,
    }
}

#[test]
fn row_actions_require_the_appropriate_type_and_field_visibility() {
    for (kind, name, sensitive) in [
        (1, "用户名", false),
        (1, "密码", true),
        (2, "备注", false),
        (3, "卡号", true),
        (3, "安全码", true),
        (4, "邮箱", false),
        (4, "用户名", false),
    ] {
        let mut d = detail();
        d.item_type = kind;
        d.fields.push(field(name, "custom", sensitive, true));
        assert!(d.quick_copy_value(name).is_none());
        d.fields.push(field(name, "native", sensitive, false));
        assert!(
            d.quick_copy_value(name)
                .is_some_and(|v| v.as_str() == "native")
        );
        d.restricted = true;
        assert!(d.quick_copy_value(name).is_none());
        d.restricted = false;
        d.password_hidden = true;
        assert_eq!(d.quick_copy_value(name).is_some(), !sensitive);
        d.password_hidden = false;
        d.fields.push(field(name, "duplicate", sensitive, false));
        assert!(d.quick_copy_value(name).is_none());
    }
    let mut ssh = detail();
    ssh.item_type = 5;
    ssh.fields = vec![
        field("私钥", "synthetic", true, false),
        field("公钥", "invalid", false, false),
    ];
    assert!(ssh.quick_copy_value("私钥").is_none());
    assert!(ssh.quick_copy_value("公钥").is_none());
}

#[gpui::test]
fn pending_row_copy_is_cancelled_on_overview_replacement(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.selected = Some(0);
        view.selected_item_id = Some("alpha".into());
        view.pending_quick_copy = Some(PendingQuickCopy {
            item_id: "alpha".into(),
            overview_generation: view.client.overview_generation,
            action: QuickCopyAction::Password,
        });
        let mut d = detail();
        d.revision_date = "synthetic-revision".into();
        d.fields.push(field("密码", "native", true, false));
        view.client.detail = Some(d);
        view.client.overview_generation += 1;
        cx.write_to_clipboard(gpui::ClipboardItem::new_string("unchanged".into()));
        view.complete_pending_quick_copy(cx);
        assert!(view.pending_quick_copy.is_none() && view.client.detail.is_none());
        assert_eq!(
            cx.read_from_clipboard().unwrap().text().as_deref(),
            Some("unchanged")
        );
    });
}

#[gpui::test]
fn totp_shortcut_rejects_a_live_code_from_a_stale_detail(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.selected = Some(0);
        view.selected_item_id = Some("alpha".into());
        let now = chrono::Utc::now().timestamp();
        let mut d = detail();
        d.revision_date = "synthetic-revision".into();
        d.totp = Some(desktop::Totp::Ready {
            value: desktop::TotpCode {
                code: "123456".into(),
                period: 30,
                valid_from: now - 1,
                valid_until: now + 29,
            },
        });
        view.client.detail = Some(d);
        view.quick_copy_totp(cx);
        assert_eq!(
            cx.read_from_clipboard().unwrap().text().as_deref(),
            Some("123456")
        );
        cx.write_to_clipboard(gpui::ClipboardItem::new_string("unchanged".into()));
        view.client.overview.as_mut().unwrap().items[0].revision_date = "newer".into();
        view.quick_copy_totp(cx);
        assert_eq!(
            cx.read_from_clipboard().unwrap().text().as_deref(),
            Some("unchanged")
        );
    });
}

#[gpui::test]
fn row_copy_uses_only_the_selected_native_field(cx: &mut TestAppContext) {
    const PUBLIC: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[0].item_type = 5;
        let read = |cx: &gpui::App| cx.read_from_clipboard().and_then(|i| i.text()).unwrap();
        for (action, revision, fingerprint, expected) in [
            (
                QuickCopyAction::SshFingerprint,
                "synthetic-revision",
                None,
                "unchanged",
            ),
            (
                QuickCopyAction::SshPublicKey,
                "synthetic-revision",
                None,
                PUBLIC,
            ),
            (QuickCopyAction::SshPublicKey, "earlier", None, "unchanged"),
            (
                QuickCopyAction::SshPublicKey,
                "synthetic-revision",
                Some("mismatch"),
                "unchanged",
            ),
            (
                QuickCopyAction::SshFingerprint,
                "synthetic-revision",
                Some("mismatch"),
                "unchanged",
            ),
        ] {
            view.selected = Some(0);
            view.selected_item_id = Some("alpha".into());
            let mut d = detail();
            d.item_type = 5;
            d.revision_date = revision.into();
            d.fields = vec![
                field("公钥", "custom", true, true),
                field("指纹", "extra", false, true),
                field("公钥", &format!("{PUBLIC} ignored-comment"), false, false),
            ];
            if let Some(fingerprint) = fingerprint {
                d.fields.push(field("指纹", fingerprint, false, false));
            }
            view.client.detail = Some(d);
            cx.write_to_clipboard(gpui::ClipboardItem::new_string("unchanged".into()));
            view.request_quick_copy("alpha".into(), action, cx);
            assert_eq!(read(cx), expected, "revision {revision}");
        }
    });
}

fn click(cx: &mut VisualTestContext, selector: &'static str) {
    let bounds = cx
        .debug_bounds(selector)
        .unwrap_or_else(|| panic!("{selector} is not rendered"));
    cx.simulate_click(bounds.center(), gpui::Modifiers::none());
    cx.run_until_parked();
}

fn picker_clipboard(cx: &mut VisualTestContext) -> String {
    cx.update(|_, app| {
        app.read_from_clipboard()
            .and_then(|i| i.text())
            .unwrap_or_default()
    })
}

fn seed_picker_clipboard(cx: &mut VisualTestContext, value: &str) {
    cx.update(|_, app| app.write_to_clipboard(gpui::ClipboardItem::new_string(value.to_owned())));
}

fn advance_timer(cx: &mut VisualTestContext, ms: u64) {
    cx.run_until_parked();
    cx.cx.executor().advance_clock(Duration::from_millis(ms));
    cx.run_until_parked();
}

#[gpui::test]
fn clipboard_timer_reselecting_or_lengthening_never_extends_an_existing_copy(
    cx: &mut TestAppContext,
) {
    let (view, cx) = window(cx);
    view.update(cx, |v, cx| {
        ready(v);
        v.copy_protected(Zeroizing::new("synthetic-first".into()), cx);
    });
    advance_timer(cx, 14_000);
    view.update(cx, |v, cx| {
        v.set_clipboard_delay(15, cx);
        v.set_clipboard_delay(120, cx);
    });
    advance_timer(cx, 999);
    assert_eq!(picker_clipboard(cx), "synthetic-first");
    advance_timer(cx, 1);
    assert!(picker_clipboard(cx).is_empty());
    view.update(cx, |v, cx| {
        v.copy_protected(Zeroizing::new("synthetic-next".into()), cx)
    });
    advance_timer(cx, 119_999);
    assert_eq!(picker_clipboard(cx), "synthetic-next");
    advance_timer(cx, 1);
    assert!(picker_clipboard(cx).is_empty());
}

#[gpui::test]
fn clipboard_timer_repeated_changes_keep_the_earliest_deadline(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |v, cx| {
        ready(v);
        v.set_clipboard_delay(60, cx);
        v.copy_protected(Zeroizing::new("synthetic-first".into()), cx);
    });
    advance_timer(cx, 1_000);
    view.update(cx, |v, cx| v.set_clipboard_delay(30, cx));
    advance_timer(cx, 1_000);
    view.update(cx, |v, cx| v.set_clipboard_delay(10, cx));
    advance_timer(cx, 1_000);
    view.update(cx, |v, cx| v.set_clipboard_delay(120, cx));
    advance_timer(cx, 6_999);
    assert_eq!(picker_clipboard(cx), "synthetic-first");
    advance_timer(cx, 1);
    assert!(picker_clipboard(cx).is_empty());
    view.update(cx, |v, cx| {
        v.copy_protected(Zeroizing::new("synthetic-next".into()), cx);
    });
    advance_timer(cx, 20_000);
    assert_eq!(picker_clipboard(cx), "synthetic-next");
    advance_timer(cx, 30_000);
    assert_eq!(picker_clipboard(cx), "synthetic-next");
    advance_timer(cx, 69_999);
    assert_eq!(picker_clipboard(cx), "synthetic-next");
    advance_timer(cx, 1);
    assert!(picker_clipboard(cx).is_empty());
}

#[gpui::test]
fn clipboard_timer_shortening_counts_from_copy_even_when_already_overdue(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |v, _| ready(v));
    for elapsed in [4_000, 12_000] {
        view.update(cx, |v, cx| {
            v.set_clipboard_delay(60, cx);
            v.copy_protected(Zeroizing::new("synthetic-value".into()), cx);
        });
        advance_timer(cx, elapsed);
        view.update(cx, |v, cx| v.set_clipboard_delay(10, cx));
        if elapsed < 10_000 {
            advance_timer(cx, 9_999 - elapsed);
            assert_eq!(picker_clipboard(cx), "synthetic-value");
            advance_timer(cx, 1);
        }
        assert!(picker_clipboard(cx).is_empty(), "elapsed {elapsed} ms");
    }
}

#[gpui::test]
fn clipboard_timer_respects_new_owners_even_with_identical_text(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |v, cx| {
        ready(v);
        v.copy_protected(Zeroizing::new("synthetic-one".into()), cx);
    });
    advance_timer(cx, 12_000);
    view.update(cx, |v, cx| {
        v.copy_protected(Zeroizing::new("synthetic-two".into()), cx)
    });
    advance_timer(cx, 3_000);
    assert_eq!(picker_clipboard(cx), "synthetic-two");
    seed_picker_clipboard(cx, "synthetic-two");
    advance_timer(cx, 12_000);
    assert_eq!(picker_clipboard(cx), "synthetic-two");
    view.update(cx, |v, cx| {
        v.copy_protected(Zeroizing::new("synthetic-three".into()), cx);
        v.clear_account_view(cx);
    });
    assert!(picker_clipboard(cx).is_empty());
    seed_picker_clipboard(cx, "external");
    advance_timer(cx, 15_000);
    assert_eq!(picker_clipboard(cx), "external");
}

#[gpui::test]
fn clipboard_timer_retries_a_busy_copy_until_clear_or_replacement(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |v, cx| {
        ready(v);
        v.set_clipboard_delay(10, cx);
        assert!(v.clipboard_timer.is_none());
        v.copy_protected(Zeroizing::new("synthetic-retry".into()), cx);
        v.clipboard.busy = true;
        assert!(!v.try_copy_protected(Zeroizing::new("failed".into()), "test", "test", cx));
    });
    advance_timer(cx, 10_000);
    assert_eq!(picker_clipboard(cx), "synthetic-retry");
    view.update(cx, |v, cx| {
        v.set_clipboard_delay(120, cx);
        v.clipboard.busy = false;
    });
    advance_timer(cx, 250);
    assert!(picker_clipboard(cx).is_empty());
    view.update(cx, |v, cx| {
        assert!(v.clipboard_timer.is_none());
        v.copy_protected(Zeroizing::new("synthetic-old".into()), cx);
        v.clipboard.busy = true;
        v.clear_account_view(cx);
    });
    advance_timer(cx, 250);
    assert_eq!(picker_clipboard(cx), "synthetic-old");
    view.update(cx, |v, cx| {
        ready(v);
        v.clipboard.busy = false;
        v.set_clipboard_delay(10, cx);
        v.copy_protected(Zeroizing::new("synthetic-new".into()), cx);
    });
    advance_timer(cx, 9_999);
    assert_eq!(picker_clipboard(cx), "synthetic-new");
    advance_timer(cx, 1);
    assert!(picker_clipboard(cx).is_empty());
}

/// The synthetic client has a read-only snapshot and no protected server session.
#[cfg(windows)]
pub(crate) fn exercise_offline_developer_picker(
    view: &Entity<VaultPreview>,
    cx: &mut VisualTestContext,
    password: &str,
) {
    view.update(cx, |v, cx| v.toggle_quick_window(cx));
    cx.run_until_parked();
    let popup = view.read_with(cx, |v, _| v.ui.quick.window.unwrap());
    cx.cx.simulate_input(popup, "Synthetic Developer");
    cx.cx.simulate_keystrokes(popup, "ctrl-c");
    view.read_with(cx, |v, _| assert!(v.ui.quick.reprompt().is_some()));
    cx.cx.simulate_input(popup, password);
    cx.cx.simulate_keystrokes(popup, "enter");
    cx.run_until_parked();
    let query = view.read_with(cx, |v, _| v.picker_query_for_test());
    for (source, expected) in [
        ("%db_password_alt%", "DB_PASSWORD_ALT"),
        ("$env:DB_PASSWORD='synthetic'", ""),
        ("${env:db_password}", "DB_PASSWORD"),
    ] {
        seed_picker_clipboard(cx, source);
        cx.cx.simulate_keystrokes(popup, "ctrl-v");
        if expected.is_empty() {
            cx.cx.simulate_keystrokes(popup, "enter");
        }
        cx.run_until_parked();
        query.read_with(cx, |q, _| assert_eq!(q.value(), expected));
        assert_eq!(picker_clipboard(cx), source);
    }
    cx.cx.simulate_keystrokes(popup, "enter");
    cx.run_until_parked();
    assert_eq!(picker_clipboard(cx), "synthetic-field-only");
    query.read_with(cx, |q, _| assert!(q.value().is_empty()));
    view.update(cx, |v, cx| {
        assert!(v.client.overview.as_ref().unwrap().read_only);
        assert!(v.ui.quick.window.is_none() && !v.ui.quick.picking());
        v.clear_clipboard(cx);
    });
    assert!(picker_clipboard(cx).is_empty());
}

/// Driven only by the isolated synthetic SDK fixture in test-gpui-restart.py.
#[cfg(windows)]
pub(crate) fn exercise_developer_picker(
    view: &Entity<VaultPreview>,
    cx: &mut VisualTestContext,
    password: &str,
    restored: bool,
) {
    let open_note = |cx: &mut VisualTestContext| {
        view.read_with(cx, |v, _| {
            let overview = v.client.overview.as_ref().unwrap();
            let item = overview
                .items
                .iter()
                .find(|i| i.name == "Synthetic Developer")
                .expect("synthetic note missing");
            assert!(item.reprompt && !item.restricted && !item.archived && item.item_type == 2);
        });
        cx.simulate_keystrokes("ctrl-k");
        view.read_with(cx, |v, _| {
            assert!(v.ui.palette_open, "command palette did not open")
        });
        cx.simulate_input("Synthetic Developer");
        view.read_with(cx, |v, _| {
            assert_eq!(v.ui.palette_query, "Synthetic Developer")
        });
        assert!(
            cx.debug_bounds("quick-developer").is_some(),
            "missing developer action"
        );
        cx.simulate_keystrokes("ctrl-c");
        view.read_with(cx, |v, _| {
            assert!(v.ui.quick.reprompt().is_some());
            assert!(!v.ui.quick.picking());
        });
        assert!(cx.debug_bounds("quick-field-expiry").is_none());
    };
    seed_picker_clipboard(cx, "sentinel");
    open_note(cx);
    if !restored {
        cx.simulate_input("synthetic-wrong");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        view.read_with(cx, |v, _| {
            assert!(v.ui.quick.reprompt().is_some() && !v.ui.quick.picking())
        });
        assert_eq!(picker_clipboard(cx), "sentinel");
    }
    cx.simulate_input(password);
    cx.simulate_keystrokes("enter");
    cx.run_until_parked();
    view.read_with(cx, |v, _| assert!(v.ui.quick.picking()));
    assert!(cx.debug_bounds("quick-field-expiry").is_some());
    cx.simulate_input("DB_PASS");
    cx.simulate_keystrokes("enter");
    assert_eq!(picker_clipboard(cx), "sentinel");
    let picker_input = view.read_with(cx, |v, _| v.picker_query_for_test());
    // A rejected paste must suppress a previous selection, including the
    // default offered by a picker with only one field. Never echo the value.
    cx.simulate_keystrokes("down");
    for (bad, reference) in [
        (
            "DB_PASSWORD=synthetic-do-not-echo",
            "export db_password=\r\n",
        ),
        ("$env:DB_PASSWORD='synthetic'", "%db_password%"),
        ("%UNKNOWN%", "$env:db_password"),
    ] {
        seed_picker_clipboard(cx, bad);
        cx.simulate_keystrokes("ctrl-v enter");
        cx.run_until_parked();
        assert_eq!(picker_clipboard(cx), bad);
        picker_input.read_with(cx, |q, _| assert!(q.value().is_empty()));
        view.read_with(cx, |v, _| assert!(v.ui.quick.picking()));
        seed_picker_clipboard(cx, reference);
        cx.simulate_keystrokes("ctrl-v");
        picker_input.read_with(cx, |q, _| assert_eq!(q.value(), "DB_PASSWORD"));
        assert_eq!(
            picker_clipboard(cx),
            reference,
            "a reference must still need Enter"
        );
    }
    if restored {
        // Cursor moves must not clear a manual choice and snap to the exact hit.
        cx.simulate_keystrokes("down left home end right");
    }
    cx.simulate_keystrokes("enter");
    cx.run_until_parked();
    assert_eq!(
        picker_clipboard(cx),
        if restored {
            "synthetic-other"
        } else {
            "synthetic-field-only"
        }
    );
    picker_input.read_with(cx, |q, _| assert!(q.value().is_empty()));
    view.read_with(cx, |v, _| {
        assert!(!v.ui.palette_open && !v.ui.quick.picking())
    });
    assert!(cx.debug_bounds("quick-field-expiry").is_none());
    view.update(cx, |v, cx| v.clear_clipboard(cx));
    assert_eq!(picker_clipboard(cx), "");

    // The floating window must use the same protected single-field path.
    view.update(cx, |v, cx| v.toggle_quick_window(cx));
    cx.run_until_parked();
    let floating = view.read_with(cx, |v, _| v.ui.quick.window.unwrap());
    cx.cx.simulate_input(floating, "Synthetic SSH");
    cx.cx.simulate_keystrokes(floating, "ctrl-c");
    cx.run_until_parked();
    view.read_with(cx, |v, _| assert!(v.ui.quick.picking()));
    assert_eq!(picker_clipboard(cx), "");
    seed_picker_clipboard(cx, "privateKey=synthetic");
    cx.cx.simulate_keystrokes(floating, "ctrl-v enter");
    cx.run_until_parked();
    assert_eq!(picker_clipboard(cx), "privateKey=synthetic");
    view.read_with(cx, |v, _| assert!(v.ui.quick.picking()));
    if !restored {
        cx.cx.simulate_keystrokes(floating, "down");
    }
    if restored {
        cx.cx.simulate_input(floating, "keyFingerprint");
    }
    cx.cx.simulate_keystrokes(floating, "enter");
    cx.run_until_parked();
    assert_eq!(
        picker_clipboard(cx),
        if restored {
            "SHA256:mKqU+0K8OhKmA8bBQi9Rz0Q5l7/g160hIP+rJYSTNj4"
        } else {
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
        }
    );
    view.read_with(cx, |v, _| {
        assert!(!v.ui.quick.picking() && v.ui.quick.window.is_none())
    });
    seed_picker_clipboard(cx, "external replacement");
    view.update(cx, |v, cx| v.clear_clipboard(cx));
    assert_eq!(picker_clipboard(cx), "external replacement");

    cx.simulate_keystrokes("ctrl-k");
    cx.simulate_input("Synthetic SSH");
    click(cx, "quick-developer");
    view.read_with(cx, |v, _| assert!(v.ui.quick.picking()));
    assert!(cx.debug_bounds("quick-field-expiry").is_none());
    let query = view.read_with(cx, |v, _| v.picker_query_for_test());
    cx.simulate_input("publicKey");
    view.update(cx, |v, cx| {
        v.client.overview_generation += 1;
        cx.notify();
    });
    cx.run_until_parked();
    query.read_with(cx, |q, _| assert!(q.value().is_empty()));
    cx.simulate_keystrokes("enter");
    view.read_with(cx, |v, _| assert!(!v.ui.quick.picking()));
    assert_eq!(picker_clipboard(cx), "external replacement");
}

#[gpui::test]
fn plain_and_badged_titles_keep_their_width_in_both_selection_modes(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.settings.animations = false;
        let rows = &mut view.client.overview.as_mut().unwrap().items;
        rows[0].name = "校园 SSO 测试号".into();
        rows[0].subtitle = "20260001-test".into();
        rows[1].archived = false;
        rows[1].favorite = true;
        rows[1].has_passkey = true;
        rows[1].name = "A long login name with status icons".into();
        cx.notify();
    });
    for batch in [false, true] {
        if batch {
            view.update(cx, |view, cx| view.toggle_selection(cx));
        }
        for width in [1260., 390., 760.] {
            cx.simulate_resize(size(px(width), px(600.)));
            cx.run_until_parked();
            let title = cx.debug_bounds("vault-title-0").unwrap();
            let sub = cx.debug_bounds("vault-subtitle-0").unwrap();
            let other = cx.debug_bounds("vault-title-1").unwrap();
            let row = cx.debug_bounds("vault-row-0").unwrap();
            assert!(sub.size.width > px(100.));
            assert_eq!(title.left(), sub.left());
            assert_eq!(title.right(), sub.right(), "width {width}, batch {batch}");
            assert!(title.bottom() <= sub.top());
            assert!(row.contains(&title.center()));
            assert_eq!(other.left(), title.left());
            assert!(other.size.width > px(0.) && other.right() < title.right());
        }
    }
}

#[gpui::test]
fn changing_queries_preserves_in_flight_rows_and_reuses_the_current_result(
    cx: &mut TestAppContext,
) {
    let (view, cx) = window(cx);
    view.update(cx, |view, _| {
        ready(view);
        let overview = view.client.overview.as_mut().unwrap();
        overview.items[1].archived = false;
        let initial = view.indices();
        assert_eq!(initial.as_slice(), &[0, 1]);
        assert!(Rc::ptr_eq(&initial, &view.indices()));
        view.query = "beta".into();
        view.invalidate_query();
        let filtered = view.indices();
        assert_eq!(filtered.as_slice(), &[1]);
        assert_eq!(initial.as_slice(), &[0, 1]);
        assert!(Rc::ptr_eq(&filtered, &view.indices()));
        view.client.clear_overview();
        assert!(view.indices().is_empty());
        assert_eq!(filtered.as_slice(), &[1]);
    });
}

#[gpui::test]
fn folder_counts_group_repeated_ids_and_reset_on_new_overview(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, _| {
        ready(view);
        let mut overview = view.client.overview.take().unwrap();
        for name in ["one", "two", "removed", "archived"] {
            let mut row = item(name, name == "archived");
            row.folder_id = Some("工作".into());
            row.deleted = name == "removed";
            overview.items.push(row);
        }
        view.client.set_overview(overview);
        let count = |v: &VaultPreview, id: &str| {
            v.ui.folder_item_count(
                v.client.overview_generation,
                v.client.overview.as_ref().unwrap(),
                id,
            )
        };
        assert_eq!(count(view, "工作"), 2);
        assert_eq!(count(view, ""), 1);
        assert_eq!(count(view, "unknown"), 0);
        ready(view);
        assert_eq!(count(view, "工作"), 0);
        assert_eq!(count(view, ""), 1);
    });
}

#[gpui::test]
fn consecutive_searches_reuse_rows_until_the_overview_changes(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, _| {
        ready(view);
        let overview = view.client.overview.as_mut().unwrap();
        overview.items = (0..1000)
            .map(|i| item(&format!("账号-{i:04}"), false))
            .collect();
        let first = view.indices();
        let allocation = first.as_ptr();
        assert_eq!(first.len(), 1000);
        drop(first);
        for (query, n) in [
            ("账号-01", 100),
            ("账号-012", 10),
            ("账号 01", 119),
            ("无匹配", 0),
            ("", 1000),
        ] {
            view.query = query.into();
            view.invalidate_query();
            let rows = view.indices();
            assert_eq!(rows.len(), n);
            assert_eq!(rows.as_ptr(), allocation);
        }
        ready(view);
        let rows = view.indices();
        assert_eq!(rows.as_slice(), &[0]);
        assert!(rows.capacity() < 1000);
        view.client.clear_overview();
        view.invalidate_query();
        assert_eq!(view.indices().capacity(), 0);
    });
}

#[gpui::test]
fn a_single_filtered_row_still_paints_and_handles_clicks(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(1260.), px(780.)));
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[1].archived = false;
        view.settings.animations = false;
        view.query = "beta".into();
        assert_eq!(view.indices().as_ref(), &[1]);
        view.toggle_selection(cx);
        cx.notify();
    });
    cx.run_until_parked();
    assert!(cx.debug_bounds("vault-row-0").is_none());
    let bounds = cx.debug_bounds("vault-row-1").unwrap();
    assert!(
        cx.debug_bounds("list-pane")
            .unwrap()
            .contains(&bounds.center())
    );
    click(cx, "vault-row-1");
    assert!(view.read_with(cx, |view, _| view.selection.ids.contains("beta")));
    cx.simulate_resize(size(px(420.), px(410.)));
    cx.run_until_parked();
    click(cx, "vault-row-1");
    assert!(view.read_with(cx, |view, _| view.selection.ids.is_empty()));
}

#[gpui::test]
fn login_icon_picker_closes_on_escape_outside_click_or_detail_change(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(1260.), px(780.)));
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[1].archived = false;
        view.ui.icon_scope = Some("synthetic-scope".into());
        view.selected = Some(0);
        view.selected_item_id = Some("alpha".into());
        view.client.detail = Some(detail());
        cx.notify();
    });
    cx.run_until_parked();
    assert!(cx.debug_bounds("site-icon-picker").is_none());
    click(cx, "choose-site-icon");
    assert!(cx.debug_bounds("site-icon-picker").is_some());
    click(cx, "icon-choice-0");
    assert!(cx.debug_bounds("site-icon-picker").is_none());
    click(cx, "choose-site-icon");
    let tile = cx.debug_bounds("choose-site-icon").unwrap();
    let picker = cx.debug_bounds("site-icon-picker").unwrap();
    assert_eq!(picker.left(), tile.left());
    assert!(picker.top() >= tile.bottom());
    cx.simulate_keystrokes("escape");
    cx.run_until_parked();
    assert!(cx.debug_bounds("site-icon-picker").is_none());
    click(cx, "choose-site-icon");
    assert!(cx.debug_bounds("site-icon-picker").is_some());
    cx.simulate_click(gpui::point(px(1100.), px(650.)), gpui::Modifiers::none());
    cx.run_until_parked();
    assert!(cx.debug_bounds("site-icon-picker").is_none());
    click(cx, "choose-site-icon");
    assert!(cx.debug_bounds("site-icon-picker").is_some());
    view.update(cx, |view, cx| {
        view.close_detail();
        view.selected = Some(1);
        view.selected_item_id = Some("beta".into());
        view.client.detail = Some(detail());
        cx.notify();
    });
    cx.run_until_parked();
    assert!(cx.debug_bounds("site-icon-picker").is_none());
    view.read_with(cx, |view, _| assert!(view.ui.icon_picker.is_none()));
    click(cx, "choose-site-icon");
    assert!(cx.debug_bounds("site-icon-picker").is_some());
    click(cx, "choose-site-icon");
    assert!(cx.debug_bounds("site-icon-picker").is_none());
}

#[gpui::test]
fn vault_layout_keeps_one_list_search_and_independent_navigation(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.settings.animations = false;
        view.selected = Some(0);
        view.selected_item_id = Some("alpha".into());
        view.client.detail = Some(detail());
        cx.notify();
    });
    for width in [1280., 860., 859., 640., 639., 420., 1280.] {
        cx.simulate_resize(size(px(width), px(600.)));
        cx.run_until_parked();
        let nav = cx.debug_bounds("navigation");
        let list = cx.debug_bounds("list-pane");
        let search = cx.debug_bounds("list-search");
        let toolbar = cx.debug_bounds("detail-toolbar").unwrap();
        assert_eq!(nav.is_some(), width >= 860., "navigation at {width}");
        assert_eq!(list.is_some(), width >= 640., "list at {width}");
        assert_eq!(search.is_some(), list.is_some(), "search at {width}");
        assert_eq!(cx.debug_bounds("splitter").is_some(), list.is_some());
        if let Some(list) = list {
            assert!(list.contains(&search.unwrap().center()));
            assert!(list.right() <= toolbar.left());
            assert!(toolbar.size.width >= px(ui::tokens::size::DETAIL_MIN));
            if let Some(nav) = nav {
                assert!(nav.right() < list.left());
                assert!(nav.top() > list.top());
                assert!(nav.bottom() < list.bottom());
            }
        } else {
            assert_eq!(toolbar.size.width, px(width));
        }
    }
    cx.simulate_keystrokes("ctrl-b");
    cx.run_until_parked();
    assert!(cx.debug_bounds("navigation").is_none());
    assert_eq!(cx.debug_bounds("list-pane").unwrap().left(), px(0.));
    cx.simulate_resize(size(px(460.), px(520.)));
    cx.run_until_parked();
    cx.simulate_keystrokes("ctrl-f");
    cx.run_until_parked();
    assert!(cx.debug_bounds("list-search").is_some());
    assert!(cx.debug_bounds("detail-toolbar").is_none());
    let list = cx.debug_bounds("list-pane");
    cx.simulate_keystrokes("ctrl-b");
    cx.run_until_parked();
    assert!(cx.debug_bounds("navigation").is_some());
    assert_eq!(cx.debug_bounds("list-pane"), list, "drawer moved the list");
    cx.simulate_keystrokes("escape");
    cx.run_until_parked();
    assert!(cx.debug_bounds("navigation").is_none());
}

#[gpui::test]
fn generator_dialog_keeps_the_close_button_reachable_and_returns_to_its_origin(
    cx: &mut TestAppContext,
) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(420.), px(410.)));
    view.update(cx, |view, cx| {
        ready(view);
        view.settings.animations = false;
        view.page = Page::About;
        view.open_page(Page::Generator, cx);
    });
    cx.run_until_parked();
    let card = cx.debug_bounds("generator-dialog").unwrap();
    let close = cx.debug_bounds("close-generator").unwrap();
    assert!(card.contains(&close.center()));
    assert!(card.bottom() <= px(410.) && card.left() >= px(0.));
    click(cx, "close-generator");
    assert!(view.read_with(cx, |view, _| view.page == Page::About));
    view.update(cx, |view, cx| view.open_page(Page::Generator, cx));
    cx.run_until_parked();
    cx.simulate_keystrokes("escape");
    cx.run_until_parked();
    assert!(view.read_with(cx, |view, _| view.page == Page::About));
}

#[gpui::test]
fn vault_layout_menus_close_on_outside_press_toggle_and_escape(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(1050.), px(700.)));
    view.update(cx, |view, cx| {
        ready(view);
        view.settings.animations = false;
        view.selected = Some(0);
        view.selected_item_id = Some("alpha".into());
        view.client.detail = Some(detail());
        cx.notify();
    });
    cx.run_until_parked();
    click(cx, "new-item");
    assert!(cx.debug_bounds("new-item-menu").is_some());
    click(cx, "new-item");
    assert!(cx.debug_bounds("new-item-menu").is_none());
    click(cx, "new-item");
    click(cx, "detail-toolbar");
    assert!(cx.debug_bounds("new-item-menu").is_none());
    click(cx, "hero-more");
    assert!(view.read_with(cx, |view, _| view.ui.item_menu_open));
    cx.simulate_keystrokes("escape");
    cx.run_until_parked();
    assert!(!view.read_with(cx, |view, _| view.ui.item_menu_open));
}

#[gpui::test]
fn vault_layout_keeps_bulk_actions_in_the_list_at_small_sizes(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.settings.animations = false;
        // Establish the account scope before selecting, as the first list render does.
        view.indices();
        view.toggle_selection(cx);
        view.toggle_selected_id("alpha", cx);
        cx.notify();
    });
    for (width, height) in [(640., 560.), (420., 410.), (1000., 650.)] {
        cx.simulate_resize(size(px(width), px(height)));
        cx.run_until_parked();
        let list = cx.debug_bounds("list-pane").unwrap();
        let bar = cx.debug_bounds("batch-bar").unwrap();
        assert!(
            bar.bottom() <= list.bottom() && bar.size.height > px(50.),
            "{list:?} {bar:?}"
        );
        for id in ["clear-selection", "selection-move", "select-visible"] {
            let action = cx.debug_bounds(id).unwrap();
            assert!(
                bar.contains(&action.center()),
                "{id}: {action:?} not in {bar:?}"
            );
        }
    }
    click(cx, "selection-move");
    assert!(view.read_with(cx, |view, _| view.selection.move_picker));
    click(cx, "clear-selection");
    assert!(view.read_with(cx, |view, _| view.selection.ids.is_empty()));
}

#[gpui::test]
fn palette_submit_ignores_empty_results_and_rechecks_state_after_opening(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = window(gpui);
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            ready(view);
            view.open_command_palette(window, cx);
            view.ui.palette_query = "synthetic-no-such-command-497125".into();
            view.ui.palette_selected = usize::MAX;
            assert!(view.collect_palette_entries().is_empty());
            view.submit_command_palette(window, cx);
            assert!(view.ui.palette_open);
            assert!(!view.ui.shortcuts_open);
            view.ui.palette_query = "快捷键指南".into();
            view.lock_queued = true;
            view.submit_command_palette(window, cx);
            assert!(!view.ui.shortcuts_open);
            view.lock_queued = false;
            view.client.form = Some(client::Form::EditorPassword);
            view.submit_command_palette(window, cx);
            assert!(!view.ui.shortcuts_open);
            assert!(view.client.busy.is_none());
            view.client.form = None;
            view.submit_command_palette(window, cx);
            assert!(
                view.ui.shortcuts_open,
                "out-of-range selection is clamped only after all guards pass"
            );
            assert!(!view.ui.palette_open);
        })
    });
}

#[gpui::test]
fn palette_enter_uses_the_bound_submit_action_exactly_once(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        cx.notify();
    });
    cx.simulate_keystrokes("ctrl-k");
    cx.simulate_input("快捷键指南");
    cx.simulate_keystrokes("down enter");
    view.read_with(cx, |view, _| {
        assert!(!view.ui.palette_open);
        assert!(
            view.ui.shortcuts_open,
            "a double execution would toggle the modal closed again"
        );
        assert!(view.client.busy.is_none());
    });
}

#[gpui::test]
fn palette_shortcuts_bind_only_to_the_highlighted_login_and_leave_detail_alone(
    cx: &mut TestAppContext,
) {
    use desktop::LoginField;
    let (view, cx) = window(cx);
    cx.simulate_resize(size(px(720.), px(554.)));
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[1].reprompt = true;
        view.selected = Some(0);
        view.selected_item_id = Some("alpha".into());
        view.client.detail = Some(detail());
        cx.notify();
    });
    for (key, field) in [
        ("ctrl-c", LoginField::Password),
        ("ctrl-u", LoginField::Username),
        ("ctrl-t", LoginField::Totp),
        ("ctrl-o", LoginField::Website),
        ("ctrl-shift-p", LoginField::Password),
    ] {
        cx.simulate_keystrokes("ctrl-k down");
        view.read_with(cx, |view, _| assert_eq!(view.ui.palette_selected, 1));
        cx.simulate_keystrokes(key);
        view.read_with(cx, |view, _| {
            assert!(
                view.ui.quick.reprompt() == Some((1, field.into())),
                "{key} did not request re-verification"
            );
            assert!(view.client.busy.is_none());
            assert_eq!(view.selected_item_id.as_deref(), Some("alpha"));
            assert!(view.client.detail.is_some());
        });
        cx.simulate_keystrokes("escape");
        view.read_with(cx, |view, _| {
            assert!(!view.ui.palette_open);
            assert!(view.ui.quick.reprompt().is_none());
        });
    }
}

#[gpui::test]
fn palette_selection_follows_filtered_results_and_clears_on_account_reset(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[1].reprompt = true;
        cx.notify();
    });
    cx.simulate_keystrokes("ctrl-k up down");
    cx.simulate_input("beta");
    cx.simulate_keystrokes("ctrl-u");
    view.update(cx, |view, cx| {
        assert_eq!(view.ui.palette_query, "beta");
        assert!(view.ui.quick.reprompt() == Some((1, desktop::LoginField::Username.into())));
        view.clear_account_view(cx);
        assert!(view.ui.quick.reprompt().is_none());
        assert!(view.ui.palette_query.is_empty());
        assert!(view.ui.palette_input.read(cx).value().is_empty());
        assert!(!view.ui.palette_open);
    });
}

#[gpui::test]
fn palette_ignores_hidden_commands_and_restores_search_focus(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[0].restricted = true;
        cx.notify();
    });
    cx.simulate_keystrokes("ctrl-f ctrl-k ctrl-u ctrl-t ctrl-o ctrl-n ctrl-e tab");
    cx.update(|window, cx| {
        let view = view.read(cx);
        assert!(view.ui.palette_input.read(cx).is_focused(window));
        assert!(view.client.busy.is_none() && view.client.editor.is_none());
        assert!(view.ui.quick.reprompt().is_none());
    });
    cx.simulate_keystrokes("escape");
    cx.update(|window, cx| assert!(view.read(cx).client.search.read(cx).is_focused(window)));
}

#[gpui::test]
fn quick_window_reuses_the_vault_and_closes_on_escape_and_account_reset(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[1].reprompt = true;
        view.handle_tray_action(tray::TrayAction::QuickAccess, cx);
    });
    cx.run_until_parked();
    let quick = view.read_with(cx, |view, _| view.ui.quick.window.unwrap());
    assert_eq!(cx.windows().len(), 2);
    cx.cx.simulate_input(quick, "beta");
    cx.cx.simulate_keystrokes(quick, "ctrl-t");
    view.read_with(cx, |view, _| {
        assert!(view.ui.quick.reprompt() == Some((1, desktop::LoginField::Totp.into())));
        assert!(view.selected.is_none());
    });
    cx.cx.simulate_keystrokes(quick, "escape");
    assert_eq!(cx.windows().len(), 1);
    view.update(cx, |view, cx| {
        assert!(!view.ui.palette_open && view.ui.quick.window.is_none());
        view.toggle_quick_window(cx);
    });
    cx.run_until_parked();
    assert_eq!(cx.windows().len(), 2);
    view.update(cx, |view, cx| view.clear_account_view(cx));
    cx.run_until_parked();
    assert_eq!(cx.windows().len(), 1);
    view.read_with(cx, |view, _| {
        assert!(!view.ui.palette_open && view.ui.quick.window.is_none())
    });
}

#[gpui::test]
fn quick_window_enter_runs_commands_in_the_main_window(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        view.toggle_quick_window(cx);
    });
    cx.run_until_parked();
    let quick = view.read_with(cx, |view, _| view.ui.quick.window.unwrap());
    cx.cx.simulate_input(quick, "查看收藏夹");
    cx.cx.simulate_keystrokes(quick, "enter");
    cx.run_until_parked();
    assert_eq!(cx.windows().len(), 1);
    view.read_with(cx, |view, _| {
        assert!(view.filter == Filter::Favorites);
        assert!(!view.ui.palette_open && view.ui.quick.window.is_none());
    });
}

#[gpui::test]
fn palette_enter_during_ime_composition_does_not_execute(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        cx.notify();
    });
    cx.simulate_keystrokes("ctrl-k");
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            view.ui.palette_query = "快捷键指南".into();
            view.ui.palette_input.update(cx, |input, cx| {
                input.replace_and_mark_text_in_range(None, "快捷键指南", Some(0..5), window, cx);
            });
            cx.notify();
        })
    });
    cx.simulate_keystrokes("enter");
    view.read_with(cx, |view, _| {
        assert!(view.ui.palette_open);
        assert!(!view.ui.shortcuts_open);
    });
}

#[gpui::test]
fn palette_jump_clears_stale_search_and_keeps_archived_target_in_projection(
    cx: &mut TestAppContext,
) {
    let (view, cx) = window(cx);
    for index in [0, 1] {
        cx.update(|window, cx| {
            view.update(cx, |view, cx| {
                ready(view);
                view.query = "nonmatching main search".into();
                view.client
                    .search
                    .update(cx, |input, cx| input.set("nonmatching main search", cx));
                view.selected = Some(index);
                view.selected_item_id = Some(if index == 0 { "alpha" } else { "beta" }.into());
                view.client.detail = Some(detail());
                view.execute_palette_action(
                    ui::palette::PaletteAction::OpenItem(index),
                    window,
                    cx,
                );
                assert!(view.query.is_empty());
                assert_eq!(view.client.search.read(cx).value(), "");
                assert!(
                    view.filter
                        == if index == 0 {
                            Filter::All
                        } else {
                            Filter::Archived
                        }
                );
                assert!(view.indices().contains(&index));
                assert_eq!(view.selected, Some(index));
                assert!(view.client.detail.is_some());
                assert!(
                    view.client.busy.is_none(),
                    "same selected detail must not issue a native request"
                );
            })
        });
    }
}

#[gpui::test]
fn lock_shortcut_revokes_inputs_and_dismisses_the_command_palette(cx: &mut TestAppContext) {
    let (view, cx) = window(cx);
    view.update(cx, |view, cx| {
        ready(view);
        cx.notify();
    });
    let (palette_key, lock_key) = if cfg!(target_os = "macos") {
        ("cmd-k", "cmd-l")
    } else {
        ("ctrl-k", "ctrl-l")
    };
    cx.simulate_keystrokes(palette_key);
    cx.simulate_input("synthetic palette search");
    let retained = view.update(cx, |view, cx| {
        assert!(view.ui.palette_open);
        assert_eq!(
            view.ui.palette_input.read(cx).value(),
            "synthetic palette search"
        );
        // initial_state has no production observers; populate their mirrored state.
        view.ui.palette_query = "synthetic palette search".into();
        view.query = "synthetic vault search".into();
        view.client
            .search
            .update(cx, |input, cx| input.set("synthetic vault search", cx));
        // Keep a synthetic worker in flight. Lock must clear the UI immediately,
        // without touching the native vault or waiting for the worker.
        view.client.busy = Some("synthetic operation");
        (view.ui.palette_input.clone(), view.client.search.clone())
    });
    cx.simulate_keystrokes(lock_key);
    view.read_with(cx, |view, cx| {
        assert!(view.lock_queued);
        assert!(!view.ui.palette_open);
        assert!(view.ui.palette_spring.is_settled());
        assert_eq!(view.ui.palette_spring.target(), 0.);
        assert!(view.ui.palette_query.is_empty());
        assert!(view.query.is_empty());
        assert!(retained.0.read(cx).value().is_empty());
        assert!(retained.1.read(cx).value().is_empty());
    });
}

#[gpui::test]
fn locking_during_a_bulk_reprompt_wipes_its_retained_input_before_any_paint(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = window(gpui);
    view.update(cx, |view, cx| {
        ready(view);
        view.client.overview.as_mut().unwrap().items[0].reprompt = true;
        view.toggle_selection(cx);
        view.toggle_selected_id("alpha", cx);
        view.begin_selection_action(SelectionAction::Item(ItemAction::Archive), None, cx);
        assert!(view.selection.pending.is_some() && view.selection.needs_password);
        let retained = view.selection_password.clone();
        retained.update(cx, |input, cx| input.set("synthetic-reprompt", cx));
        view.client.busy = Some("synthetic operation");
        view.request_lock(cx);
        // Assert inside this same controller update, before any scheduled render.
        assert!(view.selection.pending.is_none());
        assert!(!view.selection.active && !view.selection.needs_password);
        assert!(retained.read(cx).value().is_empty());
        assert!(view.lock_queued);
    });
}

#[gpui::test]
#[ignore = "manual synthetic folder-switch timing; use --ignored --nocapture"]
fn measure_synthetic_folder_switches(gpui: &mut TestAppContext) {
    use std::hint::black_box;
    let (view, cx) = window(gpui);
    view.update(cx, |view, _| {
        ready(view);
        let scopes: Vec<_> = (0..251).map(|f| format!("fixture-folder-{f:03}")).collect();
        for size in [10_000usize, 50_000] {
            let rows = (0..size).map(|i| {
                let mut row = item(&format!("synthetic-{:06}", (i * 7919) % size), i % 19 == 0);
                row.deleted = i % 29 == 0;
                row.item_type = (i % 8 + 1) as u8;
                row.folder_id = Some(scopes[i % scopes.len()].clone());
                row
            }).collect();
            view.client.set_overview(Overview {
                personal_blob_encryption: false,
                items: rows, folders: vec![], last_sync: String::new(), failures: 0, read_only: false,
            });
            let mut times = [Vec::new(),Vec::new(),Vec::new()];
            let mut checksum = 0usize;
            for _ in 0..7 {
                // Start from the real default view, with the global sort already established.
                view.index_generation = None;
                view.client.selected_folder = None;
                view.invalidate_query();
                black_box(view.indices());
                for (phase, visits) in [1, 1, 96].into_iter().enumerate() {
                    let start = Instant::now();
                    for i in 0..visits {
                        let folder = scopes[(phase + i * 37) % scopes.len()].clone();
                        view.client.selected_folder = Some(folder);
                        view.invalidate_query();
                        let ids = view.indices();
                        let chips = view.current_vault_type_counts();
                        assert_eq!(ids.len(), chips[0]);
                        checksum += black_box(ids.len() + chips[1]);
                    }
                    times[phase].push(start.elapsed().as_nanos() / visits as u128);
                }
            }
            for values in &mut times { values.sort_unstable(); }
            eprintln!("synthetic folder switch, {size} items, 251 folders: median first={} us, second={} us, warm={} us/switch; checksum={checksum}",times[0][3]/1000,times[1][3]/1000,times[2][3]/1000);
        }
    });
}

#[gpui::test]
fn folder_projections_and_chips_match_the_full_scan_across_scopes_and_sorts(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = window(gpui);
    view.update(cx, |view, cx| {
        ready(view);
        let mut rows = Vec::new();
        for i in 0..64usize {
            let mut row = item(&format!("synthetic-{i}"), i % 5 == 0);
            row.name = format!("label-{}", i % 7);
            row.revision_date = format!("2026-02-{:02}", i % 17 + 1);
            row.item_type = (i % 10) as u8; // include unknown kinds
            row.deleted = i % 7 == 0;
            row.favorite = i % 3 == 0;
            row.folder_id = [None, Some(""), Some("alpha"), Some("beta")][i % 4].map(str::to_owned);
            rows.push(row);
        }
        view.client.set_overview(Overview {
            personal_blob_encryption: false,
            items: rows,
            folders: vec![],
            last_sync: String::new(),
            failures: 0,
            read_only: false,
        });
        for sort in [Sort::NameAsc, Sort::Recent, Sort::NameDesc, Sort::Oldest] {
            view.sort = sort;
            for scope in ["alpha", "", "missing", "beta"] {
                for (filter, query) in [
                    (Filter::All, ""),
                    (Filter::Trash, ""),
                    (Filter::Archived, "name:label"),
                    (Filter::Favorites, ""),
                    (Filter::Kind(2), "-name:label-1"),
                ] {
                    view.filter = filter;
                    view.query = query.into();
                    view.client.selected_folder = None;
                    view.invalidate_query();
                    let global = view.indices();
                    let rows = &view.client.overview.as_ref().unwrap().items;
                    let expected = global
                        .iter()
                        .copied()
                        .filter(|&i| rows[i].folder_id.as_deref().unwrap_or("") == scope)
                        .collect::<Vec<_>>();
                    let mut counts = [0usize; 9];
                    for r in rows.iter().filter(|r| {
                        !r.deleted && !r.archived && r.folder_id.as_deref().unwrap_or("") == scope
                    }) {
                        counts[0] += 1;
                        if (1..=8).contains(&r.item_type) {
                            counts[r.item_type as usize] += 1;
                        }
                    }
                    view.client.selected_folder = Some(scope.into());
                    view.invalidate_query();
                    assert_eq!(&*view.indices(), expected.as_slice());
                    assert_eq!(view.current_vault_type_counts(), counts);
                }
            }
        }
        assert!(view.search_index.indexed_folder_rows("alpha").is_some());
        view.clear_account_view(cx);
        assert!(view.search_index.indexed_folder_rows("alpha").is_none());
        assert_eq!(view.current_vault_type_counts(), [0; 9]);
    });
}
