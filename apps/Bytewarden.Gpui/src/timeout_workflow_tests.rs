use super::*;
use gpui::TestAppContext;

#[gpui::test]
fn only_live_foreground_quick_window_input_updates_the_active_vault(gpui: &mut TestAppContext) {
    use gpui::{
        Modifiers, MouseButton, ScrollDelta, ScrollWheelEvent, VisualTestContext, point, px,
    };

    let (view, main) = crate::workflow_tests::window(gpui);
    // The portable clock starts at zero on its first call. Leave room for a
    // prior timestamp without relying on the speed of GPUI event dispatch.
    if host::now() == 0 {
        std::thread::sleep(Duration::from_millis(2));
    }
    let initial = host::now().saturating_sub(1);
    let id = view.update(main, |v, cx| {
        crate::workflow_tests::ready(v);
        let id = v.client.active().unwrap().id.clone();
        v.timeouts.foreground = false;
        for key in [id.as_str(), "other"] {
            v.timeouts.accounts.insert(
                key.into(),
                Activity {
                    scope: String::new(),
                    policy: Policy::default(),
                    state: Session::Unlocked,
                    last_activity: initial,
                },
            );
        }
        v.toggle_quick_window(cx);
        id
    });
    main.run_until_parked();
    let handle = view.read_with(main, |v, _| v.ui.quick.window.unwrap());
    let mut popup = VisualTestContext::from_window(handle, &main.cx);

    // An inactive source cannot count even when its ID matches. The main test
    // window stands in for an inactive popup before its blur observer runs.
    main.update(|window, app| {
        assert!(!window.is_window_active());
        view.update(app, |v, cx| {
            v.record_vault_activity(cx);
            v.ui.quick.window = Some(window.window_handle());
            v.record_quick_window_activity(window);
            v.ui.quick.window = Some(handle);
            assert_eq!(v.timeouts.accounts[&id].last_activity, initial);
        });
    });
    popup.update(|window, app| {
        assert!(window.is_window_active());
        view.update(app, |v, _| {
            for stale in [None, Some(v.window_handle)] {
                v.ui.quick.window = stale;
                v.record_quick_window_activity(window);
            }
            v.ui.quick.window = Some(handle);
            v.ui.palette_open = false;
            v.record_quick_window_activity(window);
            v.ui.palette_open = true;
            v.lock_queued = true;
            v.record_quick_window_activity(window);
            v.lock_queued = false;
            v.timeouts.pending.insert(id.clone(), Action::Lock);
            v.record_quick_window_activity(window);
            v.timeouts.pending.clear();
            assert_eq!(v.timeouts.accounts[&id].last_activity, initial);
        });
    });

    let position = point(px(22.), px(24.));
    popup.simulate_mouse_move(position, None, Modifiers::none());
    popup.simulate_event(ScrollWheelEvent {
        position,
        ..Default::default()
    });
    view.read_with(main, |v, _| {
        assert_eq!(v.timeouts.accounts[&id].last_activity, initial)
    });

    // Exercise the actual listeners, including the palette's occluding hitbox.
    for event in ["key", "wheel", "click"] {
        view.update(main, |v, _| {
            v.timeouts.accounts.get_mut(&id).unwrap().last_activity = initial;
        });
        match event {
            "key" => popup.simulate_keystrokes("down"),
            "wheel" => popup.simulate_event(ScrollWheelEvent {
                position,
                delta: ScrollDelta::Lines(point(0., -1.)),
                ..Default::default()
            }),
            _ => popup.simulate_mouse_down(position, MouseButton::Left, Modifiers::none()),
        }
        view.read_with(main, |v, _| {
            assert!(v.timeouts.accounts[&id].last_activity > initial, "{event}");
            assert_eq!(v.timeouts.accounts["other"].last_activity, initial);
            assert!(!v.timeouts.foreground);
            assert!(v.timeouts.timer.is_none());
        });
    }
    popup.deactivate_window();
    view.read_with(main, |v, _| assert!(v.ui.quick.window.is_none()));
}

#[gpui::test]
fn system_event_entry_preserves_a_nonmatching_worker_and_revokes_a_pending_active_target(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let background: Account = serde_json::from_value(serde_json::json!({
            "id": "synthetic-background", "email": "background@example.test", "serverMode": 0,
            "serverUrl": "", "state": 1, "active": false, "needsSignIn": false
        }))
        .unwrap();
        view.client.accounts.push(background);
        let now = host::now();
        for account in &view.client.accounts {
            view.timeouts.accounts.insert(
                account.id.clone(),
                Activity {
                    scope: account.settings_scope().expect("synthetic account scope"),
                    last_activity: now,
                    state: Session::Unlocked,
                    policy: Policy {
                        mode: if account.active {
                            Mode::Never
                        } else {
                            Mode::SystemLock
                        },
                        ..Policy::default()
                    },
                },
            );
        }
        view.client.busy = Some("synthetic in-flight write");
        view.client.pending = Some(desktop::Request::begin());
        view.on_timeout_event(Event::Lock, cx);
        assert!(
            view.client.pending.is_some(),
            "background policy must not cancel the active worker"
        );
        assert!(view.client.overview.is_some());
        assert!(
            view.timeouts.events.contains(&Event::Lock),
            "event survives the busy worker"
        );
        view.on_timeout_event(Event::Sleep, cx);
        assert!(view.client.pending.is_some());
        assert!(view.timeouts.events.contains(&Event::Sleep));
        view.timeouts
            .pending
            .insert("review-synthetic-account".into(), Action::Lock);
        view.on_timeout_event(Event::Lock, cx);
        assert!(
            view.client.pending.is_none(),
            "a pending active transition must revoke the worker"
        );
        assert!(view.client.overview.is_none());
        // No native account transition or persistence is needed by this test.
        view.timeouts.pending.clear();
        view.client.busy = None;
    });
}
