use super::*;
use crate::workflow_tests::{ready, window};
use gpui::{EntityInputHandler, KeyDownEvent, KeyUpEvent, Keystroke, TestAppContext};

fn prompt(view: &mut VaultPreview, window: &mut Window, cx: &mut Context<VaultPreview>) {
    ready(view);
    let item = &mut view.client.overview.as_mut().unwrap().items[0];
    item.item_type = 2;
    item.reprompt = true;
    view.open_command_palette(window, cx);
    let target = view.quick_target(&PaletteAction::OpenItem(0)).unwrap();
    view.start_quick_field(Some(&target), QuickField::Developer, window, cx);
    assert!(view.ui.quick.verifying);
}

#[gpui::test]
fn redraw_revokes_an_obsolete_prompt_before_using_the_new_title(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    for change in [
        "account",
        "generation",
        "id",
        "revision",
        "type",
        "permission",
        "archived",
        "reprompt",
        "selection",
        "removed",
    ] {
        cx.update(|window, app| {
            view.update(app, |view, cx| {
                prompt(view, window, cx);
                let password = view.ui.quick.password.clone();
                password.update(cx, |input, cx| {
                    input.replace_and_mark_text_in_range(None, "synthetic", None, window, cx);
                    assert!(!input.committed());
                });
                let _ = view.render_command_palette(1., window, cx);
                assert!(view.ui.quick.verifying);
                let items = &mut view.client.overview.as_mut().unwrap().items;
                match change {
                    "account" => view.client.accounts[0].id = "other-fixture".into(),
                    "generation" => view.client.overview_generation += 1,
                    "id" => items[0].id = "replacement".into(),
                    "revision" => items[0].revision_date = "new-revision".into(),
                    "type" => items[0].item_type = 5,
                    "permission" => items[0].restricted = true,
                    "archived" => items[0].archived = true,
                    "reprompt" => items[0].reprompt = false,
                    "selection" => view.ui.palette_selected = 1,
                    "removed" => view.client.clear_overview(),
                    _ => unreachable!(),
                }
                let _ = view.render_command_palette(1., window, cx);
                assert!(!view.ui.palette_open, "{change}");
                assert!(view.ui.quick.pending.is_none() && !view.ui.quick.verifying);
                assert!(password.read(cx).value().is_empty() && password.read(cx).committed());
            });
        });
    }
}

#[gpui::test]
fn redraw_allows_its_own_worker_but_revokes_a_cancelled_request(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    cx.update(|window, app| {
        view.update(app, |view, cx| {
            prompt(view, window, cx);
            let target = view.quick_target(&PaletteAction::OpenItem(0)).unwrap();
            // Reserve a generation only. No worker, vault read or clipboard access.
            let request = Request::begin();
            view.client.busy = Some("synthetic read");
            view.client.pending = Some(request);
            view.ui.quick.request = Some(request);
            assert!(!view.revoke_stale_quick_field(Some(&target), cx));
            assert!(view.ui.quick.busy() && view.ui.quick.verifying);
            request.cancel();
            assert!(view.revoke_stale_quick_field(Some(&target), cx));
            assert!(!view.ui.palette_open && view.ui.quick.request.is_none());
            view.client.pending = None;
            view.client.busy = None;
        });
    });
}

#[gpui::test]
fn password_is_frozen_until_retry_or_cancellation(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    cx.update(|window, app| {
        view.update(app, |view, cx| {
            prompt(view, window, cx);
            let password = view.ui.quick.password.clone();
            for cancel in [false, true] {
                password.update(cx, |input, cx| {
                    input.replace_text_in_range(None, "synthetic", window, cx);
                });
                assert!(view.ui.quick.take_password(cx).as_str() == "synthetic");
                password.update(cx, |input, cx| {
                    input.replace_text_in_range(None, "late", window, cx);
                    input.replace_and_mark_text_in_range(None, "late", None, window, cx);
                    assert!(input.value().is_empty() && input.committed());
                });
                if cancel {
                    view.dismiss_quick_access(cx);
                } else {
                    view.ui.quick.reset_password(cx);
                }
            }
            password.update(cx, |input, cx| {
                input.replace_text_in_range(None, "next", window, cx);
                assert_eq!(input.value(), "next");
                input.set("", cx);
            });
        });
    });
}

#[gpui::test]
fn main_window_cannot_confirm_or_dismiss_a_floating_prompt(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    view.update(cx, |view, cx| {
        ready(view);
        let item = &mut view.client.overview.as_mut().unwrap().items[0];
        item.item_type = 5;
        item.reprompt = true;
        view.toggle_quick_window(cx);
    });
    cx.run_until_parked();
    let popup = view.read_with(cx, |view, _| view.ui.quick.window.unwrap());
    cx.cx.simulate_keystrokes(popup, "ctrl-c");
    cx.update(|window, app| {
        view.update(app, |view, cx| {
            assert!(view.ui.quick.verifying);
            view.submit_command_palette(window, cx);
            view.close_command_palette(window, cx);
            assert!(view.ui.quick.feedback.is_none());
            assert!(view.ui.quick.verifying && view.ui.palette_open);
        });
    });
    cx.cx.simulate_keystrokes(popup, "escape");
    view.read_with(cx, |view, _| {
        assert!(!view.ui.palette_open && !view.ui.quick.verifying)
    });
}

#[gpui::test]
fn held_enter_is_consumed_before_the_bound_submit_action(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    cx.update(|window, app| view.update(app, |view, cx| prompt(view, window, cx)));
    cx.run_until_parked();
    let enter = Keystroke::parse("enter").unwrap();
    let press = |held| KeyDownEvent {
        keystroke: enter.clone(),
        is_held: held,
    };
    assert!(!cx.simulate_event_with_result(press(true)).0);
    view.read_with(cx, |view, _| assert!(view.ui.quick.feedback.is_none()));
    // X11 sends ordinary keydowns while the initial Enter remains down.
    view.update(cx, |view, _| view.ui.quick.wait_enter_release = true);
    assert!(!cx.simulate_event_with_result(press(false)).0);
    view.read_with(cx, |view, _| assert!(view.ui.quick.feedback.is_none()));
    cx.simulate_event(KeyUpEvent {
        keystroke: enter.clone(),
    });
    assert!(!cx.simulate_event_with_result(press(false)).0);
    view.read_with(cx, |view, _| {
        assert_eq!(view.ui.quick.feedback.as_deref(), Some("请输入主密码"));
        assert!(view.client.busy.is_none());
    });
}
