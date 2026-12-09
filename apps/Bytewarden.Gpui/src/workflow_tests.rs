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
        // that space belongs to the account button, which must not start a drag.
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
    }
}

fn detail() -> Detail {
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
    // initial_state deliberately omits production observers; update the same
    // non-sensitive query state that the production input observer maintains.
    view.update(cx, |view, cx| {
        view.ui.palette_query = "快捷键指南".into();
        cx.notify();
    });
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
