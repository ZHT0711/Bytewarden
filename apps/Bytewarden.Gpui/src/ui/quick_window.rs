//! A transient second view of the same vault. The window owns neither a session
//! nor a copy of the search index, and is disposed on blur, lock or completion.
use bytewarden_core::desktop::Session;
use gpui::{
    Bounds, Context, Entity, Render, WeakEntity, Window, WindowBounds, WindowKind, WindowOptions,
    div, prelude::*, px, size,
};

use super::tokens::family;
use crate::{VaultPreview, theme, tray};

struct QuickWindow {
    owner: WeakEntity<VaultPreview>,
    _bound_keys: gpui::Subscription,
}

impl QuickWindow {
    fn new(owner: &Entity<VaultPreview>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.observe(owner, |_, _, cx| cx.notify()).detach();
        let weak = owner.downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let _ = weak.update(cx, |owner, cx| {
                if owner.is_quick_window(window) {
                    owner.dismiss_quick_access(cx);
                }
            });
            true
        });
        cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                let _ = this.owner.update(cx, |owner, cx| {
                    if owner.is_quick_window(window) {
                        owner.dismiss_quick_access(cx);
                    }
                });
            }
        })
        .detach();
        // Bound navigation actions are handled before GPUI dispatches KeyDown.
        // Retain only this window's subscription, never the key or input text.
        let id = window.window_handle().window_id();
        let bound_keys = cx.observe_keystrokes(move |this, event, window, cx| {
            if window.window_handle().window_id() == id && event.action.is_some() {
                let _ = this
                    .owner
                    .update(cx, |owner, _| owner.record_quick_window_activity(window));
            }
        });
        Self {
            owner: owner.downgrade(),
            _bound_keys: bound_keys,
        }
    }
}

impl Render for QuickWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Ok(Some(content)) = self.owner.update(cx, |owner, cx| {
            if !owner.quick_window_is_open(window) {
                return None;
            }
            theme::apply(owner.settings.theme, window);
            Some(
                div()
                    .relative()
                    .size_full()
                    .overflow_hidden()
                    .font_family(family::UI)
                    .text_color(theme::hex(theme::palette().text))
                    .bg(theme::hex(theme::palette().card_elevated))
                    .capture_key_down(cx.listener(|owner, _, window, _| {
                        owner.record_quick_window_activity(window);
                    }))
                    .child(owner.render_command_palette(1., window, cx))
                    // The palette occludes earlier hitboxes, including its parent's.
                    // Observe above it without blocking clicks or consuming scroll.
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .size_full()
                            .capture_any_mouse_down(cx.listener(|owner, _, window, _| {
                                owner.record_quick_window_activity(window);
                            }))
                            .on_scroll_wheel(cx.listener(
                                |owner, event: &gpui::ScrollWheelEvent, window, _| {
                                    if event.delta.pixel_delta(px(1.)) != gpui::Point::default() {
                                        owner.record_quick_window_activity(window);
                                    }
                                },
                            )),
                    )
                    .into_any_element(),
            )
        }) else {
            return div().size_full().into_any_element();
        };
        content
    }
}

impl VaultPreview {
    fn is_quick_window(&self, window: &Window) -> bool {
        self.ui
            .quick
            .window
            .is_some_and(|handle| handle.window_id() == window.window_handle().window_id())
    }

    // Recheck at dispatch as well as render. A dismissed window can still have
    // listeners from its last frame while GPUI defers native window removal.
    pub(crate) fn quick_window_is_open(&self, window: &Window) -> bool {
        self.is_quick_window(window)
            && self.ui.palette_open
            && !self.closing
            && !self.lock_queued
            && self.client.state() == Session::Unlocked
            && self.client.overview.is_some()
    }

    fn activate_main_window(&self, cx: &mut Context<Self>) {
        let main = self.window_handle;
        cx.defer(move |app| {
            let _ = main.update(app, |_, window, _| {
                tray::restore_window_to_front(window);
                window.activate_window();
            });
        });
    }

    pub(crate) fn toggle_quick_window(&mut self, cx: &mut Context<Self>) {
        if self.closing || self.lock_queued {
            return;
        }
        if self.ui.palette_open {
            self.dismiss_quick_access(cx);
            return;
        }
        // Direct the user to existing unlock, approval and draft flows.
        if !self.quick_access_available()
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
        {
            self.activate_main_window(cx);
            return;
        }
        let owner = cx.weak_entity();
        // open_window immediately draws its first frame. Release the current
        // owner update before the second window borrows the workspace.
        cx.defer(move |app| {
            let Some(owner) = owner.upgrade() else {
                return;
            };
            let view = owner.read(app);
            if !view.quick_access_available()
                || view.ui.palette_open
                || view.client.state() != Session::Unlocked
                || view.client.overview.is_none()
            {
                return;
            }
            let protect = view.settings.prevent_screenshots;
            let bounds = Bounds::centered(None, size(px(624.), px(422.)), app);
            let result = app.open_window(
                WindowOptions {
                    titlebar: None,
                    kind: WindowKind::PopUp,
                    is_resizable: false,
                    is_minimizable: false,
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    show: false,
                    focus: false,
                    ..Default::default()
                },
                |window, app| {
                    tray::apply_screen_capture_protection(window, protect);
                    owner.update(app, |this, cx| {
                        this.ui.quick.window = Some(window.window_handle());
                        this.open_command_palette(window, cx);
                        this.ui.palette_spring.snap(1., std::time::Instant::now());
                    });
                    app.new(|cx| QuickWindow::new(&owner, window, cx))
                },
            );
            match result {
                Ok(handle) => {
                    let _ = handle.update(app, |_, window, _| window.activate_window());
                }
                Err(_) => owner.update(app, |this, cx| {
                    this.dismiss_quick_access(cx);
                    this.activate_main_window(cx);
                    this.client.notice = format!(
                        "无法打开快速访问窗口，请使用 {}。",
                        crate::shortcuts::OPEN_COMMAND_PALETTE
                    )
                    .into();
                    cx.notify();
                }),
            }
        });
    }
}
