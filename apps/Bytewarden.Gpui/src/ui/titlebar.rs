//! The desktop keeps a small draggable caption outside the focus-tracked
//! workspace. Search belongs to the list, and the account belongs to the rail.
use std::time::Instant;

use bytewarden_core::desktop::Session;
use gpui::{
    Context, Div, ElementId, Hsla, SharedString, Stateful, Window, WindowControlArea, div,
    prelude::*, px,
};

use super::{
    components::{glyph_icon, icon_btn, make_tooltip, sync_spinner},
    tokens::{font, glyph, radius, size},
};
use crate::{
    VaultPreview,
    theme::{self, hex},
};

fn rail_icon_button(
    id: impl Into<ElementId>,
    code: &'static str,
    tooltip: impl Into<SharedString>,
    shortcut: Option<&'static str>,
) -> Stateful<Div> {
    let pal = theme::rail();
    let tooltip = tooltip.into();
    div()
        .id(id)
        .cursor_pointer()
        .size(px(28.))
        .rounded(px(radius::CONTROL))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .text_color(hex(pal.text_secondary))
        .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
        .active(|s| s.bg(hex(pal.selected)).top(px(0.5)))
        .child(glyph_icon(code, 14.))
        .tooltip(move |_, cx| make_tooltip(tooltip.clone(), shortcut, cx))
}

pub struct TitlebarLayout {
    pub show_menu: bool,
    pub rail_hidden: bool,
    pub rail_width: f32,
    pub split: Option<f32>,
    pub drawer: bool,
}

impl VaultPreview {
    pub fn render_titlebar(
        &self,
        layout: TitlebarLayout,
        now: Instant,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let TitlebarLayout {
            show_menu,
            rail_hidden,
            rail_width,
            split,
            drawer,
        } = layout;
        let pal = theme::palette();
        let is_maximized = window.is_maximized();
        let in_auth = matches!(
            self.client.form,
            Some(crate::Form::SignIn | crate::Form::Unlock)
        );
        // Native Windows 11 window control buttons (Min / Max-Restore / Close).
        let close_hover: Hsla = hex(0xc42b1c).into();
        let caption_buttons = div()
            .flex()
            .items_center()
            .h_full()
            .flex_shrink_0()
            .child(
                div()
                    .id("win-min")
                    .window_control_area(WindowControlArea::Min)
                    .w(px(46.))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(hex(pal.text_secondary))
                    .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
                    .child(glyph_icon(glyph::CHROME_MIN, 10.)),
            )
            .child(
                div()
                    .id("win-max")
                    .window_control_area(WindowControlArea::Max)
                    .w(px(46.))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(hex(pal.text_secondary))
                    .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
                    .child(glyph_icon(
                        if is_maximized {
                            glyph::CHROME_RESTORE
                        } else {
                            glyph::CHROME_MAX
                        },
                        10.,
                    )),
            )
            .child(
                div()
                    .id("win-close")
                    .window_control_area(WindowControlArea::Close)
                    .w(px(46.))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(hex(pal.text_secondary))
                    .hover(move |s| s.bg(close_hover).text_color(hex(0xffffff)))
                    .child(glyph_icon(glyph::CHROME_CLOSE, 10.)),
            );

        div()
            .id("custom-titlebar")
            .w_full()
            .h(px(size::TITLEBAR))
            .flex_shrink_0()
            .relative()
            .when_some(split, |bar, end| {
                bar.child(
                    div()
                        .absolute()
                        .left(px(end))
                        .top_0()
                        .bottom_0()
                        .w(px(size::SPLITTER))
                        .bg(hex(pal.border)),
                )
            })
            .when(drawer, |bar| {
                bar.child(
                    div()
                        .absolute()
                        .inset_0()
                        .bg(pal.scrim((rail_width / crate::motion::PANEL).clamp(0., 1.))),
                )
            })
            .when(rail_width > 0., |bar| {
                bar.child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .bottom_0()
                        .w(px(rail_width))
                        .bg(hex(theme::rail().surface))
                        .border_r_1()
                        .border_color(hex(theme::rail().line)),
                )
            })
            .flex()
            .items_center()
            .pl(px(12.))
            .gap(px(6.))
            .when(
                !in_auth && (rail_width >= 150. || window.viewport_size().width >= px(560.)),
                |bar| {
                    bar.child(
                        div()
                            .h_full()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .flex_shrink_0()
                            .window_control_area(WindowControlArea::Drag)
                            .child(super::brand::brand_logo(24.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child("Bytewarden"),
                            ),
                    )
                },
            )
            .when(show_menu && !in_auth, |el| {
                el.child(self.sidebar_button(cx))
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .window_control_area(WindowControlArea::Drag),
            )
            .when(
                !in_auth && window.viewport_size().width >= px(910.),
                |bar| {
                    bar.child(
                        div()
                            .id("quick-title")
                            .h(px(24.))
                            .px(px(8.))
                            .rounded(px(5.))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .text_size(px(12.))
                            .text_color(hex(pal.text_muted))
                            .hover(move |s| s.bg(hex(pal.hover)))
                            .child("命令面板")
                            .child(crate::shortcuts::OPEN_COMMAND_PALETTE)
                            .on_click(
                                cx.listener(|this, _, w, cx| this.open_command_palette(w, cx)),
                            ),
                    )
                },
            )
            .when(rail_hidden && !in_auth, |bar| {
                bar.child(self.session_actions(now, false, cx))
            })
            .when(!in_auth, |bar| {
                bar.child(
                    icon_btn(
                        "titlebar-shortcuts",
                        glyph::KEYBOARD,
                        "快捷键指南",
                        Some(crate::shortcuts::SHOW_SHORTCUTS),
                    )
                    .size(px(26.))
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_shortcuts_modal(cx))),
                )
            })
            .when(cfg!(windows), |bar| bar.child(caption_buttons))
    }

    pub(super) fn sidebar_button(&self, cx: &Context<Self>) -> Stateful<Div> {
        icon_btn(
            "open-sidebar",
            glyph::MENU,
            "展开侧栏",
            Some(crate::shortcuts::TOGGLE_SIDEBAR),
        )
        .on_click(cx.listener(|this, _, window, cx| this.toggle_sidebar(window, cx)))
    }

    pub(super) fn server_label(&self) -> &'static str {
        match self.client.active().map(|account| account.server_mode) {
            Some(0) => "Bitwarden.com",
            Some(1) => "Bitwarden.eu",
            Some(_) => "自托管",
            None => "登录账户",
        }
    }

    fn session_actions(&self, now: Instant, on_rail: bool, cx: &Context<Self>) -> Div {
        let rail = theme::rail();
        let pal = theme::palette();
        let on_surface = |button: Stateful<Div>| button.size(px(26.));
        let quiet = self.is_quiet_detail_load(now);
        let can_sync = self.client.sync_available()
            || self.client.reconnect_available()
            || (quiet && self.client.state() == Session::Unlocked);
        let mut actions = div().flex().items_center().gap(px(1.)).flex_shrink_0();
        if let Some(task) = self.client.busy.filter(|_| !quiet) {
            let angle = if self.animate {
                now.saturating_duration_since(self.ui.sync_spin_start)
                    .as_secs_f32()
                    * std::f32::consts::TAU
                    * 1.35
            } else {
                0.
            };
            actions = actions.child(
                div()
                    .id("sync-busy-indicator")
                    .size(px(if on_rail { 28. } else { 26. }))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(sync_spinner(
                        angle,
                        14.,
                        hex(if on_rail {
                            rail.active_icon
                        } else {
                            pal.indicator
                        })
                        .into(),
                    ))
                    .tooltip(move |_, cx| make_tooltip(task, None, cx)),
            );
        } else if can_sync && self.client.form.is_none() && self.selection.pending.is_none() {
            let tip = if self.client.reconnect_available() {
                "重新连接账户并同步".to_string()
            } else if let Some(overview) = &self.client.overview {
                if overview.read_only {
                    "离线只读 · 重新同步".into()
                } else {
                    format!("同步保险库 · 上次同步 {}", overview.last_sync)
                }
            } else {
                "同步保险库".into()
            };
            let sync_button = if on_rail {
                rail_icon_button("sync-vault", glyph::SYNC, tip, Some(crate::shortcuts::SYNC))
            } else {
                on_surface(icon_btn(
                    "sync-vault",
                    glyph::SYNC,
                    tip,
                    Some(crate::shortcuts::SYNC),
                ))
            };
            actions =
                actions.child(sync_button.on_click(
                    cx.listener(|this, _, window, cx| this.sync_or_reconnect(window, cx)),
                ));
        }
        if self.client.state() == Session::Unlocked && self.client.form.is_none() {
            let lock_button = if on_rail {
                rail_icon_button(
                    "lock-vault",
                    glyph::LOCK,
                    "立即锁定",
                    Some(crate::shortcuts::LOCK),
                )
            } else {
                on_surface(icon_btn(
                    "lock-vault",
                    glyph::LOCK,
                    "立即锁定",
                    Some(crate::shortcuts::LOCK),
                ))
            };
            actions = actions
                .child(lock_button.on_click(cx.listener(|this, _, _, cx| this.request_lock(cx))));
        }
        actions
    }

    pub(super) fn rail_session_actions(&self, now: Instant, cx: &Context<Self>) -> Div {
        self.session_actions(now, true, cx)
    }

    pub(super) fn rail_header(&self, _now: Instant, cx: &Context<Self>) -> Div {
        let pal = theme::rail();
        let overview = self.client.overview.as_ref();
        let read_only = overview.is_some_and(|o| o.read_only);
        let server = self.server_label();
        let caption = if read_only {
            format!("{server} · 只读")
        } else {
            server.to_string()
        };
        let service_icon = match self.client.active().map(|account| account.server_mode) {
            Some(0 | 1) => glyph::GLOBE,
            Some(_) => glyph::BUILDING,
            None => glyph::PERSON,
        };
        let account_tip = if read_only {
            format!("{server} · 离线只读 · 切换或管理账户")
        } else {
            format!("{server} · 切换或管理账户")
        };

        div()
            .h(px(super::shell::RAIL_HEADER))
            .flex_shrink_0()
            .flex()
            .items_center()
            .px(px(8.))
            .gap(px(4.))
            .child(
                div()
                    .id("account-menu")
                    .cursor_pointer()
                    .flex_1()
                    .min_w_0()
                    .h(px(32.))
                    .px(px(8.))
                    .rounded(px(radius::CONTROL))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .when(self.client.show_accounts, |row| row.bg(hex(pal.selected)))
                    .when(!self.client.show_accounts, |row| {
                        row.hover(move |s| s.bg(hex(pal.hover)))
                    })
                    .child(
                        div()
                            .size(px(16.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(hex(pal.active_icon))
                            .child(glyph_icon(service_icon, 14.)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(font::BODY))
                            .line_height(px(16.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(hex(if read_only {
                                pal.status_offline
                            } else {
                                pal.text_secondary
                            }))
                            .child(caption),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(hex(pal.text_muted))
                            .child(glyph_icon(glyph::CHEVRON_DOWN, 10.)),
                    )
                    .tooltip(move |_, cx| make_tooltip(account_tip.clone(), None, cx))
                    .on_click(cx.listener(|this, _, window, cx| {
                        if this.client.ready()
                            && this.client.form.is_none()
                            && this.selection.pending.is_none()
                        {
                            if this.client.accounts.is_empty() {
                                this.sidebar.dismiss();
                                this.begin_sign_in(window, cx);
                            } else {
                                this.ui.close_popovers(this.animate);
                                this.client.show_accounts = !this.client.show_accounts;
                                cx.notify();
                            }
                        }
                    })),
            )
            .child(
                rail_icon_button(
                    "toggle-sidebar",
                    glyph::MENU,
                    "收起侧栏",
                    Some(crate::shortcuts::TOGGLE_SIDEBAR),
                )
                .on_click(cx.listener(|this, _, window, cx| this.toggle_sidebar(window, cx))),
            )
    }
}
