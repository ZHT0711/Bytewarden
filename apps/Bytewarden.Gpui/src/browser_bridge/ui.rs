//! GPUI approval modal UI for browser credential read and vault write requests.

use gpui::{Context, Div, FontWeight, div, prelude::*, px};

use crate::{VaultPreview, theme, ui};

use super::peer;

impl VaultPreview {
    pub(crate) fn render_browser_approval_modal(&self, cx: &mut Context<Self>) -> Div {
        let pal = theme::palette();
        let Some(modal) = &self.browser_bridge.pending_approval else {
            return div();
        };
        div()
            .w(px(410.))
            .max_w(px(410.))
            .p(px(22.))
            .rounded(px(ui::tokens::radius::OVERLAY))
            .bg(theme::hex(pal.card))
            .border_1()
            .border_color(theme::hex(pal.border))
            .shadow(ui::components::overlay_shadow())
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .w(px(36.))
                            .h(px(36.))
                            .rounded(px(10.))
                            .bg(pal.tint(pal.accent_fill))
                            .border_1()
                            .border_color(pal.tint_border(pal.accent_fill))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(theme::hex(pal.accent_text))
                            .child(ui::components::glyph_icon(ui::tokens::glyph::SHIELD, 17.)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(ui::tokens::font::SUBTITLE))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::hex(pal.text))
                                    .child(format!(
                                        "{}请求{}",
                                        peer::browser_display_name(&modal.browser),
                                        modal.action_label
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(ui::tokens::font::CAPTION))
                                    .text_color(theme::hex(pal.text_muted))
                                    .child(format!("请求页面：{}", modal.origin)),
                            ),
                    ),
            )
            .child(
                div()
                    .p(px(12.))
                    .rounded(px(ui::tokens::radius::CONTROL))
                    .bg(theme::hex(pal.layer))
                    .border_1()
                    .border_color(theme::hex(pal.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .text_size(px(ui::tokens::font::BODY))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::hex(pal.text))
                            .child(modal.item_name.clone()),
                    )
                    .when(!modal.username.is_empty(), |card| {
                        card.child(
                            div()
                                .text_size(px(ui::tokens::font::CAPTION))
                                .text_color(theme::hex(pal.text_secondary))
                                .child(modal.username.clone()),
                        )
                    }),
            )
            .when(modal.needs_password, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(ui::tokens::font::CAPTION))
                                .text_color(theme::hex(pal.text_secondary))
                                .child("此条目启用了主密码二次确认："),
                        )
                        .child(modal.password_input.clone()),
                )
            })
            .when_some(modal.error.as_ref(), |el, err| {
                el.child(ui::components::info_bar(
                    ui::toast::ToastKind::Error,
                    err.clone(),
                ))
            })
            .child(
                div()
                    .pt(px(2.))
                    .flex()
                    .justify_end()
                    .gap(px(8.))
                    .child(
                        ui::components::btn(
                            "browser-approve-cancel",
                            ui::components::BtnVariant::Secondary,
                        )
                        .h(px(34.))
                        .px(px(14.))
                        .child("拒绝")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_browser_approval(cx);
                        })),
                    )
                    .child(
                        ui::components::btn(
                            "browser-approve-ok",
                            ui::components::BtnVariant::Primary,
                        )
                        .h(px(34.))
                        .px(px(16.))
                        .when(modal.busy, |b| b.opacity(0.5))
                        .child(match (modal.write.is_some(), modal.busy) {
                            (true, true) => "保存中…",
                            (true, false) => "允许并保存",
                            (false, true) => "验证中…",
                            (false, false) => "允许并发送",
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.approve_browser_request(cx);
                        })),
                    ),
            )
    }
}
