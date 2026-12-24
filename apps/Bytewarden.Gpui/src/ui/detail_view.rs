//! Fixed item actions and scrollable field groups shared by both vault layouts.

use std::time::{Duration, Instant};

use bytewarden_core::desktop::{Detail, Field, ItemAction, token_expiry};
use gpui::{Context, Div, MouseButton, Stateful, div, prelude::*, px};
use zeroize::Zeroizing;

use crate::{
    VaultPreview,
    theme::{self, hex},
};

use super::{
    components::{
        BtnVariant, btn, card_group, detail_skeleton, elevated_card, empty_state, format_totp,
        glyph_icon, icon_btn, make_tooltip, password_colored, rotating_chevron, strength_ring,
        surface_card, token_expiry_label, totp_ring,
    },
    spring::clamp_opacity,
    tokens::{family, font, glyph, radius, size, space},
    vault_view::type_label,
};

// A rendered row index is meaningful only for the request and overview that
// produced it. Keep this copyable so callbacks never retain the field value.
#[derive(Clone, Copy, PartialEq, Eq)]
struct DetailTarget {
    request: u64,
    overview: u64,
}

impl VaultPreview {
    fn detail_target(&self) -> DetailTarget {
        DetailTarget {
            request: self.client.generation,
            overview: self.client.overview_generation,
        }
    }

    fn detail_for_action(&self, target: DetailTarget) -> Option<&Detail> {
        if !self.client.ready() || self.detail_target() != target {
            return None;
        }
        self.matching_detail().map(|(_, detail)| detail)
    }

    fn field_for_action(&self, target: DetailTarget, index: usize) -> Option<(&Detail, &Field)> {
        let detail = self.detail_for_action(target)?;
        let field = detail.fields.get(index)?;
        (!field.value.is_empty()
            && (!field.sensitive || !(detail.password_hidden || detail.restricted)))
            .then_some((detail, field))
    }

    pub fn render_detail_pane(
        &self,
        layout: crate::motion::VaultLayout,
        now: Instant,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let pal = theme::palette();
        let narrow = layout.single;
        let gutter = detail_gutter(layout.detail_width);
        let detail = self.client.detail.as_ref();
        let item = self
            .selected
            .and_then(|index| self.client.overview.as_ref()?.items.get(index));

        let scope = if item.is_some_and(|it| it.organization_id.is_some()) {
            "组织库"
        } else {
            "个人库"
        };
        let toolbar = div()
            .debug_selector(|| "detail-toolbar".into())
            .h(px(size::PANE_HEADER))
            .flex_shrink_0()
            .px(px(gutter))
            .flex()
            .items_center()
            .gap(px(10.))
            .when(narrow, |bar| {
                bar.child(
                    btn("back", BtnVariant::Secondary)
                        .h(px(28.))
                        .px(px(8.))
                        .text_size(px(font::CAPTION))
                        .child(glyph_icon(glyph::BACK, 12.))
                        .child("列表")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.ui.trigger_vault_narrow(false, this.animate);
                            this.close_detail();
                            cx.notify();
                        })),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(font::CAPTION))
                    .text_color(hex(pal.text_muted))
                    .font_family(family::CJK)
                    .child(format!("{scope} · {}", self.server_label())),
            );
        let container = div()
            .id("details")
            .bg(hex(pal.layer))
            .relative()
            .w(px(layout.detail_width))
            .flex_shrink_0()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .flex()
            .flex_col();
        let scroll = div()
            .id("detail-content")
            .w_full()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .px(px(gutter))
            .pt(px(20.))
            .pb(px(72.));

        let Some(detail) = detail else {
            let container = container.child(toolbar);
            return if let Some(it) = item {
                let elapsed = self
                    .ui
                    .detail_loading_since
                    .map_or(Duration::ZERO, |started| {
                        now.saturating_duration_since(started)
                    });
                if elapsed >= Duration::from_millis(120) {
                    container.child(scroll.child(detail_skeleton(0.25)))
                } else {
                    // Render the selected item's known Hero header immediately from Overview
                    // metadata so an intermediate VSync frame never flashes an empty dark slab.
                    let folder_label = it.folder_id.as_deref().map(|id| {
                        self.folders
                            .name(id, self.client.overview.as_ref())
                            .to_owned()
                    });
                    let pending_hero = div()
                        .w_full()
                        .max_w(px(size::DETAIL_MAX))
                        .mx_auto()
                        .flex()
                        .items_center()
                        .gap(px(16.))
                        .child(self.render_item_tile(it, size::HERO_ICON, 12., cx))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .min_w_0()
                                        .line_height(px(27.))
                                        .text_size(px(font::SUBTITLE))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(hex(pal.text))
                                        .child(gpui::SharedString::new(it.name.as_str())),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(detail_tag(type_label(it.item_type)))
                                        .when_some(folder_label, |row, label| {
                                            row.child(
                                                div()
                                                    .min_w_0()
                                                    .max_w_full()
                                                    .px(px(6.))
                                                    .py(px(2.))
                                                    .text_size(px(font::CAPTION))
                                                    .line_height(px(16.))
                                                    .text_color(hex(pal.text_secondary))
                                                    .child(detail_folder_path(label)),
                                            )
                                        }),
                                ),
                        );
                    container.child(scroll.child(pending_hero))
                }
            } else {
                container.child(
                    empty_state(
                        glyph::SHIELD,
                        "选择一个条目查看详情",
                        "点击左侧列表中的任意条目，或打开命令面板快速检索。",
                    )
                    .w(px(layout.detail_width))
                    .flex_1()
                    .min_h_0(),
                )
            };
        };

        // Sample staggered spring offsets for buttery Hero -> Credentials -> Tools entrance.
        let (hero_p, _) = self
            .ui
            .detail_spring
            .sample_staggered(now, Duration::ZERO, self.animate);
        let (fields_p, _) =
            self.ui
                .detail_spring
                .sample_staggered(now, Duration::from_millis(15), self.animate);
        let (tools_p, _) =
            self.ui
                .detail_spring
                .sample_staggered(now, Duration::from_millis(30), self.animate);
        let (fav_pulse, _) =
            self.ui
                .favorite_pulse
                .sample_staggered(now, Duration::ZERO, self.animate);

        let can_mutate = item.is_some()
            && self.client.ready()
            && self
                .client
                .overview
                .as_ref()
                .is_some_and(|overview| !overview.read_only);

        let folder_id = item.and_then(|it| it.folder_id.as_deref());
        let folder_label = folder_id.map(|id| {
            self.folders
                .name(id, self.client.overview.as_ref())
                .to_owned()
        });

        // 1. Detail Hero Header Card (stagger 0ms).
        let hero_icon = if let Some(it) = item {
            self.render_item_tile(it, size::HERO_ICON, 12., cx)
        } else {
            super::components::item_monogram(
                &detail.name,
                detail.item_type,
                glyph::SHIELD,
                size::HERO_ICON,
                12.,
            )
        };

        let is_favorite = item.is_some_and(|it| it.favorite);
        let is_deleted = item.is_some_and(|it| it.deleted);
        let is_archived = item.is_some_and(|it| it.archived);
        let is_restricted = item.is_some_and(|it| it.restricted) || detail.restricted;

        let hero = div()
            .w_full()
            .flex_shrink_0()
            .relative()
            .top(px(5. * (1. - hero_p)))
            .opacity(clamp_opacity(0.88 + 0.12 * hero_p))
            .flex()
            .items_center()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(16.))
                    .min_w_0()
                    .flex_1()
                    .child(
                        if detail.item_type == 1 && self.ui.icon_scope.is_some() && item.is_some() {
                            hero_icon
                                .id("choose-site-icon")
                                .relative()
                                .when_some(self.ui.icon_picker, |icon, key| {
                                    icon.when(self.icon_key() == Some(key), |icon| {
                                        icon.child(self.icon_picker(key, cx))
                                    })
                                })
                                .debug_selector(|| "choose-site-icon".into())
                                .cursor_pointer()
                                .focusable()
                                .tab_index(0)
                                .tooltip(|_, cx| make_tooltip("选择图标", None, cx))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.focus.focus(window);
                                    this.toggle_icon_picker(cx)
                                }))
                                .on_action(cx.listener(|this, _: &crate::Submit, _, cx| {
                                    cx.stop_propagation();
                                    this.toggle_icon_picker(cx)
                                }))
                                .into_any_element()
                        } else {
                            hero_icon.into_any_element()
                        },
                    )
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(5.))
                            .child(
                                div()
                                    .line_height(px(27.))
                                    .text_size(px(font::SUBTITLE))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(hex(pal.text))
                                    .child(gpui::SharedString::new(detail.name.as_str())),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(detail_tag(type_label(detail.item_type)))
                                    .when_some(folder_label, |el, name| {
                                        let target_folder = folder_id.map(str::to_owned);
                                        el.child(
                                            div()
                                                .id("detail-folder-jump")
                                                .min_w_0()
                                                .max_w_full()
                                                .cursor_pointer()
                                                .px(px(6.))
                                                .py(px(2.))
                                                .rounded(px(radius::SM))
                                                .flex()
                                                .items_center()
                                                .text_size(px(font::CAPTION))
                                                .line_height(px(16.))
                                                .text_color(hex(pal.text_secondary))
                                                .hover(move |s| {
                                                    s.bg(hex(pal.hover)).text_color(hex(pal.text))
                                                })
                                                .child(detail_folder_path(name))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.select_vault_view(
                                                        crate::vault_list::Filter::All,
                                                        target_folder.clone(),
                                                        cx,
                                                    );
                                                })),
                                        )
                                    })
                                    .when(is_archived, |el| {
                                        el.child(status_note("已归档", pal.warning))
                                    })
                                    .when(is_deleted, |el| {
                                        el.child(status_note("回收站", pal.danger))
                                    })
                                    .when(item.is_some_and(|it| it.reprompt), |el| {
                                        el.child(status_note("主密码复验", pal.warning))
                                    }),
                            ),
                    ),
            );
        let toolbar = toolbar.when(can_mutate, |el| {
            el.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .flex_shrink_0()
                    .when(!is_deleted && !is_restricted, |bar| {
                        bar.child(
                            icon_btn(
                                "hero-favorite",
                                if is_favorite {
                                    glyph::STAR_SOLID
                                } else {
                                    glyph::STAR
                                },
                                if is_favorite {
                                    "取消收藏"
                                } else {
                                    "收藏此条目"
                                },
                                None,
                            )
                            .relative()
                            .top(px(-fav_pulse * 4.))
                            .when(is_favorite, |b| b.text_color(hex(pal.text)))
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.ui.favorite_pulse.impulse(
                                        14.,
                                        Instant::now(),
                                        this.animate,
                                    );
                                    this.begin_action(
                                        if is_favorite {
                                            ItemAction::Unfavorite
                                        } else {
                                            ItemAction::Favorite
                                        },
                                        cx,
                                    );
                                },
                            )),
                        )
                        .child(
                            btn("edit-item", BtnVariant::Subtle)
                                .h(px(28.))
                                .px(px(8.))
                                .text_size(px(font::CAPTION))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(hex(pal.text))
                                .child(glyph_icon(glyph::EDIT, 13.))
                                .font_family(family::CJK)
                                .child("编辑")
                                .tooltip(|_, cx| {
                                    make_tooltip("编辑条目", Some(crate::shortcuts::EDIT_ITEM), cx)
                                })
                                .on_click(cx.listener(|this, _, _, cx| this.edit_item(cx))),
                        )
                    })
                    .when(is_deleted, |bar| {
                        bar.child(
                            btn("hero-restore", BtnVariant::Tinted)
                                .h(px(30.))
                                .text_size(px(font::CAPTION))
                                .child(glyph_icon(glyph::RESTORE, 12.))
                                .child("还原")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.begin_action(ItemAction::Restore, cx)
                                })),
                        )
                        .child(
                            btn("hero-delete-perm", BtnVariant::Danger)
                                .h(px(30.))
                                .text_size(px(font::CAPTION))
                                .child(glyph_icon(glyph::DELETE, 12.))
                                .child("永久删除")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.begin_action(ItemAction::Delete, cx)
                                })),
                        )
                    })
                    .when(!is_deleted, |bar| {
                        bar.child(
                            icon_btn("hero-more", glyph::MORE, "更多操作", None)
                                .debug_selector(|| "hero-more".into())
                                .when(self.ui.item_menu_open, |b| b.bg(hex(pal.selected)))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let now = Instant::now();
                                    let open = !this.ui.item_menu_open;
                                    this.ui.close_popovers(this.animate);
                                    this.ui.item_menu_open = open;
                                    this.ui.item_menu_spring.retarget(
                                        if this.ui.item_menu_open { 1. } else { 0. },
                                        now,
                                        this.animate,
                                    );
                                    cx.notify();
                                })),
                        )
                    }),
            )
        });

        // Keep labels inside each field. Their surrounding group only needs a hairline.
        let mut primary_fields: Vec<(usize, &Field)> = Vec::new();
        let mut website_fields: Vec<(usize, &Field)> = Vec::new();
        let mut note_fields: Vec<(usize, &Field)> = Vec::new();
        for (i, field) in detail.fields.iter().enumerate() {
            if !field.custom && (field.launch_uri.is_some() || field.label == "网站") {
                website_fields.push((i, field));
            } else if !field.custom && field.label == "备注" || field.value.contains('\n') {
                note_fields.push((i, field));
            } else {
                primary_fields.push((i, field));
            }
        }

        let mut cards_stack = div()
            .w_full()
            .flex_shrink_0()
            .relative()
            .top(px(6. * (1. - fields_p)))
            .opacity(clamp_opacity(0.84 + 0.16 * fields_p))
            .flex()
            .flex_col()
            .gap(px(12.));

        #[cfg(windows)]
        if detail.item_type == 5
            && !detail.restricted
            && !detail.password_hidden
            && item.is_some_and(|it| !it.deleted && !it.archived && !it.restricted)
        {
            cards_stack = cards_stack.child(self.agent_card(cx));
        }
        if detail.item_type == 2
            && !detail.restricted
            && !detail.password_hidden
            && let Some(label) = token_reminder(&detail.fields, chrono::Utc::now().date_naive())
        {
            cards_stack = cards_stack.child(status_note(label, pal.accent_text));
        }
        if !primary_fields.is_empty() || detail.totp.is_some() {
            let mut cred_card = field_group();
            let total_rows = primary_fields.len();
            for (pos, (idx, field)) in primary_fields.into_iter().enumerate() {
                let is_last = pos + 1 == total_rows && detail.totp.is_none();
                cred_card = cred_card.child(self.render_field_row(idx, field, is_last, now, cx));
            }
            if detail.totp.is_some() {
                cred_card = cred_card.child(self.render_totp_row(detail, now, cx));
            }
            if let Some(score) = detail.password_strength {
                let can_check_breach = !detail.restricted && !detail.password_hidden;
                let checking = matches!(
                    self.ui.detail_breach,
                    super::state::BreachCheckState::Checking
                );
                cred_card = cred_card.child(
                    div()
                        .px(px(16.))
                        .py(px(7.))
                        .bg(hex(pal.auxiliary))
                        .border_t_1()
                        .border_color(hex(pal.border_subtle))
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap(px(space::S))
                                .child(
                                    strength_ring(score)
                                        .flex_shrink_0()
                                        .text_size(px(font::CAPTION))
                                        .line_height(px(16.))
                                        .text_color(hex(pal.text_muted)),
                                )
                                .when(can_check_breach, |row| {
                                    row.child(
                                        btn("detail-check-breach", BtnVariant::Subtle)
                                            .h(px(26.))
                                            .px(px(8.))
                                            .gap(px(5.))
                                            .text_size(px(font::CAPTION))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(hex(pal.accent_text))
                                            .when(checking, |b| b.opacity(0.55))
                                            .child(glyph_icon(glyph::SHIELD, 12.))
                                            .font_family(family::CJK)
                                            .child(if checking {
                                                "核验中…"
                                            } else {
                                                "检测泄露"
                                            })
                                            .tooltip(|_, cx| {
                                                make_tooltip(
                                                    "使用 HIBP k-匿名哈希前缀检查是否曾被公开泄露",
                                                    None,
                                                    cx,
                                                )
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.check_detail_password_breach(cx);
                                            })),
                                    )
                                }),
                        )
                        .when(
                            !matches!(self.ui.detail_breach, super::state::BreachCheckState::Idle),
                            |col| {
                                match &self.ui.detail_breach {
                                super::state::BreachCheckState::Idle => col,
                                super::state::BreachCheckState::Checking => col.child(status_note(
                                    "正在通过 SHA-1 前 5 位匿名哈希前缀核验泄露库…",
                                    pal.accent_text,
                                )),
                                super::state::BreachCheckState::Safe => col.child(status_note(
                                    "安全 · 未在公开数据泄露库中发现",
                                    pal.success,
                                )),
                                super::state::BreachCheckState::Exposed(n) => col.child(status_note(
                                    format!(
                                        "警告：该密码已在公开数据泄露中出现 {n} 次，建议立即更换！"
                                    ),
                                    pal.danger,
                                )),
                                super::state::BreachCheckState::Error(msg) => {
                                    col.child(status_note(msg.clone(), pal.warning))
                                }
                            }
                            },
                        ),
                );
            }
            cards_stack = cards_stack.child(cred_card);
        }

        if !website_fields.is_empty() {
            let mut web_card = div().flex().flex_col().flex_shrink_0();
            let total = website_fields.len();
            for (pos, (idx, field)) in website_fields.into_iter().enumerate() {
                web_card =
                    web_card.child(self.render_field_row(idx, field, pos + 1 == total, now, cx));
            }
            cards_stack = cards_stack.child(web_card);
        }

        if !note_fields.is_empty() {
            let mut note_card = div().flex().flex_col().flex_shrink_0();
            let total = note_fields.len();
            for (pos, (idx, field)) in note_fields.into_iter().enumerate() {
                note_card =
                    note_card.child(self.render_field_row(idx, field, pos + 1 == total, now, cx));
            }
            cards_stack = cards_stack.child(note_card);
        }

        // 3. Tools / Passkeys / Attachments / Collapsible Meta (stagger +30ms).
        let tools_section = self
            .render_detail_extras(detail, now, cx)
            .w_full()
            .flex_shrink_0()
            .relative()
            .top(px(7. * (1. - tools_p)))
            .opacity(clamp_opacity(0.84 + 0.16 * tools_p));

        // Floating `⋯` item actions menu.
        let (menu_p, _) =
            self.ui
                .item_menu_spring
                .sample_staggered(now, Duration::ZERO, self.animate);

        let inner = div()
            .relative()
            .w(px(
                (layout.detail_width - 2. * gutter).clamp(0., size::DETAIL_MAX)
            ))
            .flex_shrink_0()
            .mx_auto()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(hero)
            .child(cards_stack)
            .child(tools_section);

        container.child(toolbar).child(scroll.child(inner)).when(
            can_mutate && !is_deleted && menu_p > 0.02,
            |el| {
                el.child(
                    elevated_card()
                        .absolute()
                        .top(px(50. + 8. * (1. - menu_p)))
                        .right(px(space::XL))
                        .w(px(184.))
                        .p(px(6.))
                        .opacity(clamp_opacity(menu_p))
                        .occlude()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            btn("menu-archive", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(32.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::ARCHIVE, 13.))
                                .child(if is_archived {
                                    "取消归档"
                                } else {
                                    "归档"
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.begin_action(
                                        if is_archived {
                                            ItemAction::Unarchive
                                        } else {
                                            ItemAction::Archive
                                        },
                                        cx,
                                    );
                                })),
                        )
                        .when(!is_restricted, |menu| {
                            menu.child(
                                btn("menu-clone", BtnVariant::Subtle)
                                    .w_full()
                                    .justify_start()
                                    .h(px(32.))
                                    .text_size(px(13.))
                                    .child(glyph_icon(glyph::COPY, 13.))
                                    .child("克隆条目")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.ui.close_popovers(this.animate);
                                        this.clone_item(cx);
                                    })),
                            )
                        })
                        .child(
                            btn("menu-trash", BtnVariant::Danger)
                                .w_full()
                                .justify_start()
                                .h(px(32.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::DELETE, 13.))
                                .child("移至回收站")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.begin_action(ItemAction::Trash, cx);
                                })),
                        ),
                )
            },
        )
    }

    fn render_field_row(
        &self,
        index: usize,
        field: &Field,
        is_last: bool,
        now: Instant,
        cx: &Context<Self>,
    ) -> Div {
        let pal = theme::palette();
        let target = self.detail_target();
        let shown = self.client.revealed.contains(&index);
        let copy_tag = format!("detail-field-{index}");
        let copied = self.ui.is_recently_copied(&copy_tag, now);
        let (copy_pulse, _) =
            self.ui
                .copy_pulse
                .sample_staggered(now, Duration::ZERO, self.animate);
        let is_password_like =
            field.sensitive || field.label.contains("密码") || field.label.contains("密钥");
        let is_note = !field.custom && field.label == "备注";

        let value_view = if field.sensitive && !shown {
            div()
                .min_w_0()
                .w_full()
                .font_family(family::MONO)
                .text_size(px(14.))
                .line_height(px(20.))
                .text_color(hex(pal.text))
                .child("••••••••••••")
        } else if is_password_like && !field.value.contains('\n') {
            div()
                .min_w_0()
                .w_full()
                .line_height(px(20.))
                .child(password_colored(
                    &self.client.rendered_secrets,
                    &field.value,
                    14.,
                ))
        } else {
            div()
                .min_w_0()
                .w_full()
                .whitespace_normal()
                .text_size(px(14.))
                .line_height(px(if is_note { 21. } else { 20. }))
                .text_color(hex(if field.launch_uri.is_some() {
                    pal.link()
                } else {
                    pal.text
                }))
                .when(is_password_like, |el| el.font_family(family::MONO))
                .child(self.client.rendered_secrets.text(&field.value, false))
        };

        div()
            .px(px(16.))
            .py(px(8.))
            .when(!is_last, |el| {
                el.border_b_1().border_color(hex(pal.border_subtle))
            })
            .flex()
            .items_center()
            .justify_between()
            .gap(px(space::M))
            .hover(move |s| s.bg(hex(pal.hover)))
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .id(("field-value", index))
                    .when(!field.value.is_empty(), |body| {
                        body.cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.copy_detail_field(target, index, cx)
                            }))
                    })
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .line_height(px(16.))
                            .text_color(hex(pal.text_muted))
                            .font_family(family::for_text(&field.label))
                            .child(gpui::SharedString::new(field.label.as_str())),
                    )
                    .child(value_view),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .flex_shrink_0()
                    .when(field.sensitive, |el| {
                        el.child(
                            icon_btn(
                                ("reveal", index),
                                if shown { glyph::EYE_OFF } else { glyph::EYE },
                                if shown {
                                    "隐藏内容"
                                } else {
                                    "显示内容"
                                },
                                None,
                            )
                            .size(px(28.))
                            .when(shown, |b| b.text_color(hex(pal.accent_text)))
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if this.field_for_action(target, index).is_none() {
                                        return;
                                    }
                                    this.client.rendered_secrets.clear();
                                    if !this.client.revealed.remove(&index) {
                                        this.client.revealed.insert(index);
                                    }
                                    cx.notify();
                                },
                            )),
                        )
                    })
                    .when(!field.custom && field.launch_uri.is_some(), |el| {
                        el.child(
                            icon_btn(
                                ("open-website", index),
                                glyph::OPEN_EXTERNAL,
                                "在浏览器中打开",
                                None,
                            )
                            .size(px(28.))
                            .text_color(hex(pal.link()))
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if let Some((_, field)) = this.field_for_action(target, index)
                                        && !field.custom
                                        && let Some(uri) = field.launch_uri.as_deref()
                                    {
                                        cx.open_url(uri);
                                    }
                                },
                            )),
                        )
                    })
                    .when(!field.value.is_empty(), |el| {
                        el.child(
                            icon_btn(
                                ("copy-field", index),
                                if copied { glyph::CHECK } else { glyph::COPY },
                                if copied {
                                    "已复制"
                                } else {
                                    "复制到剪贴板"
                                },
                                None,
                            )
                            .size(px(28.))
                            .when(copied, |b| {
                                b.relative()
                                    .top(px(-copy_pulse * 2.5))
                                    .bg(pal.tint(pal.success))
                                    .text_color(hex(pal.success))
                            })
                            .when(!copied, |b| b.text_color(hex(pal.text_muted)))
                            .on_click(cx.listener(
                                move |this, _, _, cx| this.copy_detail_field(target, index, cx),
                            )),
                        )
                    }),
            )
    }

    fn copy_detail_field(&mut self, target: DetailTarget, index: usize, cx: &mut Context<Self>) {
        let Some((detail, field)) = self.field_for_action(target, index) else {
            return;
        };
        let value = if detail.item_type == 5
            && !field.custom
            && matches!(field.label.as_str(), "公钥" | "指纹")
        {
            let Some(value) = detail.quick_copy_value(&field.label) else {
                self.client.notice = "无法核对 SSH 公钥和指纹，未复制。".into();
                cx.notify();
                return;
            };
            value
        } else {
            Zeroizing::new(field.value.clone())
        };
        let label = field.label.clone();
        self.copy_protected_labeled(value, &format!("detail-field-{index}"), &label, cx);
    }

    fn render_totp_row(&self, detail: &Detail, now: Instant, cx: &Context<Self>) -> Div {
        let pal = theme::palette();
        let target = self.detail_target();
        let copy = move |this: &mut Self,
                         _: &gpui::ClickEvent,
                         _: &mut gpui::Window,
                         cx: &mut Context<Self>| {
            if this.detail_for_action(target).is_some() {
                this.quick_copy_totp(cx);
            }
        };
        let Some(totp_view) = self.totp_display_state(detail) else {
            return div();
        };
        let copied = self.ui.is_recently_copied("detail-totp", now);
        let (copy_pulse, _) =
            self.ui
                .copy_pulse
                .sample_staggered(now, Duration::ZERO, self.animate);

        let urgent = totp_view.urgent;
        let text = if urgent { pal.danger } else { pal.text };
        // Keep the timer slot mounted while the code resolves so the digits
        // never shift sideways when the countdown ring appears.
        let ring_slot = if totp_view.remaining_secs.is_some() {
            div()
                .size(px(24.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .child(totp_ring(totp_view.fraction, urgent, 22.))
        } else {
            div()
                .size(px(24.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(hex(pal.text_muted))
                .child(glyph_icon(glyph::CLOCK, 14.))
        };
        div()
            .px(px(16.))
            .py(px(8.))
            .flex()
            .items_center()
            .gap(px(10.))
            .hover(move |s| s.bg(hex(pal.hover)))
            .child(
                div()
                    .id("totp-value")
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .when(totp_view.can_copy, |value| {
                        value.cursor_pointer().on_click(cx.listener(copy))
                    })
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .line_height(px(16.))
                            .text_color(hex(if urgent { pal.danger } else { pal.text_muted }))
                            .font_family(family::CJK)
                            .child(match totp_view.remaining_secs {
                                Some(secs) => format!("动态验证码 · {secs} 秒"),
                                None => "动态验证码".into(),
                            }),
                    )
                    .child(match &totp_view.code {
                        Some(code) => div()
                            .font_family(family::MONO)
                            .text_size(px(font::TOTP))
                            .line_height(px(24.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(hex(text))
                            .child(
                                self.client
                                    .rendered_secrets
                                    .text(&Zeroizing::new(format_totp(code)), false),
                            ),
                        None => div()
                            .text_size(px(font::CAPTION))
                            .line_height(px(24.))
                            .text_color(hex(pal.text_muted))
                            .child(totp_view.status_message.clone()),
                    }),
            )
            .child(ring_slot)
            .when(totp_view.can_copy, |el| {
                el.child(
                    icon_btn(
                        "copy-totp",
                        if copied { glyph::CHECK } else { glyph::COPY },
                        "复制验证码",
                        Some(crate::shortcuts::QUICK_COPY_TOTP),
                    )
                    .size(px(28.))
                    .when(!copied, |b| b.text_color(hex(pal.text_muted)))
                    .when(copied, |b| {
                        b.relative()
                            .top(px(-copy_pulse * 2.5))
                            .bg(pal.tint(pal.success))
                            .text_color(hex(pal.success))
                    })
                    .on_click(cx.listener(copy)),
                )
            })
    }

    fn render_detail_extras(&self, detail: &Detail, now: Instant, cx: &Context<Self>) -> Div {
        let pal = theme::palette();
        let busy = !self.client.ready();
        let mut stack = div().flex().flex_col().gap(px(8.));

        if !detail.passkeys.is_empty() {
            let mut card = card_group("通行密钥", Some(glyph::PASSKEY));
            for (i, key) in detail.passkeys.iter().enumerate() {
                card = card.child(
                    div()
                        .px(px(space::L))
                        .py(px(10.))
                        .when(i + 1 < detail.passkeys.len(), |el| {
                            el.border_b_1().border_color(hex(pal.border_subtle))
                        })
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(space::S))
                        .child(
                            div()
                                .flex()
                                .min_w_0()
                                .flex_1()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(px(font::BODY))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(hex(pal.text))
                                        .child(gpui::SharedString::new(key.relying_party.as_str())),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(px(font::CAPTION))
                                        .text_color(hex(pal.text_secondary))
                                        .child(format!(
                                            "{} · 创建于 {}",
                                            key.user_name.as_deref().unwrap_or("通行密钥"),
                                            key.created_at
                                        )),
                                ),
                        )
                        .child(status_note("已保存", pal.success).flex_shrink_0()),
                );
            }
            stack = stack.child(card);
        }

        if !detail.attachment_files.is_empty()
            || (detail.can_upload_attachments && detail.attachment_lease().is_some())
            || detail.attachment_failures > 0
        {
            let mut card = card_group("加密附件", Some(glyph::ATTACH));
            if detail.attachment_failures > 0 {
                card = card.child(
                    div()
                        .px(px(space::L))
                        .py(px(8.))
                        .text_size(px(font::CAPTION))
                        .text_color(hex(pal.warning))
                        .child(format!(
                            "{} 个附件元数据无法读取",
                            detail.attachment_failures
                        )),
                );
            }
            for (i, file) in detail.attachment_files.iter().enumerate() {
                let download = (file.id.clone(), file.name.clone());
                let delete = file.id.clone();
                let confirm = file.id.clone();
                let size_text = file.size.map(format_bytes);
                card =
                    card.child(
                        div()
                            .px(px(space::L))
                            .py(px(10.))
                            .border_b_1()
                            .border_color(hex(pal.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(space::S))
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(
                                        div()
                                            .text_color(hex(pal.accent_text))
                                            .child(glyph_icon(glyph::ATTACH, 14.)),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(font::BODY))
                                            .text_color(hex(pal.text))
                                            .child(file.name.clone()),
                                    )
                                    .when_some(size_text, |el, s| {
                                        el.child(
                                            div()
                                                .text_size(px(font::MICRO))
                                                .text_color(hex(pal.text_muted))
                                                .child(s),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.))
                                    .flex_shrink_0()
                                    .when(
                                        !busy
                                            && file.can_download
                                            && detail.attachment_lease().is_some(),
                                        |el| {
                                            el.child(
                                                icon_btn(
                                                    ("download", i),
                                                    glyph::DOWNLOAD,
                                                    "下载附件",
                                                    None,
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.pick_attachment_ui(
                                                        Some(download.clone()),
                                                        cx,
                                                    )
                                                })),
                                            )
                                        },
                                    )
                                    .when(
                                        !busy
                                            && detail.can_delete_attachments
                                            && detail.attachment_lease().is_some()
                                            && self.confirm_attachment.as_deref()
                                                != Some(file.id.as_str()),
                                        |el| {
                                            el.child(
                                                icon_btn(
                                                    ("delete-attachment", i),
                                                    glyph::DELETE,
                                                    "删除附件",
                                                    None,
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.confirm_attachment = Some(delete.clone());
                                                    cx.notify();
                                                })),
                                            )
                                        },
                                    )
                                    .when(
                                        !busy
                                            && self.confirm_attachment.as_deref()
                                                == Some(file.id.as_str()),
                                        |el| {
                                            el.child(
                                                btn(("confirm-attachment", i), BtnVariant::Danger)
                                                    .h(px(26.))
                                                    .px(px(10.))
                                                    .text_size(px(font::CAPTION))
                                                    .child("确认删除")
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.delete_attachment_ui(&confirm, cx)
                                                        },
                                                    )),
                                            )
                                            .child(
                                                btn(("cancel-attachment", i), BtnVariant::Subtle)
                                                    .h(px(26.))
                                                    .px(px(8.))
                                                    .text_size(px(font::CAPTION))
                                                    .child("取消")
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.confirm_attachment = None;
                                                        cx.notify();
                                                    })),
                                            )
                                        },
                                    ),
                            ),
                    );
            }
            if detail.can_upload_attachments && !busy && detail.attachment_lease().is_some() {
                card = card.child(
                    div().p(px(10.)).child(
                        btn("upload-attachment", BtnVariant::Subtle)
                            .h(px(30.))
                            .text_size(px(font::CAPTION))
                            .child(glyph_icon(glyph::UPLOAD, 13.))
                            .child("上传新附件")
                            .on_click(
                                cx.listener(|this, _, _, cx| this.pick_attachment_ui(None, cx)),
                            ),
                    ),
                );
            }
            stack = stack.child(card);
        }

        // Collapsible Metadata & Password History footer.
        let target = self.detail_target();
        let history_count = detail.password_history.len();
        let meta_summary = if history_count > 0 {
            format!(
                "修改于 {} · 密码历史 ({history_count})",
                detail.revision_date
            )
        } else {
            format!("修改于 {}", detail.revision_date)
        };

        let meta_key = gpui::ElementId::Name("detail-meta-accordion".into());
        let meta_p =
            self.ui
                .collapsible_progress(&meta_key, self.ui.meta_expanded, now, self.animate);
        let mut meta_box = div().overflow_hidden().child(
            div()
                .id("toggle-detail-meta")
                .cursor_pointer()
                .px(px(space::L))
                .py(px(10.))
                .flex()
                .items_center()
                .justify_between()
                .hover(move |s| s.bg(hex(pal.hover)))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_color(hex(pal.text_muted))
                                .child(glyph_icon(glyph::HISTORY, 13.)),
                        )
                        .child(
                            div()
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.text_secondary))
                                .child(meta_summary),
                        ),
                )
                .child(rotating_chevron(meta_p, 13., hex(pal.text_muted).into()))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.ui.meta_expanded = !this.ui.meta_expanded;
                    this.ui.animate_collapsible(
                        gpui::ElementId::Name("detail-meta-accordion".into()),
                        this.ui.meta_expanded,
                        this.animate,
                    );
                    cx.notify();
                })),
        );

        if self.ui.meta_expanded || meta_p > 0.02 {
            meta_box = meta_box.child(
                div()
                    .relative()
                    .top(px(-6. * (1. - meta_p)))
                    .opacity(clamp_opacity(meta_p))
                    .px(px(16.))
                    .py(px(10.))
                    .bg(hex(pal.auxiliary))
                    .border_t_1()
                    .border_color(hex(pal.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .when(!detail.creation_date.is_empty(), |el| {
                        el.child(
                            div()
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.text_muted))
                                .child(format!("创建时间：{}", detail.creation_date)),
                        )
                    })
                    .when_some(detail.password_revision_date.clone(), |el, dt| {
                        el.child(
                            div()
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.text_muted))
                                .child(format!("密码上次更新：{dt}")),
                        )
                    })
                    .when(!detail.password_history.is_empty(), |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.))
                                .pt(px(4.))
                                .child(
                                    div()
                                        .text_size(px(font::CAPTION))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(hex(pal.text_secondary))
                                        .child("密码历史"),
                                )
                                .children(detail.password_history.iter().enumerate().map(
                                    |(i, row)| {
                                        let tag = format!("hist-pass-{i}");
                                        let copied = self.ui.is_recently_copied(&tag, now);
                                        div()
                                            .py(px(4.))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(font::CAPTION))
                                                    .text_color(hex(pal.text_secondary))
                                                    .child(row.last_used_date.clone()),
                                            )
                                            .child(
                                                btn(
                                                    ("copy-historical", i),
                                                    if copied {
                                                        BtnVariant::Tinted
                                                    } else {
                                                        BtnVariant::Subtle
                                                    },
                                                )
                                                .h(px(26.))
                                                .px(px(8.))
                                                .text_size(px(font::CAPTION))
                                                .child(glyph_icon(
                                                    if copied { glyph::CHECK } else { glyph::COPY },
                                                    11.,
                                                ))
                                                .child(if copied { "已复制" } else { "复制" })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if let Some(row) = this
                                                        .detail_for_action(target)
                                                        .filter(|d| {
                                                            !d.restricted && !d.password_hidden
                                                        })
                                                        .and_then(|d| d.password_history.get(i))
                                                    {
                                                        this.copy_protected_labeled(
                                                            Zeroizing::new(row.password.clone()),
                                                            &tag,
                                                            "历史密码",
                                                            cx,
                                                        );
                                                    }
                                                })),
                                            )
                                    },
                                )),
                        )
                    }),
            );
        }

        stack.child(meta_box)
    }

    /// Inline Detail Editor pane with sticky top Save/Cancel header bar and smooth spring slide-in!
    pub fn render_inline_editor_pane(
        &self,
        layout: crate::motion::VaultLayout,
        now: Instant,
        cx: &mut Context<Self>,
    ) -> Div {
        let pal = theme::palette();
        let gutter = detail_gutter(layout.detail_width);
        let (p, _) = self
            .ui
            .editor_spring
            .sample_staggered(now, Duration::ZERO, self.animate);
        let editor = self.client.editor.as_ref().expect("editor open");
        let is_new = editor.draft.id.is_none();
        let previewing = editor.previewing_paste();
        let header_title = if previewing {
            "智能粘贴".to_owned()
        } else if is_new {
            "新增保险库条目".to_owned()
        } else {
            format!("编辑 · {}", editor.draft.name)
        };
        let must_resync = editor.must_resync;

        div()
            .bg(hex(pal.layer))
            .capture_any_mouse_down(cx.listener(|this, _, _, cx| {
                if !this.client.ready() {
                    cx.stop_propagation();
                }
            }))
            .capture_any_mouse_up(cx.listener(|this, _, _, cx| {
                if !this.client.ready() {
                    cx.stop_propagation();
                }
            }))
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .flex()
            .flex_col()
            .relative()
            .top(px(14. * (1. - p)))
            .opacity(clamp_opacity(p))
            // Sticky top bar — Save & Cancel are always immediately reachable!
            .child(
                div()
                    .px(px(gutter.max(16.)))
                    .h(px(size::PANE_HEADER))
                    .border_b_1()
                    .border_color(hex(pal.border_subtle))
                    .bg(hex(pal.layer))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(space::M))
                    .flex_shrink_0()
                    .child(
                        btn("cancel-editor", BtnVariant::Subtle)
                            .h(px(30.))
                            .px(px(10.))
                            .text_size(px(font::CAPTION))
                            .child(glyph_icon(glyph::CLOSE, 11.))
                            .child(if previewing { "取消粘贴" } else { "取消" })
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this
                                    .client
                                    .editor
                                    .as_ref()
                                    .is_some_and(|e| e.previewing_paste())
                                {
                                    this.cancel_paste_preview(window, cx);
                                    return;
                                }
                                if !this.client.ready() {
                                    return;
                                }
                                let restore_index = this
                                    .client
                                    .editor
                                    .as_ref()
                                    .and_then(|e| e.draft.id.as_ref())
                                    .and(this.selected)
                                    .filter(|&idx| {
                                        this.client
                                            .overview
                                            .as_ref()
                                            .and_then(|o| o.items.get(idx))
                                            .is_some_and(|it| !it.reprompt)
                                    });
                                this.ui.close_popovers(this.animate);
                                this.close_form(cx);
                                if let Some(idx) = restore_index {
                                    this.choose_item(idx, cx);
                                } else {
                                    this.close_detail();
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_center()
                            .text_size(px(15.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(hex(pal.text))
                            .child(header_title),
                    )
                    .when(previewing, |top| {
                        top.child(div().w(px(84.)).flex_shrink_0())
                    })
                    .when(!previewing, |top| {
                        top.child(
                            btn(
                                "save-editor",
                                if must_resync {
                                    BtnVariant::Secondary
                                } else {
                                    BtnVariant::Primary
                                },
                            )
                            .h(px(30.))
                            .px(px(14.))
                            .text_size(px(font::CAPTION))
                            .when(must_resync, |el| el.opacity(0.55))
                            .child(glyph_icon(glyph::CHECK, 12.))
                            .child(if must_resync {
                                "请先同步核对"
                            } else {
                                "保存"
                            })
                            .tooltip(|_, cx| {
                                make_tooltip("保存修改", Some(crate::shortcuts::SAVE_EDITOR), cx)
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.save_editor(cx))),
                        )
                    }),
            )
            .child(
                div()
                    .id(if previewing {
                        "paste-scroll"
                    } else {
                        "edit-scroll"
                    })
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px(px(gutter))
                    .py(px(28.))
                    .child(
                        div()
                            .w_full()
                            .max_w(px(size::DETAIL_MAX))
                            .mx_auto()
                            .child(self.render_editor(now, cx)),
                    ),
            )
            .when(previewing, |pane| pane.child(self.paste_footer(gutter, cx)))
    }
}

fn detail_gutter(width: f32) -> f32 {
    if width < 440. {
        20.
    } else if width < 600. {
        28.
    } else {
        40.
    }
}

fn field_group() -> Div {
    surface_card()
        .flex()
        .flex_col()
        .overflow_hidden()
        .flex_shrink_0()
}

fn detail_tag(label: impl Into<gpui::SharedString>) -> Div {
    let pal = theme::palette();
    div()
        .min_w_0()
        .max_w_full()
        .flex_shrink_0()
        .truncate()
        .line_height(px(20.))
        .text_color(hex(pal.text_secondary))
        .text_size(px(font::CAPTION))
        .font_weight(gpui::FontWeight::MEDIUM)
        .child(label.into())
}

/// Folder path inside the detail hero. The row never grows past the hero column;
/// the label shrinks with an ellipsis while the folder glyph stays visible.
fn detail_folder_path(label: impl Into<gpui::SharedString>) -> Div {
    div()
        .min_w_0()
        .flex()
        .items_center()
        .gap(px(4.))
        .child(glyph_icon(glyph::FOLDER, 11.))
        .child(div().min_w_0().truncate().child(label.into()))
}

/// Quiet inline state marker used instead of bordered pills in the hero and field footer.
fn status_note(label: impl Into<gpui::SharedString>, color: u32) -> Div {
    div()
        .min_w_0()
        .flex()
        .items_start()
        .gap(px(5.))
        .text_size(px(font::CAPTION))
        .line_height(px(16.))
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(hex(color))
        .child(
            div()
                .size(px(5.))
                .flex_shrink_0()
                .relative()
                .top(px(5.5))
                .rounded_full()
                .bg(hex(color)),
        )
        .child(div().min_w_0().whitespace_normal().child(label.into()))
}

fn token_reminder(fields: &[Field], today: chrono::NaiveDate) -> Option<String> {
    let public_fields = fields
        .iter()
        .filter(|f| f.custom && !f.sensitive)
        .map(|f| (f.label.as_str(), f.value.as_str()));
    token_expiry::reminder_days(public_fields, today).map(token_expiry_label)
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024. * 1024.))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "test-support")]
    #[gpui::test]
    fn detail_copy_checks_the_current_selection_and_preserves_explicit_custom_fields(
        gpui: &mut gpui::TestAppContext,
    ) {
        use crate::workflow_tests::{detail, field, ready, window};
        let (view, cx) = window(gpui);
        view.update(cx, |view, cx| {
            ready(view);
            view.selected = Some(0);
            view.selected_item_id = Some("alpha".into());
            let mut d = detail();
            d.revision_date = "synthetic-revision".into();
            d.fields = vec![
                field("密码", "native", true, false),
                field("密码", "chosen custom value", true, true),
            ];
            view.client.detail = Some(d);
            let target = view.detail_target();
            let copy = |view: &mut VaultPreview, cx: &mut Context<VaultPreview>| {
                cx.write_to_clipboard(gpui::ClipboardItem::new_string("unchanged".into()));
                view.copy_detail_field(target, 1, cx);
                cx.read_from_clipboard().unwrap().text().unwrap()
            };
            assert_eq!(copy(view, cx), "chosen custom value");
            view.client.overview.as_mut().unwrap().items[0].revision_date = "newer".into();
            assert_eq!(copy(view, cx), "unchanged");
            view.client.overview.as_mut().unwrap().items[0].revision_date =
                "synthetic-revision".into();
            view.selected_item_id = Some("beta".into());
            assert_eq!(copy(view, cx), "unchanged");
            view.selected_item_id = Some("alpha".into());
            view.lock_queued = true;
            assert_eq!(copy(view, cx), "unchanged");
            view.lock_queued = false;
            view.client.detail.as_mut().unwrap().password_hidden = true;
            assert_eq!(copy(view, cx), "unchanged");
            view.client.detail.as_mut().unwrap().password_hidden = false;
            view.client.generation += 1;
            assert_eq!(copy(view, cx), "unchanged");
            let reopened = view.detail_target();
            view.client.overview_generation += 1;
            view.copy_detail_field(reopened, 1, cx);
            assert_eq!(
                cx.read_from_clipboard().unwrap().text().as_deref(),
                Some("unchanged")
            );
            view.copy_detail_field(view.detail_target(), 1, cx);
            assert_eq!(
                cx.read_from_clipboard().unwrap().text().as_deref(),
                Some("chosen custom value")
            );
        });
    }

    #[cfg(feature = "test-support")]
    #[gpui::test]
    fn detail_copy_uses_the_same_verified_ssh_public_text_as_quick_copy(
        gpui: &mut gpui::TestAppContext,
    ) {
        use crate::workflow_tests::{detail, field, ready, window};
        const PUBLIC: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
        let (view, cx) = window(gpui);
        view.update(cx, |view, cx| {
            ready(view);
            view.selected = Some(0);
            view.selected_item_id = Some("alpha".into());
            view.client.overview.as_mut().unwrap().items[0].item_type = 5;
            let mut d = detail();
            d.item_type = 5;
            d.revision_date = "synthetic-revision".into();
            d.fields = vec![
                field("公钥", &format!("{PUBLIC} external-comment"), false, false),
                field("公钥", "custom", true, true),
            ];
            view.client.detail = Some(d);
            let target = view.detail_target();
            view.copy_detail_field(target, 0, cx);
            assert_eq!(
                cx.read_from_clipboard().unwrap().text().as_deref(),
                Some(PUBLIC)
            );
            view.copy_detail_field(target, 1, cx);
            view.client
                .detail
                .as_mut()
                .unwrap()
                .fields
                .push(field("指纹", "mismatch", false, false));
            for index in [0, 2] {
                view.copy_detail_field(target, index, cx);
                assert_eq!(
                    cx.read_from_clipboard().unwrap().text().as_deref(),
                    Some("custom")
                );
            }
        });
    }

    #[test]
    fn expiry_shows_the_earliest_public_date_in_any_order() {
        let today = chrono::NaiveDate::from_ymd_opt(2028, 2, 29).unwrap();
        let field = |days, sensitive| Field {
            custom: true,
            label: token_expiry::FIELD.into(),
            value: (today + chrono::Duration::days(days)).to_string(),
            sensitive,
            launch_uri: None,
        };
        let mut fields = [field(-12, true), field(2, false), field(-3, false)];
        for _ in 0..2 {
            assert_eq!(
                token_reminder(&fields, today).as_deref(),
                Some("已过期 3 天，请轮换密钥")
            );
            fields.reverse();
        }
        for n in [-10, 0, 1, 30, 31] {
            assert_eq!(token_reminder(&[field(n, false)], today).is_some(), n <= 30);
            assert!(token_reminder(&[field(n, true)], today).is_none());
        }
    }
}
