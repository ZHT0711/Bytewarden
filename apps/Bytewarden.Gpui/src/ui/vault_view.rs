//! Virtual vault list, search and creation tools, draggable divider and detail pane.

use std::{
    rc::Rc,
    time::{Duration, Instant},
};

use bytewarden_core::desktop::{Item, Session};
use gpui::{Context, CursorStyle, Div, MouseButton, Stateful, div, prelude::*, px, uniform_list};

use crate::{
    QuickCopyAction, Submit, VaultPreview,
    theme::{self, hex},
    vault_list::{self, FILTERS, Filter},
};

use super::{
    brand::brand_logo,
    components::{
        BtnVariant, btn, elevated_card, empty_state, glyph_icon, icon_btn, item_monogram,
        make_tooltip, pill_chip, surface_card,
    },
    spring::clamp_opacity,
    tokens::{family, font, glyph, radius, size, space},
};

const LIST_INSET: f32 = 8.;
const ROW_GAP: f32 = 4.;
const ROW_PADDING: f32 = 12.;
const ROW_SPACING: f32 = 12.;

const TYPE_CHIPS: &[(Filter, &str)] = &[
    (Filter::All, "全部"),
    (Filter::Kind(1), "登录"),
    (Filter::Kind(2), "笔记"),
    (Filter::Kind(3), "银行卡"),
    (Filter::Kind(4), "身份"),
    (Filter::Kind(5), "SSH"),
    (Filter::Kind(6), "银行账户"),
    (Filter::Kind(7), "驾照"),
    (Filter::Kind(8), "护照"),
];

impl VaultPreview {
    pub(crate) fn current_vault_type_counts(&self) -> [usize; 9] {
        let folder = self.client.selected_folder.as_deref();
        let rows = folder
            .filter(|_| self.index_generation == Some(self.client.overview_generation))
            .and_then(|id| self.search_index.indexed_folder_rows(id));
        self.ui.vault_type_counts(
            self.client.overview_generation,
            self.client.overview.as_ref(),
            folder,
            rows,
        )
    }

    pub fn render_vault_workspace(
        &mut self,
        indices: Rc<Vec<usize>>,
        layout: crate::motion::VaultLayout,
        list_progress: f32,
        now: Instant,
        cx: &mut Context<Self>,
    ) -> Div {
        let pal = theme::palette();
        let narrow = layout.single;

        // Signed-out / Locked / Unsynced hero screen — clean centered Fluent welcome card.
        if self.client.overview.is_none() {
            if self.lock_queued || self.client.busy.is_some() {
                return div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        surface_card()
                            .p(px(space::XL))
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(space::M))
                            .child(brand_logo(56.))
                            .child(
                                div()
                                    .text_size(px(font::BODY_LG))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(hex(pal.text))
                                    .child(self.client.busy.unwrap_or("正在锁定保险库…")),
                            ),
                    );
            }
            return self.render_vault_gate_screen(cx);
        }

        let show_right = !narrow || self.selected.is_some() || self.client.editor.is_some();
        let show_list = !narrow || !show_right;
        let (narrow_p, _) =
            self.ui
                .vault_narrow_spring
                .sample_staggered(now, Duration::ZERO, self.animate);
        let narrow_x = if narrow {
            22. * self.ui.vault_narrow_dir * (1. - narrow_p)
        } else {
            0.
        };
        let narrow_opacity = if narrow {
            clamp_opacity(0.35 + 0.65 * narrow_p)
        } else {
            1.
        };

        div()
            .relative()
            .left(px(narrow_x))
            .opacity(narrow_opacity)
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .when(show_list, |el| {
                el.child(self.render_vault_list_pane(indices, layout, list_progress, now, cx))
            })
            .when(!narrow, |el| el.child(self.pane_splitter(layout, cx)))
            .when(show_right, |el| {
                if self.client.editor.is_some() {
                    el.child(self.render_inline_editor_pane(layout, now, cx))
                } else {
                    el.child(self.render_detail_pane(layout, now, cx))
                }
            })
    }

    // Avoid constructing a hidden pane, its controls or its closures in a narrow window.
    fn render_vault_list_pane(
        &mut self,
        indices: Rc<Vec<usize>>,
        layout: crate::motion::VaultLayout,
        list_progress: f32,
        now: Instant,
        cx: &mut Context<Self>,
    ) -> Div {
        let pal = theme::palette();
        let narrow = layout.single;
        let folder_navigation = self.render_folder_navigation(now, cx);
        let count = indices.len();
        // Folder views can still refine by type within the selected folder.
        let show_type_chips = !self.selection.active && self.client.selected_folder.is_some();
        let (new_menu_p, _) =
            self.ui
                .new_menu_spring
                .sample_staggered(now, Duration::ZERO, self.animate);

        let heading_title: gpui::SharedString =
            if let Some(folder_id) = self.client.selected_folder.as_deref() {
                if folder_id.is_empty() {
                    "无文件夹".into()
                } else {
                    self.folders
                        .name(folder_id, self.client.overview.as_ref())
                        .to_owned()
                        .into()
                }
            } else {
                FILTERS
                    .iter()
                    .find(|(filter, _, _)| *filter == self.filter)
                    .map_or("全部条目", |(_, name, _)| {
                        if *name == "我的保险库" {
                            "全部条目"
                        } else {
                            *name
                        }
                    })
                    .into()
            };

        let search = div()
            .id("list-search")
            .debug_selector(|| "list-search".into())
            .flex_1()
            .min_w_0()
            .h(px(32.))
            .rounded(px(radius::CONTROL))
            .bg(hex(pal.input))
            .border_1()
            .border_color(hex(pal.input))
            .px(px(10.))
            .flex()
            .items_center()
            .gap(px(7.))
            .hover(move |style| style.border_color(hex(pal.text_muted)))
            .child(glyph_icon(glyph::SEARCH, 13.).text_color(hex(pal.text_muted)))
            .child(div().flex_1().min_w_0().child(self.client.search.clone()))
            .when(self.query.is_empty() && layout.list_width >= 292., |bar| {
                bar.child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(11.))
                        .text_color(hex(pal.text_muted))
                        .child(crate::shortcuts::FOCUS_SEARCH),
                )
            })
            .when(!self.query.is_empty(), |bar| {
                bar.child(
                    icon_btn("clear-search", glyph::CLOSE, "清除搜索", None)
                        .size(px(20.))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.client.search.update(cx, |input, cx| input.set("", cx));
                            this.query.clear();
                            this.invalidate_query();
                            this.client.search.read(cx).focus(window);
                            cx.notify();
                        })),
                )
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.client.search.read(cx).focus(window);
                }),
            );
        let can_create = self.write_chrome_visible(now) && !self.selection.active;
        let top = div()
            .h(px(size::PANE_HEADER))
            .flex_shrink_0()
            .px(px(12.))
            .flex()
            .items_center()
            .gap(px(8.))
            .when(layout.show_menu, |el| el.child(self.sidebar_button(cx)))
            .child(search)
            .when(!self.selection.active, |el| {
                el.child(
                    btn("new-item", BtnVariant::Primary)
                        .debug_selector(|| "new-item".into())
                        .h(px(32.))
                        .px(px(12.))
                        .gap(px(6.))
                        .child(glyph_icon(glyph::ADD, 13.))
                        .child("新建")
                        .when(!can_create, |b| b.opacity(0.45).cursor_default())
                        .tooltip(move |_, cx| {
                            make_tooltip(
                                if can_create {
                                    "按类型新建条目"
                                } else {
                                    "当前无法新建条目"
                                },
                                Some(crate::shortcuts::NEW_ITEM),
                                cx,
                            )
                        })
                        .when(can_create, |b| {
                            b.on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let open = !this.ui.new_menu_open;
                                    this.ui.close_popovers(this.animate);
                                    this.ui.new_menu_open = open;
                                    this.ui.new_menu_spring.retarget(
                                        if open { 1. } else { 0. },
                                        Instant::now(),
                                        this.animate,
                                    );
                                    cx.notify();
                                }))
                        }),
                )
            });
        let list_header = div()
            .w(px(layout.list_width))
            .flex()
            .flex_col()
            .flex_shrink_0()
            .child(top)
            .child(
                div()
                    .pt(px(10.))
                    .pb(px(6.))
                    .px(px(16.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .line_height(px(18.))
                                    .text_size(px(15.))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(hex(pal.text))
                                    .child(heading_title),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .line_height(px(18.))
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_muted))
                                    .child(count.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .flex_shrink_0()
                            .child(
                                icon_btn(
                                    "sort",
                                    glyph::SORT,
                                    format!("排序：{}（点击切换）", self.sort.label()),
                                    None,
                                )
                                .size(px(26.))
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.sort = this.sort.next();
                                        this.settings.sort = this.sort;
                                        this.save_settings(cx);
                                        this.invalidate_query();
                                        this.ui.trigger_list_motion(this.animate);
                                        this.ui.toast.show(
                                            super::toast::ToastKind::Info,
                                            format!("已按「{}」排序", this.sort.label()),
                                            Instant::now(),
                                            this.animate,
                                        );
                                        cx.notify();
                                    },
                                )),
                            )
                            .when(
                                (self.selection_chrome_visible(now)
                                    || (self.selection.active
                                        && (self.client.ready()
                                            || self.is_quiet_detail_load(now))))
                                    && self.selection.pending.is_none(),
                                |el| {
                                    el.child(
                                        icon_btn(
                                            "toggle-selection",
                                            glyph::CHECK_BOX,
                                            if self.selection.active {
                                                "退出批量选择"
                                            } else {
                                                "批量选择条目"
                                            },
                                            Some(crate::shortcuts::TOGGLE_SELECTION),
                                        )
                                        .size(px(26.))
                                        .when(self.selection.active, |b| {
                                            b.bg(pal.tint(pal.accent_fill))
                                                .text_color(hex(pal.accent_text))
                                        })
                                        .on_click(
                                            cx.listener(|this, _, _, cx| this.toggle_selection(cx)),
                                        ),
                                    )
                                },
                            ),
                    ),
            )
            .when(show_type_chips, |el| {
                let type_counts = self.current_vault_type_counts();
                el.child(
                    div()
                        .id("type-filter-chips")
                        .px(px(12.))
                        .w_full()
                        .overflow_x_scroll()
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .pb(px(2.))
                        .children(TYPE_CHIPS.iter().enumerate().filter_map(
                            |(i, &(filter, label))| {
                                let chip_count = match filter {
                                    Filter::All => type_counts[0],
                                    Filter::Kind(k) => {
                                        type_counts.get(usize::from(k)).copied().unwrap_or(0)
                                    }
                                    _ => 0,
                                };
                                let active = self.filter == filter;
                                // Always show "全部" and the active chip; hide 0-count unused types to stay crisp.
                                if !active && filter != Filter::All && chip_count == 0 {
                                    return None;
                                }
                                Some(
                                    pill_chip(("type-chip", i), label, Some(chip_count), active)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if this.filter != filter {
                                                this.selection.clear();
                                                this.filter = filter;
                                                this.invalidate_query();
                                                this.ui.trigger_list_motion(this.animate);
                                                cx.notify();
                                            }
                                        })),
                                )
                            },
                        )),
                )
            })
            .when(self.client.selected_folder.is_some(), |el| {
                el.child(div().px(px(12.)).child(folder_navigation))
            });

        let list_opacity = clamp_opacity(0.80 + 0.20 * list_progress);
        let list_y = 5. * (1. - list_progress);

        let list_body = if count == 0 {
            let (icon_code, empty_title, empty_desc) = if !self.query.trim().is_empty() {
                (
                    glyph::SEARCH,
                    format!("没有匹配「{}」的条目", self.query.trim()),
                    "尝试其他关键词或清除搜索条件。".to_owned(),
                )
            } else if self.filter == Filter::Trash {
                (
                    glyph::DELETE,
                    "回收站是空的".to_owned(),
                    "删除的条目会暂时保留在这里。".to_owned(),
                )
            } else if self.filter == Filter::Favorites {
                (
                    glyph::STAR,
                    "还没有收藏的条目".to_owned(),
                    "在条目详情中点亮星标即可快速访问。".to_owned(),
                )
            } else {
                (
                    glyph::SHIELD,
                    "这里还没有条目".to_owned(),
                    "点击「新建」创建条目。".to_owned(),
                )
            };
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .child(empty_state(icon_code, empty_title, empty_desc))
                .when(!self.query.trim().is_empty(), |el| {
                    el.child(
                        btn("empty-clear-search", BtnVariant::Secondary)
                            .child("清除搜索")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.client.search.update(cx, |input, cx| input.set("", cx));
                                this.query.clear();
                                this.invalidate_query();
                                cx.notify();
                            })),
                    )
                })
                .when(
                    self.query.trim().is_empty()
                        && self.write_available()
                        && self.filter != Filter::Trash
                        && self.filter != Filter::Archived,
                    |el| {
                        el.child(
                            btn("empty-new-item", BtnVariant::Primary)
                                .child(glyph_icon(glyph::ADD, 13.))
                                .child("新建条目")
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.new_item(window, cx)),
                                ),
                        )
                    },
                )
                .into_any_element()
        } else {
            // Keep measurement and visible rows on the same fixed grid.
            let row_width = (layout.list_width - 2. * LIST_INSET).max(0.);
            div()
                .flex_1()
                .min_h_0()
                .px(px(LIST_INSET))
                .pt(px(6.))
                .pb(px(12.))
                .relative()
                .top(px(list_y))
                .opacity(list_opacity)
                .child(
                    uniform_list(
                        "item-list",
                        count,
                        cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                            let height = px(size::ROW + ROW_GAP);
                            // GPUI also requests a single row to measure the list.
                            // Delay constructing its contents until prepaint so a
                            // measurement never shapes text or requests an icon.
                            // A real single search result still paints normally.
                            if range.len() == 1 {
                                let index = indices[range.start];
                                let view = cx.entity();
                                return vec![
                                    gpui::canvas(
                                        move |bounds, window, app| {
                                            let mut row = view.update(app, |this, cx| {
                                                this.vault_list_row(index, row_width, now, cx)
                                            })?;
                                            row.prepaint_as_root(
                                                bounds.origin,
                                                bounds.size.into(),
                                                window,
                                                app,
                                            );
                                            Some(row)
                                        },
                                        |_, row, window, app| {
                                            if let Some(mut row) = row {
                                                row.paint(window, app);
                                            }
                                        },
                                    )
                                    .w(px(row_width))
                                    .h(height)
                                    .into_any_element(),
                                ];
                            }
                            let mut rows = Vec::with_capacity(range.len());
                            rows.extend(range.filter_map(|i| {
                                this.vault_list_row(indices[i], row_width, now, cx)
                            }));
                            rows
                        }),
                    )
                    .track_scroll(self.scroll.clone())
                    .size_full(),
                )
                .into_any_element()
        };

        div()
            .debug_selector(|| "list-pane".into())
            .bg(hex(pal.list))
            .relative()
            .flex()
            .flex_col()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .when(narrow, |el| el.flex_1())
            .when(!narrow, |el| el.w(px(layout.list_width)).flex_shrink_0())
            .child(list_header)
            .child(list_body)
            .when(self.selection.active, |pane| {
                pane.child(
                    div()
                        .id("batch-bar")
                        .debug_selector(|| "batch-bar".into())
                        .flex_shrink_0()
                        .max_h(gpui::relative(0.52))
                        .overflow_y_scroll()
                        .border_t_1()
                        .border_color(hex(pal.border))
                        .bg(hex(pal.layer))
                        .px(px(10.))
                        .py(px(8.))
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(self.render_selection_controls(now, cx).flex_shrink_0())
                        .when(self.selection.move_picker, |bar| {
                            bar.child(self.render_selection_folders(now, cx).flex_shrink_0())
                        }),
                )
            })
            .when(new_menu_p > 0.02 && can_create, |pane| {
                pane.child(
                    elevated_card()
                        .absolute()
                        .top(px(50. + 8. * (1. - new_menu_p)))
                        .right(px(space::M))
                        .w(px(172.))
                        .id("new-item-menu")
                        .debug_selector(|| "new-item-menu".into())
                        .max_h(gpui::relative(0.8))
                        .overflow_y_scroll()
                        .p(px(6.))
                        .opacity(clamp_opacity(new_menu_p))
                        .occlude()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .children(
                            FILTERS
                                .iter()
                                .filter_map(|&(filter, label, icon)| {
                                    if let Filter::Kind(kind) = filter {
                                        Some((kind, label, icon))
                                    } else {
                                        None
                                    }
                                })
                                .map(|(kind, label, icon_code)| {
                                    btn(("new-kind", usize::from(kind)), BtnVariant::Subtle)
                                        .w_full()
                                        .justify_start()
                                        .h(px(30.))
                                        .text_size(px(font::CAPTION))
                                        .child(
                                            div()
                                                .text_color(hex(pal.accent_text))
                                                .child(glyph_icon(icon_code, 12.)),
                                        )
                                        .child(label)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.ui.close_popovers(this.animate);
                                            this.new_item_of_kind(kind, window, cx);
                                        }))
                                }),
                        )
                        .child(
                            btn("smart-paste", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(font::CAPTION))
                                .child(glyph_icon(glyph::COPY, 12.))
                                .child(if cfg!(target_os = "macos") {
                                    "智能粘贴  ⌘V"
                                } else {
                                    "智能粘贴  Ctrl+V"
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.smart_paste(window, cx);
                                })),
                        )
                        .child(
                            btn("new-developer", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(font::CAPTION))
                                .child(glyph_icon(glyph::KEY, 12.))
                                .child("开发者密钥")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.new_item_of_kind(2, window, cx);
                                })),
                        ),
                )
            })
    }

    // A five-pixel hit target around a single-pixel divider. All three
    // workspaces share the same drag geometry and saved list width.
    pub(crate) fn pane_splitter(
        &self,
        layout: crate::motion::VaultLayout,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let pal = theme::palette();
        div()
            .id("vault-pane-splitter")
            .debug_selector(|| "splitter".into())
            .w(px(size::SPLITTER + 4.))
            .mx(px(-2.))
            .h_full()
            .flex_shrink_0()
            .cursor(CursorStyle::ResizeLeftRight)
            .flex()
            .items_center()
            .justify_center()
            .group("splitter")
            .child(
                div()
                    .w(px(if self.ui.resizing_list { 2. } else { 1. }))
                    .h_full()
                    .bg(hex(if self.ui.resizing_list {
                        pal.indicator
                    } else {
                        pal.border
                    }))
                    .group_hover("splitter", move |s| s.w(px(2.)).bg(hex(pal.indicator))),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                    this.ui.resizing_list = true;
                    this.ui.resize_origin_x = f32::from(event.position.x);
                    this.ui.resize_start_width = layout.list_width;
                    cx.notify();
                }),
            )
    }

    fn vault_list_row(
        &self,
        index: usize,
        width: f32,
        now: Instant,
        cx: &Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let item = self.client.overview.as_ref()?.items.get(index)?;
        // The measurement canvas reserves the full pitch including the gap.
        // A visible row needs only its own interactive bounds.
        Some(
            self.render_vault_row(index, item, width, now, cx)
                .into_any_element(),
        )
    }

    fn render_vault_row(
        &self,
        index: usize,
        item: &Item,
        row_width: f32,
        now: Instant,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let pal = theme::palette();
        let selection_mode = self.selection.active;
        let id = selection_mode.then(|| item.id.clone());
        let keyboard_id = id.clone();
        let submit_id = id.clone();
        let restricted = item.restricted;
        let checked = selection_mode && self.selection.ids.contains(&item.id);
        let is_selected = if selection_mode {
            checked
        } else {
            self.selected == Some(index)
        };
        let (sel_p, _) =
            self.ui
                .selection_spring
                .sample_staggered(now, Duration::ZERO, self.animate);
        let show_checkbox = selection_mode || sel_p > 0.02;
        let checkbox_width = (20. * sel_p).clamp(0., 22.);
        let content_width = row_width
            - 2. * ROW_PADDING
            - size::FAVICON
            - ROW_SPACING
            - if show_checkbox {
                checkbox_width + ROW_SPACING
            } else {
                0.
            };

        let can_quick_copy = !self.selection.active
            && !restricted
            && !item.deleted
            && matches!(item.item_type, 1..=5);
        let is_hovered = self.ui.hovered_vault_row == Some(index);
        let (primary_copied, secondary_copied, totp_copied) =
            if can_quick_copy && self.ui.has_active_copied_tag(now) {
                (
                    self.ui
                        .is_recently_copied(&format!("row-pri-{}", item.id), now)
                        || self
                            .ui
                            .is_recently_copied(&format!("row-user-{}", item.id), now),
                    self.ui
                        .is_recently_copied(&format!("row-sec-{}", item.id), now)
                        || self
                            .ui
                            .is_recently_copied(&format!("row-pass-{}", item.id), now),
                    self.ui
                        .is_recently_copied(&format!("row-totp-{}", item.id), now),
                )
            } else {
                (false, false, false)
            };
        let any_copied = primary_copied || secondary_copied || totp_copied;
        let mount_quick_copy = can_quick_copy && (is_hovered || any_copied);
        let show_totp_quick_copy = mount_quick_copy
            && item.item_type == 1
            && self.selected_item_id.as_deref() == Some(item.id.as_str())
            && self
                .client
                .detail
                .as_ref()
                .is_some_and(|detail| detail.totp.is_some());
        let has_launch_host = item.item_type == 1 && item.website_host.is_some();
        let quick_bg = if is_selected {
            pal.selected
        } else if is_hovered {
            pal.row_hover
        } else {
            pal.list
        };

        let title = div()
            .debug_selector(move || format!("vault-title-{index}"))
            .min_w_0()
            .h(px(18.))
            .truncate()
            .line_height(px(18.))
            .text_size(px(14.))
            .font_weight(if item.name.is_ascii() {
                gpui::FontWeight::MEDIUM
            } else {
                gpui::FontWeight::NORMAL
            })
            .font_family(family::for_text(&item.name))
            .text_color(hex(pal.text))
            .child(gpui::SharedString::new(item.name.as_str()));
        // Plain titles already occupy the full line. Only add a horizontal
        // layout when a status icon shares that space with the label.
        let title = if item.has_passkey
            || item.favorite
            || item.reprompt
            || item.organization_id.is_some()
        {
            div()
                .flex()
                .items_center()
                .gap(px(5.))
                .h(px(18.))
                .min_w_0()
                .child(title)
                .when(item.has_passkey, |el| {
                    el.child(glyph_icon(glyph::PASSKEY, 12.).text_color(hex(pal.text_muted)))
                })
                .when(item.favorite, |el| {
                    el.child(glyph_icon(glyph::STAR_SOLID, 12.).text_color(hex(pal.text_secondary)))
                })
                .when(item.reprompt, |el| {
                    el.child(glyph_icon(glyph::LOCK, 12.).text_color(hex(pal.text_secondary)))
                })
                .when(item.organization_id.is_some(), |el| {
                    el.child(glyph_icon(glyph::BUILDING, 12.).text_color(hex(pal.text_muted)))
                })
        } else {
            title.w(px(content_width.max(0.)))
        };

        div()
            .id(("item", index))
            .debug_selector(move || format!("vault-row-{index}"))
            .cursor_pointer()
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                let next = if *hovered {
                    Some(index)
                } else if this.ui.hovered_vault_row == Some(index) {
                    None
                } else {
                    return;
                };
                if this.ui.hovered_vault_row != next {
                    this.ui.hovered_vault_row = next;
                    if can_quick_copy {
                        cx.notify();
                    }
                }
            }))
            .relative()
            .w(px(row_width))
            .h(px(size::ROW))
            .px(px(ROW_PADDING))
            .rounded(px(radius::CONTROL))
            .flex()
            .items_center()
            .gap(px(ROW_SPACING))
            .when(is_selected, |row| row.bg(hex(pal.selected)))
            .when(!is_selected, |row| {
                row.hover(move |s| s.bg(hex(pal.row_hover)))
            })
            .when(show_checkbox, |row| {
                row.when(self.selection.active, |r| r.focusable().tab_index(0))
                    .child(
                        div()
                            .w(px(checkbox_width))
                            .overflow_hidden()
                            .opacity(clamp_opacity(sel_p))
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .size(px(20.))
                                    .rounded(px(5.))
                                    .border_1()
                                    .border_color(hex(if restricted {
                                        pal.border
                                    } else if checked {
                                        pal.accent_fill
                                    } else {
                                        pal.text_muted
                                    }))
                                    .when(checked && !restricted, |b| b.bg(hex(pal.accent_fill)))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .when(checked && !restricted, |b| {
                                        b.text_color(hex(pal.on_accent))
                                            .child(glyph_icon(glyph::CHECK, 11.))
                                    }),
                            ),
                    )
                    .when(self.selection.active, |r| {
                        r.on_action(cx.listener(move |this, _: &Submit, _, cx| {
                            cx.stop_propagation();
                            if !restricted && let Some(sid) = submit_id.as_deref() {
                                this.toggle_selected_id(sid, cx);
                            }
                        }))
                        .on_key_down(cx.listener(
                            move |this, event: &gpui::KeyDownEvent, _, cx| {
                                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                                    cx.stop_propagation();
                                    if !restricted && let Some(kid) = keyboard_id.as_deref() {
                                        this.toggle_selected_id(kid, cx);
                                    }
                                }
                            },
                        ))
                    })
            })
            .child(self.render_item_tile(item, size::FAVICON, 7., cx))
            .child(
                div()
                    .w(px(content_width.max(0.)))
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(title)
                    .child(
                        div()
                            .debug_selector(move || format!("vault-subtitle-{index}"))
                            .truncate()
                            .h(px(16.))
                            .line_height(px(16.))
                            .text_size(px(font::CAPTION))
                            .font_family(family::for_text(&item.subtitle))
                            .text_color(hex(pal.text_muted))
                            .child(if item.subtitle.is_empty() {
                                gpui::SharedString::from(type_label(item.item_type))
                            } else {
                                gpui::SharedString::new(item.subtitle.as_str())
                            }),
                    ),
            )
            // Mount quick-copy pill cluster ONLY on the hovered (or recently-copied) row so
            // scrolling 10,000 items pays zero hidden button/closure/string overhead per row.
            .when(mount_quick_copy, |row| {
                let (copy_pulse, _) =
                    self.ui
                        .copy_pulse
                        .sample_staggered(now, Duration::ZERO, self.animate);
                let pri_id = item.id.clone();
                let sec_id = item.id.clone();
                let totp_id = item.id.clone();
                let launch_id = item.id.clone();
                let (pri_action, pri_icon, pri_tip, sec_opt): (
                    QuickCopyAction,
                    &'static str,
                    &'static str,
                    Option<(QuickCopyAction, &'static str, &'static str)>,
                ) = match item.item_type {
                    2 => (
                        QuickCopyAction::NoteBody,
                        glyph::COPY,
                        "复制安全备注内容",
                        None,
                    ),
                    3 => (
                        QuickCopyAction::CardNumber,
                        "\u{e8c7}",
                        "复制银行卡号",
                        Some((QuickCopyAction::CardCode, glyph::SHIELD, "复制安全码 (CVV)")),
                    ),
                    4 => (
                        QuickCopyAction::IdentityEmail,
                        glyph::PERSON,
                        "复制身份邮箱",
                        None,
                    ),
                    5 => (
                        QuickCopyAction::SshPublicKey,
                        glyph::COPY,
                        "复制 SSH 公钥",
                        Some((QuickCopyAction::SshFingerprint, glyph::KEY, "复制 SSH 指纹")),
                    ),
                    _ => (
                        QuickCopyAction::Username,
                        glyph::PERSON,
                        "复制此条目用户名",
                        Some((QuickCopyAction::Password, glyph::KEY, "复制此条目密码")),
                    ),
                };
                row.child(
                    div()
                        .absolute()
                        .right(px(8.))
                        .top(px(17.))
                        .px(px(2.))
                        .py(px(1.))
                        .rounded(px(radius::CONTROL))
                        .bg(hex(quick_bg))
                        .flex()
                        .items_center()
                        .gap(px(2.))
                        .child(
                            icon_btn(
                                ("row-copy-pri", index),
                                if primary_copied {
                                    glyph::CHECK
                                } else {
                                    pri_icon
                                },
                                pri_tip,
                                None,
                            )
                            .size(px(24.))
                            .when(primary_copied, |b| {
                                b.relative()
                                    .top(px(-copy_pulse * 2.5))
                                    .text_color(hex(pal.success))
                            })
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.request_quick_copy(pri_id.clone(), pri_action, cx);
                                },
                            )),
                        )
                        .when_some(sec_opt, |cluster, (sec_action, sec_icon, sec_tip)| {
                            cluster.child(
                                icon_btn(
                                    ("row-copy-sec", index),
                                    if secondary_copied {
                                        glyph::CHECK
                                    } else {
                                        sec_icon
                                    },
                                    sec_tip,
                                    None,
                                )
                                .size(px(24.))
                                .when(secondary_copied, |b| {
                                    b.relative()
                                        .top(px(-copy_pulse * 2.5))
                                        .text_color(hex(pal.success))
                                })
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.request_quick_copy(sec_id.clone(), sec_action, cx);
                                    },
                                )),
                            )
                        })
                        .when(show_totp_quick_copy || totp_copied, |cluster| {
                            cluster.child(
                                icon_btn(
                                    ("row-copy-totp", index),
                                    if totp_copied {
                                        glyph::CHECK
                                    } else {
                                        glyph::CLOCK
                                    },
                                    "复制此条目验证码",
                                    Some(crate::shortcuts::QUICK_COPY_TOTP),
                                )
                                .size(px(24.))
                                .when(totp_copied, |b| {
                                    b.relative()
                                        .top(px(-copy_pulse * 2.5))
                                        .text_color(hex(pal.success))
                                })
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.request_quick_copy(
                                            totp_id.clone(),
                                            QuickCopyAction::Totp,
                                            cx,
                                        );
                                    },
                                )),
                            )
                        })
                        .when(has_launch_host, |cluster| {
                            cluster.child(
                                icon_btn(
                                    ("row-launch-uri", index),
                                    glyph::OPEN_EXTERNAL,
                                    "在浏览器中打开网站",
                                    Some(crate::shortcuts::QUICK_LAUNCH_URI),
                                )
                                .size(px(24.))
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.request_quick_copy(
                                            launch_id.clone(),
                                            QuickCopyAction::LaunchUri,
                                            cx,
                                        );
                                    },
                                )),
                            )
                        }),
                )
            })
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    if this.selection.active || this.client.editor.is_some() {
                        return;
                    }
                    let now = Instant::now();
                    this.ui.close_popovers(this.animate);
                    this.ui.ctx_menu = Some(super::state::VaultContextMenu {
                        item_index: index,
                        position: event.position,
                    });
                    this.ui.ctx_menu_spring = if this.animate {
                        super::spring::Spring::launch(
                            0.,
                            1.,
                            super::spring::SpringConfig::SNAPPY,
                            now,
                        )
                    } else {
                        super::spring::Spring::settled(1., super::spring::SpringConfig::SNAPPY, now)
                    };
                    cx.notify();
                }),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.ui.ctx_menu.is_some() {
                    this.ui.close_popovers(this.animate);
                }
                if this.selection.active {
                    if !restricted && let Some(cid) = id.as_deref() {
                        this.toggle_selected_id(cid, cx);
                    }
                } else {
                    this.choose_item(index, cx);
                }
            }))
    }

    fn icon_choice(&self, item: &Item) -> super::site_icon::Choice {
        if item.item_type != 1 {
            return super::site_icon::Choice::Auto;
        }
        self.settings
            .item_icons
            .get(self.ui.icon_scope.as_deref(), &item.id)
    }

    pub(super) fn local_item_tile(
        &self,
        item: &Item,
        tile_size: f32,
        corner: f32,
        cx: &Context<Self>,
    ) -> Div {
        let choice = self.icon_choice(item);
        self.local_choice_tile(item, tile_size, corner, choice, cx)
    }

    fn local_choice_tile(
        &self,
        item: &Item,
        tile_size: f32,
        corner: f32,
        choice: super::site_icon::Choice,
        cx: &Context<Self>,
    ) -> Div {
        use super::{
            components::item_tile,
            site_icon::{Choice, Symbols},
        };
        if item.item_type == 1 {
            if let Some(code) = choice.symbol() {
                return item_tile(tile_size, corner)
                    .child(glyph_icon(code, (tile_size * 0.54).round()));
            }
            if choice == Choice::Auto
                && let Some(code) = self.ui.symbols.for_site(item.website_host.as_deref(), cx)
            {
                return Symbols::tile(item_tile(tile_size, corner), code, tile_size);
            }
        }
        item_monogram(
            &item.name,
            item.item_type,
            vault_list::icon_for(item),
            tile_size,
            corner,
        )
    }

    pub fn render_item_tile(
        &self,
        item: &Item,
        tile_size: f32,
        corner: f32,
        cx: &Context<Self>,
    ) -> Div {
        let choice = self.icon_choice(item);
        let fallback = || self.local_choice_tile(item, tile_size, corner, choice, cx);
        if choice != super::site_icon::Choice::Auto
            || !self.settings.website_icons
            || item.item_type != 1
            || item.website_host.is_none()
        {
            return fallback();
        }
        let Some(account) = self.client.active() else {
            return fallback();
        };
        match self.favicon_cache.lookup(item.website_host.as_deref()) {
            Some(crate::favicon::Lookup::Ready(image)) => {
                let pal = theme::palette();
                div()
                    .size(px(tile_size))
                    .rounded(px(corner))
                    .bg(hex(pal.layer))
                    .border_1()
                    .border_color(hex(pal.border_subtle))
                    .flex()
                    .items_center()
                    .justify_center()
                    .flex_shrink_0()
                    .child(
                        gpui::img(image)
                            .size(px((tile_size * 0.70).round()))
                            .object_fit(gpui::ObjectFit::Contain),
                    )
            }
            Some(crate::favicon::Lookup::Start {
                host,
                request_id,
                registration,
            }) => {
                let server_mode = account.server_mode;
                let server_url = account.server_url.clone();
                let executor = cx.background_executor().clone();
                let timeout_executor = executor.clone();
                let host_for_completion = host.clone();
                let cache = self.favicon_cache.clone();
                let worker = executor.spawn(async move {
                    cache
                        .fetch_icon(
                            timeout_executor,
                            host,
                            server_mode,
                            server_url,
                            registration,
                        )
                        .await
                });
                cx.spawn(async move |weak, app| {
                    let image = worker.await;
                    let _ = weak.update(app, |this, cx| {
                        if this
                            .favicon_cache
                            .complete(&host_for_completion, request_id, image)
                        {
                            cx.notify();
                        }
                    });
                })
                .detach();
                fallback()
            }
            _ => fallback(),
        }
    }

    /// Centered Hero welcome / lock / sync gate screen when no vault overview is active.
    fn render_vault_gate_screen(&self, cx: &mut Context<Self>) -> Div {
        let pal = theme::palette();
        let session = self.client.state();
        let active_account = self.client.active();
        let (title, subtitle) = match session {
            Session::Locked => ("保险库已锁定", "解锁后即可访问保险库。"),
            Session::Unlocked => (
                "准备就绪，开始同步",
                "连接服务器拉取并解密你的 Bitwarden 保险库。",
            ),
            Session::SignedOut => (
                "欢迎使用 Bytewarden",
                "连接 Bitwarden 账户，访问你的保险库。",
            ),
        };

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .items_center()
            .justify_center()
            .p(px(space::XL))
            .child(
                surface_card()
                    .w_full()
                    .max_w(px(380.))
                    .p(px(space::XXL))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(space::L))
                    .child(brand_logo(52.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(font::SUBTITLE))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(hex(pal.text))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_center()
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_secondary))
                                    .child(subtitle),
                            ),
                    )
                    .when_some(active_account, |el, acc| {
                        el.child(
                            div()
                                .w_full()
                                .p(px(10.))
                                .rounded(px(radius::CONTROL))
                                .bg(hex(pal.layer))
                                .border_1()
                                .border_color(hex(pal.border_subtle))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(px(13.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(hex(pal.text))
                                        .child(acc.email.clone()),
                                )
                                .child(Self::render_server_badge(acc.server_mode, &acc.server_url)),
                        )
                    })
                    .when(
                        !self.client.initialized && self.client.busy.is_none(),
                        |el| {
                            el.child(
                                btn("retry-initialization", BtnVariant::Primary)
                                    .debug_selector(|| "retry-initialization".into())
                                    .w_full()
                                    .h(px(38.))
                                    .child(glyph_icon(glyph::SYNC, 15.))
                                    .child("重试初始化")
                                    .on_click(cx.listener(|this, _, _, cx| this.initialize(cx))),
                            )
                        },
                    )
                    .when(self.client.ready(), |el| {
                        el.child(match session {
                            Session::Locked => btn("unlock", BtnVariant::Primary)
                                .w_full()
                                .h(px(38.))
                                .child(glyph_icon(glyph::UNLOCK, 15.))
                                .child("解锁保险库")
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.open_unlock(window, cx)),
                                ),
                            Session::Unlocked => btn("first-sync", BtnVariant::Primary)
                                .w_full()
                                .h(px(38.))
                                .child(glyph_icon(glyph::SYNC, 15.))
                                .child("同步保险库")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.sync_or_reconnect(window, cx)
                                })),
                            Session::SignedOut => btn("login", BtnVariant::Primary)
                                .w_full()
                                .h(px(38.))
                                .child(glyph_icon(glyph::PERSON, 15.))
                                .child("连接 Bitwarden 账户")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.begin_sign_in(window, cx)
                                })),
                        })
                    }),
            )
    }

    pub(crate) fn complete_pending_quick_copy(&mut self, cx: &mut Context<Self>) {
        let Some(pending) = self.pending_quick_copy.take() else {
            return;
        };
        if self.selected_item_id.as_deref() != Some(pending.item_id.as_str()) {
            return;
        }
        if self.client.overview_generation != pending.overview_generation
            || self.selected_detail().is_none()
        {
            self.close_detail();
            self.client.notice = "条目已变化，请重新选择。".into();
            cx.notify();
            return;
        }
        match pending.action {
            QuickCopyAction::Username => {
                self.quick_copy_named_field("用户名", &format!("row-pri-{}", pending.item_id), cx)
            }
            QuickCopyAction::Password => {
                self.quick_copy_named_field("密码", &format!("row-sec-{}", pending.item_id), cx)
            }
            QuickCopyAction::Totp => {
                self.quick_copy_totp_with_tag(&format!("row-totp-{}", pending.item_id), cx)
            }
            QuickCopyAction::LaunchUri => {
                self.launch_detail_primary_uri(cx);
            }
            QuickCopyAction::CardNumber => {
                self.quick_copy_named_field("卡号", &format!("row-pri-{}", pending.item_id), cx)
            }
            QuickCopyAction::CardCode => {
                self.quick_copy_named_field("安全码", &format!("row-sec-{}", pending.item_id), cx)
            }
            QuickCopyAction::SshPublicKey => {
                self.quick_copy_named_field("公钥", &format!("row-pri-{}", pending.item_id), cx)
            }
            QuickCopyAction::SshFingerprint => {
                self.quick_copy_named_field("指纹", &format!("row-sec-{}", pending.item_id), cx)
            }
            QuickCopyAction::IdentityEmail => {
                self.quick_copy_named_field("邮箱", &format!("row-pri-{}", pending.item_id), cx)
            }
            QuickCopyAction::NoteBody => {
                self.quick_copy_named_field("备注", &format!("row-pri-{}", pending.item_id), cx)
            }
        }
        self.close_detail();
        cx.notify();
    }

    pub fn quick_launch_selected_uri(&mut self, cx: &mut Context<Self>) {
        if self.client.detail.is_some() {
            self.launch_detail_primary_uri(cx);
            return;
        }
        if let Some(id) = self
            .selected
            .and_then(|idx| self.client.overview.as_ref()?.items.get(idx))
            .filter(|it| !it.deleted && !it.restricted && it.item_type == 1)
            .map(|it| it.id.clone())
        {
            self.request_quick_copy(id, QuickCopyAction::LaunchUri, cx);
        }
    }

    fn launch_detail_primary_uri(&mut self, cx: &mut Context<Self>) {
        let uri = self.selected_detail().and_then(|(_, detail)| {
            detail
                .fields
                .iter()
                .filter(|f| !f.custom)
                .find_map(|f| f.launch_uri.clone())
        });
        if let Some(url) = uri {
            cx.open_url(&url);
        } else {
            self.client.notice = "该条目没有可在浏览器打开的网址。".into();
            cx.notify();
        }
    }

    /// Quick-copy helper for shortcuts and item-row actions.
    pub fn quick_copy_named_field(
        &mut self,
        target_label: &str,
        tag: &str,
        cx: &mut Context<Self>,
    ) {
        if !self.client.ready() {
            return;
        }
        let Some((_, detail)) = self.selected_detail() else {
            return;
        };
        if let Some(value) = detail.quick_copy_value(target_label) {
            self.copy_protected_labeled(value, tag, target_label, cx);
        } else {
            self.client.notice = format!("此条目没有可复制的{target_label}。").into();
            cx.notify();
        }
    }

    pub fn quick_copy_totp(&mut self, cx: &mut Context<Self>) {
        self.quick_copy_totp_with_tag("detail-totp", cx);
    }

    fn quick_copy_totp_with_tag(&mut self, tag: &str, cx: &mut Context<Self>) {
        if !self.client.ready() || self.selected_detail().is_none() || !self.totp_allowed_now() {
            self.client.notice = "当前无权读取此条目的验证码。".into();
            cx.notify();
            return;
        }
        if let Some(code) = self.current_totp_code() {
            self.copy_protected_labeled(code, tag, "验证码", cx);
        } else {
            self.client.notice = "此登录条目没有可用的验证码。".into();
            cx.notify();
        }
    }

    /// Move vault list selection up (`delta = -1`) or down (`delta = 1`) via keyboard arrows.
    pub fn step_vault_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.page != crate::Page::Vault
            || self.client.overview.is_none()
            || !self.client.ready()
            || self.client.form.is_some()
            || self.client.editor.is_some()
            || self.ui.palette_open
            || self.ui.shortcuts_open
            || self.selection.pending.is_some()
            || self.selection.active
        {
            return;
        }
        let indices = self.indices();
        if indices.is_empty() {
            return;
        }
        let next_pos = match self
            .selected
            .and_then(|sel| indices.iter().position(|&idx| idx == sel))
        {
            Some(pos) => {
                if delta < 0 {
                    pos.saturating_sub(1)
                } else {
                    (pos + 1).min(indices.len() - 1)
                }
            }
            None => {
                if delta < 0 {
                    indices.len() - 1
                } else {
                    0
                }
            }
        };
        let next_index = indices[next_pos];
        self.ui.close_popovers(self.animate);
        self.scroll
            .scroll_to_item(next_pos, gpui::ScrollStrategy::Center);
        self.choose_item(next_index, cx);
    }

    /// Move currently selected vault item to Trash (or open permanent delete confirm if already in Trash).
    pub fn delete_selected_vault_item(&mut self, cx: &mut Context<Self>) {
        if self.page != crate::Page::Vault
            || !self.write_available()
            || self.client.form.is_some()
            || self.client.editor.is_some()
            || self.ui.palette_open
            || self.ui.shortcuts_open
            || self.selection.pending.is_some()
            || self.selection.active
        {
            return;
        }
        let Some(index) = self.selected else {
            return;
        };
        let Some(item) = self
            .client
            .overview
            .as_ref()
            .and_then(|o| o.items.get(index))
        else {
            return;
        };
        if item.restricted {
            return;
        }
        let action = if item.deleted {
            bytewarden_core::desktop::ItemAction::Delete
        } else {
            bytewarden_core::desktop::ItemAction::Trash
        };
        self.begin_action(action, cx);
    }

    /// Single floating right-click context menu mounted only while open (zero per-row cost at rest).
    pub fn render_vault_context_menu(
        &self,
        progress: f32,
        viewport: gpui::Size<gpui::Pixels>,
        cx: &Context<Self>,
    ) -> Div {
        let Some(menu) = self.ui.ctx_menu else {
            return div();
        };
        let Some(item) = self
            .client
            .overview
            .as_ref()
            .and_then(|o| o.items.get(menu.item_index))
        else {
            return div();
        };
        let pal = theme::palette();
        let index = menu.item_index;
        let item_id = item.id.clone();
        let is_login = item.item_type == 1;
        let item_kind = item.item_type;
        let has_website = is_login && item.website_host.is_some();
        let is_favorite = item.favorite;
        let is_archived = item.archived;
        let is_deleted = item.deleted;
        let is_restricted = item.restricted;
        let can_mutate = self.write_available();
        let can_quick_copy = !is_restricted && !is_deleted && matches!(item_kind, 1..=5);
        let show_totp = can_quick_copy
            && self.selected_item_id.as_deref() == Some(item.id.as_str())
            && self
                .client
                .detail
                .as_ref()
                .is_some_and(|d| d.totp.is_some());

        let menu_w = 192.0f32;
        let est_h = if can_quick_copy { 290.0f32 } else { 200.0f32 };
        let max_x = (f32::from(viewport.width) - menu_w - 8.).max(8.);
        let max_y = (f32::from(viewport.height) - est_h - 8.).max(44.);
        let left = f32::from(menu.position.x).clamp(8., max_x);
        let top = f32::from(menu.position.y).clamp(44., max_y) + 6. * (1. - progress);

        let mut card = elevated_card()
            .absolute()
            .left(px(left))
            .top(px(top))
            .w(px(menu_w))
            .p(px(6.))
            .opacity(clamp_opacity(progress))
            .occlude()
            .flex()
            .flex_col()
            .gap(px(2.))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation());

        if can_quick_copy {
            let uid = item_id.clone();
            let pid = item_id.clone();
            let tid = item_id.clone();
            let lid = item_id.clone();
            match item_kind {
                2 => {
                    card = card.child(
                        btn("ctx-copy-note", BtnVariant::Subtle)
                            .w_full()
                            .justify_start()
                            .h(px(30.))
                            .text_size(px(13.))
                            .child(glyph_icon(glyph::COPY, 13.))
                            .child("复制安全备注")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ui.close_popovers(this.animate);
                                this.request_quick_copy(uid.clone(), QuickCopyAction::NoteBody, cx);
                            })),
                    );
                }
                3 => {
                    card = card
                        .child(
                            btn("ctx-copy-card-num", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(13.))
                                .child(glyph_icon("\u{e8c7}", 13.))
                                .child("复制银行卡号")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.request_quick_copy(
                                        uid.clone(),
                                        QuickCopyAction::CardNumber,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            btn("ctx-copy-card-cvv", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::SHIELD, 13.))
                                .child("复制安全码 (CVV)")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.request_quick_copy(
                                        pid.clone(),
                                        QuickCopyAction::CardCode,
                                        cx,
                                    );
                                })),
                        );
                }
                4 => {
                    card = card.child(
                        btn("ctx-copy-id-email", BtnVariant::Subtle)
                            .w_full()
                            .justify_start()
                            .h(px(30.))
                            .text_size(px(13.))
                            .child(glyph_icon(glyph::PERSON, 13.))
                            .child("复制身份邮箱")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ui.close_popovers(this.animate);
                                this.request_quick_copy(
                                    uid.clone(),
                                    QuickCopyAction::IdentityEmail,
                                    cx,
                                );
                            })),
                    );
                }
                5 => {
                    card = card
                        .child(
                            btn("ctx-copy-ssh-pub", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::COPY, 13.))
                                .child("复制 SSH 公钥")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.request_quick_copy(
                                        uid.clone(),
                                        QuickCopyAction::SshPublicKey,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            btn("ctx-copy-ssh-fp", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::KEY, 13.))
                                .child("复制 SSH 指纹")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.request_quick_copy(
                                        pid.clone(),
                                        QuickCopyAction::SshFingerprint,
                                        cx,
                                    );
                                })),
                        );
                }
                _ => {
                    card = card
                        .child(
                            btn("ctx-copy-user", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::PERSON, 13.))
                                .child("复制用户名")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.request_quick_copy(
                                        uid.clone(),
                                        QuickCopyAction::Username,
                                        cx,
                                    );
                                })),
                        )
                        .child(
                            btn("ctx-copy-pass", BtnVariant::Subtle)
                                .w_full()
                                .justify_start()
                                .h(px(30.))
                                .text_size(px(13.))
                                .child(glyph_icon(glyph::KEY, 13.))
                                .child("复制密码")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ui.close_popovers(this.animate);
                                    this.request_quick_copy(
                                        pid.clone(),
                                        QuickCopyAction::Password,
                                        cx,
                                    );
                                })),
                        )
                        .when(show_totp, |el| {
                            el.child(
                                btn("ctx-copy-totp", BtnVariant::Subtle)
                                    .w_full()
                                    .justify_start()
                                    .h(px(30.))
                                    .text_size(px(13.))
                                    .child(glyph_icon(glyph::CLOCK, 13.))
                                    .child("复制验证码")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.ui.close_popovers(this.animate);
                                        this.request_quick_copy(
                                            tid.clone(),
                                            QuickCopyAction::Totp,
                                            cx,
                                        );
                                    })),
                            )
                        })
                        .when(has_website, |el| {
                            el.child(
                                btn("ctx-launch-uri", BtnVariant::Subtle)
                                    .w_full()
                                    .justify_start()
                                    .h(px(30.))
                                    .text_size(px(13.))
                                    .child(glyph_icon(glyph::OPEN_EXTERNAL, 13.))
                                    .child("在浏览器中打开")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.ui.close_popovers(this.animate);
                                        this.request_quick_copy(
                                            lid.clone(),
                                            QuickCopyAction::LaunchUri,
                                            cx,
                                        );
                                    })),
                            )
                        });
                }
            }
            card = card.child(div().h(px(1.)).my(px(2.)).bg(hex(pal.border_subtle)));
        }

        if self.selected != Some(index) {
            card = card.child(
                btn("ctx-open", BtnVariant::Subtle)
                    .w_full()
                    .justify_start()
                    .h(px(30.))
                    .text_size(px(13.))
                    .child(glyph_icon(glyph::EYE, 13.))
                    .child("查看详情")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.ui.close_popovers(this.animate);
                        this.choose_item(index, cx);
                    })),
            );
        }

        if can_mutate && !is_deleted && !is_restricted {
            let fav_id = item_id.clone();
            let edit_id = item_id.clone();
            let clone_id = item_id.clone();
            card = card
                .child(
                    btn("ctx-edit", BtnVariant::Subtle)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(glyph::EDIT, 13.))
                        .child("编辑条目")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(edit_id.clone());
                            this.edit_item(cx);
                        })),
                )
                .child(
                    btn("ctx-fav", BtnVariant::Subtle)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(
                            if is_favorite {
                                glyph::STAR_SOLID
                            } else {
                                glyph::STAR
                            },
                            13.,
                        ))
                        .child(if is_favorite {
                            "取消收藏"
                        } else {
                            "收藏条目"
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(fav_id.clone());
                            this.begin_action(
                                if is_favorite {
                                    bytewarden_core::desktop::ItemAction::Unfavorite
                                } else {
                                    bytewarden_core::desktop::ItemAction::Favorite
                                },
                                cx,
                            );
                        })),
                )
                .child(
                    btn("ctx-clone", BtnVariant::Subtle)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(glyph::COPY, 13.))
                        .child("克隆条目")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(clone_id.clone());
                            this.clone_item(cx);
                        })),
                );
        }

        if can_mutate && !is_deleted {
            let arch_id = item_id.clone();
            let trash_id = item_id.clone();
            card = card
                .child(
                    btn("ctx-archive", BtnVariant::Subtle)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(glyph::ARCHIVE, 13.))
                        .child(if is_archived {
                            "取消归档"
                        } else {
                            "归档"
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(arch_id.clone());
                            this.begin_action(
                                if is_archived {
                                    bytewarden_core::desktop::ItemAction::Unarchive
                                } else {
                                    bytewarden_core::desktop::ItemAction::Archive
                                },
                                cx,
                            );
                        })),
                )
                .child(div().h(px(1.)).my(px(2.)).bg(hex(pal.border_subtle)))
                .child(
                    btn("ctx-trash", BtnVariant::Danger)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(glyph::DELETE, 13.))
                        .child("移至回收站")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(trash_id.clone());
                            this.begin_action(bytewarden_core::desktop::ItemAction::Trash, cx);
                        })),
                );
        } else if can_mutate && is_deleted {
            let res_id = item_id.clone();
            let del_id = item_id.clone();
            card = card
                .child(
                    btn("ctx-restore", BtnVariant::Tinted)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(glyph::RESTORE, 13.))
                        .child("还原条目")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(res_id.clone());
                            this.begin_action(bytewarden_core::desktop::ItemAction::Restore, cx);
                        })),
                )
                .child(
                    btn("ctx-delete-perm", BtnVariant::Danger)
                        .w_full()
                        .justify_start()
                        .h(px(30.))
                        .text_size(px(13.))
                        .child(glyph_icon(glyph::DELETE, 13.))
                        .child("永久删除")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ui.close_popovers(this.animate);
                            this.selected = Some(index);
                            this.selected_item_id = Some(del_id.clone());
                            this.begin_action(bytewarden_core::desktop::ItemAction::Delete, cx);
                        })),
                );
        }

        div()
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.ui.close_popovers(this.animate);
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.ui.close_popovers(this.animate);
                    cx.notify();
                }),
            )
            .child(card)
    }
}

pub fn type_label(item_type: u8) -> &'static str {
    FILTERS
        .iter()
        .find(|(filter, _, _)| *filter == Filter::Kind(item_type))
        .map_or("条目", |(_, label, _)| *label)
}
