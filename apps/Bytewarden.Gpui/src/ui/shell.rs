//! Theme-aware navigation and folder tree,
//! floating Account Switcher Popover, Keyboard Shortcuts Modal, and Modal Shell.

use std::time::{Duration, Instant};

use gpui::{
    Bounds, Context, Corners, Div, ElementId, MouseButton, Stateful, canvas, div, fill, point,
    prelude::*, px, size,
};

use crate::{
    Page, VaultPreview,
    theme::{self, hex},
    vault_list::{FILTERS, Filter},
};

use super::{
    components::{
        BtnVariant, avatar, badge, btn, elevated_card, glyph_icon, icon_btn, make_tooltip,
        rotating_chevron,
    },
    spring::clamp_opacity,
    state::{ModalClosingSnapshot, SettingsTab},
    tokens::{family, font, glyph, radius, space},
};

const RAIL_ROW_HEIGHT: f32 = 32.;
const RAIL_GAP: f32 = 2.;
const SECTION_GAP: f32 = 12.;
const SECTION_TITLE: f32 = RAIL_ROW_HEIGHT + RAIL_GAP - SECTION_GAP;
pub(super) const RAIL_HEADER: f32 = 48.;
pub(crate) const RAIL_INSET: f32 = 1.;
const RAIL_FOOTER: f32 = 86.;
const SCROLL_PADDING: f32 = 6.;

// Section headings and navigation items occupy the same vertical rhythm.
// Leave any spare height before the pinned tools, not through a line of text.
fn rail_scroll_height(viewport: f32) -> f32 {
    let available = viewport - super::tokens::size::TITLEBAR - RAIL_HEADER - RAIL_FOOTER;
    let pitch = RAIL_ROW_HEIGHT + RAIL_GAP;
    let edges = 2. * SCROLL_PADDING - RAIL_GAP;
    ((available - edges) / pitch).floor().max(1.) * pitch + edges
}

fn sidebar_item(
    id: impl Into<ElementId>,
    active: bool,
    label: &'static str,
    code: &'static str,
    count: Option<usize>,
) -> Stateful<Div> {
    let pal = theme::rail();
    div()
        .id(id)
        .cursor_pointer()
        .relative()
        .h(px(RAIL_ROW_HEIGHT))
        .flex_shrink_0()
        .rounded(px(radius::CONTROL))
        .flex()
        .items_center()
        .pl(px(10.))
        .pr(px(10.))
        .gap(px(8.))
        .when(active, |el| el.bg(hex(pal.selected)))
        .when(!active, |el| el.hover(move |s| s.bg(hex(pal.hover))))
        .active(|s| s.top(px(0.5)))
        .child(
            glyph_icon(code, 15.)
                .size(px(16.))
                .flex()
                .items_center()
                .justify_center()
                .text_color(hex(if active {
                    pal.active_icon
                } else {
                    pal.text_muted
                })),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(px(font::BODY))
                .line_height(px(18.))
                .font_weight(if active {
                    gpui::FontWeight::MEDIUM
                } else {
                    gpui::FontWeight::NORMAL
                })
                .text_color(hex(if active {
                    pal.active_icon
                } else {
                    pal.text_secondary
                }))
                .child(label),
        )
        .when_some(count.filter(|&total| total > 0), |el, n| {
            el.child(
                div()
                    .text_size(px(font::CAPTION))
                    .text_color(hex(if active {
                        pal.text_secondary
                    } else {
                        pal.text_muted
                    }))
                    .child(n.to_string()),
            )
        })
}

/// Compact fixed-footer tool (Send / Generator) with icon and label side by side.
fn rail_tool_button(
    id: impl Into<ElementId>,
    active: bool,
    label: &'static str,
    code: &'static str,
    tooltip: &'static str,
) -> Stateful<Div> {
    let pal = theme::rail();
    div()
        .id(id)
        .cursor_pointer()
        .relative()
        .h(px(RAIL_ROW_HEIGHT))
        .flex_1()
        .min_w_0()
        .rounded(px(radius::CONTROL))
        .px(px(10.))
        .flex()
        .items_center()
        .gap(px(8.))
        .when(active, |el| el.bg(hex(pal.selected)))
        .when(!active, |el| el.hover(move |s| s.bg(hex(pal.hover))))
        .active(|s| s.top(px(0.5)))
        .child(
            glyph_icon(code, 14.)
                .size(px(14.))
                .flex()
                .items_center()
                .justify_center()
                .text_color(hex(if active {
                    pal.active_icon
                } else {
                    pal.text_muted
                })),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(px(font::BODY))
                .line_height(px(18.))
                .font_weight(if active {
                    gpui::FontWeight::MEDIUM
                } else {
                    gpui::FontWeight::NORMAL
                })
                .text_color(hex(if active {
                    pal.active_icon
                } else {
                    pal.text_secondary
                }))
                .child(label),
        )
        .tooltip(move |_, cx| make_tooltip(tooltip, None, cx))
}

fn nav_group() -> Div {
    div()
        .relative()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .gap(px(RAIL_GAP))
}

pub struct SidebarRender {
    pub is_overlay: bool,
    pub viewport_height: f32,
    pub now: Instant,
}

impl VaultPreview {
    pub fn render_sidebar(&self, frame: SidebarRender, cx: &mut Context<Self>) -> Stateful<Div> {
        let SidebarRender {
            is_overlay,
            now,
            viewport_height,
        } = frame;
        let rail_height = rail_scroll_height(if is_overlay {
            viewport_height
        } else {
            viewport_height - 2. * RAIL_INSET
        });
        let scroll = self.ui.rail_scroll.clone();
        let pal = theme::rail();
        let overview = self.client.overview.as_ref();
        let generation = self.client.overview_generation;
        let (total, favorites, archived, trash) = self.ui.sidebar_counts(generation, overview);

        let vault_item = |key: &'static str, label, icon, filter, count| {
            let active = self.page == Page::Vault
                && self.client.selected_folder.is_none()
                && self.filter == filter;
            sidebar_item(key, active, label, icon, Some(count)).on_click(
                cx.listener(move |this, _, _, cx| this.select_vault_view(filter, None, cx)),
            )
        };
        let page_item = |key: &'static str, label, icon, page| {
            let active = self.page == page;
            sidebar_item(key, active, label, icon, None)
                .on_click(cx.listener(move |this, _, _, cx| this.open_page(page, cx)))
        };
        let risk_count = if self.health.scanned_generation == Some(generation) && overview.is_some()
        {
            self.health.rows.len()
        } else {
            0
        };
        let main = nav_group()
            .child(vault_item(
                "nav-all",
                "全部条目",
                glyph::HOME,
                Filter::All,
                total,
            ))
            .child(vault_item(
                "nav-favorites",
                "收藏",
                glyph::STAR,
                Filter::Favorites,
                favorites,
            ))
            .child(
                page_item("nav-health", "安全体检", glyph::SHIELD, Page::Health).when(
                    risk_count > 0,
                    |row| {
                        row.child(
                            div()
                                .px(px(6.))
                                .rounded(px(radius::PILL))
                                .bg(hex(pal.risk_bg))
                                .text_color(hex(pal.risk_text))
                                .text_size(px(font::CAPTION))
                                .child(risk_count.to_string()),
                        )
                    },
                ),
            );
        let active_kind = self.page == Page::Vault
            && self.client.selected_folder.is_none()
            && matches!(self.filter, Filter::Kind(_) | Filter::Passkeys);
        let expanded = self.ui.types_expanded.unwrap_or(active_kind);
        let categories = main
            .child(
                sidebar_item(
                    "type-toggle",
                    active_kind && !expanded,
                    "条目类型",
                    glyph::GRID,
                    None,
                )
                .child(
                    glyph_icon(
                        if expanded {
                            glyph::CHEVRON_DOWN
                        } else {
                            glyph::CHEVRON_RIGHT
                        },
                        11.,
                    )
                    .text_color(hex(pal.text_muted)),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ui.types_expanded = Some(!expanded);
                    cx.notify();
                })),
            )
            .when(expanded, |section| {
                let counts = self.ui.vault_type_counts(generation, overview, None, None);
                section.children(FILTERS.iter().enumerate().filter_map(
                    |(index, &(filter, label, icon))| {
                        let count = match filter {
                            Filter::Kind(n) => {
                                let count = counts[usize::from(n)];
                                // Keep less common document types accessible without displacing
                                // the folder tree when this vault does not contain any.
                                if n > 5 && count == 0 && self.filter != filter {
                                    return None;
                                }
                                count
                            }
                            Filter::Passkeys => {
                                overview.map_or(0, |o| self.ui.passkey_count(generation, o))
                            }
                            _ => return None,
                        };
                        let active = self.page == Page::Vault
                            && self.client.selected_folder.is_none()
                            && self.filter == filter;
                        Some(
                            sidebar_item(("nav-kind", index), active, label, icon, Some(count))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.select_vault_view(filter, None, cx)
                                })),
                        )
                    },
                ))
            });
        let archive = nav_group()
            .child(vault_item(
                "nav-archived",
                "归档",
                glyph::ARCHIVE,
                Filter::Archived,
                archived,
            ))
            .child(vault_item(
                "nav-trash",
                "回收站",
                glyph::DELETE,
                Filter::Trash,
                trash,
            ));
        let settings_active =
            self.page == Page::Settings || self.page == Page::About || self.page == Page::Backup;
        let sends_active = self.page == Page::Sends;
        let generator_active = self.page == Page::Generator;
        let settings_item = sidebar_item(
            "nav-settings",
            settings_active,
            "设置",
            glyph::SETTINGS,
            None,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            if this.ui.settings_tab == SettingsTab::Data {
                this.backup.clear(cx);
                let prev = this.ui.settings_tab.index();
                this.ui.settings_tab = SettingsTab::Appearance;
                this.ui.animate_segmented(
                    ElementId::Name("settings-tabs".into()),
                    prev,
                    SettingsTab::Appearance.index(),
                    this.animate,
                );
            }
            this.open_page(Page::Settings, cx);
        }));
        let footer = div()
            .h(px(RAIL_FOOTER))
            .flex_shrink_0()
            .px(px(8.))
            .pt(px(8.))
            .pb(px(9.))
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        rail_tool_button(
                            "nav-sends",
                            sends_active,
                            "Send",
                            glyph::SEND,
                            "Bitwarden Send",
                        )
                        .on_click(cx.listener(|this, _, _, cx| this.open_page(Page::Sends, cx))),
                    )
                    .child(
                        rail_tool_button(
                            "nav-generator",
                            generator_active,
                            "生成器",
                            glyph::KEY,
                            "密码生成器",
                        )
                        .on_click(
                            cx.listener(|this, _, _, cx| this.open_page(Page::Generator, cx)),
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .child(div().flex_1().min_w_0().child(settings_item))
                    .child(self.rail_session_actions(now, cx)),
            );
        div()
            .id("navigation")
            .debug_selector(|| "navigation".into())
            .relative()
            .flex()
            .flex_col()
            .flex_shrink_0()
            .min_h_0()
            .h_full()
            .when(is_overlay, |nav| {
                nav.w(px(crate::motion::PANEL)).border_r_1()
            })
            .when(!is_overlay, |nav| nav.w(px(crate::motion::PANEL - 1.)))
            .text_color(hex(pal.text))
            .border_color(hex(pal.line))
            .overflow_hidden()
            .child(self.rail_header(now, cx))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .id("navigation-items")
                            .track_scroll(&self.ui.rail_scroll)
                            .max_h(px(rail_height))
                            .relative()
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .overflow_x_hidden()
                            .flex()
                            .flex_col()
                            .px(px(8.))
                            .py(px(SCROLL_PADDING))
                            .gap(px(SECTION_GAP))
                            .child(categories)
                            .child(self.render_sidebar_folders(now, cx))
                            .child(archive),
                    )
                    .child(
                        canvas(
                            |_, _, _| (),
                            move |bounds, _, window, _| {
                                let extent = f32::from(scroll.max_offset().height);
                                if extent > 0.5 {
                                    let height = rail_height.min(f32::from(bounds.size.height));
                                    let thumb = (height * height / (height + extent)).max(24.);
                                    let fraction =
                                        (-f32::from(scroll.offset().y) / extent).clamp(0., 1.);
                                    let mut quad = fill(
                                        Bounds::new(
                                            point(
                                                bounds.right() - px(5.),
                                                bounds.top() + px((height - thumb) * fraction),
                                            ),
                                            size(px(3.), px(thumb)),
                                        ),
                                        hex(pal.line),
                                    );
                                    quad.corner_radii = Corners::all(px(1.5));
                                    window.paint_quad(quad);
                                }
                            },
                        )
                        .absolute()
                        .inset_0(),
                    ),
            )
            .child(footer)
    }

    fn render_sidebar_folders(&self, now: Instant, cx: &mut Context<Self>) -> Div {
        let pal = theme::rail();
        let mut section = nav_group().child(
            div()
                .h(px(SECTION_TITLE))
                .pl(px(10.))
                .pr(px(8.))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .id("folders-header-manage")
                        .cursor_pointer()
                        .text_size(px(font::CAPTION))
                        .line_height(px(16.))
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(hex(pal.text_muted))
                        .hover(move |s| s.text_color(hex(pal.text)))
                        .child("文件夹")
                        .tooltip(|_, cx| make_tooltip("管理全部文件夹", None, cx))
                        .on_click(cx.listener(|this, _, _, cx| this.open_page(Page::Folders, cx))),
                )
                .child(
                    div()
                        .id("folders-manage-btn")
                        .cursor_pointer()
                        .size(px(20.))
                        .rounded(px(radius::SM))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(hex(pal.text_muted))
                        .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
                        .child(glyph_icon(glyph::ADD, 11.))
                        .tooltip(|_, cx| make_tooltip("管理或新建文件夹", None, cx))
                        .on_click(cx.listener(|this, _, _, cx| this.open_page(Page::Folders, cx))),
                ),
        );

        let Some(overview) = self.client.overview.as_ref() else {
            let active = self.page == Page::Folders;
            return section.child(
                sidebar_item("folders-page", active, "我的文件夹", glyph::FOLDER, None)
                    .on_click(cx.listener(|this, _, _, cx| this.open_page(Page::Folders, cx))),
            );
        };
        let roots = self.folders.root_indices();
        // Flatten up to 24 visible tree nodes for snappy rendering (for 1000+ folders, link to Folders page).
        let mut visible_nodes: Vec<(usize, usize)> = Vec::new();
        self.collect_folder_tree_nodes(roots, 0, &mut visible_nodes, 24);

        for (i, (row_index, depth)) in visible_nodes.into_iter().enumerate() {
            let Some((folder_id, label)) = self.folders.sidebar_row(row_index, overview) else {
                continue;
            };
            let select_id = folder_id.to_owned();
            let has_children = !self.folders.child_indices(row_index).is_empty();
            let is_active = self.page == Page::Vault
                && self.client.selected_folder.as_deref() == Some(folder_id);
            let indent = (depth.min(3) as f32) * 14.;
            let count =
                self.ui
                    .folder_item_count(self.client.overview_generation, overview, folder_id);

            section = section.child(
                div()
                    .id(("sidebar-folder", i))
                    .cursor_pointer()
                    .relative()
                    .h(px(RAIL_ROW_HEIGHT))
                    .flex_shrink_0()
                    .pl(px(10. + indent))
                    .pr(px(10.))
                    .rounded(px(radius::CONTROL))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .when(is_active, |el| el.bg(hex(pal.selected)))
                    .when(!is_active, |el| el.hover(move |s| s.bg(hex(pal.hover))))
                    .child(if has_children {
                        let toggle_id = folder_id.to_owned();
                        let is_expanded = self.ui.expanded_folders.contains(folder_id);
                        let chevron_key =
                            ElementId::Name(format!("folder-tree-{folder_id}").into());
                        let chevron_p = self.ui.collapsible_progress(
                            &chevron_key,
                            is_expanded,
                            now,
                            self.animate,
                        );
                        div()
                            .id(("sidebar-folder-toggle", i))
                            .cursor_pointer()
                            .size(px(16.))
                            .flex_shrink_0()
                            .rounded(px(radius::SM))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(hex(if is_active {
                                pal.active_icon
                            } else {
                                pal.text_muted
                            }))
                            .hover(move |s| s.bg(hex(pal.selected)).text_color(hex(pal.text)))
                            .child(rotating_chevron(
                                chevron_p,
                                12.,
                                hex(if is_active {
                                    pal.active_icon
                                } else {
                                    pal.text_muted
                                })
                                .into(),
                            ))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                let next_open = !this.ui.expanded_folders.remove(&toggle_id);
                                if next_open {
                                    this.ui.expanded_folders.insert(toggle_id.clone());
                                }
                                this.ui.animate_collapsible(
                                    chevron_key.clone(),
                                    next_open,
                                    this.animate,
                                );
                                cx.notify();
                            }))
                            .into_any_element()
                    } else {
                        glyph_icon(
                            if is_active {
                                glyph::FOLDER_OPEN
                            } else {
                                glyph::FOLDER
                            },
                            14.,
                        )
                        .size(px(16.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(hex(if is_active {
                            pal.active_icon
                        } else {
                            pal.text_muted
                        }))
                        .into_any_element()
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(font::BODY))
                            .line_height(px(18.))
                            .font_weight(if is_active {
                                gpui::FontWeight::MEDIUM
                            } else {
                                gpui::FontWeight::NORMAL
                            })
                            .text_color(hex(if is_active {
                                pal.text
                            } else {
                                pal.text_secondary
                            }))
                            .child(label.to_owned()),
                    )
                    .when(count > 0, |el| {
                        el.child(
                            div()
                                .text_size(px(font::CAPTION))
                                .line_height(px(16.))
                                .text_color(hex(if is_active {
                                    pal.text_secondary
                                } else {
                                    pal.text_muted
                                }))
                                .child(count.to_string()),
                        )
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_vault_view(Filter::All, Some(select_id.clone()), cx);
                    })),
            );
        }

        let unfiled =
            self.page == Page::Vault && self.client.selected_folder.as_deref() == Some("");
        let count = self
            .ui
            .folder_item_count(self.client.overview_generation, overview, "");
        section = section.child(
            sidebar_item(
                "nav-unfiled",
                unfiled,
                "无文件夹",
                glyph::FOLDER,
                Some(count),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.select_vault_view(Filter::All, Some(String::new()), cx)
            })),
        );

        if self.folders.total_count() > 24 || self.page == Page::Folders {
            let active = self.page == Page::Folders;
            section = section.child(
                div()
                    .id("folders-page")
                    .cursor_pointer()
                    .relative()
                    .h(px(RAIL_ROW_HEIGHT))
                    .px(px(12.))
                    .rounded(px(radius::CONTROL))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(font::CAPTION))
                    .line_height(px(16.))
                    .font_weight(if active {
                        gpui::FontWeight::MEDIUM
                    } else {
                        gpui::FontWeight::NORMAL
                    })
                    .text_color(hex(pal.active_icon))
                    .when(active, |el| el.bg(hex(pal.selected)))
                    .when(!active, |el| {
                        el.hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
                    })
                    .child(format!("管理全部文件夹（{}）", self.folders.total_count()))
                    .on_click(cx.listener(|this, _, _, cx| this.open_page(Page::Folders, cx))),
            );
        }
        section
    }

    fn collect_folder_tree_nodes(
        &self,
        indices: &[usize],
        depth: usize,
        out: &mut Vec<(usize, usize)>,
        limit: usize,
    ) {
        let Some(overview) = self.client.overview.as_ref() else {
            return;
        };
        for &row_index in indices {
            if out.len() >= limit {
                return;
            }
            out.push((row_index, depth));
            if let Some((id, _)) = self.folders.sidebar_row(row_index, overview)
                && self.ui.expanded_folders.contains(id)
            {
                let children = self.folders.child_indices(row_index);
                self.collect_folder_tree_nodes(children, depth + 1, out, limit);
            }
        }
    }

    pub fn select_vault_view(
        &mut self,
        filter: Filter,
        folder: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.client.form.is_some() || self.lock_queued || self.selection.pending.is_some() {
            return;
        }
        if self.client.editor.is_some() || self.sends.editing() {
            self.request_editor_exit(
                crate::PendingEditorExit::SelectVaultView { filter, folder },
                cx,
            );
            return;
        }
        self.sidebar.dismiss();
        let was_vault = self.page == Page::Vault;
        let changed = !was_vault || self.filter != filter || self.client.selected_folder != folder;
        if !was_vault {
            self.open_page(Page::Vault, cx);
        }
        if changed {
            self.selection.clear();
            self.filter = filter;
            self.client.selected_folder = folder;
            self.invalidate_query();
            if was_vault {
                self.ui.trigger_list_motion(self.animate);
            }
        }
        cx.notify();
    }

    /// Floating account switcher below the rail header.
    pub fn render_account_popover(&self, progress: f32, cx: &mut Context<Self>) -> Stateful<Div> {
        let pal = theme::palette();
        let opacity = clamp_opacity(progress);
        let y_offset = 12. * (1. - progress);

        div()
            .id("account-popover-backdrop")
            .absolute()
            .top(px(super::tokens::size::TITLEBAR))
            .bottom_0()
            .left_0()
            .right_0()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.client.show_accounts = false;
                    cx.notify();
                }),
            )
            .child(
                elevated_card()
                    .absolute()
                    .top(px(super::tokens::size::PANE_HEADER - 2. - y_offset))
                    .left(px(10.))
                    .w(px(320.))
                    .max_h(gpui::relative(0.8))
                    .opacity(opacity)
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .px(px(14.))
                            .py(px(10.))
                            .border_b_1()
                            .border_color(hex(pal.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(hex(pal.text_secondary))
                                    .child(format!(
                                        "已连接账户（{}/5）",
                                        self.client.accounts.len()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("accounts-popover-list")
                            .overflow_y_scroll()
                            .p(px(6.))
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .children(self.client.accounts.iter().enumerate().map(
                                |(i, account)| {
                                    let id = account.id.clone();
                                    let (server_tag, server_name) = match account.server_mode {
                                        0 => ("US", "Bitwarden.com"),
                                        1 => ("EU", "Bitwarden.eu"),
                                        _ => ("自", account.server_url.as_str()),
                                    };
                                    div()
                                        .id(("account", i))
                                        .cursor_pointer()
                                        .px(px(8.))
                                        .py(px(8.))
                                        .rounded(px(radius::CONTROL))
                                        .flex()
                                        .items_center()
                                        .gap(px(10.))
                                        .when(account.active, |row| {
                                            row.bg(pal.tint(pal.accent_fill))
                                                .border_1()
                                                .border_color(pal.tint_border(pal.accent_fill))
                                        })
                                        .when(!account.active, |row| {
                                            row.hover(move |s| s.bg(hex(pal.hover)))
                                        })
                                        .child(avatar(&account.email, Some(server_tag), 30.))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_size(px(13.))
                                                        .font_weight(gpui::FontWeight::MEDIUM)
                                                        .text_color(hex(pal.text))
                                                        .child(account.email.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_size(px(font::MICRO))
                                                        .text_color(hex(pal.text_muted))
                                                        .child(server_name.to_owned()),
                                                ),
                                        )
                                        .when(account.active, |row| {
                                            row.child(
                                                div()
                                                    .text_color(hex(pal.accent_text))
                                                    .child(glyph_icon(glyph::CHECK, 12.)),
                                            )
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.select_account(id.clone(), cx)
                                        }))
                                },
                            )),
                    )
                    .child(
                        div()
                            .p(px(8.))
                            .border_t_1()
                            .border_color(hex(pal.border_subtle))
                            .flex()
                            .flex_wrap()
                            .gap(px(6.))
                            .child(
                                btn("add-account", BtnVariant::Secondary)
                                    .flex_1()
                                    .h(px(30.))
                                    .text_size(px(font::CAPTION))
                                    .child(glyph_icon(glyph::ADD, 12.))
                                    .child("添加账户")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.begin_sign_in(window, cx)
                                    })),
                            )
                            .when(
                                cfg!(windows)
                                    && self.client.overview.is_some()
                                    && !self.client.write_guard
                                    && self.client.active().is_some_and(|account| {
                                        account.session()
                                            == bytewarden_core::desktop::Session::Unlocked
                                            && !account.needs_sign_in
                                            && !account.hello_enabled
                                    }),
                                |el| {
                                    el.child(
                                        btn("quick-enable-hello", BtnVariant::Primary)
                                            .h(px(30.))
                                            .text_size(px(font::CAPTION))
                                            .child("启用面部解锁")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.client.show_accounts = false;
                                                this.change_hello(window, cx);
                                            })),
                                    )
                                },
                            )
                            .when(
                                self.client
                                    .active()
                                    .is_some_and(|account| account.needs_sign_in),
                                |el| {
                                    el.child(
                                        btn("reauthenticate", BtnVariant::Primary)
                                            .h(px(30.))
                                            .text_size(px(font::CAPTION))
                                            .child("重新登录")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.reauthenticate(window, cx)
                                            })),
                                    )
                                },
                            )
                            .when(self.client.active().is_some(), |el| {
                                el.child(
                                    btn("logout", BtnVariant::Danger)
                                        .h(px(30.))
                                        .text_size(px(font::CAPTION))
                                        .child("退出登录")
                                        .on_click(
                                            cx.listener(|this, _, _, cx| this.request_logout(cx)),
                                        ),
                                )
                            }),
                    ),
            )
    }

    pub fn toggle_shortcuts_modal(&mut self, cx: &mut Context<Self>) {
        let now = Instant::now();
        self.ui.shortcuts_open = !self.ui.shortcuts_open;
        self.ui.shortcuts_spring.retarget(
            if self.ui.shortcuts_open { 1. } else { 0. },
            now,
            self.animate,
        );
        cx.notify();
    }

    pub fn render_shortcuts_modal(&self, progress: f32, cx: &mut Context<Self>) -> Stateful<Div> {
        let pal = theme::palette();
        let opacity = clamp_opacity(progress);
        let y_offset = 20. * (1. - progress);

        let groups: [(&str, &[(&str, &str)]); 3] = [
            (
                "全局导航与命令",
                &[
                    ("打开命令面板", crate::shortcuts::OPEN_COMMAND_PALETTE),
                    ("聚焦搜索框", crate::shortcuts::FOCUS_SEARCH),
                    ("展开 / 收起侧栏", crate::shortcuts::TOGGLE_SIDEBAR),
                    ("同步保险库", crate::shortcuts::SYNC),
                    ("立即锁定保险库", crate::shortcuts::LOCK),
                    ("快捷键指南", crate::shortcuts::SHOW_SHORTCUTS),
                ],
            ),
            (
                "条目与快速复制",
                &[
                    ("新建条目", crate::shortcuts::NEW_ITEM),
                    ("编辑当前条目", crate::shortcuts::EDIT_ITEM),
                    ("保存编辑", crate::shortcuts::SAVE_EDITOR),
                    ("复制用户名", crate::shortcuts::QUICK_COPY_USERNAME),
                    ("复制密码", crate::shortcuts::QUICK_COPY_PASSWORD),
                    ("复制验证码 (TOTP)", crate::shortcuts::QUICK_COPY_TOTP),
                    ("在浏览器打开条目网址", crate::shortcuts::QUICK_LAUNCH_URI),
                ],
            ),
            (
                "批量与搜索语法",
                &[
                    ("进入 / 退出批量模式", crate::shortcuts::TOGGLE_SELECTION),
                    ("全选当前筛选结果", crate::shortcuts::SELECT_VISIBLE),
                    ("清除已选条目", crate::shortcuts::CLEAR_SELECTION),
                    ("按域名/账号/类型检索", "host: user: type:"),
                    ("状态筛选与排除词", "is:fav is:org -词"),
                    ("关闭弹窗或取消", "Esc"),
                ],
            ),
        ];

        div()
            .id("shortcuts-backdrop")
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .right_0()
            .bg(pal.scrim(opacity))
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .p(px(space::XL))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.toggle_shortcuts_modal(cx)),
            )
            .child(
                elevated_card()
                    .relative()
                    .top(px(y_offset))
                    .opacity(opacity)
                    .w_full()
                    .max_w(px(520.))
                    .max_h(px(540.))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .px(px(space::L))
                            .py(px(space::M))
                            .border_b_1()
                            .border_color(hex(pal.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(
                                        div()
                                            .text_color(hex(pal.accent_text))
                                            .child(glyph_icon(glyph::KEYBOARD, 16.)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(font::BODY_LG))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(hex(pal.text))
                                            .child("键盘快捷键"),
                                    ),
                            )
                            .child(
                                icon_btn("close-shortcuts", glyph::CLOSE, "关闭", Some("Esc"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_shortcuts_modal(cx)
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .id("shortcuts-body")
                            .overflow_y_scroll()
                            .p(px(space::L))
                            .flex()
                            .flex_col()
                            .gap(px(space::L))
                            .children(groups.into_iter().map(|(section, items)| {
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.))
                                    .child(
                                        div()
                                            .text_size(px(font::CAPTION))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(hex(pal.text_secondary))
                                            .child(section),
                                    )
                                    .children(items.iter().map(|(label, keys)| {
                                        div()
                                            .py(px(5.))
                                            .px(px(8.))
                                            .rounded(px(radius::CONTROL))
                                            .bg(hex(pal.layer))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(13.))
                                                    .text_color(hex(pal.text))
                                                    .child(*label),
                                            )
                                            .child(
                                                div()
                                                    .px(px(7.))
                                                    .py(px(2.))
                                                    .rounded(px(radius::SM))
                                                    .bg(hex(pal.card))
                                                    .border_1()
                                                    .border_color(hex(pal.border))
                                                    .text_size(px(font::MICRO))
                                                    .font_family(family::MONO)
                                                    .text_color(hex(pal.text_secondary))
                                                    .child(*keys),
                                            )
                                    }))
                            })),
                    ),
            )
    }

    /// Floating animated Modal wrapper for in-vault prompts (reprompt, delete confirmation, bulk confirmation).
    pub fn render_modal_overlay(
        &self,
        progress: f32,
        content: Div,
        on_backdrop_close: impl Fn(&mut Self, &mut gpui::Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let pal = theme::palette();
        let opacity = clamp_opacity(progress);
        let y_offset = 22. * (1. - progress);

        div()
            .id("modal-overlay-backdrop")
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .right_0()
            .bg(pal.scrim(opacity))
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .p(px(space::XL))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| on_backdrop_close(this, window, cx)),
            )
            .child(
                div()
                    .relative()
                    .top(px(y_offset))
                    .opacity(opacity)
                    .w_full()
                    .max_w(px(460.))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(content),
            )
    }

    /// Render a non-sensitive visual ghost card while a dismissed modal finishes its spring exit.
    pub fn render_closing_modal_card(snapshot: &ModalClosingSnapshot) -> Div {
        let pal = theme::palette();
        elevated_card()
            .flex()
            .flex_col()
            .gap(px(space::M))
            .p(px(20.))
            .max_w(px(460.))
            .w_full()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .size(px(34.))
                            .rounded(px(radius::PILL))
                            .bg(pal.tint(if snapshot.danger {
                                pal.danger
                            } else {
                                pal.accent_fill
                            }))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(hex(if snapshot.danger {
                                pal.danger
                            } else {
                                pal.accent_text
                            }))
                            .child(glyph_icon(
                                if snapshot.danger {
                                    glyph::DELETE
                                } else {
                                    glyph::LOCK
                                },
                                15.,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(font::BODY_LG))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(hex(pal.text))
                                    .child(snapshot.title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_secondary))
                                    .child(snapshot.subtitle.clone()),
                            ),
                    ),
            )
            .child(
                div()
                    .pt(px(4.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .h(px(36.))
                            .rounded(px(radius::CONTROL))
                            .bg(if snapshot.danger {
                                pal.tint(pal.danger)
                            } else {
                                hex(pal.accent_fill).into()
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(font::BODY))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(hex(if snapshot.danger {
                                pal.danger
                            } else {
                                pal.on_accent
                            }))
                            .child(snapshot.action_label),
                    )
                    .child(
                        div()
                            .h(px(36.))
                            .px(px(16.))
                            .rounded(px(radius::CONTROL))
                            .bg(hex(pal.card))
                            .border_1()
                            .border_color(hex(pal.border))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(font::BODY))
                            .text_color(hex(pal.text))
                            .child("返回"),
                    ),
            )
    }

    /// Render persistent status badge / InfoBar only when actually needed (offline, error, warning, pending cancel).
    pub fn render_persistent_banner(&self, now: Instant, cx: &Context<Self>) -> Option<Div> {
        let pal = theme::palette();
        let (banner_p, _) =
            self.ui
                .banner_spring
                .sample_staggered(now, Duration::ZERO, self.animate);
        let wrap = |bar: Div| {
            div()
                .relative()
                .top(px(-6. * (1. - banner_p)))
                .opacity(clamp_opacity(banner_p))
                .child(bar)
        };
        if self.client.pending.is_some() && !self.is_quiet_detail_load(now) {
            let label = self
                .client
                .busy
                .map_or_else(|| self.client.notice.message.clone(), |b| format!("{b}…"));
            return Some(wrap(
                super::components::info_bar(super::toast::ToastKind::Info, label).child(
                    btn("cancel-operation", BtnVariant::Secondary)
                        .h(px(26.))
                        .px(px(8.))
                        .text_size(px(font::CAPTION))
                        .child("取消请求")
                        .on_click(cx.listener(|this, _, _, cx| this.cancel_pending(cx))),
                ),
            ));
        }
        let is_read_only = self
            .client
            .overview
            .as_ref()
            .is_some_and(|overview| overview.read_only);
        let on_gate_screen = self.page == Page::Vault
            && self.client.overview.is_none()
            && self.client.form.is_none();
        let notice_text = self.client.notice.trim();
        let kind = self.client.notice.severity;
        let persistent = self.client.notice.persistent;
        if persistent && !notice_text.is_empty() {
            if on_gate_screen && !matches!(kind, super::toast::ToastKind::Error) {
                return None;
            }
            let effective_action = self.client.notice.action.or_else(|| {
                (is_read_only
                    && (self.client.sync_available() || self.client.reconnect_available()))
                .then_some(if self.client.reconnect_available() {
                    crate::client::NoticeAction::Reconnect
                } else {
                    crate::client::NoticeAction::Sync
                })
            });
            let action_button = match effective_action {
                Some(crate::client::NoticeAction::Reconnect)
                    if self.client.reconnect_available() && self.navigation_available() =>
                {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Primary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("重新连接")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.reauthenticate(window, cx);
                            })),
                    )
                }
                Some(crate::client::NoticeAction::Reconnect)
                    if self.client.state() == bytewarden_core::desktop::Session::SignedOut
                        && self.client.ready()
                        && self.navigation_available() =>
                {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Primary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("重新登录")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.begin_sign_in(window, cx);
                            })),
                    )
                }
                Some(crate::client::NoticeAction::Sync)
                    if self.client.editor.as_ref().is_some_and(|e| e.must_resync)
                        && self.client.sync_available() =>
                {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Primary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("同步并保留草稿")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.resync_editor(cx);
                            })),
                    )
                }
                Some(crate::client::NoticeAction::Sync)
                    if self.client.reconnect_available() && self.navigation_available() =>
                {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Primary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("重新连接")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.reauthenticate(window, cx);
                            })),
                    )
                }
                Some(crate::client::NoticeAction::Sync)
                    if self.client.sync_available() && self.navigation_available() =>
                {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Primary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("立即同步")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.request_sync(cx);
                            })),
                    )
                }
                Some(crate::client::NoticeAction::RetryInit)
                    if !self.client.initialized && self.client.busy.is_none() =>
                {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Primary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("重试初始化")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.initialize(cx);
                            })),
                    )
                }
                Some(crate::client::NoticeAction::OpenSettings) if self.navigation_available() => {
                    Some(
                        btn("banner-recovery-action", BtnVariant::Secondary)
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("前往设置")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_page(Page::Settings, cx);
                            })),
                    )
                }
                _ => None,
            };
            return Some(wrap(
                super::components::info_bar(kind, notice_text.to_owned())
                    .when_some(action_button, |el, button| {
                        el.child(button.debug_selector(|| "banner-recovery-action".into()))
                    })
                    .child(
                        div()
                            .id("dismiss-banner")
                            .cursor_pointer()
                            .size(px(22.))
                            .rounded(px(radius::SM))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(hex(pal.text_muted))
                            .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
                            .child(glyph_icon(glyph::CLOSE, 10.))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.client.notice.clear();
                                cx.notify();
                            })),
                    ),
            ));
        }
        if is_read_only && self.page == Page::Vault {
            return Some(wrap(
                super::components::info_bar(
                    super::toast::ToastKind::Warning,
                    "当前处于离线只读快照模式，同步成功后可编辑。",
                )
                .when(
                    self.client.sync_available() || self.client.reconnect_available(),
                    |el| {
                        el.child(
                            btn("offline-sync-now", BtnVariant::Primary)
                                .h(px(26.))
                                .px(px(8.))
                                .text_size(px(font::CAPTION))
                                .child(if self.client.reconnect_available() {
                                    "重新连接"
                                } else {
                                    "立即同步"
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.sync_or_reconnect(window, cx)
                                })),
                        )
                    },
                ),
            ));
        }
        None
    }

    pub fn render_server_badge(server_mode: u32, server_url: &str) -> Div {
        let pal = theme::palette();
        match server_mode {
            0 => badge("US 云端", pal.info),
            1 => badge("EU 云端", pal.info),
            _ => badge(
                if server_url.is_empty() {
                    "自托管".to_owned()
                } else {
                    format!("自托管 · {server_url}")
                },
                pal.accent_text,
            ),
        }
    }
}
