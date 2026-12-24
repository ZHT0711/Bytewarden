//! Quick Access and application commands. Search reads only the metadata
//! index. Field reads are scoped to explicit, revalidated actions.

use std::time::Instant;

use bytewarden_core::desktop::{LoginField, Session};
use gpui::{Context, MouseButton, Window, div, prelude::*, px};

use crate::{
    Page, VaultPreview,
    theme::{self, Theme, hex},
    vault_list::{self, Filter},
};

use super::{
    components::{BtnVariant, btn, elevated_card, glyph_icon, item_monogram},
    quick_access::{QuickField, Target, field_label},
    spring::clamp_opacity,
    state::SettingsTab,
    tokens::{family, font, glyph, radius, space},
};

#[derive(Clone)]
pub enum PaletteAction {
    OpenItem(usize),
    NewItem,
    Sync,
    Lock,
    OpenPage(Page),
    OpenSettings(SettingsTab),
    OpenFilter(Filter),
    EmptyTrash,
    ToggleTheme,
    ToggleAnimations,
    SwitchAccount(String),
    ShowShortcuts,
}

pub struct PaletteEntry {
    pub title: String,
    pub subtitle: String,
    pub icon_glyph: &'static str,
    pub shortcut: Option<&'static str>,
    pub item_type: Option<u8>,
    pub action: PaletteAction,
}

impl VaultPreview {
    pub fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.quick_access_available() || self.ui.palette_open {
            return;
        }
        self.ui.quick.return_focus = if self.ui.quick.window.is_some() {
            None
        } else {
            window.focused(cx).or_else(|| Some(self.focus.clone()))
        };
        self.ui.quick.scroll.scroll_to_item(0);
        let now = Instant::now();
        self.ui.close_popovers(self.animate);
        self.client.show_accounts = false;
        self.ui.shortcuts_open = false;
        self.ui.shortcuts_spring.retarget(0., now, self.animate);

        self.ui.palette_open = true;
        self.ui.palette_selected = 0;
        self.ui.palette_query.clear();
        self.ui
            .palette_input
            .update(cx, |input, cx| input.set("", cx));
        self.ui.palette_input.read(cx).focus(window);
        self.ui.palette_spring.retarget(1., now, self.animate);
        cx.notify();
    }

    pub fn close_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.owns_palette_window(window) {
            return;
        }
        if self.ui.quick.window.is_none() {
            self.ui
                .quick
                .return_focus
                .take()
                .unwrap_or_else(|| self.focus.clone())
                .focus(window);
        }
        self.dismiss_quick_access(cx);
    }

    fn step_palette_selection(&mut self, up: bool, window: &Window, cx: &mut Context<Self>) {
        if !self.owns_palette_window(window) {
            return;
        }
        if self.ui.quick.picking() {
            self.step_field_picker(up, cx);
            return;
        }
        if self.ui.quick.verifying
            || self.ui.quick.busy()
            || !self.ui.palette_input.read(cx).committed()
        {
            return;
        }
        let count = self.collect_palette_entries().len();
        if count != 0 {
            let current = self.ui.palette_selected.min(count - 1);
            let next = (current + if up { count - 1 } else { 1 }) % count;
            self.ui.palette_selected = next;
            self.ui.quick.scroll.scroll_to_item(next);
            self.ui.quick.feedback = None;
            cx.notify();
        }
    }

    pub fn collect_palette_entries(&mut self) -> Vec<PaletteEntry> {
        self.refresh_search_index();
        let query = self.ui.palette_query.trim().to_lowercase();
        let mut entries = Vec::new();

        if let Some(overview) = &self.client.overview {
            for &index in self.search_index.palette_items(&overview.items, &query) {
                let item = &overview.items[index];
                entries.push(PaletteEntry {
                    title: item.name.clone(),
                    subtitle: if item.subtitle.is_empty() {
                        "保险库条目".into()
                    } else {
                        item.subtitle.clone()
                    },
                    icon_glyph: vault_list::icon_for(item),
                    shortcut: None,
                    item_type: Some(item.item_type),
                    action: PaletteAction::OpenItem(index),
                });
            }
        }

        // 2. Application commands.
        let mut commands = Vec::new();
        if self.write_available() {
            commands.push(PaletteEntry {
                title: "新建保险库条目".into(),
                subtitle: "在当前保险库创建登录、笔记或银行卡".into(),
                icon_glyph: glyph::ADD,
                shortcut: Some(crate::shortcuts::NEW_ITEM),
                item_type: None,
                action: PaletteAction::NewItem,
            });
            if self.page == Page::Vault
                && self.client.overview.as_ref().is_some_and(|overview| {
                    overview
                        .items
                        .iter()
                        .any(|item| item.deleted && !item.restricted)
                })
            {
                commands.push(PaletteEntry {
                    title: "清空回收站".into(),
                    subtitle: "确认并永久删除全部可操作的回收站条目（单次最多 500 个）".into(),
                    icon_glyph: glyph::DELETE,
                    shortcut: None,
                    item_type: None,
                    action: PaletteAction::EmptyTrash,
                });
            }
        }
        if self.client.sync_available() || self.client.reconnect_available() {
            commands.push(PaletteEntry {
                title: if self.client.reconnect_available() {
                    "重新连接账户"
                } else {
                    "同步保险库"
                }
                .into(),
                subtitle: "从服务器拉取最新加密数据".into(),
                icon_glyph: glyph::SYNC,
                shortcut: Some(crate::shortcuts::SYNC),
                item_type: None,
                action: PaletteAction::Sync,
            });
        }
        if self.client.state() == Session::Unlocked {
            commands.push(PaletteEntry {
                title: "立即锁定保险库".into(),
                subtitle: "清除内存中的解密密钥".into(),
                icon_glyph: glyph::LOCK,
                shortcut: Some(crate::shortcuts::LOCK),
                item_type: None,
                action: PaletteAction::Lock,
            });
        }
        commands.push(PaletteEntry {
            title: "打开密码生成器".into(),
            subtitle: "生成高强度密码、短语或用户名".into(),
            icon_glyph: glyph::KEY,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenPage(Page::Generator),
        });
        commands.push(PaletteEntry {
            title: "打开安全体检".into(),
            subtitle: "离线检测弱密码、重复密码、未启用 2FA 与 HTTP 链接".into(),
            icon_glyph: glyph::SHIELD,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenPage(Page::Health),
        });
        commands.push(PaletteEntry {
            title: "打开 Send 分享".into(),
            subtitle: "安全分享限时文本或文件".into(),
            icon_glyph: glyph::SEND,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenPage(Page::Sends),
        });
        commands.push(PaletteEntry {
            title: "查看收藏夹".into(),
            subtitle: "仅显示已收藏的条目".into(),
            icon_glyph: glyph::STAR,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenFilter(Filter::Favorites),
        });
        commands.push(PaletteEntry {
            title: "查看通行密钥".into(),
            subtitle: "显示已保存通行密钥的登录条目".into(),
            icon_glyph: glyph::PASSKEY,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenFilter(Filter::Passkeys),
        });
        commands.push(PaletteEntry {
            title: "管理文件夹".into(),
            subtitle: "搜索、创建、重命名或删除文件夹".into(),
            icon_glyph: glyph::FOLDER,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenPage(Page::Folders),
        });
        commands.push(PaletteEntry {
            title: "导入与导出保险库".into(),
            subtitle: "备份或迁移 Bitwarden JSON / CSV".into(),
            icon_glyph: glyph::EXPORT,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenSettings(SettingsTab::Data),
        });
        commands.push(PaletteEntry {
            title: "切换浅色 / 深色主题".into(),
            subtitle: "在深色、浅色与跟随 Windows 间切换".into(),
            icon_glyph: glyph::PALETTE,
            shortcut: None,
            item_type: None,
            action: PaletteAction::ToggleTheme,
        });
        commands.push(PaletteEntry {
            title: if self.settings.animations {
                "关闭界面动效"
            } else {
                "开启灵动界面动效"
            }
            .into(),
            subtitle: "控制全局弹簧与过渡动画".into(),
            icon_glyph: glyph::SPARKLE,
            shortcut: None,
            item_type: None,
            action: PaletteAction::ToggleAnimations,
        });
        commands.push(PaletteEntry {
            title: "打开设置".into(),
            subtitle: "主题、超时、托盘与安全选项".into(),
            icon_glyph: glyph::SETTINGS,
            shortcut: None,
            item_type: None,
            action: PaletteAction::OpenSettings(SettingsTab::Appearance),
        });
        commands.push(PaletteEntry {
            title: "快捷键指南".into(),
            subtitle: "查看全部键盘快捷键".into(),
            icon_glyph: glyph::KEYBOARD,
            shortcut: Some(crate::shortcuts::SHOW_SHORTCUTS),
            item_type: None,
            action: PaletteAction::ShowShortcuts,
        });

        for account in &self.client.accounts {
            if !account.active {
                commands.push(PaletteEntry {
                    title: format!("切换到账户 {}", account.email),
                    subtitle: "切换当前活动账户".into(),
                    icon_glyph: glyph::PERSON,
                    shortcut: None,
                    item_type: None,
                    action: PaletteAction::SwitchAccount(account.id.clone()),
                });
            }
        }

        for cmd in commands {
            if query.is_empty()
                || cmd.title.to_lowercase().contains(&query)
                || cmd.subtitle.to_lowercase().contains(&query)
            {
                entries.push(cmd);
            }
        }
        entries
    }

    pub fn execute_palette_action(
        &mut self,
        action: PaletteAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Recheck at execution as an entry can outlive the state it was built
        // from. A rejected page change must not continue into a detail read.
        if !self.quick_access_available()
            || (self.ui.palette_open && !self.owns_palette_window(window))
            || self.ui.quick.picking()
            || self.ui.quick.verifying
        {
            return;
        }
        if self.ui.quick.window.is_some() {
            let generation = self.client.overview_generation;
            let weak = cx.weak_entity();
            let main = self.window_handle;
            self.close_command_palette(window, cx);
            cx.defer(move |app| {
                let _ = main.update(app, |_, window, app| {
                    let _ = weak.update(app, |this, cx| {
                        if this.client.overview_generation != generation
                            || this.ui.palette_open
                            || !this.quick_access_available()
                        {
                            return;
                        }
                        crate::tray::restore_window_to_front(window);
                        window.activate_window();
                        this.execute_palette_action(action, window, cx);
                    });
                });
            });
            return;
        }
        self.close_command_palette(window, cx);
        match action {
            PaletteAction::OpenItem(index) => {
                let Some(item) = self
                    .client
                    .overview
                    .as_ref()
                    .and_then(|o| o.items.get(index))
                    .filter(|item| !item.deleted)
                else {
                    return;
                };
                let filter = if item.archived {
                    Filter::Archived
                } else {
                    Filter::All
                };
                self.open_page(Page::Vault, cx);
                self.filter = filter;
                self.client.selected_folder = None;
                self.client.search.update(cx, |input, cx| input.set("", cx));
                self.query.clear();
                self.invalidate_query();
                self.choose_item(index, cx);
            }
            PaletteAction::NewItem => {
                self.open_page(Page::Vault, cx);
                self.new_item(window, cx);
            }
            PaletteAction::Sync => self.sync_or_reconnect(window, cx),
            PaletteAction::Lock => self.request_lock(cx),
            PaletteAction::OpenPage(page) => self.open_page(page, cx),
            PaletteAction::OpenSettings(tab) => {
                self.ui.settings_tab = tab;
                self.open_page(Page::Settings, cx);
            }
            PaletteAction::OpenFilter(filter) => {
                self.open_page(Page::Vault, cx);
                self.filter = filter;
                self.client.selected_folder = None;
                self.invalidate_query();
                self.ui.trigger_list_motion(self.animate);
                cx.notify();
            }
            PaletteAction::EmptyTrash => self.empty_trash(cx),
            PaletteAction::ToggleTheme => {
                let next = match self.settings.theme {
                    Theme::System => Theme::Dark,
                    Theme::Dark => Theme::Light,
                    Theme::Light => Theme::System,
                };
                self.settings.theme = next;
                theme::apply(next, window);
                self.save_settings(cx);
                let label = Theme::CHOICES
                    .iter()
                    .find(|(t, _)| *t == next)
                    .map_or("主题", |(_, l)| *l);
                self.ui.toast.show(
                    super::toast::ToastKind::Info,
                    format!("已切换主题：{label}"),
                    Instant::now(),
                    self.animate,
                );
            }
            PaletteAction::ToggleAnimations => {
                self.settings.animations = !self.settings.animations;
                self.animate = self.settings.animations && crate::motion::effects_enabled();
                self.save_settings(cx);
                self.ui.toast.show(
                    super::toast::ToastKind::Info,
                    if self.settings.animations {
                        "已开启灵动界面动画"
                    } else {
                        "已关闭界面动画"
                    },
                    Instant::now(),
                    self.animate,
                );
            }
            PaletteAction::SwitchAccount(id) => self.select_account(id, cx),
            PaletteAction::ShowShortcuts => self.toggle_shortcuts_modal(cx),
        }
    }

    pub(crate) fn submit_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.owns_palette_window(window) {
            return;
        }
        if self.ui.quick.picking() {
            self.submit_field_picker(cx);
            return;
        }
        if self.ui.quick.verifying {
            self.verify_quick_field(cx);
            return;
        }
        if !self.ui.palette_input.read(cx).committed() {
            return;
        }
        let entries = self.collect_palette_entries();
        if let Some(entry) = entries.get(
            self.ui
                .palette_selected
                .min(entries.len().saturating_sub(1)),
        ) {
            self.execute_palette_action(entry.action.clone(), window, cx);
        }
    }

    pub fn render_command_palette(
        &mut self,
        progress: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let pal = theme::palette();
        let floating = self.ui.quick.window.is_some();
        let entries = self.collect_palette_entries();
        let selected = self
            .ui
            .palette_selected
            .min(entries.len().saturating_sub(1));
        let current = entries.get(selected);
        let target = current.and_then(|entry| self.quick_target(&entry.action));
        if self.revoke_stale_quick_field(target.as_ref(), cx) {
            return div().id("quick-revoked");
        }
        let confirming = self.ui.quick.verifying || self.ui.quick.picking();
        let target = target.filter(|_| !confirming);
        let generation = self.client.overview_generation;
        let opacity = clamp_opacity(progress);
        let height = f32::from(window.viewport_size().height);
        let top = if floating {
            0.
        } else {
            (height * 0.13).clamp(16., 96.) + 10. * (1. - opacity)
        };
        let card = if floating {
            div().size_full().bg(hex(pal.card_elevated))
        } else {
            elevated_card().w_full().max_w(px(624.)).h(px({
                let maxh = (height - top - 20.).clamp(140., 474.);
                if !self.ui.quick.verifying && target.is_some() && maxh >= 164. {
                    111. + ((maxh - 111.) / 52.).floor() * 52.
                } else {
                    maxh
                }
            }))
        };

        let content = if self.ui.quick.picking() {
            self.render_field_picker(cx)
        } else if let Some((index, field)) = self.ui.quick.reprompt() {
            self.render_quick_reprompt(index, field, cx)
        } else {
            let compact = f32::from(window.viewport_size().width) < 644.;
            let footer = self.quick_footer(current, target.clone(), generation, compact, cx);
            div()
                .size_full()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex_shrink_0()
                        .h(px(54.))
                        .px(px(16.))
                        .border_b_1()
                        .border_color(hex(pal.border))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .child(
                            div()
                                .text_color(hex(pal.indicator))
                                .child(glyph_icon(glyph::SEARCH, 17.)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(self.ui.palette_input.clone()),
                        )
                        .child(
                            div()
                                .id("quick-escape")
                                .cursor_pointer()
                                .rounded(px(radius::SM))
                                .px(px(6.))
                                .py(px(3.))
                                .text_size(px(font::MICRO))
                                .text_color(hex(pal.text_secondary))
                                .bg(hex(pal.auxiliary))
                                .hover(move |s| s.bg(hex(pal.hover)))
                                .child("Esc")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.close_command_palette(window, cx)
                                })),
                        ),
                )
                .child(
                    div()
                        .id("palette-results")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .track_scroll(&self.ui.quick.scroll)
                        .p(px(6.))
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .when(entries.is_empty(), |el| {
                            el.child(
                                div()
                                    .size_full()
                                    .flex()
                                    .flex_col()
                                    .gap(px(7.))
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(font::BODY))
                                    .text_color(hex(pal.text_secondary))
                                    .child("没有匹配的条目或命令")
                                    .child(
                                        div()
                                            .text_size(px(font::CAPTION))
                                            .text_color(hex(pal.text_muted))
                                            .child("试试其他名称、用户名或网站域名"),
                                    ),
                            )
                        })
                        .children(entries.into_iter().enumerate().map(|(i, entry)| {
                            let is_sel = i == selected;
                            let action = entry.action;
                            div()
                                .id(("palette-row", i))
                                .cursor_pointer()
                                .flex_shrink_0()
                                .h(px(50.))
                                .px(px(11.))
                                .rounded(px(radius::CONTROL))
                                .flex()
                                .items_center()
                                .gap(px(11.))
                                .when(is_sel, |row| row.bg(hex(pal.selected)))
                                .when(!is_sel, |row| row.hover(move |s| s.bg(hex(pal.hover))))
                                .child(
                                    if let PaletteAction::OpenItem(index) = &action
                                        && let Some(it) = self
                                            .client
                                            .overview
                                            .as_ref()
                                            .and_then(|o| o.items.get(*index))
                                    {
                                        self.local_item_tile(it, 30., 7., cx)
                                    } else if let Some(kind) = entry.item_type {
                                        item_monogram(&entry.title, kind, entry.icon_glyph, 30., 7.)
                                    } else {
                                        div()
                                            .size(px(30.))
                                            .flex_shrink_0()
                                            .rounded(px(6.))
                                            .bg(hex(pal.auxiliary))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_color(hex(if is_sel {
                                                pal.indicator
                                            } else {
                                                pal.text_secondary
                                            }))
                                            .child(glyph_icon(entry.icon_glyph, 14.))
                                    },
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
                                                .truncate()
                                                .text_size(px(font::BODY))
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .text_color(hex(pal.text))
                                                .child(entry.title),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(font::CAPTION))
                                                .text_color(hex(pal.text_muted))
                                                .child(entry.subtitle),
                                        ),
                                )
                                .when_some(entry.shortcut, |row, keys| row.child(keycap(keys)))
                                .when(is_sel && entry.item_type.is_some(), |row| {
                                    row.child(
                                        div()
                                            .text_size(px(font::MICRO))
                                            .text_color(hex(pal.indicator))
                                            .child("查看"),
                                    )
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if this.ui.palette_open
                                        && generation == this.client.overview_generation
                                    {
                                        this.execute_palette_action(action.clone(), window, cx);
                                    }
                                }))
                        })),
                )
                .when_some(self.ui.quick.feedback.clone(), |el, message| {
                    el.child(
                        div()
                            .px(px(16.))
                            .py(px(6.))
                            .flex_shrink_0()
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.danger))
                            .child(message),
                    )
                })
                .child(footer)
        };
        let keys = target.clone();
        let developer = target.clone();
        let user = target.clone();
        let totp = target.clone();
        div()
            .id("command-palette-backdrop")
            .key_context(if confirming {
                "QuickConfirm"
            } else if target.as_ref().is_some_and(Target::developer) {
                "QuickDeveloper"
            } else if target.is_some() {
                "QuickLogin"
            } else {
                "QuickAccess"
            })
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .right_0()
            .occlude()
            .flex()
            .justify_center()
            .when(!floating, |el| {
                el.bg(pal.scrim(opacity)).pt(px(top)).px(px(space::L))
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| this.close_command_palette(window, cx)),
            )
            .on_action(cx.listener(|this, _: &crate::VaultNavUp, window, cx| {
                this.step_palette_selection(true, window, cx)
            }))
            .on_action(cx.listener(|this, _: &crate::VaultNavDown, window, cx| {
                this.step_palette_selection(false, window, cx)
            }))
            .capture_key_down(
                cx.listener(move |this, event: &gpui::KeyDownEvent, window, cx| {
                    if confirming
                        && event.keystroke.key == "enter"
                        && event.keystroke.modifiers == gpui::Modifiers::none()
                    {
                        cx.stop_propagation();
                        if !event.is_held
                            && !this.ui.quick.wait_enter_release
                            && this.owns_palette_window(window)
                        {
                            // GPUI's X11 backend removes synthetic releases but
                            // reports every key press with is_held = false.
                            this.ui.quick.wait_enter_release = cx.compositor_name() == "X11";
                            this.submit_command_palette(window, cx);
                        }
                    }
                }),
            )
            .capture_key_up(cx.listener(|this, event: &gpui::KeyUpEvent, window, _| {
                if event.keystroke.key == "enter" && this.owns_palette_window(window) {
                    this.ui.quick.wait_enter_release = false;
                }
            }))
            .on_action(cx.listener(|this, _: &crate::Submit, window, cx| {
                this.submit_command_palette(window, cx)
            }))
            .on_action(
                cx.listener(|this, _: &crate::DismissNavigation, window, cx| {
                    this.close_command_palette(window, cx)
                }),
            )
            .on_action(
                cx.listener(|this, _: &crate::OpenCommandPalette, window, cx| {
                    this.close_command_palette(window, cx)
                }),
            )
            .on_action(cx.listener(|this, _: &crate::Lock, _, cx| this.request_lock(cx)))
            .on_action(
                cx.listener(move |this, _: &crate::QuickSelectField, window, cx| {
                    this.start_quick_field(developer.as_ref(), QuickField::Developer, window, cx)
                }),
            )
            .on_action(
                cx.listener(move |this, _: &crate::QuickCopyPassword, window, cx| {
                    this.start_quick_field(keys.as_ref(), LoginField::Password, window, cx)
                }),
            )
            .on_action(
                cx.listener(move |this, _: &crate::QuickCopyUsername, window, cx| {
                    this.start_quick_field(user.as_ref(), LoginField::Username, window, cx)
                }),
            )
            .on_action(
                cx.listener(move |this, _: &crate::QuickCopyTotp, window, cx| {
                    this.start_quick_field(totp.as_ref(), LoginField::Totp, window, cx)
                }),
            )
            .on_action(
                cx.listener(move |this, _: &crate::QuickLaunchUri, window, cx| {
                    this.start_quick_field(target.as_ref(), LoginField::Website, window, cx)
                }),
            )
            .on_action(|_: &crate::NextInput, _, _| {})
            .on_action(|_: &crate::PrevInput, _, _| {})
            .on_action(|_: &crate::FocusSearch, _, _| {})
            .on_action(|_: &crate::ToggleSidebar, _, _| {})
            .on_action(|_: &crate::ToggleSelection, _, _| {})
            .on_action(|_: &crate::SelectVisible, _, _| {})
            .on_action(|_: &crate::ClearSelection, _, _| {})
            .on_action(|_: &crate::EditItem, _, _| {})
            .on_action(|_: &crate::NewItem, _, _| {})
            .on_action(|_: &crate::ShowShortcuts, _, _| {})
            .on_action(|_: &crate::Sync, _, _| {})
            .child(
                card.overflow_hidden()
                    .opacity(opacity)
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(content),
            )
    }

    fn quick_footer(
        &self,
        entry: Option<&PaletteEntry>,
        target: Option<Target>,
        generation: u64,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let pal = theme::palette();
        let footer = div()
            .flex_shrink_0()
            .flex()
            .flex_wrap()
            .items_center()
            .px(px(9.))
            .py(px(7.))
            .gap(px(3.))
            .border_t_1()
            .border_color(hex(pal.border))
            .text_size(px(font::CAPTION))
            .text_color(hex(pal.text_secondary));
        if self.ui.quick.busy() {
            return footer.child(div().p(px(6.)).child("正在读取条目…"));
        }
        let Some(entry) = entry else {
            return footer.child(
                div()
                    .p(px(5.))
                    .child("支持 host: · user: · type: · is:fav · -排除"),
            );
        };
        let action = entry.action.clone();
        let mut footer = footer.child(
            div()
                .id("quick-open")
                .flex()
                .gap(px(6.))
                .items_center()
                .cursor_pointer()
                .px(px(6.))
                .h(px(30.))
                .rounded(px(radius::CONTROL))
                .hover(move |el| el.bg(hex(pal.hover)))
                .when(!compact, |el| el.child(keycap("Enter")))
                .child(if entry.item_type.is_some() {
                    "查看"
                } else {
                    "执行"
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    if this.ui.palette_open && generation == this.client.overview_generation {
                        this.execute_palette_action(action.clone(), window, cx);
                    }
                })),
        );
        if let Some(target) = target {
            if target.developer() {
                return footer.justify_between().child(
                    btn("quick-developer", BtnVariant::Tinted)
                        .debug_selector(|| "quick-developer".into())
                        .h(px(30.))
                        .text_size(px(font::CAPTION))
                        .when(!compact, |el| el.child(keycap("Ctrl+C")))
                        .child(if entry.item_type == Some(5) {
                            "选择公钥或指纹"
                        } else {
                            "选择字段"
                        })
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.start_quick_field(
                                Some(&target),
                                QuickField::Developer,
                                window,
                                cx,
                            );
                        })),
                );
            }
            for (id, keys, field, label) in [
                ("quick-password", "Ctrl+C", LoginField::Password, "复制密码"),
                (
                    "quick-username",
                    "Ctrl+U",
                    LoginField::Username,
                    "复制用户名",
                ),
                ("quick-totp", "Ctrl+T", LoginField::Totp, "复制验证码"),
                ("quick-launch", "Ctrl+O", LoginField::Website, "打开网页"),
            ] {
                let target = target.clone();
                footer = footer.child(
                    div()
                        .id(id)
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .px(px(if compact { 4. } else { 6. }))
                        .h(px(30.))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .hover(move |el| el.bg(hex(pal.hover)).text_color(hex(pal.text)))
                        .when(!compact, |el| el.child(keycap(keys)))
                        .child(if compact {
                            match id {
                                "quick-username" => "复制账号",
                                "quick-totp" => "复制验证码",
                                "quick-launch" => "打开网页",
                                _ => label,
                            }
                        } else {
                            label
                        })
                        .when(compact, |el| {
                            el.tooltip(move |_, cx| {
                                super::components::make_tooltip(label, Some(keys), cx)
                            })
                        })
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.start_quick_field(Some(&target), field, window, cx);
                        })),
                );
            }
            footer.justify_between()
        } else {
            footer
                .child(
                    div()
                        .px(px(6.))
                        .text_color(hex(pal.text_muted))
                        .child("↑ ↓ 选择"),
                )
                .justify_between()
        }
    }

    fn render_quick_reprompt(
        &self,
        index: usize,
        field: QuickField,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let pal = theme::palette();
        let name = self
            .client
            .overview
            .as_ref()
            .and_then(|o| o.items.get(index))
            .map(|it| it.name.clone())
            .unwrap_or_default();
        let busy = self.ui.quick.busy();
        let action = match field {
            QuickField::Developer => "选择字段".into(),
            QuickField::Login(LoginField::Website) => "打开网页".into(),
            QuickField::Login(field) => format!("复制{}", field_label(field)),
        };
        div()
            .size_full()
            .p(px(space::L))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(364.))
                    .flex()
                    .flex_col()
                    .gap(px(space::M))
                    .child(
                        div()
                            .text_color(hex(pal.indicator))
                            .child(glyph_icon(glyph::LOCK, 20.)),
                    )
                    .child(
                        div()
                            .text_size(px(font::BODY_LG))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(hex(pal.text))
                            .child("验证主密码"),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_size(px(font::BODY))
                            .text_color(hex(pal.text_secondary))
                            .child(format!("{name} · {action}")),
                    )
                    .child(self.ui.quick.password.clone())
                    .when_some(self.ui.quick.feedback.clone(), |el, msg| {
                        el.child(
                            div()
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.danger))
                                .child(msg),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(space::S))
                            .child(
                                btn("quick-cancel", BtnVariant::Subtle)
                                    .child("取消")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.close_command_palette(window, cx)
                                    })),
                            )
                            .child(
                                btn("quick-verify", BtnVariant::Primary)
                                    .child(if busy { "验证中…".into() } else { action })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if this.owns_palette_window(window) {
                                            this.verify_quick_field(cx);
                                        }
                                    })),
                            ),
                    ),
            )
    }
}

fn keycap(keys: &'static str) -> gpui::Div {
    let pal = theme::palette();
    div()
        .px(px(5.))
        .py(px(2.))
        .rounded(px(radius::SM))
        .bg(hex(pal.card))
        .border_1()
        .border_color(hex(pal.border))
        .text_size(px(font::MICRO))
        .font_family(family::MONO)
        .text_color(hex(pal.text_secondary))
        .child(keys)
}
