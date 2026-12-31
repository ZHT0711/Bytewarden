use std::{fs, io};

use gpui::{ClipboardItem, Context, Window, div, prelude::*, px};

use crate::{
    VaultPreview,
    client::profile_directory,
    theme::{self, Theme},
    vault_list::Sort,
};

pub struct Settings {
    pub theme: Theme,
    pub animations: bool,
    pub clipboard_seconds: u64,
    pub auto_prompt_hello: bool,
    pub prevent_screenshots: bool,
    pub browser_integration: bool,
    pub browser_biometric_gate: bool,
    pub sort: Sort,
    pub website_icons: bool,
    pub item_icons: crate::ui::site_icon::Choices,
    pub keep_in_tray: bool,
    pub quick_access_hotkey: bool,
    pub start_hidden: bool,
    pub start_at_login: bool,
    pub minimize_after_copy: bool,
    pub list_width: f32,
    pub window_x: Option<f32>,
    pub window_y: Option<f32>,
    pub window_w: Option<f32>,
    pub window_h: Option<f32>,
    pub window_maximized: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            animations: true,
            clipboard_seconds: 15,
            auto_prompt_hello: cfg!(all(windows, not(test))),
            // The protective choice is the default. A profile that saved a
            // different value keeps it, because every key is written on save.
            prevent_screenshots: true,
            browser_integration: cfg!(any(windows, unix)),
            browser_biometric_gate: true,
            sort: Sort::default(),
            website_icons: false,
            item_icons: Default::default(),
            keep_in_tray: cfg!(windows),
            quick_access_hotkey: false,
            start_hidden: true,
            start_at_login: false,
            minimize_after_copy: false,
            list_width: crate::ui::tokens::size::LIST_DEFAULT,
            window_x: None,
            window_y: None,
            window_w: None,
            window_h: None,
            window_maximized: false,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        let mut settings = match profile_directory()
            .and_then(|root| fs::read_to_string(root.join("appearance.conf")))
        {
            Ok(text) => Self::parse(&text),
            Err(_) => Self::default(),
        };
        settings.start_at_login = crate::startup::is_enabled();
        settings
    }

    fn parse(text: &str) -> Self {
        let mut settings = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "theme" => settings.theme = Theme::parse(value),
                "animations" => settings.animations = value != "false",
                "sort" => settings.sort = Sort::parse(value),
                "auto_prompt_hello" => settings.auto_prompt_hello = value == "true",
                "prevent_screenshots" => settings.prevent_screenshots = value != "false",
                "browser_integration" => settings.browser_integration = value == "true",
                "browser_biometric_gate" => settings.browser_biometric_gate = value != "false",
                "item_icon" => settings.item_icons.parse_entry(value),
                "website_icons" => settings.website_icons = value == "true",
                "keep_in_tray" => settings.keep_in_tray = value != "false",
                "quick_access_hotkey" => settings.quick_access_hotkey = value == "true",
                "start_hidden" => settings.start_hidden = value != "false",
                "minimize_after_copy" => settings.minimize_after_copy = value == "true",
                "window_maximized" => settings.window_maximized = value == "true",
                "window_x" => {
                    if let Ok(v) = value.parse::<f32>()
                        && v.is_finite()
                        && (-16_000.0..=16_000.0).contains(&v)
                    {
                        settings.window_x = Some(v);
                    }
                }
                "window_y" => {
                    if let Ok(v) = value.parse::<f32>()
                        && v.is_finite()
                        && (-16_000.0..=16_000.0).contains(&v)
                    {
                        settings.window_y = Some(v);
                    }
                }
                "window_w" => {
                    if let Ok(v) = value.parse::<f32>()
                        && v.is_finite()
                    {
                        settings.window_w = Some(v.clamp(420., 3840.));
                    }
                }
                "window_h" => {
                    if let Ok(v) = value.parse::<f32>()
                        && v.is_finite()
                    {
                        settings.window_h = Some(v.clamp(410., 2160.));
                    }
                }
                "clipboard_seconds" => {
                    if let Ok(seconds @ (10 | 15 | 30 | 60 | 120)) = value.parse() {
                        settings.clipboard_seconds = seconds;
                    }
                }
                "list_width" => {
                    if let Ok(width) = value.parse::<f32>()
                        && width.is_finite()
                    {
                        settings.list_width = width.clamp(
                            crate::ui::tokens::size::LIST_MIN,
                            crate::ui::tokens::size::LIST_MAX,
                        );
                    }
                }
                _ => {}
            }
        }
        settings
    }

    pub fn save_silent(&self) {
        let _ = self.save();
    }

    pub fn capture_window_bounds(&mut self, window: &Window) {
        let maximized = window.is_maximized();
        self.window_maximized = maximized;
        if !maximized {
            let bounds = window.bounds();
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            let x = f32::from(bounds.origin.x);
            let y = f32::from(bounds.origin.y);
            if w >= 420.
                && h >= 410.
                && x.is_finite()
                && y.is_finite()
                && x > -10_000.
                && y > -10_000.
            {
                self.window_x = Some(x);
                self.window_y = Some(y);
                self.window_w = Some(w.clamp(420., 3840.));
                self.window_h = Some(h.clamp(410., 2160.));
            }
        }
    }

    /// Compute startup `WindowBounds`, restoring saved geometry only if it remains
    /// clearly visible on at least one currently connected display.
    pub fn initial_window_bounds(&self, cx: &gpui::App) -> gpui::WindowBounds {
        let default_size = gpui::size(
            px(crate::ui::tokens::size::WINDOW_DEFAULT_W),
            px(crate::ui::tokens::size::WINDOW_DEFAULT_H),
        );
        let desired_size = match (self.window_w, self.window_h) {
            (Some(w), Some(h)) => gpui::size(px(w.clamp(420., 3840.)), px(h.clamp(410., 2160.))),
            _ => default_size,
        };
        let bounds = match (self.window_x, self.window_y) {
            (Some(x), Some(y)) => {
                let candidate = gpui::Bounds::new(gpui::point(px(x), px(y)), desired_size);
                let visible_on_any_display = cx.displays().iter().any(|display| {
                    let db = display.bounds();
                    let ix1 = f32::from(candidate.left()).max(f32::from(db.left()));
                    let iy1 = f32::from(candidate.top()).max(f32::from(db.top()));
                    let ix2 = f32::from(candidate.right()).min(f32::from(db.right()));
                    let iy2 = f32::from(candidate.bottom()).min(f32::from(db.bottom()));
                    (ix2 - ix1) >= 120. && (iy2 - iy1) >= 80.
                });
                if visible_on_any_display {
                    candidate
                } else {
                    gpui::Bounds::centered(None, desired_size, cx)
                }
            }
            _ => gpui::Bounds::centered(None, desired_size, cx),
        };
        if self.window_maximized {
            gpui::WindowBounds::Maximized(bounds)
        } else {
            gpui::WindowBounds::Windowed(bounds)
        }
    }

    fn save(&self) -> io::Result<()> {
        let root = profile_directory()?;
        fs::create_dir_all(&root)?;
        let path = root.join("appearance.conf");
        // Only non-sensitive application preferences are stored here.
        fs::write(path, self.serialized())
    }

    fn serialized(&self) -> String {
        let mut out = format!(
            "theme={}\nanimations={}\nclipboard_seconds={}\nauto_prompt_hello={}\nprevent_screenshots={}\nbrowser_integration={}\nbrowser_biometric_gate={}\nsort={}\nwebsite_icons={}\nkeep_in_tray={}\nquick_access_hotkey={}\nstart_hidden={}\nminimize_after_copy={}\nlist_width={:.0}\nwindow_maximized={}\n",
            self.theme.key(),
            self.animations,
            self.clipboard_seconds,
            self.auto_prompt_hello,
            self.prevent_screenshots,
            self.browser_integration,
            self.browser_biometric_gate,
            self.sort.key(),
            self.website_icons,
            self.keep_in_tray,
            self.quick_access_hotkey,
            self.start_hidden,
            self.minimize_after_copy,
            self.list_width,
            self.window_maximized,
        );
        if let Some(x) = self.window_x {
            out.push_str(&format!("window_x={x:.0}\n"));
        }
        if let Some(y) = self.window_y {
            out.push_str(&format!("window_y={y:.0}\n"));
        }
        if let Some(w) = self.window_w {
            out.push_str(&format!("window_w={w:.0}\n"));
        }
        if let Some(h) = self.window_h {
            out.push_str(&format!("window_h={h:.0}\n"));
        }
        self.item_icons.write_to(&mut out);
        out
    }
}

impl VaultPreview {
    pub(crate) fn save_settings(&mut self, cx: &mut Context<Self>) {
        self.client.notice = if self.settings.save().is_ok() {
            "设置已保存。".into()
        } else {
            "本次设置已生效，但无法保存到本机。".into()
        };
        cx.refresh_windows();
    }

    pub(crate) fn connect_tray(&mut self, window: &Window, cx: &mut Context<Self>) -> bool {
        let weak = cx.weak_entity();
        let app = cx.to_async();
        let executor = app.foreground_executor().clone();
        self.tray = crate::tray::Tray::for_window(window, move |action| {
            let weak = weak.clone();
            let app = app.clone();
            executor
                .spawn(async move {
                    let _ = app.update(|cx| {
                        let _ = weak.update(cx, |this, cx| this.handle_tray_action(action, cx));
                    });
                })
                .detach();
        });
        if let Some(tray) = &self.tray {
            if self.settings.quick_access_hotkey && !tray.set_quick_hotkey(true) {
                self.report_hotkey_issue(cx);
            }
            true
        } else {
            false
        }
    }

    fn report_hotkey_issue(&mut self, cx: &mut Context<Self>) {
        let message = "无法注册 Ctrl+Alt+K，请检查快捷键占用情况。仍可从托盘打开快速访问。";
        self.client.notice = message.into();
        self.ui.toast.show(
            crate::ui::toast::ToastKind::Error,
            message,
            std::time::Instant::now(),
            self.animate,
        );
        cx.notify();
    }

    fn toggle_keep_in_tray(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.settings.keep_in_tray {
            self.tray.take();
            self.settings.keep_in_tray = false;
            self.settings.quick_access_hotkey = false;
        } else if self.connect_tray(window, cx) {
            self.settings.keep_in_tray = true;
        } else {
            self.client.notice = "无法创建系统托盘图标，设置未更改。".into();
            cx.notify();
            return;
        }
        self.save_settings(cx);
    }

    fn toggle_quick_hotkey(&mut self, cx: &mut Context<Self>) {
        let Some(tray) = self.tray.as_ref().filter(|tray| tray.is_registered()) else {
            self.ui.toast.show(
                crate::ui::toast::ToastKind::Info,
                "请先启用系统托盘",
                std::time::Instant::now(),
                self.animate,
            );
            cx.notify();
            return;
        };
        let enabled = !tray.quick_hotkey_enabled();
        if !tray.set_quick_hotkey(enabled) {
            self.report_hotkey_issue(cx);
            return;
        }
        self.settings.quick_access_hotkey = enabled;
        self.ui
            .animate_toggle("quick-access-hotkey", enabled, self.animate);
        self.save_settings(cx);
    }

    fn toggle_start_hidden(&mut self, cx: &mut Context<Self>) {
        let enabled = !self.settings.start_hidden;
        if enabled
            && (!self.settings.keep_in_tray
                || !self
                    .tray
                    .as_ref()
                    .is_some_and(crate::tray::Tray::is_registered))
        {
            self.client.notice = "请先启用并确认系统托盘可用，再开启启动时隐藏。".into();
            cx.notify();
            return;
        }
        self.settings.start_hidden = enabled;
        self.save_settings(cx);
    }

    fn toggle_start_at_login(&mut self, cx: &mut Context<Self>) {
        let enabled = !self.settings.start_at_login;
        match crate::startup::set_enabled(enabled) {
            Ok(()) => {
                self.settings.start_at_login = enabled;
                self.save_settings(cx);
            }
            Err(error) => {
                self.set_notice(crate::client::Notice::error(error));
                cx.notify();
            }
        }
    }

    fn toggle_website_icons(&mut self, cx: &mut Context<Self>) {
        self.settings.website_icons = !self.settings.website_icons;
        if !self.settings.website_icons {
            self.favicon_cache.clear();
        }
        self.save_settings(cx);
    }

    pub fn render_settings(
        &self,
        pane_width: f32,
        now: std::time::Instant,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        use crate::theme::hex;
        use crate::ui::{
            SettingsTab,
            components::{
                BtnVariant, btn, card_group, glyph_icon, info_bar, pill_chip, segmented_track,
                toggle_switch_animated,
            },
            toast::ToastKind,
            tokens::{font, glyph, radius, space},
        };

        let pal = theme::palette();
        let active_tab = self.ui.settings_tab;
        let security = active_tab == SettingsTab::Security;
        let tab_pos = self.ui.segmented_position(
            &gpui::ElementId::Name("settings-tabs".into()),
            active_tab.index(),
            now,
            self.animate,
        );
        let timeout = self.timeouts.policy(self.client.active());
        let caps = self.timeouts.capabilities();
        let timeout_enabled = self.client.ready()
            && self.client.state() == bytewarden_core::desktop::Session::Unlocked;

        let setting_row =
            |title: &'static str, subtitle: &'static str, control: gpui::AnyElement, last: bool| {
                div()
                    .px(px(space::L))
                    .py(px(12.))
                    .when(!last, |el| {
                        el.border_b_1().border_color(hex(pal.border_subtle))
                    })
                    .flex()
                    .when(security, |row| row.flex_wrap())
                    .items_center()
                    .justify_between()
                    .gap(px(space::M))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            // Let an action group move below the text before it
                            // squeezes a Chinese description into a few glyphs.
                            .when(security, |text| text.flex_basis(px(232.)))
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(font::BODY))
                                    .line_height(px(20.))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(hex(pal.text))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .line_height(px(18.))
                                    .text_color(hex(pal.text_secondary))
                                    .debug_selector(|| format!("settings-description-{title}"))
                                    .child(subtitle),
                            ),
                    )
                    .child(control)
            };

        let tabs = SettingsTab::ALL
            .into_iter()
            .filter(|(tab, _, _)| cfg!(any(windows, unix)) || *tab != SettingsTab::Windows);
        let tab_count = tabs.clone().count();
        let inset = if pane_width < 560. {
            space::S
        } else {
            space::XL
        };
        // Give wrapped labels and percentage-sized controls the same definite
        // width during measurement and paint, including at the wide layout cap.
        let content_width = (pane_width - 2. * (space::M + inset)).clamp(0., 760.);
        let tab_width = (content_width - 8.) / tab_count as f32;
        let tab_bar = segmented_track(tab_count, tab_pos).children(tabs.enumerate().map(
            |(i, (tab, label, code))| {
                let selected = active_tab == tab;
                let label = if tab_width < 84. {
                    match tab {
                        SettingsTab::Appearance => "外观",
                        SettingsTab::Security => "安全",
                        SettingsTab::Windows => "启动",
                        SettingsTab::Data => "导入导出",
                        SettingsTab::About => "关于",
                    }
                } else {
                    label
                };
                div()
                    .id(("settings-tab", i))
                    .relative()
                    .cursor_pointer()
                    .flex_1()
                    .min_w_0()
                    .h(px(32.))
                    .px(px(4.))
                    .rounded(px(radius::CONTROL))
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .text_size(px(13.))
                    .font_weight(if selected {
                        gpui::FontWeight::SEMIBOLD
                    } else {
                        gpui::FontWeight::NORMAL
                    })
                    .text_color(hex(if selected {
                        pal.accent_text
                    } else {
                        pal.text_secondary
                    }))
                    .when(!selected, |el| {
                        el.hover(move |s| s.text_color(hex(pal.text)))
                    })
                    .when(tab_width >= 108., |el| el.child(glyph_icon(code, 13.)))
                    .child(div().truncate().child(label))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.ui.settings_tab != tab {
                            if this.ui.settings_tab == SettingsTab::Data {
                                this.backup.clear(cx);
                            }
                            let prev = this.ui.settings_tab.index();
                            this.ui.settings_tab = tab;
                            this.ui.animate_segmented(
                                gpui::ElementId::Name("settings-tabs".into()),
                                prev,
                                tab.index(),
                                this.animate,
                            );
                            this.ui.trigger_page_motion(this.animate);
                            cx.notify();
                        }
                    }))
            },
        ));

        let tab_body = match active_tab {
            SettingsTab::Appearance => div()
                .flex()
                .flex_col()
                .gap(px(space::M))
                .child(
                    card_group("主题配色", Some(glyph::PALETTE)).child(
                        div()
                            .p(px(space::L))
                            .flex()
                            .flex_wrap()
                            .gap(px(10.))
                            .children(Theme::CHOICES.into_iter().enumerate().map(
                                |(i, (choice, label))| {
                                    let selected = self.settings.theme == choice;
                                    let preview_bg = match choice {
                                        Theme::Light => 0xf3f3f3,
                                        Theme::Dark => 0x202020,
                                        Theme::System => pal.shell,
                                    };
                                    let preview_card = match choice {
                                        Theme::Light => 0xffffff,
                                        Theme::Dark => 0x2d2d2d,
                                        Theme::System => pal.card,
                                    };
                                    div()
                                        .id(("theme", i))
                                        .cursor_pointer()
                                        .w(px(156.))
                                        .p(px(10.))
                                        .rounded(px(radius::CARD))
                                        .bg(if selected {
                                            pal.tint(pal.accent_fill)
                                        } else {
                                            hex(pal.layer).into()
                                        })
                                        .border_1()
                                        .border_color(if selected {
                                            hex(pal.accent_fill).into()
                                        } else {
                                            gpui::Hsla::from(hex(pal.border))
                                        })
                                        .flex()
                                        .flex_col()
                                        .gap(px(8.))
                                        .hover(move |s| s.border_color(hex(pal.accent_fill)))
                                        .child(
                                            div()
                                                .h(px(46.))
                                                .w_full()
                                                .rounded(px(6.))
                                                .bg(hex(preview_bg))
                                                .border_1()
                                                .border_color(hex(pal.border))
                                                .p(px(6.))
                                                .flex()
                                                .gap(px(5.))
                                                .child(
                                                    div()
                                                        .w(px(20.))
                                                        .h_full()
                                                        .rounded(px(3.))
                                                        .bg(hex(preview_card)),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .h_full()
                                                        .rounded(px(3.))
                                                        .bg(hex(preview_card))
                                                        .p(px(5.))
                                                        .flex()
                                                        .flex_col()
                                                        .gap(px(4.))
                                                        .child(
                                                            div()
                                                                .h(px(5.))
                                                                .w(px(36.))
                                                                .rounded(px(2.))
                                                                .bg(hex(pal.accent_fill)),
                                                        )
                                                        .child(
                                                            div()
                                                                .h(px(4.))
                                                                .w_full()
                                                                .rounded(px(2.))
                                                                .bg(hex(pal.border)),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .text_size(px(13.))
                                                        .font_weight(if selected {
                                                            gpui::FontWeight::SEMIBOLD
                                                        } else {
                                                            gpui::FontWeight::NORMAL
                                                        })
                                                        .text_color(hex(pal.text))
                                                        .child(label),
                                                )
                                                .when(selected, |el| {
                                                    el.child(
                                                        div()
                                                            .text_color(hex(pal.accent_text))
                                                            .child(glyph_icon(glyph::CHECK, 12.)),
                                                    )
                                                }),
                                        )
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.settings.theme = choice;
                                            theme::apply(choice, window);
                                            this.save_settings(cx);
                                        }))
                                },
                            )),
                    ),
                )
                .child(
                    card_group("界面动效与图标", Some(glyph::SPARKLE))
                        .child(setting_row(
                            "界面动画",
                            "切换页面和打开弹窗时使用过渡动画，遵循系统动画设置。",
                            toggle_switch_animated(
                                "animation-effects",
                                self.settings.animations,
                                self.ui.toggle_progress(
                                    &gpui::ElementId::Name("animation-effects".into()),
                                    self.settings.animations,
                                    now,
                                    self.animate,
                                ),
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings.animations = !this.settings.animations;
                                this.animate = this.settings.animations
                                    && crate::motion::effects_enabled();
                                this.ui.animate_toggle(
                                    "animation-effects",
                                    this.settings.animations,
                                    this.animate,
                                );
                                this.save_settings(cx);
                            }))
                            .into_any_element(),
                            false,
                        ))
                        .child(setting_row(
                            "联网获取网站图标",
                            "只向图标服务发送主机名。关闭后使用本机图标或首字，点登录条目的图标可自行选择。",
                            toggle_switch_animated(
                                "website-icons",
                                self.settings.website_icons,
                                self.ui.toggle_progress(
                                    &gpui::ElementId::Name("website-icons".into()),
                                    self.settings.website_icons,
                                    now,
                                    self.animate,
                                ),
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_website_icons(cx);
                                this.ui.animate_toggle(
                                    "website-icons",
                                    this.settings.website_icons,
                                    this.animate,
                                );
                            }))
                            .into_any_element(),
                            true,
                        )),
                )
                .into_any_element(),
            SettingsTab::Security => div()
                .when(cfg!(windows), |el| el.font_family(crate::ui::tokens::family::CJK))
                .flex()
                .flex_col()
                .gap(px(space::M))
                .when(cfg!(windows), |view| {
                    let enabled = self.client.active().is_some_and(|account| account.hello_enabled);
                    let can_change = timeout_enabled
                        && (enabled || self.client.overview.is_some() && !self.client.write_guard);
                    let (pk_badge, pk_desc) = self.passkeys.state_label();
                    view.child(
                        card_group("Windows Hello", Some(glyph::LOCK))
                            .debug_selector(|| "settings-hello-card".into())
                            .child(setting_row(
                                "本机解锁",
                                if enabled {
                                    "当前账户已启用 Windows Hello，可在锁定后解锁本机保险库。"
                                } else {
                                    "联网同步后可启用。设置时需要主密码和 Windows Hello 验证。"
                                },
                                btn("settings-hello", BtnVariant::Secondary)
                                    .child(if enabled { "关闭" } else { "启用" })
                                    .when(!can_change, |button| button.opacity(0.45))
                                    .when(can_change, |button| button.on_click(
                                        cx.listener(|this, _, window, cx| this.change_hello(window, cx)),
                                    ))
                                    .into_any_element(),
                                false,
                            ))
                            .child(setting_row(
                                "自动提示 Windows Hello",
                                "打开已启用 Windows Hello 的账户解锁页时自动请求验证。",
                                toggle_switch_animated(
                                    "auto-prompt-hello",
                                    self.settings.auto_prompt_hello,
                                    self.ui.toggle_progress(
                                        &gpui::ElementId::Name("auto-prompt-hello".into()),
                                        self.settings.auto_prompt_hello,
                                        now,
                                        self.animate,
                                    ),
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let next = !this.settings.auto_prompt_hello;
                                    this.settings.auto_prompt_hello = next;
                                    this.ui.animate_toggle(
                                        gpui::ElementId::Name("auto-prompt-hello".into()),
                                        this.settings.auto_prompt_hello,
                                        this.animate,
                                    );
                                    this.save_settings(cx);
                                    if next
                                        && can_change
                                        && !this
                                            .client
                                            .active()
                                            .is_some_and(|account| account.hello_enabled)
                                    {
                                        this.change_hello(window, cx);
                                    }
                                }))
                                .into_any_element(),
                                true,
                            )),
                    )
                    .child(
                        card_group("Windows 通行密钥提供程序", Some(glyph::PASSKEY))
                            .child(setting_row(
                                "系统原生通行密钥联动",
                                pk_desc,
                                div()
                                    .flex()
                                    .flex_shrink_0()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(crate::ui::components::badge(
                                        pk_badge,
                                        if self.passkeys.provider_state == "enabled" {
                                            pal.success
                                        } else if self.passkeys.provider_state == "disabled" {
                                            pal.warning
                                        } else {
                                            pal.text_muted
                                        },
                                    ))
                                    .child(
                                        btn("passkey-register", BtnVariant::Secondary)
                                            .h(px(30.))
                                            .px(px(10.))
                                            .text_size(px(font::CAPTION))
                                            .when(self.passkeys.registering, |b| b.opacity(0.45))
                                            .child(if self.passkeys.registering {
                                                "注册中…"
                                            } else {
                                                "注册到 Windows"
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.register_windows_passkey_provider(cx);
                                            })),
                                    )
                                    .child(
                                        btn("passkey-open-win-settings", BtnVariant::Subtle)
                                            .h(px(30.))
                                            .px(px(10.))
                                            .text_size(px(font::CAPTION))
                                            .child("系统设置")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                cx.open_url("ms-settings:savedpasskeys");
                                                this.refresh_windows_passkey_state(cx);
                                            })),
                                    )
                                    .into_any_element(),
                                false,
                            ))
                            .child(setting_row(
                                "同步通行密钥元数据",
                                "将通行密钥索引同步到 Windows 选择器。",
                                btn("passkey-sync-meta", BtnVariant::Secondary)
                                    .h(px(30.))
                                    .px(px(10.))
                                    .text_size(px(font::CAPTION))
                                    .when(!timeout_enabled || self.passkeys.syncing_metadata, |b| {
                                        b.opacity(0.45)
                                    })
                                    .child(if self.passkeys.syncing_metadata {
                                        "同步中…"
                                    } else {
                                        "立即同步"
                                    })
                                    .when(timeout_enabled && !self.passkeys.syncing_metadata, |b| {
                                        b.on_click(cx.listener(|this, _, _, cx| {
                                            this.sync_windows_passkey_metadata(false, cx);
                                        }))
                                    })
                                    .into_any_element(),
                                true,
                            )),
                    )
                })
                .when(cfg!(any(windows, unix)), |view| {
                    view.child(
                        card_group("浏览器扩展", Some(glyph::GLOBE))
                            .child(setting_row(
                                "连接浏览器扩展",
                                "将保险库的锁定状态同步到浏览器扩展。",
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(crate::ui::components::badge(
                                        if !self.settings.browser_integration {
                                            "已关闭"
                                        } else if self.browser_bridge.connected_clients > 0 {
                                            "浏览器已连接"
                                        } else if self.browser_bridge.host_registered {
                                            "已就绪"
                                        } else {
                                            "待注册"
                                        },
                                        if !self.settings.browser_integration {
                                            pal.text_muted
                                        } else if self.browser_bridge.connected_clients > 0 {
                                            pal.success
                                        } else if self.browser_bridge.host_registered {
                                            pal.accent_text
                                        } else {
                                            pal.warning
                                        },
                                    ))
                                    .child(
                                        toggle_switch_animated(
                                            "browser-integration",
                                            self.settings.browser_integration,
                                            self.ui.toggle_progress(
                                                &gpui::ElementId::Name(
                                                    "browser-integration".into(),
                                                ),
                                                self.settings.browser_integration,
                                                now,
                                                self.animate,
                                            ),
                                        )
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.settings.browser_integration =
                                                !this.settings.browser_integration;
                                            this.ui.animate_toggle(
                                                gpui::ElementId::Name("browser-integration".into()),
                                                this.settings.browser_integration,
                                                this.animate,
                                            );
                                            this.sync_browser_bridge_service(window, cx);
                                            this.save_settings(cx);
                                        })),
                                    )
                                    .into_any_element(),
                                false,
                            ))
                            .when_some(self.rejected_bridge_peers(), |group, (count, reason)| {
                                group.child(setting_row(
                                    "已拒绝未经认证的桥接连接",
                                    "只接受本程序的原生通信宿主、且由受支持浏览器发起的连接。",
                                    div()
                                        .flex()
                                        .flex_col()
                                        .items_end()
                                        .gap(px(2.))
                                        .child(crate::ui::components::badge(
                                            format!("已拒绝 {count} 个"),
                                            pal.warning,
                                        ))
                                        .child(
                                            div()
                                                .text_size(px(font::CAPTION))
                                                .text_color(hex(pal.text_secondary))
                                                .child(reason),
                                        )
                                        .into_any_element(),
                                    false,
                                ))
                            })
                            .child(setting_row(
                                "填充前要求生物识别或手动授权",
                                "浏览器自动填充或复制密码前，需通过生物识别或在桌面端确认。",
                                toggle_switch_animated(
                                    "browser-biometric-gate",
                                    self.settings.browser_biometric_gate,
                                    self.ui.toggle_progress(
                                        &gpui::ElementId::Name("browser-biometric-gate".into()),
                                        self.settings.browser_biometric_gate,
                                        now,
                                        self.animate,
                                    ),
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.browser_biometric_gate =
                                        !this.settings.browser_biometric_gate;
                                    this.ui.animate_toggle(
                                        gpui::ElementId::Name("browser-biometric-gate".into()),
                                        this.settings.browser_biometric_gate,
                                        this.animate,
                                    );
                                    this.broadcast_browser_state();
                                    this.save_settings(cx);
                                }))
                                .into_any_element(),
                                false,
                            ))
                            .child(setting_row(
                                "注册浏览器",
                                "为 Firefox、Chrome、Edge、Chromium 和 Brave 配置本机通信并生成扩展包。",
                                div()
                                    .flex()
                                    .flex_shrink_0()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(
                                        btn("browser-register-firefox", BtnVariant::Secondary)
                                            .h(px(30.))
                                            .px(px(10.))
                                            .text_size(px(font::CAPTION))
                                            .child(if self.browser_bridge.host_registered {
                                                "重新注册全部浏览器"
                                            } else {
                                                "一键注册全部浏览器"
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                match crate::browser_bridge::register_firefox_native_host() {
                                                    Ok(_) => {
                                                        this.browser_bridge.host_registered = true;
                                                        this.ui.toast.show(
                                                            ToastKind::Success,
                                                            "已注册 Firefox / Chrome / Edge / Brave 原生通信清单",
                                                            std::time::Instant::now(),
                                                            this.animate,
                                                        );
                                                    }
                                                    Err(err) => {
                                                        this.ui.toast.show(
                                                            ToastKind::Error,
                                                            err,
                                                            std::time::Instant::now(),
                                                            this.animate,
                                                        );
                                                    }
                                                }
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        btn("browser-open-ext-dir", BtnVariant::Subtle)
                                            .h(px(30.))
                                            .px(px(10.))
                                            .text_size(px(font::CAPTION))
                                            .child("扩展目录")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                match crate::browser_bridge::open_staged_extension_directory() {
                                                    Ok(()) => {
                                                        this.ui.toast.show(
                                                            ToastKind::Info,
                                                            "已打开本地 Chromium 扩展目录，加载已解压的扩展程序时选择它",
                                                            std::time::Instant::now(),
                                                            this.animate,
                                                        );
                                                    }
                                                    Err(err) => {
                                                        this.ui.toast.show(
                                                            ToastKind::Error,
                                                            err,
                                                            std::time::Instant::now(),
                                                            this.animate,
                                                        );
                                                    }
                                                }
                                                cx.notify();
                                            })),
                                    )
                                    .into_any_element(),
                                true,
                            )),
                    )
                })
                .when(cfg!(windows), |view| {
                    view.child(
                        card_group("屏幕隐私保护", Some(glyph::SHIELD)).child(setting_row(
                            "防止截图与录屏捕获",
                            "开启后调用 Windows 原生保护，截图工具、录屏与远程屏幕共享将无法捕获本窗口内容。",
                            toggle_switch_animated(
                                "prevent-screenshots",
                                self.settings.prevent_screenshots,
                                self.ui.toggle_progress(
                                    &gpui::ElementId::Name("prevent-screenshots".into()),
                                    self.settings.prevent_screenshots,
                                    now,
                                    self.animate,
                                ),
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.settings.prevent_screenshots =
                                    !this.settings.prevent_screenshots;
                                crate::tray::apply_screen_capture_protection(
                                    window,
                                    this.settings.prevent_screenshots,
                                );
                                this.ui.animate_toggle(
                                    gpui::ElementId::Name("prevent-screenshots".into()),
                                    this.settings.prevent_screenshots,
                                    this.animate,
                                );
                                this.save_settings(cx);
                            }))
                            .into_any_element(),
                            true,
                        )),
                    )
                })
                .child({
                    let pin_enabled = self
                        .client
                        .active()
                        .is_some_and(|account| account.pin_enabled);
                    let can_change_pin = timeout_enabled
                        && (pin_enabled
                            || self.client.overview.is_some() && !self.client.write_guard);
                    card_group("PIN 码快速解锁", Some(glyph::KEYBOARD)).child(setting_row(
                        "本地短 PIN 码解锁",
                        if pin_enabled {
                            "当前账户已启用本地 PIN 码解锁（连续输错 5 次将自动撤销并退回主密码）。"
                        } else {
                            "适用于无指纹/人脸硬件的台式机。使用 Argon2 派生密钥封装，支持桌面端与浏览器弹窗快速解锁。"
                        },
                        btn("settings-pin", BtnVariant::Secondary)
                            .child(if pin_enabled { "关闭" } else { "设置 PIN" })
                            .when(!can_change_pin, |button| button.opacity(0.45))
                            .when(can_change_pin, |button| {
                                button.on_click(cx.listener(|this, _, window, cx| {
                                    this.change_pin(window, cx)
                                }))
                            })
                            .into_any_element(),
                        true,
                    ))
                })
                .when(timeout_enabled && self.client.overview.is_some(), |view| {
                    let active_id = self.client.active().map(|a| a.id.clone()).unwrap_or_default();
                    let current_fp = self
                        .ui
                        .account_fingerprint
                        .as_ref()
                        .filter(|(id, _)| id == &active_id)
                        .map(|(_, phrase)| phrase.as_str().to_owned());
                    let has_fp = current_fp.is_some();
                    view.child(
                        card_group("账户安全指纹短语", Some(glyph::SHIELD)).child(
                            div()
                                .p(px(space::L))
                                .flex()
                                .flex_col()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(space::M))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(px(2.))
                                                .child(
                                                    div()
                                                        .text_size(px(font::BODY))
                                                        .font_weight(gpui::FontWeight::MEDIUM)
                                                        .text_color(hex(pal.text))
                                                        .child("五词公钥验证短语"),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(font::CAPTION))
                                                        .text_color(hex(pal.text_secondary))
                                                        .child("用于核对账户非对称加密公钥指纹（如加入组织或跨设备核验）。"),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(6.))
                                                .when_some(current_fp.clone(), |bar, fp| {
                                                    bar.child(
                                                        btn("copy-fingerprint", BtnVariant::Tinted)
                                                            .h(px(30.))
                                                            .px(px(10.))
                                                            .text_size(px(font::CAPTION))
                                                            .child(glyph_icon(glyph::COPY, 12.))
                                                            .child("复制指纹")
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.copy_protected_labeled(
                                                                        zeroize::Zeroizing::new(
                                                                            fp.clone(),
                                                                        ),
                                                                        "account-fingerprint",
                                                                        "账户指纹短语",
                                                                        cx,
                                                                    );
                                                                },
                                                            )),
                                                    )
                                                })
                                                .child(
                                                    btn("toggle-fingerprint", BtnVariant::Secondary)
                                                        .h(px(30.))
                                                        .px(px(10.))
                                                        .text_size(px(font::CAPTION))
                                                        .child(if has_fp { "隐藏" } else { "查看指纹" })
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                if has_fp {
                                                                    this.ui.account_fingerprint =
                                                                        None;
                                                                    cx.notify();
                                                                    return;
                                                                }
                                                                let Some(acc_id) = this
                                                                    .client
                                                                    .active()
                                                                    .map(|a| a.id.clone())
                                                                else {
                                                                    return;
                                                                };
                                                                match bytewarden_core::desktop::account_fingerprint() {
                                                                    Ok(phrase) => {
                                                                        this.ui
                                                                            .account_fingerprint =
                                                                            Some((acc_id, phrase));
                                                                    }
                                                                    Err(e) => {
                                                                        this.set_error_notice(&e);
                                                                    }
                                                                }
                                                                cx.notify();
                                                            },
                                                        )),
                                                ),
                                        ),
                                )
                                .when_some(current_fp, |card, fp| {
                                    card.child(
                                        div()
                                            .p(px(10.))
                                            .rounded(px(radius::CONTROL))
                                            .bg(hex(pal.layer))
                                            .border_1()
                                            .border_color(hex(pal.border_subtle))
                                            .font_family(crate::ui::tokens::family::MONO)
                                            .text_size(px(13.5))
                                            .text_color(hex(pal.accent_text))
                                            .child(
                                                self.client
                                                    .rendered_secrets
                                                    .text(&zeroize::Zeroizing::new(fp), false),
                                            ),
                                    )
                                }),
                        ),
                    )
                })
                .child(
                    card_group("保险库超时策略", Some(glyph::LOCK)).child(
                        div()
                            .p(px(space::L))
                            .flex()
                            .flex_col()
                            .gap(px(space::M))
                            .child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_secondary))
                                    .child("自动模式在锁屏、会话断开、休眠或保险库闲置达到指定分钟时触发。键盘、点击和滚动可延长当前账户的使用时间，移动鼠标不会。系统空闲按系统最近输入计算。退出登录会同时撤销本机缓存。"),
                            )
                            .when(cfg!(windows), |el| {
                                el.child(info_bar(ToastKind::Info, if caps.hotkey {
                                    "全局紧急锁定已启用。按 Ctrl + Alt + Shift + L 锁定全部账户。"
                                } else {
                                    "全局紧急锁定快捷键注册失败。请在桌面端手动锁定。"
                                }))
                            })
                            .when(!timeout_enabled, |el| {
                                el.child(info_bar(
                                    ToastKind::Info,
                                    "登录并解锁后，可修改当前账户的超时设置。",
                                ))
                            })
                            .when(timeout_enabled, |el| {
                                el.child(
                                    div().flex().flex_wrap().gap(px(6.)).children(
                                        crate::timeout::Mode::CHOICES.into_iter().enumerate().map(
                                            |(i, (mode, label))| {
                                                let available = match mode {
                                                    crate::timeout::Mode::SystemLock => caps.lock,
                                                    crate::timeout::Mode::SystemSleep => caps.sleep,
                                                    crate::timeout::Mode::SystemIdle => caps.idle,
                                                    _ => true,
                                                };
                                                pill_chip(
                                                    ("vault-timeout-mode", i),
                                                    if available {
                                                        label.to_owned()
                                                    } else {
                                                        format!("{label}（不可用）")
                                                    },
                                                    None,
                                                    timeout.mode == mode,
                                                )
                                                .when(!available, |c| c.opacity(0.45))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !available {
                                                        return;
                                                    }
                                                    if mode == crate::timeout::Mode::Never
                                                        && timeout.mode != mode
                                                    {
                                                        this.timeouts.never_confirmation = true;
                                                        cx.notify();
                                                    } else {
                                                        this.save_timeout_policy(
                                                            crate::timeout::Policy {
                                                                mode,
                                                                ..timeout
                                                            },
                                                            cx,
                                                        );
                                                    }
                                                }))
                                            },
                                        ),
                                    ),
                                )
                                .when(
                                    matches!(
                                        timeout.mode,
                                        crate::timeout::Mode::Inactivity
                                            | crate::timeout::Mode::Automatic
                                    ),
                                    |el| {
                                    el.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .max_w(px(220.))
                                                    .debug_selector(|| "settings-timeout-minutes".into())
                                                    .children(self.timeouts.minutes_input.clone()),
                                            )
                                            .child(
                                                btn("save-timeout-minutes", BtnVariant::Primary)
                                                    .h(px(32.))
                                                    .child("保存分钟数")
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            let minutes = this
                                                                .timeouts
                                                                .minutes_input
                                                                .as_ref()
                                                                .and_then(|input| {
                                                                    let input = input.read(cx);
                                                                    input
                                                                        .committed()
                                                                        .then(|| {
                                                                            input
                                                                                .value()
                                                                                .trim()
                                                                                .parse::<u32>()
                                                                                .ok()
                                                                        })
                                                                        .flatten()
                                                                });
                                                            if let Some(minutes) =
                                                                minutes.filter(|minutes| {
                                                                    (1..=i32::MAX as u32)
                                                                        .contains(minutes)
                                                                })
                                                            {
                                                                this.save_timeout_policy(
                                                                    crate::timeout::Policy {
                                                                        minutes,
                                                                        ..timeout
                                                                    },
                                                                    cx,
                                                                );
                                                            } else {
                                                                this.client.notice =
                                                                    "请填写 1 至 2147483647 之间的整数分钟。"
                                                                        .into();
                                                                cx.notify();
                                                            }
                                                        },
                                                    )),
                                            ),
                                    )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .text_size(px(font::CAPTION))
                                                .text_color(hex(pal.text_secondary))
                                                .child("超时动作："),
                                        )
                                        .children(
                                            [
                                                (crate::timeout::Action::Lock, "锁定"),
                                                (crate::timeout::Action::LogOut, "退出登录"),
                                            ]
                                            .into_iter()
                                            .enumerate()
                                            .map(|(i, (action, label))| {
                                                pill_chip(
                                                    ("vault-timeout-action", i),
                                                    label,
                                                    None,
                                                    timeout.action == action,
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.save_timeout_policy(
                                                        crate::timeout::Policy {
                                                            action,
                                                            ..timeout
                                                        },
                                                        cx,
                                                    )
                                                }))
                                            }),
                                        ),
                                )
                                .when(self.timeouts.never_confirmation, |el| {
                                    el.child(
                                        info_bar(
                                            ToastKind::Warning,
                                            "保持保险库解锁？选择「从不」后，本次会话将保持解锁直到手动锁定或退出。",
                                        )
                                        .child(
                                            btn("confirm-timeout-never", BtnVariant::Danger)
                                                .h(px(26.))
                                                .px(px(10.))
                                                .text_size(px(font::CAPTION))
                                                .child("保持解锁")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.save_timeout_policy(
                                                        crate::timeout::Policy {
                                                            mode: crate::timeout::Mode::Never,
                                                            ..timeout
                                                        },
                                                        cx,
                                                    )
                                                })),
                                        )
                                        .child(
                                            btn("cancel-timeout-never", BtnVariant::Subtle)
                                                .h(px(26.))
                                                .px(px(8.))
                                                .text_size(px(font::CAPTION))
                                                .child("取消")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.timeouts.never_confirmation = false;
                                                    cx.notify();
                                                })),
                                        ),
                                    )
                                })
                            })
                            .when(timeout.effective_mode(caps) != timeout.mode, |el| {
                                el.child(info_bar(
                                    ToastKind::Warning,
                                    if timeout.effective_mode(caps)
                                        == crate::timeout::Mode::SystemSleep
                                    {
                                        "系统锁定监听不可用，当前按系统休眠触发。"
                                    } else {
                                        "系统事件监听不可用，当前按应用重启触发。"
                                    },
                                ))
                            }),
                    ),
                )
                .child(
                    card_group("自动清除剪贴板", Some(glyph::COPY)).child(
                        div()
                            .p(px(space::L))
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .child(
                                div().flex().flex_wrap().gap(px(6.)).children(
                                    [10, 15, 30, 60, 120].into_iter().enumerate().map(|(i, seconds)| {
                                        pill_chip(
                                            ("clipboard-delay", i),
                                            format!("{seconds} 秒"),
                                            None,
                                            self.settings.clipboard_seconds == seconds,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.set_clipboard_delay(seconds, cx);
                                            this.save_settings(cx);
                                        }))
                                    }),
                                ),
                            )
                            .child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_muted))
                                    .child("仅清除本应用仍拥有的内容。缩短时限从复制时算起，延长从下次复制生效。锁定、切换账户和退出时仍会尝试清除。"),
                            ),
                    ),
                )
                .into_any_element(),
            SettingsTab::Windows => card_group(
                if cfg!(windows) {
                    "启动与系统托盘"
                } else {
                    "系统与启动"
                },
                Some("\u{e7f4}"),
            )
            .when(cfg!(windows), |card| {
                let enabled = self
                    .tray
                    .as_ref()
                    .is_some_and(crate::tray::Tray::quick_hotkey_enabled);
                card.child(setting_row(
                    "关闭窗口时隐藏到系统托盘",
                    "点击关闭按钮时最小化到托盘图标，可在托盘右键彻底退出或锁定。",
                    toggle_switch_animated(
                        "keep-in-tray",
                        self.settings.keep_in_tray,
                        self.ui.toggle_progress(
                            &gpui::ElementId::Name("keep-in-tray".into()),
                            self.settings.keep_in_tray,
                            now,
                            self.animate,
                        ),
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_keep_in_tray(window, cx);
                        this.ui.animate_toggle(
                            "keep-in-tray",
                            this.settings.keep_in_tray,
                            this.animate,
                        );
                    }))
                    .into_any_element(),
                    false,
                ))
                .child(setting_row(
                    "全局快速访问 · Ctrl+Alt+K",
                    if self.settings.quick_access_hotkey && !enabled {
                        "快捷键尚未注册。检查占用情况后可在此重试。"
                    } else {
                        "需要启用托盘。搜索登录项并直接复制，复制后浮窗自动关闭。"
                    },
                    toggle_switch_animated(
                        "quick-access-hotkey",
                        enabled,
                        self.ui.toggle_progress(
                            &gpui::ElementId::Name("quick-access-hotkey".into()),
                            enabled,
                            now,
                            self.animate,
                        ),
                    )
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_quick_hotkey(cx)))
                    .into_any_element(),
                    false,
                ))
                .child(setting_row(
                    "启动时静默隐藏到托盘",
                    "需先启用系统托盘并确保托盘图标已成功注册。",
                    toggle_switch_animated(
                        "start-hidden",
                        self.settings.start_hidden,
                        self.ui.toggle_progress(
                            &gpui::ElementId::Name("start-hidden".into()),
                            self.settings.start_hidden,
                            now,
                            self.animate,
                        ),
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_start_hidden(cx);
                        this.ui.animate_toggle(
                            "start-hidden",
                            this.settings.start_hidden,
                            this.animate,
                        );
                    }))
                    .into_any_element(),
                    false,
                ))
            })
            .child(setting_row(
                "复制后最小化窗口",
                if cfg!(windows) {
                    "仅在安全剪贴板成功写入后最小化窗口；不会关闭、锁定或隐藏到系统托盘。"
                } else {
                    "仅在安全剪贴板成功写入后最小化窗口；不会关闭或锁定保险库。"
                },
                toggle_switch_animated(
                    "minimize-after-copy",
                    self.settings.minimize_after_copy,
                    self.ui.toggle_progress(
                        &gpui::ElementId::Name("minimize-after-copy".into()),
                        self.settings.minimize_after_copy,
                        now,
                        self.animate,
                    ),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.settings.minimize_after_copy = !this.settings.minimize_after_copy;
                    this.ui.animate_toggle(
                        "minimize-after-copy",
                        this.settings.minimize_after_copy,
                        this.animate,
                    );
                    this.save_settings(cx);
                }))
                .into_any_element(),
                false,
            ))
            .child(setting_row(
                "登录时自动启动",
                if cfg!(windows) {
                    "仅在开启时写入当前用户 Run 启动项。"
                } else {
                    "仅在开启时写入当前用户的 XDG 自动启动项。"
                },
                toggle_switch_animated(
                    "start-at-login",
                    self.settings.start_at_login,
                    self.ui.toggle_progress(
                        &gpui::ElementId::Name("start-at-login".into()),
                        self.settings.start_at_login,
                        now,
                        self.animate,
                    ),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_start_at_login(cx);
                    this.ui.animate_toggle(
                        "start-at-login",
                        this.settings.start_at_login,
                        this.animate,
                    );
                }))
                .into_any_element(),
                true,
            ))
            .into_any_element(),
            SettingsTab::Data => self.render_backup(now, cx).into_any_element(),
            SettingsTab::About => self.render_about(cx).into_any_element(),
        };

        div()
            .id("settings-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .py(px(space::XL))
            .px(px(inset))
            .child(
                div()
                    .w(px(content_width))
                    .max_w_full()
                    .mx_auto()
                    .flex()
                    .flex_col()
                    .gap(px(space::L))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .child(
                                div()
                                    .text_size(px(font::SUBTITLE))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(hex(pal.text))
                                    .child("设置"),
                            )
                            .child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_secondary))
                                    .child("自定义外观、灵动动效、安全策略与系统集成。"),
                            ),
                    )
                    .child(tab_bar)
                    .child(tab_body),
            )
    }

    pub fn render_about(&self, cx: &Context<Self>) -> impl IntoElement {
        use crate::theme::hex;
        use crate::ui::{
            brand::brand_logo,
            components::{BtnVariant, badge, btn, card_group, glyph_icon, surface_card},
            tokens::{font, glyph, space},
        };

        let pal = theme::palette();
        div()
            .id("about-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                div()
                    .max_w(px(680.))
                    .flex()
                    .flex_col()
                    .gap(px(space::M))
                    .child(
                        surface_card()
                            .p(px(space::XL))
                            .flex()
                            .items_center()
                            .gap(px(space::L))
                            .child(brand_logo(64.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .text_size(px(font::SUBTITLE))
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(hex(pal.text))
                                                    .child("Bytewarden"),
                                            )
                                            .child(badge(
                                                format!("v{}", env!("CARGO_PKG_VERSION")),
                                                pal.accent_text,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(font::CAPTION))
                                            .text_color(hex(pal.text_secondary))
                                            .child(format!(
                                                "GPUI 0.2.2 · Rust 原生桌面客户端 · {} / {}",
                                                std::env::consts::OS,
                                                std::env::consts::ARCH
                                            )),
                                    )
                                    .child(
                                        div().pt(px(4.)).child(
                                            btn("copy-version", BtnVariant::Secondary)
                                                .h(px(30.))
                                                .text_size(px(font::CAPTION))
                                                .child(glyph_icon(glyph::COPY, 12.))
                                                .child("复制版本信息")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.clear_clipboard(cx);
                                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                                        format!(
                                                            "Bytewarden {}\nGPUI 0.2.2 / Rust\n{} / {}",
                                                            env!("CARGO_PKG_VERSION"),
                                                            std::env::consts::OS,
                                                            std::env::consts::ARCH
                                                        ),
                                                    ));
                                                    this.ui.toast.show(
                                                        crate::ui::toast::ToastKind::Success,
                                                        "已复制版本信息",
                                                        std::time::Instant::now(),
                                                        this.animate,
                                                    );
                                                    cx.notify();
                                                })),
                                        ),
                                    ),
                            ),
                    )
                    .child(
                        card_group("项目资源与许可", Some(glyph::INFO)).child(
                            div()
                                .p(px(space::L))
                                .flex()
                                .flex_col()
                                .gap(px(8.))
                                .children(
                                    [
                                        ("项目主页与中文文档", "https://github.com/ZHT0711/Bytewarden"),
                                        (
                                            "English documentation",
                                            "https://github.com/ZHT0711/Bytewarden/blob/main/README.en.md",
                                        ),
                                        (
                                            "构建状态与预览包",
                                            "https://github.com/ZHT0711/Bytewarden/actions/workflows/windows.yml",
                                        ),
                                        ("反馈问题或建议", "https://github.com/ZHT0711/Bytewarden/issues"),
                                    ]
                                    .into_iter()
                                    .enumerate()
                                    .map(|(i, (label, url))| {
                                        btn(("project-link", i), BtnVariant::Subtle)
                                            .justify_between()
                                            .w_full()
                                            .text_color(hex(pal.accent_text))
                                            .child(label)
                                            .child(glyph_icon(glyph::OPEN_EXTERNAL, 12.))
                                            .on_click(move |_, _, cx| cx.open_url(url))
                                    }),
                                )
                                .child(
                                    div()
                                        .pt(px(6.))
                                        .text_size(px(font::CAPTION))
                                        .text_color(hex(pal.text_muted))
                                        .child("基于官方 Bitwarden Rust SDK 构建，采用 GPL-3.0 开源许可。本项目与 Bitwarden, Inc. 无任何关联。"),
                                ),
                        ),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[cfg(all(windows, feature = "test-support"))]
    #[gpui::test]
    fn security_settings_keep_descriptions_and_minutes_visible_after_resize(
        cx: &mut gpui::TestAppContext,
    ) {
        use crate::{
            Page,
            input::Input,
            ui::SettingsTab,
            workflow_tests::{ready, window},
        };
        use gpui::{AppContext, px, size};
        let (view, cx) = window(cx);
        view.update(cx, |v, cx| {
            ready(v);
            v.page = Page::Settings;
            v.ui.settings_tab = SettingsTab::Security;
            v.timeouts.minutes_input = Some(cx.new(|cx| {
                let mut input = Input::new("分钟", false, cx);
                input.set("15", cx);
                input
            }));
            cx.notify();
        });
        for width in [1260., 390., 760., 880., 1060., 1580., 1260.] {
            cx.simulate_resize(size(px(width), px(2600.)));
            cx.run_until_parked();
            let card = cx.debug_bounds("settings-hello-card").unwrap();
            let desc = cx
                .debug_bounds("settings-description-自动提示 Windows Hello")
                .unwrap();
            let minutes = cx.debug_bounds("settings-timeout-minutes").unwrap();
            assert!(
                desc.bottom() <= card.bottom() - px(8.),
                "{width}: {desc:?} outside {card:?}"
            );
            assert!(desc.right() <= card.right());
            assert!(minutes.size.width >= px(140.), "{width}: {minutes:?}");
            assert!(minutes.left() >= card.left() && minutes.right() <= card.right());
            if width >= 1060. {
                assert_eq!(card.size.width, px(760.));
                assert!(desc.size.width >= px(600.), "{width}: {desc:?}");
            }
        }
    }

    #[test]
    fn item_icon_overrides_are_device_only_and_optional() {
        use crate::ui::site_icon::{Choice, Choices};
        let mut prefs = Settings::default();
        let original = prefs.serialized();
        let key = Choices::key("scope-a", "item-one");
        prefs.item_icons.set(key, Choice::Shield);
        let mut restored = Settings::parse(&prefs.serialized());
        assert_eq!(
            restored.item_icons.get(Some("scope-a"), "item-one"),
            Choice::Shield
        );
        assert_eq!(
            restored.item_icons.get(Some("scope-b"), "item-one"),
            Choice::Auto
        );
        assert!(!restored.website_icons);
        restored.item_icons.set(key, Choice::Auto);
        assert_eq!(original, restored.serialized());
    }

    #[test]
    fn clipboard_defaults_to_fifteen_seconds_and_preserves_explicit_choices() {
        for text in ["", "clipboard_seconds=0", "clipboard_seconds=bad"] {
            assert_eq!(Settings::parse(text).clipboard_seconds, 15);
        }
        for value in [10, 15, 30, 60, 120] {
            assert_eq!(
                Settings::parse(&format!("clipboard_seconds={value}")).clipboard_seconds,
                value
            );
        }
    }
    #[test]
    fn application_preferences_default_and_roundtrip() {
        let defaults = Settings::default();
        // Privacy is the default for a profile that never saved a choice.
        assert!(!defaults.website_icons, "icons disclose hostnames");
        assert!(defaults.prevent_screenshots);
        assert!(defaults.browser_biometric_gate, "fills are confirmed");
        assert_eq!(defaults.keep_in_tray, cfg!(windows));
        assert!(!defaults.quick_access_hotkey);
        let quick = Settings::parse("keep_in_tray=true\nquick_access_hotkey=true\n");
        assert!(Settings::parse(&quick.serialized()).quick_access_hotkey);
        assert!(!Settings::parse("quick_access_hotkey=invalid\n").quick_access_hotkey);
        assert!(defaults.start_hidden);
        assert!(!defaults.minimize_after_copy);
        let parsed = Settings::parse(
            "theme=system\nwebsite_icons=true\nprevent_screenshots=false\nbrowser_biometric_gate=false\nkeep_in_tray=false\nstart_hidden=false\nminimize_after_copy=true\n",
        );
        assert!(parsed.website_icons);
        assert!(!parsed.prevent_screenshots);
        assert!(!parsed.browser_biometric_gate);
        assert!(!parsed.keep_in_tray);
        assert!(!parsed.start_hidden);
        let roundtrip = Settings::parse(&parsed.serialized());
        assert!(roundtrip.website_icons);
        assert!(!roundtrip.prevent_screenshots);
        assert!(!roundtrip.browser_biometric_gate);
        assert!(!roundtrip.keep_in_tray);
        assert!(!roundtrip.start_hidden);
        assert!(roundtrip.minimize_after_copy);
    }

    #[test]
    fn a_profile_written_before_a_setting_existed_gets_its_default() {
        let older = Settings::parse("theme=dark\nkeep_in_tray=true\n");
        assert!(older.prevent_screenshots);
        assert!(older.browser_biometric_gate);
        assert!(!older.website_icons);
        assert!(older.keep_in_tray);
        // A value that is not a clear "true" is not treated as consent.
        let unreadable = Settings::parse("browser_biometric_gate=yes\nprevent_screenshots=1\n");
        assert!(unreadable.browser_biometric_gate);
        assert!(unreadable.prevent_screenshots);
        let invalid = Settings::parse("website_icons=yes\nbrowser_integration=1");
        assert!(!invalid.website_icons && !invalid.browser_integration);
    }

    #[test]
    fn settings_defaults_tabs_and_labels_match_platform_capabilities() {
        let defaults = Settings::default();
        assert_eq!(defaults.browser_integration, cfg!(any(windows, unix)));

        // Cross-platform startup tab is present and has a platform-neutral title.
        let startup_tab = crate::ui::state::SettingsTab::ALL
            .iter()
            .find(|(tab, _, _)| *tab == crate::ui::state::SettingsTab::Windows)
            .expect("startup tab must exist in SettingsTab::ALL");
        assert!(!startup_tab.1.contains("Windows"));
        if cfg!(any(windows, unix)) {
            assert_eq!(crate::ui::state::SettingsTab::Windows.index(), 2);
        }

        // Theme system choice uses platform-neutral wording.
        assert!(
            crate::theme::Theme::CHOICES
                .iter()
                .all(|(_, label)| !label.contains("Windows"))
        );
    }
}
