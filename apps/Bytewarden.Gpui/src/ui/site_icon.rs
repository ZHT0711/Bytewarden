//! Website identity is independent of presentation. Only use normalized hosts from
//! the vault. No title guessing, network requests, bundled fonts or image cache.
use super::{
    components::{BtnVariant, btn, elevated_card, glyph_icon},
    tokens::glyph,
};
use crate::{
    VaultPreview,
    theme::{self, hex},
};
use gpui::{App, Context, Div, MouseButton, div, prelude::*, px};
use sha2::{Digest, Sha256};
use std::{cell::OnceCell, collections::BTreeMap};

// Symbols Nerd Font. Font Awesome brands, except linux-codeberg (U+F330).
const SYMBOLS: &str = "Symbols Nerd Font";
const GLYPHS: [&str; 10] = [
    "\u{f09b}", "\u{f330}", "\u{f296}", "\u{f1a0}", "\u{ed04}", "\u{f179}", "\u{f16b}", "\u{f198}",
    "\u{f21f}", "\u{f0e1}",
];
fn brand(host: &str) -> Option<usize> {
    Some(match host {
        "github.com" | "www.github.com" | "gist.github.com" => 0,
        "codeberg.org" => 1,
        "gitlab.com" => 2,
        "accounts.google.com" | "google.com" | "mail.google.com" | "www.google.com" => 3,
        "login.live.com" | "account.microsoft.com" | "login.microsoftonline.com" => 4,
        "account.apple.com" | "appleid.apple.com" | "www.icloud.com" => 5,
        "www.dropbox.com" | "dropbox.com" => 6,
        "slack.com" | "app.slack.com" => 7,
        "hub.docker.com" | "login.docker.com" => 8,
        "linkedin.com" | "www.linkedin.com" => 9,
        _ => return None,
    })
}

// Only the first recognized site needs to ask the text system about glyphs.
// DirectWrite may silently supply the UI font for an absent family and index
// zero for unsupported code points. Reject both before using a private glyph.
#[derive(Default)]
pub struct Symbols(OnceCell<u16>);
impl Symbols {
    pub fn for_site(&self, host: Option<&str>, cx: &App) -> Option<&'static str> {
        let index = brand(host?)?;
        // In strict GPUI test hosts, probing an unknown family panics instead of using a fallback.
        #[cfg(any(test, feature = "test-support"))]
        if self.0.get().is_none()
            && !cx
                .text_system()
                .all_font_names()
                .iter()
                .any(|f| f == SYMBOLS)
        {
            self.0.get_or_init(|| 0);
        }
        let bits = *self.0.get_or_init(|| {
            let text = cx.text_system();
            let id = text.resolve_font(&gpui::font(SYMBOLS));
            let bounds = |c| text.typographic_bounds(id, px(20.), c).ok();
            let missing = bounds('\u{ffff}');
            if bounds('A') != missing {
                return 0;
            }
            let mut bits = 0;
            for (i, g) in GLYPHS.iter().enumerate() {
                let b = bounds(g.chars().next().unwrap());
                if b.is_some_and(|rect| rect.size.width > px(0.) && rect.size.height > px(0.))
                    && b != missing
                {
                    bits |= 1 << i;
                }
            }
            bits
        });
        (bits & (1 << index) != 0).then_some(GLYPHS[index])
    }
    pub fn tile(tile: Div, code: &'static str, size: f32) -> Div {
        let font_size = (size * 0.64).round();
        tile.font_family(SYMBOLS)
            .text_size(px(font_size))
            .line_height(px(font_size))
            .child(code)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Choice {
    #[default]
    Auto,
    Letter,
    Globe,
    Key,
    Shield,
    Person,
    Building,
    Mail,
}
impl Choice {
    const OPTIONS: [(Self, &str, &str, &str); 8] = [
        (Self::Auto, "auto", "自动", glyph::SYNC),
        (Self::Letter, "letter", "首字", glyph::LETTER),
        (Self::Globe, "globe", "网站", glyph::GLOBE),
        (Self::Key, "key", "钥匙", glyph::KEY),
        (Self::Shield, "shield", "盾牌", glyph::SHIELD),
        (Self::Person, "person", "个人", glyph::PERSON),
        (Self::Building, "building", "机构", glyph::BUILDING),
        (Self::Mail, "mail", "邮箱", glyph::MAIL),
    ];
    pub fn symbol(self) -> Option<&'static str> {
        match self {
            Self::Auto | Self::Letter => None,
            _ => Some(Self::OPTIONS[self as usize].3),
        }
    }
}

// A sparse map of local choices. Never write names, hosts, account identifiers,
// or vault item IDs to appearance.conf. Automatic icons have no stored entry.
#[derive(Default)]
pub struct Choices(BTreeMap<u128, Choice>);
impl Choices {
    pub fn key(scope: &str, id: &str) -> u128 {
        let digest = Sha256::new()
            .chain_update(b"bytewarden/icon/v1\0")
            .chain_update(scope.as_bytes())
            .chain_update([0])
            .chain_update(id.as_bytes())
            .finalize();
        u128::from_be_bytes(digest[..16].try_into().unwrap())
    }
    pub fn get(&self, scope: Option<&str>, id: &str) -> Choice {
        if self.0.is_empty() {
            return Choice::Auto;
        }
        scope
            .map(|s| self.by_key(Self::key(s, id)))
            .unwrap_or_default()
    }
    fn by_key(&self, key: u128) -> Choice {
        self.0.get(&key).copied().unwrap_or_default()
    }
    pub fn set(&mut self, key: u128, choice: Choice) {
        if choice == Choice::Auto {
            self.0.remove(&key);
        } else {
            self.0.insert(key, choice);
        }
    }
    pub fn parse_entry(&mut self, value: &str) {
        if let Some((key, name)) = value.split_once(',')
            && key.len() == 32
            && key.bytes().all(|v| v.is_ascii_hexdigit())
            && let Ok(key) = u128::from_str_radix(key, 16)
            && let Some(&(choice, _, _, _)) = Choice::OPTIONS.iter().find(|(_, k, _, _)| *k == name)
        {
            self.set(key, choice);
        }
    }
    pub fn write_to(&self, out: &mut String) {
        use std::fmt::Write;
        for (key, choice) in &self.0 {
            let _ = writeln!(
                out,
                "item_icon={key:032x},{}",
                Choice::OPTIONS[*choice as usize].1
            );
        }
    }
}

impl VaultPreview {
    pub(super) fn icon_key(&self) -> Option<u128> {
        let it = self.client.overview.as_ref()?.items.get(self.selected?)?;
        if it.item_type != 1
            || self.selected_item_id.as_deref() != Some(it.id.as_str())
            || self.client.detail.is_none()
        {
            return None;
        }
        Some(Choices::key(self.ui.icon_scope.as_deref()?, &it.id))
    }
    pub(super) fn toggle_icon_picker(&mut self, cx: &mut Context<Self>) {
        let open = self.ui.icon_picker.is_none();
        self.ui.close_popovers(self.animate);
        if open {
            self.ui.icon_picker = self.icon_key();
        }
        cx.notify();
    }
    fn set_item_icon(&mut self, key: u128, choice: Choice, cx: &mut Context<Self>) {
        if self.ui.icon_picker.take() != Some(key) || self.icon_key() != Some(key) {
            cx.notify();
            return;
        }
        if self.settings.item_icons.by_key(key) == choice {
            cx.notify();
            return;
        }
        self.settings.item_icons.set(key, choice);
        self.save_settings(cx);
    }
    pub(super) fn icon_picker(&self, key: u128, cx: &Context<Self>) -> Div {
        let active = self.settings.item_icons.by_key(key);
        let pal = theme::palette();
        let mut menu = elevated_card()
            .debug_selector(|| "site-icon-picker".into())
            .w(px(248.))
            .p(px(12.))
            .font_family(super::tokens::family::UI)
            .font_weight(gpui::FontWeight::NORMAL)
            .text_color(hex(pal.text))
            .text_size(px(13.))
            .line_height(px(18.))
            .occlude()
            .flex()
            .flex_col()
            .gap(px(6.))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(4.))
                    .pb(px(4.))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child("选择图标"),
                    )
                    .child(
                        div()
                            .text_color(hex(pal.text_muted))
                            .text_size(px(12.))
                            .child("仅此设备"),
                    ),
            );
        for group in Choice::OPTIONS.chunks(4) {
            let mut row = div().flex().gap(px(4.));
            for &(choice, _, label, code) in group {
                row = row.child(
                    btn(("icon-choice", choice as usize), BtnVariant::Subtle)
                        .debug_selector(move || format!("icon-choice-{}", choice as usize))
                        .w(px(52.))
                        .h(px(56.))
                        .px_0()
                        .flex_col()
                        .gap(px(5.))
                        .text_size(px(12.))
                        .when(choice == active, |b| {
                            b.bg(hex(pal.selected)).text_color(hex(pal.link()))
                        })
                        .focusable()
                        .tab_index(0)
                        .on_action(cx.listener(move |this, _: &crate::Submit, window, cx| {
                            cx.stop_propagation();
                            this.focus.focus(window);
                            this.set_item_icon(key, choice, cx)
                        }))
                        .child(glyph_icon(code, 18.))
                        .child(label)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.focus.focus(window);
                            this.set_item_icon(key, choice, cx)
                        })),
                );
            }
            menu = menu.child(row);
        }
        // Only the open picker needs an anchor. Use the live tile position
        // for wrapped titles, scrolling and short windows.
        div()
            .absolute()
            .top(px(super::tokens::size::HERO_ICON + 6.))
            .left_0()
            .child(gpui::deferred(
                gpui::anchored()
                    .snap_to_window_with_margin(px(8.))
                    .child(menu),
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "test-support")]
    #[gpui::test]
    fn fallback_skips_font_checks_for_unknown_hosts(cx: &mut gpui::TestAppContext) {
        cx.update(|cx| {
            let symbols = Symbols::default();
            assert_eq!(symbols.for_site(None, cx), None);
            assert_eq!(symbols.for_site(Some("github.com.invalid"), cx), None);
            assert!(symbols.0.get().is_none());
            let missing = Symbols(OnceCell::from(0));
            assert_eq!(missing.for_site(Some("github.com"), cx), None);
            let partial = Symbols(OnceCell::from(1));
            assert_eq!(partial.for_site(Some("github.com"), cx), Some(GLYPHS[0]));
            assert_eq!(partial.for_site(Some("codeberg.org"), cx), None);
        });
    }
    #[test]
    fn websites_only_match_explicit_hosts() {
        assert_eq!(brand("github.com"), Some(0));
        assert_eq!(brand("codeberg.org"), Some(1));
        for corpus in [
            "fakegithub.com",
            "github.com.example.org",
            "github.com@other.net",
            "https://github.com",
            "github.io",
            "example.org",
            "GitHub",
            "",
        ] {
            assert_eq!(brand(corpus), None);
        }
    }
    #[test]
    fn preferences_roundtrip_and_reset() {
        let mut prefs = Choices::default();
        let key = Choices::key("scope-a", "item-one");
        prefs.set(key, Choice::Key);
        let mut s = String::new();
        prefs.write_to(&mut s);
        assert!(!s.contains("scope-a") && !s.contains("item-one"));
        let mut restored = Choices::default();
        restored.parse_entry(s.trim().strip_prefix("item_icon=").unwrap());
        assert_eq!(restored.get(Some("scope-a"), "item-one"), Choice::Key);
        assert_eq!(restored.get(Some("scope-b"), "item-one"), Choice::Auto);
        assert_eq!(restored.get(Some("scope-a"), "item-two"), Choice::Auto);
        assert_eq!(restored.get(None, "item-one"), Choice::Auto);
        restored.parse_entry(&format!("{key:032x},unknown"));
        assert_eq!(restored.0.len(), 1);
        restored.set(key, Choice::Auto);
        assert!(restored.0.is_empty());
        for &(choice, _, _, code) in &Choice::OPTIONS {
            if let Some(g) = choice.symbol() {
                assert_eq!(g, code);
            }
        }
    }
}
