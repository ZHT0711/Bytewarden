//! Shared Fluent 2 design tokens for Bytewarden GPUI.
//! Keeping spacing, radii, typography, icon glyphs, and sizes centralized
//! ensures visual consistency and prevents magic numbers across views.

#[allow(dead_code)]
pub mod space {
    pub const XS: f32 = 4.;
    pub const S: f32 = 8.;
    pub const M: f32 = 12.;
    pub const L: f32 = 16.;
    pub const XL: f32 = 24.;
    pub const XXL: f32 = 32.;
}

#[allow(dead_code)]
pub mod radius {
    pub const SM: f32 = 5.;
    pub const CONTROL: f32 = 6.;
    pub const CARD: f32 = 8.;
    pub const OVERLAY: f32 = 8.;
    pub const PILL: f32 = 999.;
}

#[allow(dead_code)]
pub mod font {
    pub const MICRO: f32 = 11.;
    pub const CAPTION: f32 = 12.;
    pub const BODY: f32 = 13.;
    pub const BODY_LG: f32 = 16.;
    pub const SUBTITLE: f32 = 20.;
    pub const TITLE: f32 = 26.;
    pub const TOTP: f32 = 18.;
}

#[allow(dead_code)]
pub mod size {
    pub const PANE_HEADER: f32 = 48.;
    pub const SPLITTER: f32 = 1.;
    pub const DETAIL_MIN: f32 = 320.;
    pub const TITLEBAR: f32 = 32.;
    pub const CONTROL: f32 = 32.;
    pub const CONTROL_SM: f32 = 26.;
    pub const ICON_BTN: f32 = 28.;
    pub const ROW: f32 = 60.;
    pub const FAVICON: f32 = 32.;
    pub const HERO_ICON: f32 = 48.;
    pub const LIST_DEFAULT: f32 = 304.;
    pub const LIST_MIN: f32 = 248.;
    pub const LIST_MAX: f32 = 460.;
    pub const DETAIL_MAX: f32 = 660.;
    pub const WINDOW_DEFAULT_W: f32 = 1260.;
    pub const WINDOW_DEFAULT_H: f32 = 780.;
}

pub mod family {
    #[cfg(windows)]
    pub const CJK: &str = "Microsoft YaHei UI";
    #[cfg(not(windows))]
    pub const CJK: &str = UI;

    // Avoid asking DirectWrite to resolve a fallback face for every Chinese
    // title and monogram. Keep the UI font for Latin and other writing systems.
    pub fn for_text(text: &str) -> &'static str {
        if cfg!(windows)
            && text
                .chars()
                .take(32)
                .any(|c| matches!(c, '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}'))
        {
            CJK
        } else {
            UI
        }
    }

    #[cfg(windows)]
    pub const UI: &str = "Segoe UI Variable Text";
    #[cfg(target_os = "macos")]
    pub const UI: &str = ".AppleSystemUIFont";
    #[cfg(not(any(windows, target_os = "macos")))]
    pub const UI: &str = "DejaVu Sans";
    #[cfg(windows)]
    pub const MONO: &str = "Cascadia Mono";
    #[cfg(target_os = "macos")]
    pub const MONO: &str = "Menlo";
    #[cfg(not(any(windows, target_os = "macos")))]
    pub const MONO: &str = "DejaVu Sans Mono";
    #[cfg(windows)]
    pub const ICONS: &str = "Segoe Fluent Icons";
    #[cfg(not(windows))]
    pub const ICONS: &str = "Font Awesome 6 Free";
}

/// Segoe Fluent Icons glyphs used across Bytewarden GPUI.
#[allow(dead_code)]
pub mod glyph {
    pub const MENU: &str = "\u{e700}";
    pub const BACK: &str = "\u{e72b}";
    pub const CLOSE: &str = "\u{e711}";
    pub const CHROME_MIN: &str = "\u{e921}";
    pub const CHROME_MAX: &str = "\u{e922}";
    pub const CHROME_RESTORE: &str = "\u{e923}";
    pub const CHROME_CLOSE: &str = "\u{e8bb}";
    pub const SEARCH: &str = "\u{e721}";
    pub const ADD: &str = "\u{e710}";
    pub const EDIT: &str = "\u{e70f}";
    pub const DELETE: &str = "\u{e74d}";
    pub const SYNC: &str = "\u{e895}";
    pub const LOCK: &str = "\u{e72e}";
    pub const UNLOCK: &str = "\u{e785}";
    pub const SHIELD: &str = "\u{ea18}";
    pub const CHECK: &str = "\u{e73e}";
    pub const CHECK_BOX: &str = "\u{e73a}";
    pub const COPY: &str = "\u{e8c8}";
    pub const EYE: &str = "\u{e7b3}";
    pub const EYE_OFF: &str = "\u{ed1a}";
    pub const OPEN_EXTERNAL: &str = "\u{e8a7}";
    pub const STAR: &str = "\u{e734}";
    pub const STAR_SOLID: &str = "\u{e735}";
    pub const FOLDER: &str = "\u{e8b7}";
    pub const FOLDER_OPEN: &str = "\u{e838}";
    pub const CHEVRON_RIGHT: &str = "\u{e76c}";
    pub const CHEVRON_DOWN: &str = "\u{e70d}";
    pub const SORT: &str = "\u{e8cb}";
    pub const MORE: &str = "\u{e712}";
    pub const SEND: &str = "\u{e724}";
    pub const KEY: &str = "\u{e8d7}";
    pub const SETTINGS: &str = "\u{e713}";
    pub const INFO: &str = "\u{e946}";
    pub const WARNING: &str = "\u{e7ba}";
    pub const ERROR: &str = "\u{ea39}";
    pub const ARCHIVE: &str = "\u{e7b8}";
    pub const RESTORE: &str = "\u{e777}";
    pub const HOME: &str = "\u{e80f}";
    pub const PERSON: &str = "\u{e77b}";
    pub const GLOBE: &str = "\u{e774}";
    pub const ATTACH: &str = "\u{e723}";
    pub const UPLOAD: &str = "\u{e898}";
    pub const DOWNLOAD: &str = "\u{e896}";
    pub const CLOCK: &str = "\u{e823}";
    pub const HISTORY: &str = "\u{e81c}";
    pub const SPARKLE: &str = "\u{e734}";
    pub const CLOUD_OFF: &str = "\u{e753}";
    pub const LETTER: &str = "\u{e8d2}";
    pub const MAIL: &str = "\u{e715}";
    pub const GRID: &str = "\u{f0e2}";
    pub const KEYBOARD: &str = "\u{e765}";
    pub const PALETTE: &str = "\u{e790}";
    pub const EXPORT: &str = "\u{e8b5}";
    pub const DICE: &str = "\u{e895}";
    pub const PASSKEY: &str = "\u{e928}";
    pub const BUILDING: &str = "\u{e731}";
}

#[cfg(not(windows))]
pub fn portable_icon(code: &str) -> &str {
    match code {
        "\u{e700}" => "\u{f0c9}",
        "\u{e72b}" => "\u{f060}",
        "\u{e711}" => "\u{f00d}",
        "\u{e921}" => "\u{f068}",
        "\u{e922}" => "\u{f0c8}",
        "\u{e923}" => "\u{f2d2}",
        "\u{e8bb}" => "\u{f00d}",
        "\u{e721}" => "\u{f002}",
        "\u{e710}" => "\u{2b}",
        "\u{e70f}" => "\u{f304}",
        "\u{e74d}" => "\u{f1f8}",
        "\u{e895}" => "\u{f2f1}",
        "\u{e72e}" => "\u{f023}",
        "\u{e785}" => "\u{f09c}",
        "\u{ea18}" => "\u{f3ed}",
        "\u{e73e}" => "\u{f00c}",
        "\u{e73a}" => "\u{f14a}",
        "\u{e8c8}" => "\u{f0c5}",
        "\u{e7b3}" => "\u{f06e}",
        "\u{ed1a}" => "\u{f070}",
        "\u{e8a7}" => "\u{f35d}",
        "\u{e734}" => "\u{f005}",
        "\u{e735}" => "\u{f005}",
        "\u{e8b7}" => "\u{f07b}",
        "\u{e838}" => "\u{f07c}",
        "\u{e76c}" => "\u{f054}",
        "\u{e70d}" => "\u{f078}",
        "\u{e8cb}" => "\u{f0dc}",
        "\u{e712}" => "\u{f141}",
        "\u{e724}" => "\u{f1d8}",
        "\u{e8d7}" => "\u{f084}",
        "\u{e713}" => "\u{f013}",
        "\u{e946}" => "\u{f05a}",
        "\u{e7ba}" => "\u{f071}",
        "\u{ea39}" => "\u{f057}",
        "\u{e7b8}" => "\u{f187}",
        "\u{e777}" => "\u{f2ea}",
        "\u{e80f}" => "\u{f015}",
        "\u{e77b}" => "\u{f007}",
        "\u{e774}" => "\u{f0ac}",
        "\u{e723}" => "\u{f0c6}",
        "\u{e898}" => "\u{f093}",
        "\u{e896}" => "\u{f019}",
        "\u{e823}" => "\u{f017}",
        "\u{e81c}" => "\u{f1da}",
        "\u{e753}" => "\u{f0c2}",
        "\u{e765}" => "\u{f11c}",
        "\u{e790}" => "\u{f53f}",
        "\u{e8b5}" => "\u{f56e}",
        "\u{e928}" => "\u{f577}",
        "\u{e731}" => "\u{f1ad}",
        "\u{e7f4}" => "\u{f390}",
        "\u{e8a5}" => "\u{f15c}",
        "\u{e8c7}" => "\u{f09d}",
        "\u{e8d4}" => "\u{f2bb}",
        "\u{e756}" => "\u{f084}",
        "\u{e825}" => "\u{f19c}",
        "\u{e804}" => "\u{f2c2}",
        "\u{e909}" => "\u{f5ab}",
        "\u{e8d2}" => "\u{f031}",
        "\u{e715}" => "\u{f0e0}",
        "\u{f0e2}" => "\u{f00a}",
        _ => code,
    }
}

/// Extract a clean 1-character uppercase monogram for avatars and items without favicons.
pub fn monogram_letter(label: &str) -> String {
    label
        .trim()
        .chars()
        .find(|ch| ch.is_alphanumeric())
        .or_else(|| label.trim().chars().next())
        .map_or_else(|| "B".into(), |ch| ch.to_uppercase().to_string())
}
