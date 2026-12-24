//! Reusable Fluent 2 GPUI components: buttons, toggle switches, cards, chips,
//! avatars, badges, syntax-colored passwords, canvas TOTP ring & spinner,
//! InfoBars, EmptyStates, Modals, and floating animated Toasts.

use std::f32::consts::TAU;

use gpui::{
    AnyView, App, Bounds, BoxShadow, Context, Corners, Div, ElementId, Hsla, SharedString,
    Stateful, Window, canvas, div, fill, hsla, point, prelude::*, px, size,
};

use crate::theme::{self, hex};

use super::{
    spring::clamp_opacity,
    toast::{ToastFrame, ToastKind},
    tokens::{family, font, glyph, monogram_letter, radius, size, space},
};

/// Crisp Segoe Fluent Icons glyph element.
pub fn glyph_icon(code: &'static str, icon_size: f32) -> Div {
    #[cfg(not(windows))]
    let code = super::tokens::portable_icon(code);
    div()
        .font_family(family::ICONS)
        .text_size(px(icon_size))
        .line_height(px(icon_size))
        .flex_shrink_0()
        .child(code)
}

/// Sleek Fluent tooltip with optional keyboard shortcut pill.
pub struct TooltipView {
    label: SharedString,
    shortcut: Option<&'static str>,
}

impl Render for TooltipView {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let pal = theme::palette();
        elevated_card()
            .px(px(10.))
            .py(px(6.))
            .rounded(px(radius::CONTROL))
            .flex()
            .items_center()
            .gap(px(space::S))
            .text_size(px(font::CAPTION))
            .text_color(hex(pal.text))
            .child(self.label.clone())
            .when_some(self.shortcut, |el, keys| {
                el.child(
                    div()
                        .px(px(5.))
                        .py(px(1.))
                        .rounded(px(radius::SM))
                        .bg(hex(pal.layer))
                        .border_1()
                        .border_color(hex(pal.border))
                        .text_size(px(font::MICRO))
                        .text_color(hex(pal.text_secondary))
                        .font_family(family::MONO)
                        .child(keys),
                )
            })
    }
}

pub fn make_tooltip(
    label: impl Into<SharedString>,
    shortcut: Option<&'static str>,
    cx: &mut App,
) -> AnyView {
    let label = label.into();
    cx.new(move |_| TooltipView { label, shortcut }).into()
}

/// Soft elevation shadow appropriate for popovers, modals, and toasts.
pub fn overlay_shadow() -> Vec<BoxShadow> {
    let dark = theme::is_dark();
    vec![
        BoxShadow {
            color: hsla(0., 0., 0., if dark { 0.45 } else { 0.14 }),
            offset: point(px(0.), px(8.)),
            blur_radius: px(24.),
            spread_radius: px(0.),
        },
        BoxShadow {
            color: hsla(0., 0., 0., if dark { 0.28 } else { 0.06 }),
            offset: point(px(0.), px(2.)),
            blur_radius: px(6.),
            spread_radius: px(0.),
        },
    ]
}

/// Flat field and settings surfaces. Only floating overlays cast a shadow.
pub fn surface_card() -> Div {
    let pal = theme::palette();
    div()
        .bg(hex(pal.card))
        .border_1()
        .border_color(hex(pal.border))
        .rounded(px(radius::CARD))
}

/// Elevated floating card (modals, popovers, command palette, toasts).
pub fn elevated_card() -> Div {
    let pal = theme::palette();
    div()
        .bg(hex(pal.card_elevated))
        .border_1()
        .border_color(hex(pal.border))
        .rounded(px(radius::OVERLAY))
        .shadow(overlay_shadow())
}

/// Grouped Fluent 2 card with subtle title header.
pub fn card_group(title: &'static str, icon_glyph: Option<&'static str>) -> Div {
    let pal = theme::palette();
    surface_card().flex().flex_col().overflow_hidden().child(
        div()
            .px(px(space::L))
            .py(px(10.))
            .border_b_1()
            .border_color(hex(pal.border_subtle))
            .flex()
            .items_center()
            .gap(px(space::S))
            .when_some(icon_glyph, |el, g| {
                el.child(
                    div()
                        .text_color(hex(pal.accent_text))
                        .child(glyph_icon(g, 13.)),
                )
            })
            .child(
                div()
                    .text_size(px(font::CAPTION))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(hex(pal.text_secondary))
                    .child(title),
            ),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnVariant {
    Primary,
    Secondary,
    Subtle,
    Tinted,
    Danger,
}

/// Tactile Fluent 2 button with press/hover styling.
pub fn btn(id: impl Into<ElementId>, variant: BtnVariant) -> Stateful<Div> {
    let pal = theme::palette();
    let base = div()
        .id(id)
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(size::CONTROL))
        .px(px(space::M))
        .rounded(px(radius::CONTROL))
        .text_size(px(font::BODY))
        .flex_shrink_0();

    match variant {
        BtnVariant::Primary => {
            let hover_fill: Hsla = hex(pal.primary_hover).into();
            let active_fill = hover_fill.opacity(0.96);
            base.bg(hex(pal.primary))
                .text_color(hex(0xffffff))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .hover(move |s| s.bg(hover_fill))
                .active(move |s| s.bg(active_fill).top(px(1.)))
        }
        BtnVariant::Secondary => base
            .bg(hex(pal.card))
            .border_1()
            .border_color(hex(pal.border))
            .text_color(hex(pal.text))
            .hover(move |s| s.bg(hex(pal.hover)))
            .active(move |s| s.bg(hex(pal.selected)).top(px(1.))),
        BtnVariant::Subtle => base
            .text_color(hex(pal.text))
            .hover(move |s| s.bg(hex(pal.hover)))
            .active(move |s| s.bg(hex(pal.selected)).top(px(1.))),
        BtnVariant::Tinted => {
            let bg = pal.tint(pal.accent_fill);
            let hover =
                Hsla::from(hex(pal.accent_fill)).opacity(if pal.dark { 0.24 } else { 0.17 });
            base.bg(bg)
                .border_1()
                .border_color(pal.tint_border(pal.accent_fill))
                .text_color(hex(pal.accent_text))
                .font_weight(gpui::FontWeight::MEDIUM)
                .hover(move |s| s.bg(hover))
                .active(move |s| s.top(px(1.)))
        }
        BtnVariant::Danger => {
            let bg = pal.tint(pal.danger);
            let hover = Hsla::from(hex(pal.danger)).opacity(if pal.dark { 0.26 } else { 0.18 });
            base.bg(bg)
                .border_1()
                .border_color(pal.tint_border(pal.danger))
                .text_color(hex(pal.danger))
                .font_weight(gpui::FontWeight::MEDIUM)
                .hover(move |s| s.bg(hover))
                .active(move |s| s.top(px(1.)))
        }
    }
}

/// Compact square icon button with tooltip and shortcut hint.
pub fn icon_btn(
    id: impl Into<ElementId>,
    code: &'static str,
    tooltip: impl Into<SharedString>,
    shortcut: Option<&'static str>,
) -> Stateful<Div> {
    let pal = theme::palette();
    let tooltip = tooltip.into();
    glyph_icon(code, 14.)
        .id(id)
        .cursor_pointer()
        .size(px(size::ICON_BTN))
        .rounded(px(radius::CONTROL))
        .flex()
        .items_center()
        .justify_center()
        .text_color(hex(pal.text_secondary))
        .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
        .active(move |s| s.bg(hex(pal.selected)).top(px(1.)))
        .tooltip(move |_, cx| make_tooltip(tooltip.clone(), shortcut, cx))
}

/// Capsule filter chip (used for vault type filters & segmented pills).
pub fn pill_chip(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    count: Option<usize>,
    selected: bool,
) -> Stateful<Div> {
    let pal = theme::palette();
    let label = label.into();
    let base = div()
        .id(id)
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(5.))
        .h(px(28.))
        .px(px(10.))
        .rounded(px(radius::PILL))
        .text_size(px(font::CAPTION))
        .flex_shrink_0();

    let styled = if selected {
        base.bg(pal.tint(pal.accent_fill))
            .border_1()
            .border_color(pal.tint_border(pal.accent_fill))
            .text_color(hex(pal.accent_text))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .active(|s| s.top(px(1.)))
    } else {
        base.bg(hex(pal.card))
            .border_1()
            .border_color(hex(pal.border))
            .text_color(hex(pal.text_secondary))
            .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
            .active(move |s| s.bg(hex(pal.selected)).top(px(1.)))
    };

    styled.child(label).when_some(count, |el, n| {
        el.child(
            div()
                .text_size(px(font::MICRO))
                .opacity(if selected { 0.88 } else { 0.72 })
                .child(n.to_string()),
        )
    })
}

/// Linearly interpolate two `Rgba` colors in sRGB space for smooth spring color morphs.
pub fn lerp_hsla(a: Hsla, b: Hsla, t: f32) -> Hsla {
    let t = t.clamp(0., 1.);
    let ra: gpui::Rgba = a.into();
    let rb: gpui::Rgba = b.into();
    gpui::Rgba {
        r: ra.r + (rb.r - ra.r) * t,
        g: ra.g + (rb.g - ra.g) * t,
        b: ra.b + (rb.b - ra.b) * t,
        a: ra.a + (rb.a - ra.a) * t,
    }
    .into()
}

/// Fluent 2 pill ToggleSwitch control with continuous spring thumb glide and color morph.
pub fn toggle_switch_animated(
    id: impl Into<ElementId>,
    checked: bool,
    progress: f32,
) -> Stateful<Div> {
    let pal = theme::palette();
    let p = progress.clamp(0., 1.);
    let off_bg: Hsla = hex(pal.input).into();
    let on_bg: Hsla = hex(pal.accent_fill).into();
    let track_bg = lerp_hsla(off_bg, on_bg, p);
    let border_col = lerp_hsla(hex(pal.border).into(), on_bg, p);
    let thumb_color = lerp_hsla(hex(pal.text_secondary).into(), hex(pal.on_accent).into(), p);
    let thumb_w = 12. + 4. * (1. - (2. * p - 1.).abs());
    let thumb_x = 3. + (20. - (thumb_w - 12.) * 0.5) * progress.clamp(-0.08, 1.08);

    div()
        .id(id)
        .cursor_pointer()
        .relative()
        .w(px(40.))
        .h(px(20.))
        .rounded(px(radius::PILL))
        .bg(track_bg)
        .border_1()
        .border_color(border_col)
        .flex_shrink_0()
        .when(!checked, |el| el.hover(move |s| s.bg(hex(pal.hover))))
        .active(|s| s.opacity(0.9))
        .child(
            div()
                .absolute()
                .top(px(3.))
                .left(px(thumb_x))
                .w(px(thumb_w))
                .h(px(12.))
                .rounded(px(radius::PILL))
                .bg(thumb_color),
        )
}

/// Convenience wrapper for static ToggleSwitch rendering.
#[allow(dead_code)]
pub fn toggle_switch(id: impl Into<ElementId>, checked: bool) -> Stateful<Div> {
    toggle_switch_animated(id, checked, if checked { 1. } else { 0. })
}

/// Zero-Path chevron indicator (`0.0` = right `›`, `1.0` = down `⌄`).
/// Uses cached DirectWrite glyph sprites instead of `PathBuilder` so GPUI never
/// allocates full-window 4x MSAA `PathResources` textures (~80-160 MB on High-DPI).
pub fn rotating_chevron(progress: f32, icon_size: f32, color: Hsla) -> Div {
    let p = progress.clamp(0., 1.);
    let base = div()
        .relative()
        .size(px(icon_size))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .text_color(color);
    if p <= 0.02 {
        base.child(glyph_icon(glyph::CHEVRON_RIGHT, icon_size * 0.85))
    } else if p >= 0.98 {
        base.child(glyph_icon(glyph::CHEVRON_DOWN, icon_size * 0.85))
    } else {
        base.child(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .opacity(1. - p)
                .child(glyph_icon(glyph::CHEVRON_RIGHT, icon_size * 0.85)),
        )
        .child(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .opacity(p)
                .child(glyph_icon(glyph::CHEVRON_DOWN, icon_size * 0.85)),
        )
    }
}

fn paint_orbital_dots(
    bounds: Bounds<gpui::Pixels>,
    angle_rad: f32,
    color: Hsla,
    window: &mut Window,
) {
    const DOTS: usize = 8;
    let w = f32::from(bounds.size.width);
    let h = f32::from(bounds.size.height);
    let cx = f32::from(bounds.origin.x) + w * 0.5;
    let cy = f32::from(bounds.origin.y) + h * 0.5;
    let min_dim = w.min(h);
    let dot_d = (min_dim * 0.19).clamp(2.0, 3.6);
    let dot_r = dot_d * 0.5;
    let orbit_r = (min_dim * 0.5 - dot_r - 0.5).max(2.0);
    for i in 0..DOTS {
        let theta = (i as f32 / DOTS as f32) * TAU - std::f32::consts::FRAC_PI_2;
        let mut delta = (angle_rad - theta).rem_euclid(TAU);
        if delta > TAU {
            delta -= TAU;
        }
        let trail = (1.0 - delta / TAU).powi(2);
        let alpha = (0.16 + 0.84 * trail).clamp(0.16, 1.0);
        let mut quad = fill(
            Bounds::new(
                point(
                    px(cx + orbit_r * theta.cos() - dot_r),
                    px(cy + orbit_r * theta.sin() - dot_r),
                ),
                size(px(dot_d), px(dot_d)),
            ),
            color.opacity(alpha),
        );
        quad.corner_radii = Corners::all(px(dot_r));
        window.paint_quad(quad);
    }
}

/// Zero-Path refresh icon: renders a crisp glyph at rest and an instanced 8-dot
/// orbital `PaintQuad` ring while spinning (`0` MSAA path textures).
pub fn rotating_refresh_icon(angle_rad: f32, icon_size: f32, color: Hsla) -> Div {
    let rem = angle_rad.rem_euclid(std::f32::consts::PI);
    let settled = rem < 0.03 || (std::f32::consts::PI - rem) < 0.03;
    let base = div()
        .size(px(icon_size))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .text_color(color);
    if settled {
        base.child(glyph_icon(glyph::SYNC, icon_size))
    } else {
        base.child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    paint_orbital_dots(bounds, angle_rad, color, window);
                },
            )
            .size(px(icon_size)),
        )
    }
}

/// Soft animated skeleton placeholder aligned with Detail Hero + FieldGroup card geometry.
pub fn detail_skeleton(pulse_phase: f32) -> Div {
    let pal = theme::palette();
    let alpha = 0.42 + 0.22 * (pulse_phase * std::f32::consts::TAU).sin().abs();
    let bar = |w: f32, h: f32| -> Div {
        div()
            .w(px(w))
            .h(px(h))
            .rounded(px(radius::SM))
            .bg(Hsla::from(hex(pal.border)).opacity(alpha))
    };
    let field_stub = |label_w: f32, value_w: f32, divider: bool| -> Div {
        div()
            .px(px(18.))
            .py(px(12.))
            .when(divider, |el| {
                el.border_t_1().border_color(hex(pal.border_subtle))
            })
            .flex()
            .items_center()
            .justify_between()
            .gap(px(space::M))
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(7.))
                    .child(bar(label_w, 11.))
                    .child(bar(value_w, 14.)),
            )
            .child(div().flex().items_center().gap(px(2.)).child(bar(26., 26.)))
    };
    div()
        .w_full()
        .max_w(px(size::DETAIL_MAX))
        .mx_auto()
        .flex()
        .flex_col()
        .gap(px(26.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(16.))
                .child(
                    div()
                        .size(px(size::HERO_ICON))
                        .rounded(px(12.))
                        .bg(Hsla::from(hex(pal.border)).opacity(alpha)),
                )
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .child(bar(190., 22.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.))
                                .child(bar(38., 14.))
                                .child(bar(104., 14.)),
                        ),
                ),
        )
        .child(
            surface_card()
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(field_stub(56., 220., false))
                .child(field_stub(48., 190., true))
                .child(field_stub(42., 150., true)),
        )
        .child(
            surface_card()
                .px(px(18.))
                .py(px(13.))
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .size(px(22.))
                        .rounded(px(radius::PILL))
                        .bg(Hsla::from(hex(pal.border)).opacity(alpha)),
                )
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(7.))
                        .child(bar(76., 11.))
                        .child(bar(154., 14.)),
                ),
        )
}

/// Neutral segmented control container with a spring-gliding elevated pill behind the active segment.
pub fn segmented_track(count: usize, position: f32) -> Div {
    let pal = theme::palette();
    let count = count.max(1);
    let frac = 1. / count as f32;
    let clamped = position.clamp(0., (count - 1) as f32);
    div()
        .relative()
        .p(px(3.))
        .rounded(px(radius::CONTROL + 2.))
        .bg(hex(pal.layer))
        .border_1()
        .border_color(hex(pal.border_subtle))
        .flex()
        .items_center()
        .child(
            div()
                .absolute()
                .top(px(3.))
                .bottom(px(3.))
                .left(gpui::relative(clamped * frac))
                .w(gpui::relative(frac))
                .px(px(3.))
                .child(
                    div()
                        .size_full()
                        .rounded(px(radius::CONTROL))
                        .bg(hex(pal.card_elevated))
                        .border_1()
                        .border_color(hex(pal.border))
                        .shadow(vec![BoxShadow {
                            color: hsla(0., 0., 0., if pal.dark { 0.24 } else { 0.06 }),
                            offset: point(px(0.), px(1.)),
                            blur_radius: px(3.),
                            spread_radius: px(0.),
                        }]),
                ),
        )
}

/// Deterministic circular user avatar with optional corner server badge.
pub fn avatar(label: &str, corner_badge: Option<&'static str>, px_size: f32) -> Div {
    let pal = theme::palette();
    let bg_hex = if theme::is_dark() { 0x565656 } else { 0x494949 };
    let letter = monogram_letter(label);
    div()
        .relative()
        .size(px(px_size))
        .rounded(px(radius::PILL))
        .bg(hex(bg_hex))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .text_color(hex(0xffffff))
        .text_size(px((px_size * 0.44).max(11.)))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .child(letter)
        .when_some(corner_badge, |el, tag| {
            el.child(
                div()
                    .absolute()
                    .bottom(px(-2.))
                    .right(px(-3.))
                    .px(px(3.))
                    .rounded(px(4.))
                    .bg(hex(pal.card_elevated))
                    .border_1()
                    .border_color(hex(pal.border))
                    .text_size(px(8.5))
                    .line_height(px(11.))
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(hex(pal.text_secondary))
                    .child(tag),
            )
        })
}

/// Fallback for an item without a website icon.
pub fn item_monogram(
    name: &str,
    item_type: u8,
    fallback_glyph: &'static str,
    tile_size: f32,
    corner: f32,
) -> Div {
    let use_letter = item_type == 1 && !name.trim().is_empty();
    item_tile(tile_size, corner)
        .when(use_letter, |el| {
            let letter = monogram_letter(name);
            el.font_family(family::for_text(&letter))
                .text_size(px((tile_size * 0.4).max(13.)))
                .font_weight(gpui::FontWeight::BOLD)
                .child(letter)
        })
        .when(!use_letter, |el| {
            el.child(glyph_icon(fallback_glyph, (tile_size * 0.48).max(14.)))
        })
}

pub(super) fn item_tile(tile_size: f32, corner: f32) -> Div {
    let dark = theme::is_dark();
    let (fg, bg) = match (tile_size > 40., dark) {
        (true, false) => (0xffffff, 0x2f2f2f),
        (true, true) => (0x202020, 0xe3e3e3),
        (false, false) => (0x383838, 0xeeeeee),
        (false, true) => (0xe1e1e1, 0x353535),
    };
    div()
        .size(px(tile_size))
        .rounded(px(corner))
        .bg(hex(bg))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .text_color(hex(fg))
}

/// Active row edge shared by virtualized vault, health and Send lists.
pub fn selection_mark() -> Div {
    div()
        .absolute()
        .left(px(3.))
        .top(px((size::ROW - 22.) / 2.))
        .w(px(3.))
        .h(px(22.))
        .rounded(px(radius::PILL))
        .bg(hex(theme::palette().indicator))
}

/// Compact semantic pill badge.
pub fn badge(label: impl Into<SharedString>, color_hex: u32) -> Div {
    let pal = theme::palette();
    div()
        .px(px(7.))
        .py(px(2.))
        .rounded(px(radius::PILL))
        .bg(pal.tint(color_hex))
        .border_1()
        .border_color(pal.tint_border(color_hex))
        .text_size(px(font::MICRO))
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(hex(color_hex))
        .flex_shrink_0()
        .child(label.into())
}

/// Semantic InfoBar for persistent warnings, errors, or active operations.
pub fn info_bar(kind: ToastKind, message: impl Into<SharedString>) -> Div {
    let pal = theme::palette();
    let (color, code) = match kind {
        ToastKind::Success => (pal.success, glyph::CHECK),
        ToastKind::Info => (pal.info, glyph::INFO),
        ToastKind::Warning => (pal.warning, glyph::WARNING),
        ToastKind::Error => (pal.danger, glyph::ERROR),
    };
    div()
        .px(px(space::M))
        .py(px(9.))
        .rounded(px(radius::CARD))
        .bg(pal.tint(color))
        .border_1()
        .border_color(pal.tint_border(color))
        .flex()
        .items_center()
        .gap(px(space::S))
        .child(div().text_color(hex(color)).child(glyph_icon(code, 15.)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(font::CAPTION))
                .text_color(hex(pal.text))
                .child(message.into()),
        )
}

/// Polished centered empty state with icon halo.
pub fn empty_state(
    icon_glyph: &'static str,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
) -> Div {
    let pal = theme::palette();
    div()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(space::M))
        .p(px(space::XL))
        .child(
            div()
                .size(px(64.))
                .rounded(px(radius::PILL))
                .bg(pal.tint(pal.accent_fill))
                .border_1()
                .border_color(pal.tint_border(pal.accent_fill))
                .flex()
                .items_center()
                .justify_center()
                .text_color(hex(pal.accent_text))
                .child(glyph_icon(icon_glyph, 26.)),
        )
        .child(
            div()
                .text_size(px(font::BODY_LG))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(hex(pal.text))
                .child(title.into()),
        )
        .child(
            div()
                .max_w(px(300.))
                .text_center()
                .text_size(px(font::CAPTION))
                .text_color(hex(pal.text_secondary))
                .child(subtitle.into()),
        )
}

/// Render a password in Cascadia Mono with syntax coloring:
/// letters = primary text, digits = accent blue, symbols = warm amber.
pub fn password_colored(
    registry: &crate::sensitive_text::Registry,
    password: &str,
    font_size: f32,
) -> Div {
    div()
        .font_family(family::MONO)
        .text_size(px(font_size))
        .child(registry.text(password, true))
}

fn password_strength(score: u8) -> (&'static str, u32) {
    let pal = theme::palette();
    match score {
        0 => ("非常弱", pal.danger),
        1 => ("弱", pal.danger),
        2 => ("一般", pal.warning),
        3 => ("强", pal.info),
        _ => ("非常强", pal.success),
    }
}

fn strength_label(label: &'static str, color: u32) -> Div {
    div()
        .text_size(px(font::CAPTION))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(hex(color))
        .child(label)
}

// The SDK exposes five levels, not a measured probability. Keep the conversion
// display-only and never re-read the password from the detail view.
fn strength_grade(score: u8, dark: bool) -> (&'static str, u32) {
    const GRADES: [(&str, u32, u32); 5] = [
        ("0", 0xb43d3d, 0xe68a87),
        ("25", 0xb35925, 0xe59b68),
        ("50", 0x946b12, 0xdbb665),
        ("75", 0x326da4, 0x83b4df),
        ("100", 0x237857, 0x76c19e),
    ];
    let (points, light_color, dark_color) = GRADES[usize::from(score.min(4))];
    (points, if dark { dark_color } else { light_color })
}

pub(super) fn strength_ring(score: u8) -> Div {
    let pal = theme::palette();
    let level = score.min(4);
    let (points, color) = strength_grade(level, pal.dark);
    let track = pal.border;
    // Each step spans one quadrant. Clip a circular border instead of creating
    // a path, a texture, or an animation for this static indicator.
    let ring = canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let half = bounds.size.width * 0.5;
            let center = bounds.center();
            let stroke = |tint| {
                gpui::outline(bounds, hex(tint), gpui::BorderStyle::Solid)
                    .corner_radii(Corners::all(half))
                    .border_widths(gpui::Edges::all(px(2.5)))
            };
            window.paint_quad(stroke(if level == 4 { color } else { track }));
            if level == 0 {
                let dot = Bounds::new(
                    point(center.x - px(1.5), bounds.origin.y),
                    size(px(3.), px(3.)),
                );
                window.paint_quad(fill(dot, hex(color)).corner_radii(Corners::all(px(1.5))));
            } else if level < 4 {
                let height = if level == 1 { half } else { bounds.size.height };
                let right = Bounds::new(point(center.x, bounds.origin.y), size(half, height));
                window.with_content_mask(Some(gpui::ContentMask { bounds: right }), |w| {
                    w.paint_quad(stroke(color));
                });
                if level == 3 {
                    let lower = Bounds::new(point(bounds.origin.x, center.y), size(half, half));
                    window.with_content_mask(Some(gpui::ContentMask { bounds: lower }), |w| {
                        w.paint_quad(stroke(color));
                    });
                }
            }
        },
    );
    div()
        .flex()
        .items_center()
        .gap(px(space::S))
        .child(
            div()
                .relative()
                .size(px(34.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(font::CAPTION))
                .line_height(px(16.))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(hex(pal.text))
                .font_family(family::UI)
                .child(ring.absolute().inset_0())
                .child(points),
        )
        .font_family(family::CJK)
        .child("密码强度")
        .child(strength_label(password_strength(level).0, color))
}

/// Show relative strength while generating a password.
pub fn strength_meter(score: u8) -> Div {
    let pal = theme::palette();
    let active_segments = usize::from(score.min(4)) + 1;
    let (label, color) = password_strength(score);
    div()
        .flex()
        .items_center()
        .gap(px(space::S))
        .child(
            div()
                .flex_1()
                .flex()
                .gap(px(4.))
                .children((0..5).map(|index| {
                    div().flex_1().h(px(5.)).rounded(px(radius::PILL)).bg(
                        if index < active_segments {
                            Hsla::from(hex(color))
                        } else {
                            Hsla::from(hex(pal.border))
                        },
                    )
                })),
        )
        .child(strength_label(label, color))
}

pub(super) fn token_expiry_label(days: i64) -> String {
    match days {
        ..0 => format!("已过期 {} 天，请轮换密钥", days.unsigned_abs()),
        0 => "今天到期，请轮换密钥".into(),
        _ => format!("还有 {days} 天到期"),
    }
}

/// Format a 6-digit or 8-digit TOTP code into readable chunks (`482 913`).
pub fn format_totp(code: &str) -> String {
    let trimmed = code.trim();
    if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}", &trimmed[..3], &trimmed[3..])
    } else if trimmed.len() == 8 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}", &trimmed[..4], &trimmed[4..])
    } else {
        trimmed.to_owned()
    }
}

/// Zero-Path hardware-instanced `PaintQuad` circular TOTP countdown ring made from overlapping circles.
/// Avoids `PathBuilder` so viewing a TOTP item never allocates 4x MSAA full-window textures.
pub fn totp_ring(fraction: f32, urgent: bool, ring_size: f32) -> impl IntoElement {
    let pal = theme::palette();
    let track_color: Hsla = hex(pal.border).into();
    let active_color: Hsla = hex(if urgent { pal.danger } else { pal.accent_fill }).into();
    let frac = fraction.clamp(0., 1.);

    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            const TICKS: usize = 48;
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            let cx = f32::from(bounds.origin.x) + w * 0.5;
            let cy = f32::from(bounds.origin.y) + h * 0.5;
            let dot_d = (w.min(h) * 0.11).clamp(2.3, 3.5);
            let dot_r = dot_d * 0.5;
            let r = (w.min(h) * 0.5 - dot_r - 1.0).max(3.);
            let lit = frac * TICKS as f32;

            for i in 0..TICKS {
                let theta = -std::f32::consts::FRAC_PI_2 + (i as f32 / TICKS as f32) * TAU;
                let strength = (lit - i as f32).clamp(0., 1.);
                let col = if strength <= 0.02 {
                    track_color
                } else if strength >= 0.98 {
                    active_color
                } else {
                    lerp_hsla(track_color, active_color, strength)
                };
                let mut quad = fill(
                    Bounds::new(
                        point(
                            px(cx + r * theta.cos() - dot_r),
                            px(cy + r * theta.sin() - dot_r),
                        ),
                        size(px(dot_d), px(dot_d)),
                    ),
                    col,
                );
                quad.corner_radii = Corners::all(px(dot_r));
                window.paint_quad(quad);
            }
        },
    )
    .size(px(ring_size))
    .flex_shrink_0()
}

/// Zero-Path hardware-instanced `PaintQuad` orbital spinner for active sync/network jobs.
pub fn sync_spinner(angle_rad: f32, spinner_size: f32, color: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            paint_orbital_dots(bounds, angle_rad, color, window);
        },
    )
    .size(px(spinner_size))
    .flex_shrink_0()
}

/// Floating bottom-center animated Toast pill with live countdown bar.
pub fn toast_pill(
    frame: &ToastFrame<'_>,
    on_dismiss: impl Fn(&mut Window, &mut App) + 'static,
) -> Div {
    let pal = theme::palette();
    let (color, code) = match frame.toast.kind {
        ToastKind::Success => (pal.success, glyph::CHECK),
        ToastKind::Info => (pal.info, glyph::INFO),
        ToastKind::Warning => (pal.warning, glyph::WARNING),
        ToastKind::Error => (pal.danger, glyph::ERROR),
    };
    let y_offset = 26. * (1. - frame.progress);
    let opacity = clamp_opacity(frame.progress);
    let bar_pct = (frame.bar_fraction * 100.).clamp(0., 100.);

    let display_text = if let Some(secs) = frame.remaining_secs {
        // Show crisp live ticking countdown on clipboard toasts.
        let prefix = frame
            .toast
            .message
            .split('·')
            .next()
            .unwrap_or(&frame.toast.message)
            .trim();
        format!("{prefix} · {secs}s 后清除剪贴板")
    } else {
        frame.toast.message.clone()
    };

    div()
        .absolute()
        .bottom(px(20. - y_offset))
        .left_0()
        .right_0()
        .flex()
        .justify_center()
        .opacity(opacity)
        .child(
            elevated_card()
                .occlude()
                .overflow_hidden()
                .min_w(px(240.))
                .max_w(px(480.))
                .flex()
                .flex_col()
                .child(
                    div()
                        .px(px(14.))
                        .py(px(10.))
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .size(px(22.))
                                .rounded(px(radius::PILL))
                                .bg(pal.tint(color))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_color(hex(color))
                                .child(glyph_icon(code, 12.)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(font::CAPTION))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(hex(pal.text))
                                .child(display_text),
                        )
                        .child(
                            div()
                                .id("dismiss-toast")
                                .cursor_pointer()
                                .size(px(22.))
                                .rounded(px(radius::SM))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_color(hex(pal.text_muted))
                                .hover(move |s| s.bg(hex(pal.hover)).text_color(hex(pal.text)))
                                .child(glyph_icon(glyph::CLOSE, 10.))
                                .on_click(move |_, window, cx| on_dismiss(window, cx)),
                        ),
                )
                .child(
                    div().h(px(2.5)).w_full().bg(hex(pal.border_subtle)).child(
                        div()
                            .h_full()
                            .w(gpui::relative(bar_pct / 100.))
                            .bg(hex(color)),
                    ),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength_points_use_only_the_five_sdk_levels() {
        for dark in [true, false] {
            let grades = [0, 1, 2, 3, 4].map(|level| strength_grade(level, dark));
            assert_eq!(grades.map(|g| g.0), ["0", "25", "50", "75", "100"]);
            assert!(grades.windows(2).all(|pair| pair[0].1 != pair[1].1));
            assert_eq!(strength_grade(u8::MAX, dark), grades[4]);
        }
    }

    #[test]
    fn format_totp_groups_six_and_eight_digit_codes() {
        assert_eq!(format_totp("482913"), "482 913");
        assert_eq!(format_totp("12345678"), "1234 5678");
        assert_eq!(format_totp("ABC"), "ABC");
    }
}
