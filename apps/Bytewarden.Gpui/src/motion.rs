use std::time::{Duration, Instant};

use crate::ui::tokens::size;

pub const PANEL: f32 = 228.;
pub const SIDEBAR_OPEN_TIME: Duration = Duration::from_millis(230);
pub const SIDEBAR_CLOSE_TIME: Duration = Duration::from_millis(180);
pub const CONTENT_TIME: Duration = Duration::from_millis(167);

/// Choose panes from the window, never the animated rail width. Opening the
/// drawer must not hide the item being viewed, even right at a breakpoint.
pub fn nav_compact(viewport_width: gpui::Pixels) -> bool {
    viewport_width < gpui::px(860.)
}

pub fn vault_compact(viewport_width: gpui::Pixels) -> bool {
    viewport_width < gpui::px(640.)
}

#[derive(Clone, Copy, Debug)]
pub struct VaultLayout {
    pub single: bool,
    pub list_width: f32,
    pub detail_width: f32,
    pub show_menu: bool,
}

impl VaultLayout {
    pub fn new(viewport: gpui::Pixels, reserved: f32, preferred: f32) -> Self {
        let width = f32::from(viewport);
        let single = vault_compact(viewport);
        let available = width - reserved;
        let list_width = if single {
            width
        } else {
            Self::constrain(viewport, reserved, preferred)
        };
        Self {
            single,
            list_width,
            detail_width: if single {
                width
            } else {
                available - list_width - size::SPLITTER
            },
            show_menu: reserved < 1.,
        }
    }

    /// A temporary squeeze must not overwrite the width saved by a real drag.
    pub fn constrain(viewport: gpui::Pixels, reserved: f32, preferred: f32) -> f32 {
        let min = if nav_compact(viewport) {
            size::LIST_MIN
        } else {
            264.
        };
        let max = (f32::from(viewport) - reserved - size::DETAIL_MIN - size::SPLITTER)
            .clamp(min, size::LIST_MAX);
        preferred.clamp(min, max)
    }
}

pub struct NavigationFrame {
    pub width: f32,
    pub reserved_width: f32,
    pub overlay: bool,
    pub animating: bool,
}

#[derive(Default)]
pub struct Sidebar {
    wide_collapsed: bool,
    compact_expanded: bool,
    current: Option<Tween>,
    was_compact: Option<bool>,
}

impl Sidebar {
    pub fn expanded(&self, compact: bool) -> bool {
        if compact {
            self.compact_expanded
        } else {
            !self.wide_collapsed
        }
    }

    pub fn frame(&mut self, compact: bool, now: Instant, animate: bool) -> NavigationFrame {
        // Snap at a mode change: a closing drawer cannot briefly reserve 228 DIP
        // or obscure the content after resizing across the breakpoint.
        if self.was_compact.replace(compact) != Some(compact) {
            self.current = None;
            self.compact_expanded = false;
        }
        let (width, animating) = self.width(compact, now, animate);
        NavigationFrame {
            width,
            reserved_width: if compact { 0. } else { width },
            overlay: compact && width > 0.1,
            animating,
        }
    }

    fn width(&mut self, compact: bool, now: Instant, animate: bool) -> (f32, bool) {
        let target = if self.expanded(compact) { PANEL } else { 0. };
        let Some(previous) = self.current else {
            self.current = Some(Tween::settled(target, now));
            return (target, false);
        };
        if !animate {
            self.current = Some(Tween::settled(target, now));
            return (target, false);
        }
        if previous.to != target {
            self.current = Some(Tween::navigation(previous.sample(now).0, target, now));
        }
        self.current.expect("sidebar tween initialized").sample(now)
    }

    pub fn dismiss(&mut self) -> bool {
        std::mem::replace(&mut self.compact_expanded, false)
    }

    pub fn toggle(&mut self, compact: bool) {
        if compact {
            self.compact_expanded = !self.compact_expanded;
        } else {
            self.wide_collapsed = !self.wide_collapsed;
        }
    }
}

#[derive(Clone, Copy)]
enum Curve {
    Fluent,
    Navigation,
}

#[derive(Clone, Copy)]
pub struct Tween {
    from: f32,
    to: f32,
    start: Instant,
    duration: Duration,
    curve: Curve,
}

impl Tween {
    pub fn new(from: f32, to: f32, start: Instant, duration: Duration) -> Self {
        Self {
            from,
            to,
            start,
            duration,
            curve: Curve::Fluent,
        }
    }

    fn navigation(from: f32, to: f32, now: Instant) -> Self {
        Self {
            from,
            to,
            start: now,
            duration: if to >= from {
                SIDEBAR_OPEN_TIME
            } else {
                SIDEBAR_CLOSE_TIME
            },
            curve: Curve::Navigation,
        }
    }

    fn settled(value: f32, now: Instant) -> Self {
        Self::new(value, value, now, Duration::ZERO)
    }

    pub fn sample(self, now: Instant) -> (f32, bool) {
        let elapsed = now.saturating_duration_since(self.start);
        if elapsed >= self.duration || self.from == self.to {
            return (self.to, false);
        }
        let progress = elapsed.as_secs_f32() / self.duration.as_secs_f32();
        let eased = match self.curve {
            Curve::Navigation => navigation_curve(progress),
            Curve::Fluent if self.to >= self.from => entrance(progress),
            Curve::Fluent => exit(progress),
        };
        (self.from + (self.to - self.from) * eased, true)
    }
}

// WinUI 2.7 SplitView's KeySpline="0.1,0.9 0.2,1.0". Here x(s)=0.3s+0.7s³
// has a derivative >= 0.3, so six bounded Newton steps recover s across [0,1]
// without allocations, a frame timer, or an unbounded convergence loop.
fn navigation_curve(progress: f32) -> f32 {
    let x = progress.clamp(0., 1.);
    let mut s = x;
    for _ in 0..6 {
        s -= (s * (0.3 + 0.7 * s * s) - x) / (0.3 + 2.1 * s * s);
    }
    s * (2.7 + s * (-2.4 + 0.7 * s))
}

// Fluent's entering curve is cubic-bezier(0, 0, 0, 1). Its x(s)=s³,
// so the inverse is one cube root; evaluate the Bezier y(s) directly.
// https://learn.microsoft.com/windows/apps/design/motion/timing-and-easing
fn entrance(progress: f32) -> f32 {
    let parameter = progress.clamp(0., 1.).cbrt();
    parameter * parameter * (3. - 2. * parameter)
}

// Fluent's exit curve is cubic-bezier(1, 0, 1, 1): x(s)=1-(1-s)³.
fn exit(progress: f32) -> f32 {
    let parameter = 1. - (1. - progress.clamp(0., 1.)).cbrt();
    parameter * parameter * (3. - 2. * parameter)
}

/// Use the Windows Accessibility → Visual effects → Animation effects preference.
#[cfg(windows)]
pub fn effects_enabled() -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(action: u32, param: u32, value: *mut i32, flags: u32) -> i32;
    }
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    let mut enabled = 0;
    // This SPI action writes exactly one Win32 BOOL to our valid out pointer.
    unsafe {
        SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &mut enabled, 0) != 0 && enabled != 0
    }
}

#[cfg(not(windows))]
pub fn effects_enabled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pane_breakpoints_and_resize_preserve_the_detail_column() {
        for width in [420, 639, 640, 641, 800, 859, 860, 861, 1120, 1600] {
            let viewport = gpui::px(width as f32);
            assert_eq!(nav_compact(viewport), width < 860);
            assert_eq!(vault_compact(viewport), width < 640);
            for reserved in [0., if width >= 860 { PANEL } else { 0. }] {
                for preferred in [120., 248., 304., 460., 520.] {
                    let layout = VaultLayout::new(viewport, reserved, preferred);
                    if width < 640 {
                        assert_eq!(layout.list_width, width as f32);
                        assert_eq!(layout.detail_width, width as f32);
                    } else {
                        assert!(layout.detail_width >= size::DETAIL_MIN);
                        assert!((size::LIST_MIN..=size::LIST_MAX).contains(&layout.list_width));
                        assert_eq!(
                            reserved + layout.list_width + size::SPLITTER + layout.detail_width,
                            width as f32
                        );
                    }
                }
            }
        }
        assert_eq!(
            VaultLayout::new(gpui::px(860.), PANEL, 304.).list_width,
            304.
        );
        assert_eq!(
            VaultLayout::new(gpui::px(860.), PANEL, 460.).list_width,
            311.
        );
    }

    #[test]
    fn sidebar_animates_and_reverses_from_its_current_position() {
        let mut bar = Sidebar::default();
        let now = Instant::now();
        let open = bar.frame(false, now, true);
        assert_eq!((open.width, open.reserved_width), (PANEL, PANEL));
        bar.toggle(false);
        assert!(bar.frame(false, now, true).animating);
        let middle = now + SIDEBAR_CLOSE_TIME / 2;
        let closing = bar.frame(false, middle, true);
        assert!(closing.animating && (0.0..PANEL).contains(&closing.width));
        assert_eq!(closing.width, closing.reserved_width);
        assert!((closing.width - PANEL * (1. - navigation_curve(0.5))).abs() < 0.001);
        bar.toggle(false);
        assert_eq!(bar.frame(false, middle, true).width, closing.width);
        assert_eq!(
            bar.frame(false, middle + SIDEBAR_OPEN_TIME, true).width,
            PANEL
        );
    }

    #[test]
    fn drawer_never_moves_content_and_dismissal_can_reverse_in_flight() {
        let now = Instant::now();
        let mut bar = Sidebar::default();
        let closed = bar.frame(true, now, true);
        assert_eq!((closed.width, closed.reserved_width), (0., 0.));
        assert!(!closed.overlay && !closed.animating);
        bar.toggle(true);
        bar.frame(true, now, true);
        let middle = now + SIDEBAR_OPEN_TIME / 2;
        let open = bar.frame(true, middle, true);
        assert!(open.overlay && open.animating && (0.0..PANEL).contains(&open.width));
        assert_eq!(open.reserved_width, 0.);
        assert!(bar.dismiss());
        assert!(!bar.dismiss());
        assert_eq!(bar.frame(true, middle, true).width, open.width);
        let closed = bar.frame(true, middle + SIDEBAR_CLOSE_TIME, true);
        assert_eq!((closed.width, closed.reserved_width), (0., 0.));
        assert!(!closed.overlay && !closed.animating);
    }

    #[test]
    fn crossing_drawer_breakpoint_restores_wide_preference_without_ghost_rail() {
        let now = Instant::now();
        let mut bar = Sidebar::default();
        bar.frame(false, now, false);
        bar.toggle(false);
        assert_eq!(bar.frame(false, now, false).reserved_width, 0.);
        assert_eq!(bar.frame(true, now, true).width, 0.);
        bar.toggle(true);
        let drawer = bar.frame(true, now, false);
        assert_eq!((drawer.width, drawer.reserved_width), (PANEL, 0.));
        assert!(!drawer.animating && drawer.overlay);
        assert_eq!(bar.frame(false, now, true).width, 0.);
        assert_eq!(bar.frame(true, now, true).width, 0.);
        bar.frame(false, now, false);
        bar.toggle(false);
        assert_eq!(bar.frame(false, now, false).width, PANEL);
    }

    #[test]
    fn navigation_spline_matches_winui_template_parametric_samples() {
        for step in 0..=1000 {
            let s = step as f32 / 1000.;
            let r = 1. - s;
            let x = 3. * r * r * s * 0.1 + 3. * r * s * s * 0.2 + s * s * s;
            let y = 3. * r * r * s * 0.9 + 3. * r * s * s + s * s * s;
            assert!((navigation_curve(x) - y).abs() < 0.000002, "s={s}");
        }
        let now = Instant::now();
        let opening = Tween::navigation(0., PANEL, now);
        let closing = Tween::navigation(PANEL, 0., now);
        assert!(
            opening
                .sample(now + SIDEBAR_OPEN_TIME - Duration::from_nanos(1))
                .1
        );
        assert_eq!(opening.sample(now + SIDEBAR_OPEN_TIME), (PANEL, false));
        assert_eq!(closing.sample(now + SIDEBAR_CLOSE_TIME), (0., false));
    }

    #[test]
    fn fluent_entrance_and_exit_curves_are_monotone_with_exact_endpoints() {
        assert_eq!(entrance(0.), 0.);
        assert_eq!(entrance(1.), 1.);
        assert_eq!(exit(0.), 0.);
        assert_eq!(exit(1.), 1.);
        let mut previous_entrance = 0.;
        let mut previous_exit = 0.;
        for frame in 0..=1000 {
            let progress = frame as f32 / 1000.;
            let entering = entrance(progress);
            let leaving = exit(progress);
            assert!((previous_entrance..=1.).contains(&entering));
            assert!((previous_exit..=1.).contains(&leaving));
            previous_entrance = entering;
            previous_exit = leaving;
        }
        assert!((entrance(0.015625) - 0.15625).abs() < 0.00001);
        assert!((entrance(0.125) - 0.5).abs() < 0.00001);
        assert!((exit(0.5) - 0.110118).abs() < 0.00001);
    }

    #[test]
    fn fluent_curves_match_independent_parametric_bezier_samples() {
        // Evaluate Bernstein basis at known parameters; no inverse or production
        // easing helper is used to derive the expected curve ordinates.
        for step in 0..=1000 {
            let s = step as f32 / 1000.;
            let remaining = 1. - s;
            let y = 3. * remaining * s * s + s * s * s;
            let entering_x = s * s * s;
            let exiting_x = 1. - remaining * remaining * remaining;
            assert!((entrance(entering_x) - y).abs() < 0.00001);
            // The x=1 cusp magnifies f32 quantization of the input.
            assert!((exit(exiting_x) - y).abs() < 0.00003);
        }
    }

    #[test]
    fn content_ramps_up_then_stops_requesting_frames() {
        let now = Instant::now();
        let fade = Tween::new(0.55, 1., now, CONTENT_TIME);
        assert_eq!(fade.sample(now), (0.55, true));
        assert!((0.55..1.).contains(&fade.sample(now + CONTENT_TIME / 2).0));
        assert_eq!(fade.sample(now + CONTENT_TIME), (1., false));
    }
}
