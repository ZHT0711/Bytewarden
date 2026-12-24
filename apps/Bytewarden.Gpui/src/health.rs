//! Zero-Retention Vault Security Health & Password Breach Audit Page.
//!
//! Runs a single-pass native audit inside `bytewarden-core` without per-item FFI JSON
//! serialization or `DisplayField` allocations, and renders findings through GPUI's
//! `uniform_list` virtualizer so page transitions, hover highlights, and scrolling stay
//! O(1) per frame even on multi-thousand-item vaults.

use std::rc::Rc;

use bytewarden_core::desktop::{HealthFinding, HealthIssue, HealthReport, Request, Session};
use gpui::{
    AnyElement, Context, Div, FontWeight, SharedString, UniformListScrollHandle, div, prelude::*,
    px, uniform_list,
};

use crate::{
    Page, VaultPreview,
    theme::{self, hex},
    ui::{
        components::{
            BtnVariant, btn, glyph_icon, icon_btn, info_bar, make_tooltip, selection_mark,
            surface_card, toggle_switch_animated,
        },
        toast::ToastKind,
        tokens::{font, glyph, radius, size, space},
    },
    vault_list::Filter,
};

const MAX_INLINE_ISSUES: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HealthFilter {
    Expiry,
    All,
    Compromised,
    Weak,
    Reused,
    MissingTwoFactor,
    InsecureHttp,
    Stale,
}

impl HealthFilter {
    pub const ALL: [(Self, &'static str); 8] = [
        (Self::All, "全部风险"),
        (Self::Compromised, "已知泄露"),
        (Self::Weak, "弱密码"),
        (Self::Reused, "重复密码"),
        (Self::MissingTwoFactor, "未开 2FA"),
        (Self::InsecureHttp, "HTTP 明文"),
        (Self::Stale, "超一年未换"),
        (Self::Expiry, "密钥到期"),
    ];

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|(filter, _)| *filter == self)
            .unwrap_or(0)
    }
}

fn issue_label(issue: HealthIssue) -> String {
    match issue {
        HealthIssue::Compromised(n) => format!("已泄露 ({n} 次)"),
        HealthIssue::Weak => "弱密码".into(),
        HealthIssue::Reused(n) => format!("重复使用 ({n} 处)"),
        HealthIssue::MissingTwoFactor => "未启用 2FA / 通行密钥".into(),
        HealthIssue::InsecureHttp => "不安全 HTTP 链接".into(),
        HealthIssue::Stale => "超过 1 年未更换".into(),
        HealthIssue::TokenExpiry(days) => match days {
            ..0 => format!("密钥已过期 {} 天", days.unsigned_abs()),
            0 => "密钥今天到期".into(),
            _ => format!("密钥还有 {days} 天到期"),
        },
    }
}

fn issue_matches(issue: HealthIssue, filter: HealthFilter) -> bool {
    match filter {
        HealthFilter::All => true,
        HealthFilter::Compromised => matches!(issue, HealthIssue::Compromised(_)),
        HealthFilter::Weak => matches!(issue, HealthIssue::Weak),
        HealthFilter::Reused => matches!(issue, HealthIssue::Reused(_)),
        HealthFilter::MissingTwoFactor => matches!(issue, HealthIssue::MissingTwoFactor),
        HealthFilter::InsecureHttp => matches!(issue, HealthIssue::InsecureHttp),
        HealthFilter::Stale => matches!(issue, HealthIssue::Stale),
        HealthFilter::Expiry => matches!(issue, HealthIssue::TokenExpiry(_)),
    }
}

fn is_high_severity(issue: HealthIssue) -> bool {
    matches!(
        issue,
        HealthIssue::Compromised(_)
            | HealthIssue::Weak
            | HealthIssue::Reused(_)
            | HealthIssue::TokenExpiry(..=0)
    )
}

fn filter_count(filter: HealthFilter, report: &HealthReport, expiry_count: usize) -> Option<usize> {
    Some(match filter {
        HealthFilter::All => report.findings.len(),
        HealthFilter::Compromised => {
            if !report.checked_breaches {
                return None;
            }
            report.compromised_count
        }
        HealthFilter::Weak => report.weak_count,
        HealthFilter::Reused => report.reused_count,
        HealthFilter::MissingTwoFactor => report.missing_2fa_count,
        HealthFilter::InsecureHttp => report.http_count,
        HealthFilter::Stale => report.stale_count,
        HealthFilter::Expiry => expiry_count,
    })
}

fn score_color(report: &HealthReport, pal: theme::Palette) -> u32 {
    if report.score >= 85 && report.compromised_count == 0 {
        pal.success
    } else if report.score >= 60 && report.compromised_count == 0 {
        pal.warning
    } else {
        pal.danger
    }
}

fn grade_label(report: &HealthReport) -> &'static str {
    if report.compromised_count > 0 {
        "发现泄露凭据 · 请立即更换"
    } else if report.score >= 90 {
        "极佳"
    } else if report.score >= 75 {
        "良好"
    } else if report.score >= 55 {
        "一般"
    } else {
        "需尽快加固"
    }
}

/// Pre-formatted immutable UI projection of a single `HealthFinding` so `uniform_list`
/// row rendering performs zero `String` allocations or `format!` calls per frame.
pub struct HealthRow {
    pub item_id: SharedString,
    pub name: SharedString,
    pub subtitle: SharedString,
    pub issues: Box<[HealthIssue]>,
    pub tooltip: Option<SharedString>,
    pub risk_summary: SharedString,
    pub high_risk: bool,
}

impl HealthRow {
    fn from_finding(finding: &HealthFinding) -> Self {
        // Keep a single ready-to-render summary. Only long findings need a
        // separate shortened label, and the tooltip retains every issue.
        let labels: Vec<_> = finding.issues.iter().copied().map(issue_label).collect();
        let high_risk = finding.issues.iter().copied().any(is_high_severity);
        let (risk_summary, tooltip) = if labels.is_empty() {
            (SharedString::from("未记录风险详情"), None)
        } else if labels.len() > MAX_INLINE_ISSUES {
            let keep = MAX_INLINE_ISSUES - 1;
            let extra = labels.len() - keep;
            let prefix = labels[..keep].join(" · ");
            (
                SharedString::from(format!("{prefix} · +{extra}")),
                Some(SharedString::from(labels.join(" · "))),
            )
        } else {
            let summary = SharedString::from(labels.join(" · "));
            let tooltip = (labels.len() > 1).then(|| summary.clone());
            (summary, tooltip)
        };

        Self {
            item_id: SharedString::from(finding.item_id.clone()),
            name: SharedString::from(finding.name.clone()),
            subtitle: SharedString::from(finding.subtitle.clone()),
            issues: finding.issues.clone().into_boxed_slice(),
            tooltip,
            risk_summary,
            high_risk,
        }
    }
}

pub struct HealthPage {
    pub scanning: bool,
    pub checking_breaches: bool,
    pub active_request: Option<Request>,
    pub filter: HealthFilter,
    pub scanned_generation: Option<u64>,
    pub report: Option<HealthReport>,
    pub rows: Vec<HealthRow>,
    expiry_count: usize,
    priority_count: usize,
    pub visible: Rc<[usize]>,
    pub scroll: UniformListScrollHandle,
    pub error: Option<String>,
    pub scan_seq: u64,
    pub overview_open: bool,
    pub breach_confirm_open: bool,
    pub breach_consent: bool,
}

impl Default for HealthPage {
    fn default() -> Self {
        Self {
            scanning: false,
            checking_breaches: false,
            active_request: None,
            filter: HealthFilter::All,
            scanned_generation: None,
            report: None,
            rows: Vec::new(),
            expiry_count: 0,
            priority_count: 0,
            visible: Rc::from([]),
            scroll: UniformListScrollHandle::new(),
            error: None,
            scan_seq: 0,
            overview_open: false,
            breach_confirm_open: false,
            breach_consent: false,
        }
    }
}

impl HealthPage {
    pub fn clear(&mut self) {
        self.scan_seq = self.scan_seq.wrapping_add(1);
        if let Some(req) = self.active_request.take() {
            req.cancel();
        }
        self.scanning = false;
        self.checking_breaches = false;
        self.filter = HealthFilter::All;
        self.scanned_generation = None;
        self.report = None;
        self.rows.clear();
        self.expiry_count = 0;
        self.priority_count = 0;
        self.visible = Rc::from([]);
        self.scroll = UniformListScrollHandle::new();
        self.error = None;
        self.overview_open = false;
        self.breach_confirm_open = false;
        self.breach_consent = false;
    }

    pub fn set_report(&mut self, generation: u64, report: HealthReport) {
        self.scanned_generation = Some(generation);
        if !report.checked_breaches && self.filter == HealthFilter::Compromised {
            self.filter = HealthFilter::All;
        }
        self.expiry_count = 0;
        self.priority_count = 0;
        self.rows = report
            .findings
            .iter()
            .map(HealthRow::from_finding)
            .inspect(|row| {
                self.priority_count += usize::from(row.high_risk);
                self.expiry_count += usize::from(
                    row.issues
                        .iter()
                        .any(|&issue| issue_matches(issue, HealthFilter::Expiry)),
                );
            })
            .collect();
        self.report = Some(report);
        self.breach_confirm_open = false;
        self.breach_consent = false;
        self.rebuild_visible();
    }

    pub fn set_filter(&mut self, filter: HealthFilter) -> bool {
        if self.filter == filter {
            return false;
        }
        self.filter = filter;
        self.rebuild_visible();
        true
    }

    fn rebuild_visible(&mut self) {
        let filter = self.filter;
        self.visible = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(idx, row)| {
                row.issues
                    .iter()
                    .any(|&issue| issue_matches(issue, filter))
                    .then_some(idx)
            })
            .collect::<Vec<_>>()
            .into();
        self.scroll = UniformListScrollHandle::new();
    }
}

fn health_detail_gutter(width: f32) -> f32 {
    if width < 440. {
        20.
    } else if width < 600. {
        28.
    } else {
        44.
    }
}

fn health_list_status(
    icon: &'static str,
    color: u32,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
) -> Div {
    let pal = theme::palette();
    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(7.))
        .px(px(16.))
        .py(px(24.))
        .child(div().text_color(hex(color)).child(glyph_icon(icon, 22.)))
        .child(
            div()
                .text_center()
                .text_size(px(font::BODY))
                .font_weight(FontWeight::MEDIUM)
                .text_color(hex(pal.text))
                .child(title.into()),
        )
        .child(
            div()
                .text_center()
                .whitespace_normal()
                .line_height(px(18.))
                .text_size(px(font::CAPTION))
                .text_color(hex(pal.text_secondary))
                .child(description.into()),
        )
}

fn health_overview_state_card(
    icon: &'static str,
    color: u32,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
) -> Div {
    let pal = theme::palette();
    surface_card()
        .p(px(20.))
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(div().text_color(hex(color)).child(glyph_icon(icon, 24.)))
        .child(
            div()
                .text_size(px(16.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(hex(pal.text))
                .child(title.into()),
        )
        .child(
            div()
                .whitespace_normal()
                .line_height(px(19.))
                .text_size(px(font::CAPTION))
                .text_color(hex(pal.text_secondary))
                .child(description.into()),
        )
}

fn health_metric(label: &'static str, value: String, color: u32) -> Div {
    let pal = theme::palette();
    div()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(hex(pal.card))
        .px(px(6.))
        .py(px(10.))
        .flex()
        .flex_col()
        .gap(px(3.))
        .child(
            div()
                .truncate()
                .text_size(px(font::MICRO))
                .text_color(hex(pal.text_muted))
                .child(label),
        )
        .child(
            div()
                .truncate()
                .text_size(px(14.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(hex(color))
                .child(value),
        )
}

fn health_status_row(icon: &'static str, color: u32, message: impl Into<SharedString>) -> Div {
    let pal = theme::palette();
    div()
        .flex()
        .items_start()
        .gap(px(7.))
        .child(
            div()
                .flex_shrink_0()
                .pt(px(1.))
                .text_color(hex(color))
                .child(glyph_icon(icon, 12.)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .whitespace_normal()
                .line_height(px(18.))
                .text_size(px(font::CAPTION))
                .text_color(hex(pal.text_secondary))
                .child(message.into()),
        )
}

fn health_privacy_card() -> Div {
    let pal = theme::palette();
    let row = |label: &'static str, description: &'static str| -> Div {
        div()
            .flex()
            .items_start()
            .gap(px(8.))
            .child(
                div()
                    .w(px(62.))
                    .flex_shrink_0()
                    .pt(px(1.))
                    .text_size(px(font::CAPTION))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(hex(pal.text_secondary))
                    .child(label),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .whitespace_normal()
                    .line_height(px(18.))
                    .text_size(px(font::CAPTION))
                    .text_color(hex(pal.text_secondary))
                    .child(description),
            )
    };
    div()
        .rounded(px(radius::CARD))
        .border_1()
        .border_color(hex(pal.border_subtle))
        .bg(hex(pal.auxiliary))
        .p(px(14.))
        .flex()
        .flex_col()
        .gap(px(9.))
        .child(
            div()
                .text_size(px(font::CAPTION))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(hex(pal.text_secondary))
                .child("检查范围与隐私"),
        )
        .child(row(
            "本机离线",
            "检查弱密码、重复密码、未启用 2FA、不安全 HTTP 链接与超一年未更新；扫描明文在完成后即刻清零。",
        ))
        .child(row(
            "可选联网",
            "只有在你打开开关并确认后，才发送 SHA-1 前 5 位匿名哈希前缀；不上传密码、用户名或站点，仅本次有效。",
        ))
}

impl VaultPreview {
    /// Start an automatic offline scan when entering or refreshing `Page::Health`,
    /// without firing inside `Render::render` or cancelling an in-flight vault operation.
    pub(crate) fn ensure_health_scan(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::Health
            || self.closing
            || !self.client.ready()
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
            || self.client.editor.is_some()
            || self.health.scanning
            || self.health.error.is_some()
            || self.health.scanned_generation == Some(self.client.overview_generation)
        {
            return;
        }
        self.start_health_scan(false, false, cx);
    }

    pub(crate) fn run_health_scan(&mut self, check_exposed: bool, cx: &mut Context<Self>) {
        if self.closing
            || !self.client.ready()
            || self.health.scanning
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
            || self.client.editor.is_some()
        {
            return;
        }
        if check_exposed && !self.health.breach_consent {
            self.health.breach_confirm_open = true;
            self.health.breach_consent = false;
            cx.notify();
            return;
        }
        self.start_health_scan(check_exposed, true, cx);
    }

    fn cancel_health_scan(&mut self, cx: &mut Context<Self>) {
        self.health.scan_seq = self.health.scan_seq.wrapping_add(1);
        if let Some(req) = self.health.active_request.take() {
            req.cancel();
        }
        self.health.scanning = false;
        self.health.checking_breaches = false;
        cx.notify();
    }

    fn start_health_scan(&mut self, check_exposed: bool, notify_now: bool, cx: &mut Context<Self>) {
        if self.closing
            || !self.client.ready()
            || self.health.scanning
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
            || self.client.editor.is_some()
        {
            return;
        }
        let generation = self.client.overview_generation;
        let scan_seq = self.health.scan_seq.wrapping_add(1);
        self.health.scan_seq = scan_seq;
        let req = Request::begin();
        self.health.scanning = true;
        self.health.checking_breaches = check_exposed;
        self.health.active_request = Some(req);
        self.health.error = None;
        self.health.breach_confirm_open = false;
        self.health.breach_consent = false;
        if notify_now {
            cx.notify();
        }
        let bg = cx.background_executor().clone();

        cx.spawn(async move |weak, app| {
            let result = bg
                .spawn(async move { req.audit_logins(check_exposed) })
                .await;
            let _ = weak.update(app, |this, cx| {
                if this.health.scan_seq != scan_seq {
                    return;
                }
                this.health.scanning = false;
                this.health.checking_breaches = false;
                this.health.active_request = None;
                if this.client.state() != Session::Unlocked
                    || this.client.overview_generation != generation
                {
                    cx.notify();
                    return;
                }
                match result {
                    Ok(report) => {
                        this.health.set_report(generation, report);
                    }
                    Err(err) if err.code() == "cancelled" => {}
                    Err(err) => {
                        this.health.error = Some(crate::client::status_text(&err));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn health_current_report(&self) -> Option<&HealthReport> {
        if self.client.state() != Session::Unlocked {
            return None;
        }
        self.health
            .report
            .as_ref()
            .filter(|_| self.health.scanned_generation == Some(self.client.overview_generation))
    }

    fn open_health_item(&mut self, item_id: &str, cx: &mut Context<Self>) {
        if self.page != Page::Health
            || self.closing
            || self.client.editor.is_some()
            || self.client.form.is_some()
            || !self.client.ready()
            || self.client.state() != Session::Unlocked
        {
            return;
        }
        let generation = self.client.overview_generation;
        if self.health.scanned_generation != Some(generation) {
            return;
        }
        let belongs_to_report = self.health.report.as_ref().is_some_and(|report| {
            report
                .findings
                .iter()
                .any(|finding| finding.item_id == item_id)
        });
        if !belongs_to_report {
            return;
        }
        let (index, target_filter) = {
            let Some(overview) = self.client.overview.as_ref() else {
                return;
            };
            let Some(index) = overview.items.iter().position(|item| item.id == item_id) else {
                return;
            };
            let target_filter = if overview.items[index].archived {
                Filter::Archived
            } else {
                Filter::All
            };
            (index, target_filter)
        };
        self.filter = target_filter;
        self.client.selected_folder = None;
        self.query.clear();
        self.client.search.update(cx, |input, cx| input.set("", cx));
        self.invalidate_query();
        self.health.overview_open = false;
        self.health.breach_confirm_open = false;
        self.health.breach_consent = false;
        self.choose_item(index, cx);
    }

    fn return_to_health_overview(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::Health || self.client.editor.is_some() {
            return;
        }
        self.close_detail();
        self.health.overview_open = true;
        cx.notify();
    }

    fn render_health_consent_panel(
        &self,
        now: std::time::Instant,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let pal = theme::palette();
        let can_consent = !self.health.scanning
            && !self.closing
            && self.client.ready()
            && self.client.state() == Session::Unlocked
            && self.client.overview.is_some()
            && self.client.editor.is_none();
        let can_confirm = can_consent && self.health.breach_consent;
        let consent_id: gpui::ElementId = "health-breach-consent".into();
        let consent_progress =
            self.ui
                .toggle_progress(&consent_id, self.health.breach_consent, now, self.animate);

        div()
            .id("health-breach-consent-panel")
            .flex_shrink_0()
            .p(px(10.))
            .rounded(px(radius::CARD))
            .bg(hex(pal.auxiliary))
            .border_1()
            .border_color(hex(pal.border_subtle))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(hex(pal.text))
                            .child("联网泄露核验"),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(font::MICRO))
                            .text_color(hex(pal.text_muted))
                            .child("仅本次有效"),
                    ),
            )
            .child(
                div()
                    .whitespace_normal()
                    .line_height(px(16.))
                    .text_size(px(font::MICRO))
                    .text_color(hex(pal.text_secondary))
                    .child(
                        "仅发送 SHA-1 前 5 位哈希前缀至 HIBP，不上传密码、用户名或站点；未经确认不会联网。",
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.text))
                            .child("允许本次联网核验"),
                    )
                    .child(
                        toggle_switch_animated(
                            "health-breach-consent",
                            self.health.breach_consent,
                            consent_progress,
                        )
                        .when(can_consent, |switch| {
                            switch.on_click(cx.listener(|this, _, _, cx| {
                                if this.client.editor.is_some() || !this.client.ready() {
                                    return;
                                }
                                let next = !this.health.breach_consent;
                                this.health.breach_consent = next;
                                this.ui.animate_toggle(
                                    "health-breach-consent",
                                    next,
                                    this.animate,
                                );
                                cx.notify();
                            }))
                        })
                        .when(!can_consent, |switch| {
                            switch.opacity(0.45).cursor_default()
                        }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        btn("health-breach-confirm", BtnVariant::Primary)
                            .h(px(28.))
                            .px(px(10.))
                            .text_size(px(font::CAPTION))
                            .child("确认核验")
                            .when(can_confirm, |button| {
                                button.on_click(cx.listener(|this, _, _, cx| {
                                    if this.health.breach_consent {
                                        this.run_health_scan(true, cx);
                                    }
                                }))
                            })
                            .when(!can_confirm, |button| {
                                button.opacity(0.45).cursor_default()
                            }),
                    )
                    .child(
                        btn("health-breach-cancel", BtnVariant::Subtle)
                            .h(px(28.))
                            .px(px(8.))
                            .text_size(px(font::CAPTION))
                            .child("取消")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.health.breach_confirm_open = false;
                                this.health.breach_consent = false;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_health_list_pane(
        &self,
        layout: crate::motion::VaultLayout,
        now: std::time::Instant,
        cx: &mut Context<Self>,
    ) -> Div {
        let pal = theme::palette();
        let narrow = layout.single;
        let unlocked = self.client.state() == Session::Unlocked && self.client.overview.is_some();
        let ready = unlocked && self.client.ready() && !self.closing;
        let editing = self.client.editor.is_some();
        let report = self.health_current_report();
        let offline_scanning = self.health.scanning && !self.health.checking_breaches;
        let online_scanning = self.health.scanning && self.health.checking_breaches;

        let offline_enabled = offline_scanning || (ready && !self.health.scanning && !editing);
        let online_enabled = online_scanning || (ready && !self.health.scanning && !editing);
        let offline_label = if offline_scanning {
            "取消扫描"
        } else {
            "离线重扫"
        };
        let online_label = if online_scanning {
            "取消核验"
        } else {
            "联网核验"
        };
        let offline_tip = if offline_scanning {
            "取消本次离线扫描"
        } else if editing {
            "请先保存或取消编辑，避免丢失草稿"
        } else if self.health.scanning {
            "正在核验，请等待或先取消联网核验"
        } else {
            "仅在本机离线重新体检，明文扫描后即刻清零"
        };
        let online_tip = if online_scanning {
            "取消本次联网核验"
        } else if editing {
            "请先保存或取消编辑，避免丢失草稿"
        } else if self.health.scanning {
            "正在扫描，请等待或先取消离线扫描"
        } else {
            "查看隐私说明并确认后进行 k-匿名泄露核验"
        };

        let offline_button = btn(
            if offline_scanning {
                "health-cancel"
            } else {
                "health-rescan"
            },
            if offline_scanning {
                BtnVariant::Subtle
            } else {
                BtnVariant::Secondary
            },
        )
        .h(px(28.))
        .px(px(6.))
        .gap(px(4.))
        .text_size(px(font::CAPTION))
        .child(glyph_icon(
            if offline_scanning {
                glyph::CLOSE
            } else {
                glyph::SYNC
            },
            11.,
        ))
        .child(offline_label)
        .tooltip(move |_, cx| make_tooltip(offline_tip, None, cx))
        .when(!offline_enabled, |button| {
            button.opacity(0.45).cursor_default()
        })
        .when(offline_enabled, |button| {
            button.on_click(cx.listener(|this, _, _, cx| {
                if this.health.scanning && !this.health.checking_breaches {
                    this.cancel_health_scan(cx);
                } else {
                    this.run_health_scan(false, cx);
                }
            }))
        });

        let online_button = btn(
            if online_scanning {
                "health-cancel"
            } else {
                "health-breach-scan"
            },
            if online_scanning {
                BtnVariant::Subtle
            } else {
                BtnVariant::Tinted
            },
        )
        .h(px(28.))
        .px(px(6.))
        .gap(px(4.))
        .text_size(px(font::CAPTION))
        .child(glyph_icon(glyph::SHIELD, 11.))
        .child(online_label)
        .tooltip(move |_, cx| make_tooltip(online_tip, None, cx))
        .when(!online_enabled, |button| {
            button.opacity(0.45).cursor_default()
        })
        .when(online_enabled, |button| {
            button.on_click(cx.listener(|this, _, _, cx| {
                if this.health.scanning && this.health.checking_breaches {
                    this.cancel_health_scan(cx);
                } else if this.client.editor.is_none() {
                    this.health.breach_confirm_open = !this.health.breach_confirm_open;
                    this.health.breach_consent = false;
                    cx.notify();
                }
            }))
        });

        let header = div()
            .h(px(size::PANE_HEADER))
            .flex_shrink_0()
            .px(px(10.))
            .border_b_1()
            .border_color(hex(pal.border))
            .flex()
            .items_center()
            .gap(px(6.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(hex(pal.text))
                    .child("安全体检"),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .flex_shrink_0()
                    .child(offline_button)
                    .child(online_button),
            );

        let active_idx = self.health.filter.index();
        let active_label = HealthFilter::ALL[active_idx].1;
        let active_count = report
            .and_then(|rep| filter_count(self.health.filter, rep, self.health.expiry_count))
            .map(|count| count.to_string())
            .or_else(|| {
                (self.health.filter == HealthFilter::Compromised && report.is_some())
                    .then(|| "未核验".to_owned())
            });
        let prev_idx = (active_idx + HealthFilter::ALL.len() - 1) % HealthFilter::ALL.len();
        let next_idx = (active_idx + 1) % HealthFilter::ALL.len();
        let filters_enabled = !editing;

        let filter_bar = div()
            .flex_shrink_0()
            .px(px(12.))
            .pt(px(8.))
            .pb(px(8.))
            .border_b_1()
            .border_color(hex(pal.border_subtle))
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .h(px(22.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(font::MICRO))
                                    .text_color(hex(pal.text_muted))
                                    .child("风险类别"),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(font::MICRO))
                                    .text_color(hex(pal.text_muted))
                                    .child(format!(
                                        "{} / {}",
                                        active_idx + 1,
                                        HealthFilter::ALL.len()
                                    )),
                            ),
                    )
                    .when(narrow, |bar| {
                        bar.child(
                            btn("health-open-overview", BtnVariant::Subtle)
                                .h(px(22.))
                                .px(px(6.))
                                .gap(px(3.))
                                .text_size(px(font::MICRO))
                                .child("体检报告")
                                .child(glyph_icon(glyph::CHEVRON_RIGHT, 10.))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if this.client.editor.is_none() {
                                        this.health.breach_confirm_open = false;
                                        this.health.breach_consent = false;
                                        this.health.overview_open = true;
                                        cx.notify();
                                    }
                                })),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        icon_btn("health-filter-prev", glyph::BACK, "上一风险类别", None)
                            .when(filters_enabled, |button| {
                                button.on_click(cx.listener(move |this, _, _, cx| {
                                    if this.client.editor.is_none()
                                        && this.health.set_filter(HealthFilter::ALL[prev_idx].0)
                                    {
                                        cx.notify();
                                    }
                                }))
                            })
                            .when(!filters_enabled, |button| {
                                button.opacity(0.45).cursor_default()
                            }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h(px(28.))
                            .px(px(8.))
                            .rounded(px(radius::CONTROL))
                            .bg(pal.tint(pal.accent_fill))
                            .border_1()
                            .border_color(pal.tint_border(pal.accent_fill))
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(4.))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(font::CAPTION))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(hex(pal.accent_text))
                                    .child(active_label),
                            )
                            .when_some(active_count, |center, count| {
                                center.child(
                                    div()
                                        .flex_shrink_0()
                                        .text_size(px(font::MICRO))
                                        .text_color(hex(pal.text_secondary))
                                        .child(format!("({count})")),
                                )
                            }),
                    )
                    .child(
                        icon_btn(
                            "health-filter-next",
                            glyph::CHEVRON_RIGHT,
                            "下一风险类别",
                            None,
                        )
                        .when(filters_enabled, |button| {
                            button.on_click(cx.listener(move |this, _, _, cx| {
                                if this.client.editor.is_none()
                                    && this.health.set_filter(HealthFilter::ALL[next_idx].0)
                                {
                                    cx.notify();
                                }
                            }))
                        })
                        .when(!filters_enabled, |button| {
                            button.opacity(0.45).cursor_default()
                        }),
                    ),
            );

        let error = self.health.error.clone();
        let visible_count = self.health.visible.len();
        let body = match report {
            None => {
                let (icon, color, title, description) = if self.health.checking_breaches {
                    (
                        glyph::SHIELD,
                        pal.info,
                        "正在核验已知泄露库…",
                        "仅发送匿名哈希前缀，未上传密码或账户信息。",
                    )
                } else if self.health.scanning {
                    (
                        glyph::SHIELD,
                        pal.accent_text,
                        "正在本机离线体检…",
                        "评估密码强度、重复使用、2FA 与网址安全，明文扫描后即刻清零。",
                    )
                } else if !self.client.ready() || !unlocked {
                    (
                        glyph::SYNC,
                        pal.text_muted,
                        "正在准备安全体检…",
                        "等待保险库就绪后将在本机离线评估，不会自动联网。",
                    )
                } else if self.health.error.is_some() {
                    (
                        glyph::WARNING,
                        pal.warning,
                        "上次体检未完成",
                        "点击上方「离线重扫」重试；不会自动发起联网核验。",
                    )
                } else {
                    (
                        glyph::SHIELD,
                        pal.accent_text,
                        "等待运行安全体检",
                        "点击上方「离线重扫」生成报告，默认纯离线评估。",
                    )
                };
                health_list_status(icon, color, title, description)
            }
            Some(rep) => {
                if visible_count == 0 {
                    if self.health.filter == HealthFilter::Compromised && !rep.checked_breaches {
                        let can_breach_cta = ready && !editing && !self.health.scanning;
                        health_list_status(
                            glyph::SHIELD,
                            pal.accent_text,
                            "尚未联网核验",
                            "确认隐私说明后可主动检查已知泄露，未经确认不会联网。",
                        )
                        .child(
                            btn("health-empty-breach", BtnVariant::Tinted)
                                .h(px(28.))
                                .px(px(10.))
                                .text_size(px(font::CAPTION))
                                .child("去核验")
                                .when(can_breach_cta, |button| {
                                    button.on_click(cx.listener(|this, _, _, cx| {
                                        if this.client.editor.is_none()
                                            && this.client.ready()
                                            && !this.health.scanning
                                        {
                                            this.health.breach_confirm_open = true;
                                            this.health.breach_consent = false;
                                            cx.notify();
                                        }
                                    }))
                                })
                                .when(!can_breach_cta, |button| {
                                    button.opacity(0.45).cursor_default()
                                }),
                        )
                    } else if self.health.filter == HealthFilter::Expiry {
                        health_list_status(
                            glyph::CHECK,
                            pal.success,
                            "未发现近期到期的密钥",
                            "仅检查填写了到期日的可读条目。需要复验的条目请打开详情查看。",
                        )
                    } else if rep.findings.is_empty() {
                        health_list_status(
                            glyph::CHECK,
                            pal.success,
                            "未发现待优化风险",
                            "当前体检没有列出需要处理的弱密码或复用风险。",
                        )
                    } else {
                        health_list_status(
                            glyph::SHIELD,
                            pal.text_muted,
                            "当前类别没有条目",
                            "可切换上方风险类别查看其他结果。",
                        )
                    }
                } else {
                    let visible = self.health.visible.clone();
                    div()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .px(px(8.))
                        .pt(px(6.))
                        .pb(px(10.))
                        .child(
                            uniform_list(
                                "health-findings",
                                visible_count,
                                cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                                    let pal = theme::palette();
                                    range
                                        .filter_map(|i| {
                                            let row_idx = *visible.get(i)?;
                                            if this.client.state() != Session::Unlocked
                                                || this.health.scanned_generation
                                                    != Some(this.client.overview_generation)
                                            {
                                                return None;
                                            }
                                            let row = this.health.rows.get(row_idx)?;
                                            let item_id = row.item_id.clone();
                                            let name = row.name.clone();
                                            let subtitle = row.subtitle.clone();
                                            let risk_summary = row.risk_summary.clone();
                                            let high_risk = row.high_risk;
                                            let no_issues = row.issues.is_empty();
                                            let tooltip = row.tooltip.clone();
                                            let selected = this.selected_item_id.as_deref()
                                                == Some(item_id.as_ref());
                                            let risk_color = if no_issues {
                                                pal.text_muted
                                            } else if high_risk {
                                                pal.danger
                                            } else {
                                                pal.warning
                                            };
                                            let mut row_view = div()
                                                .id(("health-item", i))
                                                .cursor_pointer()
                                                .relative()
                                                .w_full()
                                                .h(px(size::ROW))
                                                .pl(px(16.))
                                                .pr(px(10.))
                                                .rounded(px(radius::CONTROL))
                                                .flex()
                                                .items_center()
                                                .gap(px(10.))
                                                .when(selected, |el| {
                                                    el.bg(hex(pal.selected)).child(selection_mark())
                                                })
                                                .when(!selected, move |el| {
                                                    el.hover(move |style| {
                                                        style.bg(hex(pal.row_hover))
                                                    })
                                                })
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .flex_1()
                                                        .flex()
                                                        .flex_col()
                                                        .gap(px(1.))
                                                        .child(
                                                            div()
                                                                .truncate()
                                                                .line_height(px(17.))
                                                                .text_size(px(font::BODY))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(hex(pal.text))
                                                                .child(name),
                                                        )
                                                        .when(!subtitle.is_empty(), |col| {
                                                            col.child(
                                                                div()
                                                                    .truncate()
                                                                    .line_height(px(15.))
                                                                    .text_size(px(font::CAPTION))
                                                                    .text_color(hex(pal.text_muted))
                                                                    .child(subtitle),
                                                            )
                                                        })
                                                        .child(
                                                            div()
                                                                .truncate()
                                                                .line_height(px(15.))
                                                                .text_size(px(font::CAPTION))
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(hex(risk_color))
                                                                .child(risk_summary),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(hex(pal.text_muted))
                                                        .child(glyph_icon(
                                                            glyph::CHEVRON_RIGHT,
                                                            12.,
                                                        )),
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.open_health_item(item_id.as_ref(), cx);
                                                    cx.notify();
                                                }));
                                            if let Some(tip) = tooltip {
                                                row_view = row_view.tooltip(move |_, cx| {
                                                    make_tooltip(tip.clone(), None, cx)
                                                });
                                            }
                                            Some(div().pb(px(4.)).child(row_view))
                                        })
                                        .collect::<Vec<_>>()
                                }),
                            )
                            .track_scroll(self.health.scroll.clone())
                            .size_full(),
                        )
                }
            }
        };

        div()
            .debug_selector(|| "health-list-pane".into())
            .bg(hex(pal.list))
            .flex()
            .flex_col()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .when(narrow, |el| el.flex_1())
            .when(!narrow, |el| el.w(px(layout.list_width)).flex_shrink_0())
            .child(header)
            .child(filter_bar)
            .when(self.health.breach_confirm_open, |el| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .px(px(8.))
                        .pt(px(8.))
                        .child(self.render_health_consent_panel(now, cx)),
                )
            })
            .when_some(error, |el, message| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .px(px(8.))
                        .pt(px(8.))
                        .child(info_bar(ToastKind::Warning, message)),
                )
            })
            .child(body)
    }

    fn render_health_detail_pane(
        &self,
        layout: crate::motion::VaultLayout,
        now: std::time::Instant,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let pal = theme::palette();
        let editing = self.client.editor.is_some();
        let gutter = health_detail_gutter(layout.detail_width);
        let report = self.health_current_report();
        let finding = self.selected_item_id.as_deref().and_then(|id| {
            report.and_then(|rep| rep.findings.iter().find(|item| item.item_id == id))
        });

        let (mut hint, risk_color) = if let Some(finding) = finding {
            if finding.issues.is_empty() {
                (
                    "当前体检结果未记录该条目的风险项。".to_owned(),
                    pal.text_muted,
                )
            } else {
                let labels = finding
                    .issues
                    .iter()
                    .copied()
                    .map(issue_label)
                    .collect::<Vec<_>>()
                    .join(" · ");
                let high = finding.issues.iter().copied().any(is_high_severity);
                (
                    format!("安全体检提醒：{labels}"),
                    if high { pal.danger } else { pal.warning },
                )
            }
        } else if report.is_some() {
            (
                "当前体检结果未列出该条目的风险项。".to_owned(),
                pal.text_muted,
            )
        } else if self.selected_item_id.is_some() {
            (
                "体检结果正在更新，完成后可重新核对风险。".to_owned(),
                pal.info,
            )
        } else {
            (
                "正在编辑条目；保存后重新离线体检可更新风险结果。".to_owned(),
                pal.info,
            )
        };
        if editing && finding.is_some() {
            hint.push_str(" 正在编辑，保存后重新扫描可更新。");
        }

        let back = btn("health-back-overview", BtnVariant::Subtle)
            .h(px(28.))
            .px(px(8.))
            .gap(px(4.))
            .text_size(px(font::CAPTION))
            .child(glyph_icon(glyph::BACK, 11.))
            .child("返回概览")
            .tooltip(move |_, cx| {
                make_tooltip(
                    if editing {
                        "请先保存或取消编辑，避免丢失草稿"
                    } else {
                        "返回体检报告概览"
                    },
                    None,
                    cx,
                )
            })
            .when(editing, |button| button.opacity(0.45).cursor_default())
            .when(!editing, |button| {
                button.on_click(cx.listener(|this, _, _, cx| this.return_to_health_overview(cx)))
            });

        let hint_bar = div()
            .flex_shrink_0()
            .px(px(gutter))
            .py(px(8.))
            .bg(pal.tint(risk_color))
            .border_b_1()
            .border_color(pal.tint_border(risk_color))
            .flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex_shrink_0()
                    .text_color(hex(risk_color))
                    .child(glyph_icon(glyph::WARNING, 14.)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .whitespace_normal()
                    .line_height(px(17.))
                    .text_size(px(font::CAPTION))
                    .text_color(hex(pal.text))
                    .child(hint),
            )
            .child(back);

        let content = if editing {
            self.render_inline_editor_pane(layout, now, cx)
                .into_any_element()
        } else {
            self.render_detail_pane(layout, now, cx).into_any_element()
        };

        div()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .bg(hex(pal.layer))
            .child(hint_bar)
            .child(content)
            .into_any_element()
    }

    fn render_health_overview(
        &self,
        layout: crate::motion::VaultLayout,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let pal = theme::palette();
        let gutter = health_detail_gutter(layout.detail_width);
        let report = self.health_current_report();
        let status_label = if self.health.checking_breaches {
            "联网核验中"
        } else if self.health.scanning {
            "离线扫描中"
        } else if report.is_none() && self.health.error.is_some() {
            "扫描未完成"
        } else if let Some(rep) = report {
            if rep.checked_breaches {
                "离线 + 泄露核验"
            } else {
                "离线报告"
            }
        } else {
            "等待体检"
        };

        let mut header = div()
            .h(px(size::PANE_HEADER))
            .flex_shrink_0()
            .px(px(gutter))
            .border_b_1()
            .border_color(hex(pal.border_subtle))
            .flex()
            .items_center()
            .gap(px(8.));
        if layout.single {
            header = header.child(
                btn("health-overview-back-list", BtnVariant::Secondary)
                    .h(px(28.))
                    .px(px(8.))
                    .gap(px(4.))
                    .text_size(px(font::CAPTION))
                    .child(glyph_icon(glyph::BACK, 11.))
                    .child("列表")
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.client.editor.is_none() {
                            this.health.overview_open = false;
                            cx.notify();
                        }
                    })),
            );
        }
        header = header
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(font::BODY))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(hex(pal.text))
                    .child("体检报告"),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(px(font::MICRO))
                    .text_color(hex(pal.text_muted))
                    .child(status_label),
            );

        let mut content = div()
            .w_full()
            .max_w(px(660.))
            .mx_auto()
            .flex()
            .flex_col()
            .gap(px(16.));

        match report {
            None => {
                let (icon, color, title, description) = if self.health.checking_breaches {
                    (
                        glyph::SHIELD,
                        pal.info,
                        "正在核验已知泄露库…",
                        "仅发送 SHA-1 前 5 位匿名哈希前缀，不包含密码、用户名或站点。完成后显示真实结果。",
                    )
                } else if self.health.scanning {
                    (
                        glyph::SHIELD,
                        pal.accent_text,
                        "正在本机离线体检…",
                        "瞬时检查弱密码、重复密码、未启用 2FA、不安全 HTTP 链接与超一年未更新；明文扫描后即刻清零。",
                    )
                } else if !self.client.ready() {
                    (
                        glyph::SYNC,
                        pal.text_muted,
                        "正在准备安全体检…",
                        "等待保险库就绪后将在本机完成扫描，不会自动发起联网请求。",
                    )
                } else if self.health.error.is_some() {
                    (
                        glyph::WARNING,
                        pal.warning,
                        "安全体检未完成",
                        "请重试离线体检。默认仅在本机评估，不会上传任何条目信息。",
                    )
                } else {
                    (
                        glyph::SHIELD,
                        pal.accent_text,
                        "尚未运行安全体检",
                        "点击「离线重扫」生成真实体检报告。默认只在本机离线评估，联网核验需另行确认。",
                    )
                };
                let mut state_card = health_overview_state_card(icon, color, title, description);
                if let Some(message) = &self.health.error {
                    state_card = state_card.child(info_bar(ToastKind::Warning, message.clone()));
                }
                let can_retry = !self.health.scanning
                    && !self.closing
                    && self.client.ready()
                    && self.client.state() == Session::Unlocked
                    && self.client.overview.is_some()
                    && self.client.editor.is_none();
                if self.health.scanning {
                    state_card = state_card.child(
                        btn("health-overview-cancel", BtnVariant::Subtle)
                            .h(px(30.))
                            .px(px(10.))
                            .text_size(px(font::CAPTION))
                            .child("取消扫描")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel_health_scan(cx);
                            })),
                    );
                } else if can_retry {
                    state_card = state_card.child(
                        btn("health-overview-retry", BtnVariant::Secondary)
                            .h(px(30.))
                            .px(px(10.))
                            .text_size(px(font::CAPTION))
                            .child(glyph_icon(glyph::SYNC, 12.))
                            .child("离线重扫")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.run_health_scan(false, cx);
                            })),
                    );
                }
                content = content.child(state_card).child(health_privacy_card());
            }
            Some(rep) => {
                if let Some(message) = &self.health.error {
                    content = content.child(info_bar(ToastKind::Warning, message.clone()));
                }
                let score_color = score_color(rep, pal);
                let grade = grade_label(rep);
                let priority = self.health.priority_count;
                let scanned_summary = if rep.skipped_reprompt > 0 {
                    format!(
                        "已检测 {} / {} 项（跳过 {} 项复验保护）",
                        rep.scanned_logins, rep.total_logins, rep.skipped_reprompt
                    )
                } else if rep.scanned_logins == rep.total_logins {
                    format!("已检测全部 {} 个登录条目", rep.scanned_logins)
                } else {
                    format!(
                        "已检测 {} / {} 个登录条目",
                        rep.scanned_logins, rep.total_logins
                    )
                };

                let hero = div()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.text_secondary))
                            .child("综合评分"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(40.))
                                    .line_height(px(42.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(hex(score_color))
                                    .child(rep.score.to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(font::BODY))
                                    .text_color(hex(pal.text_muted))
                                    .child("/ 100"),
                            ),
                    )
                    .child(
                        div()
                            .whitespace_normal()
                            .line_height(px(21.))
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(hex(if rep.compromised_count > 0 {
                                pal.danger
                            } else {
                                pal.text
                            }))
                            .child(grade),
                    )
                    .child(
                        div()
                            .whitespace_normal()
                            .line_height(px(17.))
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.text_muted))
                            .child(scanned_summary),
                    );

                let metrics = div()
                    .h(px(62.))
                    .flex()
                    .rounded(px(radius::CARD))
                    .overflow_hidden()
                    .border_1()
                    .border_color(hex(pal.border))
                    .bg(hex(pal.border))
                    .gap(px(1.))
                    .child(health_metric(
                        "风险条目",
                        rep.findings.len().to_string(),
                        pal.text,
                    ))
                    .child(health_metric(
                        "登录条目",
                        format!("{}/{}", rep.scanned_logins, rep.total_logins),
                        pal.text,
                    ))
                    .child(health_metric(
                        "已知泄露",
                        if rep.checked_breaches {
                            rep.compromised_count.to_string()
                        } else {
                            "未核验".to_owned()
                        },
                        if rep.checked_breaches && rep.compromised_count > 0 {
                            pal.danger
                        } else {
                            pal.text
                        },
                    ))
                    .child(health_metric(
                        "优先处理",
                        priority.to_string(),
                        if priority > 0 { pal.danger } else { pal.text },
                    ));

                let summary_card = surface_card()
                    .p(px(18.))
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(hero)
                    .child(metrics);

                let mut category_card = surface_card().flex().flex_col().overflow_hidden();
                for (idx, (filter, label)) in HealthFilter::ALL.into_iter().enumerate() {
                    let active = self.health.filter == filter;
                    let count = filter_count(filter, rep, self.health.expiry_count);
                    let count_label = match count {
                        Some(n) => n.to_string(),
                        None if filter == HealthFilter::Compromised => "未核验".to_owned(),
                        None => "—".to_owned(),
                    };
                    category_card = category_card.child(
                        div()
                            .id(("health-overview-filter", idx))
                            .cursor_pointer()
                            .h(px(36.))
                            .px(px(14.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.))
                            .when(active, |row| row.bg(hex(pal.selected)))
                            .when(!active, |row| {
                                row.hover(move |style| style.bg(hex(pal.hover)))
                            })
                            .when(idx + 1 < HealthFilter::ALL.len(), |row| {
                                row.border_b_1().border_color(hex(pal.border_subtle))
                            })
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(7.))
                                    .when(active, |label_row| {
                                        label_row.child(
                                            div()
                                                .size(px(5.))
                                                .rounded_full()
                                                .bg(hex(pal.indicator)),
                                        )
                                    })
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(font::CAPTION))
                                            .font_weight(if active {
                                                FontWeight::SEMIBOLD
                                            } else {
                                                FontWeight::MEDIUM
                                            })
                                            .text_color(hex(if active {
                                                pal.accent_text
                                            } else {
                                                pal.text
                                            }))
                                            .child(label),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(
                                        div()
                                            .text_size(px(font::CAPTION))
                                            .text_color(hex(if count.is_none_or(|n| n == 0) {
                                                pal.text_muted
                                            } else {
                                                pal.text_secondary
                                            }))
                                            .child(count_label),
                                    )
                                    .child(
                                        div()
                                            .text_color(hex(pal.text_muted))
                                            .child(glyph_icon(glyph::CHEVRON_RIGHT, 10.)),
                                    ),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.client.editor.is_none() {
                                    this.health.set_filter(filter);
                                    if layout.single {
                                        this.health.overview_open = false;
                                    }
                                    cx.notify();
                                }
                            })),
                    );
                }
                let category_block = div()
                    .flex()
                    .flex_col()
                    .gap(px(7.))
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(hex(pal.text_secondary))
                            .child("风险分类"),
                    )
                    .child(category_card);

                let mut notes = div().flex().flex_col().gap(px(5.));
                if rep.skipped_reprompt > 0 {
                    notes = notes.child(health_status_row(
                        glyph::INFO,
                        pal.info,
                        format!(
                            "已跳过 {} 项需主密码复验的条目，未自动解密。",
                            rep.skipped_reprompt
                        ),
                    ));
                }
                if rep.checked_breaches {
                    if rep.breach_check_errors > 0 {
                        notes = notes.child(health_status_row(
                            glyph::WARNING,
                            pal.warning,
                            format!(
                                "k-匿名核验完成，其中 {} 项因网络失败未核验。",
                                rep.breach_check_errors
                            ),
                        ));
                    } else {
                        notes = notes.child(health_status_row(
                            glyph::CHECK,
                            pal.success,
                            "已完成 HIBP k-匿名前缀核验，未上传完整密码、用户名或站点。",
                        ));
                    }
                } else {
                    notes = notes.child(health_status_row(
                        glyph::INFO,
                        pal.text_muted,
                        "尚未进行联网泄露核验；未经你明确确认，不会发起任何联网请求。",
                    ));
                }

                content = content
                    .child(summary_card)
                    .child(category_block)
                    .child(notes)
                    .child(health_privacy_card());
            }
        }

        let body = div()
            .id("health-overview-scroll")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .px(px(gutter))
            .pt(px(20.))
            .pb(px(28.))
            .child(content);

        div()
            .debug_selector(|| "health-overview-pane".into())
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .bg(hex(pal.layer))
            .child(header)
            .child(body)
            .into_any_element()
    }

    pub(crate) fn render_health(
        &mut self,
        layout: crate::motion::VaultLayout,
        now: std::time::Instant,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let pal = theme::palette();
        let unlocked = self.client.state() == Session::Unlocked && self.client.overview.is_some();

        // Fallback if `Page::Health` was entered or `overview_generation` bumped outside
        // `open_page` / `VaultPreview::run`: defer outside `render()` to avoid double renders.
        if unlocked
            && self.client.ready()
            && self.client.editor.is_none()
            && !self.health.scanning
            && self.health.error.is_none()
            && self.health.scanned_generation != Some(self.client.overview_generation)
        {
            let weak = cx.weak_entity();
            cx.defer(move |app| {
                let _ = weak.update(app, |this, cx| {
                    if this.page == Page::Health {
                        this.ensure_health_scan(cx);
                        if this.health.scanning {
                            cx.notify();
                        }
                    }
                });
            });
        }

        if !unlocked {
            let session = self.client.state();
            let (title, description) = if session == Session::Unlocked {
                (
                    "同步保险库后运行安全体检",
                    "解锁概览后即可在本机离线评估。默认纯离线瞬时扫描弱密码、重复密码、未启用 2FA 与 HTTP 站点，亦支持可选 k-匿名泄露库核验。",
                )
            } else {
                (
                    "解锁保险库以运行安全体检",
                    "默认纯离线瞬时扫描弱密码、重复密码、未启用 2FA 与 HTTP 站点，亦支持可选 k-匿名泄露库核验；解锁前不会读取条目或发起联网请求。",
                )
            };
            return div()
                .id("health-page")
                .debug_selector(|| "health-page".into())
                .flex_1()
                .min_h_0()
                .min_w_0()
                .w_full()
                .bg(hex(pal.layer))
                .flex()
                .items_center()
                .justify_center()
                .p(px(space::XL))
                .child(
                    surface_card()
                        .w_full()
                        .max_w(px(460.))
                        .p(px(space::XL))
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .text_color(hex(pal.accent_text))
                                .child(glyph_icon(glyph::SHIELD, 28.)),
                        )
                        .child(
                            div()
                                .text_center()
                                .text_size(px(font::BODY_LG))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(hex(pal.text))
                                .child(title),
                        )
                        .child(
                            div()
                                .text_center()
                                .whitespace_normal()
                                .line_height(px(19.))
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.text_secondary))
                                .child(description),
                        ),
                );
        }

        let narrow = layout.single;
        let has_detail = self.selected.is_some() || self.client.editor.is_some();
        let show_right = !narrow || has_detail || self.health.overview_open;
        let show_list = !narrow || !show_right;

        let mut page = div()
            .id("health-page")
            .debug_selector(|| "health-page".into())
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .flex();

        if show_list {
            page = page.child(self.render_health_list_pane(layout, now, cx));
        }
        if !narrow {
            page = page.child(self.pane_splitter(layout, cx));
        }
        if show_right {
            page = if has_detail {
                page.child(self.render_health_detail_pane(layout, now, cx))
            } else {
                page.child(self.render_health_overview(layout, cx))
            };
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_issue_filters_and_severity_classify_breaches_and_hygiene_risks() {
        let breached = HealthIssue::Compromised(42);
        assert!(is_high_severity(breached));
        assert!(issue_matches(breached, HealthFilter::All));
        assert!(issue_matches(breached, HealthFilter::Compromised));
        assert!(!issue_matches(breached, HealthFilter::Weak));
        assert_eq!(issue_label(breached), "已泄露 (42 次)");

        let stale = HealthIssue::Stale;
        assert!(!is_high_severity(stale));
        assert!(issue_matches(stale, HealthFilter::Stale));
    }

    #[test]
    fn health_page_caches_filtered_projection_and_caps_inline_issues() {
        let mut page = HealthPage::default();
        page.set_report(
            7,
            HealthReport {
                total_logins: 2,
                scanned_logins: 2,
                skipped_reprompt: 0,
                checked_breaches: true,
                breach_check_errors: 0,
                score: 40,
                compromised_count: 1,
                weak_count: 1,
                reused_count: 1,
                missing_2fa_count: 2,
                http_count: 1,
                stale_count: 1,
                findings: vec![
                    HealthFinding {
                        item_id: "a".into(),
                        name: "Alpha".into(),
                        subtitle: "user@example.com".into(),
                        issues: vec![
                            HealthIssue::Compromised(5),
                            HealthIssue::Weak,
                            HealthIssue::Reused(2),
                            HealthIssue::MissingTwoFactor,
                            HealthIssue::InsecureHttp,
                        ],
                    },
                    HealthFinding {
                        item_id: "b".into(),
                        name: "Beta".into(),
                        subtitle: String::new(),
                        issues: vec![HealthIssue::MissingTwoFactor, HealthIssue::Stale],
                    },
                ],
            },
        );
        assert_eq!(page.visible.as_ref(), &[0, 1]);
        assert_eq!(
            page.rows[0].risk_summary.as_ref(),
            "已泄露 (5 次) · 弱密码 · +3"
        );
        assert_eq!(
            page.rows[0].tooltip.as_ref().map(|s| s.as_ref()),
            Some(
                "已泄露 (5 次) · 弱密码 · 重复使用 (2 处) · 未启用 2FA / 通行密钥 · 不安全 HTTP 链接"
            )
        );
        assert_eq!(
            page.rows[1].risk_summary.as_ref(),
            "未启用 2FA / 通行密钥 · 超过 1 年未更换"
        );
        assert_eq!(
            page.rows[1].tooltip.as_ref(),
            Some(&page.rows[1].risk_summary)
        );
        assert!(page.rows[0].high_risk);
        assert!(!page.rows[1].high_risk);

        assert!(page.set_filter(HealthFilter::Weak));
        assert_eq!(page.visible.as_ref(), &[0]);
        assert!(!page.set_filter(HealthFilter::Weak));
        assert!(page.set_filter(HealthFilter::Stale));
        assert_eq!(page.visible.as_ref(), &[1]);
        assert_eq!((page.priority_count, page.expiry_count), (1, 0));
        let mut updated = page.report.take().unwrap();
        updated.findings.push(HealthFinding {
            item_id: "c".into(),
            name: "synthetic".into(),
            subtitle: String::new(),
            issues: vec![HealthIssue::TokenExpiry(0)],
        });
        page.set_report(8, updated);
        assert_eq!((page.priority_count, page.expiry_count), (2, 1));
        assert!(page.set_filter(HealthFilter::Expiry));
        assert_eq!(page.visible.as_ref(), &[2]);
        assert_eq!(page.rows[2].risk_summary.as_ref(), "密钥今天到期");
        page.clear();
        assert_eq!((page.priority_count, page.expiry_count), (0, 0));
    }
}
