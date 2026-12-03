//! Zero-Retention Vault Security Health & Password Breach Audit Page.
//!
//! Runs a single-pass native audit inside `bytewarden-core` without per-item FFI JSON
//! serialization or `DisplayField` allocations, and renders findings through GPUI's
//! `uniform_list` virtualizer so page transitions, hover highlights, and scrolling stay
//! O(1) per frame even on multi-thousand-item vaults.

use std::rc::Rc;

use bytewarden_core::desktop::{HealthFinding, HealthIssue, HealthReport, Request, Session};
use gpui::{
    Context, Div, FontWeight, SharedString, Stateful, UniformListScrollHandle, div, prelude::*, px,
    uniform_list,
};

use crate::{
    Page, VaultPreview,
    theme::{self, hex},
    ui::{
        components::{
            BtnVariant, badge, btn, elevated_card, glyph_icon, info_bar, make_tooltip, pill_chip,
            surface_card,
        },
        toast::ToastKind,
        tokens::{font, glyph, radius, space},
    },
    vault_list::Filter,
};

const MAX_INLINE_BADGES: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HealthFilter {
    All,
    Compromised,
    Weak,
    Reused,
    MissingTwoFactor,
    InsecureHttp,
    Stale,
}

impl HealthFilter {
    pub const ALL: [(Self, &'static str); 7] = [
        (Self::All, "全部风险"),
        (Self::Compromised, "已知泄露"),
        (Self::Weak, "弱密码"),
        (Self::Reused, "重复密码"),
        (Self::MissingTwoFactor, "未开 2FA"),
        (Self::InsecureHttp, "HTTP 明文"),
        (Self::Stale, "超一年未换"),
    ];
}

fn issue_label(issue: HealthIssue) -> String {
    match issue {
        HealthIssue::Compromised(n) => format!("已泄露 ({n} 次)"),
        HealthIssue::Weak => "弱密码".into(),
        HealthIssue::Reused(n) => format!("重复使用 ({n} 处)"),
        HealthIssue::MissingTwoFactor => "未启用 2FA / 通行密钥".into(),
        HealthIssue::InsecureHttp => "不安全 HTTP 链接".into(),
        HealthIssue::Stale => "超过 1 年未更换".into(),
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
    }
}

fn is_high_severity(issue: HealthIssue) -> bool {
    matches!(
        issue,
        HealthIssue::Compromised(_) | HealthIssue::Weak | HealthIssue::Reused(_)
    )
}

/// Pre-formatted immutable UI projection of a single `HealthFinding` so `uniform_list`
/// row rendering performs zero `String` allocations or `format!` calls per frame.
pub struct HealthRow {
    pub item_id: SharedString,
    pub name: SharedString,
    pub subtitle: SharedString,
    pub issues: Box<[HealthIssue]>,
    pub badges: Box<[(SharedString, bool)]>,
    pub overflow_badge: Option<SharedString>,
    pub tooltip: Option<SharedString>,
}

impl HealthRow {
    fn from_finding(finding: &HealthFinding) -> Self {
        let all_labels: Vec<(SharedString, bool)> = finding
            .issues
            .iter()
            .copied()
            .map(|issue| {
                (
                    SharedString::from(issue_label(issue)),
                    is_high_severity(issue),
                )
            })
            .collect();

        let (badges, overflow_badge, tooltip) = if all_labels.len() <= MAX_INLINE_BADGES {
            (all_labels.into_boxed_slice(), None, None)
        } else {
            let keep = MAX_INLINE_BADGES - 1;
            let extra = all_labels.len() - keep;
            let joined = all_labels
                .iter()
                .map(|(text, _)| text.as_ref())
                .collect::<Vec<_>>()
                .join(" · ");
            let inline = all_labels.into_iter().take(keep).collect::<Vec<_>>();
            (
                inline.into_boxed_slice(),
                Some(SharedString::from(format!("+{extra}"))),
                Some(SharedString::from(joined)),
            )
        };

        Self {
            item_id: SharedString::from(finding.item_id.clone()),
            name: SharedString::from(finding.name.clone()),
            subtitle: SharedString::from(finding.subtitle.clone()),
            issues: finding.issues.clone().into_boxed_slice(),
            badges,
            overflow_badge,
            tooltip,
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
    pub visible: Rc<[usize]>,
    pub scroll: UniformListScrollHandle,
    pub error: Option<String>,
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
            visible: Rc::from([]),
            scroll: UniformListScrollHandle::new(),
            error: None,
        }
    }
}

impl HealthPage {
    pub fn clear(&mut self) {
        if let Some(req) = self.active_request.take() {
            req.cancel();
        }
        self.scanning = false;
        self.checking_breaches = false;
        self.filter = HealthFilter::All;
        self.scanned_generation = None;
        self.report = None;
        self.rows.clear();
        self.visible = Rc::from([]);
        self.scroll = UniformListScrollHandle::new();
        self.error = None;
    }

    pub fn set_report(&mut self, generation: u64, report: HealthReport) {
        self.scanned_generation = Some(generation);
        if !report.checked_breaches && self.filter == HealthFilter::Compromised {
            self.filter = HealthFilter::All;
        }
        self.rows = report
            .findings
            .iter()
            .map(HealthRow::from_finding)
            .collect();
        self.report = Some(report);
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

impl VaultPreview {
    /// Start an automatic offline scan when entering or refreshing `Page::Health`,
    /// without firing inside `Render::render` or cancelling an in-flight vault operation.
    pub(crate) fn ensure_health_scan(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::Health
            || self.closing
            || !self.client.ready()
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
            || self.health.scanning
            || self.health.error.is_some()
            || self.health.scanned_generation == Some(self.client.overview_generation)
        {
            return;
        }
        self.start_health_scan(false, false, cx);
    }

    pub(crate) fn run_health_scan(&mut self, check_exposed: bool, cx: &mut Context<Self>) {
        self.start_health_scan(check_exposed, true, cx);
    }

    fn start_health_scan(&mut self, check_exposed: bool, notify_now: bool, cx: &mut Context<Self>) {
        if self.closing
            || !self.client.ready()
            || self.health.scanning
            || self.client.state() != Session::Unlocked
            || self.client.overview.is_none()
        {
            return;
        }
        let generation = self.client.overview_generation;
        let req = Request::begin();
        self.health.scanning = true;
        self.health.checking_breaches = check_exposed;
        self.health.active_request = Some(req);
        self.health.error = None;
        if notify_now {
            cx.notify();
        }
        let bg = cx.background_executor().clone();

        cx.spawn(async move |weak, app| {
            let result = bg
                .spawn(async move { req.audit_logins(check_exposed) })
                .await;
            let _ = weak.update(app, |this, cx| {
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

    fn jump_to_vault_item(&mut self, item_id: &str, cx: &mut Context<Self>) {
        let Some(overview) = &self.client.overview else {
            return;
        };
        let Some(index) = overview.items.iter().position(|i| i.id == item_id) else {
            return;
        };
        let target_filter = if overview.items[index].archived {
            Filter::Archived
        } else {
            Filter::All
        };
        self.filter = target_filter;
        self.client.selected_folder = None;
        self.query.clear();
        self.client.search.update(cx, |input, cx| input.set("", cx));
        self.invalidate_query();
        self.open_page(Page::Vault, cx);
        self.choose_item(index, cx);
    }

    pub(crate) fn render_health(&mut self, cx: &mut Context<Self>) -> Stateful<Div> {
        let pal = theme::palette();
        let unlocked = self.client.state() == Session::Unlocked && self.client.overview.is_some();

        // Fallback if `Page::Health` was entered or `overview_generation` bumped outside
        // `open_page` / `VaultPreview::run`: defer outside `render()` to avoid double renders.
        if unlocked
            && self.client.ready()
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

        let mut root = div()
            .id("health-page")
            .flex_1()
            .min_h_0()
            .w_full()
            .max_w(px(820.))
            .mx_auto()
            .p(px(space::L))
            .flex()
            .flex_col()
            .gap(px(space::M));

        if !unlocked {
            return root.child(
                elevated_card()
                    .flex_1()
                    .p(px(space::XL))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .text_color(hex(pal.accent_text))
                            .child(glyph_icon(glyph::SHIELD, 28.)),
                    )
                    .child(
                        div()
                            .text_size(px(font::BODY_LG))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(hex(pal.text))
                            .child("解锁保险库以运行安全体检"),
                    )
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.text_secondary))
                            .child("默认纯离线瞬时扫描弱密码、重复密码、未启用 2FA 与 HTTP 站点，亦支持可选 k-匿名泄露库核验。"),
                    ),
            );
        }

        let busy_blocked = self.health.scanning || !self.client.ready();

        // Pinned header bar
        root = root.child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(12.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .child(
                            div()
                                .text_size(px(font::SUBTITLE))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(hex(pal.text))
                                .child("密码库安全体检"),
                        )
                        .child(
                            div()
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.text_secondary))
                                .child("默认本机离线瞬时完成并即刻擦除明文；可选「检测已知泄露」仅发送 SHA-1 前 5 位匿名哈希前缀。"),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .when(self.health.scanning, |bar| {
                            bar.child(
                                btn("health-cancel", BtnVariant::Subtle)
                                    .h(px(32.))
                                    .px(px(10.))
                                    .child("取消")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(req) = this.health.active_request.take() {
                                            req.cancel();
                                        }
                                        this.health.scanning = false;
                                        this.health.checking_breaches = false;
                                        cx.notify();
                                    })),
                            )
                        })
                        .child(
                            btn("health-breach-scan", BtnVariant::Tinted)
                                .h(px(32.))
                                .px(px(12.))
                                .when(busy_blocked, |b| b.opacity(0.5))
                                .child(glyph_icon(glyph::SHIELD, 13.))
                                .child(if self.health.checking_breaches {
                                    "正在核验泄露库…"
                                } else {
                                    "检测已知泄露 (k-匿名)"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.run_health_scan(true, cx);
                                })),
                        )
                        .child(
                            btn("health-rescan", BtnVariant::Secondary)
                                .h(px(32.))
                                .px(px(12.))
                                .when(busy_blocked, |b| b.opacity(0.5))
                                .child(glyph_icon(glyph::SYNC, 13.))
                                .child(if self.health.scanning && !self.health.checking_breaches {
                                    "正在离线扫描…"
                                } else {
                                    "重新离线体检"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.run_health_scan(false, cx);
                                })),
                        ),
                ),
        );

        if let Some(err) = &self.health.error {
            root = root.child(
                div()
                    .flex_shrink_0()
                    .child(info_bar(ToastKind::Warning, err.clone())),
            );
        }

        let Some(rep) = &self.health.report else {
            let status_title = if self.health.checking_breaches {
                "正在通过 k-匿名前缀核验已知泄露库…"
            } else if self.health.scanning || !self.client.ready() {
                "正在本机离线评估密码强度与安全卫生…"
            } else {
                "点击上方「重新离线体检」开始安全评估"
            };
            return root.child(
                surface_card()
                    .flex_1()
                    .min_h(px(160.))
                    .p(px(space::XL))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_color(hex(pal.accent_text))
                            .child(glyph_icon(glyph::SHIELD, 24.)),
                    )
                    .child(
                        div()
                            .text_size(px(font::BODY))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(hex(pal.text))
                            .child(status_title),
                    )
                    .child(
                        div()
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.text_secondary))
                            .child("所有解密明文在评估完成后即刻原位清零，不会驻留于界面内存中。"),
                    ),
            );
        };

        let score_color = if rep.score >= 85 && rep.compromised_count == 0 {
            pal.success
        } else if rep.score >= 60 && rep.compromised_count == 0 {
            pal.warning
        } else {
            pal.danger
        };
        let grade = if rep.compromised_count > 0 {
            "发现泄露凭据 · 请立即更换"
        } else if rep.score >= 90 {
            "极佳"
        } else if rep.score >= 75 {
            "良好"
        } else if rep.score >= 55 {
            "一般"
        } else {
            "需尽快加固"
        };

        // Score hero + metric filter chips (pinned above virtualized findings list)
        root = root.child(
            elevated_card()
                .flex_shrink_0()
                .p(px(space::M))
                .flex()
                .flex_col()
                .gap(px(12.))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .items_baseline()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .text_size(px(32.))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(hex(score_color))
                                        .child(format!("{}", rep.score)),
                                )
                                .child(
                                    div()
                                        .text_size(px(font::BODY))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(hex(pal.text))
                                        .child(format!("/ 100 分 · {grade}")),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .when(rep.checked_breaches, |row| {
                                    row.child(badge(
                                        if rep.breach_check_errors > 0 {
                                            format!(
                                                "k-匿名泄露核验完成（{} 项网络失败）",
                                                rep.breach_check_errors
                                            )
                                        } else {
                                            "已完成 HIBP k-匿名泄露核验".into()
                                        },
                                        if rep.compromised_count > 0 {
                                            pal.danger
                                        } else {
                                            pal.success
                                        },
                                    ))
                                })
                                .child(
                                    div()
                                        .text_size(px(font::CAPTION))
                                        .text_color(hex(pal.text_muted))
                                        .child(if rep.skipped_reprompt > 0 {
                                            format!(
                                                "已检测 {} / {} 项（跳过 {} 项复验保护）",
                                                rep.scanned_logins,
                                                rep.total_logins,
                                                rep.skipped_reprompt
                                            )
                                        } else {
                                            format!("已检测全部 {} 个登录条目", rep.scanned_logins)
                                        }),
                                ),
                        ),
                )
                .child(
                    div().flex().flex_wrap().gap(px(6.)).children(
                        HealthFilter::ALL.into_iter().enumerate().filter_map(
                            |(idx, (f, label))| {
                                if f == HealthFilter::Compromised && !rep.checked_breaches {
                                    return None;
                                }
                                let count = match f {
                                    HealthFilter::All => rep.findings.len(),
                                    HealthFilter::Compromised => rep.compromised_count,
                                    HealthFilter::Weak => rep.weak_count,
                                    HealthFilter::Reused => rep.reused_count,
                                    HealthFilter::MissingTwoFactor => rep.missing_2fa_count,
                                    HealthFilter::InsecureHttp => rep.http_count,
                                    HealthFilter::Stale => rep.stale_count,
                                };
                                Some(
                                    pill_chip(
                                        ("health-filter", idx),
                                        label,
                                        Some(count),
                                        self.health.filter == f,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            if this.health.set_filter(f) {
                                                cx.notify();
                                            }
                                        },
                                    )),
                                )
                            },
                        ),
                    ),
                ),
        );

        let visible_count = self.health.visible.len();
        if visible_count == 0 {
            return root.child(
                surface_card()
                    .flex_1()
                    .min_h(px(140.))
                    .p(px(space::XL))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_color(hex(pal.success))
                            .child(glyph_icon(glyph::CHECK, 24.)),
                    )
                    .child(
                        div()
                            .text_size(px(font::BODY))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(hex(pal.text))
                            .child("当前分类下未发现任何安全风险"),
                    ),
            );
        }

        let visible = self.health.visible.clone();
        root.child(
            surface_card()
                .flex_1()
                .min_h(px(160.))
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(
                    div()
                        .flex_shrink_0()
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
                                .flex()
                                .items_center()
                                .gap(px(space::S))
                                .child(
                                    div()
                                        .text_color(hex(pal.accent_text))
                                        .child(glyph_icon(glyph::SHIELD, 13.)),
                                )
                                .child(
                                    div()
                                        .text_size(px(font::CAPTION))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(hex(pal.text_secondary))
                                        .child("待优化条目（点击可直达修改）"),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(font::MICRO))
                                .text_color(hex(pal.text_muted))
                                .child(format!("{visible_count} 项")),
                        ),
                )
                .child(
                    div().flex_1().min_h_0().px(px(6.)).py(px(4.)).child(
                        uniform_list(
                            "health-findings",
                            visible_count,
                            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                                let pal = theme::palette();
                                let last_idx = visible.len().saturating_sub(1);
                                range
                                    .filter_map(|i| {
                                        let row_idx = *visible.get(i)?;
                                        let row = this.health.rows.get(row_idx)?;
                                        let item_id = row.item_id.clone();
                                        let tooltip = row.tooltip.clone();
                                        let is_last = i == last_idx;
                                        let mut el = div()
                                            .id(("health-item", i))
                                            .cursor_pointer()
                                            .h(px(58.))
                                            .w_full()
                                            .px(px(space::M))
                                            .rounded(px(radius::CONTROL))
                                            .when(!is_last, |r| {
                                                r.border_b_1().border_color(hex(pal.border_subtle))
                                            })
                                            .hover(move |s| s.bg(hex(pal.hover)))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(12.))
                                            .overflow_hidden()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.jump_to_vault_item(item_id.as_ref(), cx);
                                            }))
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .flex()
                                                    .flex_col()
                                                    .justify_center()
                                                    .gap(px(2.))
                                                    .child(
                                                        div()
                                                            .truncate()
                                                            .text_size(px(font::BODY))
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(hex(pal.text))
                                                            .child(row.name.clone()),
                                                    )
                                                    .when(!row.subtitle.is_empty(), |col| {
                                                        col.child(
                                                            div()
                                                                .truncate()
                                                                .text_size(px(font::CAPTION))
                                                                .text_color(hex(pal.text_secondary))
                                                                .child(row.subtitle.clone()),
                                                        )
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.))
                                                    .children(row.badges.iter().map(
                                                        |(label, high)| {
                                                            badge(
                                                                label.clone(),
                                                                if *high {
                                                                    pal.danger
                                                                } else {
                                                                    pal.warning
                                                                },
                                                            )
                                                        },
                                                    ))
                                                    .when_some(
                                                        row.overflow_badge.clone(),
                                                        |bar, extra| {
                                                            bar.child(badge(
                                                                extra,
                                                                pal.text_secondary,
                                                            ))
                                                        },
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(hex(pal.text_muted))
                                                            .child(glyph_icon(
                                                                glyph::CHEVRON_RIGHT,
                                                                12.,
                                                            )),
                                                    ),
                                            );
                                        if let Some(tip) = tooltip {
                                            el = el.tooltip(move |_, cx| {
                                                make_tooltip(tip.clone(), None, cx)
                                            });
                                        }
                                        Some(el)
                                    })
                                    .collect::<Vec<_>>()
                            }),
                        )
                        .track_scroll(self.health.scroll.clone())
                        .size_full(),
                    ),
                ),
        )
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
    fn health_page_caches_filtered_projection_and_caps_inline_badges() {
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
        assert_eq!(page.rows[0].badges.len(), 2);
        assert_eq!(
            page.rows[0].overflow_badge.as_ref().map(|s| s.as_ref()),
            Some("+3")
        );
        assert!(page.rows[0].tooltip.is_some());
        assert_eq!(page.rows[1].badges.len(), 2);
        assert!(page.rows[1].overflow_badge.is_none());

        assert!(page.set_filter(HealthFilter::Weak));
        assert_eq!(page.visible.as_ref(), &[0]);
        assert!(!page.set_filter(HealthFilter::Weak));
        assert!(page.set_filter(HealthFilter::Stale));
        assert_eq!(page.visible.as_ref(), &[1]);
    }
}
