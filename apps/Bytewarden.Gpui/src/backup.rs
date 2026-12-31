use bytewarden_core::desktop::{ExportFormat, Request};
use gpui::{Context, Entity, div, prelude::*, px};

use crate::{
    Page, VaultPreview,
    detail_tools::{FileChooser, choose_file},
    input::Input,
};

pub struct Backup {
    mode: Mode,
    master: Entity<Input>,
    protection: Entity<Input>,
    plaintext_confirmed: bool,
    before_import: bool,
    backup_password: Entity<Input>,
    revision: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Import,
    Export(ExportFormat),
}

const MODES: &[(Mode, &str)] = &[
    (Mode::Import, "导入"),
    (Mode::Export(ExportFormat::PasswordJson), "密码保护 JSON"),
    (Mode::Export(ExportFormat::AccountJson), "当前账户加密 JSON"),
    (Mode::Export(ExportFormat::PlainJson), "明文 JSON"),
    (Mode::Export(ExportFormat::Csv), "明文 CSV"),
];

impl Backup {
    pub fn new(cx: &mut Context<VaultPreview>) -> Self {
        Self {
            mode: Mode::Import,
            master: cx.new(|cx| Input::new("当前账户主密码", true, cx)),
            protection: cx.new(|cx| Input::new("文件密码", true, cx)),
            plaintext_confirmed: false,
            before_import: false,
            backup_password: cx.new(|cx| Input::new("新备份的独立文件密码", true, cx)),
            revision: 0,
        }
    }
    fn credentials_committed(&self, mode: Mode, cx: &gpui::App) -> bool {
        match mode {
            Mode::Import => {
                self.protection.read(cx).committed()
                    && (!self.before_import
                        || (self.master.read(cx).committed()
                            && self.backup_password.read(cx).committed()))
            }
            Mode::Export(ExportFormat::PasswordJson) => {
                self.master.read(cx).committed() && self.protection.read(cx).committed()
            }
            Mode::Export(_) => self.master.read(cx).committed(),
        }
    }

    pub fn clear(&mut self, cx: &mut Context<VaultPreview>) {
        self.master.update(cx, |input, cx| input.set("", cx));
        self.protection.update(cx, |input, cx| input.set("", cx));
        self.plaintext_confirmed = false;
        self.backup_password
            .update(cx, |input, cx| input.set("", cx));
        self.before_import = false;
        self.revision = self.revision.wrapping_add(1);
    }
}

fn plaintext(mode: Mode) -> bool {
    matches!(
        mode,
        Mode::Export(ExportFormat::PlainJson | ExportFormat::Csv)
    )
}

fn data_page(page: Page, tab: crate::ui::SettingsTab) -> bool {
    page == Page::Backup || (page == Page::Settings && tab == crate::ui::SettingsTab::Data)
}

fn backup_complete(report: &bytewarden_core::desktop::ExportReport) -> bool {
    report.within_import_limits == Some(true)
        && report.skipped_restricted == 0
        && report.omitted_unsupported == 0
        && report.omitted_attachments == 0
        && (report.items > 0 || report.folders > 0)
}

impl VaultPreview {
    #[cfg(all(test, windows, feature = "test-support"))]
    pub(crate) fn test_import_with_backup(
        &mut self,
        root: &std::path::Path,
        cx: &mut Context<Self>,
    ) {
        let account = self.client.active().unwrap().id.clone();
        self.page = Page::Backup;
        self.backup.mode = Mode::Import;
        self.backup.before_import = true;
        self.backup
            .master
            .update(cx, |input, cx| input.set("asdfasdfasdf", cx));
        self.backup
            .backup_password
            .update(cx, |input, cx| input.set("synthetic-file-password", cx));
        assert!(self.backup_current(&account, self.backup.revision, cx));
        self.transfer_file(
            account,
            root.join("input.json"),
            Some(root.join("before.json")),
            cx,
        );
        assert!(self.backup.master.read(cx).value().is_empty());
        assert!(self.backup.backup_password.read(cx).value().is_empty());
    }

    fn backup_current(&self, account: &str, revision: u64, cx: &gpui::App) -> bool {
        data_page(self.page, self.ui.settings_tab)
            && !self.closing
            && !self.lock_queued
            && self.backup.revision == revision
            && self.client.sync_available()
            && (self.backup.mode != Mode::Import || !self.client.write_guard)
            && self.backup.credentials_committed(self.backup.mode, cx)
            && self.client.active().is_some_and(|a| a.id == account)
    }
    fn choose_backup_file(&mut self, cx: &mut Context<Self>) {
        let mode = self.backup.mode;
        if !self.client.sync_available() || (mode == Mode::Import && self.client.write_guard) {
            return;
        }
        if !self.backup.credentials_committed(mode, cx) {
            self.client.notice = "请先完成密码输入法组合，再继续。".into();
            cx.notify();
            return;
        }
        if plaintext(mode) && !self.backup.plaintext_confirmed {
            return;
        }
        if matches!(mode, Mode::Export(_)) && self.backup.master.read(cx).value().is_empty() {
            self.client.notice = "导出需要当前账户主密码。".into();
            cx.notify();
            return;
        }
        if mode == Mode::Export(ExportFormat::PasswordJson)
            && self.backup.protection.read(cx).value().is_empty()
        {
            self.client.notice = "请输入用于保护导出文件的独立密码。".into();
            cx.notify();
            return;
        }
        if mode == Mode::Import
            && self.backup.before_import
            && (self.backup.master.read(cx).value().is_empty()
                || self.backup.backup_password.read(cx).value().is_empty())
        {
            self.client.notice = "请填写当前账户主密码和新备份的独立文件密码。".into();
            cx.notify();
            return;
        }
        let (chooser, name) = match mode {
            Mode::Import => (FileChooser::Open, None),
            Mode::Export(ExportFormat::Csv) => (FileChooser::Save, Some("bytewarden-vault.csv")),
            Mode::Export(_) => (FileChooser::Save, Some("bytewarden-vault.json")),
        };
        let account = self.client.active().expect("online account").id.clone();
        self.backup.revision = self.backup.revision.wrapping_add(1);
        let revision = self.backup.revision;
        choose_file(
            cx,
            self.client.generation,
            chooser,
            name,
            move |this, path, cx| {
                if !this.backup_current(&account, revision, cx) {
                    return;
                }
                if mode == Mode::Import && this.backup.before_import {
                    choose_file(
                        cx,
                        this.client.generation,
                        FileChooser::Save,
                        Some("bytewarden-before-import.json"),
                        move |this, destination, cx| {
                            if this.backup_current(&account, revision, cx)
                                && this.backup.before_import
                            {
                                this.transfer_file(account, path, Some(destination), cx);
                            }
                        },
                    );
                } else {
                    this.transfer_file(account, path, None, cx);
                }
            },
        );
    }

    fn transfer_file(
        &mut self,
        account: String,
        path: std::path::PathBuf,
        destination: Option<std::path::PathBuf>,
        cx: &mut Context<Self>,
    ) {
        let mode = self.backup.mode;
        let confirmed = self.backup.plaintext_confirmed;
        if (plaintext(mode) && !confirmed) || self.backup.before_import != destination.is_some() {
            return;
        }
        let master = self.backup.master.update(cx, |input, cx| input.take(cx));
        let protection = self
            .backup
            .protection
            .update(cx, |input, cx| input.take(cx));
        let backup_password = self
            .backup
            .backup_password
            .update(cx, |input, cx| input.take(cx));
        self.backup.clear(cx);
        let request = Request::begin();
        self.run(
            "正在处理保险库文件", Some(request), cx,
            move || {
                if let Some(destination) = destination {
                    let report = match request.export(
                        &account, &destination, ExportFormat::PasswordJson, false, &master, &backup_password,
                    ) {
                        Ok(report) => report,
                        Err(error) => return Ok(Report::Stopped(format!(
                            "备份失败，已停止导入。{}", crate::client::status_text(&error)
                        ))),
                    };
                    if !backup_complete(&report) || !request.is_current() {
                        let reason = if !request.is_current() {
                            "操作已取消"
                        } else if report.within_import_limits != Some(true) {
                            "备份为空或超出本客户端导入上限"
                        } else {
                            "备份存在遗漏"
                        };
                        return Ok(Report::Stopped(format!("已保存备份。{reason}，未继续导入。")));
                    }
                }
                match mode {
                    Mode::Import => request.import(&account, &path, &protection).map(Report::Imported),
                    Mode::Export(format) => request.export(&account, &path, format, confirmed, &master, &protection).map(Report::Exported),
                }
            },
            move |this, result, _| match result {
                Ok(Report::Stopped(message)) => {
                    this.set_notice(crate::client::Notice::warning(message));
                }
                Ok(Report::Imported(result)) if !this.lock_queued => {
                    this.close_detail();
                    this.accept_synced_overview(result.overview);
                    this.client.notice = "保险库已导入。".into();
                }
                Ok(Report::Exported(report)) => {
                    let mut message = format!(
                        "已导出 {} 个条目和 {} 个文件夹。跳过受限项 {} 个、不支持的条目 {} 个，未包含 {} 个附件文件。",
                        report.items, report.folders, report.skipped_restricted, report.omitted_unsupported, report.omitted_attachments
                    );
                    if report.within_import_limits == Some(false) {
                        message.push_str("备份为空或超出本客户端导入上限，无法直接恢复。");
                    }
                    this.client.notice = message.into();
                }
                Ok(Report::Imported(_)) => {},
                Err(e) if mode == Mode::Import => this.mark_write_uncertain(&e),
                Err(e) => this.set_error_notice(&e),
            },
        );
    }

    pub fn render_backup(&self, now: std::time::Instant, cx: &Context<Self>) -> impl IntoElement {
        use crate::theme::{self, hex};
        use crate::ui::{
            components::{
                BtnVariant, btn, card_group, glyph_icon, info_bar, pill_chip,
                toggle_switch_animated,
            },
            toast::ToastKind,
            tokens::{font, glyph, space},
        };

        let pal = theme::palette();
        let mode = self.backup.mode;
        let plain_p = self.ui.toggle_progress(
            &gpui::ElementId::Name("allow-plaintext".into()),
            self.backup.plaintext_confirmed,
            now,
            self.animate,
        );
        div()
            .id("backup-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(space::M))
            .max_w(px(760.))
            .child(
                card_group("导入与导出个人保险库", Some(glyph::EXPORT)).child(
                    div()
                        .p(px(space::L))
                        .flex()
                        .flex_col()
                        .gap(px(space::M))
                        .child(
                            div()
                                .text_size(px(font::CAPTION))
                                .text_color(hex(pal.text_secondary))
                                .child("建议用密码保护 JSON，保存前会解密核对内容。导出不含附件文件、组织保险库和回收站。请单独保管文件密码并定期验证恢复。"),
                        )
                        .child(
                            div().flex().flex_wrap().gap(px(6.)).children(
                                MODES
                                    .iter()
                                    .copied()
                                    .enumerate()
                                    .map(|(i, (choice, label))| {
                                        pill_chip(("backup-mode", i), label, None, mode == choice)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if this.client.ready() {
                                                    this.backup.clear(cx);
                                                    this.backup.mode = choice;
                                                    cx.notify();
                                                }
                                            }))
                                    }),
                            ),
                        )
                        .when(matches!(mode, Mode::Export(_)), |el| {
                            el.child(self.backup.master.clone())
                        })
                        .when(
                            matches!(
                                mode,
                                Mode::Import | Mode::Export(ExportFormat::PasswordJson)
                            ),
                            |el| el.child(self.backup.protection.clone()),
                        )
                        .when(mode == Mode::Import, |el| {
                            el.child(
                                div()
                                    .text_size(px(font::CAPTION))
                                    .text_color(hex(pal.text_muted))
                                    .child("导入明文或账户限定备份时，文件密码留空。导入只新增条目。"),
                            )
                        })
                        .when(mode == Mode::Import, |el| {
                            el.child(btn("before-import", BtnVariant::Subtle)
                                .child(if self.backup.before_import { "已开启导入前加密备份 · 点击关闭" } else { "开启导入前加密备份" })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if this.client.ready() {
                                        this.backup.revision = this.backup.revision.wrapping_add(1);
                                        this.backup.before_import = !this.backup.before_import;
                                        this.backup.master.update(cx, |input, cx| input.set("", cx));
                                        this.backup.backup_password.update(cx, |input, cx| input.set("", cx));
                                        cx.notify();
                                    }
                                })))
                                .when(self.backup.before_import, |el| el.child(info_bar(ToastKind::Info, "先选导入文件，再选加密备份的保存位置。备份失败、为空或报告遗漏时停止导入。"))
                                    .child(self.backup.master.clone()).child(self.backup.backup_password.clone()))
                        })
                        .when(plaintext(mode), |el| {
                            el.child(info_bar(
                                ToastKind::Warning,
                                "注意：明文文件会暴露所有密码，在其他软件中打开后也可能留下副本。",
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .py(px(4.))
                                    .child(
                                        div()
                                            .text_size(px(font::BODY))
                                            .text_color(hex(pal.text))
                                            .child("我已了解风险，确认导出明文"),
                                    )
                                    .child(
                                        toggle_switch_animated(
                                            "allow-plaintext",
                                            self.backup.plaintext_confirmed,
                                            plain_p,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                if this.client.ready() {
                                                    this.backup.plaintext_confirmed =
                                                        !this.backup.plaintext_confirmed;
                                                    let next = this.backup.plaintext_confirmed;
                                                    this.ui.animate_toggle(
                                                        "allow-plaintext",
                                                        next,
                                                        this.animate,
                                                    );
                                                    cx.notify();
                                                }
                                            }),
                                        ),
                                    ),
                            )
                        })
                        .when(
                            self.client.sync_available()
                                && (!plaintext(mode) || self.backup.plaintext_confirmed),
                            |el| {
                                el.child(
                                    btn("backup-file", BtnVariant::Primary)
                                        .h(px(36.))
                                        .child(glyph_icon(
                                            if mode == Mode::Import {
                                                glyph::UPLOAD
                                            } else {
                                                glyph::DOWNLOAD
                                            },
                                            14.,
                                        ))
                                        .child(if mode == Mode::Import {
                                            "选择文件并导入"
                                        } else {
                                            "选择保存位置并导出"
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.choose_backup_file(cx)
                                        })),
                                )
                            },
                        )
                        .when(!self.client.sync_available(), |el| {
                            el.child(info_bar(
                                ToastKind::Info,
                                "请登录并解锁在线保险库后再执行导入或导出。",
                            ))
                        }),
                ),
            )
    }
}

enum Report {
    Stopped(String),
    Imported(bytewarden_core::desktop::Mutation),
    Exported(bytewarden_core::desktop::ExportReport),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_data_pages_accept_file_callbacks() {
        use crate::ui::SettingsTab;
        assert!(data_page(Page::Backup, SettingsTab::Appearance));
        assert!(data_page(Page::Settings, SettingsTab::Data));
        assert!(!data_page(Page::Settings, SettingsTab::Security));
        assert!(!data_page(Page::Vault, SettingsTab::Data));
    }
    #[test]
    fn incomplete_automatic_backup_stops_import() {
        for (items, skipped_restricted, omitted_unsupported, omitted_attachments, expected) in [
            (1, 0, 0, 0, true),
            (0, 0, 0, 0, false),
            (1, 1, 0, 0, false),
            (1, 0, 1, 0, false),
            (1, 0, 0, 1, false),
        ] {
            let mut report = bytewarden_core::desktop::ExportReport {
                within_import_limits: Some(true),
                items,
                folders: 0,
                skipped_restricted,
                omitted_unsupported,
                omitted_attachments,
            };
            assert_eq!(backup_complete(&report), expected);
            report.within_import_limits = Some(false);
            assert!(!backup_complete(&report));
        }
    }
}
