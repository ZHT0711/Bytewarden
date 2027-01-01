//! An explicit paste owns its source only until confirmation or dismissal.
//! Neither the clipboard nor the source text participates in rendering.
use super::{
    paste_format::{self, Format},
    *,
};
use bytewarden_core::desktop::Session;

#[cfg(all(test, feature = "test-support"))]
#[path = "paste_tests.rs"]
mod tests;

enum Source {
    Variables(Vec<DraftField>),
    Single {
        name: Entity<Input>,
        value: Zeroizing<String>,
        suggested: bool,
    },
    Private {
        value: Zeroizing<String>,
        passphrase: Entity<Input>,
    },
}

pub(crate) struct PastePreview {
    source: Source,
    account: String,
    generation: u64,
    fresh: bool,
}

impl PastePreview {
    pub(in crate::editor) fn clear_inputs(&self, cx: &mut gpui::App) {
        match &self.source {
            Source::Private {
                passphrase: input, ..
            }
            | Source::Single { name: input, .. } => {
                input.update(cx, |v, cx| v.set("", cx));
            }
            Source::Variables(_) => {}
        }
    }
}

fn clipboard_text(cx: &gpui::App) -> Result<Zeroizing<String>, String> {
    let text = crate::clipboard::single_text(cx)?;
    if text.len() > MAX_FILE {
        return Err("请粘贴不超过 64 KiB 的文本。".into());
    }
    Ok(text)
}

impl Source {
    fn parse(text: Zeroizing<String>, cx: &mut gpui::App) -> Result<Self, String> {
        let format = paste_format::detect(&text);
        let raw = text.trim_matches([' ', '\r', '\n', '\t']);
        match format {
            Format::Env => Ok(Self::Variables(parse_env(&text)?)),
            Format::PrivateKey => Ok(Self::Private {
                value: Zeroizing::new(format!("{raw}\n")),
                passphrase: cx.new(|cx| Input::new("临时口令（未加密请留空）", true, cx)),
            }),
            Format::Token(_) | Format::Unknown => {
                // An opaque, single value has no implicit destination. Do not
                // reinterpret a malformed file, command or key as a token.
                let suggestion = match format {
                    Format::Token(label) => label,
                    _ if !raw.is_empty()
                        && text.len() <= MAX_FILE
                        && !raw.contains(char::is_whitespace)
                        && !raw.contains(char::is_control)
                        && !raw.contains([
                            '\u{feff}', '\u{200b}', '\'', '"', '#', '$', '\0', ';', '|', '\\',
                        ])
                        && !raw.trim_end_matches('=').contains('=')
                        && !raw.starts_with("-----") =>
                    {
                        ""
                    }
                    _ => {
                        return Err(
                            "无法识别，请粘贴单个令牌、逐行 KEY=value 或完整的 SSH 私钥。".into(),
                        );
                    }
                };
                let name = cx.new(|cx| {
                    let mut input = Input::new("输入变量名，例如 API_KEY", false, cx);
                    input.set_identifier_only();
                    input.set(suggestion, cx);
                    input
                });
                Ok(Self::Single {
                    name,
                    value: Zeroizing::new(raw.to_owned()),
                    suggested: !suggestion.is_empty(),
                })
            }
        }
    }

    fn item_type(&self) -> u8 {
        if matches!(self, Self::Private { .. }) {
            5
        } else {
            2
        }
    }

    fn check_length(&self, blob: bool, cx: &gpui::App) -> Result<(), &'static str> {
        match self {
            Self::Variables(vars) => vars.iter().try_for_each(|f| {
                env_file::check_length(
                    f.name.as_deref().unwrap_or_default(),
                    f.value.as_deref().unwrap_or_default(),
                    blob,
                )
            }),
            Self::Single { name, value, .. } => {
                // An unknown token still needs at least one byte for its future name.
                let key = name.read(cx).value();
                env_file::check_length(if key.is_empty() { "_" } else { key }, value, blob)
            }
            Self::Private { .. } => Ok(()), // Budget the normalized result of SDK import.
        }
    }
}

impl Editor {
    pub(crate) fn previewing_paste(&self) -> bool {
        self.paste.is_some()
    }

    fn paste_target(&self, kind: u8, cx: &gpui::App) -> Result<(), &'static str> {
        if self.draft.item_type != kind {
            return Err(if kind == 5 {
                "请在 SSH 密钥条目中粘贴私钥。"
            } else {
                "请在安全笔记或开发者密钥条目中粘贴变量。"
            });
        }
        if self.must_resync || !self.committed(cx) {
            return Err("请先完成当前输入或同步核对。");
        }
        if kind == 5
            && (self.ssh_key_prepared(cx) || !ssh_value(&self.fields, "privateKey", cx).is_empty())
        {
            return Err("已有私钥，未覆盖。请先选择更换密钥或清空未解析的输入。");
        }
        Ok(())
    }
}

impl VaultPreview {
    pub(crate) fn discard_stale_paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(p) = self.client.editor.as_ref().and_then(|e| e.paste.as_ref()) else {
            return;
        };
        if self.client.overview_generation != p.generation
            || self.client.active().is_none_or(|a| a.id != p.account)
            || self.client.state() != Session::Unlocked
            || self.closing
            || self.lock_queued
        {
            self.cancel_paste_preview(window, cx);
        }
    }

    fn paste_available(&self) -> bool {
        self.page == crate::Page::Vault
            && self.client.ready()
            && self.client.state() == Session::Unlocked
            && !self.closing
            && !self.lock_queued
            && !self.selection.active
            && self.selection.pending.is_none()
            && !self.ui.palette_open
            && !self.ui.shortcuts_open
            && self.ui.icon_picker.is_none()
            && !self.passkeys.has_modal()
            && !self.browser_bridge.has_modal()
            && !self.folders.has_form()
            && !self.client.show_accounts
            && self.client.form.is_none()
            && !self.client.write_guard
            && self.client.overview.as_ref().is_some_and(|o| !o.read_only)
    }

    pub(crate) fn smart_paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.paste_available()
            || self.client.editor.as_ref().is_some_and(|e| {
                !matches!(e.draft.item_type, 2 | 5) || e.must_resync || !e.committed(cx)
            })
        {
            return;
        }
        let source = clipboard_text(cx).and_then(|text| Source::parse(text, cx));
        let source = match source {
            Ok(source) => source,
            Err(message) => {
                self.client.notice = message.into();
                cx.notify();
                return;
            }
        };
        let kind = source.item_type();
        let fresh = self.client.editor.is_none();
        let blob = self.client.editor.as_ref().map_or_else(
            || {
                self.client
                    .overview
                    .as_ref()
                    .is_some_and(|o| o.personal_blob_encryption)
            },
            |e| e.blob_encryption,
        );
        if let Err(message) = source.check_length(blob, cx) {
            self.client.notice = message.into();
            cx.notify();
            return;
        }
        self.ui.close_popovers(self.animate);
        if fresh {
            self.new_item_of_kind(kind, window, cx);
        }
        let Some(account) = self.client.active().map(|a| a.id.clone()) else {
            return;
        };
        let Some(editor) = self.client.editor.as_mut() else {
            return;
        };
        if let Err(message) = editor.paste_target(kind, cx) {
            self.client.notice = message.into();
            cx.notify();
            return;
        }
        match &source {
            Source::Single { name, .. } => name.read(cx).focus(window),
            _ => self.focus.focus(window),
        }
        editor.paste = Some(Box::new(PastePreview {
            source,
            account,
            fresh,
            generation: self.client.overview_generation,
        }));
        self.client.notice.clear();
        cx.notify();
    }

    pub(crate) fn cancel_paste_preview(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.client.editor.as_mut() else {
            return;
        };
        let Some(preview) = editor.paste.take() else {
            return;
        };
        preview.clear_inputs(cx);
        if preview.fresh {
            self.close_form(cx);
            self.ui.trigger_vault_narrow(false, self.animate);
            self.focus.focus(window);
        } else {
            editor.name.read(cx).focus(window);
        }
        self.client.notice = "已取消粘贴。".into();
        cx.notify();
    }

    fn apply_paste_preview(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.paste_available() {
            return;
        }
        let Some(account) = self.client.active() else {
            return;
        };
        let Some(editor) = self.client.editor.as_ref() else {
            return;
        };
        let Some(preview) = &editor.paste else { return };
        if preview.account != account.id || preview.generation != self.client.overview_generation {
            self.cancel_paste_preview(window, cx);
            self.client.notice = "保险库已更新，请重新粘贴。".into();
            return;
        }
        if let Source::Private { passphrase, .. } = &preview.source
            && !passphrase.read(cx).committed()
        {
            passphrase.read(cx).focus(window);
            return;
        }
        if let Source::Single { name, value, .. } = &preview.source {
            let input = name.read(cx);
            let key = input.value().trim();
            if !input.committed()
                || env_file::contains_line_break(input.value())
                || !env_file::valid_name(key)
                || key == value.as_str()
                || (value.len() >= 8 && key.contains(value.as_str()))
                || matches!(paste_format::detect(key), Format::Token(_))
            {
                input.focus(window);
                self.client.notice =
                    "请填写有效的变量名，仅支持英文字母、数字和下划线，且不能以数字开头。".into();
                cx.notify();
                return;
            }
        }
        let Some(editor) = self.client.editor.as_mut() else {
            return;
        };
        let Some(preview) = editor.paste.take() else {
            return;
        };
        let result = editor
            .paste_target(preview.source.item_type(), cx)
            .and_then(|()| match &preview.source {
                Source::Variables(vars) => env_file::merge_env(editor, vars, cx),
                Source::Single { name, value, .. } => {
                    let var = field(name.read(cx).value().trim(), value, true);
                    let unnamed = editor.name.read(cx).value().trim().is_empty();
                    let result = env_file::merge_env(editor, std::slice::from_ref(&var), cx)?;
                    if unnamed {
                        editor.name.update(cx, |i, cx| {
                            i.set(var.name.as_deref().unwrap_or_default(), cx)
                        });
                    }
                    Ok(result)
                }
                Source::Private { value, passphrase } => {
                    let (_, input) = editor
                        .fields
                        .iter()
                        .find(|(k, _)| *k == "privateKey")
                        .ok_or("缺少私钥输入框。")?;
                    // Only the preview's own passphrase belongs to this key. A
                    // blank confirmation must also discard any prior draft secret.
                    if let Some(ssh) = &editor.ssh {
                        let temp = passphrase.update(cx, |v, cx| v.take(cx));
                        ssh.passphrase.update(cx, |v, cx| v.set(&temp, cx));
                    }
                    input.input.update(cx, |i, cx| {
                        i.set_revealed(false, cx);
                        i.set(value, cx);
                    });
                    Ok((0, 0))
                }
            });
        match result {
            Err(message) => {
                if let Source::Single { name, .. } = &preview.source {
                    name.read(cx).focus(window);
                }
                editor.paste = Some(preview);
                self.client.notice = message.into();
            }
            Ok(_) if matches!(preview.source, Source::Private { .. }) => {
                preview.clear_inputs(cx);
                self.focus.focus(window);
                self.developer_job(Job::Paste, cx);
            }
            Ok((added, filled)) => {
                preview.clear_inputs(cx);
                editor.name.read(cx).focus(window);
                self.client.notice =
                    format!("新增 {added} 项，填入 {filled} 个空字段。值已隐藏，保存后生效。")
                        .into();
            }
        }
        cx.notify();
    }

    pub(in crate::editor) fn render_paste_preview(&self, preview: &PastePreview) -> gpui::Div {
        let pal = theme::palette();
        let mut body = div()
            .p(px(space::L))
            .flex()
            .flex_col()
            .gap(px(space::M))
            .text_color(hex(pal.text_secondary))
            .text_size(px(font::BODY));
        let title = match &preview.source {
            Source::Variables(vars) => {
                body = body.child(format!("识别到 {} 个环境变量。仅填入同名空字段或新增隐藏字段，遇到冲突将全部取消。", vars.len()))
                    .child(div().flex().flex_col().gap(px(4.)).children(vars.iter().filter_map(|f| f.name.as_ref()).map(|name| {
                        div().text_color(hex(pal.text)).child(name.clone())
                    })));
                ".env 环境变量"
            }
            Source::Single {
                name, suggested, ..
            } => {
                body = body
                    .child(if *suggested {
                        "已根据令牌格式建议变量名。请核对后填入隐藏字段。"
                    } else {
                        "无法确定服务，请指定要填入的隐藏变量名。"
                    })
                    .child(name.clone());
                "单个密钥"
            }
            Source::Private { passphrase, .. } => {
                body = body.child("识别到一个私钥块。将在本机解析，核对公钥指纹后再保存。加密私钥请填写临时口令，口令不会保存。")
                    .child(passphrase.clone());
                "SSH 私钥"
            }
        };
        card_group(title, Some(glyph::KEY)).child(body)
    }

    // Keep confirmation outside the scrolling list and away from the editor's
    // Save button. A second click at the same position must not submit a draft.
    pub(crate) fn paste_footer(&self, gutter: f32, cx: &Context<Self>) -> gpui::Div {
        let Some(preview) = self.client.editor.as_ref().and_then(|e| e.paste.as_ref()) else {
            return div();
        };
        let action = match preview.source {
            Source::Private { .. } => "在本机解析",
            _ => "填入草稿",
        };
        let pal = theme::palette();
        // The compact pane slides in horizontally while the editor rises.
        // Keep the full click target inside the viewport even on its first frame.
        div()
            .flex_shrink_0()
            .px(px(gutter.max(space::XL)))
            .py(px(space::L))
            .border_t_1()
            .border_color(hex(pal.border_subtle))
            .child(
                div()
                    .w_full()
                    .max_w(px(crate::ui::tokens::size::DETAIL_MAX))
                    .mx_auto()
                    .flex()
                    .items_center()
                    .gap(px(space::M))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(font::CAPTION))
                            .text_color(hex(pal.text_secondary))
                            .child("核对草稿后再保存"),
                    )
                    .child(
                        btn("paste-apply", BtnVariant::Primary)
                            .debug_selector(|| "paste-apply".into())
                            .child(action)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.apply_paste_preview(window, cx)
                            })),
                    ),
            )
    }
}
