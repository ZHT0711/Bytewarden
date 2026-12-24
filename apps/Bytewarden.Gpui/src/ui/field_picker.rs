//! A transient field chooser shared by the command palette and floating window.
//! Searches only the already authorized labels, never secret values.
use super::*;
use crate::{
    theme::{self, hex},
    ui::{
        components::{BtnVariant, btn, glyph_icon, token_expiry_label},
        tokens::{font, glyph, radius, space},
    },
};
use desktop::{DeveloperChoice, DeveloperFields, DeveloperKind};
use gpui::{div, px};

pub(super) struct Picker {
    pub(super) input: Entity<Input>,
    request: Request,
    fields: DeveloperFields,
    selected: Option<usize>,
    scroll: ScrollHandle,
    query: Zeroizing<String>,
    rejected_paste: bool,
}

// Parse literal references only. Never expand the process environment, run a
// shell, or reinterpret an environment variable as an SSH field alias.
fn windows_variable(raw: &str) -> Option<&str> {
    let name = if let Some(rest) = raw.strip_prefix('%') {
        rest.strip_suffix('%')?
    } else {
        let rest = raw.strip_prefix('$')?;
        let reference = if let Some(braced) = rest.strip_prefix('{') {
            braced.strip_suffix('}')?
        } else {
            rest.strip_suffix('=').unwrap_or(rest).trim_end()
        };
        let (provider, name) = reference.split_once(':')?;
        if !provider.eq_ignore_ascii_case("env") {
            return None;
        }
        name
    };
    desktop::is_variable_name(name).then_some(name)
}

// An ambiguous substring can narrow the list, never select a value.
fn target_name(raw: &str) -> &str {
    let unwrapped = raw.strip_prefix("export ").unwrap_or(raw).trim_start();
    if let Some(inner) = unwrapped
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
    {
        return inner;
    }
    unwrapped.strip_suffix('=').unwrap_or(unwrapped).trim_end()
}

// Only copy the label from this authorized picker into the public input. A
// pasted secret may itself look like an identifier, so syntax alone is unsafe.
fn pasted_label<'a>(choices: &'a [DeveloperChoice], source: &str) -> Option<&'a str> {
    if source.len() > 256 {
        return None;
    }
    let reference = source.trim_ascii();
    if reference.contains(char::is_control) || reference.contains(['\u{2028}', '\u{2029}']) {
        return None;
    }
    // Never send untrusted clipboard text through the substring search. Even
    // a syntactically valid but unknown identifier could itself be a secret.
    let variable = windows_variable(reference);
    let name = variable.unwrap_or_else(|| target_name(reference));
    if !desktop::is_variable_name(name) && !matches!(name, "SSH 公钥" | "SSH 密钥指纹") {
        return None;
    }
    let mut hits = choices.iter().filter(|choice| {
        (variable.is_none() || choice.kind == DeveloperKind::Variable) && exact_label(choice, name)
    });
    let label = hits.next()?.label.as_str();
    hits.next().is_none().then_some(label)
}

fn exact_label(choice: &DeveloperChoice, target: &str) -> bool {
    choice.label.eq_ignore_ascii_case(target)
        || match choice.kind {
            DeveloperKind::Variable => false,
            DeveloperKind::SshPublicKey => target.eq_ignore_ascii_case("publicKey"),
            DeveloperKind::SshFingerprint => target.eq_ignore_ascii_case("keyFingerprint"),
        }
}

fn matching(choices: &[DeveloperChoice], query: &str) -> (Vec<usize>, Option<usize>) {
    let query = query.trim();
    let variable = windows_variable(query);
    let target = variable.unwrap_or_else(|| target_name(query));
    let mut matches = Vec::new();
    let mut recommended = None;
    let mut exact = 0;
    let term = target.to_ascii_lowercase();
    for (index, choice) in choices.iter().enumerate() {
        if variable.is_some() && choice.kind != DeveloperKind::Variable {
            continue;
        }
        let name = &choice.label;
        if exact_label(choice, target) {
            recommended = Some(index);
            exact += 1;
            matches.push(index);
        } else if query.is_empty() || !term.is_empty() && name.to_ascii_lowercase().contains(&term)
        {
            matches.push(index);
        }
    }
    if exact > 1 {
        recommended = None;
    }
    if query.is_empty() {
        recommended = choices
            .iter()
            .position(|c| c.kind == DeveloperKind::SshPublicKey)
            .or_else(|| (choices.len() == 1).then_some(0));
    }
    if let Some(index) = recommended
        && let Some(pos) = matches.iter().position(|i| *i == index)
    {
        matches[..=pos].rotate_right(1);
    }
    (matches, recommended)
}

impl Picker {
    fn results(&self, cx: &gpui::App) -> (Vec<usize>, Option<usize>) {
        let (rows, recommended) = matching(self.fields.choices(), self.input.read(cx).value());
        let selection = self
            .selected
            .filter(|index| rows.contains(index))
            .or(recommended.filter(|_| !self.rejected_paste));
        (rows, selection)
    }
}

impl VaultPreview {
    #[cfg(all(windows, test, feature = "test-support"))]
    pub(crate) fn picker_query_for_test(&self) -> Entity<Input> {
        self.ui.quick.picker.as_ref().unwrap().input.clone()
    }

    pub(super) fn open_field_picker(
        &mut self,
        request: Request,
        fields: DeveloperFields,
        cx: &mut Context<Self>,
    ) {
        let query = cx.new(|cx| {
            let hint = if fields
                .choices()
                .first()
                .is_some_and(|c| c.kind == DeveloperKind::Variable)
            {
                "字段名、KEY=、$env:KEY 或 %KEY%"
            } else {
                "搜索 SSH 公钥或密钥指纹"
            };
            let mut input = Input::new(hint, false, cx);
            // The outer capture handler is the only route for clipboard text.
            input.set_identifier_only();
            input
        });
        cx.observe(&query, |this, input, cx| {
            if let Some(picker) = &mut this.ui.quick.picker
                && picker.input == input
                && input.read(cx).committed()
                && picker.query.as_str() != input.read(cx).value()
            {
                picker.query = Zeroizing::new(input.read(cx).value().to_owned());
                picker.rejected_paste = false;
                picker.selected = None;
                picker.scroll.scroll_to_item(0);
                this.ui.quick.feedback = None;
                cx.notify();
            }
        })
        .detach();
        let quick = &mut self.ui.quick;
        quick.verifying = false;
        quick.picker = Some(Box::new(Picker {
            input: query,
            request,
            fields,
            selected: None,
            scroll: ScrollHandle::new(),
            query: Zeroizing::default(),
            rejected_paste: false,
        }));
        self.focus_quick_input(cx);
        cx.notify();
    }

    fn paste_field_target(&mut self, request: Request, cx: &mut Context<Self>) {
        let Some(picker) = &mut self.ui.quick.picker else {
            return;
        };
        if picker.request != request || !request.is_current() || !picker.input.read(cx).committed()
        {
            return;
        }
        let source = crate::clipboard::single_text(cx).ok();
        let label = source
            .as_deref()
            .and_then(|value| pasted_label(picker.fields.choices(), value));
        picker.rejected_paste = label.is_none();
        picker.selected = None;
        picker.scroll.scroll_to_item(0);
        let text = label.unwrap_or_default();
        picker.query = Zeroizing::new(text.to_owned());
        picker.input.update(cx, |v, cx| v.set(text, cx));
        self.ui.quick.feedback = picker
            .rejected_paste
            .then(|| "请粘贴本条目已有的字段名或空赋值，不能包含值。".into());
        cx.notify();
    }

    pub(in crate::ui) fn step_field_picker(&mut self, up: bool, cx: &mut Context<Self>) {
        let Some(picker) = &mut self.ui.quick.picker else {
            return;
        };
        if !picker.input.read(cx).committed() {
            return;
        }
        let (rows, selected) = picker.results(cx);
        if rows.is_empty() {
            return;
        }
        let pos = selected.and_then(|index| rows.iter().position(|i| *i == index));
        let next = match (up, pos) {
            (true, Some(i)) => (i + rows.len() - 1) % rows.len(),
            (false, Some(i)) => (i + 1) % rows.len(),
            (true, None) => rows.len() - 1,
            (false, None) => 0,
        };
        picker.selected = Some(rows[next]);
        picker.rejected_paste = false;
        picker.scroll.scroll_to_item(next);
        self.ui.quick.feedback = None;
        cx.notify();
    }

    pub(in crate::ui) fn submit_field_picker(&mut self, cx: &mut Context<Self>) {
        let Some(picker) = &self.ui.quick.picker else {
            return;
        };
        if !picker.input.read(cx).committed() || picker.rejected_paste {
            return;
        }
        if let Some(index) = picker.results(cx).1 {
            self.copy_picked_field(picker.request, index, cx);
        } else {
            self.ui.quick.feedback = Some("请指明完整变量名，或用方向键选择要复制的字段。".into());
            cx.notify();
        }
    }

    fn copy_picked_field(&mut self, request: Request, index: usize, cx: &mut Context<Self>) {
        let Some((target, QuickField::Developer)) = self.ui.quick.pending.clone() else {
            return;
        };
        let Some(picker) = &self.ui.quick.picker else {
            return;
        };
        if request != picker.request
            || !picker.input.read(cx).committed()
            || !picker.results(cx).0.contains(&index)
        {
            return;
        }
        if !request.is_current() || !self.same_quick_target(&target, cx) {
            self.dismiss_quick_access(cx);
            return;
        }
        let Some(picker) = self.ui.quick.picker.take() else {
            return;
        };
        picker.input.update(cx, |input, cx| input.set("", cx));
        let label = match picker.fields.choices()[index].kind {
            DeveloperKind::Variable => "变量值",
            DeveloperKind::SshPublicKey => "SSH 公钥",
            DeveloperKind::SshFingerprint => "SSH 密钥指纹",
        };
        let copied = picker
            .fields
            .take(index)
            .is_some_and(|value| self.try_copy_protected(value, "quick-developer", label, cx));
        if copied {
            self.dismiss_quick_access(cx);
        } else {
            self.cancel_quick_field(cx);
            self.ui.quick.feedback = Some("未能复制，请重新选择字段。".into());
            self.focus_quick_input(cx);
            cx.notify();
        }
    }

    pub(in crate::ui) fn render_field_picker(&self, cx: &mut Context<Self>) -> gpui::Div {
        let quick = &self.ui.quick;
        let Some(picker) = &quick.picker else {
            return div();
        };
        let Some((target, QuickField::Developer)) = &quick.pending else {
            return div();
        };
        let Some(item) = self
            .client
            .overview
            .as_ref()
            .and_then(|o| o.items.get(target.index))
        else {
            return div();
        };
        let pal = theme::palette();
        let (rows, selected) = picker.results(cx);
        let request = picker.request;
        let choices = picker.fields.choices();
        div()
            .flex()
            .flex_col()
            .size_full()
            .text_color(hex(pal.text))
            .text_size(px(font::BODY))
            .capture_action(cx.listener(move |this, _: &crate::input::Paste, _, cx| {
                cx.stop_propagation();
                this.paste_field_target(request, cx);
            }))
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .justify_between()
                    .p(px(space::M))
                    .gap(px(space::S))
                    .child(
                        btn("quick-field-back", BtnVariant::Subtle)
                            .child("返回")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel_quick_field(cx);
                                this.focus_quick_input(cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(format!("选择字段 · {}", item.name)),
                    )
                    .child(
                        btn("quick-field-close", BtnVariant::Subtle)
                            .child(glyph_icon(glyph::CLOSE, 12.))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.close_command_palette(window, cx)
                            })),
                    ),
            )
            .child(
                div()
                    .px(px(space::M))
                    .pb(px(space::S))
                    .flex_shrink_0()
                    .child(picker.input.clone()),
            )
            .when_some(
                picker.fields.expiry_days(chrono::Utc::now().date_naive()),
                |el, days| {
                    el.child(
                        div()
                            .debug_selector(|| "quick-field-expiry".into())
                            .flex_shrink_0()
                            .px(px(space::M))
                            .pb(px(space::S))
                            .text_size(px(font::CAPTION))
                            .text_color(hex(if days < 0 { pal.danger } else { pal.warning }))
                            .child(token_expiry_label(days)),
                    )
                },
            )
            .child(
                div()
                    .id("developer-field-list")
                    .track_scroll(&picker.scroll)
                    .overflow_y_scroll()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .px(px(space::M))
                    .when(rows.is_empty(), |el| {
                        el.child(
                            div()
                                .p(px(space::L))
                                .text_color(hex(pal.text_secondary))
                                .child("没有匹配的字段"),
                        )
                    })
                    .children(rows.into_iter().map(|index| {
                        let choice = &choices[index];
                        let active = selected == Some(index);
                        let role = match choice.kind {
                            DeveloperKind::SshPublicKey => "公钥",
                            DeveloperKind::SshFingerprint => "SHA256",
                            DeveloperKind::Variable if choice.hidden => "隐藏值",
                            DeveloperKind::Variable => "文本",
                        };
                        // Distinct names can share the first 127 bytes. Keep the
                        // suffix visible before a click copies the selected value.
                        div()
                            .id(("pick-field", index))
                            .cursor_pointer()
                            .rounded(px(radius::CONTROL))
                            .min_h(px(44.))
                            .py(px(space::S))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(space::S))
                            .px(px(space::M))
                            .when(active, |el| el.bg(hex(pal.selected)))
                            .when(!active, |el| el.hover(move |el| el.bg(hex(pal.hover))))
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .whitespace_normal()
                                    .line_height(px(18.))
                                    .child(choice.label.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(hex(pal.text_secondary))
                                    .text_size(px(font::CAPTION))
                                    .child(role),
                            )
                            .child(glyph_icon(glyph::COPY, 13.))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.copy_picked_field(request, index, cx)
                            }))
                    })),
            )
            .child(
                div()
                    .p(px(space::M))
                    .flex_shrink_0()
                    .border_t_1()
                    .border_color(hex(pal.border_subtle))
                    .text_size(px(font::CAPTION))
                    .text_color(hex(pal.text_secondary))
                    .child(if let Some(message) = &quick.feedback {
                        message.clone()
                    } else if selected.is_some() {
                        "按 Enter 复制高亮字段的值，再回到目标应用粘贴".to_owned()
                    } else {
                        "用 ↑ ↓ 选择字段，按 Enter 复制单个值".to_owned()
                    }),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variable(name: &str) -> DeveloperChoice {
        DeveloperChoice {
            label: name.to_owned(),
            kind: DeveloperKind::Variable,
            hidden: true,
        }
    }

    #[test]
    fn only_an_exact_existing_label_can_enter_the_query_from_the_clipboard() {
        let choices = [variable("DB_PASSWORD_ALT"), variable("DB_PASSWORD")];
        for text in [
            "DB_PASSWORD",
            "db_password=\r\n",
            "export DB_PASSWORD =",
            "${DB_PASSWORD}",
        ] {
            assert_eq!(pasted_label(&choices, text), Some("DB_PASSWORD"));
            assert_eq!(matching(&choices, text), (vec![1, 0], Some(1)));
        }
        for text in [
            "DB_PASS",
            "UNRELATED",
            "",
            "  ",
            "=",
            "DB_PASSWORD=synthetic",
            "export DB_PASSWORD='x'",
            "DB_PASSWORD=\nOTHER=",
            "${DB_PASSWORD:-other}",
            "DB_PASSWORD\0",
            "DB_PASSWORD==",
        ] {
            assert!(pasted_label(&choices, text).is_none());
        }
        assert_eq!(matching(&choices, "DB_PASS"), (vec![0, 1], None));
        assert_eq!(matching(&choices, "ALT"), (vec![0], None));
        assert_eq!(matching(&choices, ""), (vec![0, 1], None));
        assert_eq!(matching(&choices[..1], ""), (vec![0], Some(0)));
        assert!(pasted_label(&[variable("X"), variable("x")], "X").is_none());
    }

    #[test]
    fn windows_references_only_recommend_one_existing_variable() {
        let choices = [variable("DB_PASSWORD_ALT"), variable("DB_PASSWORD")];
        for text in [
            "$env:DB_PASSWORD",
            " $EnV:db_password  \r\n",
            "$ENV:DB_PASSWORD =",
            "${env:db_password}",
            "%db_Password%",
        ] {
            assert_eq!(pasted_label(&choices, text), Some("DB_PASSWORD"), "{text}");
            assert_eq!(matching(&choices, text), (vec![1, 0], Some(1)), "{text}");
            let duplicate = [variable("DB_PASSWORD"), variable("db_password")];
            assert_eq!(pasted_label(&duplicate, text), None);
            assert_eq!(matching(&duplicate, text).1, None);
        }
        let longest = "D".repeat(128);
        assert_eq!(
            pasted_label(&[variable(&longest)], &format!("$env:{longest}")),
            Some(longest.as_str())
        );
    }

    #[test]
    fn variable_choices_with_alias_names_select_the_matching_variable() {
        let choices = [variable("publicKey"), variable("keyFingerprint")];
        for (reference, label, index) in [
            ("publicKey", "publicKey", 0),
            ("$env:PublicKey", "publicKey", 0),
            ("keyFingerprint", "keyFingerprint", 1),
            ("%KEYFINGERPRINT%", "keyFingerprint", 1),
        ] {
            assert_eq!(pasted_label(&choices, reference), Some(label));
            assert_eq!(matching(&choices, reference), (vec![index], Some(index)));
        }
    }

    #[test]
    fn pasted_label_enforces_the_pre_trim_256_byte_limit() {
        let label = "X".repeat(128);
        let reference = format!("${{env:{label}}}");
        let padded = format!("{reference:>256}");
        let oversized = format!("{padded} ");
        assert_eq!(padded.len(), 256);
        assert_eq!(
            pasted_label(&[variable(&label)], &padded),
            Some(label.as_str())
        );
        assert_eq!(oversized.len(), 257);
        assert_eq!(pasted_label(&[variable(&label)], &oversized), None);
    }

    #[test]
    fn malformed_windows_references_and_commands_never_select_a_value() {
        let choices = [variable("DB_PASSWORD")];
        for text in [
            "$env:DB_PASSWORD=synthetic",
            "$env:DB_PASSWORD = ''",
            "$env:DB_PASSWORD ==",
            "$env:DB_PASSWORD; echo test",
            "$env:DB_PASSWORD\r\n$env:OTHER",
            "$env: DB_PASSWORD",
            "$env:DB_PASSWORD.extra",
            "$env:DB_PASS",
            "$env:OTHER",
            "$other:DB_PASSWORD",
            "${env:DB_PASSWORD:-fallback}",
            "${env:DB_PASSWORD",
            "$env:${DB_PASSWORD}",
            "%DB_PASSWORD",
            "%DB_PASSWORD%\u{200b}",
            "%DB_PASSWORD%%OTHER%",
            "%DB_PASSWORD:~0,3%",
            "%DB_PASSWORD%=synthetic",
            "echo %DB_PASSWORD%",
            "export $env:DB_PASSWORD=",
            "%DB_PASSWORD%\0",
            "%DB_PASSWORD%\u{2028}OTHER",
        ] {
            assert_eq!(pasted_label(&choices, text), None, "{text}");
            assert_eq!(matching(&choices, text).1, None, "{text}");
        }
    }

    #[test]
    fn ssh_references_resolve_to_canonical_labels_and_prefer_the_public_key() {
        let choices = [
            DeveloperChoice {
                label: "SSH 密钥指纹".into(),
                kind: DeveloperKind::SshFingerprint,
                hidden: false,
            },
            DeveloperChoice {
                label: "SSH 公钥".into(),
                kind: DeveloperKind::SshPublicKey,
                hidden: false,
            },
        ];
        assert_eq!(matching(&choices, ""), (vec![1, 0], Some(1)));
        assert_eq!(pasted_label(&choices, "publicKey="), Some("SSH 公钥"));
        assert_eq!(
            pasted_label(&choices, "keyFingerprint"),
            Some("SSH 密钥指纹")
        );
        assert_eq!(pasted_label(&choices, "SSH 公钥"), Some("SSH 公钥"));
        assert!(pasted_label(&choices, "privateKey").is_none());
        for text in ["$env:publicKey", "%keyFingerprint%", "$env:privateKey"] {
            assert!(pasted_label(&choices, text).is_none());
            assert_eq!(matching(&choices, text).1, None);
        }
    }
}
