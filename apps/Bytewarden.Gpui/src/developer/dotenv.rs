use super::*;

pub(crate) use bytewarden_core::desktop::is_variable_name as valid_name;

// Syntax recognition and lossless export are independent of the current
// account. Only new values are subject to that account's write constraints.
pub(super) fn check_length(name: &str, value: &str, blob: bool) -> Result<(), &'static str> {
    if value.len() > MAX_FILE {
        return Err("单项内容超过 64 KiB，未导入任何变量。");
    }
    if !blob && value.len() > developer_limits::hidden_value_limit(name) {
        return Err(
            "隐藏变量名和值合计不能超过 3693 个 UTF-8 字节（已为历史记录预留空间），未导入任何变量。",
        );
    }
    Ok(())
}

// str::lines removes LF and CRLF. A remaining line break can hide an
// assignment in a comment or disappear when whitespace is trimmed.
pub(super) fn contains_line_break(text: &str) -> bool {
    text.contains(['\n', '\r', '\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'])
}

// A literal, single-line dotenv subset. Reject ambiguity rather than evaluating
// expansions, escapes, or shell expressions. Errors never contain input data.
pub(super) fn parse_env(text: &str) -> Result<Vec<DraftField>, String> {
    let mut result = Vec::new();
    visit_env(text, false, |key, value| {
        result.push(field(key, value, true))
    })?;
    Ok(result)
}

pub(super) fn is_env_paste(text: &str) -> bool {
    visit_env(text, true, |_, _| {}).is_ok()
}

// Clipboard recognition is deliberately more conservative than explicit file
// import. Reuse quoting, name, uniqueness and length checks without copying values.
fn visit_env(text: &str, guessing: bool, mut visit: impl FnMut(&str, &str)) -> Result<(), String> {
    if text.len() > MAX_FILE || text.contains('\0') {
        return Err("仅支持 64 KiB 以内的 UTF-8 文本。".into());
    }
    let mut names = [""; MAX_VARS];
    let mut count = 0;
    for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let bad = || format!("第 {} 行格式不明确，请使用单行 KEY=value。", i + 1);
        if contains_line_break(raw) {
            return Err(bad());
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let (key, v) = line.split_once('=').ok_or_else(bad)?;
        let key = key.trim();
        let v = v.trim_start();
        if !valid_name(key)
            || names[..count].iter().any(|k| k.eq_ignore_ascii_case(key))
            || guessing && (key.starts_with("ghp_") || key.starts_with("github_pat_"))
        {
            return Err(format!("第 {} 行变量名无效或重复。", i + 1));
        }
        let value = match v.as_bytes().first() {
            Some(&quote @ (b'\'' | b'"')) => {
                let (value, tail) = v[1..].split_once(quote as char).ok_or_else(bad)?;
                if !tail.trim().is_empty() && !tail.trim_start().starts_with('#')
                    || quote == b'"' && value.contains(['\\', '$', '`'])
                {
                    return Err(bad());
                }
                value
            }
            _ => {
                let value = match v.split_once('#') {
                    Some((prefix, _)) if prefix.ends_with(char::is_whitespace) => prefix.trim_end(),
                    Some(_) => {
                        return Err(format!("第 {} 行含有 #，请用单引号包住完整值。", i + 1));
                    }
                    None => v,
                };
                if guessing
                    && (value.starts_with('=')
                        || value.contains(char::is_whitespace)
                        || value.contains([';', '|']))
                {
                    return Err(bad());
                }
                if value.contains(['\'', '"', '\\', '$', '`']) {
                    return Err(bad());
                }
                value
            }
        };
        if count >= MAX_VARS {
            return Err("最多 64 个变量，请拆分为多个条目。".into());
        }
        names[count] = key;
        count += 1;
        visit(key, value);
    }
    if count == 0 {
        return Err("没有找到环境变量。".into());
    }
    // A single unquoted empty assignment can instead be an entire padded
    // token. Never expose a potential token as a field label or drop its '='.
    if guessing
        && count == 1
        && text
            .trim_start_matches('\u{feff}')
            .trim_ascii()
            .strip_suffix('=')
            == Some(names[0])
        && ((names[0].len() + 1).is_multiple_of(4)
            || names[0].bytes().any(|b| b.is_ascii_lowercase()))
    {
        return Err("无法区分空变量和单项内容。".into());
    }
    Ok(())
}

// Only created by an explicit editor action. Reject an ambiguous or partial export.
pub(super) fn dotenv<'a>(
    fields: impl Iterator<Item = (&'a str, &'a str, u8)>,
) -> Result<Zeroizing<String>, &'static str> {
    let mut keys = Vec::<&str>::new();
    let mut output = Zeroizing::new(String::new());
    for (name, value, kind) in fields {
        // Check the stored name before trimming or skipping metadata.
        if contains_line_break(name) {
            return Err("字段名称含有换行符，未复制任何变量。");
        }
        let name = name.trim();
        if matches!(name, EXPIRY | "权限范围" | "服务地址") && kind == 0 {
            continue;
        }
        if kind > 1 || !valid_name(name) || keys.iter().any(|k| k.eq_ignore_ascii_case(name)) {
            return Err("请检查变量名、重复项和字段类型，仅支持文本或隐藏字段。");
        }
        if value.contains('\0') || contains_line_break(value) {
            return Err("存在多行或含无效字符的值，无法无损复制。");
        }
        let quote = if !value.contains('\'') {
            '\''
        } else if !value.contains(['"', '\\', '$', '`']) {
            '"'
        } else {
            return Err("存在无法用单引号或双引号原样表示的值，请单独复制该字段。");
        };
        if keys.len() >= MAX_VARS || output.len() + name.len() + value.len() + 4 > MAX_FILE {
            return Err("最多复制 64 个变量，总长度不超过 64 KiB。");
        }
        keys.push(name);
        output.push_str(name);
        output.push('=');
        output.push(quote);
        output.push_str(value);
        output.push(quote);
        output.push('\n');
    }
    if keys.is_empty() {
        return Err("请先添加环境变量。");
    }
    Ok(output)
}

/// Fill unique, empty template slots in place. Returns (added, filled).
pub(super) fn merge_env(
    editor: &mut Editor,
    vars: &[DraftField],
    cx: &mut gpui::App,
) -> Result<(usize, usize), &'static str> {
    const CONFLICT: &str = "存在重名、非空或类型不兼容的字段，未导入任何变量。";
    const INVALID: &str = "环境变量格式无效，未导入任何变量。";
    if editor.draft.item_type != 2 || vars.is_empty() || vars.len() > MAX_VARS {
        return Err(INVALID);
    }

    // Stage only names, indices and borrowed values. No editor changes on conflict.
    let mut additions = Vec::new();
    let mut targets = Vec::with_capacity(vars.len());
    for (i, var) in vars.iter().enumerate() {
        let name = var.name.as_deref().ok_or(INVALID)?;
        let value = var.value.as_deref().ok_or(INVALID)?;
        if !valid_name(name) || value.contains('\0') || contains_line_break(value) {
            return Err(INVALID);
        }
        if var.r#type > 1
            || vars[..i].iter().any(|other| {
                other
                    .name
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
            })
        {
            return Err(CONFLICT);
        }
        let mut matches = editor
            .custom_fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name.read(cx).value().trim().eq_ignore_ascii_case(name));
        let index = if let Some((index, existing)) = matches.next() {
            if matches.next().is_some()
                || existing.kind > 1
                || !existing.value.read(cx).value().is_empty()
            {
                return Err(CONFLICT);
            }
            index
        } else {
            let index = editor.custom_fields.len() + additions.len();
            additions.push(field(name, "", true));
            index
        };
        // A pre-existing template may have surrounding spaces. Budget against
        // the actual stored name used by the SDK's password history.
        let stored_name = editor
            .custom_fields
            .get(index)
            .map_or(name, |f| f.name.read(cx).value());
        if contains_line_break(stored_name) {
            return Err("目标字段名称含有换行符，未导入任何变量。");
        }
        check_length(stored_name, value, editor.blob_encryption)?;
        targets.push((index, value));
    }

    // append_fields checks the final capacity, IME state and resync flag before writing.
    editor.append_fields(&additions, ".env", cx)?;
    for (index, value) in targets {
        let slot = &mut editor.custom_fields[index];
        slot.set_kind(1, editor.draft.item_type, cx);
        slot.had_value = true; // An explicit KEY= must stay Some("") when collected.
        slot.value.update(cx, |input, cx| {
            input.set(value, cx);
            input.set_revealed(false, cx);
        });
    }
    Ok((additions.len(), vars.len() - additions.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_accepts_bom_crlf_comments_and_quoted_unicode() {
        let text = concat!(
            "\u{feff}# 合成注释\r\n",
            "# second synthetic comment\r\n",
            "\r\n",
            "SYNTHETIC_TEXT=\"你好，世界\"\r\n",
        );

        let fields = parse_env(text).expect("CRLF assignments should parse");
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name.as_deref(), Some("SYNTHETIC_TEXT"));
        assert_eq!(fields[0].value.as_deref(), Some("你好，世界"));
        assert!(is_env_paste(text));
    }

    #[test]
    fn env_rejects_bare_cr_with_earlier_valid_assignment() {
        let cases = [
            ("blank", "\r"),
            ("after hash", "#\rSYNTHETIC_HIDDEN=alpha"),
            (
                "after comment",
                "# synthetic comment\rSYNTHETIC_HIDDEN=alpha",
            ),
            ("before equals", "SYNTHETIC_VALUE\r=alpha"),
            ("before value", "SYNTHETIC_VALUE=\ralpha"),
            ("after value", "SYNTHETIC_VALUE=alpha\r"),
        ];

        for (label, trailing) in cases {
            let text = format!("SYNTHETIC_GOOD=ok\n{trailing}");
            assert_eq!(
                parse_env(&text).err().as_deref(),
                Some("第 2 行格式不明确，请使用单行 KEY=value。"),
                "{label}",
            );
            assert!(!is_env_paste(&text), "{label}");
        }
    }

    #[test]
    fn env_rejects_line_breaks_that_hide_assignments_in_comments() {
        let first = "SYNTHETIC_FIRST=\"中文\t值\"";
        let hidden = "SYNTHETIC_SECOND=synthetic";

        assert_eq!(
            parse_env(first).unwrap()[0].value.as_deref(),
            Some("中文\t值")
        );
        assert!(is_env_paste(first));

        for line_break in ['\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'] {
            let input = format!("{first}\n# synthetic comment{line_break}{hidden}");
            assert!(!is_env_paste(&input));
            assert_eq!(
                parse_env(&input).err().as_deref(),
                Some("第 2 行格式不明确，请使用单行 KEY=value。")
            );
        }
    }

    #[test]
    fn env_limit_counts_utf8_bytes_exactly() {
        let mut exact = String::from("# synthetic 注释\nSYNTHETIC_VALUE=ok");
        let padding = MAX_FILE - exact.len();
        exact.insert_str(1, &"x".repeat(padding));
        assert_eq!(exact.len(), MAX_FILE);

        let fields = parse_env(&exact).expect("exactly 64 KiB should parse");
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name.as_deref(), Some("SYNTHETIC_VALUE"));
        assert_eq!(fields[0].value.as_deref(), Some("ok"));
        assert!(is_env_paste(&exact));

        let mut too_large = exact;
        too_large.insert(1, 'x');
        assert_eq!(too_large.len(), MAX_FILE + 1);
        assert_eq!(
            parse_env(&too_large).err().as_deref(),
            Some("仅支持 64 KiB 以内的 UTF-8 文本。"),
        );
        assert!(!is_env_paste(&too_large));
    }

    #[test]
    fn apostrophes_round_trip_without_expansion_or_escaping() {
        let fields = [
            ("FIRST", "  示例's # a=b  ", 1),
            ("SECOND", "\"$HOME\" \\ `literal`", 0),
            ("EMPTY", "", 1),
            (EXPIRY, "2030-01-01", 0),
            ("权限范围", "read", 0),
            ("服务地址", "example.org", 0),
        ];
        let encoded = dotenv(fields.into_iter()).unwrap();
        assert!(encoded.starts_with("FIRST=\"  示例's # a=b  \"\n"));
        let parsed = parse_env(&encoded).unwrap();
        assert_eq!(parsed.len(), 3);
        for (var, (name, value, _)) in parsed.iter().zip(fields) {
            assert_eq!(var.name.as_deref(), Some(name));
            assert_eq!(var.value.as_deref(), Some(value));
            assert_eq!(var.r#type, 1);
        }
        assert!(dotenv([("A", "x", 1), (EXPIRY, "", 1)].into_iter()).is_err());
    }

    #[test]
    fn unsupported_literals_reject_the_whole_export() {
        for value in [
            "a'\"b",
            "a'\\b",
            "a'$b",
            "a'`b",
            "a'\nb",
            "a'\rb",
            "a'\0b",
            "a\x0bb",
            "a\x0cb",
            "a\u{85}b",
            "a\u{2028}b",
            "a\u{2029}b",
        ] {
            let err = dotenv([("OK", "ok", 0), ("BAD_KEY", value, 1)].into_iter()).unwrap_err();
            assert!(!err.contains("BAD_KEY") && !err.contains(value));
        }
        for text in [r#"A="a'\b""#, r#"A="a'$b""#, r#"A="a'`b""#] {
            assert!(parse_env(text).is_err());
        }
    }

    #[test]
    fn export_checks_names_before_trimming() {
        let expiry_name = format!("\t{EXPIRY} ");
        let invalid_value = "synthetic-field-value";
        let exported = dotenv(
            [
                (" \tDEMO_FIRST\t ", "first", 0),
                (expiry_name.as_str(), "2030-01-01", 0),
            ]
            .into_iter(),
        )
        .expect("ordinary spaces and tabs around names should be accepted");
        assert_eq!(exported.as_str(), "DEMO_FIRST='first'\n");

        for separator in ['\n', '\r', '\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'] {
            for (base_name, kind) in [("DEMO_SECOND", 1), (EXPIRY, 0)] {
                for invalid_name in [
                    format!("{separator}{base_name}"),
                    format!("{base_name}{separator}"),
                ] {
                    let fields = [
                        ("DEMO_FIRST", "first", 0),
                        (invalid_name.as_str(), invalid_value, kind),
                    ];
                    let Err(err) = dotenv(fields.into_iter()) else {
                        panic!("separator in field name must be rejected");
                    };
                    for leaked in [base_name, invalid_value, "DEMO_FIRST", "first"] {
                        assert!(!err.contains(leaked));
                    }
                }
            }
        }
    }

    #[test]
    fn combined_limits_preserve_each_variable() {
        const NAME_BYTES: usize = 128;
        const ROW_OVERHEAD: usize = 4; // '=', two surrounding quotes, and trailing LF
        const HIDDEN: u8 = 1;

        let value_bytes = MAX_FILE / MAX_VARS - NAME_BYTES - ROW_OVERHEAD;
        let mut rows: Vec<(String, String)> = (0..MAX_VARS)
            .map(|index| {
                let name_stem = format!("QA_FIELD_{index:02}_");
                let quote = if index % 2 == 0 { '\'' } else { '"' };
                let value_stem = format!("中文\t#=值{index:02}{quote}");
                (
                    format!("{name_stem:X<NAME_BYTES$}"),
                    format!("{value_stem}{}", "x".repeat(value_bytes - value_stem.len())),
                )
            })
            .collect();
        let export = |rows: &[(String, String)]| {
            dotenv(
                rows.iter()
                    .map(|(name, value)| (name.as_str(), value.as_str(), HIDDEN)),
            )
        };

        let exported = export(&rows).expect("combined-limit export should succeed");
        assert_eq!(exported.len(), 64 * 1024);
        assert!(is_env_paste(&exported));

        let parsed = parse_env(&exported).expect("combined-limit export should parse");
        assert_eq!(parsed.len(), 64);
        assert_eq!(parsed.len(), rows.len());
        for (index, (field, (name, value))) in parsed.iter().zip(&rows).enumerate() {
            assert!(
                field.name.as_deref() == Some(name.as_str()),
                "name mismatch at row {index}"
            );
            assert!(
                field.value.as_deref() == Some(value.as_str()),
                "value mismatch at row {index}"
            );
            assert_eq!(field.r#type, HIDDEN, "type mismatch at row {index}");
        }

        rows[MAX_VARS - 1].1.push('x');
        assert!(export(&rows).is_err());
    }

    #[test]
    fn export_enforces_the_variable_count_independently() {
        const HIDDEN: u8 = 1;
        const VALUE: &str = "short";

        let names: Vec<String> = (0..=MAX_VARS)
            .map(|index| format!("SHORT_{index:02}"))
            .collect();
        let export =
            |names: &[String]| dotenv(names.iter().map(|name| (name.as_str(), VALUE, HIDDEN)));

        let exported = export(&names[..MAX_VARS]).expect("64 short fields should succeed");
        let row_bytes = names[0].len() + VALUE.len() + 4;
        assert_eq!(exported.len(), MAX_VARS * row_bytes);
        assert!((MAX_VARS + 1) * row_bytes < MAX_FILE);
        assert!(export(&names).is_err());
    }

    #[test]
    fn quoted_export_includes_delimiters_in_the_file_limit() {
        let names = [
            "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P",
        ];
        let value = "'".repeat(MAX_FILE / names.len() - 5);
        let encoded = dotenv(names.iter().map(|&name| (name, value.as_str(), 1))).unwrap();
        assert_eq!(encoded.len(), MAX_FILE);
        assert_eq!(parse_env(&encoded).unwrap().len(), names.len());
        let larger = format!("{value}x");
        assert!(dotenv(names.iter().map(|&name| (name, larger.as_str(), 1))).is_err());
    }
}

#[cfg(all(test, feature = "test-support"))]
mod editor_tests {
    use super::*;

    fn editor_with(fields: Vec<DraftField>, cx: &mut gpui::App) -> Editor {
        let mut draft = Draft::default();
        draft.item_type = 2;
        draft.custom_fields = fields;
        Editor::new(draft, Zeroizing::default(), cx)
    }

    #[gpui::test]
    fn sync_budget_uses_utf8_and_rolls_back_the_entire_merge(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let name = "N".repeat(128);
            let limit = developer_limits::hidden_value_limit(&name);
            let value = format!("{}界🦀", "V".repeat(limit - 7));
            let mut e = editor_with(vec![field("FIRST", "", false)], cx);
            let vars = parse_env(&format!("FIRST=ok\nNEW=ok\n{name}={value}x")).unwrap();
            let err = merge_env(&mut e, &vars, cx).unwrap_err();
            assert!(err.contains("UTF-8") && !err.contains(&name));
            assert_eq!(e.custom_fields.len(), 1);
            assert!(e.custom_fields[0].value.read(cx).value().is_empty());
            assert_eq!(e.custom_fields[0].kind, 0);
            assert!(e.name.read(cx).value().is_empty());
            let ok = parse_env(&format!("FIRST=ok\nNEW=ok\n{name}={value}")).unwrap();
            assert_eq!(merge_env(&mut e, &ok, cx), Ok((2, 1)));
            assert_eq!(e.custom_fields[2].value.read(cx).value(), value);
            let mut blob = editor_with(vec![], cx);
            blob.blob_encryption = true;
            assert_eq!(merge_env(&mut blob, &vars, cx), Ok((3, 0)));
            let old = "字".repeat(1800);
            let exported = dotenv([("OLD", old.as_str(), 1)].into_iter()).unwrap();
            assert_eq!(
                parse_env(&exported).unwrap()[0].value.as_deref(),
                Some(old.as_str())
            );
        });
    }

    #[gpui::test]
    fn merges_in_place_and_masks_all_imports(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let mut e = editor_with(
                vec![
                    field("PROJECT", "", false),
                    field("TOKEN", "", true),
                    field(EXPIRY, "2030-01-01", false),
                ],
                cx,
            );
            e.name.update(cx, |input, cx| input.set("Template", cx));
            e.custom_fields[1]
                .value
                .update(cx, |v, cx| v.set_revealed(true, cx));
            let mut vars = parse_env("token=synthetic\nNEW=\nproject=\"it's fine\"").unwrap();
            vars[1].r#type = 0;
            assert_eq!(merge_env(&mut e, &vars, cx), Ok((1, 2)));
            assert_eq!(e.name.read(cx).value(), "Template");
            assert_eq!(e.draft.custom_fields.len(), 3);
            for i in [0, 1, 3] {
                assert_eq!(e.custom_fields[i].kind, 1);
                assert!(!e.custom_fields[i].value.read(cx).revealed());
            }
            e.collect(cx);
            let fields = &e.draft.custom_fields;
            assert_eq!(fields[0].name.as_deref(), Some("PROJECT"));
            assert_eq!(fields[0].value.as_deref(), Some("it's fine"));
            assert_eq!(fields[1].value.as_deref(), Some("synthetic"));
            assert_eq!(fields[2].value.as_deref(), Some("2030-01-01"));
            assert_eq!(fields[2].r#type, 0);
            assert_eq!(fields[3].name.as_deref(), Some("NEW"));
            assert_eq!(fields[3].value.as_deref(), Some(""));
        });
    }

    #[gpui::test]
    fn line_break_in_a_late_value_cancels_the_whole_merge(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let mut e = editor_with(vec![field("FIRST", "", false)], cx);
            let vars = [field("FIRST", "ok", true), field("NEW", "a\u{2028}b", true)];
            assert!(merge_env(&mut e, &vars, cx).is_err());
            assert_eq!(e.custom_fields.len(), 1);
            assert!(e.custom_fields[0].value.read(cx).value().is_empty());
            assert_eq!(e.custom_fields[0].kind, 0);
            assert!(e.name.read(cx).value().is_empty());
        });
    }

    #[gpui::test]
    fn template_name_line_break_cancels_the_whole_merge(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let vars = parse_env("FIRST=one\nNEW=two\nLAST=three").unwrap();
            let template = |last: &str| vec![field("FIRST", "", false), field(last, "", false)];
            let broken = "Last\u{2028}";
            let mut editor = editor_with(template(broken), cx);
            assert!(merge_env(&mut editor, &vars, cx).is_err());
            assert!(editor.name.read(cx).value().is_empty());
            assert_eq!(editor.custom_fields.len(), 2);
            for (slot, name) in editor.custom_fields.iter().zip(["FIRST", broken]) {
                assert_eq!(slot.name.read(cx).value(), name);
                assert!(slot.value.read(cx).value().is_empty());
                assert_eq!(slot.kind, 0);
            }

            let mut editor = editor_with(template("\tLast "), cx);
            assert_eq!(merge_env(&mut editor, &vars, cx), Ok((1, 2)));
            let fields = &editor.custom_fields;
            assert_eq!(fields.len(), 3);
            assert_eq!(fields[1].name.read(cx).value(), "\tLast ");
            assert_eq!(fields[1].kind, 1);
            assert_eq!(fields[1].value.read(cx).value(), "three");
            assert_eq!(fields[2].name.read(cx).value(), "NEW");
        });
    }

    #[gpui::test]
    fn late_conflicts_leave_the_editor_unchanged(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let vars = parse_env("FIRST=one\nNEW=two\nPRIVATE_NAME=synthetic").unwrap();
            for (kind, value) in [(0, " "), (1, "existing"), (2, "false"), (3, "")] {
                let mut occupied = field("private_name", value, false);
                occupied.r#type = kind;
                let mut e = editor_with(vec![field("FIRST", "", false), occupied], cx);
                let err = merge_env(&mut e, &vars, cx).unwrap_err();
                assert!(!err.contains("PRIVATE_NAME") && !err.contains("synthetic"));
                assert!(e.name.read(cx).value().is_empty());
                assert_eq!(e.custom_fields.len(), 2);
                assert_eq!(e.custom_fields[0].kind, 0);
                assert!(e.custom_fields[0].value.read(cx).value().is_empty());
                if kind <= 1 {
                    assert_eq!(e.custom_fields[1].value.read(cx).value(), value);
                }
            }
        });
    }

    #[gpui::test]
    fn duplicate_names_on_either_side_are_atomic(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let mut e = editor_with(vec![field("Key", "", true), field(" KEY ", "", false)], cx);
            let vars = [field("key", "one", true), field("KEY", "two", true)];
            assert!(merge_env(&mut e, &vars[..1], cx).is_err());
            assert!(e.custom_fields[0].value.read(cx).value().is_empty());
            let mut blank = editor_with(Vec::new(), cx);
            assert!(merge_env(&mut blank, &vars, cx).is_err());
            assert!(blank.custom_fields.is_empty());
            assert!(blank.name.read(cx).value().is_empty());
        });
    }

    #[gpui::test]
    fn only_additions_count_toward_capacity(gpui: &mut gpui::TestAppContext) {
        gpui.update(|cx| {
            let fields = (0..MAX_VARS)
                .map(|i| field(&format!("VAR{i}"), "", false))
                .collect();
            let mut e = editor_with(fields, cx);
            let vars = parse_env("VAR0=synthetic\nEXTRA=value").unwrap();
            assert!(merge_env(&mut e, &vars, cx).is_err());
            assert!(e.custom_fields[0].value.read(cx).value().is_empty());
            e.must_resync = true;
            assert!(merge_env(&mut e, &vars[..1], cx).is_err());
            assert!(e.custom_fields[0].value.read(cx).value().is_empty());
            e.must_resync = false;
            assert_eq!(merge_env(&mut e, &vars[..1], cx), Ok((0, 1)));
            assert_eq!(e.name.read(cx).value(), ".env");
            assert_eq!(e.custom_fields.len(), MAX_VARS);
        });
    }
}
