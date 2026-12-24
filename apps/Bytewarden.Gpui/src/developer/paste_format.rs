//! Whole-input hints for an explicit paste. Parsing belongs to parse_env and the SSH SDK.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Format {
    Env,
    PrivateKey,
    Token(&'static str),
    Unknown,
}

pub(super) fn detect(text: &str) -> Format {
    if text.len() > super::MAX_FILE
        || text
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return Format::Unknown;
    }

    let trimmed = text.trim_matches([' ', '\t', '\r', '\n']);
    if private_envelope(trimmed) {
        return Format::PrivateKey;
    }
    if text.contains('=') && super::env_file::is_env_paste(text) {
        return Format::Env;
    }
    token_name(trimmed).map_or(Format::Unknown, Format::Token)
}

fn private_envelope(text: &str) -> bool {
    let mut lines = text.lines();
    let end = match lines.next() {
        Some("-----BEGIN OPENSSH PRIVATE KEY-----") => "-----END OPENSSH PRIVATE KEY-----",
        Some("-----BEGIN PRIVATE KEY-----") => "-----END PRIVATE KEY-----",
        Some("-----BEGIN ENCRYPTED PRIVATE KEY-----") => "-----END ENCRYPTED PRIVATE KEY-----",
        _ => return false,
    };
    if lines.next_back() != Some(end) {
        return false;
    }
    let Some(last) = lines.next_back() else {
        return false;
    };
    // Check only the armor. Reject embedded boundaries, comments and stray text.
    let last = last
        .strip_suffix("==")
        .or_else(|| last.strip_suffix('='))
        .unwrap_or(last);
    let body_line = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    };
    body_line(last) && lines.all(body_line)
}

fn token_name(text: &str) -> Option<&'static str> {
    let alnum = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric());
    if let Some(body) = text.strip_prefix("ghp_") {
        return (body.len() == 36 && alnum(body)).then_some("GITHUB_TOKEN");
    }
    if let Some(body) = text.strip_prefix("github_pat_") {
        let (id, key) = body.split_once('_')?;
        return (id.len() == 22 && key.len() == 59 && alnum(id) && alnum(key))
            .then_some("GITHUB_TOKEN");
    }

    // A bare sk- prefix is shared by multiple providers. Only suggest known subtypes.
    let (body, name) = if let Some(body) = text.strip_prefix("sk-proj-") {
        (body, "OPENAI_API_KEY")
    } else {
        (text.strip_prefix("sk-ant-api03-")?, "ANTHROPIC_API_KEY")
    };
    // A second prefix can fit the same alphabet even with no separator.
    if !(32..=256).contains(&body.len())
        || body.contains("sk-")
        || body.contains("ghp_")
        || body.contains("github_pat_")
    {
        return None;
    }
    let mut alphanumeric = 0;
    for b in body.bytes() {
        match b {
            b'-' | b'_' => (),
            _ if b.is_ascii_alphanumeric() => alphanumeric += 1,
            _ => return None,
        }
    }
    (alphanumeric >= 24).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::{Format::*, detect};

    #[test]
    fn recognizes_whole_env_documents_including_export_and_bom() {
        for text in [
            "KEY=value",
            "EMPTY=",
            "export lower=",
            "lower=\nSECOND=1",
            "_x2 = abc== # padding",
            "\u{feff}export KEY='a # b'\r\nEMPTY=\r\n",
            "\u{feff}# example\r\n\r\n  export  KEY = \"示例 = 1\" # tail\r\nA='$literal'",
        ] {
            assert_eq!(detect(text), Env);
        }
        assert_eq!(detect(&format!("TOKEN=ghp_{}", "aB12".repeat(9))), Env);
    }

    #[test]
    fn rejects_partial_ambiguous_or_nonliteral_env_input() {
        for text in [
            "",
            " \t\n",
            "\u{feff}# KEY=example\n",
            "before\nX=1",
            "X=1\nafter",
            "X=1\nx=2",
            "export 1NAME=value",
            "BAD-NAME=1",
            "=empty",
            "a==b",
            "ZHVtbXk=",
            "QUJDREU=",
            "\u{feff}QUJDREU=\r\n",
            "X=1 Y=2",
            "X=unquoted prose",
            "X=1#tail",
            "X=$(example)",
            "X='unterminated",
            "X='example' trailing",
            "X=\"$value\"",
            "X=ab\0cd",
            "X=ab\x1bcd",
            "X='a\rb'",
            "X=1\nY=\"a\nb\"",
        ] {
            assert_eq!(detect(text), Unknown);
        }
    }

    #[test]
    fn respects_byte_and_field_limits_before_import() {
        let full = format!("#{}\nX=1", "a".repeat(64 * 1024 - 5));
        assert_eq!(detect(&full), Env);
        assert_eq!(detect(&format!("{full}\n")), Unknown);
        let fields: String = (0..64).map(|i| format!("VAR{i}=1\n")).collect();
        assert_eq!(detect(&fields), Env);
        assert_eq!(detect(&format!("{fields}NEXT=1")), Unknown);
        let key = "K".repeat(128);
        // Recognition is syntax-only. The destination's encryption mode
        // determines the write budget after the entire input was parsed.
        let value = "é".repeat(2049);
        assert_eq!(detect(&format!("{key}='{value}'")), Env);
        assert_eq!(detect(&format!("{key}K=1")), Unknown);
        assert_eq!(detect(&format!("K={value}x")), Env);
        assert_eq!(
            detect(&format!("K={}", "x".repeat(super::super::MAX_FILE))),
            Unknown
        );
    }

    #[test]
    fn recognizes_only_supported_private_armor_without_decoding() {
        for label in [
            "OPENSSH PRIVATE KEY",
            "PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            let block = format!("-----BEGIN {label}-----\r\nQUJD\r\nRA==\r\n-----END {label}-----");
            assert_eq!(detect(&format!("\n{block}\r\n")), PrivateKey);
            assert_eq!(detect(&format!("{block}\n{block}")), Unknown);
            assert_eq!(detect(&format!("# note\n{block}")), Unknown);
            assert_eq!(detect(&format!("{block}\nmessage")), Unknown);
        }
    }

    #[test]
    fn rejects_public_keys_comments_and_incomplete_or_mixed_armor() {
        for text in [
            "ssh-ed25519 QUJD example",
            "-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PUBLIC KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----",
            "# -----BEGIN PRIVATE KEY-----\n# QUJD\n# -----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nQUJD",
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\n# comment\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nRA==\nQUJD\n-----END PRIVATE KEY-----",
        ] {
            assert_eq!(detect(text), Unknown);
        }
    }

    #[test]
    fn single_token_returns_only_a_static_template_name() {
        let body = "aB12_-xY".repeat(6);
        assert_eq!(
            detect(&format!(" sk-proj-{body}\r\n")),
            Token("OPENAI_API_KEY")
        );
        assert_eq!(
            detect(&format!("sk-ant-api03-{body}")),
            Token("ANTHROPIC_API_KEY")
        );
        assert_eq!(
            detect(&format!("ghp_{}", "aB12".repeat(9))),
            Token("GITHUB_TOKEN")
        );
        let pat = format!("github_pat_{}_{}", "A".repeat(22), "b".repeat(59));
        assert_eq!(detect(&pat), Token("GITHUB_TOKEN"));
    }

    #[test]
    fn never_picks_tokens_out_of_other_content() {
        let key = format!("sk-proj-{}", "aB12".repeat(12));
        let pat = format!("ghp_{}", "aB12".repeat(9));
        for text in [
            format!("# {key}"),
            format!("# note\n{key}"),
            format!("Bearer {key}"),
            format!("请使用 {key}"),
            format!("{key} is an example"),
            format!("'{key}'"),
            format!("{key}\n{key}"),
            format!("{key} {key}"),
            format!("{key}{key}"),
            format!("{key}{pat}"),
            format!("{pat}="),
            format!("{key},"),
            format!("{key}é"),
            format!("{key}\u{200b}"),
            format!("{key}\0"),
            format!("ssh-ed25519 QUJD {key}"),
            format!("{{\"key\":\"{key}\"}}"),
        ] {
            assert_eq!(detect(&text), Unknown);
        }
    }

    #[test]
    fn leaves_ambiguous_prefixes_and_lengths_for_manual_selection() {
        let body = "aB12".repeat(12);
        for prefix in ["", "sk-", "sk-ant-", "sk-ant-oat01-", "gho_", "github_pat_"] {
            assert_eq!(detect(&format!("{prefix}{body}")), Unknown);
        }
        for len in [35, 37] {
            assert_eq!(detect(&format!("ghp_{}", "A".repeat(len))), Unknown);
        }
        for len in [31, 257] {
            assert_eq!(detect(&format!("sk-proj-{}", "A".repeat(len))), Unknown);
        }
        assert_eq!(detect(&format!("sk-ant-api03-{}", "_".repeat(48))), Unknown);
        assert_eq!(detect(&format!("sk-proj-{}x", "-".repeat(40))), Unknown);
    }
}
