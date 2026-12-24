use super::*;

#[cfg(feature = "test-support")]
#[gpui::test]
fn imported_variables_never_replace_another_kinds_empty_slot(gpui: &mut gpui::TestAppContext) {
    gpui.update(|cx| {
        let mut draft = Draft::default();
        draft.item_type = 1;
        draft.custom_fields.push(field("TOKEN", "", false));
        let mut e = Editor::new(draft, Zeroizing::default(), cx);
        let login_slot = e.custom_fields[0].value.clone();
        assert!(e.switch_kind(2, cx));
        env_file::merge_env(&mut e, &parse_env("TOKEN=synthetic").unwrap(), cx).unwrap();
        e.collect(cx);
        assert_eq!(e.draft.custom_fields.len(), 1);
        assert_eq!(e.draft.custom_fields[0].value.as_deref(), Some("synthetic"));
        assert!(e.switch_kind(1, cx));
        e.collect(cx);
        assert_eq!(e.draft.custom_fields.len(), 1);
        assert_eq!(e.draft.custom_fields[0].value.as_deref(), Some(""));
        assert_eq!(e.draft.custom_fields[0].r#type, 0);
        assert_eq!(login_slot.read(cx).value(), "");
        assert!(e.switch_kind(2, cx));
        assert_eq!(e.custom_fields[0].kind, 1);
        assert_eq!(e.custom_fields[0].value.read(cx).value(), "synthetic");
    });
}

#[cfg(feature = "test-support")]
#[gpui::test]
fn expiry_requires_a_text_field_before_save(gpui: &mut gpui::TestAppContext) {
    gpui.update(|cx| {
        let mut draft = Draft::default();
        draft.item_type = 2;
        draft.custom_fields.push(field(EXPIRY, "2030-01-01", false));
        let mut e = Editor::new(draft, Zeroizing::default(), cx);
        assert!(e.custom_fields[0].set_kind(1, 2, cx));
        e.collect(cx);
        assert!(validate(&e, cx).is_err());
        assert!(e.custom_fields[0].set_kind(0, 2, cx));
        e.collect(cx);
        assert!(validate(&e, cx).is_ok());
    });
}

#[cfg(feature = "test-support")]
#[gpui::test]
fn padded_variable_names_round_trip_after_import(gpui: &mut gpui::TestAppContext) {
    gpui.update(|cx| {
        let mut draft = Draft::default();
        draft.item_type = 2;
        draft.custom_fields.push(field("  TOKEN  ", "", false));
        let mut e = Editor::new(draft, Zeroizing::default(), cx);
        assert_eq!(
            env_file::merge_env(&mut e, &parse_env("token='  synthetic  '").unwrap(), cx),
            Ok((0, 1))
        );
        let encoded = dotenv(
            e.custom_fields
                .iter()
                .map(|f| (f.name.read(cx).value(), f.value.read(cx).value(), f.kind)),
        )
        .unwrap();
        assert_eq!(encoded.as_str(), "TOKEN='  synthetic  '\n");
        assert!(dotenv([(" TOKEN", "a", 1), ("token ", "b", 1)].into_iter()).is_err());
    });
}

#[test]
fn dotenv_is_atomic_literal_and_hidden() {
    let vars =
        parse_env("\u{feff}# comment\r\nexport KEY='x # y' # ignored\r\nA=\"123=45\"\r\nEMPTY=\n")
            .unwrap();
    assert_eq!(vars.len(), 3);
    assert!(vars.iter().all(|f| f.r#type == 1));
    assert_eq!(vars[0].value.as_deref(), Some("x # y"));
    assert_eq!(vars[1].value.as_deref(), Some("123=45"));
    assert_eq!(vars[2].value.as_deref(), Some(""));
    for bad in [
        "X=redacted\nx=redacted",
        "X=redacted#truncated",
        "X=#redacted",
        "X=redacted\nX=redacted",
        "A=\"redacted",
        "A=$(redacted)",
        "A=\"redacted\" unexpected",
        "export 8A=redacted",
        "A=redacted\0",
        "#only",
    ] {
        let e = parse_env(bad).err().unwrap();
        assert!(!e.contains("redacted"));
    }
    assert!(parse_env(&(0..65).map(|i| format!("VAR{i}=1\n")).collect::<String>()).is_err());
    assert!(parse_env(&"a".repeat(MAX_FILE + 1)).is_err());
}
#[test]
fn dotenv_export_roundtrips_and_never_silently_drops_variables() {
    let fields = [
        ("TOKEN", "  a#b $x = c  ", 1),
        ("HOST", "", 0),
        (EXPIRY, "2030-01-01", 0),
    ];
    let encoded = dotenv(fields.into_iter()).unwrap();
    let parsed = parse_env(&encoded).unwrap();
    assert_eq!(parsed.len(), 2);
    for (p, (name, value, _)) in parsed.iter().zip(fields) {
        assert_eq!(p.name.as_deref(), Some(name));
        assert_eq!(p.value.as_deref(), Some(value));
    }
    for bad in [
        ("token", "x", 1),
        ("OTHER", "a'b\"", 1),
        ("OTHER", "x\ny", 1),
        ("", "x", 1),
        ("OTHER", "x", 3),
    ] {
        assert!(dotenv([fields[0], bad].into_iter()).is_err());
    }
    assert_eq!(
        parse_env("A=abc # comment").unwrap()[0].value.as_deref(),
        Some("abc")
    );
}

#[test]
fn encrypted_openssh_requires_the_correct_passphrase() {
    let m = material(generate_sshkey(KeyAlgorithm::Ed25519).unwrap()).unwrap();
    let key = PrivateKey::from_openssh(m.private.as_bytes()).unwrap();
    let locked = key
        .encrypt_with(
            ssh_key::Cipher::Aes256Ctr,
            ssh_key::Kdf::Bcrypt {
                salt: vec![7; 16],
                rounds: 4,
            },
            1234,
            b"synthetic",
        )
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
    assert!(decode(locked.clone(), Zeroizing::default()).is_err());
    assert!(decode(locked.clone(), Zeroizing::new("incorrect".into())).is_err());
    let decoded = decode(locked, Zeroizing::new("synthetic".into())).unwrap();
    assert_eq!(m.fingerprint, decoded.fingerprint);
    assert_eq!(m.public, decoded.public);
}

#[test]
fn dates_and_hosts() {
    assert!(date("2025-02-29").is_none());
    assert!(valid_host("work.example.org"));
    for bad in [
        "*.com",
        "-oProxyCommand",
        "a\rb",
        "https://a",
        "host:22",
        "a..b",
        "x.",
    ] {
        assert!(!valid_host(bad));
    }
}
#[test]
fn ssh_roundtrip_replaces_untrusted_public_fields() {
    let key = generate_sshkey(KeyAlgorithm::Ed25519).unwrap();
    let mut d = Draft::default();
    d.item_type = 5;
    d.values.insert("privateKey".into(), key.private_key);
    d.values.insert("publicKey".into(), "wrong".into());
    normalize_ssh(&mut d).unwrap();
    assert_eq!(d.values["fingerprint"], key.fingerprint);
    assert_eq!(d.values["publicKey"], key.public_key);
    d.values.get_mut("privateKey").unwrap().zeroize();
    assert!(normalize_ssh(&mut d).is_err())
}
#[cfg(feature = "test-support")]
#[gpui::test]
fn secrets_cleared_and_duplicates_do_not_overwrite(gpui: &mut gpui::TestAppContext) {
    gpui.update(|cx| {
        let mut d = Draft::default();
        d.item_type = 5;
        let mut e = Editor::new(d, Zeroizing::default(), cx);
        let p = e.ssh.as_ref().unwrap().passphrase.clone();
        p.update(cx, |v, cx| v.set("temporary", cx));
        assert!(validate(&e, cx).is_err());
        assert!(e.switch_kind(2, cx));
        assert!(p.read(cx).value().is_empty());
        let vars = parse_env("VAR=synthetic").unwrap();
        e.append_fields(&vars, ".env", cx).unwrap();
        let retained = e.custom_fields[0].value.clone();
        assert!(e.append_fields(&vars, ".env", cx).is_err());
        e.collect(cx);
        assert_eq!(e.draft.custom_fields.len(), 1);
        assert_eq!(e.draft.custom_fields[0].r#type, 1);
        e.clear(cx);
        assert!(retained.read(cx).value().is_empty())
    });
}

#[cfg(feature = "test-support")]
#[gpui::test]
fn rotation_is_reversible_until_confirmation_and_wipes_both_sets_on_close(
    gpui: &mut gpui::TestAppContext,
) {
    gpui.update(|cx| {
        let mut d = Draft::default();
        d.item_type = 5;
        let mut e = Editor::new(d, Zeroizing::default(), cx);
        let generate = || material(generate_sshkey(KeyAlgorithm::Ed25519).unwrap()).unwrap();
        let original = generate();
        let first = original.fingerprint.clone();
        e.apply_key(original, cx);
        let private = |e: &Editor| {
            e.fields
                .iter()
                .find(|(k, _)| *k == "privateKey")
                .unwrap()
                .1
                .input
                .clone()
        };
        let original_input = private(&e);
        e.start_rotation(cx);
        assert!(e.rotating_key());
        assert!(!e.ssh_key_prepared(cx));
        assert!(ssh_value(&e.fields, "fingerprint", cx).is_empty());
        e.finish_rotation(true, cx);
        assert!(
            e.rotating_key(),
            "a blank replacement must never be accepted"
        );
        e.apply_key(generate(), cx);
        let discarded = private(&e);
        e.finish_rotation(false, cx);
        assert!(discarded.read(cx).value().is_empty());
        assert_eq!(ssh_value(&e.fields, "fingerprint", cx), first);
        assert_eq!(private(&e).entity_id(), original_input.entity_id());
        e.start_rotation(cx);
        let next = generate();
        let second = next.fingerprint.clone();
        e.apply_key(next, cx);
        e.finish_rotation(true, cx);
        assert!(!e.rotating_key());
        assert!(original_input.read(cx).value().is_empty());
        e.collect(cx);
        normalize_ssh(&mut e.draft).unwrap();
        assert_eq!(e.draft.values["fingerprint"], second);
        let retained = private(&e);
        e.start_rotation(cx);
        e.apply_key(generate(), cx);
        let candidate = private(&e);
        e.clear(cx);
        assert!(retained.read(cx).value().is_empty());
        assert!(candidate.read(cx).value().is_empty());
    });
}

#[cfg(feature = "test-support")]
#[gpui::test]
fn variables_and_ssh_hosts_remain_with_their_own_draft(gpui: &mut gpui::TestAppContext) {
    gpui.update(|cx| {
        let mut d = Draft::default();
        d.item_type = 2;
        let mut e = Editor::new(d, Zeroizing::default(), cx);
        env_file::merge_env(&mut e, &parse_env("TOKEN=synthetic").unwrap(), cx).unwrap();
        let input = e.custom_fields[0].value.clone();
        assert!(!e.custom_fields[0].set_kind(2, 2, cx));
        assert_eq!(e.custom_fields[0].kind, 1);
        assert_eq!(input.read(cx).value(), "synthetic");
        e.collect(cx);
        assert!(e.switch_kind(5, cx));
        assert!(e.custom_fields.is_empty() && e.draft.custom_fields.is_empty());
        e.append_fields(&[field(HOST, "github.com", false)], "", cx)
            .unwrap();
        let host = e.custom_fields[0].value.clone();
        assert!(e.switch_kind(1, cx));
        e.collect(cx);
        assert!(e.draft.custom_fields.is_empty());
        assert!(e.switch_kind(2, cx));
        e.collect(cx);
        assert_eq!(e.draft.custom_fields.len(), 1);
        assert_eq!(e.draft.custom_fields[0].value.as_deref(), Some("synthetic"));
        assert!(e.switch_kind(5, cx));
        assert_eq!(e.custom_fields.len(), 1);
        assert_eq!(e.custom_fields[0].value.read(cx).value(), "github.com");
        e.clear(cx);
        assert!(host.read(cx).value().is_empty() && input.read(cx).value().is_empty());
    });
}
