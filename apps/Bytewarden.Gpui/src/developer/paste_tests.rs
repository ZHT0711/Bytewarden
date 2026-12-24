use super::*;
use crate::workflow_tests::{ready, window};
use gpui::{ClipboardItem, EntityInputHandler, TestAppContext, VisualTestContext, size};

fn paste(cx: &mut VisualTestContext, text: &str) {
    cx.update(|_, cx| cx.write_to_clipboard(ClipboardItem::new_string(text.into())));
    cx.simulate_keystrokes(if cfg!(target_os = "macos") {
        "cmd-v"
    } else {
        "ctrl-v"
    });
    cx.run_until_parked();
}

fn confirm(cx: &mut VisualTestContext) {
    let button = cx
        .debug_bounds("paste-apply")
        .expect("paste preview is visible");
    cx.simulate_click(button.center(), gpui::Modifiers::none());
    cx.run_until_parked();
}

#[gpui::test]
fn full_batch_can_be_confirmed_in_a_short_window_without_saving(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    cx.simulate_resize(size(px(420.), px(410.)));
    view.update(cx, |v, cx| {
        ready(v);
        cx.notify();
    });
    let batch: String = (0..64)
        .map(|i| format!("VAR_{i:02}=synthetic-{i}\n"))
        .collect();
    paste(cx, &batch);
    let button = cx.debug_bounds("paste-apply").unwrap();
    assert!(
        button.bottom() <= px(410.) && button.right() <= px(420.),
        "apply {button:?}"
    );
    view.update(cx, |v, cx| {
        v.settings.animations = false;
        cx.notify();
    });
    cx.run_until_parked();
    let settled = cx.debug_bounds("paste-apply").unwrap();
    assert!(settled.bottom() <= px(410.) && settled.right() <= px(420.));
    confirm(cx);
    view.read_with(cx, |v, cx| {
        let editor = v.client.editor.as_ref().unwrap();
        assert!(!editor.previewing_paste() && v.client.busy.is_none());
        assert_eq!(editor.custom_fields.len(), 64);
        assert_eq!(editor.custom_fields[63].name.read(cx).value(), "VAR_63");
        assert!(
            editor
                .custom_fields
                .iter()
                .all(|f| f.kind == 1 && !f.value.read(cx).revealed())
        );
    });
}

#[gpui::test]
fn paste_rejects_a_hidden_assignment_before_opening_a_draft(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    view.update(cx, |v, cx| {
        ready(v);
        cx.notify();
    });

    for separator in ['\u{2028}', '\u{2029}', '\u{85}', '\x0b', '\x0c', '\r'] {
        paste(
            cx,
            &format!("FIRST=sample-one\n# note{separator}SECOND=sample-two"),
        );
        view.read_with(cx, |v, _| {
            assert!(v.client.editor.is_none());
            assert!(v.client.busy.is_none());
            assert!(!v.client.notice.is_empty());
            for hidden in ["FIRST", "SECOND", "sample-one", "sample-two"] {
                assert!(!v.client.notice.contains(hidden));
            }
        });
    }
    paste(cx, "FIRST=sample-one\r\n# note\r\nSECOND=sample-two");
    view.read_with(cx, |v, _| {
        let editor = v.client.editor.as_ref().unwrap();
        assert!(editor.previewing_paste());
        assert!(editor.custom_fields.is_empty());
        assert!(v.client.busy.is_none());
    });
    confirm(cx);
    view.read_with(cx, |v, cx| {
        let editor = v.client.editor.as_ref().unwrap();
        assert!(!editor.previewing_paste());
        assert_eq!(editor.custom_fields.len(), 2);
        assert_eq!(editor.custom_fields[0].name.read(cx).value(), "FIRST");
        assert_eq!(editor.custom_fields[1].name.read(cx).value(), "SECOND");
        assert!(v.client.busy.is_none());
    });
}

#[gpui::test]
fn paste_body_preview_is_explicit_and_uses_one_snapshot(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    cx.simulate_resize(size(px(1250.), px(780.)));
    view.update(cx, |v, cx| {
        ready(v);
        cx.notify();
    });
    paste(
        cx,
        "export SERVICE_TOKEN=' synthetic value ' \r\nDB_HOST=localhost",
    );
    cx.simulate_keystrokes("enter ctrl-s");
    view.read_with(cx, |v, _| {
        let e = v.client.editor.as_ref().expect("new note preview");
        assert!(e.previewing_paste() && e.custom_fields.is_empty());
        assert!(v.client.busy.is_none());
        assert!(!v.client.notice.contains("synthetic"));
    });
    cx.update(|_, cx| cx.write_to_clipboard(ClipboardItem::new_string("DIFFERENT=other".into())));
    confirm(cx);
    view.read_with(cx, |v, cx| {
        let e = v.client.editor.as_ref().unwrap();
        assert!(!e.previewing_paste());
        assert_eq!(e.draft.item_type, 2);
        assert_eq!(e.custom_fields.len(), 2);
        assert!(
            e.custom_fields
                .iter()
                .all(|f| f.kind == 1 && !f.value.read(cx).revealed())
        );
        assert_eq!(e.custom_fields[0].name.read(cx).value(), "SERVICE_TOKEN");
        assert_eq!(
            e.custom_fields[0].value.read(cx).value(),
            " synthetic value "
        );
        assert!(v.client.busy.is_none());
    });
    paste(cx, "DB_HOST=ordinary");
    view.read_with(cx, |v, cx| {
        let e = v.client.editor.as_ref().unwrap();
        assert!(e.name.read(cx).value().contains("DB_HOST=ordinary"));
        assert!(!e.previewing_paste());
    });
}

#[gpui::test]
fn paste_token_requires_destination_and_cancel_keeps_the_draft(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    view.update(cx, |v, cx| {
        ready(v);
        cx.notify();
    });
    paste(cx, "sk-ambiguous-synthetic-example");
    confirm(cx);
    view.read_with(cx, |v, _| {
        assert!(v.client.editor.as_ref().unwrap().previewing_paste())
    });
    cx.simulate_input("DB_PASSWORD");
    confirm(cx);
    view.read_with(cx, |v, _| {
        assert!(!v.client.editor.as_ref().unwrap().previewing_paste())
    });
    cx.update(|window, cx| view.read(cx).focus.focus(window));
    paste(cx, "FIRST=synthetic\nDB_PASSWORD=conflicting");
    confirm(cx);
    view.read_with(cx, |v, _| {
        assert!(v.client.editor.as_ref().unwrap().previewing_paste())
    });
    cx.simulate_keystrokes("escape");
    view.read_with(cx, |v, cx| {
        let e = v.client.editor.as_ref().unwrap();
        assert!(!e.previewing_paste());
        assert_eq!(e.custom_fields.len(), 1);
        assert_eq!(e.custom_fields[0].name.read(cx).value(), "DB_PASSWORD");
        assert_eq!(
            e.custom_fields[0].value.read(cx).value(),
            "sk-ambiguous-synthetic-example"
        );
    });
}

#[gpui::test]
fn paste_token_suggestion_can_be_cancelled_and_cannot_cross_vault_updates(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = window(gpui);
    view.update(cx, |v, cx| {
        ready(v);
        cx.notify();
    });
    let token = format!("ghp_{}", "aB12".repeat(9));
    paste(cx, &token);
    view.read_with(cx, |v, cx| {
        let p = v.client.editor.as_ref().unwrap().paste.as_ref().unwrap();
        let Source::Single { name, .. } = &p.source else {
            panic!("expected token")
        };
        assert_eq!(name.read(cx).value(), "GITHUB_TOKEN");
    });
    cx.simulate_keystrokes("escape");
    view.read_with(cx, |v, _| assert!(v.client.editor.is_none()));
    paste(cx, &token);
    view.update(cx, |v, _| {
        v.client.overview_generation += 1;
    });
    confirm(cx);
    view.read_with(cx, |v, _| assert!(v.client.editor.is_none()));
    view.update(cx, |v, _| {
        v.client.overview.as_mut().unwrap().read_only = true;
    });
    paste(cx, &token);
    view.read_with(cx, |v, _| assert!(v.client.editor.is_none()));
}

#[gpui::test]
fn paste_ssh_runs_local_import_and_never_overwrites_an_existing_key(gpui: &mut TestAppContext) {
    let (view, cx) = window(gpui);
    view.update(cx, |v, cx| {
        ready(v);
        cx.notify();
    });
    let key = generate_sshkey(KeyAlgorithm::Ed25519).unwrap();
    paste(cx, &key.private_key);
    view.read_with(cx, |v, cx| {
        let e = v.client.editor.as_ref().unwrap();
        assert_eq!(e.draft.item_type, 5);
        assert!(e.previewing_paste() && !e.ssh_key_prepared(cx));
        assert!(ssh_value(&e.fields, "privateKey", cx).is_empty());
    });
    confirm(cx);
    paste(
        cx,
        &generate_sshkey(KeyAlgorithm::Ed25519).unwrap().private_key,
    );
    view.read_with(cx, |v, cx| {
        let e = v.client.editor.as_ref().unwrap();
        assert!(!e.previewing_paste() && e.ssh_key_prepared(cx));
        assert_eq!(ssh_value(&e.fields, "publicKey", cx), key.public_key);
        assert!(v.client.busy.is_none());
    });
}

fn preview_window(gpui: &mut TestAppContext) -> (Entity<VaultPreview>, &mut VisualTestContext) {
    let (view, cx) = window(gpui);
    view.update(cx, |view, cx| {
        ready(view);
        view.settings.animations = false;
        cx.notify();
    });
    (view, cx)
}

fn retained_preview_input(editor: &Editor) -> Entity<Input> {
    match &editor.paste.as_ref().expect("active preview").source {
        Source::Single { name, .. } => name.clone(),
        Source::Private { passphrase, .. } => passphrase.clone(),
        Source::Variables(_) => panic!("expected an editable preview"),
    }
}

#[gpui::test]
fn paste_cancel_and_queued_lock_wipe_retained_inputs_before_redraw(gpui: &mut TestAppContext) {
    let key = generate_sshkey(KeyAlgorithm::Ed25519).unwrap();
    for text in ["synthetic-token", key.private_key.as_str()] {
        let (view, cx) = preview_window(gpui);
        for lock in [false, true] {
            paste(cx, text);
            cx.update(|window, cx| {
                view.update(cx, |view, cx| {
                    let input = retained_preview_input(view.client.editor.as_ref().unwrap());
                    input.update(cx, |input, cx| {
                        input.focus(window);
                        input.replace_and_mark_text_in_range(None, "TEMP", None, window, cx);
                        assert!(!input.committed() && !input.value().is_empty());
                    });
                    if lock {
                        // A synthetic busy state exercises synchronous cleanup without a native lock.
                        assert_eq!(view.client.state(), Session::Unlocked);
                        assert!(view.client.busy.is_none() && view.client.pending.is_none());
                        view.client.busy = Some("synthetic pending operation");
                        view.request_lock(cx);
                        assert!(view.lock_queued && view.client.overview.is_none());
                    } else {
                        view.cancel_paste_preview(window, cx);
                    }
                    assert!(view.client.editor.is_none());
                    assert!(input.read(cx).value().is_empty());
                    assert!(input.read(cx).committed());
                });
            });
        }
    }
}

#[gpui::test]
fn paste_name_rejects_a_trailing_line_break_before_trimming(gpui: &mut TestAppContext) {
    let (view, cx) = preview_window(gpui);
    paste(cx, "synthetic-token");
    cx.simulate_input("DEMO_KEY\u{2028}");
    confirm(cx);
    view.read_with(cx, |v, cx| {
        let editor = v.client.editor.as_ref().unwrap();
        assert!(editor.previewing_paste());
        assert!(editor.custom_fields.is_empty());
        assert!(editor.name.read(cx).value().is_empty());
        let input = retained_preview_input(editor);
        assert_eq!(input.read(cx).value(), "DEMO_KEY\u{2028}");
        assert!(!v.client.notice.contains("DEMO_KEY"));
        assert!(!v.client.notice.contains("synthetic-token"));
    });
    cx.simulate_keystrokes("backspace");
    confirm(cx);
    view.read_with(cx, |v, cx| {
        let editor = v.client.editor.as_ref().unwrap();
        assert!(!editor.previewing_paste());
        assert_eq!(editor.custom_fields.len(), 1);
        let field = &editor.custom_fields[0];
        assert_eq!(field.name.read(cx).value(), "DEMO_KEY");
        assert_eq!(field.kind, 1);
        assert!(field.value.read(cx).value() == "synthetic-token");
    });
}

#[gpui::test]
fn paste_single_waits_for_ime_commit_then_wipes_only_the_preview_name(gpui: &mut TestAppContext) {
    let (view, cx) = preview_window(gpui);
    paste(cx, "synthetic-token");
    let name = view.read_with(cx, |v, _| {
        retained_preview_input(v.client.editor.as_ref().unwrap())
    });
    // Repeating paste must not expose even an identifier-shaped token in the public name.
    paste(cx, "SYNTHETIC_OTHER_TOKEN");
    cx.update(|window, cx| {
        name.update(cx, |input, cx| {
            assert!(input.is_focused(window) && input.value().is_empty());
            // An already valid identifier must still wait for native commit.
            input.replace_and_mark_text_in_range(None, "TEMP_KEY", None, window, cx);
        });
    });
    confirm(cx);
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            let editor = view.client.editor.as_ref().unwrap();
            assert_eq!(retained_preview_input(editor).entity_id(), name.entity_id());
            assert!(editor.custom_fields.is_empty() && view.client.busy.is_none());
            name.update(cx, |input, cx| {
                assert_eq!(input.value(), "TEMP_KEY");
                assert!(!input.committed());
                input.replace_text_in_range(None, "FINAL_KEY", window, cx);
            });
            view.apply_paste_preview(window, cx);
            assert!(name.read(cx).value().is_empty());
            let editor = view.client.editor.as_ref().unwrap();
            assert!(!editor.previewing_paste());
            assert_eq!(editor.custom_fields.len(), 1);
            let field = &editor.custom_fields[0];
            assert_eq!(field.name.read(cx).value(), "FINAL_KEY");
            assert_eq!(field.kind, 1);
            assert_eq!(field.value.read(cx).value(), "synthetic-token");
        });
    });
}

#[gpui::test]
fn paste_ssh_cancel_preserves_the_existing_editors_passphrase(gpui: &mut TestAppContext) {
    let (view, cx) = preview_window(gpui);
    let key = generate_sshkey(KeyAlgorithm::Ed25519).unwrap();
    let (original, temporary) = cx.update(|window, cx| {
        cx.write_to_clipboard(ClipboardItem::new_string(key.private_key));
        view.update(cx, |view, cx| {
            view.new_item_of_kind(5, window, cx);
            let editor = view.client.editor.as_ref().unwrap();
            let original = editor.ssh.as_ref().unwrap().passphrase.clone();
            original.update(cx, |input, cx| {
                input.focus(window);
                input.replace_and_mark_text_in_range(None, "pending", None, window, cx);
            });
            view.smart_paste(window, cx);
            assert!(!view.client.editor.as_ref().unwrap().previewing_paste());
            original.update(cx, |input, cx| {
                assert!(!input.committed());
                assert_eq!(input.value(), "pending");
                input.replace_text_in_range(None, "original", window, cx);
            });
            view.smart_paste(window, cx);
            let temporary = retained_preview_input(view.client.editor.as_ref().unwrap());
            assert_ne!(original.entity_id(), temporary.entity_id());
            temporary.update(cx, |input, cx| {
                assert!(input.value().is_empty());
                input.set("preview-only", cx);
                input.focus(window);
            });
            (original, temporary)
        })
    });
    cx.simulate_keystrokes("escape");
    view.read_with(cx, |view, cx| {
        let editor = view.client.editor.as_ref().unwrap();
        assert!(!editor.previewing_paste() && view.client.busy.is_none());
        let passphrase = &editor.ssh.as_ref().unwrap().passphrase;
        assert_eq!(passphrase.entity_id(), original.entity_id());
        assert_eq!(original.read(cx).value(), "original");
        assert!(temporary.read(cx).value().is_empty());
        assert!(ssh_value(&editor.fields, "privateKey", cx).is_empty());
    });
}

const TEST_PASSPHRASE: &str = "synthetic-passphrase";

fn encrypted_ssh_sample() -> (Zeroizing<String>, String) {
    let sample = material(generate_sshkey(KeyAlgorithm::Ed25519).unwrap()).unwrap();
    let encrypted = PrivateKey::from_openssh(sample.private.as_bytes())
        .unwrap()
        .encrypt_with(
            ssh_key::Cipher::Aes256Ctr,
            ssh_key::Kdf::Bcrypt {
                salt: vec![7; 16],
                rounds: 4,
            },
            1234,
            TEST_PASSPHRASE.as_bytes(),
        )
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
    (encrypted, sample.fingerprint)
}

#[gpui::test]
fn paste_blank_confirmation_never_reuses_a_prior_passphrase(gpui: &mut TestAppContext) {
    let (view, cx) = preview_window(gpui);
    let (encrypted, _) = encrypted_ssh_sample();
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            view.new_item_of_kind(5, window, cx);
            let editor = view.client.editor.as_ref().unwrap();
            editor
                .ssh
                .as_ref()
                .unwrap()
                .passphrase
                .update(cx, |v, cx| v.set(TEST_PASSPHRASE, cx));
            view.focus.focus(window);
        });
    });
    paste(cx, &encrypted);
    confirm(cx);
    view.read_with(cx, |v, cx| {
        let editor = v.client.editor.as_ref().unwrap();
        assert!(!editor.ssh_key_prepared(cx));
        assert!(
            editor
                .ssh
                .as_ref()
                .unwrap()
                .passphrase
                .read(cx)
                .value()
                .is_empty()
        );
        assert!(v.client.notice.contains("口令"));
    });
}

#[gpui::test]
fn paste_ssh_waits_for_ime_commit_and_clears_both_passphrases_before_completion(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = preview_window(gpui);
    let (encrypted, fingerprint) = encrypted_ssh_sample();
    paste(cx, &encrypted);
    let (preview, draft) = view.read_with(cx, |view, _| {
        let editor = view.client.editor.as_ref().unwrap();
        let draft = editor.ssh.as_ref().unwrap().passphrase.clone();
        (retained_preview_input(editor), draft)
    });
    cx.update(|window, cx| {
        preview.update(cx, |input, cx| {
            input.focus(window);
            input.replace_and_mark_text_in_range(None, TEST_PASSPHRASE, None, window, cx);
        });
    });
    confirm(cx);
    cx.update(|window, cx| {
        view.update(cx, |view, cx| {
            let editor = view.client.editor.as_ref().unwrap();
            assert_eq!(
                retained_preview_input(editor).entity_id(),
                preview.entity_id()
            );
            assert!(view.client.busy.is_none() && draft.read(cx).value().is_empty());
            assert!(ssh_value(&editor.fields, "privateKey", cx).is_empty());
            preview.update(cx, |input, cx| {
                assert!(!input.committed() && input.value() == TEST_PASSPHRASE);
                input.replace_text_in_range(None, TEST_PASSPHRASE, window, cx);
            });
            view.apply_paste_preview(window, cx);
            assert!(view.client.busy.is_some());
            assert!(preview.read(cx).value().is_empty());
            assert!(draft.read(cx).value().is_empty());
        });
    });
    cx.run_until_parked();
    view.read_with(cx, |view, cx| {
        let editor = view.client.editor.as_ref().unwrap();
        assert!(view.client.busy.is_none() && !editor.previewing_paste());
        assert!(editor.ssh_key_prepared(cx));
        assert_eq!(ssh_value(&editor.fields, "fingerprint", cx), fingerprint);
        assert!(preview.read(cx).value().is_empty() && draft.read(cx).value().is_empty());
        assert!(!view.client.notice.contains(TEST_PASSPHRASE));
    });
}

#[gpui::test]
fn paste_ssh_wrong_passphrase_retries_the_same_encrypted_draft(gpui: &mut TestAppContext) {
    let (view, cx) = preview_window(gpui);
    let (encrypted, fingerprint) = encrypted_ssh_sample();
    paste(cx, &encrypted);
    let (preview, draft) = view.update(cx, |view, cx| {
        let editor = view.client.editor.as_ref().unwrap();
        let preview = retained_preview_input(editor);
        preview.update(cx, |input, cx| input.set("synthetic-wrong", cx));
        (preview, editor.ssh.as_ref().unwrap().passphrase.clone())
    });
    confirm(cx);
    cx.update(|window, cx| {
        cx.write_to_clipboard(ClipboardItem::new_string("unrelated-text".into()));
        view.update(cx, |view, cx| {
            let editor = view.client.editor.as_ref().unwrap();
            assert!(view.client.busy.is_none() && !editor.previewing_paste());
            assert!(!editor.ssh_key_prepared(cx));
            assert!(ssh_value(&editor.fields, "privateKey", cx) == encrypted.as_str());
            assert!(ssh_value(&editor.fields, "publicKey", cx).is_empty());
            assert!(ssh_value(&editor.fields, "fingerprint", cx).is_empty());
            assert!(preview.read(cx).value().is_empty() && draft.read(cx).value().is_empty());
            assert!(!view.client.notice.is_empty());
            assert!(!view.client.notice.contains("synthetic-wrong"));
            draft.update(cx, |input, cx| {
                input.replace_text_in_range(None, TEST_PASSPHRASE, window, cx);
                assert!(input.value() == TEST_PASSPHRASE);
            });
            // Same action as the editor's “解析下方私钥” button.
            view.developer_job(Job::Paste, cx);
            assert!(draft.read(cx).value().is_empty());
        });
    });
    cx.run_until_parked();
    view.read_with(cx, |view, cx| {
        let editor = view.client.editor.as_ref().unwrap();
        assert!(view.client.busy.is_none() && editor.ssh_key_prepared(cx));
        assert_eq!(ssh_value(&editor.fields, "fingerprint", cx), fingerprint);
        assert!(preview.read(cx).value().is_empty() && draft.read(cx).value().is_empty());
    });
}
