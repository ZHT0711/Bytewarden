//! Compatibility with Bitwarden Server v2026.11.4's structured cipher requests.
//! Call before applying edits to the original view, only for SDK field encryption.

use std::collections::HashMap;

use bitwarden_vault::{CipherView, FieldType, FieldView};

use super::{VaultEditorData, VaultError};

// SDK 56c7617b, type 2 EncString. The server checks encrypted string lengths
// (1000, 5000 and 10000). These are the last UTF-8 byte lengths that fit.
const NAME_BYTES: usize = 687;
const NOTES_BYTES: usize = 7439;

/// Maximum plaintext bytes for a text value or either SSH key.
pub const FIELD_BYTES: usize = 3695;

/// Check the normalized material, never the armored input or the RSA bit count.
pub fn ssh_fits(private: &str, public: &str, fingerprint: &str) -> bool {
    private.len() <= FIELD_BYTES && public.len() <= FIELD_BYTES && fingerprint.len() <= NAME_BYTES
}

/// Reserve space for the SDK's eventual "name: old_value" history entry.
/// The SDK excludes unnamed hidden fields from history.
pub fn hidden_value_limit(name: &str) -> usize {
    if name.is_empty() {
        FIELD_BYTES
    } else {
        FIELD_BYTES.saturating_sub(2).saturating_sub(name.len())
    }
}

fn check(value: &str, previous: Option<&str>, limit: usize) -> Result<(), VaultError> {
    if value.len() > limit && Some(value) != previous {
        return Err(VaultError::Validation);
    }
    Ok(())
}

pub(crate) fn validate(
    input: &VaultEditorData,
    previous: Option<&CipherView>,
) -> Result<(), VaultError> {
    if !matches!(input.item_type, 2 | 5) {
        return Ok(());
    }
    let previous = previous.filter(|view| view.r#type as u8 == input.item_type);
    check(&input.name, previous.map(|v| v.name.as_str()), NAME_BYTES)?;
    if let Some(notes) = input.notes.as_deref() {
        check(
            notes,
            previous.and_then(|v| v.notes.as_deref()),
            NOTES_BYTES,
        )?;
    }
    if input.item_type == 5 {
        let ssh = previous.and_then(|v| v.ssh_key.as_ref());
        for (key, old, limit) in [
            (
                "privateKey",
                ssh.map(|k| k.private_key.as_str()),
                FIELD_BYTES,
            ),
            ("publicKey", ssh.map(|k| k.public_key.as_str()), FIELD_BYTES),
            (
                "fingerprint",
                ssh.map(|k| k.fingerprint.as_str()),
                NAME_BYTES,
            ),
        ] {
            if let Some(value) = input.values.get(key) {
                check(value, old, limit)?;
            }
        }
    }
    validate_fields(
        input,
        previous
            .and_then(|v| v.fields.as_deref())
            .unwrap_or_default(),
    )
}

// Borrow only. Include every property in the equality check, even None vs Some("").
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Field<'a> {
    name: Option<&'a str>,
    value: Option<&'a str>,
    kind: u8,
    linked_id: Option<u32>,
}

impl<'a> Field<'a> {
    fn exceeds_limit(self) -> bool {
        let name = self.name.unwrap_or_default();
        let limit = if self.kind == FieldType::Hidden as u8 {
            hidden_value_limit(name)
        } else {
            FIELD_BYTES
        };
        name.len() > NAME_BYTES || self.value.is_some_and(|v| v.len() > limit)
    }

    fn hidden_pair(self) -> Option<(&'a str, &'a str)> {
        let (name, value) = (self.name?, self.value?);
        (self.kind == FieldType::Hidden as u8 && !name.is_empty() && !value.is_empty())
            .then_some((name, value))
    }
}

fn validate_fields(input: &VaultEditorData, previous: &[FieldView]) -> Result<(), VaultError> {
    // Vaultwarden may already contain larger values. An unchanged row may move,
    // but cannot justify a second copy, a renamed field or a different type.
    let mut existing = HashMap::new();
    // FieldView::detect_hidden_field_changes uses the last nonempty hidden
    // value per exact name. Only track old values too large to enter history.
    let mut history = HashMap::new();
    for old in previous {
        let field = Field {
            name: old.name.as_deref(),
            value: old.value.as_deref(),
            kind: old.r#type as u8,
            linked_id: old.linked_id.map(u32::from),
        };
        if field.exceeds_limit() {
            *existing.entry(field).or_insert(0usize) += 1;
        }
        if let Some((name, value)) = field.hidden_pair() {
            if value.len() > hidden_value_limit(name) {
                history.insert(name, (value, false));
            } else {
                history.remove(name);
            }
        }
    }
    for current in &input.custom_fields {
        let field = Field {
            name: current.name.as_deref(),
            value: current.value.as_deref(),
            kind: current.r#type,
            linked_id: current.linked_id,
        };
        if field.exceeds_limit() {
            let count = existing.get_mut(&field).ok_or(VaultError::Validation)?;
            *count = count.checked_sub(1).ok_or(VaultError::Validation)?;
        }
        if let Some((name, value)) = field.hidden_pair() {
            if let Some((old, unchanged)) = history.get_mut(name) {
                *unchanged = *old == value;
            }
        }
    }
    // Deleting, renaming or changing type also archives the old hidden value.
    if history.values().any(|(_, unchanged)| !unchanged) {
        return Err(VaultError::Validation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::mutations::{new_view, VaultCustomField};

    fn row(name: &str, value: &str, kind: FieldType) -> VaultCustomField {
        VaultCustomField {
            name: Some(name.into()),
            value: Some(value.into()),
            r#type: kind as u8,
            linked_id: None,
        }
    }

    fn note(fields: Vec<VaultCustomField>) -> VaultEditorData {
        VaultEditorData {
            item_type: 2,
            name: "Synthetic".into(),
            custom_fields: fields,
            ..Default::default()
        }
    }

    fn original(input: &VaultEditorData) -> CipherView {
        let mut view = new_view(input.item_type).unwrap();
        view.name.clone_from(&input.name);
        view.notes.clone_from(&input.notes);
        view.fields = Some(serde_json::from_value(serde_json::json!(input.custom_fields)).unwrap());
        if let Some(ssh) = view.ssh_key.as_mut() {
            ssh.private_key.clone_from(&input.values["privateKey"]);
            ssh.public_key.clone_from(&input.values["publicKey"]);
            ssh.fingerprint.clone_from(&input.values["fingerprint"]);
        }
        view
    }

    fn rejected(input: &VaultEditorData, previous: Option<&CipherView>) {
        assert!(matches!(
            validate(input, previous),
            Err(VaultError::Validation)
        ));
    }

    #[test]
    fn limits_count_utf8_bytes_and_only_apply_to_developer_types() {
        let name = "界".repeat(229);
        let text = format!("{}界", "🦀".repeat(923));
        let mut input = note(vec![row(&name, &text, FieldType::Text)]);
        input.name = name;
        input.notes = Some(format!("{}界", "🦀".repeat(1859)));
        assert!(validate(&input, None).is_ok());
        for i in 0..4 {
            let mut bigger = input.clone();
            match i {
                0 => bigger.name.push('x'),
                1 => bigger.notes.as_mut().unwrap().push('x'),
                2 => bigger.custom_fields[0].name.as_mut().unwrap().push('x'),
                _ => bigger.custom_fields[0].value.as_mut().unwrap().push('x'),
            }
            rejected(&bigger, None);
            bigger.item_type = 1;
            assert!(validate(&bigger, None).is_ok());
        }
    }

    #[test]
    fn only_named_hidden_values_need_history_space() {
        assert_eq!(hidden_value_limit(&"N".repeat(128)), 3565);
        assert_eq!(hidden_value_limit(&"N".repeat(4096)), 0);
        assert_eq!(hidden_value_limit(""), FIELD_BYTES);
        let name = "名🦀";
        let max = hidden_value_limit(name);
        assert_eq!(max, 3686);
        let mut input = note(vec![row(name, &"x".repeat(max), FieldType::Hidden)]);
        assert!(validate(&input, None).is_ok());
        let before = original(&input);
        input.custom_fields[0].value = Some("new".into());
        assert!(validate(&input, Some(&before)).is_ok());
        input.custom_fields[0].value = Some("x".repeat(max + 1));
        rejected(&input, None);
        rejected(&input, Some(&before));
        input.custom_fields[0].r#type = FieldType::Text as u8;
        assert!(validate(&input, None).is_ok());
    }

    #[test]
    fn unrelated_edits_preserve_large_legacy_fields_without_permitting_extra_copies() {
        let mut input = note(vec![
            row("TOKEN", &"h".repeat(4096), FieldType::Hidden),
            row(&"N".repeat(688), &"t".repeat(4096), FieldType::Text),
            row("normal", "old", FieldType::Text),
        ]);
        input.name = "n".repeat(688);
        input.notes = Some("m".repeat(7440));
        let before = original(&input);
        input.custom_fields.swap(0, 1);
        input.custom_fields[2].value = Some("updated".into());
        assert!(validate(&input, Some(&before)).is_ok());
        let rows = before.fields.as_ref().unwrap();
        assert!(input.custom_fields[1].value == rows[0].value);
        assert!(input.custom_fields[0].value == rows[1].value);
        assert!(input.name == before.name && input.notes == before.notes);
        rejected(&input, None);

        for i in 0..5 {
            let mut changed = input.clone();
            match i {
                0 => changed.name = "z".repeat(688),
                1 => changed.notes = Some("z".repeat(7440)),
                2 => changed.custom_fields[0].value = Some("z".repeat(4096)),
                3 => changed.custom_fields[0].name = Some("other".into()),
                _ => changed.custom_fields.push(input.custom_fields[1].clone()),
            }
            rejected(&changed, Some(&before));
        }
        input.custom_fields[0] = row("short", "replacement", FieldType::Text);
        assert!(validate(&input, Some(&before)).is_ok());
    }

    #[test]
    fn rotations_cannot_archive_an_oversize_old_hidden_value() {
        let big = "a".repeat(hidden_value_limit("TOKEN") + 1);
        let input = note(vec![row("TOKEN", &big, FieldType::Hidden)]);
        let before = original(&input);
        assert!(validate(&input, Some(&before)).is_ok());
        for fields in [
            vec![],
            vec![row("TOKEN", "", FieldType::Hidden)],
            vec![row("TOKEN", "short", FieldType::Hidden)],
            vec![row("token", "short", FieldType::Hidden)],
            vec![row("TOKEN", &big, FieldType::Text)],
        ] {
            rejected(&note(fields), Some(&before));
        }
    }

    #[test]
    fn duplicate_names_use_the_last_nonempty_hidden_value_for_history() {
        let mut input = note(vec![
            row("TOKEN", "short", FieldType::Hidden),
            row("TOKEN", &"a".repeat(FIELD_BYTES), FieldType::Hidden),
            row("TOKEN", "", FieldType::Hidden),
            row("TOKEN", "text", FieldType::Text),
        ]);
        let before = original(&input);
        assert!(validate(&input, Some(&before)).is_ok());
        input.custom_fields.swap(0, 1);
        rejected(&input, Some(&before));
        let shadowed = original(&input);
        input.custom_fields.remove(0);
        assert!(validate(&input, Some(&shadowed)).is_ok());
    }

    #[test]
    fn ssh_checks_each_normalized_component_and_preserves_unchanged_legacy_keys() {
        let mut input = note(vec![]);
        input.item_type = 5;
        for (key, limit) in [
            ("privateKey", 3695),
            ("publicKey", 3695),
            ("fingerprint", 687),
        ] {
            input.values.insert(key.into(), "a".repeat(limit));
            assert!(validate(&input, None).is_ok());
            input.values.get_mut(key).unwrap().push('a');
            rejected(&input, None);
            input.values.get_mut(key).unwrap().pop();
        }
        input.values.insert("privateKey".into(), "x".repeat(4096));
        let before = original(&input);
        input.notes = Some("new note".into());
        assert!(validate(&input, Some(&before)).is_ok());
        input.values.insert("privateKey".into(), "y".repeat(4096));
        rejected(&input, Some(&before));
        input.values.insert("privateKey".into(), "short".into());
        assert!(validate(&input, Some(&before)).is_ok());
    }

    #[test]
    fn sdk_legacy_request_lengths_match_the_server_boundaries() {
        use bitwarden_api_api::models::CipherRequestModel;
        use bitwarden_crypto::{CompositeEncryptable, KeyStore};
        use bitwarden_vault::{Cipher, EncryptMode};
        use bw_sdk_core::key_management::KeySlotIds;

        // Use the SDK and the real request conversion, with only ephemeral local slots.
        let store = KeyStore::<KeySlotIds>::default();
        let mut ctx = store.context();
        let wrapping_key = ctx.generate_symmetric_key();
        for (extra, name_len, value_len, notes_len) in
            [(0, 992, 5000, 9992), (1, 1012, 5024, 10016)]
        {
            let name = "N".repeat(NAME_BYTES + extra);
            let value = format!("{}界", "x".repeat(FIELD_BYTES - 3 + extra));
            let history = format!("TOKEN: {}", "h".repeat(hidden_value_limit("TOKEN") + extra));
            let mut input = note(vec![
                row(&name, &value, FieldType::Text),
                row("TOKEN", &"a".repeat(4096), FieldType::Hidden),
            ]);
            input.name.clone_from(&name);
            input.notes = Some("m".repeat(NOTES_BYTES + extra));
            input.item_type = 5;
            input.values.insert("privateKey".into(), value.clone());
            input.values.insert("publicKey".into(), value);
            input.values.insert("fingerprint".into(), name);
            let mut view = original(&input);
            view.password_history = Some(
                serde_json::from_value(serde_json::json!([{
                    "password": history, "lastUsedDate": "2026-11-19T00:00:00Z"
                }]))
                .unwrap(),
            );
            let cipher: Cipher = EncryptMode::Legacy(view)
                .encrypt_composite(&mut ctx, wrapping_key)
                .unwrap();
            let request = CipherRequestModel::try_from(cipher).unwrap();
            assert!(request.data.is_none());
            let fields = request.fields.unwrap();
            let ssh = request.ssh_key.unwrap();
            let history = request.password_history.unwrap();
            for (encrypted, expected) in [
                (request.name.as_deref(), name_len),
                (request.notes.as_deref(), notes_len),
                (fields[0].name.as_deref(), name_len),
                (fields[0].value.as_deref(), value_len),
                (fields[1].value.as_deref(), 5556),
                (ssh.private_key.as_deref(), value_len),
                (ssh.public_key.as_deref(), value_len),
                (ssh.key_fingerprint.as_deref(), name_len),
                (Some(history[0].password.as_str()), value_len),
            ] {
                let encrypted = encrypted.unwrap();
                assert!(encrypted.starts_with("2."));
                assert_eq!(encrypted.len(), expected);
            }
        }
    }
}
