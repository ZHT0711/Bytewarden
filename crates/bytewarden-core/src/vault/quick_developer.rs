//! One authorized item per picker. Only labels are available until the caller
//! confirms a choice. Dismissing the picker drops all the unselected values.
use std::collections::HashMap;

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use bitwarden_vault::{CipherType, CipherView, FieldType, FieldView};
use bw_sdk_core::Client;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{scrub_cipher_view, token_expiry, VaultCache, VaultError};

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum DeveloperKind {
    Variable,
    SshPublicKey,
    SshFingerprint,
}

pub struct DeveloperChoice {
    pub label: String,
    pub kind: DeveloperKind,
    pub hidden: bool,
}

/// Keep this local to the current request and drop it on any scope change.
/// Deliberately neither printable, clonable nor serializable.
pub struct DeveloperFields {
    choices: Vec<DeveloperChoice>,
    values: Vec<Zeroizing<String>>,
    expiry: Option<chrono::NaiveDate>,
}

impl DeveloperFields {
    pub fn choices(&self) -> &[DeveloperChoice] {
        &self.choices
    }

    /// Use the current UTC day even if the picker has stayed open past midnight.
    /// The date is note metadata, never a selectable or copyable field.
    pub fn expiry_days(&self, today: chrono::NaiveDate) -> Option<i64> {
        token_expiry::days_until(self.expiry?, today)
    }

    /// An invalid index also consumes the picker and wipes every value.
    pub fn take(self, index: usize) -> Option<Zeroizing<String>> {
        self.values.into_iter().nth(index)
    }

    fn push(&mut self, label: &str, kind: DeveloperKind, hidden: bool, value: Zeroizing<String>) {
        self.choices.push(DeveloperChoice {
            label: label.to_owned(),
            kind,
            hidden,
        });
        self.values.push(value);
    }

    fn variables(&mut self, fields: &mut [FieldView]) {
        self.expiry = token_expiry::note_date(fields);
        // Count *before* checking type, visibility or value. A linked, blank or
        // otherwise unusable namesake still makes the displayed name ambiguous.
        let mut counts = HashMap::new();
        for name in fields
            .iter()
            .filter_map(|f| f.name.as_deref())
            .map(str::trim)
        {
            if is_variable_name(name) {
                *counts.entry(name.to_ascii_uppercase()).or_insert(0usize) += 1;
            }
        }
        for field in fields {
            let Some(raw_name) = field.name.as_deref() else {
                continue;
            };
            let name = raw_name.trim();
            if !is_variable_name(name)
                || !single_line(raw_name)
                || field.linked_id.is_some()
                || !matches!(field.r#type, FieldType::Text | FieldType::Hidden)
            {
                continue;
            }
            let key = name.to_ascii_uppercase();
            if counts.get(&key) != Some(&1) || reserved_name(&key) {
                continue;
            }
            let Some(value) = field.value.take().map(Zeroizing::new) else {
                continue;
            };
            if single_line(&value) && !looks_like_private_key(&value) {
                // Whitespace in a nonblank value is significant. Only trim names.
                self.push(
                    name,
                    DeveloperKind::Variable,
                    field.r#type == FieldType::Hidden,
                    value,
                );
            }
        }
    }

    fn ssh(&mut self, public: &str, fingerprint: &str) {
        let Some(public) = verified_ssh_public_key(public, fingerprint) else {
            return;
        };
        self.push("SSH 公钥", DeveloperKind::SshPublicKey, false, public);
        if !fingerprint.is_empty() {
            self.push(
                "SSH 密钥指纹",
                DeveloperKind::SshFingerprint,
                false,
                Zeroizing::new(fingerprint.to_owned()),
            );
        }
    }
}

/// The list shortcut and the picker must copy the same canonical public text.
/// A missing fingerprint permits the key alone. A mismatch permits neither.
pub(crate) fn verified_ssh_public_key(
    public: &str,
    fingerprint: &str,
) -> Option<Zeroizing<String>> {
    if !single_line(public) {
        return None;
    }
    let mut parts = public.split_ascii_whitespace();
    let (algorithm, body) = (parts.next()?, parts.next()?);
    let digest = public_fingerprint(algorithm, body)?;
    if !fingerprint.is_empty() && fingerprint != digest {
        return None;
    }
    // Do not include unverified free-form comments from another client.
    Some(Zeroizing::new(format!("{algorithm} {body}")))
}

impl VaultCache {
    pub(crate) async fn quick_developer(
        &self,
        client: &Client,
        id: &str,
        password: &str,
        revision: &str,
    ) -> Result<DeveloperFields, VaultError> {
        let mut view = self.authorized_view(client, id, password).await?;
        project_and_scrub(&mut view, revision)
    }
}

fn project_and_scrub(view: &mut CipherView, revision: &str) -> Result<DeveloperFields, VaultError> {
    // Discard the private field before any projection, even on a malformed note.
    if let Some(ssh) = &mut view.ssh_key {
        ssh.private_key.zeroize();
    }
    let result = project(view, revision);
    // The shared scrubber covers notes, custom values and login secrets.
    // Wipe the untrusted SSH strings too, including on stale revisions.
    if let Some(ssh) = &mut view.ssh_key {
        ssh.public_key.zeroize();
        ssh.fingerprint.zeroize();
    }
    scrub_cipher_view(view);
    result
}

fn project(view: &mut CipherView, revision: &str) -> Result<DeveloperFields, VaultError> {
    if view.partial
        || !view.view_password
        || view.deleted_date.is_some()
        || view.archived_date.is_some()
    {
        return Err(VaultError::PermissionDenied);
    }
    if view.revision_date.to_rfc3339() != revision {
        return Err(VaultError::Conflict);
    }
    let mut picker = DeveloperFields {
        choices: Vec::new(),
        values: Vec::new(),
        expiry: None,
    };
    match view.r#type {
        CipherType::SecureNote => picker.variables(view.fields.as_deref_mut().unwrap_or_default()),
        CipherType::SshKey => {
            if let Some(ssh) = &view.ssh_key {
                picker.ssh(&ssh.public_key, &ssh.fingerprint);
            }
        }
        _ => return Err(VaultError::PermissionDenied),
    }
    Ok(picker)
}

/// Literal dotenv identifier syntax. Trim surrounding space at the input boundary.
pub fn is_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn reserved_name(key: &str) -> bool {
    matches!(key, "NOTE" | "NOTES" | "NOTE_BODY")
        || key.contains("PRIVATE_KEY")
        || key.contains("PRIVATEKEY")
        || [
            "HOST_FINGERPRINT",
            "HOST_KEY_FINGERPRINT",
            "HOSTFINGERPRINT",
            "EXPIRY",
            "EXPIRY_DATE",
            "EXPIRES_AT",
            "EXPIRATION_DATE",
        ]
        .into_iter()
        .any(|suffix| key.ends_with(suffix))
}

fn single_line(value: &str) -> bool {
    !value.trim().is_empty()
        && !value.contains(char::is_control)
        && !value.contains(['\u{2028}', '\u{2029}'])
}

fn looks_like_private_key(value: &str) -> bool {
    // Also catch PEM with escaped newlines and the OpenSSH binary envelope.
    (value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----"))
        || value.trim_start().starts_with("b3BlbnNzaC1rZXktdjEA")
}

/// Check the wire shape of the two formats produced by the desktop editor.
/// This validates public data only. It never opens or derives from a private key.
fn public_fingerprint(algorithm: &str, body: &str) -> Option<String> {
    if !matches!(algorithm, "ssh-ed25519" | "ssh-rsa") || body.len() > 16 * 1024 {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0u8; body.len()]);
    let len = STANDARD.decode_slice(body, &mut bytes).ok()?;
    let blob = &bytes[..len];
    let mut rest = blob;
    if wire_string(&mut rest)? != algorithm.as_bytes() {
        return None;
    }
    match algorithm {
        "ssh-ed25519" => {
            let key = wire_string(&mut rest)?;
            if key.len() != 32 || key.iter().all(|&byte| byte == 0) {
                return None;
            }
        }
        "ssh-rsa" => {
            let e = positive_integer(wire_string(&mut rest)?)?;
            let n = positive_integer(wire_string(&mut rest)?)?;
            let bits = n.len() * 8 - n[0].leading_zeros() as usize;
            if e == [1] || e.last()? & 1 == 0 || n.last()? & 1 == 0 || bits < 2048 {
                return None;
            }
        }
        _ => return None,
    }
    if !rest.is_empty() {
        return None;
    }
    Some(format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(blob))
    ))
}

fn wire_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, bytes) = input.split_at_checked(4)?;
    let (value, rest) =
        bytes.split_at_checked(u32::from_be_bytes(size.try_into().ok()?) as usize)?;
    *input = rest;
    Some(value)
}

fn positive_integer(bytes: &[u8]) -> Option<&[u8]> {
    match bytes {
        [0, rest @ ..] if *rest.first()? >= 0x80 => Some(rest),
        [1..=0x7f, ..] => Some(bytes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::{response_for, test_view};
    use bitwarden_vault::CipherRepromptType;
    use bw_sdk_core::client::test_accounts::test_bitwarden_com_account;
    use serde_json::{json, Value};

    // Synthetic SSH wire string containing the bytes 1..=32, with no key file.
    const PUBLIC: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
    const FINGERPRINT: &str = "SHA256:mKqU+0K8OhKmA8bBQi9Rz0Q5l7/g160hIP+rJYSTNj4";

    fn note(fields: Value) -> CipherView {
        let mut view = test_view();
        view.r#type = CipherType::SecureNote;
        view.login = None;
        view.secure_note = Some(serde_json::from_value(json!({"type": 0})).unwrap());
        view.notes = Some("NOTE_BODY=never-offer-this".into());
        view.fields = Some(serde_json::from_value(fields).unwrap());
        view
    }

    fn ssh(public: &str, fingerprint: &str) -> CipherView {
        let mut view = test_view();
        view.r#type = CipherType::SshKey;
        view.login = None;
        view.ssh_key = Some(
            serde_json::from_value(json!({
                "privateKey": "synthetic-never-offer-private",
                "publicKey": public,
                "fingerprint": fingerprint
            }))
            .unwrap(),
        );
        view.fields = Some(
            serde_json::from_value(json!([
                {"name":"公钥", "type":0, "value":"fake-public"},
                {"name":"指纹", "type":1, "value":"fake-fingerprint"},
                {"name":"主机指纹", "type":0, "value":FINGERPRINT},
                {"name":"API_KEY", "type":1, "value":"wrong-source"}
            ]))
            .unwrap(),
        );
        view
    }

    fn select(mut view: CipherView) -> DeveloperFields {
        let revision = view.revision_date.to_rfc3339();
        project_and_scrub(&mut view, &revision).unwrap()
    }

    #[test]
    fn names_use_the_literal_dotenv_grammar() {
        for name in ["_", "_9", "a", "MiXeD_123", &"a".repeat(128)] {
            assert!(is_variable_name(name));
        }
        for name in [
            "",
            "9A",
            " A",
            "a ",
            "a.b",
            "A-B",
            "A=B",
            "变量",
            &"x".repeat(129),
        ] {
            assert!(!is_variable_name(name));
        }
    }

    #[test]
    fn only_unambiguous_native_variables_survive_in_source_order() {
        let fixture = || {
            note(json!([
                {"name":"  DB_HOST ", "type":0, "value":"db.invalid"},
                {"name":"TOKEN", "type":1, "value":"first"},
                {"name":" token ", "type":0, "value":"second"},
                {"name":"SCOPE", "type":1, "value":"third"},
                {"name":"Scope", "type":2, "value":"false"},
                {"name":"FOO", "type":0, "value":"fourth"},
                {"name":"foo", "type":1, "value":null},
                {"name":"LINK", "type":3, "linkedId":100, "value":"fallback"},
                {"name":"MIXED", "type":0, "linkedId":100, "value":"ambiguous"},
                {"name":"BAD-NAME", "type":1, "value":"invalid"},
                {"name":"MULTILINE\n", "type":1, "value":"invalid"},
                {"name":"到期日 (UTC)", "type":0, "value":"2027-01-01"},
                {"name":"主机指纹", "type":0, "value":FINGERPRINT},
                {"name":" Blank ", "type":0, "value":"  "},
                {"name":"EMPTY", "type":1, "value":""},
                {"name":" _AppKey ", "type":1, "value":" synthetic='literal' "}
            ]))
        };
        let picker = select(fixture());
        let choices = picker.choices();
        assert_eq!(choices.len(), 2);
        assert!(choices.iter().all(|c| c.kind == DeveloperKind::Variable));
        assert!(choices[0].label == "DB_HOST" && !choices[0].hidden);
        assert!(choices[1].label == "_AppKey" && choices[1].hidden);
        assert!(picker.take(1).unwrap().as_str() == " synthetic='literal' ");
        assert!(select(fixture()).take(0).unwrap().as_str() == "db.invalid");
        assert!(select(fixture()).take(usize::MAX).is_none());
    }

    #[test]
    fn picker_reminders_follow_the_public_note_date_across_utc_midnight() {
        let picker = select(note(json!([
            {"name":"TOKEN", "type":1, "value":"synthetic"},
            {"name":"到期日 (UTC)", "type":1, "value":"2020-01-02"},
            {"name":"到期日 (UTC)", "type":3, "linkedId":100, "value":"2020-01-01"},
            {"name":"到期日 (UTC)", "type":0, "value":"2027-02-29"},
            {"name":"到期日 (UTC)", "type":0, "value":"2029-01-01"},
            {"name":" 到期日 (UTC) ", "type":0, "value":"2028-02-29"}
        ])));
        let date = chrono::NaiveDate::from_ymd_opt(2028, 2, 29).unwrap();
        for days in [31, 30, 1, 0, -1] {
            let today = date - chrono::Duration::days(days);
            assert_eq!(picker.expiry_days(today), (days <= 30).then_some(days));
        }
        assert_eq!(picker.choices().len(), 1);
        assert_eq!(picker.choices()[0].label, "TOKEN");
        assert_eq!(picker.take(0).unwrap().as_str(), "synthetic");
        let mut ssh_item = ssh(PUBLIC, FINGERPRINT);
        ssh_item.fields = note(json!([
            {"name":"到期日 (UTC)", "type":0, "value":"2028-02-29"}
        ]))
        .fields;
        assert_eq!(select(ssh_item).expiry_days(date), None);
    }

    #[test]
    fn reject_private_material_metadata_and_control_characters() {
        for (name, value) in [
            ("SSH_PRIVATE_KEY", "synthetic-opaque"),
            ("SSH_PRIVATE_KEY_B64", "synthetic-opaque"),
            ("privateKey", "synthetic-opaque"),
            ("SSH_HOST_FINGERPRINT", FINGERPRINT),
            ("SSH_HOST_KEY_FINGERPRINT", FINGERPRINT),
            ("EXPIRY", "2027-01-01"),
            ("TOKEN_EXPIRES_AT", "2027-01-01"),
            ("TOKEN", "-----BEGIN OPENSSH PRIVATE KEY-----\\nsynthetic"),
            ("TOKEN", "b3BlbnNzaC1rZXktdjEAfake"),
            ("TOKEN", "value\rnext"),
            ("TOKEN", "value\nnext"),
            ("TOKEN", "value\0next"),
            ("TOKEN", "value\u{2028}next"),
            ("TOKEN", "value\u{1b}[31m"),
        ] {
            let picker = select(note(json!([{"name":name,"type":1,"value":value}])));
            assert!(picker.choices().is_empty());
            assert!(picker.take(0).is_none());
        }
    }

    #[test]
    fn ssh_only_offers_verified_native_public_data_without_comments() {
        let picker = select(ssh(&format!("{PUBLIC} untrusted-comment"), FINGERPRINT));
        let choices = picker.choices();
        assert_eq!(choices.len(), 2);
        assert!(choices[0].kind == DeveloperKind::SshPublicKey && !choices[0].hidden);
        assert!(choices[1].kind == DeveloperKind::SshFingerprint && !choices[1].hidden);
        assert!(picker.take(0).unwrap().as_str() == PUBLIC);
        assert!(select(ssh(PUBLIC, FINGERPRINT)).take(1).unwrap().as_str() == FINGERPRINT);
        assert!(select(ssh(PUBLIC, FINGERPRINT)).take(2).is_none());
        assert_eq!(select(ssh(PUBLIC, "")).choices().len(), 1);
        for (public, fingerprint) in [
            ("", FINGERPRINT),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", FINGERPRINT),
            ("ssh-ed25519 invalid!", ""),
            ("ssh-ed25519 AAAA", ""),
            (&PUBLIC.replace("ssh-ed25519", "ssh-rsa"), ""),
            (&format!("{PUBLIC}AAAA"), ""),
            (&format!("{PUBLIC}\nsecond"), FINGERPRINT),
            (PUBLIC, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ] {
            assert!(select(ssh(public, fingerprint)).choices().is_empty());
        }
    }

    #[test]
    fn rsa_requires_complete_positive_wire_integers() {
        let mut blob = b"\0\0\0\x07ssh-rsa\0\0\0\x03\x01\0\x01".to_vec();
        blob.extend_from_slice(&257u32.to_be_bytes());
        blob.push(0);
        blob.extend_from_slice(&[0x81; 256]);
        let public = |bytes: &[u8]| format!("ssh-rsa {}", STANDARD.encode(bytes));
        assert_eq!(select(ssh(&public(&blob), "")).choices().len(), 1);
        blob.pop();
        assert!(select(ssh(&public(&blob), "")).choices().is_empty());
        blob.push(0x80);
        assert!(select(ssh(&public(&blob), "")).choices().is_empty());
        for bad in [&[][..], &[0], &[0, 1], &[0x80]] {
            assert!(positive_integer(bad).is_none());
        }
    }

    #[test]
    fn projection_wipes_source_material_on_success_and_conflict() {
        for stale in [false, true] {
            let mut view = ssh(PUBLIC, FINGERPRINT);
            let revision = view.revision_date.to_rfc3339();
            let result = project_and_scrub(&mut view, if stale { "stale" } else { &revision });
            let key = view.ssh_key.as_ref().unwrap();
            assert!(
                key.private_key.is_empty()
                    && key.public_key.is_empty()
                    && key.fingerprint.is_empty()
            );
            assert!(view.fields.is_none() && view.notes.is_none());
            if stale {
                assert!(matches!(result, Err(VaultError::Conflict)));
            } else {
                assert!(result.unwrap().take(0).unwrap().as_str() == PUBLIC);
            }
        }
    }

    #[test]
    fn permissions_apply_to_both_sources_and_other_types_are_rejected() {
        for mut view in [
            note(json!([{"name":"TEST","type":0,"value":"fixture"}])),
            ssh(PUBLIC, FINGERPRINT),
        ] {
            let revision = view.revision_date.to_rfc3339();
            let denied = |view: &mut CipherView| {
                assert!(matches!(
                    project(view, &revision),
                    Err(VaultError::PermissionDenied)
                ));
            };
            view.view_password = false;
            denied(&mut view);
            view.view_password = true;
            view.partial = true;
            denied(&mut view);
            view.partial = false;
            view.deleted_date = Some(view.revision_date);
            denied(&mut view);
            view.deleted_date = None;
            view.archived_date = Some(view.revision_date);
            denied(&mut view);
            view.archived_date = None;
            view.r#type = CipherType::Login;
            denied(&mut view);
        }
    }

    #[tokio::test]
    async fn sdk_reprompt_and_revision_are_checked_before_releasing_choices() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut view = note(json!([
            {"name":"API_KEY","type":1,"value":"synthetic-only"},
            {"name":"到期日 (UTC)","type":0,"value":"2028-02-29"}
        ]));
        view.reprompt = CipherRepromptType::Password;
        let mut cache =
            VaultCache::from_response(&client, response_for(&client, view).await, &mut None)
                .await
                .unwrap();
        let item = &cache.overview().unwrap().items[0];
        let (id, revision) = (item.id.clone(), item.revision_date.clone());
        assert!(matches!(
            cache.quick_developer(&client, &id, "", &revision).await,
            Err(VaultError::PasswordRequired)
        ));
        assert!(matches!(
            cache
                .quick_developer(&client, &id, "wrong", &revision)
                .await,
            Err(VaultError::WrongPassword)
        ));
        assert!(matches!(
            cache
                .quick_developer(&client, &id, "asdfasdfasdf", "stale")
                .await,
            Err(VaultError::Conflict)
        ));
        let picker = cache
            .quick_developer(&client, &id, "asdfasdfasdf", &revision)
            .await
            .unwrap();
        assert_eq!(picker.choices().len(), 1);
        assert_eq!(
            picker.expiry_days(chrono::NaiveDate::from_ymd_opt(2028, 3, 1).unwrap()),
            Some(-1)
        );
        assert!(picker.choices()[0].hidden && picker.choices()[0].label == "API_KEY");
        assert!(picker.take(0).unwrap().as_str() == "synthetic-only");
        cache.mark_write_uncertain();
        assert!(matches!(
            cache.quick_developer(&client, &id, "", &revision).await,
            Err(VaultError::NotSynced)
        ));
    }
}
