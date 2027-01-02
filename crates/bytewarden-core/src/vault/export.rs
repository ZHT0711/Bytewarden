//! Official personal vault JSON shape. Deliberately project only portable fields, not the
//! SDK's cache structs: decrypted views also contain cipher/attachment keys and permissions.
use std::path::Path;

use bitwarden_api_api::models::PolicyType;
use bitwarden_crypto::{
    generate_random_bytes, EncString, Kdf, KeyEncryptable, PinKey, PrimitiveEncryptable,
};
use bitwarden_vault::{CipherType, Fido2CredentialFullView};
use bw_sdk_core::key_management::SymmetricKeySlotId;
use serde_json::{json, Map};
use zeroize::Zeroizing;

use super::*;
use crate::auth_request;

#[derive(Clone, Default)]
pub(crate) struct ExportPolicy {
    denied: bool,
    unknown_restrictions: bool,
    restricted: HashSet<u8>,
}

impl ExportPolicy {
    pub(super) fn from_sync(sync: &SyncResponseModel) -> Self {
        let mut result = Self::default();
        // Prefer policiesNew (accepted and confirmed memberships), like the official client.
        for policy in sync
            .policies_new
            .as_ref()
            .or(sync.policies.as_ref())
            .into_iter()
            .flatten()
        {
            if policy.enabled == Some(false) {
                continue;
            }
            match policy.r#type {
                Some(PolicyType::DisablePersonalVaultExport) => result.denied = true,
                Some(PolicyType::RestrictedItemTypesPolicy) => match policy.data.as_ref() {
                    None | Some(Value::Null) => {
                        result.restricted.insert(CipherType::Card as u8);
                    }
                    Some(Value::Array(types)) => {
                        for value in types {
                            if let Some(kind) = value.as_u64().filter(|v| (1..=8).contains(v)) {
                                result.restricted.insert(kind as u8);
                            } else {
                                result.unknown_restrictions = true;
                            }
                        }
                    }
                    _ => result.unknown_restrictions = true,
                },
                _ => (),
            }
        }
        result
    }

    pub(super) fn restricts(&self, kind: CipherType) -> bool {
        self.unknown_restrictions || self.restricted.contains(&(kind as u8))
    }
}

pub(crate) enum Format {
    Plain,
    Csv,
    Account,
    Password(Zeroizing<String>),
    PlainZip,
    /// WinZip AE-2 password-protected ZIP (`PBKDF2-HMAC-SHA1`, 1,000 iterations per the
    /// WinZip AE-2 specification, with plaintext ZIP entry/attachment filenames).
    /// Prefer `Format::Password` (JSON with PBKDF2-SHA256/Argon2id) when attachments
    /// are not required, or use a high-entropy passphrase.
    PasswordZip(Zeroizing<String>),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    items: usize,
    folders: usize,
    skipped_restricted: usize,
    omitted_attachments: usize,
    omitted_unsupported: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    within_import_limits: Option<bool>,
}

impl VaultCache {
    pub(crate) async fn export_personal(
        &self,
        client: &Client,
        api_url: &str,
        format: Format,
        path: &Path,
        request_id: u64,
    ) -> Result<Report, VaultError> {
        self.ensure_synced()?;
        if self.export_policy.denied || self.export_policy.unknown_restrictions {
            return Err(VaultError::PermissionDenied);
        }
        // A malformed sync record may be personal and must not silently disappear from a backup.
        if self.parse_failures != 0 {
            return Err(VaultError::InvalidResponse);
        }
        let account_key = matches!(format, Format::Account);
        let csv = matches!(format, Format::Csv);
        let is_zip = matches!(format, Format::PlainZip | Format::PasswordZip(_));
        let store = client.internal.get_key_store();
        let mut folders = self.folders.snapshot().map_err(|_| VaultError::Internal)?;
        folders.sort_unstable_by_key(|f| f.id.map(Uuid::from));
        let folders = folders
            .into_iter()
            .map(|folder| {
                if account_key {
                    Ok(json!({ "id": folder.id, "name": folder.name.to_string() }))
                } else {
                    use bitwarden_crypto::Decryptable;
                    let mut ctx = store.context();
                    let name: String = folder
                        .name
                        .decrypt(&mut ctx, SymmetricKeySlotId::User)
                        .map_err(|_| VaultError::DecryptionFailed)?;
                    Ok(json!({ "id": folder.id, "name": name }))
                }
            })
            .collect::<Result<Vec<_>, VaultError>>()?;

        let mut ciphers = self.ciphers.snapshot().map_err(|_| VaultError::Internal)?;
        ciphers.sort_unstable_by_key(|c| c.id.map(Uuid::from));
        let mut items = Vec::new();
        let mut zip_attachments: Vec<(Cipher, String, bitwarden_vault::AttachmentView)> =
            Vec::new();
        let mut skipped_restricted = 0;
        let mut omitted_attachments = 0;
        let mut omitted_unsupported = 0;
        for cipher in ciphers {
            if !auth_request::is_current(request_id) {
                return Err(VaultError::Cancelled);
            }
            if cipher.organization_id.is_some() || cipher.deleted_date.is_some() {
                continue;
            }
            if cipher.partial_data.is_some()
                || !cipher.view_password
                || self.export_policy.restricts(cipher.r#type)
            {
                skipped_restricted += 1;
                continue;
            }
            if !is_zip {
                omitted_attachments += cipher.attachments.as_ref().map_or(0, Vec::len);
            }
            if csv && !matches!(cipher.r#type, CipherType::Login | CipherType::SecureNote) {
                omitted_unsupported += 1;
                continue;
            }
            let mut item = common(&cipher);
            if account_key {
                encrypted_fields(&cipher, &mut item)?;
            } else {
                let cipher_for_zip = is_zip.then(|| cipher.clone());
                let cipher_id_str = cipher
                    .id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "unknown".to_owned());
                let view = client
                    .vault()
                    .ciphers()
                    .decrypt(cipher)
                    .await
                    .map_err(|_| VaultError::DecryptionFailed)?;
                if view.partial || !view.view_password {
                    return Err(VaultError::PermissionDenied);
                }
                if let Some(cipher_clone) = cipher_for_zip {
                    if let Some(attachments) = view.attachments.clone() {
                        for att in attachments {
                            zip_attachments.push((
                                cipher_clone.clone(),
                                cipher_id_str.clone(),
                                att,
                            ));
                        }
                    }
                }
                clear_fields(view, &mut item)?;
            }
            items.push(Value::Object(item));
        }
        let mut report = Report {
            items: items.len(),
            folders: if csv {
                transfer_csv::represented_folders(&folders, &items)
            } else {
                folders.len()
            },
            skipped_restricted,
            omitted_attachments,
            omitted_unsupported,
            within_import_limits: None,
        };
        if csv {
            let output = Zeroizing::new(transfer_csv::emit(folders, items)?);
            attachments::save_download(&output, path, false, request_id)?;
            return Ok(report);
        }
        let mut doc = json!({ "encrypted": account_key, "folders": folders, "items": items });
        if account_key {
            let mut ctx = store.context();
            let validation: EncString = Uuid::new_v4()
                .to_string()
                .encrypt(&mut ctx, SymmetricKeySlotId::User)
                .map_err(|_| VaultError::Internal)?;
            doc["encKeyValidation_DO_NOT_EDIT"] = Value::String(validation.to_string());
        }
        let bytes =
            Zeroizing::new(serde_json::to_vec_pretty(&doc).map_err(|_| VaultError::Internal)?);
        drop(doc);
        match format {
            Format::Password(password) => {
                let kdf = client
                    .internal
                    .get_kdf()
                    .await
                    .map_err(|_| VaultError::NotAuthenticated)?;
                let clear = std::str::from_utf8(&bytes).map_err(|_| VaultError::Internal)?;
                let (encrypted, salt, key) = password_envelope_with_key(clear, &password, &kdf)?;
                // Verify the serialized envelope against the import path using the derived key
                // without running a redundant second PBKDF2/Argon2id derivation.
                verify_portable_with_key(&encrypted, &salt, &kdf, &key, clear)?;
                report.within_import_limits = Some(import::within_import_limits(
                    encrypted.len(),
                    report.items + report.folders,
                ));
                attachments::save_download(encrypted.as_bytes(), path, false, request_id)?;
            }
            Format::PlainZip => {
                write_zip_export(
                    client,
                    api_url,
                    &bytes,
                    zip_attachments,
                    None,
                    path,
                    request_id,
                )
                .await?;
            }
            Format::PasswordZip(password) => {
                write_zip_export(
                    client,
                    api_url,
                    &bytes,
                    zip_attachments,
                    Some(password),
                    path,
                    request_id,
                )
                .await?;
                report.within_import_limits = Some(import::within_import_limits(
                    bytes.len(),
                    report.items + report.folders,
                ));
            }
            _ => attachments::save_download(&bytes, path, false, request_id)?,
        }
        Ok(report)
    }
}

async fn write_zip_export(
    client: &Client,
    api_url: &str,
    data_json: &[u8],
    zip_attachments: Vec<(Cipher, String, bitwarden_vault::AttachmentView)>,
    password: Option<Zeroizing<String>>,
    destination: &Path,
    request_id: u64,
) -> Result<(), VaultError> {
    if !auth_request::is_current(request_id) {
        return Err(VaultError::Cancelled);
    }
    let staged = attachments::download_temporary(destination)?;
    let writer_file = staged.reopen().map_err(|_| VaultError::FileAccess)?;
    let mut archive = zip_archive::ZipWriter::new(writer_file, password.clone());
    archive.add_bytes("data.json", data_json)?;

    let mut used_names = HashSet::new();
    for (cipher, cipher_id, att) in zip_attachments {
        if !auth_request::is_current(request_id) {
            return Err(VaultError::Cancelled);
        }
        let raw_name = att
            .file_name
            .clone()
            .unwrap_or_else(|| "attachment".to_owned());
        let entry_name =
            zip_archive::unique_attachment_entry(&mut used_names, &cipher_id, &raw_name);
        let temp_att =
            VaultCache::stage_export_attachment(client, api_url, cipher, att, destination).await?;
        if !auth_request::is_current(request_id) {
            return Err(VaultError::Cancelled);
        }
        let mut att_file = temp_att.reopen().map_err(|_| VaultError::FileAccess)?;
        archive.add_file(&entry_name, &mut att_file)?;
        drop(att_file);
        drop(temp_att);
    }
    let finished = archive.finish()?;
    finished.sync_all().map_err(|_| VaultError::FileAccess)?;
    drop(finished);

    let mut verify_file = staged.reopen().map_err(|_| VaultError::FileAccess)?;
    let (_names, verified_json) =
        zip_archive::verify_archive(&mut verify_file, password.as_deref().map(String::as_str))?;
    if verified_json.as_slice() != data_json {
        return Err(VaultError::Internal);
    }
    drop(verify_file);

    attachments::commit_download(staged, destination, false, request_id)
}

fn common(cipher: &Cipher) -> Map<String, Value> {
    // Keep archive/re-prompt/history compatibility with the official desktop exporter.
    json!({
        "id": cipher.id, "folderId": cipher.folder_id, "organizationId": null,
        "collectionIds": null, "type": cipher.r#type, "favorite": cipher.favorite,
        "reprompt": cipher.reprompt, "creationDate": cipher.creation_date,
        "revisionDate": cipher.revision_date, "deletedDate": null, "archivedDate": cipher.archived_date
    }).as_object_mut().map(std::mem::take).expect("an object literal")
}

// Bitwarden JSON uses keyFingerprint for both clear and per-field encrypted keys.
// Older encrypted records can omit the derived public key or fingerprint.
fn ssh_key_json<T: Serialize>(
    private_key: &T,
    public_key: Option<&T>,
    fingerprint: Option<&T>,
) -> Value {
    let mut ssh = json!({ "privateKey": private_key });
    if let Some(public_key) = public_key {
        ssh["publicKey"] = json!(public_key);
    }
    if let Some(fingerprint) = fingerprint {
        ssh["keyFingerprint"] = json!(fingerprint);
    }
    ssh
}

fn encrypted_fields(cipher: &Cipher, item: &mut Map<String, Value>) -> Result<(), VaultError> {
    if let Some(key) = &cipher.key {
        item.insert("key".to_owned(), json!(key));
    }
    // Blob ciphers have no per-field name; legacy ciphers may also carry a redundant data marker.
    if cipher.is_blob_encrypted() {
        let data = cipher.data.as_ref().ok_or(VaultError::InvalidResponse)?;
        item.insert("data".to_owned(), json!(data));
        return Ok(());
    }
    let name = cipher.name.as_ref().ok_or(VaultError::InvalidResponse)?;
    item.insert("name".to_owned(), json!(name));
    item.insert("notes".to_owned(), json!(cipher.notes));
    item.insert("fields".to_owned(), json!(cipher.fields));
    item.insert("passwordHistory".to_owned(), json!(cipher.password_history));
    macro_rules! project {
        ($key:literal, $value:expr) => {{
            let value = $value.as_ref().ok_or(VaultError::InvalidResponse)?;
            item.insert($key.to_owned(), json!(value));
        }};
    }
    match cipher.r#type {
        CipherType::Login => project!("login", cipher.login),
        CipherType::SecureNote => project!("secureNote", cipher.secure_note),
        CipherType::Card => project!("card", cipher.card),
        CipherType::Identity => project!("identity", cipher.identity),
        CipherType::SshKey => {
            let ssh = cipher.ssh_key.as_ref().ok_or(VaultError::InvalidResponse)?;
            let key = ssh_key_json(
                &ssh.private_key,
                ssh.public_key.as_ref(),
                ssh.fingerprint.as_ref(),
            );
            item.insert("sshKey".to_owned(), key);
        }
        CipherType::BankAccount => project!("bankAccount", cipher.bank_account),
        CipherType::DriversLicense => project!("driversLicense", cipher.drivers_license),
        CipherType::Passport => project!("passport", cipher.passport),
    };
    Ok(())
}

fn clear_fields(view: CipherView, item: &mut Map<String, Value>) -> Result<(), VaultError> {
    item.insert("name".to_owned(), json!(view.name));
    item.insert("notes".to_owned(), json!(view.notes));
    item.insert("fields".to_owned(), json!(view.fields));
    item.insert("passwordHistory".to_owned(), json!(view.password_history));
    macro_rules! project {
        ($key:literal, $value:expr) => {{
            let value = $value.ok_or(VaultError::DecryptionFailed)?;
            item.insert($key.to_owned(), json!(value));
        }};
    }
    match view.r#type {
        CipherType::Login => {
            let login = view.login.ok_or(VaultError::DecryptionFailed)?;
            let uris = login
                .uris
                .unwrap_or_default()
                .into_iter()
                .map(|u| json!({ "uri": u.uri, "match": u.r#match }))
                .collect::<Vec<_>>();
            let passkeys = login
                .fido2_credentials
                .unwrap_or_default()
                .into_iter()
                .map(Fido2CredentialFullView::from)
                .collect::<Vec<_>>();
            item.insert("login".to_owned(), json!({"username": login.username, "password": login.password,
                "uris": uris, "totp": login.totp, "fido2Credentials": passkeys,
                "passwordRevisionDate": login.password_revision_date, "autofillOnPageLoad": login.autofill_on_page_load,
                "httpAuthenticationEnabled": login.http_authentication_enabled}));
        }
        CipherType::SecureNote => project!("secureNote", view.secure_note),
        CipherType::Card => project!("card", view.card),
        CipherType::Identity => project!("identity", view.identity),
        CipherType::SshKey => {
            let ssh = view.ssh_key.ok_or(VaultError::DecryptionFailed)?;
            let key = ssh_key_json(
                &ssh.private_key,
                Some(&ssh.public_key),
                Some(&ssh.fingerprint),
            );
            item.insert("sshKey".to_owned(), key);
        }
        CipherType::BankAccount => project!("bankAccount", view.bank_account),
        CipherType::DriversLicense => project!("driversLicense", view.drivers_license),
        CipherType::Passport => project!("passport", view.passport),
    };
    Ok(())
}

fn password_envelope_with_key(
    clear: &str,
    password: &str,
    kdf: &Kdf,
) -> Result<(String, String, PinKey), VaultError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let salt = STANDARD.encode(generate_random_bytes::<[u8; 16]>());
    let key = PinKey::derive(password.as_bytes(), salt.as_bytes(), kdf)
        .map_err(|_| VaultError::Internal)?;
    let mut doc = json!({ "encrypted": true, "passwordProtected": true, "salt": salt,
        "encKeyValidation_DO_NOT_EDIT": Uuid::new_v4().to_string().encrypt_with_key(&key).map_err(|_| VaultError::Internal)?.to_string(),
        "data": clear.to_owned().encrypt_with_key(&key).map_err(|_| VaultError::Internal)?.to_string() });
    match kdf {
        Kdf::PBKDF2 { iterations } => {
            doc["kdfType"] = json!(0);
            doc["kdfIterations"] = json!(iterations);
        }
        Kdf::Argon2id {
            iterations,
            memory,
            parallelism,
        } => {
            doc["kdfType"] = json!(1);
            doc["kdfIterations"] = json!(iterations);
            doc["kdfMemory"] = json!(memory);
            doc["kdfParallelism"] = json!(parallelism);
        }
    }
    let envelope = serde_json::to_string_pretty(&doc).map_err(|_| VaultError::Internal)?;
    Ok((envelope, salt, key))
}

fn verify_portable_with_key(
    envelope: &str,
    expected_salt: &str,
    expected_kdf: &Kdf,
    key: &PinKey,
    original: &str,
) -> Result<(), VaultError> {
    let doc: Value = serde_json::from_str(envelope).map_err(|_| VaultError::Internal)?;
    let (parsed_salt, parsed_kdf) =
        import::parse_portable_header(&doc).map_err(|_| VaultError::Internal)?;
    if parsed_salt != expected_salt || &parsed_kdf != expected_kdf {
        return Err(VaultError::Internal);
    }
    let recovered = import::open_portable_with_key(&doc, key).map_err(|_| VaultError::Internal)?;
    if recovered.as_str() != original {
        return Err(VaultError::Internal);
    }
    Ok(())
}

#[cfg(test)]
fn password_envelope(clear: &str, password: &str, kdf: Kdf) -> Result<String, VaultError> {
    password_envelope_with_key(clear, password, &kdf).map(|(envelope, _, _)| envelope)
}

#[cfg(test)]
fn verify_portable(envelope: &str, password: &str, original: &str) -> Result<(), VaultError> {
    let doc: Value = serde_json::from_str(envelope).map_err(|_| VaultError::Internal)?;
    let recovered = import::open_portable(&doc, password).map_err(|_| VaultError::Internal)?;
    if recovered.as_str() != original {
        return Err(VaultError::Internal);
    }
    Ok(())
}

#[cfg(test)]
#[path = "ssh_json_tests.rs"]
mod ssh_json_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::{response_for, test_view};
    use bw_sdk_core::client::test_accounts::{
        test_bitwarden_com_account, test_bitwarden_com_account_v2,
    };

    #[test]
    fn portable_report_matches_import_limits_and_desktop_contract() {
        assert!(import::within_import_limits(32 * 1024 * 1024, 7000));
        assert!(!import::within_import_limits(32 * 1024 * 1024 + 1, 1));
        assert!(!import::within_import_limits(10, 7001));
        assert!(!import::within_import_limits(10, 0));
        let report = Report {
            items: 1,
            folders: 0,
            omitted_unsupported: 0,
            omitted_attachments: 0,
            skipped_restricted: 0,
            within_import_limits: Some(true),
        };
        let decoded: crate::desktop::ExportReport =
            serde_json::from_value(serde_json::to_value(report).unwrap()).unwrap();
        assert_eq!(decoded.within_import_limits, Some(true));
    }

    #[test]
    fn portable_file_restores_login_into_an_independent_sdk_vault() {
        let _guard = crate::ffi::AUTH_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(restore_login());
    }

    async fn restore_login() {
        let source = Client::init_test_account(test_bitwarden_com_account()).await;
        let target = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let original = response_for(&source, test_view()).await;
        let cache = VaultCache::from_response(&source, original, &mut None)
            .await
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup.json");
        let password = "synthetic export password";
        let request = auth_request::begin();
        let report = cache
            .export_personal(
                &source,
                "https://api.bitwarden.com",
                Format::Password(Zeroizing::new(password.to_owned())),
                &file,
                request,
            )
            .await
            .unwrap();
        assert_eq!(report.items, 1);
        assert_eq!(report.within_import_limits, Some(true));
        assert!(!std::fs::read_to_string(&file)
            .unwrap()
            .contains("synthetic-password-DO-NOT-USE"));
        let mut sync = response_for(&target, test_view()).await;
        sync.profile.as_mut().unwrap().key = None;
        sync.ciphers = Some(vec![]);
        let empty = VaultCache::from_response(&target, sync.clone(), &mut None)
            .await
            .unwrap();
        let body = import::prepare(&empty, &target, &file, None, password, request)
            .await
            .unwrap();
        let expected = import::ExpectedImport::from_request(&body).unwrap();
        let models = body.ciphers.unwrap();
        assert_eq!(models.len(), 1);
        // Simulate the server assigning a fresh id and revision to the re-encrypted item.
        let mut row = serde_json::to_value(&models[0]).unwrap();
        row["id"] = json!(Uuid::new_v4());
        row["creationDate"] = json!("2026-11-20T00:00:00Z");
        row["revisionDate"] = json!("2026-11-21T00:00:00Z");
        row["edit"] = json!(true);
        row["viewPassword"] = json!(true);
        sync.ciphers = Some(vec![serde_json::from_value(row).unwrap()]);
        let restored = VaultCache::from_response(&target, sync, &mut None)
            .await
            .unwrap();
        expected.confirm(&restored).unwrap();
        let item = &restored.overview().unwrap().items[0];
        assert_eq!(item.name, "Synthetic login");
        let detail = restored.detail(&target, &item.id, "").await.unwrap();
        for value in [
            "fixture-user",
            "synthetic-password-DO-NOT-USE",
            "Synthetic note",
        ] {
            assert!(detail.fields.iter().any(|field| field.value == value));
        }
    }

    #[test]
    fn portable_backup_round_trips_and_rejects_wrong_password_tamper_or_loss() {
        let clear = r#"{"encrypted":false,"folders":[],"items":[{"name":"合成记录","login":{"password":"synthetic-secret"}}]}"#;
        let password = "synthetic-backup-password";
        let envelope = password_envelope(
            clear,
            password,
            Kdf::PBKDF2 {
                iterations: 100_000.try_into().unwrap(),
            },
        )
        .unwrap();
        assert!(!envelope.contains("synthetic-secret"));
        verify_portable(&envelope, password, clear).unwrap();
        assert!(verify_portable(&envelope, "wrong", clear).is_err());
        assert!(verify_portable(&envelope, password, "{}").is_err());
        let mut doc: Value = serde_json::from_str(&envelope).unwrap();
        doc["data"] = json!("broken");
        assert!(verify_portable(&doc.to_string(), password, clear).is_err());
        assert!(verify_portable(&envelope[..envelope.len() / 2], password, clear).is_err());
    }

    #[test]
    fn zip_exports_round_trip_and_cancelled_export_leaves_no_file() {
        let _guard = crate::ffi::AUTH_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let source = Client::init_test_account(test_bitwarden_com_account()).await;
                let original = response_for(&source, test_view()).await;
                let cache = VaultCache::from_response(&source, original, &mut None)
                    .await
                    .unwrap();
                let dir = tempfile::tempdir().unwrap();

                // PlainZip export
                let plain_path = dir.path().join("vault-plain.zip");
                let req = auth_request::begin();
                let plain_report = cache
                    .export_personal(
                        &source,
                        "https://api.bitwarden.com",
                        Format::PlainZip,
                        &plain_path,
                        req,
                    )
                    .await
                    .unwrap();
                assert_eq!(plain_report.items, 1);
                assert_eq!(plain_report.omitted_attachments, 0);
                let plain_bytes = std::fs::read(&plain_path).unwrap();
                let (plain_names, plain_data) = super::zip_archive::verify_archive(
                    &mut std::io::Cursor::new(&plain_bytes),
                    None,
                )
                .unwrap();
                assert!(plain_names.iter().any(|name| name == "data.json"));
                let parsed: Value = serde_json::from_slice(&plain_data).unwrap();
                assert_eq!(parsed["items"][0]["name"], "Synthetic login");

                // PasswordZip export
                let enc_path = dir.path().join("vault-enc.zip");
                let zip_pw = "synthetic-zip-password";
                let req2 = auth_request::begin();
                let enc_report = cache
                    .export_personal(
                        &source,
                        "https://api.bitwarden.com",
                        Format::PasswordZip(Zeroizing::new(zip_pw.to_owned())),
                        &enc_path,
                        req2,
                    )
                    .await
                    .unwrap();
                assert_eq!(enc_report.items, 1);
                assert_eq!(enc_report.omitted_attachments, 0);
                let enc_bytes = std::fs::read(&enc_path).unwrap();
                // Must not contain plaintext secret
                assert!(!enc_bytes
                    .windows(b"synthetic-password-DO-NOT-USE".len())
                    .any(|w| w == b"synthetic-password-DO-NOT-USE"));
                // Round-trip with right password succeeds
                let (enc_names, enc_data) = super::zip_archive::verify_archive(
                    &mut std::io::Cursor::new(&enc_bytes),
                    Some(zip_pw),
                )
                .unwrap();
                assert!(enc_names.iter().any(|name| name == "data.json"));
                let enc_parsed: Value = serde_json::from_slice(&enc_data).unwrap();
                assert_eq!(enc_parsed["items"][0]["name"], "Synthetic login");
                // Wrong password fails
                assert!(super::zip_archive::verify_archive(
                    &mut std::io::Cursor::new(&enc_bytes),
                    Some("wrong-password"),
                )
                .is_err());

                // Cancelled export leaves no output file
                let cancel_path = dir.path().join("vault-cancelled.zip");
                let req3 = auth_request::begin();
                auth_request::cancel(req3);
                let cancelled = cache
                    .export_personal(
                        &source,
                        "https://api.bitwarden.com",
                        Format::PlainZip,
                        &cancel_path,
                        req3,
                    )
                    .await;
                assert!(cancelled.is_err());
                assert!(!cancel_path.exists());
            });
    }
}
