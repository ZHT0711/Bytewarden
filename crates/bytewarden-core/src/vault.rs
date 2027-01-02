//! The account vault uses official SDK ciphertext and crypto, never the local snapshot prototype.
//! Only display metadata is cached in plaintext. Secrets are decrypted for one selected item.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock},
};

pub(crate) mod attachments;
pub mod developer_limits;
pub(crate) mod export;
mod folder_repository;
pub(crate) mod import;
pub(crate) mod importers;
mod linked_fields;
mod mutations;
// Native passkey entry points are Windows-only; retain portable crypto tests on Unix.
#[cfg(any(windows, test))]
pub(crate) mod passkeys;
mod quick_developer;
mod quick_login;
mod repository;
pub mod token_expiry;
mod totp;
mod transfer_csv;
pub(crate) mod zip_archive;
use folder_repository::FolderRepository;
pub(crate) use mutations::VaultEditorData;
pub use mutations::{BrowserSite, MutationImpact, VaultMutationDelta, VaultMutationResult};
pub(crate) use quick_developer::verified_ssh_public_key;
pub use quick_developer::{is_variable_name, DeveloperChoice, DeveloperFields, DeveloperKind};
pub use quick_login::{LoginField, LoginValue};
use repository::CipherRepository;
pub(crate) use totp::{TotpCode, VaultTotp};

use bitwarden_api_api::models::SyncResponseModel;
use bitwarden_crypto::UnsignedSharedKey;
use bitwarden_crypto_sync_handler::{CryptoSyncData, CryptoSyncHandlerClientExt};
use bitwarden_vault::{Cipher, CipherListViewType, CipherView, FieldType, Folder, VaultClientExt};
use bw_sdk_core::{
    auth::login::PasswordLoginUnlockData,
    key_management::account_cryptographic_state::WrappedAccountCryptographicState, Client,
    OrganizationId,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub(crate) enum VaultError {
    #[error("notAuthenticated")]
    NotAuthenticated,
    #[error("network")]
    Network,
    #[error("invalidResponse")]
    InvalidResponse,
    #[error("notFound")]
    NotFound,
    #[error("decryptionFailed")]
    DecryptionFailed,
    #[error("passwordRequired")]
    PasswordRequired,
    #[error("wrongPassword")]
    WrongPassword,
    #[error("validation")]
    Validation,
    #[error("developerFieldTooLong")]
    DeveloperFieldTooLong,
    #[error("permissionDenied")]
    PermissionDenied,
    #[error("conflict")]
    Conflict,
    #[error("writeUncertain")]
    WriteUncertain,
    #[error("notSynced")]
    NotSynced,
    #[error("unsupported")]
    Unsupported,
    #[error("premiumRequired")]
    PremiumRequired,
    #[error("attachmentUnavailable")]
    AttachmentUnavailable,
    #[error("attachmentDownloadFailed")]
    AttachmentDownloadFailed,
    #[error("attachmentViewExpired")]
    AttachmentViewExpired,
    #[error("attachmentUploadFailed")]
    AttachmentUploadFailed,
    #[error("attachmentFileRead")]
    AttachmentFileRead,
    #[error("localStorage")]
    LocalStorage,
    #[error("attachmentTooLarge")]
    AttachmentTooLarge,
    #[error("fileAccess")]
    FileAccess,
    #[error("exportCsvField")]
    ExportCsvField,
    #[error("importFormat")]
    ImportFormat,
    #[error("importPassword")]
    ImportPassword,
    #[error("cancelled")]
    Cancelled,
    #[error("internal")]
    Internal,
    #[cfg(any(windows, test))]
    #[error("credentialExcluded")]
    CredentialExcluded,
    #[cfg(windows)]
    #[error("passkeyProvider:{0}")]
    PasskeyProvider(String),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub item_type: u8,
    pub favorite: bool,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub deleted: bool,
    pub archived: bool,
    pub reprompt: bool,
    pub restricted: bool,
    pub revision_date: String,
    pub website_host: Option<String>,
    /// In-process list indicator only. Keep the serialized overview contract
    /// unchanged and never copy a credential into display metadata.
    #[serde(skip)]
    pub has_passkey: bool,
    /// In-process list indicator only. Indicates whether the login item has TOTP configured.
    #[serde(skip)]
    pub has_totp: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct VaultFolder {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultHealthIssue {
    TokenExpiry(i64),
    Compromised(u32),
    Weak,
    Reused(usize),
    MissingTwoFactor,
    InsecureHttp,
    Stale,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultHealthFinding {
    pub item_id: String,
    pub name: String,
    pub subtitle: String,
    pub issues: Vec<VaultHealthIssue>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultHealthReport {
    pub total_logins: usize,
    pub scanned_logins: usize,
    pub skipped_reprompt: usize,
    pub checked_breaches: bool,
    pub breach_check_errors: usize,
    pub score: u8,
    pub compromised_count: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub missing_2fa_count: usize,
    pub http_count: usize,
    pub stale_count: usize,
    pub findings: Vec<VaultHealthFinding>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultOverview {
    pub items: Vec<VaultItem>,
    pub folders: Vec<VaultFolder>,
    pub last_sync: String,
    pub failures: usize,
    pub read_only: bool,
    /// A projection hint for draft validation. Writes always check the SDK again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub personal_blob_encryption: bool,
}

impl VaultOverview {
    pub fn apply_mutation(&mut self, result: &VaultMutationResult) -> MutationImpact {
        if let Some(overview) = &result.overview {
            *self = overview.clone();
            return MutationImpact {
                items_changed: true,
                folders_changed: true,
            };
        }
        if let Some(delta) = &result.delta {
            return self.apply_delta(delta);
        }
        MutationImpact::default()
    }

    pub fn apply_delta(&mut self, delta: &VaultMutationDelta) -> MutationImpact {
        let mut items_changed = false;
        let mut folders_changed = false;

        if !delta.remove_folder_ids.is_empty() {
            let removed: HashSet<&str> =
                delta.remove_folder_ids.iter().map(String::as_str).collect();
            let before = self.folders.len();
            self.folders
                .retain(|folder| !removed.contains(folder.id.as_str()));
            if self.folders.len() != before {
                folders_changed = true;
            }
            for item in &mut self.items {
                if item
                    .folder_id
                    .as_deref()
                    .is_some_and(|id| removed.contains(id))
                {
                    item.folder_id = None;
                    items_changed = true;
                    folders_changed = true;
                }
            }
        }

        if !delta.upsert_folders.is_empty() {
            folders_changed = true;
            for folder in &delta.upsert_folders {
                if let Some(existing) = self.folders.iter_mut().find(|f| f.id == folder.id) {
                    existing.name.clone_from(&folder.name);
                } else {
                    self.folders.push(folder.clone());
                }
            }
            self.folders
                .sort_by_cached_key(|folder| folder.name.to_lowercase());
        }

        if !delta.remove_item_ids.is_empty() {
            let removed: HashSet<&str> = delta.remove_item_ids.iter().map(String::as_str).collect();
            for item in &self.items {
                if removed.contains(item.id.as_str()) {
                    items_changed = true;
                    if item.folder_id.is_some() {
                        folders_changed = true;
                    }
                }
            }
            self.items
                .retain(|item| !removed.contains(item.id.as_str()));
        }

        for item in &delta.upsert_items {
            items_changed = true;
            let previous = self
                .items
                .iter()
                .position(|existing| existing.id == item.id);
            match previous {
                Some(index) => {
                    let prev = &self.items[index];
                    if prev.folder_id != item.folder_id
                        || ((prev.deleted != item.deleted || prev.archived != item.archived)
                            && (prev.folder_id.is_some() || item.folder_id.is_some()))
                    {
                        folders_changed = true;
                    }
                    if prev.name == item.name {
                        self.items[index] = item.clone();
                    } else {
                        self.items.remove(index);
                        let name = item.name.to_lowercase();
                        let pos = self
                            .items
                            .partition_point(|candidate| candidate.name.to_lowercase() <= name);
                        self.items.insert(pos, item.clone());
                    }
                }
                None => {
                    if item.folder_id.is_some() {
                        folders_changed = true;
                    }
                    let name = item.name.to_lowercase();
                    let pos = self
                        .items
                        .partition_point(|candidate| candidate.name.to_lowercase() <= name);
                    self.items.insert(pos, item.clone());
                }
            }
        }

        self.failures = delta.failures;
        MutationImpact {
            items_changed,
            folders_changed,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct VaultCache {
    ciphers: Arc<CipherRepository>,
    folders: Arc<FolderRepository>,
    org_keys: Vec<(OrganizationId, UnsignedSharedKey)>,
    encrypted_user_key: Option<String>,
    overview: Arc<RwLock<Option<VaultOverview>>>,
    last_sync: Option<String>,
    parse_failures: usize,
    base_failures: usize,
    // Track per-cipher failures so a confirmed single-item write can repair its count.
    decryption_failures: HashSet<String>,
    can_archive: bool,
    can_generate_totp: bool,
    export_policy: export::ExportPolicy,
    write_uncertain: bool,
    write_started: bool,
    user_id: Option<Uuid>,
    local_read_only: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct EncryptedVaultState {
    #[serde(default)]
    user_id: Option<Uuid>,
    ciphers: Vec<Cipher>,
    folders: Vec<Folder>,
    org_keys: Vec<(OrganizationId, UnsignedSharedKey)>,
    encrypted_user_key: Option<String>,
    last_sync: Option<String>,
    parse_failures: usize,
    can_archive: bool,
    can_generate_totp: bool,
    write_uncertain: bool,
}

/// Encrypted-only journal record appended alongside the base v2 `.bin` snapshot.
/// Never contains decrypted vault fields or secrets — only SDK-encrypted `Cipher`/`Folder`
/// payloads and opaque UUID identifiers.
#[cfg(any(windows, unix))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum CacheJournalEntry {
    UpsertCipher(Box<Cipher>),
    DeleteCipher {
        id: String,
    },
    UpsertFolder(Box<Folder>),
    DeleteFolders {
        ids: Vec<bitwarden_vault::FolderId>,
    },
    MoveCiphers {
        ids: Vec<bitwarden_vault::CipherId>,
        folder_id: Option<bitwarden_vault::FolderId>,
    },
}

#[cfg(any(windows, unix))]
impl EncryptedVaultState {
    pub(crate) fn apply_journal_entry(&mut self, entry: CacheJournalEntry) -> bool {
        match entry {
            CacheJournalEntry::UpsertCipher(cipher) => {
                let Some(id) = cipher.id else {
                    return false;
                };
                if let Some(existing) = self.ciphers.iter_mut().find(|c| c.id == Some(id)) {
                    *existing = *cipher;
                } else {
                    self.ciphers.push(*cipher);
                }
                true
            }
            CacheJournalEntry::DeleteCipher { id } => {
                let Ok(parsed) = id.parse::<bitwarden_vault::CipherId>() else {
                    return false;
                };
                self.ciphers.retain(|c| c.id != Some(parsed));
                true
            }
            CacheJournalEntry::UpsertFolder(folder) => {
                let Some(id) = folder.id else {
                    return false;
                };
                if let Some(existing) = self.folders.iter_mut().find(|f| f.id == Some(id)) {
                    *existing = *folder;
                } else {
                    self.folders.push(*folder);
                }
                true
            }
            CacheJournalEntry::DeleteFolders { ids } => {
                let deleted: HashSet<bitwarden_vault::FolderId> = ids.into_iter().collect();
                self.folders
                    .retain(|f| f.id.is_none_or(|id| !deleted.contains(&id)));
                for cipher in &mut self.ciphers {
                    if cipher
                        .folder_id
                        .is_some_and(|folder_id| deleted.contains(&folder_id))
                    {
                        cipher.folder_id = None;
                    }
                }
                true
            }
            CacheJournalEntry::MoveCiphers { ids, folder_id } => {
                let moved: HashSet<bitwarden_vault::CipherId> = ids.into_iter().collect();
                for cipher in &mut self.ciphers {
                    if cipher.id.is_some_and(|id| moved.contains(&id)) {
                        cipher.folder_id = folder_id;
                    }
                }
                true
            }
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DisplayField {
    label: String,
    value: String,
    sensitive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    launch_uri: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    custom: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PasswordHistoryEntry {
    password: String,
    last_used_date: String,
}

impl Drop for PasswordHistoryEntry {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultDetail {
    name: String,
    item_type: u8,
    fields: Vec<DisplayField>,
    pub(crate) revision_date: String,
    creation_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    password_history: Vec<PasswordHistoryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) password_strength: Option<u8>,
    restricted: bool,
    password_hidden: bool,
    attachments: usize,
    pub(crate) attachment_files: Vec<attachments::AttachmentSummary>,
    attachment_failures: usize,
    pub(crate) attachment_request_id: Option<u64>,
    pub(crate) can_upload_attachments: bool,
    can_delete_attachments: bool,
    pub(crate) totp: Option<VaultTotp>,
    pub(crate) totp_request_id: Option<u64>,
    passkeys: Vec<VaultPasskey>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultPasskey {
    relying_party: String,
    user_name: Option<String>,
    created_at: String,
}

fn passkey_summaries(view: &CipherView) -> Vec<VaultPasskey> {
    if view.partial || !view.view_password {
        return Vec::new();
    }
    view.login
        .iter()
        .flat_map(|login| login.fido2_credentials.iter().flatten())
        .map(|credential| VaultPasskey {
            relying_party: credential.rp_id.clone(),
            user_name: credential.user_name.clone(),
            created_at: credential.creation_date.to_rfc3339(),
        })
        .collect()
}

impl VaultCache {
    pub(crate) fn snapshot_state(&self) -> Result<EncryptedVaultState, VaultError> {
        Ok(EncryptedVaultState {
            user_id: self.user_id,
            ciphers: self
                .ciphers
                .snapshot()
                .map_err(|_| VaultError::LocalStorage)?,
            folders: self
                .folders
                .snapshot()
                .map_err(|_| VaultError::LocalStorage)?,
            org_keys: self.org_keys.clone(),
            encrypted_user_key: self.encrypted_user_key.clone(),
            last_sync: self.last_sync.clone(),
            parse_failures: self.parse_failures,
            can_archive: self.can_archive,
            can_generate_totp: self.can_generate_totp,
            write_uncertain: self.write_uncertain,
        })
    }

    pub(crate) fn has_cached_snapshot(&self) -> bool {
        self.last_sync.is_some()
    }

    pub(crate) fn from_saved_state(state: EncryptedVaultState) -> Result<Self, VaultError> {
        if state.last_sync.is_some() && state.user_id.is_none() {
            return Err(VaultError::LocalStorage);
        }
        let mut ciphers = HashMap::with_capacity(state.ciphers.len());
        for cipher in state.ciphers {
            let id = cipher.id.ok_or(VaultError::LocalStorage)?;
            if ciphers.insert(id.to_string(), cipher).is_some() {
                return Err(VaultError::LocalStorage);
            }
        }
        Ok(Self {
            user_id: state.user_id,
            ciphers: Arc::new(CipherRepository::from(ciphers)),
            folders: Arc::new(
                FolderRepository::from_folders(state.folders)
                    .map_err(|_| VaultError::LocalStorage)?,
            ),
            org_keys: state.org_keys,
            encrypted_user_key: state.encrypted_user_key,
            last_sync: state.last_sync,
            parse_failures: state.parse_failures,
            can_archive: state.can_archive,
            can_generate_totp: state.can_generate_totp,
            write_uncertain: state.write_uncertain,
            local_read_only: true,
            ..Self::default()
        })
    }

    /// The same encrypted map is used by this cache and the SDK's high-level write clients.
    /// Registration is synchronous, so a cancelled sync cannot partially replace SDK storage.
    pub(crate) fn activate(&self, client: &Client) {
        client
            .platform()
            .state()
            .register_client_managed(self.ciphers.clone());
        client
            .platform()
            .state()
            .register_client_managed(self.folders.clone());
    }

    pub(crate) fn is_read_only(&self) -> bool {
        self.local_read_only
    }

    pub(crate) fn mark_write_uncertain(&mut self) {
        self.write_uncertain = true;
    }
    pub(crate) fn write_in_flight(&self) -> bool {
        self.write_started
    }
    pub(crate) fn needs_reconciliation(&self) -> bool {
        self.write_uncertain
    }
    pub(crate) fn reset_write_attempt(&mut self) {
        self.write_started = false;
    }

    pub(crate) fn user_id(&self) -> Option<Uuid> {
        self.user_id
    }

    pub(crate) fn has_overview(&self) -> bool {
        self.overview
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn with_overview<R>(
        &self,
        f: impl FnOnce(&VaultOverview) -> R,
    ) -> Result<R, VaultError> {
        let guard = self
            .overview
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().map(f).ok_or(VaultError::NotFound)
    }

    pub(crate) fn with_overview_mut<R>(
        &self,
        f: impl FnOnce(&mut VaultOverview) -> R,
    ) -> Result<R, VaultError> {
        let mut guard = self
            .overview
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_mut().map(f).ok_or(VaultError::NotSynced)
    }

    #[cfg(test)]
    pub(crate) fn overview(&self) -> Result<VaultOverview, VaultError> {
        self.with_overview(Clone::clone)
    }

    #[cfg(any(windows, unix))]
    pub(crate) fn find_folder_encrypted(&self, id: &str) -> Result<Option<Folder>, VaultError> {
        let Ok(folder_id) = id.parse::<bitwarden_vault::FolderId>() else {
            return Ok(None);
        };
        let folders = self.folders.snapshot().map_err(|_| VaultError::Internal)?;
        Ok(folders.into_iter().find(|f| f.id == Some(folder_id)))
    }

    #[cfg(any(windows, unix))]
    pub(crate) fn find_cipher_encrypted(&self, id: &str) -> Result<Option<Cipher>, VaultError> {
        self.ciphers.find(id).map_err(|_| VaultError::Internal)
    }

    /// Build a replacement before touching the last successful cache. Failed syncs retain it.
    pub(crate) async fn fetch(
        client: &Client,
        unlock_data: &mut Option<PasswordLoginUnlockData>,
    ) -> Result<Self, VaultError> {
        let response = client
            .internal
            .get_api_configurations()
            .api_client
            .sync_api()
            .get(Some(true))
            .await
            .map_err(|error| match error {
                bw_sdk_core::ApiError::Response(resp)
                    if resp.status == reqwest::StatusCode::UNAUTHORIZED =>
                {
                    VaultError::NotAuthenticated
                }
                _ => VaultError::Network,
            })?;
        Self::from_response(client, response, unlock_data).await
    }

    pub(crate) async fn from_response(
        client: &Client,
        response: SyncResponseModel,
        unlock_data: &mut Option<PasswordLoginUnlockData>,
    ) -> Result<Self, VaultError> {
        let api_ciphers = response
            .ciphers
            .as_ref()
            .ok_or(VaultError::InvalidResponse)?;
        let api_folders = response
            .folders
            .as_ref()
            .ok_or(VaultError::InvalidResponse)?;
        let profile = response
            .profile
            .as_deref()
            .ok_or(VaultError::InvalidResponse)?;
        // The SDK's legacy password-login helper initializes crypto/tokens but not its user id.
        // Bind it from this authenticated sync response before high-level writes need encrypted_for.
        // init_user_id accepts the same id and rejects every later cross-account reassignment.
        let user_id = profile.id.ok_or(VaultError::InvalidResponse)?;
        client
            .internal
            .init_user_id(bw_sdk_core::UserId::new(user_id))
            .await
            .map_err(|_| VaultError::InvalidResponse)?;
        let crypto =
            CryptoSyncData::try_from(&response).map_err(|_| VaultError::InvalidResponse)?;
        // A local unlock may only use the wrapped keys from this login. If sync reports new
        // key material, require a fresh login so the old master password cannot unlock it.
        if unlock_data.as_ref().is_some_and(|keys| {
            let account_changed = match (&crypto.account_cryptographic_state, &keys.account) {
                (Some(account), original) => account != original,
                (None, WrappedAccountCryptographicState::V1 { private_key }) => profile
                    .private_key
                    .as_ref()
                    .is_some_and(|key| key != &private_key.to_string()),
                (None, _) => false,
            };
            let wrapper_changed = match crypto.user_decryption.as_ref() {
                Some(decryption) => {
                    decryption
                        .master_password_unlock
                        .as_ref()
                        .is_none_or(|current| {
                            current.kdf != keys.master_password.kdf
                                || current.salt != keys.master_password.salt
                                || current.master_key_wrapped_user_key
                                    != keys.master_password.master_key_wrapped_user_key
                                || decryption.v2_upgrade_token.is_some()
                        })
                }
                None => profile.key.as_ref().is_some_and(|key| {
                    key != &keys.master_password.master_key_wrapped_user_key.to_string()
                }),
            };
            account_changed || wrapper_changed
        }) {
            *unlock_data = None;
        }
        // The SDK sync handler checks for a crypto-state downgrade through the host's
        // state bridge. A native client can authenticate and sync without that bridge.
        if client.km_state_bridge().is_bridge_registered() {
            client.crypto_sync_handler().on_sync(crypto).await;
        }
        let mut org_keys = Vec::new();
        for org in profile.organizations.iter().flatten() {
            if let (Some(id), Some(key)) = (org.id, org.key.as_ref()) {
                org_keys.push((
                    OrganizationId::new(id),
                    key.parse().map_err(|_| VaultError::InvalidResponse)?,
                ));
            }
        }
        client
            .internal
            .initialize_org_crypto(org_keys.clone())
            .map_err(|_| VaultError::DecryptionFailed)?;

        let mut failures = 0;
        let mut ciphers = HashMap::new();
        for raw in api_ciphers {
            match Cipher::try_from(raw.clone()) {
                Ok(cipher) => {
                    let Some(id) = cipher.id.map(|id| id.to_string()) else {
                        failures += 1;
                        continue;
                    };
                    if ciphers.insert(id, cipher).is_some() {
                        return Err(VaultError::InvalidResponse);
                    }
                }
                Err(_) => failures += 1,
            }
        }
        Self::enable_strict_decryption(client).await?;
        let parsed_folders = api_folders
            .iter()
            .filter_map(|raw| {
                Folder::try_from(raw.clone())
                    .ok()
                    .filter(|folder| folder.id.is_some())
            })
            .collect::<Vec<_>>();
        let parsed_folder_count = parsed_folders.len();
        let folders = Arc::new(
            FolderRepository::from_folders(parsed_folders)
                .map_err(|_| VaultError::InvalidResponse)?,
        );
        let organization_premium = profile
            .organizations
            .iter()
            .flatten()
            .any(|org| org.users_get_premium.unwrap_or(false));
        let mut cache = Self {
            ciphers: Arc::new(CipherRepository::from(ciphers)),
            user_id: Some(user_id),
            org_keys,
            parse_failures: failures + api_folders.len() - parsed_folder_count,
            folders,
            encrypted_user_key: profile.key.clone(),
            can_archive: profile.premium.unwrap_or(false) || organization_premium,
            export_policy: export::ExportPolicy::from_sync(&response),
            can_generate_totp: profile.premium.unwrap_or(false)
                || profile
                    .premium_from_organization
                    .unwrap_or(organization_premium),
            last_sync: Some(Utc::now().to_rfc3339()),
            ..Self::default()
        };
        cache.rebuild_overview(client).await?;
        Ok(cache)
    }

    pub(crate) fn discard_overview(&mut self) {
        self.decryption_failures.clear();
        let taken = self
            .overview
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut overview) = taken {
            use zeroize::Zeroize;
            for item in &mut overview.items {
                item.name.zeroize();
                item.subtitle.zeroize();
                if let Some(host) = item.website_host.as_mut() {
                    host.zeroize();
                }
            }
            for folder in &mut overview.folders {
                folder.name.zeroize();
            }
        }
    }

    async fn enable_strict_decryption(client: &Client) -> Result<(), VaultError> {
        // Report corrupted fields instead of replacing them with blank values.
        let mut flags: HashMap<String, bool> = serde_json::from_value(
            serde_json::to_value(client.flags().get().await)
                .map_err(|_| VaultError::InvalidResponse)?,
        )
        .map_err(|_| VaultError::InvalidResponse)?;
        flags.insert("strict-cipher-decryption".to_owned(), true);
        client.flags().load(flags).await;
        Ok(())
    }

    pub(crate) async fn restore_overview(&mut self, client: &Client) -> Result<(), VaultError> {
        if let Some(user_id) = self.user_id {
            client
                .internal
                .init_user_id(bw_sdk_core::UserId::new(user_id))
                .await
                .map_err(|_| VaultError::InvalidResponse)?;
        }
        if self.last_sync.is_some() && !self.write_uncertain {
            Self::enable_strict_decryption(client).await?;
            client
                .internal
                .initialize_org_crypto(self.org_keys.clone())
                .map_err(|_| VaultError::DecryptionFailed)?;
            self.rebuild_overview(client).await?;
        }
        Ok(())
    }

    async fn project_items(
        &self,
        client: &Client,
    ) -> Result<(Vec<VaultItem>, HashSet<String>), VaultError> {
        let ciphers = self.ciphers.snapshot().map_err(|_| VaultError::Internal)?;
        Self::project_ciphers(client, ciphers).await
    }

    /// Use the same strict SDK projection for full syncs and confirmed single-item writes.
    async fn project_ciphers(
        client: &Client,
        ciphers: Vec<Cipher>,
    ) -> Result<(Vec<VaultItem>, HashSet<String>), VaultError> {
        let types: HashMap<_, _> = ciphers
            .iter()
            .filter_map(|cipher| cipher.id.map(|id| (id, cipher.r#type as u8)))
            .collect();
        let has_totp_ids: HashSet<_> = ciphers
            .iter()
            .filter_map(|cipher| {
                let id = cipher.id?;
                let has_totp = cipher
                    .login
                    .as_ref()
                    .is_some_and(|login| login.totp.is_some());
                has_totp.then_some(id)
            })
            .collect();
        let result = client
            .vault()
            .ciphers()
            .decrypt_list_with_failures(ciphers.into())
            .await
            .map_err(|_| VaultError::DecryptionFailed)?;
        let failures = result
            .failures
            .iter()
            .map(|cipher| {
                cipher
                    .id
                    .map(|id| id.to_string())
                    .ok_or(VaultError::InvalidResponse)
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let mut items = Vec::with_capacity(result.successes.len());
        let allow_legacy_icon_uris = client.internal.get_security_version()
            < bw_sdk_core::key_management::MINIMUM_ENFORCE_ICON_URI_HASH_VERSION;
        for view in result.successes {
            let Some(id) = view.id else {
                continue;
            };
            let website_host = match &view.r#type {
                CipherListViewType::Login(login) if !view.partial && allow_legacy_icon_uris => {
                    login
                        .uris
                        .iter()
                        .flatten()
                        .filter_map(|uri| uri.uri.as_deref())
                        .find_map(website_host)
                }
                _ => None,
            };
            items.push(VaultItem {
                id: id.to_string(),
                name: view.name,
                subtitle: view.subtitle,
                item_type: *types.get(&id).ok_or(VaultError::InvalidResponse)?,
                favorite: view.favorite,
                folder_id: view.folder_id.map(|id| id.to_string()),
                organization_id: view.organization_id.map(|id| id.to_string()),
                deleted: view.deleted_date.is_some(),
                archived: view.archived_date.is_some(),
                reprompt: view.reprompt as u8 != 0,
                restricted: view.partial,
                revision_date: view.revision_date.to_rfc3339(),
                website_host,
                has_passkey: !view.partial
                    && matches!(&view.r#type, CipherListViewType::Login(login) if login.has_fido2),
                has_totp: !view.partial && has_totp_ids.contains(&id),
            });
        }
        items.sort_by_cached_key(|item| item.name.to_lowercase());
        Ok((items, failures))
    }

    async fn rebuild_overview(&mut self, client: &Client) -> Result<(), VaultError> {
        let last_sync = self.last_sync.clone().ok_or(VaultError::NotSynced)?;
        let (items, decryption_failures) = self.project_items(client).await?;
        let mut failures = self.parse_failures;
        let mut folders = Vec::new();
        let mut ids = HashSet::new();
        for folder in self
            .folders
            .snapshot()
            .map_err(|_| VaultError::Internal)?
            .iter()
        {
            #[allow(deprecated)]
            if let Ok(view) = client.vault().folders().decrypt(folder.clone()) {
                if let Some(id) = view.id {
                    if !ids.insert(id) {
                        return Err(VaultError::InvalidResponse);
                    }
                    folders.push(VaultFolder {
                        id: id.to_string(),
                        name: view.name,
                    });
                } else {
                    failures += 1;
                }
            } else {
                failures += 1;
            }
        }
        folders.sort_by_cached_key(|folder| folder.name.to_lowercase());
        self.base_failures = failures;
        *self
            .overview
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(VaultOverview {
            items,
            folders,
            failures: failures + decryption_failures.len(),
            last_sync,
            read_only: self.local_read_only,
            personal_blob_encryption: bitwarden_vault::should_use_blob_encryption(
                &client.internal.get_key_store().context(),
                None,
            ),
        });
        self.decryption_failures = decryption_failures;
        Ok(())
    }

    async fn authorized_view(
        &self,
        client: &Client,
        id: &str,
        password: &str,
    ) -> Result<CipherView, VaultError> {
        if self.write_uncertain {
            return Err(VaultError::NotSynced);
        }
        let cipher = self
            .ciphers
            .find(id)
            .map_err(|_| VaultError::Internal)?
            .ok_or(VaultError::NotFound)?;
        if cipher.reprompt as u8 != 0 {
            if password.is_empty() {
                return Err(VaultError::PasswordRequired);
            }
            let encrypted_key = self
                .encrypted_user_key
                .as_ref()
                .ok_or(VaultError::PasswordRequired)?;
            client
                .auth()
                .validate_password_user_key(password.to_owned(), encrypted_key.clone())
                .await
                .map_err(|_| VaultError::WrongPassword)?;
        }
        client
            .vault()
            .ciphers()
            .decrypt(cipher)
            .await
            .map_err(|_| VaultError::DecryptionFailed)
    }

    pub(crate) async fn detail(
        &self,
        client: &Client,
        id: &str,
        password: &str,
    ) -> Result<VaultDetail, VaultError> {
        let mut view = self.authorized_view(client, id, password).await?;
        let totp = self.take_totp(&mut view);
        let password_strength = if view.view_password && !view.partial {
            if let Some(pw) = view
                .login
                .as_ref()
                .and_then(|login| login.password.as_deref())
                .filter(|pw| !pw.is_empty())
            {
                let details = bitwarden_vault::CipherLoginDetails {
                    id: Default::default(),
                    password: pw.to_owned(),
                    username: view.login.as_ref().and_then(|login| login.username.clone()),
                };
                let options = bitwarden_vault::CipherRiskOptions {
                    password_map: None,
                    check_exposed: false,
                    hibp_base_url: None,
                };
                client
                    .vault()
                    .cipher_risk()
                    .compute_risk(vec![details], options)
                    .await
                    .ok()
                    .and_then(|results| results.into_iter().next())
                    .map(|result| result.password_strength)
            } else {
                None
            }
        } else {
            None
        };
        let mut detail = display_detail(view);
        if self.local_read_only {
            detail.can_upload_attachments = false;
            detail.can_delete_attachments = false;
        }
        detail.totp = totp;
        detail.password_strength = password_strength;
        Ok(detail)
    }

    pub(crate) async fn refresh_totp(
        &self,
        client: &Client,
        id: &str,
    ) -> Result<TotpCode, VaultError> {
        if self.write_uncertain {
            return Err(VaultError::NotSynced);
        }
        let cipher = self
            .ciphers
            .find(id)
            .map_err(|_| VaultError::Internal)?
            .ok_or(VaultError::NotFound)?;
        let mut view = client
            .vault()
            .ciphers()
            .decrypt(cipher)
            .await
            .map_err(|_| VaultError::DecryptionFailed)?;
        match self.take_totp(&mut view) {
            Some(VaultTotp::Ready { value }) => Ok(value),
            _ => Err(VaultError::PermissionDenied),
        }
    }

    fn take_totp(&self, view: &mut CipherView) -> Option<VaultTotp> {
        use zeroize::Zeroizing;

        let key = Zeroizing::new(view.login.as_mut()?.totp.take()?);
        if view.partial || !view.view_password || key.trim().is_empty() {
            return None;
        }
        if !self.can_generate_totp {
            return Some(VaultTotp::PremiumRequired);
        }
        Some(match TotpCode::generate(&key, Utc::now()) {
            Some(value) => VaultTotp::Ready { value },
            None => VaultTotp::Invalid,
        })
    }

    /// Audit login risks and public token dates in readable secure notes.
    /// Avoids per-item FFI JSON round-trips and `DisplayField` / `PasswordHistory` allocations,
    /// batch-decrypts in bounded chunks, deduplicates `(password, username)` strength evaluations
    /// via ephemeral 128-bit CSPRNG SipHash tags, parallelizes `zxcvbn` across worker threads, and
    /// batches HIBP k-anonymity prefix queries concurrently while wiping decrypted secrets immediately.
    pub(crate) async fn audit_logins(
        &self,
        client: &Client,
        check_exposed: bool,
        is_cancelled: impl Fn() -> bool + Sync,
    ) -> Result<VaultHealthReport, VaultError> {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use zeroize::{Zeroize, Zeroizing};

        const AUDIT_CHUNK_SIZE: usize = 96;

        if self.write_uncertain {
            return Err(VaultError::NotSynced);
        }
        let overview_items: Vec<VaultItem> = self.with_overview(|overview| {
            overview
                .items
                .iter()
                .filter(|item| !item.deleted && !item.restricted && matches!(item.item_type, 1 | 2))
                .cloned()
                .collect()
        })?;
        let s1 = RandomState::new();
        let s2 = RandomState::new();
        let now_ts = Utc::now().timestamp();
        let risk_svc = client.vault().cipher_risk();
        let cipher_svc = client.vault().ciphers();

        struct EntryMeta {
            id: String,
            name: String,
            subtitle: String,
            pw_tag: Option<(u64, u64)>,
            strength_tag: Option<(u64, u64)>,
            missing_2fa: bool,
            http: bool,
            stale: bool,
        }

        struct RiskJob {
            job_id: Uuid,
            pw_tag: (u64, u64),
            strength_tag: (u64, u64),
            need_hibp: bool,
            details: bitwarden_vault::CipherLoginDetails,
        }

        let pair_tag = |pw: &str, user: Option<&str>| -> (u64, u64) {
            let hash_one = |state: &RandomState| {
                let mut h = state.build_hasher();
                h.write_usize(pw.len());
                h.write(pw.as_bytes());
                match user {
                    Some(u) if !u.is_empty() => {
                        h.write_u8(1);
                        h.write_usize(u.len());
                        h.write(u.as_bytes());
                    }
                    _ => h.write_u8(0),
                }
                h.finish()
            };
            (hash_one(&s1), hash_one(&s2))
        };

        let mut total_logins = 0usize;
        let mut scanned_logins = 0usize;
        let mut skipped_reprompt = 0usize;
        let mut breach_check_errors = 0usize;
        let mut candidates = Vec::new();
        let mut findings = Vec::new();
        let today = Utc::now().date_naive();

        for item in &overview_items {
            if item.deleted || item.restricted || !matches!(item.item_type, 1 | 2) {
                continue;
            }
            total_logins += usize::from(item.item_type == 1);
            if item.reprompt {
                skipped_reprompt += usize::from(item.item_type == 1);
                continue;
            }
            if item.item_type == 2 && item.archived {
                continue;
            }
            candidates.push(item);
        }

        if is_cancelled() {
            return Err(VaultError::Cancelled);
        }

        let mut tag_counts: HashMap<(u64, u64), usize> = HashMap::new();
        let mut tag_breaches: HashMap<(u64, u64), Option<u32>> = HashMap::new();
        let mut strength_cache: HashMap<(u64, u64), bool> = HashMap::new();
        let mut entries = Vec::with_capacity(total_logins - skipped_reprompt);
        let mut next_job_seq = 1u128;

        let worker_cap = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(1, 8);

        for batch in candidates.chunks(AUDIT_CHUNK_SIZE) {
            if is_cancelled() {
                return Err(VaultError::Cancelled);
            }
            // Keep at most one owned batch, and release the repository lock before awaiting.
            let cipher_chunk = self
                .ciphers
                .audit_batch(batch.iter().map(|m| m.id.as_str()))
                .map_err(|_| VaultError::Internal)?;
            if cipher_chunk.is_empty() {
                continue;
            }
            let mut meta_by_id: HashMap<_, _> = batch.iter().map(|&m| (m.id.as_str(), m)).collect();
            let Ok(decrypted) = cipher_svc
                .decrypt_list_full_with_failures(cipher_chunk.into())
                .await
            else {
                continue;
            };

            let mut jobs: Vec<RiskJob> = Vec::new();
            let mut staged_strength: HashSet<(u64, u64)> = HashSet::new();
            let mut staged_hibp: HashSet<(u64, u64)> = HashSet::new();

            for mut view in decrypted.successes {
                let Some(meta) = view
                    .id
                    .map(|id| id.to_string())
                    .and_then(|id| meta_by_id.remove(id.as_str()))
                else {
                    scrub_cipher_view(&mut view);
                    continue;
                };
                if view.r#type as u8 == 2 {
                    let reminder = if view.view_password && !view.partial {
                        token_expiry::note_date(view.fields.as_deref().unwrap_or_default())
                            .and_then(|date| token_expiry::days_until(date, today))
                    } else {
                        None
                    };
                    if let Some(days) = reminder {
                        findings.push(VaultHealthFinding {
                            item_id: meta.id.clone(),
                            name: meta.name.clone(),
                            subtitle: meta.subtitle.clone(),
                            issues: vec![VaultHealthIssue::TokenExpiry(days)],
                        });
                    }
                    scrub_cipher_view(&mut view);
                    continue;
                }
                scanned_logins += 1;

                let allow_secrets = view.view_password && !view.partial;
                let mut pw_tag = None;
                let mut strength_tag = None;
                let mut missing_2fa = true;
                let mut http = false;
                let mut pw_rev_ts: Option<i64> = None;
                let mut has_pw = false;

                if let Some(login) = view.login.as_mut() {
                    let has_totp = login.totp.as_deref().is_some_and(|t| !t.trim().is_empty());
                    if let Some(mut totp_secret) = login.totp.take() {
                        totp_secret.zeroize();
                    }
                    let has_passkey = login
                        .fido2_credentials
                        .as_ref()
                        .is_some_and(|creds| !creds.is_empty());
                    missing_2fa = !has_totp && !has_passkey;
                    pw_rev_ts = login.password_revision_date.map(|d| d.timestamp());

                    for uri in login.uris.iter().flatten() {
                        if let Some(raw_uri) = uri.uri.as_deref() {
                            if is_remote_http_uri(raw_uri) {
                                http = true;
                            }
                        }
                    }

                    let username = login.username.take().map(Zeroizing::new);
                    if let Some(raw_pw) = login.password.take() {
                        let pw = Zeroizing::new(raw_pw);
                        if allow_secrets && !pw.is_empty() {
                            has_pw = true;
                            let mut h1 = s1.build_hasher();
                            h1.write(pw.as_bytes());
                            let mut h2 = s2.build_hasher();
                            h2.write(pw.as_bytes());
                            let ptag = (h1.finish(), h2.finish());
                            *tag_counts.entry(ptag).or_insert(0) += 1;
                            pw_tag = Some(ptag);

                            let user_ref = username
                                .as_ref()
                                .map(|u| u.as_str())
                                .filter(|u| !u.is_empty());
                            let stag = pair_tag(pw.as_str(), user_ref);
                            strength_tag = Some(stag);

                            let need_strength =
                                !strength_cache.contains_key(&stag) && staged_strength.insert(stag);
                            let need_hibp = check_exposed
                                && !tag_breaches.contains_key(&ptag)
                                && staged_hibp.insert(ptag);

                            if need_strength || need_hibp {
                                let job_id = Uuid::from_u128(next_job_seq);
                                next_job_seq += 1;
                                jobs.push(RiskJob {
                                    job_id,
                                    pw_tag: ptag,
                                    strength_tag: stag,
                                    need_hibp,
                                    details: bitwarden_vault::CipherLoginDetails {
                                        id: bitwarden_vault::CipherId::new(job_id),
                                        password: pw.as_str().to_owned(),
                                        username: user_ref.map(str::to_owned),
                                    },
                                });
                            }
                        }
                    }
                }
                scrub_cipher_view(&mut view);

                let stale = if has_pw {
                    match pw_rev_ts {
                        Some(ts) => now_ts.saturating_sub(ts) > 365 * 86_400,
                        None => chrono::DateTime::parse_from_rfc3339(&meta.revision_date)
                            .ok()
                            .is_some_and(|dt| now_ts.saturating_sub(dt.timestamp()) > 365 * 86_400),
                    }
                } else {
                    false
                };

                entries.push(EntryMeta {
                    id: meta.id.clone(),
                    name: meta.name.clone(),
                    subtitle: meta.subtitle.clone(),
                    pw_tag,
                    strength_tag,
                    missing_2fa,
                    http,
                    stale,
                });
            }

            if !jobs.is_empty() {
                if is_cancelled() {
                    for mut job in jobs {
                        job.details.password.zeroize();
                    }
                    return Err(VaultError::Cancelled);
                }

                type AuditJobMeta = ((u64, u64), (u64, u64), bool);
                let mut job_meta: HashMap<Uuid, AuditJobMeta> = HashMap::with_capacity(jobs.len());
                let mut details_batch = Vec::with_capacity(jobs.len());
                for job in jobs {
                    job_meta.insert(job.job_id, (job.pw_tag, job.strength_tag, job.need_hibp));
                    details_batch.push(job.details);
                }

                let results = if check_exposed {
                    let options = bitwarden_vault::CipherRiskOptions {
                        password_map: None,
                        check_exposed: true,
                        hibp_base_url: None,
                    };
                    risk_svc
                        .compute_risk(details_batch, options)
                        .await
                        .unwrap_or_default()
                } else if details_batch.len() <= 2 || worker_cap <= 1 {
                    let options = bitwarden_vault::CipherRiskOptions {
                        password_map: None,
                        check_exposed: false,
                        hibp_base_url: None,
                    };
                    risk_svc
                        .compute_risk(details_batch, options)
                        .await
                        .unwrap_or_default()
                } else {
                    let workers = worker_cap.min(details_batch.len());
                    let sub_size = details_batch.len().div_ceil(workers);
                    let mut iter = details_batch.into_iter();
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let sub: Vec<_> = iter.by_ref().take(sub_size).collect();
                        if sub.is_empty() {
                            break;
                        }
                        let worker_client = client.clone();
                        handles.push(tokio::task::spawn_blocking(move || {
                            let options = bitwarden_vault::CipherRiskOptions {
                                password_map: None,
                                check_exposed: false,
                                hibp_base_url: None,
                            };
                            block_on_local_future(
                                worker_client
                                    .vault()
                                    .cipher_risk()
                                    .compute_risk(sub, options),
                            )
                            .unwrap_or_default()
                        }));
                    }
                    let mut merged = Vec::new();
                    for handle in handles {
                        if let Ok(part) = handle.await {
                            merged.extend(part);
                        }
                    }
                    merged
                };

                for res in results {
                    let uid = Uuid::from(res.id);
                    let Some(&(ptag, stag, need_hibp)) = job_meta.get(&uid) else {
                        continue;
                    };
                    strength_cache
                        .entry(stag)
                        .or_insert(res.password_strength <= 2);
                    if need_hibp {
                        match res.exposed_result {
                            bitwarden_vault::ExposedPasswordResult::Found(count) => {
                                tag_breaches.insert(ptag, (count > 0).then_some(count));
                            }
                            bitwarden_vault::ExposedPasswordResult::Error(_) => {
                                breach_check_errors += 1;
                                tag_breaches.insert(ptag, None);
                            }
                            _ => {
                                tag_breaches.insert(ptag, None);
                            }
                        }
                    }
                }
            }

            tokio::task::yield_now().await;
        }

        let mut compromised_count = 0usize;
        let mut weak_count = 0usize;
        let mut reused_count = 0usize;
        let mut missing_2fa_count = 0usize;
        let mut http_count = 0usize;
        let mut stale_count = 0usize;

        for entry in entries {
            let mut issues = Vec::new();
            if let Some(tag) = entry.pw_tag {
                if let Some(Some(breaches)) = tag_breaches.get(&tag) {
                    compromised_count += 1;
                    issues.push(VaultHealthIssue::Compromised(*breaches));
                }
            }
            if entry
                .strength_tag
                .and_then(|stag| strength_cache.get(&stag).copied())
                .unwrap_or(false)
            {
                weak_count += 1;
                issues.push(VaultHealthIssue::Weak);
            }
            if let Some(tag) = entry.pw_tag {
                if let Some(&count) = tag_counts.get(&tag) {
                    if count > 1 {
                        reused_count += 1;
                        issues.push(VaultHealthIssue::Reused(count));
                    }
                }
            }
            if entry.missing_2fa {
                missing_2fa_count += 1;
                issues.push(VaultHealthIssue::MissingTwoFactor);
            }
            if entry.http {
                http_count += 1;
                issues.push(VaultHealthIssue::InsecureHttp);
            }
            if entry.stale {
                stale_count += 1;
                issues.push(VaultHealthIssue::Stale);
            }
            if !issues.is_empty() {
                findings.push(VaultHealthFinding {
                    item_id: entry.id,
                    name: entry.name,
                    subtitle: entry.subtitle,
                    issues,
                });
            }
        }

        findings.sort_by(|a, b| {
            let rank = |issues: &[VaultHealthIssue]| {
                let breached = issues
                    .iter()
                    .filter(|i| matches!(i, VaultHealthIssue::Compromised(_)))
                    .count();
                let high = issues
                    .iter()
                    .filter(|i| matches!(i, VaultHealthIssue::Weak | VaultHealthIssue::Reused(_)))
                    .count();
                (breached, high, issues.len())
            };
            rank(&b.issues)
                .cmp(&rank(&a.issues))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let score = if scanned_logins == 0 {
            100
        } else {
            let denom = scanned_logins as f32;
            let penalty = (compromised_count as f32 / denom) * 60.0
                + (weak_count as f32 / denom) * 45.0
                + (reused_count as f32 / denom) * 35.0
                + (missing_2fa_count as f32 / denom) * 12.0
                + (http_count as f32 / denom) * 8.0
                + (stale_count as f32 / denom) * 6.0;
            (100.0 - penalty).round().clamp(0.0, 100.0) as u8
        };

        Ok(VaultHealthReport {
            total_logins,
            scanned_logins,
            skipped_reprompt,
            checked_breaches: check_exposed,
            breach_check_errors,
            score,
            compromised_count,
            weak_count,
            reused_count,
            missing_2fa_count,
            http_count,
            stale_count,
            findings,
        })
    }
}

fn scrub_cipher_view(view: &mut CipherView) {
    use zeroize::Zeroize;

    if let Some(login) = view.login.as_mut() {
        if let Some(mut pw) = login.password.take() {
            pw.zeroize();
        }
        if let Some(mut totp) = login.totp.take() {
            totp.zeroize();
        }
        if let Some(mut user) = login.username.take() {
            user.zeroize();
        }
    }
    if let Some(mut hist) = view.password_history.take() {
        for entry in &mut hist {
            entry.password.zeroize();
        }
    }
    if let Some(mut notes) = view.notes.take() {
        notes.zeroize();
    }
    if let Some(mut fields) = view.fields.take() {
        for field in &mut fields {
            if let Some(mut val) = field.value.take() {
                val.zeroize();
            }
        }
    }
}

fn block_on_local_future<F: std::future::Future>(fut: F) -> F::Output {
    use std::{
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
        thread::{self, Thread},
    };

    struct ThreadWaker(Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

fn is_remote_http_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Domain(d)) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            lower != "localhost" && !lower.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !ip.is_loopback(),
        None => false,
    }
}

fn website_host(value: &str) -> Option<String> {
    let value = value.trim();
    let url = if value.contains("://") {
        url::Url::parse(value).ok()?
    } else {
        url::Url::parse(&format!("https://{value}")).ok()?
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let url::Host::Domain(host) = url.host()? else {
        return None;
    };
    let host = host.trim_end_matches('.');
    let (name, suffix) = host.rsplit_once('.')?;
    (!name.is_empty()
        && !matches!(
            suffix,
            "onion"
                | "i2p"
                | "local"
                | "localhost"
                | "internal"
                | "lan"
                | "test"
                | "invalid"
                | "example"
        ))
    .then(|| host.to_owned())
}

fn launchable_uri(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let has_http_scheme = trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    let url = if has_http_scheme {
        url::Url::parse(trimmed).ok()?
    } else if trimmed.contains("://") {
        return None;
    } else if let Some((prefix, _)) = trimmed.split_once(':') {
        if !prefix.contains('.') && !prefix.eq_ignore_ascii_case("localhost") {
            return None;
        }
        url::Url::parse(&format!("https://{trimmed}")).ok()?
    } else {
        url::Url::parse(&format!("https://{trimmed}")).ok()?
    };
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    match url.host()? {
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => Some(url.into()),
        url::Host::Domain(domain)
            if has_http_scheme
                || domain.contains('.')
                || domain.eq_ignore_ascii_case("localhost") =>
        {
            Some(url.into())
        }
        url::Host::Domain(_) => None,
    }
}

fn display_detail(view: CipherView) -> VaultDetail {
    let mut fields = Vec::new();
    let passkeys = passkey_summaries(&view);
    let allow_secrets = view.view_password && !view.partial;
    let password_revision_date = if allow_secrets {
        view.login
            .as_ref()
            .and_then(|login| login.password_revision_date)
            .map(|date| date.to_rfc3339())
    } else {
        None
    };
    let password_history = if allow_secrets {
        view.password_history
            .iter()
            .flatten()
            .map(|entry| PasswordHistoryEntry {
                password: entry.password.clone(),
                last_used_date: entry.last_used_date.to_rfc3339(),
            })
            .collect()
    } else {
        Vec::new()
    };
    // Explicit projections keep cipher keys, passkey private material and password history out of FFI
    // unless secrets are explicitly authorized and never in editor/overview projections.
    if let Some(login) = &view.login {
        add_field(
            &mut fields,
            "用户名",
            login.username.as_deref(),
            false,
            false,
        );
        if view.view_password {
            add_field(&mut fields, "密码", login.password.as_deref(), true, false);
        }
        for uri in login.uris.iter().flatten() {
            if let Some(raw_uri) = uri.uri.as_deref().filter(|value| !value.is_empty()) {
                fields.push(DisplayField {
                    label: "网站".to_owned(),
                    value: raw_uri.to_owned(),
                    sensitive: false,
                    launch_uri: launchable_uri(raw_uri),
                    custom: false,
                });
            }
        }
    }
    append_object(
        &mut fields,
        &view.card,
        &[
            ("cardholderName", "持卡人", false),
            ("brand", "卡组织", false),
            ("number", "卡号", true),
            ("expMonth", "到期月份", false),
            ("expYear", "到期年份", false),
            ("code", "安全码", true),
        ],
    );
    append_object(
        &mut fields,
        &view.identity,
        &[
            ("title", "称谓", false),
            ("firstName", "名", false),
            ("middleName", "中间名", false),
            ("lastName", "姓", false),
            ("username", "用户名", false),
            ("company", "公司", false),
            ("email", "邮箱", false),
            ("phone", "电话", false),
            ("address1", "地址 1", false),
            ("address2", "地址 2", false),
            ("address3", "地址 3", false),
            ("city", "城市", false),
            ("state", "省 / 州", false),
            ("postalCode", "邮编", false),
            ("country", "国家", false),
            ("ssn", "社会保障号码", true),
            ("passportNumber", "护照号码", true),
            ("licenseNumber", "驾照号码", true),
        ],
    );
    append_object(
        &mut fields,
        &view.ssh_key,
        &[
            ("publicKey", "公钥", false),
            ("privateKey", "私钥", true),
            ("fingerprint", "指纹", false),
        ],
    );
    append_object(
        &mut fields,
        &view.bank_account,
        &[
            ("bankName", "银行名称", false),
            ("nameOnAccount", "账户持有人", false),
            ("accountType", "账户类型", false),
            ("accountNumber", "账号", true),
            ("routingNumber", "路由号码", true),
            ("branchNumber", "分行号码", false),
            ("pin", "PIN", true),
            ("iban", "IBAN", true),
            ("swiftCode", "SWIFT", false),
            ("bankContactPhone", "银行联系电话", false),
        ],
    );
    append_object(
        &mut fields,
        &view.drivers_license,
        &[
            ("firstName", "名", false),
            ("middleName", "中间名", false),
            ("lastName", "姓", false),
            ("dateOfBirth", "出生日期", true),
            ("licenseNumber", "驾照号码", true),
            ("issuingCountry", "签发国家", false),
            ("issuingState", "签发省 / 州", false),
            ("issueDate", "签发日期", false),
            ("expirationDate", "到期日期", false),
            ("issuingAuthority", "签发机构", false),
            ("licenseClass", "准驾类型", false),
        ],
    );
    append_object(
        &mut fields,
        &view.passport,
        &[
            ("surname", "姓", false),
            ("givenName", "名", false),
            ("passportNumber", "护照号码", true),
            ("dateOfBirth", "出生日期", true),
            ("nationality", "国籍", false),
            ("issuingCountry", "签发国家", false),
            ("issueDate", "签发日期", false),
            ("expirationDate", "到期日期", false),
            ("sex", "性别", false),
            ("birthPlace", "出生地", false),
            ("passportType", "护照类型", false),
            ("nationalIdentificationNumber", "国民身份号码", true),
            ("issuingAuthority", "签发机构", false),
        ],
    );
    add_field(&mut fields, "备注", view.notes.as_deref(), false, false);
    for field in view.fields.iter().flatten() {
        let label = field.name.as_deref().unwrap_or("自定义字段");
        if field.r#type == FieldType::Linked {
            if let Some(resolved) = linked_fields::resolve(&view, field) {
                add_field(
                    &mut fields,
                    label,
                    Some(&resolved.value),
                    resolved.sensitive,
                    true,
                );
            }
        } else {
            add_field(
                &mut fields,
                label,
                field.value.as_deref(),
                field.r#type == FieldType::Hidden,
                true,
            );
        }
    }
    if !view.view_password || view.partial {
        fields.retain(|field| !field.sensitive);
    }
    let (attachment_files, attachment_failures) = attachments::summaries(&view);
    let (can_upload_attachments, can_delete_attachments) = attachments::permissions(&view);
    VaultDetail {
        name: view.name,
        item_type: view.r#type as u8,
        fields,
        revision_date: view.revision_date.to_rfc3339(),
        creation_date: view.creation_date.to_rfc3339(),
        password_revision_date,
        password_history,
        password_strength: None,
        restricted: view.partial,
        password_hidden: !view.view_password,
        attachments: attachment_files.len() + attachment_failures,
        attachment_files,
        attachment_failures,
        attachment_request_id: None,
        can_upload_attachments,
        can_delete_attachments,
        totp: None,
        totp_request_id: None,
        passkeys,
    }
}

fn add_field(
    fields: &mut Vec<DisplayField>,
    label: &str,
    value: Option<&str>,
    sensitive: bool,
    custom: bool,
) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        fields.push(DisplayField {
            label: label.to_owned(),
            value: value.to_owned(),
            sensitive,
            launch_uri: None,
            custom,
        });
    }
}

fn append_object<T: Serialize>(
    fields: &mut Vec<DisplayField>,
    object: &Option<T>,
    names: &[(&str, &str, bool)],
) {
    if let Some(object) = object
        .as_ref()
        .and_then(|value| serde_json::to_value(value).ok())
    {
        for (key, label, sensitive) in names {
            if let Some(Value::String(value)) = object.get(key) {
                add_field(fields, label, Some(value), *sensitive, false);
            }
        }
    }
}

#[cfg(test)]
#[path = "vault/folder_fixture_tests.rs"]
mod folder_fixture_tests;

#[cfg(test)]
#[path = "vault/large_fixture_tests.rs"]
mod large_fixture_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use bitwarden_api_api::{
        apis::ApiClient,
        models::{CipherDetailsResponseModel, ProfileResponseModel},
    };
    use bw_sdk_core::client::test_accounts::{
        test_bitwarden_com_account, test_bitwarden_com_account_v2,
    };
    use serde_json::json;

    pub(super) fn test_view() -> CipherView {
        serde_json::from_value(json!({
            "id": uuid::Uuid::new_v4(), "collectionIds": [], "name": "Synthetic login", "notes": "Synthetic note",
            "type": 1, "login": { "username": "fixture-user", "password": "synthetic-password-DO-NOT-USE",
                "uris": [{ "uri": "https://example.invalid" }] },
            "favorite": true, "reprompt": 0, "organizationUseTotp": false, "edit": true, "viewPassword": true,
            "creationDate": "2026-11-20T00:00:00Z", "revisionDate": "2026-11-20T00:00:00Z"
        })).unwrap()
    }

    pub(super) async fn response_for(client: &Client, view: CipherView) -> SyncResponseModel {
        let encrypted = client.vault().ciphers().encrypt(view).await.unwrap().cipher;
        let raw: CipherDetailsResponseModel =
            serde_json::from_value(serde_json::to_value(encrypted).unwrap()).unwrap();
        // Public synthetic SDK fixture; this is ciphertext, not a real account or secret.
        let encrypted_user_key = Some("2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=".to_owned());
        SyncResponseModel {
            profile: Some(Box::new(ProfileResponseModel {
                id: Some(
                    client
                        .internal
                        .get_user_id()
                        .unwrap()
                        .to_string()
                        .parse()
                        .unwrap(),
                ),
                key: encrypted_user_key,
                organizations: Some(vec![]),
                ..Default::default()
            })),
            ciphers: Some(vec![raw]),
            folders: Some(vec![]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn official_sync_api_decrypts_metadata_without_exposing_secrets() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let response = response_for(&client, test_view()).await;
        let mock = ApiClient::new_mocked(move |mock| {
            let response = response.clone();
            mock.sync_api
                .expect_get()
                .withf(|exclude| *exclude == Some(true))
                .times(1)
                .returning(move |_| Ok(response.clone()));
        });
        let client =
            Client::init_test_account_with_api_client(test_bitwarden_com_account(), mock).await;
        let cache = VaultCache::fetch(&client, &mut None).await.unwrap();
        let overview = cache.overview().unwrap();
        assert_eq!(overview.items.len(), 1);
        assert_eq!(overview.items[0].name, "Synthetic login");
        assert!(overview.items[0].favorite);
        assert_eq!(overview.failures, 0);
        let json = serde_json::to_string(&overview).unwrap();
        assert!(!json.contains("synthetic-password-DO-NOT-USE"));
        assert!(!json.contains("Synthetic note"));
        let detail = cache
            .detail(&client, &overview.items[0].id, "")
            .await
            .unwrap();
        assert!(detail
            .fields
            .iter()
            .any(|field| field.label == "密码" && field.sensitive));
        assert!(!serde_json::to_value(detail)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("key"));
    }

    #[tokio::test]
    async fn malformed_records_are_counted_and_do_not_discard_healthy_records() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut response = response_for(&client, test_view()).await;
        let mut broken = response.ciphers.as_ref().unwrap()[0].clone();
        broken.id = Some(uuid::Uuid::new_v4());
        broken.name = Some("not-an-encrypted-string".to_owned());
        response.ciphers.as_mut().unwrap().push(broken);
        let cache = VaultCache::from_response(&client, response, &mut None)
            .await
            .unwrap();
        assert_eq!(cache.overview().unwrap().items.len(), 1);
        assert_eq!(cache.overview().unwrap().failures, 1);
    }

    #[tokio::test]
    async fn incomplete_duplicate_and_cross_account_responses_are_rejected() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let response = response_for(&client, test_view()).await;
        let mut incomplete = response.clone();
        incomplete.ciphers = None;
        assert!(matches!(
            VaultCache::from_response(&client, incomplete, &mut None).await,
            Err(VaultError::InvalidResponse)
        ));
        let mut wrong_account = response.clone();
        wrong_account.profile.as_mut().unwrap().id = Some(uuid::Uuid::new_v4());
        assert!(matches!(
            VaultCache::from_response(&client, wrong_account, &mut None).await,
            Err(VaultError::InvalidResponse)
        ));
        let mut duplicate = response;
        let cipher = duplicate.ciphers.as_ref().unwrap()[0].clone();
        duplicate.ciphers.as_mut().unwrap().push(cipher);
        assert!(matches!(
            VaultCache::from_response(&client, duplicate, &mut None).await,
            Err(VaultError::InvalidResponse)
        ));
    }

    #[tokio::test]
    async fn reprompt_is_enforced_in_rust_and_checks_the_actual_user_key() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut view = test_view();
        view.reprompt = bitwarden_vault::CipherRepromptType::Password;
        let cache =
            VaultCache::from_response(&client, response_for(&client, view).await, &mut None)
                .await
                .unwrap();
        let id = &cache.overview().unwrap().items[0].id;
        assert!(matches!(
            cache.detail(&client, id, "").await,
            Err(VaultError::PasswordRequired)
        ));
        assert!(matches!(
            cache.detail(&client, id, "wrong-password").await,
            Err(VaultError::WrongPassword)
        ));
        assert!(cache.detail(&client, id, "asdfasdfasdf").await.is_ok());
    }

    #[test]
    fn detail_preserves_native_wire_shape_and_marks_colliding_custom_and_linked_fields() {
        let mut view = test_view();
        view.fields = Some(
            serde_json::from_value(json!([
                {"name":"用户名", "type":0, "value":"alternate"},
                {"name":"密码", "type":1, "value":"synthetic hidden"},
                {"name":"备注", "type":2, "value":"false"},
                {"name":"用户名", "type":3, "linkedId":100},
                {"name":"密码", "type":3, "linkedId":101}
            ]))
            .unwrap(),
        );
        let wire = serde_json::to_value(display_detail(view)).unwrap();
        assert_eq!(
            wire["fields"],
            json!([
                {"label":"用户名", "value":"fixture-user", "sensitive":false},
                {"label":"密码", "value":"synthetic-password-DO-NOT-USE", "sensitive":true},
                {"label":"网站", "value":"https://example.invalid", "sensitive":false,
                 "launchUri":"https://example.invalid/"},
                {"label":"备注", "value":"Synthetic note", "sensitive":false},
                {"label":"用户名", "value":"alternate", "sensitive":false, "custom":true},
                {"label":"密码", "value":"synthetic hidden", "sensitive":true, "custom":true},
                {"label":"备注", "value":"false", "sensitive":false, "custom":true},
                {"label":"用户名", "value":"fixture-user", "sensitive":false, "custom":true},
                {"label":"密码", "value":"synthetic-password-DO-NOT-USE", "sensitive":true, "custom":true}
            ])
        );
        let mut detail: crate::desktop::Detail = serde_json::from_value(wire).unwrap();
        assert!(detail.fields[..4].iter().all(|f| !f.custom));
        assert!(detail.fields[4..].iter().all(|f| f.custom));
        detail.fields.reverse();
        assert!(detail.login_password() == Some("synthetic-password-DO-NOT-USE"));
        detail.password_hidden = true;
        assert!(detail.login_password().is_none());
        detail.password_hidden = false;
        detail.restricted = true;
        assert!(detail.login_password().is_none());
        detail.restricted = false;
        detail.fields.retain(|f| f.custom);
        assert!(detail.login_password().is_none());
        assert!(detail.native_field("用户名").is_none());
    }

    #[test]
    fn detail_distinguishes_ssh_custom_fields_even_when_a_native_value_is_absent() {
        let mut view = mutations::new_view(5).unwrap();
        let ssh = view.ssh_key.as_mut().unwrap();
        ssh.public_key = "synthetic public".into();
        ssh.private_key = "synthetic private".into();
        view.fields = Some(
            serde_json::from_value(json!([
                {"name":"公钥", "type":0, "value":"synthetic public"},
                {"name":"私钥", "type":1, "value":"synthetic private"},
                {"name":"指纹", "type":0, "value":"custom only"}
            ]))
            .unwrap(),
        );
        let detail = display_detail(view);
        let projected: Vec<_> = detail
            .fields
            .iter()
            .map(|f| (f.label.as_str(), f.sensitive, f.custom))
            .collect();
        assert_eq!(
            projected,
            [
                ("公钥", false, false),
                ("私钥", true, false),
                ("公钥", false, true),
                ("私钥", true, true),
                ("指纹", false, true),
            ]
        );
    }

    #[test]
    fn organization_password_permissions_strip_hidden_fields_before_ffi() {
        let mut view = test_view();
        view.view_password = false;
        let detail = display_detail(view);
        assert!(detail.password_hidden);
        assert!(!detail.fields.iter().any(|field| field.sensitive));
        assert!(!serde_json::to_string(&detail)
            .unwrap()
            .contains("synthetic-password-DO-NOT-USE"));
    }

    #[tokio::test]
    async fn all_eight_sdk_item_types_project_their_actual_fields() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let examples = [
            (
                1,
                "login",
                json!({"username":"fixture-user","password":"fixture-secret"}),
                "密码",
            ),
            (2, "secureNote", json!({"type":0}), "备注"),
            (
                3,
                "card",
                json!({"number":"4111111111111111","code":"123"}),
                "卡号",
            ),
            (4, "identity", json!({"firstName":"Synthetic"}), "名"),
            (
                5,
                "sshKey",
                json!({"privateKey":"synthetic-private-key","publicKey":"synthetic-public-key","fingerprint":"fixture"}),
                "私钥",
            ),
            (
                6,
                "bankAccount",
                json!({"nameOnAccount":"Synthetic","accountNumber":"1234","swiftCode":"TEST"}),
                "账户持有人",
            ),
            (
                7,
                "driversLicense",
                json!({"licenseNumber":"SYNTHETIC"}),
                "驾照号码",
            ),
            (
                8,
                "passport",
                json!({"passportNumber":"SYNTHETIC","nationalIdentificationNumber":"TEST"}),
                "国民身份号码",
            ),
        ];
        for (kind, property, data, label) in examples {
            let mut value = serde_json::to_value(test_view()).unwrap();
            value["type"] = json!(kind);
            value["login"] = Value::Null;
            value[property] = data;
            let view: CipherView = serde_json::from_value(value).unwrap();
            let cache =
                VaultCache::from_response(&client, response_for(&client, view).await, &mut None)
                    .await
                    .unwrap();
            let item = &cache.overview().unwrap().items[0];
            assert_eq!(item.item_type, kind);
            let detail = cache.detail(&client, &item.id, "").await.unwrap();
            assert!(
                detail.fields.iter().any(|field| field.label == label),
                "missing field for type {kind}"
            );
        }
    }

    #[tokio::test]
    async fn organization_cipher_is_decrypted_with_the_synced_wrapped_organization_key() {
        use bw_sdk_core::key_management::SymmetricKeySlotId;

        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut view = test_view();
        view.organization_id = Some("1bc9ac1e-f5aa-45f2-94bf-b181009709b8".parse().unwrap());
        let mut response = response_for(&client, view).await;
        response.profile.as_mut().unwrap().organizations = Some(vec![serde_json::from_value(json!({
            "id":"1bc9ac1e-f5aa-45f2-94bf-b181009709b8",
            "key":"4.rY01mZFXHOsBAg5Fq4gyXuklWfm6mQASm42DJpx05a+e2mmp+P5W6r54WU2hlREX0uoTxyP91bKKwickSPdCQQ58J45LXHdr9t2uzOYyjVzpzebFcdMw1eElR9W2DW8wEk9+mvtWvKwu7yTebzND+46y1nRMoFydi5zPVLSlJEf81qZZ4Uh1UUMLwXz+NRWfixnGXgq2wRq1bH0n3mqDhayiG4LJKgGdDjWXC8W8MMXDYx24SIJrJu9KiNEMprJE+XVF9nQVNijNAjlWBqkDpsfaWTUfeVLRLctfAqW1blsmIv4RQ91PupYJZDNc8nO9ZTF3TEVM+2KHoxzDJrLs2Q=="
        })).unwrap()]);
        let mut cache = VaultCache::from_response(&client, response, &mut None)
            .await
            .unwrap();
        assert_eq!(cache.overview().unwrap().failures, 0);
        assert!(cache.overview().unwrap().items[0].organization_id.is_some());
        assert!(cache
            .detail(&client, &cache.overview().unwrap().items[0].id, "")
            .await
            .is_ok());
        cache.discard_overview();
        client
            .internal
            .get_key_store()
            .context_mut()
            .retain_symmetric_keys(|slot| !matches!(slot, SymmetricKeySlotId::Organization(_)));
        assert!(cache.overview().is_err());
        cache.restore_overview(&client).await.unwrap();
        let overview = cache.overview().unwrap();
        assert_eq!(overview.failures, 0);
        assert_eq!(overview.items[0].name, "Synthetic login");
    }

    #[tokio::test]
    #[ignore = "Writes only synthetic public SDK ciphertext for manual native UI smoke tests"]
    async fn write_synthetic_ui_fixture() {
        let output = std::env::var("BYTEWARDEN_FIXTURE_OUTPUT")
            .expect("set an explicit fixture output path");
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut icon_item = test_view();
        let login = icon_item.login.as_mut().unwrap();
        login.uris.as_mut().unwrap()[0].uri =
            Some("https://example.com/synthetic-icon-fixture".to_owned());
        login.totp = Some(
            "otpauth://totp/Simulation?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=5".to_owned(),
        );
        login.fido2_credentials = Some(
            serde_json::from_value(json!([{
                "credentialId": "SYNTHETIC-CREDENTIAL",
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": "SYNTHETIC-PASSKEY-PRIVATE",
                "rpId": "example.com",
                "userName": "fixture-user",
                "userHandle": "SYNTHETIC-SITE-HANDLE",
                "counter": "0",
                "discoverable": "true",
                "creationDate": "2026-11-19T00:00:00Z"
            }]))
            .unwrap(),
        );
        let mut response = response_for(&client, icon_item).await;
        let mut guarded = test_view();
        guarded.name = "Synthetic protected item".to_owned();
        guarded.reprompt = bitwarden_vault::CipherRepromptType::Password;
        let mut guarded_response = response_for(&client, guarded)
            .await
            .ciphers
            .unwrap()
            .remove(0);
        let attachment_id = "synthetic-attachment";
        let encrypted = client
            .vault()
            .attachments()
            .encrypt_buffer(
                Cipher::try_from(guarded_response.clone()).unwrap(),
                bitwarden_vault::AttachmentView {
                    id: Some(attachment_id.to_owned()),
                    url: None,
                    size: None,
                    size_name: None,
                    file_name: Some("synthetic-attachment.txt".to_owned()),
                    key: None,
                },
                b"Bitwarden synthetic attachment fixture\n",
            )
            .unwrap();
        guarded_response.attachments = Some(vec![serde_json::from_value(
            serde_json::to_value(&encrypted.attachment).unwrap(),
        )
        .unwrap()]);
        response.ciphers.as_mut().unwrap().push(guarded_response);
        if std::env::var("BYTEWARDEN_TEST_DEVELOPER_FIXTURE").as_deref() == Ok("1") {
            let mut note = mutations::new_view(2).unwrap();
            note.name = "Synthetic Developer".into();
            note.reprompt = bitwarden_vault::CipherRepromptType::Password;
            note.fields = Some(
                serde_json::from_value(json!([
                    {"name":"DB_HOST", "type":0, "value":"local.invalid"},
                    {"name":"DB_PASSWORD", "type":1, "value":"synthetic-field-only"},
                    {"name":"DB_PASSWORD_ALT", "type":1, "value":"synthetic-other"},
                    {"name":"到期日 (UTC)", "type":0, "value":"2001-01-01"}
                ]))
                .unwrap(),
            );

            let mut ssh = mutations::new_view(5).unwrap();
            ssh.name = "Synthetic SSH".into();
            // Same synthetic public bytes (1..=32) and digest as quick_developer::tests.
            let key = ssh.ssh_key.as_mut().unwrap();
            key.private_key = "synthetic-never-offer-private".into();
            key.public_key =
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
                    .into();
            key.fingerprint = "SHA256:mKqU+0K8OhKmA8bBQi9Rz0Q5l7/g160hIP+rJYSTNj4".into();

            for view in [note, ssh] {
                let mut cipher = client.vault().ciphers().encrypt(view).await.unwrap().cipher;
                // The API model uses keyFingerprint where the vault model uses fingerprint.
                let ssh_key = cipher.ssh_key.take().map(|key| Box::new(key.into()));
                let mut row: CipherDetailsResponseModel =
                    serde_json::from_value(serde_json::to_value(cipher).unwrap()).unwrap();
                row.id = Some(Uuid::new_v4());
                row.ssh_key = ssh_key;
                response.ciphers.as_mut().unwrap().push(row);
            }
        }
        use base64::{engine::general_purpose::STANDARD, Engine};
        let mut fixture = serde_json::to_value(response).unwrap();
        fixture["attachmentBlobs"] = json!({attachment_id: STANDARD.encode(encrypted.contents)});
        std::fs::write(output, serde_json::to_vec_pretty(&fixture).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn official_v2_blob_ciphertext_can_be_read_without_using_legacy_name_fields() {
        let client = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        let mut response = response_for(&client, test_view()).await;
        response.profile.as_mut().unwrap().key = None;
        assert!(response.ciphers.as_ref().unwrap()[0].data.is_some());
        assert!(response.ciphers.as_ref().unwrap()[0].name.is_none());
        let cache = VaultCache::from_response(&client, response, &mut None)
            .await
            .unwrap();
        assert_eq!(cache.overview().unwrap().items[0].name, "Synthetic login");
    }

    #[test]
    fn launchable_uri_accepts_only_http_and_https_uris() {
        for valid in [
            "https://example.com/login",
            "http://localhost:8080/auth",
            "example.com",
            "127.0.0.1:8080",
        ] {
            assert!(
                launchable_uri(valid).is_some(),
                "expected launchable URI for {valid}"
            );
        }
        for rejected in [
            "",
            "   ",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
            "androidapp://com.example.app",
            "mailto:user@example.com",
            "https://user pass@example.com",
            "localhostonly",
        ] {
            assert!(
                launchable_uri(rejected).is_none(),
                "unexpectedly accepted launch URI {rejected}"
            );
        }
    }

    #[tokio::test]
    async fn detail_projects_history_dates_and_strength_only_when_authorized() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut authorized_view = test_view();
        authorized_view
            .login
            .as_mut()
            .unwrap()
            .password_revision_date = Some("2026-11-19T12:34:56Z".parse().unwrap());
        authorized_view.password_history = Some(
            serde_json::from_value(json!([{
                "password": "older-synthetic-password",
                "lastUsedDate": "2026-11-18T00:00:00Z"
            }]))
            .unwrap(),
        );
        let authorized_id = authorized_view.id.unwrap().to_string();

        let mut hidden_view = test_view();
        hidden_view.view_password = false;
        hidden_view.login.as_mut().unwrap().password_revision_date =
            Some("2026-11-19T12:34:56Z".parse().unwrap());
        hidden_view.password_history = authorized_view.password_history.clone();
        let hidden_id = hidden_view.id.unwrap().to_string();

        let mut partial_view = test_view();
        partial_view.partial = true;
        partial_view.password_history = authorized_view.password_history.clone();
        let partial_projection = display_detail(partial_view);
        assert!(partial_projection.password_history.is_empty());
        assert!(partial_projection.password_revision_date.is_none());

        let mut response = response_for(&client, authorized_view).await;
        let hidden_cipher = client
            .vault()
            .ciphers()
            .encrypt(hidden_view)
            .await
            .unwrap()
            .cipher;
        let hidden_raw: CipherDetailsResponseModel =
            serde_json::from_value(serde_json::to_value(hidden_cipher).unwrap()).unwrap();
        response.ciphers.as_mut().unwrap().push(hidden_raw);

        let cache = VaultCache::from_response(&client, response, &mut None)
            .await
            .unwrap();
        let detail = cache.detail(&client, &authorized_id, "").await.unwrap();
        assert!(!detail.creation_date.is_empty());
        assert!(detail.password_revision_date.is_some());
        assert_eq!(detail.password_history.len(), 1);
        assert_eq!(
            detail.password_history[0].password,
            "older-synthetic-password"
        );
        assert!(detail.password_strength.is_some());
        assert!(detail.fields.iter().any(|field| {
            field.label == "网站" && field.launch_uri.as_deref() == Some("https://example.invalid/")
        }));

        let restricted = cache.detail(&client, &hidden_id, "").await.unwrap();
        assert!(restricted.password_history.is_empty());
        assert!(restricted.password_revision_date.is_none());
        assert!(restricted.password_strength.is_none());
    }

    #[tokio::test]
    async fn developer_expiry_is_local_and_does_not_change_login_score() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        for (days, protected, expected) in
            [(-1, false, 1), (30, false, 1), (31, false, 0), (1, true, 0)]
        {
            let mut note = mutations::new_view(2).unwrap();
            note.id = test_view().id;
            note.name = "Synthetic token".into();
            if protected {
                note.reprompt = bitwarden_vault::CipherRepromptType::Password;
            }
            note.fields=Some(serde_json::from_value(json!([
                {"type":1,"name":"API_KEY","value":"synthetic-do-not-return"},
                {"type":0,"name":"到期日 (UTC)","value":(Utc::now().date_naive()+chrono::Duration::days(days)).to_string()}
            ])).unwrap());
            let response = response_for(&client, note).await;
            let cache = VaultCache::from_response(&client, response, &mut None)
                .await
                .unwrap();
            let report = cache.audit_logins(&client, false, || false).await.unwrap();
            assert_eq!(
                (report.total_logins, report.scanned_logins, report.score),
                (0, 0, 100)
            );
            assert_eq!(report.findings.len(), expected);
            assert!(!serde_json::to_string(&report)
                .unwrap()
                .contains("synthetic-do-not-return"));
            if expected > 0 {
                assert!(report.findings[0].issues == [VaultHealthIssue::TokenExpiry(days)]);
            }
        }
    }

    #[tokio::test]
    async fn audit_logins_batches_chunks_deduplicates_strength_and_detects_risks() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;

        let mut weak_reused_a = test_view();
        weak_reused_a.name = "Alpha HTTP".into();
        weak_reused_a.revision_date = "2023-01-01T00:00:00Z".parse().unwrap();
        {
            let login = weak_reused_a.login.as_mut().unwrap();
            login.username = Some("alice@example.com".into());
            login.password = Some("password123".into());
            login.uris.as_mut().unwrap()[0].uri = Some("http://legacy.example.com/login".into());
        }

        let mut weak_reused_b = test_view();
        weak_reused_b.name = "Beta Reuse".into();
        {
            let login = weak_reused_b.login.as_mut().unwrap();
            login.username = Some("alice@example.com".into());
            login.password = Some("password123".into());
            login.totp = Some("JBSWY3DPEHPK3PXP".into());
        }

        let mut healthy = test_view();
        healthy.name = "Gamma Strong".into();
        {
            let login = healthy.login.as_mut().unwrap();
            login.username = Some("bob@example.com".into());
            login.password = Some("X9!vQ2#mK8$pL4&zR7*wT5^nB3".into());
            login.totp = Some("JBSWY3DPEHPK3PXP".into());
        }

        let mut reprompt_item = test_view();
        reprompt_item.name = "Protected".into();
        reprompt_item.reprompt = bitwarden_vault::CipherRepromptType::Password;

        let mut response = response_for(&client, weak_reused_a).await;
        for extra in [weak_reused_b, healthy, reprompt_item] {
            let enc = client
                .vault()
                .ciphers()
                .encrypt(extra)
                .await
                .unwrap()
                .cipher;
            let raw: CipherDetailsResponseModel =
                serde_json::from_value(serde_json::to_value(enc).unwrap()).unwrap();
            response.ciphers.as_mut().unwrap().push(raw);
        }

        let cache = VaultCache::from_response(&client, response, &mut None)
            .await
            .unwrap();

        let report = cache.audit_logins(&client, false, || false).await.unwrap();
        assert_eq!(report.total_logins, 4);
        assert_eq!(report.scanned_logins, 3);
        assert_eq!(report.skipped_reprompt, 1);
        assert_eq!(report.weak_count, 2);
        assert_eq!(report.reused_count, 2);
        assert_eq!(report.missing_2fa_count, 1);
        assert_eq!(report.http_count, 1);
        assert_eq!(report.stale_count, 1);
        assert_eq!(report.findings.len(), 2);

        let err = cache
            .audit_logins(&client, false, || true)
            .await
            .err()
            .expect("cancelled audit should return error");
        assert!(matches!(err, VaultError::Cancelled));
    }
}
