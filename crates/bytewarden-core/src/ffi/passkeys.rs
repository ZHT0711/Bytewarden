use super::*;
use crate::passkey_provider;

fn is_vault_registration(
    server: &AuthServer,
    operation: &crate::vault::passkeys::PasskeyOperation,
) -> bool {
    if !operation.creating {
        return false;
    }
    let Ok(api) = Url::parse(&server.api_url) else {
        return false;
    };
    let Some(host) = api.host_str() else {
        return false;
    };
    let host = match (server.self_hosted, host) {
        (false, "api.bitwarden.com") => "vault.bitwarden.com",
        (false, "api.bitwarden.eu") => "vault.bitwarden.eu",
        _ => host,
    };
    let host = host.trim_end_matches('.');
    let rp = operation.rp_id.trim_end_matches('.').to_ascii_lowercase();
    host == rp
        || host
            .strip_suffix(&rp)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[no_mangle]
pub extern "C" fn bw_passkey_start() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| match passkey_provider::start() {
        Ok(()) => vault_success(&true),
        Err(e) => vault_error(&e.to_string()),
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}
#[no_mangle]
pub extern "C" fn bw_passkey_register() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| match passkey_provider::register() {
        Ok(()) => vault_success(&true),
        Err(e) => vault_error(&e.to_string()),
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}
#[no_mangle]
pub extern "C" fn bw_passkey_has_pending() -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        u8::from(passkey_provider::pending().is_some())
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn bw_passkey_pending() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(request) = passkey_provider::pending() else {
            return vault_success(&serde_json::json!({"id":""}));
        };
        let state = bw_auth_session_state();
        let mut choices = vec![];
        let mut needs_sync = false;
        if state != SESSION_SIGNED_OUT {
            let (client, vault) = {
                let Ok(guard) = auth_client().try_lock() else {
                    return vault_error("busy");
                };
                let Some(session) = guard.active.as_ref().filter(|session| session.state == state)
                else {
                    return vault_error("busy");
                };
                if is_vault_registration(&session.server, &request.operation) {
                    // Explain the refusal in the provider UI before returning the typed result to
                    // Windows; otherwise Windows only shows a generic credential-save error.
                    return vault_success(&serde_json::json!({"id": request.id, "creating": true,
                        "sessionState": state, "relyingParty": request.operation.rp_id, "blockedReason": "ownVault"}));
                }
                if state != SESSION_UNLOCKED {
                    return vault_success(&serde_json::json!({"id": request.id, "creating": request.operation.creating,
                        "sessionState": state, "relyingParty": request.operation.rp_id}));
                }
                (session.client.clone(), session.vault.clone())
            };
            let Some(runtime) = runtime() else {
                return vault_error("internal");
            };
            match runtime.block_on(vault.passkey_choices(&client, &request.operation)) {
                Ok(result) if result.is_empty() && !request.operation.creating => {
                    request.reject_before_approval(VaultError::NotFound);
                    return vault_success(&serde_json::json!({"id":""}));
                }
                Ok(result) => choices = result,
                Err(VaultError::NotSynced) => needs_sync = true,
                Err(e) => return vault_error(&e.to_string()),
            }
        }
        vault_success(
            &serde_json::json!({"id":request.id, "creating":request.operation.creating,
            "relyingParty":request.operation.rp_id, "userName":request.operation.user_name,
            "sessionState":state, "choices":choices, "needsSync":needs_sync}),
        )
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}

#[no_mangle]
pub extern "C" fn bw_passkey_state() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        vault_success(&passkey_provider::state())
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}

#[no_mangle]
pub extern "C" fn bw_passkey_sync_metadata() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if bw_auth_session_state() != SESSION_UNLOCKED || passkey_provider::state() != "enabled" {
            return vault_success(&false);
        }
        let (client, vault) = {
            let Ok(guard) = auth_client().try_lock() else {
                return vault_success(&false);
            };
            let Some(session) = guard
                .active
                .as_ref()
                .filter(|_| bw_auth_session_state() == SESSION_UNLOCKED)
            else {
                return vault_success(&false);
            };
            if session.vault.needs_reconciliation() || !session.vault.has_overview() {
                return vault_success(&false);
            }
            (session.client.clone(), session.vault.clone())
        };
        let Some(runtime) = runtime() else {
            return vault_error("internal");
        };
        let synced = runtime.block_on(passkey_provider::sync_metadata(&vault, &client));
        vault_success(&synced)
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Approval {
    id: String,
    item_id: String,
    revision: String,
    credential_index: usize,
}

#[no_mangle]
pub unsafe extern "C" fn bw_passkey_active(id: *const c_char) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(id) = (unsafe { read_utf8(id) }) else {
            return 0;
        };
        u8::from(passkey_provider::pending().is_some_and(|p| p.id == id))
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn bw_passkey_cancel(id: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(id) = unsafe { read_utf8(id) } {
            passkey_provider::cancel(&id);
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn bw_passkey_dismiss_refusal(id: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(id) = (unsafe { read_utf8(id) }) else {
            return;
        };
        let Some(request) = passkey_provider::pending().filter(|request| request.id == id) else {
            return;
        };
        let guard = auth_client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .active
            .as_ref()
            .is_some_and(|session| is_vault_registration(&session.server, &request.operation))
        {
            request.reject_before_approval(VaultError::NotFound);
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn bw_passkey_respond(
    json: *const c_char,
    password: *const c_char,
    window: usize,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(json) = (unsafe { read_utf8(json) }).filter(|s| s.len() <= 16384) else { return vault_error("validation"); };
        let Ok(approval) = serde_json::from_str::<Approval>(&json) else { return vault_error("validation"); };
        let Some(password) = (unsafe { read_utf8(password) }) else { return vault_error("validation"); };
        let password = Zeroizing::new(password);
        let Some(request) = passkey_provider::pending().filter(|p| p.id == approval.id) else { return vault_error("cancelled"); };
        if let Err(e) = request.begin() { return vault_error(&e.to_string()); }
        let result = (|| -> Result<Vec<u8>, VaultError> {
            {
                let guard = auth_client().lock().map_err(|_| VaultError::Internal)?;
                let session = guard.active.as_ref().filter(|session| session.state == SESSION_UNLOCKED).ok_or(VaultError::NotAuthenticated)?;
                if is_vault_registration(&session.server, &request.operation) { return Err(VaultError::NotFound); }
            }
            request.verify(window, request.operation.user_name.as_deref().unwrap_or(""))?;
            let _mutation_guard = if request.operation.creating {
                Some(
                    super::vault_mutation_lock()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            } else {
                None
            };
            let (client, mut vault, account_id, session_epoch, meta, has_cached_snapshot) = {
                let guard = auth_client().lock().map_err(|_| VaultError::Internal)?;
                let session = guard
                    .active
                    .as_ref()
                    .filter(|_| bw_auth_session_state() == SESSION_UNLOCKED)
                    .ok_or(VaultError::NotAuthenticated)?;
                if !request.is_current() {
                    return Err(VaultError::NotFound);
                }
                if is_vault_registration(&session.server, &request.operation) {
                    return Err(VaultError::NotFound);
                }
                session.vault.ensure_synced()?;
                (
                    session.client.clone(),
                    session.vault.clone(),
                    session.account_id,
                    session.session_epoch,
                    super::PersistedVaultMeta::from_session(session),
                    session.vault.has_cached_snapshot(),
                )
            };
            let runtime = runtime().ok_or(VaultError::Internal)?;
            vault.reset_write_attempt();
            let cache_write = request
                .operation
                .creating
                .then(|| super::CacheWrite::begin_identity(&meta.identity, has_cached_snapshot))
                .transpose()?;
            let result = catch_unwind(AssertUnwindSafe(|| runtime.block_on(async {
                tokio::select! {
                    result = vault.perform_passkey(&client, &request.operation, &approval.item_id,
                        &approval.revision, approval.credential_index, &password) => Some(result),
                    _ = async { while request.is_current() { tokio::time::sleep(std::time::Duration::from_millis(50)).await; } } => None,
                }
            })));
            let interrupted = !matches!(result, Ok(Some(_))) && vault.write_in_flight();
            if interrupted {
                vault.mark_write_uncertain();
            }
            if request.operation.creating {
                let committed = {
                    let mut guard = auth_client()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(session) = guard.active.as_mut().filter(|session| {
                        bw_auth_session_state() == SESSION_UNLOCKED
                            && session.account_id == account_id
                            && session.session_epoch == session_epoch
                    }) {
                        if interrupted || vault.needs_reconciliation() {
                            session.vault.mark_write_uncertain();
                        } else if matches!(result, Ok(Some(Ok(_)))) {
                            session.vault = vault.clone();
                        }
                        true
                    } else {
                        false
                    }
                };
                if committed {
                    if let Some(cache_write) = cache_write {
                        let journal_entry = if matches!(result, Ok(Some(Ok(_)))) {
                            vault
                                .find_cipher_encrypted(&approval.item_id)
                                .ok()
                                .flatten()
                                .map(|cipher| {
                                    crate::vault::CacheJournalEntry::UpsertCipher(Box::new(cipher))
                                })
                        } else {
                            None
                        };
                        if let Some(entry) = journal_entry {
                            cache_write.finish_with_journal(&meta, &vault, Some(&entry));
                        } else {
                            cache_write.finish_full(&meta, &vault, matches!(result, Ok(Some(Ok(_)))));
                        }
                    }
                } else {
                    return if interrupted {
                        Err(VaultError::WriteUncertain)
                    } else {
                        Err(VaultError::Cancelled)
                    };
                }
            }
            match result {
                Ok(Some(Ok(result))) => {
                    if request.operation.creating {
                        runtime.block_on(passkey_provider::sync_metadata(&vault, &client));
                    }
                    passkey_provider::encode_response(result)
                }
                Ok(Some(Err(error))) => Err(error),
                _ if interrupted => Err(VaultError::WriteUncertain),
                _ => Err(VaultError::Internal),
            }
        })();
        match result {
            Ok(bytes) => {
                if request.complete(Ok(bytes)) {
                    vault_success(&true)
                } else {
                    vault_error("cancelled")
                }
            }
            Err(e) => {
                let error = e.to_string();
                if request.complete(Err(error.clone())) {
                    vault_error(&error)
                } else {
                    vault_error("cancelled")
                }
            }
        }
    })).unwrap_or_else(|_| vault_error("internal"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::passkeys::PasskeyOperation;

    #[test]
    fn passkey_registration_cannot_store_the_current_vaults_key_in_itself() {
        let us = auth_server(0, "").unwrap();
        let eu = auth_server(1, "").unwrap();
        let hosted = auth_server(2, "https://vault.example.invalid:8443/bitwarden").unwrap();
        let mut op = PasskeyOperation {
            creating: true,
            rp_id: String::new(),
            user_name: None,
            user_display_name: None,
            user_handle: vec![],
            client_data_hash: vec![],
            credential_ids: vec![],
            algorithms: vec![],
        };
        for (server, rp, blocked) in [
            (&us, "vault.bitwarden.com", true),
            (&eu, "bitwarden.eu", true),
            (&hosted, "VAULT.example.invalid.", true),
            (&hosted, "example.invalid", true),
            (&hosted, "ample.invalid", false),
            (&hosted, "other.example.invalid", false),
        ] {
            op.rp_id = rp.to_owned();
            assert_eq!(is_vault_registration(server, &op), blocked, "{rp}");
        }
        op.creating = false;
        op.rp_id = "vault.bitwarden.com".to_owned();
        assert!(!is_vault_registration(&us, &op));
    }
}
