//! Cryptographic PIN protection for the Bitwarden user key.
//! Both session-only and persistent PIN enrollments wrap the user key inside a
//! `SecretProtectedKeyEnvelope` sealed with an Argon2-derived secret bound to the
//! account, server, and key wrapper material.
use std::{
    ffi::c_char,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::Mutex,
    time::{Duration, Instant},
};

use argon2::{password_hash::SaltString, Algorithm, Argon2, Params, PasswordHasher, Version};
use bitwarden_crypto::safe::{
    HighEntropySecret, HighEntropySecretSource, SecretProtectedKeyEnvelope,
    SecretProtectedKeyEnvelopeNamespace,
};
use bitwarden_sensitive_value::{Sensitive, SensitiveSlice};
use bw_sdk_core::key_management::SymmetricKeySlotId;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{
    auth_client, auth_request, complete_vault_unlock_raw, local_cache_identity, read_utf8,
    vault_error, vault_success, AuthSession, PersistedUnlockData, SESSION_LOCKED, SESSION_UNLOCKED,
};
use crate::local_cache;

const NAMESPACE: SecretProtectedKeyEnvelopeNamespace =
    SecretProtectedKeyEnvelopeNamespace::DesktopBiometricUnlock;
const DOMAIN: &[u8] = b"Bytewarden/PinVaultUnlock/v1\0";
pub(super) const MAX_ATTEMPTS: u8 = 5;
/// A new PIN needs at least this many characters. Enrollments made under the
/// earlier limit of four keep unlocking.
const MIN_PIN_CHARS: usize = 6;

/// Version of the enrollments this build writes. Version 1 recorded no KDF and
/// was always derived with `LEGACY_KDF`.
const ENROLLMENT_VERSION: u8 = 2;

/// Argon2id cost of new enrollments. 64 MiB bounds how many guesses fit into a
/// GPU at once; four passes took about 110 ms on a Ryzen 7 H 260, and several
/// times that is expected on a slow machine. A slower derivation would be felt
/// at every unlock.
const CURRENT_KDF: PinKdf = PinKdf {
    memory_kib: 64 * 1024,
    iterations: 4,
    parallelism: 1,
};
/// What `Argon2::default()` produced for every version 1 enrollment.
const LEGACY_KDF: PinKdf = PinKdf {
    memory_kib: Params::DEFAULT_M_COST,
    iterations: Params::DEFAULT_T_COST,
    parallelism: Params::DEFAULT_P_COST,
};

/// Pause before the next attempt after a wrong PIN: this long for each failure
/// so far. It only slows this process down; the attempt counter stored in the
/// enrollment is what survives a restart.
const BACKOFF_STEP: Duration = Duration::from_millis(500);
const BACKOFF_POLL: Duration = Duration::from_millis(50);

static BACKOFF: Mutex<Option<Backoff>> = Mutex::new(None);

struct Backoff {
    account: Uuid,
    not_before: Instant,
}

/// Argon2id parameters. A stored record decides them, so they are bounded
/// before use; otherwise a tampered record could ask for gigabytes or minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PinKdf {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl PinKdf {
    fn is_stored_safely(self) -> bool {
        (8 * 1024..=256 * 1024).contains(&self.memory_kib)
            && (1..=16).contains(&self.iterations)
            && self.parallelism == 1
    }

    fn argon2(self) -> Result<Argon2<'static>, &'static str> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| "internal")?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::ffi) struct PinEnrollment {
    version: u8,
    binding: [u8; 32],
    salt: [u8; 32],
    envelope: Vec<u8>,
    persistent: bool,
    failed_attempts: u8,
    /// Absent in version 1, which never stored its KDF.
    #[serde(default)]
    kdf: Option<PinKdf>,
}

impl PinEnrollment {
    /// The cost the envelope was derived with, or `None` for a record this
    /// build does not understand.
    fn kdf(&self) -> Option<PinKdf> {
        match (self.version, self.kdf) {
            (1, None) => Some(LEGACY_KDF),
            (ENROLLMENT_VERSION, Some(kdf)) if kdf.is_stored_safely() => Some(kdf),
            _ => None,
        }
    }
}

impl Drop for PinEnrollment {
    fn drop(&mut self) {
        self.binding.zeroize();
        self.salt.zeroize();
        self.envelope.zeroize();
    }
}

struct PinSecret(Zeroizing<[u8; 32]>);

impl HighEntropySecretSource for PinSecret {
    fn provide_high_entropy_bytes(&self) -> SensitiveSlice<'_> {
        Sensitive::from(self.0.as_slice())
    }
}

fn binding(session: &AuthSession) -> Result<[u8; 32], &'static str> {
    let unlock = session.unlock_data.as_ref().ok_or("unlockUnavailable")?;
    let encoded = serde_json::to_vec(&PersistedUnlockData::from(unlock)).map_err(|_| "internal")?;
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update(local_cache::account_digest(&local_cache_identity(session)));
    digest.update(session.account_id.as_bytes());
    digest.update(encoded);
    Ok(digest.finalize().into())
}

fn derive_secret(
    pin: &str,
    binding: &[u8; 32],
    salt: &[u8; 32],
    kdf: PinKdf,
) -> Result<HighEntropySecret, &'static str> {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(binding);
    hasher.update(salt);
    let raw_salt: [u8; 32] = hasher.finalize().into();
    let salt_string = SaltString::encode_b64(&raw_salt[..16]).map_err(|_| "internal")?;
    let hash = kdf
        .argon2()?
        .hash_password(pin.as_bytes(), &salt_string)
        .map_err(|_| "internal")?;
    let output = hash.hash.ok_or("internal")?;
    let bytes = output.as_bytes();
    if bytes.len() < 32 {
        return Err("internal");
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&bytes[..32]);
    Ok(HighEntropySecret::from(PinSecret(key)))
}

/// The enrollment of the active account, wherever `persistent` says it lives.
/// The attempt limit is not applied here.
fn load_unchecked(session: &AuthSession) -> Option<PinEnrollment> {
    let expected = binding(session).ok()?;
    let usable = |enrollment: &PinEnrollment, persistent: bool| {
        enrollment.kdf().is_some()
            && enrollment.persistent == persistent
            && enrollment.binding == expected
    };
    if let Some(enrollment) = session
        .pin_enrollment
        .as_ref()
        .filter(|enrollment| usable(enrollment, false))
    {
        return Some(enrollment.clone());
    }
    if !session.vault.has_cached_snapshot() {
        return None;
    }
    let encoded = local_cache::load_pin(&local_cache_identity(session))?;
    let enrollment: PinEnrollment = serde_json::from_slice(&encoded).ok()?;
    usable(&enrollment, true).then_some(enrollment)
}

fn load_valid(session: &AuthSession) -> Option<PinEnrollment> {
    load_unchecked(session).filter(|enrollment| enrollment.failed_attempts < MAX_ATTEMPTS)
}

/// Keeps `enrollment` where this session keeps its PIN: in memory for a
/// session-only PIN, in the protected file for a persistent one.
fn store(
    session: &mut AuthSession,
    identity: &str,
    enrollment: &PinEnrollment,
) -> Result<(), &'static str> {
    if !enrollment.persistent {
        session.pin_enrollment = Some(enrollment.clone());
        return Ok(());
    }
    let encoded = Zeroizing::new(serde_json::to_vec(enrollment).map_err(|_| "internal")?);
    if local_cache::save_pin(identity, &encoded) {
        session.pin_enrollment = None;
        Ok(())
    } else {
        Err("localStorage")
    }
}

fn revoke(session: &mut AuthSession) {
    session.pin_enrollment = None;
    let _ = local_cache::remove_pin(&local_cache_identity(session));
}

fn backoff_remaining(account: Uuid) -> Duration {
    let backoff = BACKOFF
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match *backoff {
        Some(ref state) if state.account == account => {
            state.not_before.saturating_duration_since(Instant::now())
        }
        _ => Duration::ZERO,
    }
}

fn arm_backoff(account: Uuid, failures: u8) {
    let mut backoff = BACKOFF
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *backoff = Some(Backoff {
        account,
        not_before: Instant::now() + BACKOFF_STEP * u32::from(failures.max(1)),
    });
}

fn forget_backoff(account: Uuid) {
    let mut backoff = BACKOFF
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if backoff
        .as_ref()
        .is_some_and(|state| state.account == account)
    {
        *backoff = None;
    }
}

/// Sleeps until the pause that follows a wrong PIN is over. A newer request
/// cancels the attempt instead of leaving the caller asleep.
fn wait_for_backoff(account: Uuid, request_id: u64) -> Result<(), &'static str> {
    while !backoff_remaining(account).is_zero() {
        std::thread::sleep(BACKOFF_POLL);
        if !auth_request::is_current(request_id) {
            return Err("cancelled");
        }
    }
    Ok(())
}

pub(in crate::ffi) fn status(session: &AuthSession) -> (bool, bool) {
    match load_valid(session) {
        Some(enrollment) => (true, enrollment.persistent),
        None => (false, false),
    }
}

pub(in crate::ffi) fn clear_session(session: &mut AuthSession) {
    session.pin_enrollment = None;
}

unsafe fn account_id(value: *const c_char) -> Result<Uuid, &'static str> {
    let id = unsafe { read_utf8(value) }.ok_or("validation")?;
    Uuid::parse_str(&id).map_err(|_| "validation")
}

fn run_boolean(work: impl FnOnce() -> Result<(), &'static str>) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| match work() {
        Ok(()) => vault_success(&true),
        Err(error) => vault_error(error),
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}

#[no_mangle]
pub unsafe extern "C" fn bw_pin_enable(
    account: *const c_char,
    password: *const c_char,
    pin: *const c_char,
    require_mp_on_restart: u8,
    request_id: u64,
) -> *mut c_char {
    run_boolean(|| {
        let id = unsafe { account_id(account) }?;
        let password = Zeroizing::new(
            unsafe { read_utf8(password) }
                .filter(|value| !value.is_empty())
                .ok_or("wrongPassword")?,
        );
        let pin = Zeroizing::new(unsafe { read_utf8(pin) }.ok_or("validation")?);
        if pin.chars().count() < MIN_PIN_CHARS || pin.len() > 256 {
            return Err("validation");
        }
        let persistent = require_mp_on_restart == 0;
        let (identity, expected_binding) = {
            let guard = auth_client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let session = guard
                .active
                .as_ref()
                .filter(|s| s.account_id == id && s.state == SESSION_UNLOCKED)
                .ok_or("unlockUnavailable")?;
            if !auth_request::is_current(request_id) {
                return Err("cancelled");
            }
            let keys = session.unlock_data.as_ref().ok_or("unlockUnavailable")?;
            if !session
                .client
                .internal
                .verify_desktop_user_key(&password, &keys.master_password)
            {
                return Err("wrongPassword");
            }
            let identity = local_cache_identity(session);
            if persistent
                && (!local_cache::is_configured()
                    || !local_cache::has_persisted_snapshot(&identity))
            {
                return Err("localStorage");
            }
            (identity, binding(session)?)
        };
        drop(password);

        let mut salt = [0_u8; 32];
        OsRng.try_fill_bytes(&mut salt).map_err(|_| "internal")?;
        let secret = derive_secret(&pin, &expected_binding, &salt, CURRENT_KDF)?;
        drop(pin);

        let mut guard = auth_client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = guard
            .active
            .as_mut()
            .filter(|s| s.account_id == id && s.state == SESSION_UNLOCKED)
            .ok_or("cancelled")?;
        if !auth_request::is_current(request_id) || binding(session)? != expected_binding {
            return Err("cancelled");
        }
        let envelope = SecretProtectedKeyEnvelope::seal(
            SymmetricKeySlotId::User,
            &secret,
            NAMESPACE,
            &session.client.internal.get_key_store().context(),
        )
        .map_err(|_| "internal")?;
        let enrollment = PinEnrollment {
            version: ENROLLMENT_VERSION,
            binding: expected_binding,
            salt,
            envelope: (&envelope).into(),
            persistent,
            failed_attempts: 0,
            kdf: Some(CURRENT_KDF),
        };
        if persistent {
            store(session, &identity, &enrollment)?;
        } else {
            if !local_cache::remove_pin(&identity) {
                return Err("localStorage");
            }
            session.pin_enrollment = Some(enrollment);
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bw_pin_disable(account: *const c_char) -> *mut c_char {
    run_boolean(|| {
        let id = unsafe { account_id(account) }?;
        let mut guard = auth_client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = guard
            .active
            .as_mut()
            .filter(|s| s.account_id == id)
            .ok_or("accountNotFound")?;
        revoke(session);
        forget_backoff(id);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bw_pin_unlock(
    account: *const c_char,
    pin: *const c_char,
    request_id: u64,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let id = match unsafe { account_id(account) } {
            Ok(id) => id,
            Err(error) => return vault_error(error),
        };
        let pin = Zeroizing::new(match unsafe { read_utf8(pin) } {
            Some(pin) if !pin.is_empty() => pin,
            _ => return vault_error("wrongPin"),
        });
        if let Err(error) = wait_for_backoff(id, request_id) {
            return vault_error(error);
        }

        let (identity, expected_binding, enrollment) = {
            let guard = auth_client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(session) = guard
                .active
                .as_ref()
                .filter(|s| s.account_id == id && s.state == SESSION_LOCKED)
            else {
                return vault_error("unlockUnavailable");
            };
            let Some(enrollment) = load_valid(session) else {
                return vault_error("pinNotEnabled");
            };
            let Ok(expected_binding) = binding(session) else {
                return vault_error("unlockUnavailable");
            };
            (local_cache_identity(session), expected_binding, enrollment)
        };
        let Some(kdf) = enrollment.kdf() else {
            return vault_error("pinNotEnabled");
        };

        // The attempt is counted before it is evaluated. Parallel calls then
        // cannot each spend the same remaining attempt, and a process that
        // dies mid-attempt does not hand one back.
        let reserved = enrollment.failed_attempts + 1;
        let mut counted = enrollment.clone();
        counted.failed_attempts = reserved;
        {
            let mut guard = auth_client()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(session) = guard
                .active
                .as_mut()
                .filter(|s| s.account_id == id && s.state == SESSION_LOCKED)
            else {
                return vault_error("unlockUnavailable");
            };
            if store(session, &identity, &counted).is_err() {
                // The limit cannot be enforced when its count cannot be saved.
                revoke(session);
                return vault_error("pinRevoked");
            }
        }

        let secret = match derive_secret(&pin, &expected_binding, &enrollment.salt, kdf) {
            Ok(secret) => secret,
            Err(error) => return vault_error(error),
        };

        let result = complete_vault_unlock_raw(request_id, |session, keys| {
            if session.account_id != id || binding(session).ok() != Some(expected_binding) {
                return Err("cancelled".to_owned());
            }
            let current = load_unchecked(session).ok_or_else(|| "pinNotEnabled".to_owned())?;
            if current.failed_attempts != reserved
                || current.salt != enrollment.salt
                || current.envelope != enrollment.envelope
            {
                return Err("cancelled".to_owned());
            }
            let envelope = SecretProtectedKeyEnvelope::try_from(&enrollment.envelope)
                .map_err(|_| "pinRevoked".to_owned())?;
            session
                .client
                .internal
                .initialize_user_crypto_from_desktop_envelope(
                    &envelope,
                    &secret,
                    keys.account.clone(),
                )
                .map_err(|_| "wrongPin".to_owned())
        });

        match result {
            Ok(()) => {
                // An enrollment written before the cost was recorded is wrapped
                // again. Its key is derived before the lock is taken.
                let fresh = (enrollment.version < ENROLLMENT_VERSION)
                    .then(|| {
                        let mut salt = [0_u8; 32];
                        OsRng.try_fill_bytes(&mut salt).ok()?;
                        let secret =
                            derive_secret(&pin, &expected_binding, &salt, CURRENT_KDF).ok()?;
                        Some((salt, secret))
                    })
                    .flatten();
                drop(pin);
                let mut guard = auth_client()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(session) = guard
                    .active
                    .as_mut()
                    .filter(|s| s.account_id == id && s.state == SESSION_UNLOCKED)
                {
                    if let Some(mut current) = load_unchecked(session).filter(|current| {
                        current.salt == enrollment.salt && current.envelope == enrollment.envelope
                    }) {
                        current.failed_attempts = 0;
                        if store(session, &identity, &current).is_ok() {
                            if let Some((salt, secret)) = fresh {
                                rewrap(
                                    session,
                                    &identity,
                                    expected_binding,
                                    current.persistent,
                                    salt,
                                    secret,
                                );
                            }
                        }
                    }
                }
                forget_backoff(id);
                vault_success(&true)
            }
            Err(code) if code == "wrongPin" => {
                drop(pin);
                let mut guard = auth_client()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if reserved >= MAX_ATTEMPTS {
                    if let Some(session) = guard.active.as_mut().filter(|s| s.account_id == id) {
                        revoke(session);
                    }
                    forget_backoff(id);
                    return vault_error("pinRevoked");
                }
                arm_backoff(id, reserved);
                vault_error("wrongPin")
            }
            Err(code) if code == "pinRevoked" => {
                drop(pin);
                let mut guard = auth_client()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(session) = guard.active.as_mut().filter(|s| s.account_id == id) {
                    revoke(session);
                }
                forget_backoff(id);
                vault_error("pinRevoked")
            }
            Err(code) => {
                // The guess was never evaluated, so the reserved attempt is
                // given back.
                drop(pin);
                let mut guard = auth_client()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(session) = guard.active.as_mut().filter(|s| s.account_id == id) {
                    if let Some(mut current) = load_unchecked(session).filter(|current| {
                        current.salt == enrollment.salt
                            && current.envelope == enrollment.envelope
                            && current.failed_attempts == reserved
                    }) {
                        current.failed_attempts = reserved - 1;
                        let _ = store(session, &identity, &current);
                    }
                }
                vault_error(&code)
            }
        }
    }))
    .unwrap_or_else(|_| vault_error("internal"))
}

/// Replaces a legacy envelope with one derived at the current cost. If the new
/// enrollment cannot be stored, the legacy one stays and the next successful
/// unlock tries again.
fn rewrap(
    session: &mut AuthSession,
    identity: &str,
    binding: [u8; 32],
    persistent: bool,
    salt: [u8; 32],
    secret: HighEntropySecret,
) {
    let Ok(envelope) = SecretProtectedKeyEnvelope::seal(
        SymmetricKeySlotId::User,
        &secret,
        NAMESPACE,
        &session.client.internal.get_key_store().context(),
    ) else {
        return;
    };
    let enrollment = PinEnrollment {
        version: ENROLLMENT_VERSION,
        binding,
        salt,
        envelope: (&envelope).into(),
        persistent,
        failed_attempts: 0,
        kdf: Some(CURRENT_KDF),
    };
    let _ = store(session, identity, &enrollment);
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::{CStr, CString},
        sync::{atomic::Ordering, Arc, MutexGuard},
        time::Instant,
    };

    use bitwarden_crypto::{Decryptable, PrimitiveEncryptable};
    use bw_sdk_core::{
        auth::login::PasswordLoginUnlockData,
        client::test_accounts::test_bitwarden_com_account,
        key_management::{
            account_cryptographic_state::WrappedAccountCryptographicState, MasterPasswordUnlockData,
        },
        Client,
    };

    use super::*;
    use crate::{
        ffi::{
            auth_server, bw_auth_session_state, bw_string_free, runtime, DeviceLoginMiddleware,
            PersistedUnlockData, SESSION_STATE,
        },
        vault::VaultCache,
    };

    unsafe fn take_ffi_json(ptr: *mut c_char) -> serde_json::Value {
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8")
            .to_owned();
        unsafe { bw_string_free(ptr) };
        serde_json::from_str(&text).expect("valid JSON")
    }

    /// The weakest cost an enrollment may record. Tests that are not about
    /// the cost itself use it, because the real one takes seconds in a debug
    /// build; `legacy_pin_enrollment_unlocks_and_is_rewrapped_at_the_current_cost`
    /// runs the real one.
    const TEST_KDF: PinKdf = PinKdf {
        memory_kib: 8 * 1024,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn pin_enrollment_serde_rejects_unknown_fields_and_roundtrips() {
        let enrollment = PinEnrollment {
            version: ENROLLMENT_VERSION,
            binding: [7_u8; 32],
            salt: [9_u8; 32],
            envelope: vec![1, 2, 3, 4],
            persistent: true,
            failed_attempts: 2,
            kdf: Some(CURRENT_KDF),
        };
        let encoded = serde_json::to_vec(&enrollment).unwrap();
        let decoded: PinEnrollment = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.version, ENROLLMENT_VERSION);
        assert_eq!(decoded.binding, [7_u8; 32]);
        assert_eq!(decoded.salt, [9_u8; 32]);
        assert_eq!(decoded.envelope, vec![1, 2, 3, 4]);
        assert!(decoded.persistent);
        assert_eq!(decoded.failed_attempts, 2);
        assert_eq!(decoded.kdf, Some(CURRENT_KDF));

        let mut extra = serde_json::to_value(&enrollment).unwrap();
        extra["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<PinEnrollment>(extra).is_err());
    }

    #[test]
    fn enrollment_kdf_follows_its_version_and_refuses_what_cannot_be_stored() {
        let record = |version: u8, kdf: Option<PinKdf>| {
            let mut json = serde_json::json!({
                "version": version,
                "binding": serde_json::to_value([0_u8; 32]).unwrap(),
                "salt": serde_json::to_value([0_u8; 32]).unwrap(),
                "envelope": [],
                "persistent": false,
                "failed_attempts": 0,
            });
            if let Some(kdf) = kdf {
                json["kdf"] = serde_json::to_value(kdf).unwrap();
            }
            serde_json::from_value::<PinEnrollment>(json).unwrap().kdf()
        };

        assert_eq!(record(1, None), Some(LEGACY_KDF));
        assert_eq!(
            record(1, Some(CURRENT_KDF)),
            None,
            "version 1 never stored a KDF"
        );
        assert_eq!(
            record(ENROLLMENT_VERSION, Some(CURRENT_KDF)),
            Some(CURRENT_KDF)
        );
        assert_eq!(
            record(ENROLLMENT_VERSION, None),
            None,
            "version 2 always stores one"
        );
        assert_eq!(record(ENROLLMENT_VERSION + 1, Some(CURRENT_KDF)), None);

        let oversized = |memory_kib, iterations, parallelism| {
            record(
                ENROLLMENT_VERSION,
                Some(PinKdf {
                    memory_kib,
                    iterations,
                    parallelism,
                }),
            )
        };
        assert_eq!(oversized(4 * 1024 * 1024, 4, 1), None, "4 GiB");
        assert_eq!(oversized(CURRENT_KDF.memory_kib, 1_000, 1), None);
        assert_eq!(
            oversized(CURRENT_KDF.memory_kib, CURRENT_KDF.iterations, 8),
            None
        );
        assert_eq!(oversized(CURRENT_KDF.memory_kib, 0, 1), None);
    }

    #[test]
    fn legacy_kdf_is_the_library_default_and_the_current_kdf_is_argon2id() {
        let salt = SaltString::encode_b64(&[3_u8; 16]).unwrap();
        let legacy = LEGACY_KDF
            .argon2()
            .unwrap()
            .hash_password(b"246810", &salt)
            .unwrap()
            .to_string();
        let library_default = Argon2::default()
            .hash_password(b"246810", &salt)
            .unwrap()
            .to_string();
        assert_eq!(legacy, library_default);

        let current = CURRENT_KDF
            .argon2()
            .unwrap()
            .hash_password(b"246810", &salt)
            .unwrap()
            .to_string();
        assert!(
            current.starts_with("$argon2id$v=19$m=65536,t=4,p=1$"),
            "{current}"
        );
        assert_ne!(current, legacy);
    }

    #[tokio::test]
    async fn derive_secret_and_envelope_bind_to_pin_binding_and_salt() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let store = client.internal.get_key_store();
        let binding = [0xAA_u8; 32];
        let salt = [0x55_u8; 32];
        let other_binding = [0xAB_u8; 32];
        let other_salt = [0x56_u8; 32];

        let secret = derive_secret("246810", &binding, &salt, TEST_KDF).unwrap();
        let (account_state, envelope_bytes, cipher) = {
            let mut ctx = store.context();
            let state = WrappedAccountCryptographicState::get_from_key_store(&ctx).unwrap();
            let cipher = "synthetic pin payload"
                .to_owned()
                .encrypt(&mut ctx, SymmetricKeySlotId::User)
                .unwrap();
            let envelope = SecretProtectedKeyEnvelope::seal(
                SymmetricKeySlotId::User,
                &secret,
                NAMESPACE,
                &ctx,
            )
            .unwrap();
            (state, Vec::from(&envelope), cipher)
        };
        store.clear();
        let envelope = SecretProtectedKeyEnvelope::try_from(&envelope_bytes).unwrap();

        for bad in [
            derive_secret("246811", &binding, &salt, TEST_KDF).unwrap(),
            derive_secret("246810", &other_binding, &salt, TEST_KDF).unwrap(),
            derive_secret("246810", &binding, &other_salt, TEST_KDF).unwrap(),
            // The same PIN, binding and salt at another cost is another key.
            derive_secret("246810", &binding, &salt, LEGACY_KDF).unwrap(),
        ] {
            assert!(client
                .internal
                .initialize_user_crypto_from_desktop_envelope(
                    &envelope,
                    &bad,
                    account_state.clone()
                )
                .is_err());
            assert!(!store.context().has_symmetric_key(SymmetricKeySlotId::User));
        }

        let same_secret = derive_secret("246810", &binding, &salt, TEST_KDF).unwrap();
        client
            .internal
            .initialize_user_crypto_from_desktop_envelope(&envelope, &same_secret, account_state)
            .unwrap();
        let decrypted: String = cipher
            .decrypt(&mut store.context(), SymmetricKeySlotId::User)
            .unwrap();
        assert_eq!(decrypted, "synthetic pin payload");
    }

    /// Owns the global auth state for one test and logs every account out
    /// when dropped. The session carries a session-only PIN unless a test
    /// says otherwise.
    struct Fixture {
        _lock: MutexGuard<'static, ()>,
        id: Uuid,
        id_c: CString,
        binding: [u8; 32],
    }

    impl Fixture {
        fn unlocked() -> Self {
            let lock = crate::ffi::AUTH_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::ffi::accounts::bw_auth_logout_all();

            let id = Uuid::new_v4();
            let runtime = runtime().expect("runtime");
            let client = runtime.block_on(Client::init_test_account(test_bitwarden_com_account()));
            let account_state = WrappedAccountCryptographicState::get_from_key_store(
                &client.internal.get_key_store().context(),
            )
            .unwrap();
            let email = "pin-test@example.invalid";
            // These tests never verify a master password, so the smallest
            // iteration count the SDK accepts stands in for the real cost.
            let master_password = MasterPasswordUnlockData::derive(
                "synthetic-pin-test-password",
                &bitwarden_crypto::Kdf::PBKDF2 {
                    iterations: 5_000.try_into().unwrap(),
                },
                email,
                SymmetricKeySlotId::User,
                &client.internal.get_key_store().context(),
            )
            .unwrap();
            let device_identifier = "11111111-1111-4111-8111-111111111111".to_owned();
            let middleware = Arc::new(DeviceLoginMiddleware::new(device_identifier.clone()));
            let session = AuthSession {
                account_id: id,
                session_epoch: 1,
                email: email.to_owned(),
                server_mode: 0,
                server_url: String::new(),
                state: SESSION_UNLOCKED,
                server: auth_server(0, "").unwrap(),
                device_identifier,
                client,
                device_login_middleware: middleware,
                unlock_data: Some(PasswordLoginUnlockData::from(PersistedUnlockData {
                    master_password,
                    account: account_state,
                })),
                vault: VaultCache::default(),
                open_detail: None,
                offline_only: false,
                send_write_uncertain: false,
                two_factor_challenge: None,
                pin_enrollment: None,
                restored_tokens: None,
            };
            let binding = binding(&session).unwrap();
            {
                let mut accounts = auth_client().lock().unwrap();
                accounts.active = Some(session);
                SESSION_STATE.store(SESSION_UNLOCKED, Ordering::Release);
            }
            Self {
                _lock: lock,
                id,
                id_c: CString::new(id.to_string()).unwrap(),
                binding,
            }
        }

        /// Locks the vault and reports whether user keys had to be dropped.
        fn lock(&self) -> bool {
            let mut accounts = auth_client().lock().unwrap();
            let active = accounts.active.as_mut().unwrap();
            let cleared = active.clear_vault_keys();
            active.state = SESSION_LOCKED;
            SESSION_STATE.store(SESSION_LOCKED, Ordering::Release);
            cleared
        }

        /// Wraps the user key with `pin` at `kdf`. Needs the unlocked keys.
        fn seal(&self, pin: &str, salt: &[u8; 32], kdf: PinKdf) -> Vec<u8> {
            let accounts = auth_client().lock().unwrap();
            let session = accounts.active.as_ref().unwrap();
            let secret = derive_secret(pin, &binding(session).unwrap(), salt, kdf).unwrap();
            let envelope = Vec::from(
                &SecretProtectedKeyEnvelope::seal(
                    SymmetricKeySlotId::User,
                    &secret,
                    NAMESPACE,
                    &session.client.internal.get_key_store().context(),
                )
                .unwrap(),
            );
            envelope
        }

        fn enroll_with(&self, version: u8, kdf: Option<PinKdf>, salt: [u8; 32], envelope: Vec<u8>) {
            let mut accounts = auth_client().lock().unwrap();
            accounts.active.as_mut().unwrap().pin_enrollment = Some(PinEnrollment {
                version,
                binding: self.binding,
                salt,
                envelope,
                persistent: false,
                failed_attempts: 0,
                kdf,
            });
        }

        /// Wraps the user key with `pin` at the test cost. Needs the unlocked
        /// keys; the result can be installed again after the vault is locked.
        fn sealed(&self, pin: &str) -> ([u8; 32], Vec<u8>) {
            let salt = [0x33_u8; 32];
            (salt, self.seal(pin, &salt, TEST_KDF))
        }

        fn install(&self, sealed: ([u8; 32], Vec<u8>)) {
            let (salt, envelope) = sealed;
            self.enroll_with(ENROLLMENT_VERSION, Some(TEST_KDF), salt, envelope);
        }

        fn enrollment(&self) -> Option<PinEnrollment> {
            let accounts = auth_client().lock().unwrap();
            load_unchecked(accounts.active.as_ref().unwrap())
        }

        fn status(&self) -> (bool, bool) {
            let accounts = auth_client().lock().unwrap();
            status(accounts.active.as_ref().unwrap())
        }

        fn unlock_as(&self, request_id: u64, pin: &str) -> serde_json::Value {
            let pin = CString::new(pin).unwrap();
            unsafe { take_ffi_json(bw_pin_unlock(self.id_c.as_ptr(), pin.as_ptr(), request_id)) }
        }

        fn unlock(&self, pin: &str) -> serde_json::Value {
            self.unlock_as(auth_request::begin(), pin)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            crate::ffi::accounts::bw_auth_logout_all();
            *BACKOFF.lock().unwrap() = None;
        }
    }

    #[test]
    fn pin_ffi_validation_and_lockout_revoke_after_five_wrong_attempts() {
        let fixture = Fixture::unlocked();
        let bad_id = CString::new("not-a-uuid").unwrap();
        let master = CString::new("wrong-master-password").unwrap();
        let short_pin = CString::new("12345").unwrap();
        let good_pin = CString::new("123456").unwrap();

        let req = auth_request::begin();
        let invalid_uuid = unsafe {
            take_ffi_json(bw_pin_enable(
                bad_id.as_ptr(),
                master.as_ptr(),
                good_pin.as_ptr(),
                1,
                req,
            ))
        };
        assert_eq!(invalid_uuid["error"], "validation");

        let req = auth_request::begin();
        let too_short = unsafe {
            take_ffi_json(bw_pin_enable(
                fixture.id_c.as_ptr(),
                master.as_ptr(),
                short_pin.as_ptr(),
                1,
                req,
            ))
        };
        assert_eq!(too_short["error"], "validation", "five characters");

        let sealed = fixture.sealed("123456");
        fixture.install(sealed.clone());
        assert_eq!(fixture.status(), (true, false));

        // Enrollment always proves the master password first.
        let req = auth_request::begin();
        let wrong_mp = unsafe {
            take_ffi_json(bw_pin_enable(
                fixture.id_c.as_ptr(),
                master.as_ptr(),
                good_pin.as_ptr(),
                1,
                req,
            ))
        };
        assert_eq!(wrong_mp["error"], "wrongPassword");
        assert!(fixture.lock());

        for attempt in 1..MAX_ATTEMPTS {
            let res = fixture.unlock("999999");
            assert_eq!(res["error"], "wrongPin", "attempt {attempt}");
            assert_eq!(fixture.status(), (true, false));
            assert_eq!(fixture.enrollment().unwrap().failed_attempts, attempt);
            assert!(backoff_remaining(fixture.id) > Duration::ZERO);
            // The wait itself is covered below; skip it here.
            *BACKOFF.lock().unwrap() = None;
        }

        let lockout = fixture.unlock("999999");
        assert_eq!(lockout["error"], "pinRevoked");
        assert_eq!(fixture.status(), (false, false));

        // The keys are cleared while locked, so the first envelope is reused.
        fixture.install(sealed);
        let unlocked = fixture.unlock("123456");
        assert_eq!(
            unlocked["ok"], true,
            "unexpected PIN unlock failure: {unlocked}"
        );
        assert_eq!(bw_auth_session_state(), SESSION_UNLOCKED);
        assert!(backoff_remaining(fixture.id).is_zero());
        assert_eq!(fixture.enrollment().unwrap().failed_attempts, 0);

        let disabled = unsafe { take_ffi_json(bw_pin_disable(fixture.id_c.as_ptr())) };
        assert_eq!(disabled["ok"], true);
        assert_eq!(fixture.status(), (false, false));
    }

    #[test]
    fn a_wrong_pin_delays_the_next_attempt_without_spending_another() {
        let fixture = Fixture::unlocked();
        fixture.install(fixture.sealed("123456"));
        assert!(fixture.lock());

        assert_eq!(fixture.unlock("999999")["error"], "wrongPin");
        let started = Instant::now();
        assert_eq!(fixture.unlock("999999")["error"], "wrongPin");
        assert!(
            started.elapsed() >= BACKOFF_STEP - BACKOFF_POLL,
            "the second attempt has to wait out the pause"
        );
        assert_eq!(fixture.enrollment().unwrap().failed_attempts, 2);
    }

    #[test]
    fn an_attempt_that_is_never_evaluated_does_not_count() {
        let fixture = Fixture::unlocked();
        fixture.install(fixture.sealed("123456"));
        assert!(fixture.lock());

        // Any newer request retires the one that is waiting.
        let retired = auth_request::begin();
        let _current = auth_request::begin();
        assert_eq!(fixture.unlock_as(retired, "123456")["error"], "cancelled");
        assert_eq!(fixture.enrollment().unwrap().failed_attempts, 0);
        assert_eq!(fixture.status(), (true, false));
        assert_eq!(bw_auth_session_state(), SESSION_LOCKED);
        assert_eq!(fixture.unlock("123456")["ok"], true);
    }

    #[test]
    fn legacy_pin_enrollment_unlocks_and_is_rewrapped_at_the_current_cost() {
        let fixture = Fixture::unlocked();
        let salt = [0x44_u8; 32];
        let legacy_envelope = fixture.seal("135790", &salt, LEGACY_KDF);
        fixture.enroll_with(1, None, salt, legacy_envelope.clone());
        assert!(fixture.lock());

        assert_eq!(fixture.unlock("135790")["ok"], true);
        let upgraded = fixture
            .enrollment()
            .expect("the enrollment survives unlocking");
        assert_eq!(upgraded.version, ENROLLMENT_VERSION);
        assert_eq!(upgraded.kdf, Some(CURRENT_KDF));
        assert_ne!(upgraded.salt, salt, "the salt is replaced with the key");
        assert_ne!(upgraded.envelope, legacy_envelope);
        assert_eq!(upgraded.failed_attempts, 0);

        // The rewrapped envelope opens with the same PIN, and a current
        // enrollment is not wrapped again.
        assert!(fixture.lock());
        assert_eq!(fixture.unlock("135790")["ok"], true);
        let again = fixture.enrollment().unwrap();
        assert_eq!(again.salt, upgraded.salt);
        assert_eq!(again.envelope, upgraded.envelope);
        assert_eq!(again.failed_attempts, 0);
    }

    #[test]
    fn a_legacy_pin_enrollment_still_counts_wrong_attempts() {
        let fixture = Fixture::unlocked();
        let salt = [0x55_u8; 32];
        fixture.enroll_with(1, None, salt, fixture.seal("135790", &salt, LEGACY_KDF));
        assert!(fixture.lock());

        assert_eq!(fixture.unlock("000000")["error"], "wrongPin");
        let legacy = fixture.enrollment().unwrap();
        assert_eq!(legacy.version, 1);
        assert_eq!(legacy.failed_attempts, 1);
    }
}
