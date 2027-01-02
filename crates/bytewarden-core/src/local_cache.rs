//! Per-user OS protection for locally persisted, server-encrypted vault snapshots
//! (Windows DPAPI on Windows; Secret Service keyring + 0600 AES-256-GCM on Unix/Linux).
#[cfg(windows)]
use std::{ffi::c_void, os::windows::fs::OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
};

use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
#[cfg(windows)]
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{LocalFree, HLOCAL},
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    },
};
#[cfg(windows)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

const MAX_STATE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 512 * 1024;
const MAX_JOURNAL_ENTRIES: usize = 64;
const CACHE_DIRECTORY: &str = "vault-cache";
const ENTROPY_PREFIX: &[u8] = b"Bytewarden/WindowsVaultCache/v1/";
static STORAGE_ROOT: OnceLock<RwLock<Option<CacheRoot>>> = OnceLock::new();

struct CacheRoot {
    path: PathBuf,
    // A single process owns the cache and journal for the lifetime of the native core.
    _writer: File,
}

fn root() -> &'static RwLock<Option<CacheRoot>> {
    STORAGE_ROOT.get_or_init(|| RwLock::new(None))
}

fn acquire_writer(root: &Path) -> std::io::Result<File> {
    let directory = root.join(CACHE_DIRECTORY);
    fs::create_dir_all(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&directory, fs::Permissions::from_mode(0o700));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    // FILE_SHARE_READ | FILE_SHARE_WRITE, but no deletion of the lock file while open.
    #[cfg(windows)]
    opts.share_mode(0x3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(directory.join("writer.lock"))?;
    file.try_lock().map_err(std::io::Error::from)?;
    Ok(file)
}

pub(crate) fn set_root(path: &str) -> bool {
    if path.is_empty() || path.len() > 32_768 {
        return false;
    }
    let candidate = PathBuf::from(path);
    if !candidate.is_absolute() || !candidate.is_dir() {
        return false;
    }
    let Ok(candidate) = fs::canonicalize(candidate) else {
        return false;
    };
    let mut current = root()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match current.as_ref() {
        Some(existing) => existing.path == candidate,
        None => {
            let Ok(writer) = acquire_writer(&candidate) else {
                return false;
            };
            *current = Some(CacheRoot {
                path: candidate,
                _writer: writer,
            });
            true
        }
    }
}

fn configured_root() -> Option<PathBuf> {
    root()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(|root| root.path.clone())
}

pub(crate) fn is_configured() -> bool {
    configured_root().is_some()
}

pub(crate) fn account_digest(identity: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(ENTROPY_PREFIX);
    hash.update(identity.as_bytes());
    hash.finalize().into()
}

fn account_entropy(digest: &[u8; 32]) -> Vec<u8> {
    let mut value = Vec::with_capacity(ENTROPY_PREFIX.len() + digest.len());
    value.extend_from_slice(ENTROPY_PREFIX);
    value.extend_from_slice(digest);
    value
}

fn cache_path(root: &Path, digest: &[u8; 32]) -> PathBuf {
    let filename = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    root.join(CACHE_DIRECTORY).join(format!("{filename}.bin"))
}

#[cfg(windows)]
struct DpapiBuffer {
    pointer: *mut u8,
    length: u32,
}

#[cfg(windows)]
impl DpapiBuffer {
    fn bytes(&self) -> Result<&[u8], ()> {
        if self.pointer.is_null() || self.length == 0 || u64::from(self.length) > MAX_STATE_BYTES {
            return Err(());
        }
        Ok(unsafe { std::slice::from_raw_parts(self.pointer, self.length as usize) })
    }
}

#[cfg(windows)]
impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe {
                std::slice::from_raw_parts_mut(self.pointer, self.length as usize).zeroize();
                LocalFree(Some(HLOCAL(self.pointer.cast::<c_void>())));
            }
        }
    }
}

#[cfg(windows)]
fn dpapi(
    _directory: &Path,
    input_bytes: &[u8],
    entropy_bytes: &[u8],
    encrypt: bool,
) -> Result<Zeroizing<Vec<u8>>, ()> {
    if input_bytes.is_empty() || input_bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input_bytes.len()).map_err(|_| ())?,
        pbData: input_bytes.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy_bytes.len()).map_err(|_| ())?,
        pbData: entropy_bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let result = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    result.map_err(|_| ())?;
    let output = DpapiBuffer {
        pointer: output.pbData,
        length: output.cbData,
    };
    Ok(Zeroizing::new(output.bytes()?.to_vec()))
}

#[cfg(unix)]
mod unix_seal {
    use super::*;
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm, Nonce,
    };
    use rand::{rngs::OsRng, RngCore};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const LEGACY_UNIX_MAGIC: &[u8; 4] = b"BWU1";
    const UNIX_MAGIC: &[u8; 4] = b"BWU2";
    const FILE_KEY: u8 = 1;
    const KEYRING_KEY: u8 = 2;
    const KEY_FILE_NAME: &str = ".master.key";
    const SECRET_TOOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    const MAX_SECRET_TOOL_STDOUT_BYTES: u64 = 1024;

    struct MasterKey {
        source: u8,
        key: Zeroizing<[u8; 32]>,
    }

    fn run_command_with_timeout(
        mut command: std::process::Command,
        stdin_bytes: Option<&[u8]>,
        capture_stdout: bool,
        timeout: std::time::Duration,
    ) -> Option<(std::process::ExitStatus, Zeroizing<Vec<u8>>)> {
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        command
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(if capture_stdout {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null());

        let mut child = command.spawn().ok()?;
        let stdout_reader = if capture_stdout {
            let stdout = child.stdout.take()?;
            Some(std::thread::spawn(move || {
                let mut buf = Zeroizing::new(Vec::new());
                let _ = stdout
                    .take(MAX_SECRET_TOOL_STDOUT_BYTES)
                    .read_to_end(&mut buf);
                buf
            }))
        } else {
            None
        };

        if let Some(bytes) = stdin_bytes {
            let Some(mut stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(reader) = stdout_reader {
                    let _ = reader.join();
                }
                return None;
            };
            if stdin.write_all(bytes).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(reader) = stdout_reader {
                    let _ = reader.join();
                }
                return None;
            }
            drop(stdin);
        }

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(reader) = stdout_reader {
                            let _ = reader.join();
                        }
                        return None;
                    }
                    std::thread::sleep((deadline - now).min(Duration::from_millis(15)));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(reader) = stdout_reader {
                        let _ = reader.join();
                    }
                    return None;
                }
            }
        };

        let stdout = match stdout_reader {
            Some(reader) => reader.join().ok()?,
            None => Zeroizing::new(Vec::new()),
        };
        Some((status, stdout))
    }

    #[cfg(not(test))]
    fn try_secret_service_master_key(
        directory: &Path,
        create: bool,
    ) -> Option<Zeroizing<[u8; 32]>> {
        use std::process::Command;

        std::env::var_os("DBUS_SESSION_BUS_ADDRESS")?;
        let mut dir_hash = Sha256::new();
        dir_hash.update(b"Bytewarden/UnixSecretServiceScope/v1/");
        dir_hash.update(directory.as_os_str().as_encoded_bytes());
        let scope_hex: String = dir_hash
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let mut lookup_cmd = Command::new("secret-tool");
        lookup_cmd.args([
            "lookup",
            "service",
            "com.bytewarden.vault-cache",
            "scope",
            &scope_hex,
        ]);
        let (lookup_status, lookup_stdout) =
            run_command_with_timeout(lookup_cmd, None, true, SECRET_TOOL_TIMEOUT)?;

        if lookup_status.success() {
            let text = Zeroizing::new(String::from_utf8_lossy(&lookup_stdout).trim().to_owned());
            if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut key = Zeroizing::new([0u8; 32]);
                for (dst, pair) in key.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
                    *dst = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
                }
                return Some(key);
            }
        }

        // Missing/unavailable keyring on a read is not permission to replace a key.
        if !create {
            return None;
        }
        let mut fresh = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *fresh);
        let hex_secret =
            Zeroizing::new(fresh.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let mut store_cmd = Command::new("secret-tool");
        store_cmd.args([
            "store",
            "--label=Bytewarden Local Cache Key",
            "service",
            "com.bytewarden.vault-cache",
            "scope",
            &scope_hex,
        ]);
        let (status, _) = run_command_with_timeout(
            store_cmd,
            Some(hex_secret.as_bytes()),
            false,
            SECRET_TOOL_TIMEOUT,
        )?;
        status.success().then_some(fresh)
    }

    fn read_file_master_key(directory: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, ()> {
        use std::os::unix::fs::OpenOptionsExt;
        let own_uid = unsafe { libc::geteuid() };
        // Validate the opened descriptor, not a prior path stat (symlink/replace race).
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join(KEY_FILE_NAME))
        {
            Ok(mut file) => {
                let meta = file.metadata().map_err(|_| ())?;
                if !meta.is_file()
                    || meta.uid() != own_uid
                    || (meta.mode() & 0o077) != 0
                    || meta.len() != 32
                    || meta.nlink() != 1
                {
                    return Err(());
                }
                let mut raw = Zeroizing::new([0u8; 32]);
                file.read_exact(&mut *raw).map_err(|_| ())?;
                Ok(Some(raw))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
        }
    }

    fn load_or_create_master_key(
        directory: &Path,
        create: bool,
        keyring: &mut impl FnMut(bool) -> Option<Zeroizing<[u8; 32]>>,
    ) -> Result<MasterKey, ()> {
        // Preserve an existing file key when Secret Service later becomes available.
        if let Some(key) = read_file_master_key(directory)? {
            return Ok(MasterKey {
                source: FILE_KEY,
                key,
            });
        }
        // Neither a read nor an existing record may generate a replacement
        // master key or silently strand ciphertext during a keyring outage.
        let can_create = create && !has_protected_records(directory)?;
        if let Some(key) = keyring(can_create) {
            return Ok(MasterKey {
                source: KEYRING_KEY,
                key,
            });
        }
        if !can_create {
            return Err(());
        }
        fs::create_dir_all(directory).map_err(|_| ())?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).map_err(|_| ())?;
        let mut fresh = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *fresh);
        let mut tmp = NamedTempFile::new_in(directory).map_err(|_| ())?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600)).map_err(|_| ())?;
        tmp.write_all(&*fresh).map_err(|_| ())?;
        tmp.as_file().sync_all().map_err(|_| ())?;
        // Never overwrite another writer's newly established key.
        tmp.persist_noclobber(directory.join(KEY_FILE_NAME))
            .map_err(|_| ())?;
        File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| ())?;
        Ok(MasterKey {
            source: FILE_KEY,
            key: fresh,
        })
    }

    fn has_protected_records(directory: &Path) -> Result<bool, ()> {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(()),
        };
        for entry in entries {
            let entry = entry.map_err(|_| ())?;
            // Lock files and abandoned temporary writes do not establish a key.
            // All persisted protected record families use these extensions.
            if matches!(
                entry.path().extension().and_then(|ext| ext.to_str()),
                Some(
                    "bin"
                        | "journal"
                        | "pending"
                        | "revoked"
                        | "pin"
                        | "pin-revoked"
                        | "hello"
                        | "hello-revoked"
                        | "tokens"
                        | "tokens-revoked"
                        | "two-factor"
                        | "two-factor-revoked"
                        | "forwarders"
                        | "forwarders-revoked"
                )
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn derive_record_key(master: &[u8; 32], entropy_bytes: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(b"Bytewarden/UnixVaultCacheKey/v1/");
        hasher.update(master);
        hasher.update(entropy_bytes);
        Zeroizing::new(hasher.finalize().into())
    }

    pub(super) fn protect(
        directory: &Path,
        input_bytes: &[u8],
        entropy_bytes: &[u8],
        encrypt: bool,
    ) -> Result<Zeroizing<Vec<u8>>, ()> {
        #[cfg(not(test))]
        let keyring = |create| try_secret_service_master_key(directory, create);
        #[cfg(test)]
        let keyring = |_| None;
        protect_with_keyring(directory, input_bytes, entropy_bytes, encrypt, keyring)
    }

    fn protect_with_keyring(
        directory: &Path,
        input_bytes: &[u8],
        entropy_bytes: &[u8],
        encrypt: bool,
        mut keyring: impl FnMut(bool) -> Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Zeroizing<Vec<u8>>, ()> {
        if input_bytes.is_empty() || input_bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(());
        }
        if encrypt {
            let master = load_or_create_master_key(directory, true, &mut keyring)?;
            let derived = derive_record_key(&master.key, entropy_bytes);
            let cipher = Aes256Gcm::new_from_slice(&*derived).map_err(|_| ())?;
            let mut header = Vec::with_capacity(5);
            header.extend_from_slice(UNIX_MAGIC);
            header.push(master.source);
            // Bind the format and key source, even if both sources contain equal keys.
            let mut aad = header.clone();
            aad.extend_from_slice(entropy_bytes);
            let mut nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut nonce_bytes);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: input_bytes,
                        aad: &aad,
                    },
                )
                .map_err(|_| ())?;
            let mut out = Vec::with_capacity(5 + 12 + ct.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct);
            return Ok(Zeroizing::new(out));
        }
        if input_bytes.len() <= 4 + 12 + 16 {
            return Err(());
        }
        if &input_bytes[..4] == UNIX_MAGIC {
            if input_bytes.len() <= 5 + 12 + 16 {
                return Err(());
            }
            // BWU2 reads use exactly the authenticated source; no creation, fallback
            // or opportunistic migration. A file may coexist with a keyring record.
            let master = match input_bytes[4] {
                FILE_KEY => read_file_master_key(directory)?.ok_or(())?,
                KEYRING_KEY => keyring(false).ok_or(())?,
                _ => return Err(()),
            };
            let derived = derive_record_key(&master, entropy_bytes);
            let mut aad = input_bytes[..5].to_vec();
            aad.extend_from_slice(entropy_bytes);
            let pt = Aes256Gcm::new_from_slice(&*derived)
                .map_err(|_| ())?
                .decrypt(
                    Nonce::from_slice(&input_bytes[5..17]),
                    Payload {
                        msg: &input_bytes[17..],
                        aad: &aad,
                    },
                )
                .map_err(|_| ())?;
            return Ok(Zeroizing::new(pt));
        }
        if &input_bytes[..4] != LEGACY_UNIX_MAGIC {
            return Err(());
        }
        // Compatibility reads only. Old BWU1 writers could switch to a keyring
        // after creating a file key; try existing keys, never create or rewrite.
        let master = load_or_create_master_key(directory, false, &mut keyring)?;
        let derived = derive_record_key(&master.key, entropy_bytes);
        let cipher = Aes256Gcm::new_from_slice(&*derived).map_err(|_| ())?;
        let nonce = Nonce::from_slice(&input_bytes[4..16]);
        let pt = match cipher.decrypt(
            nonce,
            Payload {
                msg: &input_bytes[16..],
                aad: entropy_bytes,
            },
        ) {
            Ok(pt) => pt,
            Err(_) if master.source == FILE_KEY => {
                let alternate = keyring(false).ok_or(())?;
                let key = derive_record_key(&alternate, entropy_bytes);
                Aes256Gcm::new_from_slice(&*key)
                    .map_err(|_| ())?
                    .decrypt(
                        nonce,
                        Payload {
                            msg: &input_bytes[16..],
                            aad: entropy_bytes,
                        },
                    )
                    .map_err(|_| ())?
            }
            Err(_) => return Err(()),
        };
        Ok(Zeroizing::new(pt))
    }

    #[cfg(test)]
    mod security_tests {
        include!("unix_cache_security_tests.rs");
    }
}

#[cfg(unix)]
use unix_seal::protect as dpapi;

fn pending_path(root: &Path, digest: &[u8; 32]) -> PathBuf {
    cache_path(root, digest).with_extension("pending")
}

fn journal_path(root: &Path, digest: &[u8; 32]) -> PathBuf {
    cache_path(root, digest).with_extension("journal")
}

fn journal_entropy(digest: &[u8; 32]) -> Vec<u8> {
    let mut value = account_entropy(digest);
    value.extend_from_slice(b"/journal/v1");
    value
}

fn save_protected_at(path: &Path, digest: &[u8; 32], plaintext: &[u8]) -> Result<(), ()> {
    let directory = path.parent().ok_or(())?;
    fs::create_dir_all(directory).map_err(|_| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o700));
    }
    let encrypted = dpapi(directory, plaintext, &account_entropy(digest), true)?;
    let mut temporary = NamedTempFile::new_in(directory).map_err(|_| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o600)).map_err(|_| ())?;
    }
    temporary.write_all(&encrypted).map_err(|_| ())?;
    temporary.as_file().sync_all().map_err(|_| ())?;
    temporary.persist(path).map_err(|_| ())?;
    if let Ok(directory) = File::open(directory) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn save_at(root: &Path, identity: &str, plaintext: &[u8]) -> Result<(), ()> {
    let digest = account_digest(identity);
    save_protected_at(&cache_path(root, &digest), &digest, plaintext)?;
    let _ = remove_if_present(&journal_path(root, &digest));
    remove_if_present(&revoked_path(root, &digest)).map_err(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalAppendOutcome {
    Appended,
    NeedsCompaction,
}

fn append_journal_at(
    root: &Path,
    digest: &[u8; 32],
    plaintext: &[u8],
) -> Result<JournalAppendOutcome, ()> {
    let path = journal_path(root, digest);
    let directory = path.parent().ok_or(())?;
    fs::create_dir_all(directory).map_err(|_| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o700));
    }
    let encrypted = dpapi(directory, plaintext, &journal_entropy(digest), true)?;
    let payload_len = u32::try_from(encrypted.len()).map_err(|_| ())?;
    let mut frame = Vec::with_capacity(4 + encrypted.len());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&encrypted);

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(&path).map_err(|_| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(&frame).map_err(|_| ())?;
    file.sync_data().map_err(|_| ())?;
    let size = file.metadata().map_err(|_| ())?.len();
    if size >= MAX_JOURNAL_BYTES {
        return Ok(JournalAppendOutcome::NeedsCompaction);
    }
    // Count entries only if size is large enough that MAX_JOURNAL_ENTRIES might be reached.
    if size >= (MAX_JOURNAL_ENTRIES as u64) * 32 {
        if let Ok(loaded) = load_journal_at(root, digest) {
            if loaded.entries.len() >= MAX_JOURNAL_ENTRIES || loaded.truncated {
                return Ok(JournalAppendOutcome::NeedsCompaction);
            }
        }
    }
    Ok(JournalAppendOutcome::Appended)
}

pub(crate) struct LoadedJournal {
    pub(crate) entries: Vec<Zeroizing<Vec<u8>>>,
    pub(crate) truncated: bool,
}

fn load_journal_at(root: &Path, digest: &[u8; 32]) -> Result<LoadedJournal, ()> {
    let path = journal_path(root, digest);
    let marker = revoked_path(root, digest);
    match fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            return Ok(LoadedJournal {
                entries: Vec::new(),
                truncated: false,
            })
        }
    }
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadedJournal {
                entries: Vec::new(),
                truncated: false,
            })
        }
        Err(_) => return Err(()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_STATE_BYTES
    {
        return Ok(LoadedJournal {
            entries: Vec::new(),
            truncated: true,
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&path).map_err(|_| ())?;
    let mut raw = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() as u64 > MAX_STATE_BYTES {
        return Ok(LoadedJournal {
            entries: Vec::new(),
            truncated: true,
        });
    }
    let directory = path.parent().ok_or(())?;
    let entropy = journal_entropy(digest);
    let mut entries = Vec::new();
    let mut cursor = 0usize;
    let mut truncated = false;
    while cursor < raw.len() {
        if raw.len() - cursor < 4 {
            truncated = true;
            break;
        }
        let len = u32::from_le_bytes([
            raw[cursor],
            raw[cursor + 1],
            raw[cursor + 2],
            raw[cursor + 3],
        ]) as usize;
        cursor += 4;
        if len == 0 || len > raw.len() - cursor {
            truncated = true;
            break;
        }
        let payload = &raw[cursor..cursor + len];
        cursor += len;
        match dpapi(directory, payload, &entropy, false) {
            Ok(plaintext) => entries.push(plaintext),
            Err(()) => {
                truncated = true;
                break;
            }
        }
    }
    Ok(LoadedJournal { entries, truncated })
}

pub(crate) fn append_journal(identity: &str, plaintext: &[u8]) -> Option<JournalAppendOutcome> {
    let root = configured_root()?;
    append_journal_at(&root, &account_digest(identity), plaintext).ok()
}

pub(crate) fn load_journal(identity: &str) -> LoadedJournal {
    configured_root()
        .and_then(|root| load_journal_at(&root, &account_digest(identity)).ok())
        .unwrap_or(LoadedJournal {
            entries: Vec::new(),
            truncated: false,
        })
}

pub(crate) fn load_journal_digest(digest: &[u8; 32]) -> LoadedJournal {
    configured_root()
        .and_then(|root| load_journal_at(&root, digest).ok())
        .unwrap_or(LoadedJournal {
            entries: Vec::new(),
            truncated: false,
        })
}

pub(crate) fn has_journal(identity: &str) -> bool {
    configured_root().is_some_and(|root| {
        fs::symlink_metadata(journal_path(&root, &account_digest(identity))).is_ok()
    })
}

const PENDING_WRITE_MARKER: &[u8] = b"Bytewarden/pending-vault-write/v1";

fn mark_pending_at(root: &Path, digest: &[u8; 32]) -> Result<(), ()> {
    save_protected_at(&pending_path(root, digest), digest, PENDING_WRITE_MARKER)
}

fn has_pending_at(root: &Path, digest: &[u8; 32]) -> bool {
    match fs::symlink_metadata(pending_path(root, digest)) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn clear_pending_at(root: &Path, digest: &[u8; 32]) {
    let _ = remove_if_present(&pending_path(root, digest));
}

fn revoked_path(root: &Path, digest: &[u8; 32]) -> PathBuf {
    cache_path(root, digest).with_extension("revoked")
}

fn revoke_at(root: &Path, digest: &[u8; 32]) -> bool {
    let _ = remove_if_present(&journal_path(root, digest));
    if remove_if_present(&cache_path(root, digest)).is_ok() {
        let _ = remove_if_present(&revoked_path(root, digest));
        clear_pending_at(root, digest);
        return true;
    }
    // On Windows an open handle may deny deletion. Leave a separate revocation marker
    // before reporting success, so startup cannot recover that snapshot.
    let marker = revoked_path(root, digest);
    fs::symlink_metadata(&marker).is_ok()
        || save_protected_at(&marker, digest, b"Bytewarden/revoked-vault/v1").is_ok()
}

pub(crate) fn mark_pending(identity: &str) -> bool {
    let Some(root) = configured_root() else {
        return false;
    };
    mark_pending_at(&root, &account_digest(identity)).is_ok()
}

pub(crate) fn has_pending(identity: &str) -> bool {
    configured_root().is_some_and(|root| has_pending_at(&root, &account_digest(identity)))
}

pub(crate) fn has_pending_digest(digest: &[u8; 32]) -> bool {
    configured_root().is_some_and(|root| has_pending_at(&root, digest))
}

pub(crate) fn clear_pending(identity: &str) {
    if let Some(root) = configured_root() {
        clear_pending_at(&root, &account_digest(identity));
    }
}

fn load_at(root: &Path, identity: &str) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    let digest = account_digest(identity);
    load_protected_at(&cache_path(root, &digest), &digest)
}

fn load_protected_at(path: &Path, digest: &[u8; 32]) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    load_protected_bounded(
        path,
        digest,
        &path.with_extension("revoked"),
        MAX_STATE_BYTES,
    )
}

fn load_protected_bounded(
    path: &Path,
    digest: &[u8; 32],
    marker: &Path,
    limit: u64,
) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    // Fail closed if the marker exists or its status cannot be checked.
    match fs::symlink_metadata(marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Ok(None),
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > limit {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| ())?;
    let opened = file.metadata().map_err(|_| ())?;
    if !opened.is_file() || opened.len() > limit {
        return Ok(None);
    }
    let mut encrypted = Vec::with_capacity(opened.len() as usize);
    file.take(limit + 1)
        .read_to_end(&mut encrypted)
        .map_err(|_| ())?;
    if encrypted.len() as u64 > limit {
        return Ok(None);
    }
    let directory = path.parent().ok_or(())?;
    match dpapi(directory, &encrypted, &account_entropy(digest), false) {
        Ok(plaintext) => Ok(Some(plaintext)),
        // A keyring/DPAPI outage is indistinguishable from corrupt ciphertext here.
        // Never delete potentially recoverable data merely because decryption failed.
        Err(()) => Ok(None),
    }
}

pub(crate) fn save(identity: &str, plaintext: &[u8]) -> bool {
    configured_root().is_some_and(|root| save_at(&root, identity, plaintext).is_ok())
}

pub(crate) fn load(identity: &str) -> Option<Zeroizing<Vec<u8>>> {
    let root = configured_root()?;
    load_at(&root, identity).ok().flatten()
}

pub(crate) fn entries() -> impl Iterator<Item = ([u8; 32], Zeroizing<Vec<u8>>)> {
    configured_root()
        .and_then(|root| fs::read_dir(root.join(CACHE_DIRECTORY)).ok())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("bin") {
                return None;
            }
            let stem = path.file_stem()?.to_str()?.as_bytes();
            if stem.len() != 64 || !stem.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let mut digest = [0_u8; 32];
            let (pairs, _) = stem.as_chunks::<2>();
            for (byte, pair) in digest.iter_mut().zip(pairs) {
                *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            }
            Some((digest, load_protected_at(&path, &digest).ok()??))
        })
}

pub(crate) fn remove(identity: &str) -> bool {
    configured_root().is_none_or(|root| {
        let snapshot_revoked = revoke_at(&root, &account_digest(identity));
        let hello_revoked = remove_hello_at(&root, identity);
        let pin_revoked = remove_pin_at(&root, identity);
        let tokens_revoked = remove_session_tokens_at(&root, identity);
        let forwarders_revoked = remove_forwarder_credentials_at(&root, identity);
        hello_revoked && pin_revoked && tokens_revoked && forwarders_revoked && snapshot_revoked
    })
}

fn forwarder_credentials_paths(root: &Path, identity: &str) -> (PathBuf, PathBuf, [u8; 32]) {
    let digest = account_digest(&format!("ForwarderCredentials/v1\n{identity}"));
    let path = cache_path(root, &digest);
    (
        path.with_extension("forwarders"),
        path.with_extension("forwarders-revoked"),
        digest,
    )
}

pub(crate) fn load_forwarder_credentials(identity: &str) -> Option<Zeroizing<Vec<u8>>> {
    let root = configured_root()?;
    let (path, marker, digest) = forwarder_credentials_paths(&root, identity);
    load_protected_bounded(&path, &digest, &marker, 64 * 1024)
        .ok()
        .flatten()
}

pub(crate) fn save_forwarder_credentials(identity: &str, record: &[u8]) -> bool {
    configured_root().is_some_and(|root| {
        let (path, marker, digest) = forwarder_credentials_paths(&root, identity);
        save_protected_at(&path, &digest, record).is_ok() && remove_if_present(&marker).is_ok()
    })
}

fn remove_forwarder_credentials_at(root: &Path, identity: &str) -> bool {
    let (path, marker, digest) = forwarder_credentials_paths(root, identity);
    if remove_if_present(&path).is_ok() {
        let _ = remove_if_present(&marker);
        return true;
    }
    fs::symlink_metadata(&marker).is_ok()
        || save_protected_at(
            &marker,
            &digest,
            b"Bytewarden/revoked-forwarder-credentials/v1",
        )
        .is_ok()
}

pub(crate) fn remove_forwarder_credentials(identity: &str) -> bool {
    configured_root().is_none_or(|root| remove_forwarder_credentials_at(&root, identity))
}

fn session_token_paths(root: &Path, identity: &str) -> (PathBuf, PathBuf, [u8; 32]) {
    let digest = account_digest(&format!("SessionTokens/v1\n{identity}"));
    let path = cache_path(root, &digest);
    (
        path.with_extension("tokens"),
        path.with_extension("tokens-revoked"),
        digest,
    )
}

pub(crate) fn load_session_tokens(identity: &str) -> Option<Zeroizing<Vec<u8>>> {
    let root = configured_root()?;
    let (path, marker, digest) = session_token_paths(&root, identity);
    load_protected_bounded(&path, &digest, &marker, 64 * 1024)
        .ok()
        .flatten()
}

pub(crate) fn save_session_tokens(identity: &str, record: &[u8]) -> bool {
    configured_root().is_some_and(|root| {
        let (path, marker, digest) = session_token_paths(&root, identity);
        save_protected_at(&path, &digest, record).is_ok() && remove_if_present(&marker).is_ok()
    })
}

fn remove_session_tokens_at(root: &Path, identity: &str) -> bool {
    let (path, marker, digest) = session_token_paths(root, identity);
    if remove_if_present(&path).is_ok() {
        let _ = remove_if_present(&marker);
        return true;
    }
    fs::symlink_metadata(&marker).is_ok()
        || save_protected_at(&marker, &digest, b"Bytewarden/revoked-session-tokens/v1").is_ok()
}

pub(crate) fn remove_session_tokens(identity: &str) -> bool {
    configured_root().is_none_or(|root| remove_session_tokens_at(&root, identity))
}

fn two_factor_paths(root: &Path, identity: &str) -> (PathBuf, PathBuf, [u8; 32]) {
    let digest = account_digest(&format!("RememberedTwoFactor/v1\n{identity}"));
    let path = cache_path(root, &digest);
    (
        path.with_extension("two-factor"),
        path.with_extension("two-factor-revoked"),
        digest,
    )
}

// Independent of the vault snapshot: logout removes keys/Hello, not the user's
// explicit remembered-2FA choice. These records are not restored as accounts.
pub(crate) fn load_two_factor(identity: &str) -> Option<Zeroizing<Vec<u8>>> {
    let root = configured_root()?;
    let (path, marker, digest) = two_factor_paths(&root, identity);
    load_protected_bounded(&path, &digest, &marker, 16 * 1024)
        .ok()
        .flatten()
}

pub(crate) fn save_two_factor(identity: &str, record: &[u8]) -> bool {
    configured_root().is_some_and(|root| {
        let (path, marker, digest) = two_factor_paths(&root, identity);
        save_protected_at(&path, &digest, record).is_ok() && remove_if_present(&marker).is_ok()
    })
}

pub(crate) fn remove_two_factor(identity: &str) -> bool {
    configured_root().is_none_or(|root| {
        let (path, marker, digest) = two_factor_paths(&root, identity);
        if remove_if_present(&path).is_ok() {
            let _ = remove_if_present(&marker);
            return true;
        }
        fs::symlink_metadata(&marker).is_ok()
            || save_protected_at(&marker, &digest, b"Bytewarden/revoked-two-factor/v1").is_ok()
    })
}

fn hello_paths(root: &Path, identity: &str) -> (PathBuf, PathBuf, [u8; 32]) {
    let digest = account_digest(&format!("WindowsHello/v1\n{identity}"));
    let path = cache_path(root, &digest);
    (
        path.with_extension("hello"),
        path.with_extension("hello-revoked"),
        digest,
    )
}

pub(crate) fn has_persisted_snapshot(identity: &str) -> bool {
    configured_root().is_some_and(|root| {
        let digest = account_digest(identity);
        matches!(fs::symlink_metadata(revoked_path(&root, &digest)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
            && fs::symlink_metadata(cache_path(&root, &digest)).is_ok_and(|data| data.is_file() && !data.file_type().is_symlink())
    })
}

#[cfg(windows)]
pub(crate) fn load_hello(identity: &str) -> Option<Zeroizing<Vec<u8>>> {
    let root = configured_root()?;
    let (path, marker, digest) = hello_paths(&root, identity);
    load_protected_bounded(&path, &digest, &marker, 16 * 1024)
        .ok()
        .flatten()
}

#[cfg(windows)]
pub(crate) fn save_hello(identity: &str, enrollment: &[u8]) -> bool {
    configured_root().is_some_and(|root| {
        let (path, marker, digest) = hello_paths(&root, identity);
        save_protected_at(&path, &digest, enrollment).is_ok() && remove_if_present(&marker).is_ok()
    })
}

fn remove_hello_at(root: &Path, identity: &str) -> bool {
    let (path, marker, digest) = hello_paths(root, identity);
    if remove_if_present(&path).is_ok() {
        let _ = remove_if_present(&marker);
        return true;
    }
    fs::symlink_metadata(&marker).is_ok()
        || save_protected_at(&marker, &digest, b"Bytewarden/revoked-hello/v1").is_ok()
}

#[cfg(windows)]
pub(crate) fn remove_hello(identity: &str) -> bool {
    configured_root().is_some_and(|root| remove_hello_at(&root, identity))
}

fn pin_paths(root: &Path, identity: &str) -> (PathBuf, PathBuf, [u8; 32]) {
    let digest = account_digest(&format!("PinUnlock/v1\n{identity}"));
    let path = cache_path(root, &digest);
    (
        path.with_extension("pin"),
        path.with_extension("pin-revoked"),
        digest,
    )
}

pub(crate) fn load_pin(identity: &str) -> Option<Zeroizing<Vec<u8>>> {
    let root = configured_root()?;
    let (path, marker, digest) = pin_paths(&root, identity);
    load_protected_bounded(&path, &digest, &marker, 16 * 1024)
        .ok()
        .flatten()
}

pub(crate) fn save_pin(identity: &str, enrollment: &[u8]) -> bool {
    configured_root().is_some_and(|root| {
        let (path, marker, digest) = pin_paths(&root, identity);
        save_protected_at(&path, &digest, enrollment).is_ok() && remove_if_present(&marker).is_ok()
    })
}

fn remove_pin_at(root: &Path, identity: &str) -> bool {
    let (path, marker, digest) = pin_paths(root, identity);
    if remove_if_present(&path).is_ok() {
        let _ = remove_if_present(&marker);
        return true;
    }
    fs::symlink_metadata(&marker).is_ok()
        || save_protected_at(&marker, &digest, b"Bytewarden/revoked-pin/v1").is_ok()
}

pub(crate) fn remove_pin(identity: &str) -> bool {
    configured_root().is_none_or(|root| remove_pin_at(&root, identity))
}

#[no_mangle]
pub unsafe extern "C" fn bw_local_cache_set_root(path: *const std::ffi::c_char) -> u8 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if path.is_null() {
            return 0;
        }
        let Ok(path) = unsafe { std::ffi::CStr::from_ptr(path) }.to_str() else {
            return 0;
        };
        u8::from(set_root(path))
    }))
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_state_round_trips_and_is_bound_to_account_identity() {
        let directory = tempfile::tempdir().unwrap();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        let plaintext = br#"{"vault":"encrypted records"}"#;
        save_at(directory.path(), identity, plaintext).unwrap();
        let restored = load_at(directory.path(), identity).unwrap().unwrap();
        assert_eq!(restored.as_slice(), plaintext);
        assert!(load_at(
            directory.path(),
            "https://api.bitwarden.eu\nuser@example.invalid"
        )
        .unwrap()
        .is_none());
        let path = cache_path(directory.path(), &account_digest(identity));
        let ciphertext = fs::read(path).unwrap();
        assert!(!ciphertext.is_empty());
        assert!(!ciphertext.windows(7).any(|window| window == b"vault\""));
    }

    #[test]
    fn pending_write_marker_is_encrypted_and_requires_reconciliation() {
        let directory = tempfile::tempdir().unwrap();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        let digest = account_digest(identity);
        assert!(!has_pending_at(directory.path(), &digest));

        mark_pending_at(directory.path(), &digest).unwrap();
        assert!(has_pending_at(directory.path(), &digest));
        let marker = pending_path(directory.path(), &digest);
        let mut bytes = fs::read(&marker).unwrap();
        bytes[0] ^= 0x40;
        fs::write(&marker, bytes).unwrap();
        assert!(has_pending_at(directory.path(), &digest));

        clear_pending_at(directory.path(), &digest);
        assert!(!has_pending_at(directory.path(), &digest));
    }

    #[test]
    fn cache_journal_has_a_single_writer() {
        let directory = tempfile::tempdir().unwrap();
        let owner = acquire_writer(directory.path()).unwrap();
        assert_eq!(
            acquire_writer(directory.path()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(owner);
        assert!(acquire_writer(directory.path()).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn revocation_blocks_a_snapshot_even_when_a_handle_prevents_deletion() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        let digest = account_digest(identity);
        save_at(root, identity, b"old cache").unwrap();
        mark_pending_at(root, &digest).unwrap();
        let path = cache_path(root, &digest);
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();

        assert!(revoke_at(root, &digest));
        assert!(path.exists());
        assert!(has_pending_at(root, &digest));
        assert!(load_at(root, identity).unwrap().is_none());

        drop(held);
        save_at(root, identity, b"fresh cache").unwrap();
        assert!(!revoked_path(root, &digest).exists());
        assert_eq!(
            load_at(root, identity).unwrap().unwrap().as_slice(),
            b"fresh cache"
        );
    }

    #[cfg(windows)]
    #[test]
    fn hello_revocation_is_independent_of_the_snapshot_and_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        save_at(root, identity, b"snapshot").unwrap();
        let (path, marker, digest) = hello_paths(root, identity);
        save_protected_at(&path, &digest, b"sealed key").unwrap();
        assert_eq!(
            load_protected_bounded(&path, &digest, &marker, 4096)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"sealed key"
        );
        let other_id = "https://api.bitwarden.eu\nuser@example.invalid";
        assert_ne!(hello_paths(root, other_id).2, digest);
        assert_ne!(account_digest(identity), digest);
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(remove_hello_at(root, identity));
        assert!(path.exists() && marker.is_file());
        assert!(load_protected_bounded(&path, &digest, &marker, 4096)
            .unwrap()
            .is_none());
        assert_eq!(
            load_at(root, identity).unwrap().unwrap().as_slice(),
            b"snapshot"
        );
        drop(held);
        assert!(remove_hello_at(root, identity));
        assert!(!path.exists() && !marker.exists());
    }

    #[cfg(windows)]
    #[test]
    fn pin_revocation_is_independent_of_the_snapshot_and_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        save_at(root, identity, b"snapshot").unwrap();
        let (path, marker, digest) = pin_paths(root, identity);
        save_protected_at(&path, &digest, b"sealed pin").unwrap();
        assert_eq!(
            load_protected_bounded(&path, &digest, &marker, 16 * 1024)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"sealed pin"
        );
        let other_id = "https://api.bitwarden.eu\nuser@example.invalid";
        assert_ne!(pin_paths(root, other_id).2, digest);
        assert_ne!(hello_paths(root, identity).2, digest);
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(remove_pin_at(root, identity));
        assert!(path.exists() && marker.is_file());
        assert!(load_protected_bounded(&path, &digest, &marker, 16 * 1024)
            .unwrap()
            .is_none());
        assert_eq!(
            load_at(root, identity).unwrap().unwrap().as_slice(),
            b"snapshot"
        );
        drop(held);
        assert!(remove_pin_at(root, identity));
        assert!(!path.exists() && !marker.exists());
    }

    #[cfg(windows)]
    #[test]
    fn session_token_revocation_is_independent_of_the_snapshot_and_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        save_at(root, identity, b"snapshot").unwrap();
        let (path, marker, digest) = session_token_paths(root, identity);
        save_protected_at(&path, &digest, b"sealed tokens").unwrap();
        assert_eq!(
            load_protected_bounded(&path, &digest, &marker, 64 * 1024)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"sealed tokens"
        );
        let other_id = "https://api.bitwarden.eu\nuser@example.invalid";
        assert_ne!(session_token_paths(root, other_id).2, digest);
        assert_ne!(pin_paths(root, identity).2, digest);
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(remove_session_tokens_at(root, identity));
        assert!(path.exists() && marker.is_file());
        assert!(load_protected_bounded(&path, &digest, &marker, 64 * 1024)
            .unwrap()
            .is_none());
        assert_eq!(
            load_at(root, identity).unwrap().unwrap().as_slice(),
            b"snapshot"
        );
        drop(held);
        assert!(remove_session_tokens_at(root, identity));
        assert!(!path.exists() && !marker.exists());
    }

    #[test]
    fn oversized_records_are_preserved_for_explicit_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("synthetic.bin");
        let marker = directory.path().join("synthetic.revoked");
        let digest = account_digest("synthetic-account");
        let ciphertext = [0x5a; 128];
        fs::write(&path, ciphertext).unwrap();
        assert!(load_protected_bounded(&path, &digest, &marker, 64)
            .unwrap()
            .is_none());
        assert_eq!(fs::read(path).unwrap(), ciphertext);
    }

    #[test]
    fn unexpected_directories_are_rejected_without_removal() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("synthetic.bin");
        let marker = directory.path().join("synthetic.revoked");
        fs::create_dir(&path).unwrap();
        assert!(
            load_protected_bounded(&path, &account_digest("synthetic"), &marker, 64)
                .unwrap()
                .is_none()
        );
        assert!(path.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn record_symlinks_are_rejected_without_unlinking_recovery_paths() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("synthetic.bin");
        let target = directory.path().join("recovery-data");
        let marker = directory.path().join("synthetic.revoked");
        fs::write(&target, b"synthetic recovery ciphertext").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(
            load_protected_bounded(&path, &account_digest("synthetic"), &marker, 64)
                .unwrap()
                .is_none()
        );
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(target).unwrap(), b"synthetic recovery ciphertext");
    }

    #[test]
    fn tampered_state_is_rejected_without_deleting_recovery_data() {
        let directory = tempfile::tempdir().unwrap();
        let identity = "https://api.bitwarden.com\nuser@example.invalid";
        save_at(directory.path(), identity, b"sensitive test state").unwrap();
        let path = cache_path(directory.path(), &account_digest(identity));
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 0x40;
        fs::write(&path, bytes).unwrap();
        assert!(load_at(directory.path(), identity).unwrap().is_none());
        assert!(
            path.exists(),
            "failed decryption must preserve recovery data"
        );
    }

    #[test]
    fn encrypted_journal_append_replay_compaction_and_truncation_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let identity = "https://api.bitwarden.com\njournal@example.invalid";
        let digest = account_digest(identity);

        save_at(root, identity, b"base-snapshot-v2").unwrap();
        assert!(!journal_path(root, &digest).exists());

        let secret_marker = b"TOP-SECRET-CIPHER-PAYLOAD-DO-NOT-APPEAR-IN-PLAINTEXT";
        let outcome1 = append_journal_at(root, &digest, secret_marker).unwrap();
        assert_eq!(outcome1, JournalAppendOutcome::Appended);
        assert!(journal_path(root, &digest).exists());

        // Verify on-disk journal bytes do not contain plaintext.
        let raw = fs::read(journal_path(root, &digest)).unwrap();
        assert!(
            !raw.windows(secret_marker.len()).any(|w| w == secret_marker),
            "journal file must never contain plaintext payload bytes"
        );

        let outcome2 = append_journal_at(root, &digest, b"second-entry").unwrap();
        assert_eq!(outcome2, JournalAppendOutcome::Appended);

        let replayed = load_journal_at(root, &digest).unwrap();
        assert!(!replayed.truncated);
        assert_eq!(replayed.entries.len(), 2);
        assert_eq!(replayed.entries[0].as_slice(), secret_marker);
        assert_eq!(replayed.entries[1].as_slice(), b"second-entry");

        // Truncated tail must report truncated=true without deleting the file.
        let mut truncated = raw.clone();
        truncated.truncate(truncated.len().saturating_sub(3));
        fs::write(journal_path(root, &digest), &truncated).unwrap();
        let after_trunc = load_journal_at(root, &digest).unwrap();
        assert!(after_trunc.truncated);
        assert!(journal_path(root, &digest).exists());

        // Compaction via save_at removes the journal.
        save_at(root, identity, b"compacted-snapshot").unwrap();
        assert!(!journal_path(root, &digest).exists());
        let after_compact = load_journal_at(root, &digest).unwrap();
        assert!(!after_compact.truncated);
        assert!(after_compact.entries.is_empty());

        // Appending MAX_JOURNAL_ENTRIES triggers NeedsCompaction.
        let mut hit_compaction = false;
        for idx in 0..=MAX_JOURNAL_ENTRIES {
            let entry = format!("entry-{idx}");
            if append_journal_at(root, &digest, entry.as_bytes()).unwrap()
                == JournalAppendOutcome::NeedsCompaction
            {
                hit_compaction = true;
                break;
            }
        }
        assert!(
            hit_compaction,
            "journal must enforce MAX_JOURNAL_ENTRIES bound"
        );

        // Revocation removes both snapshot and journal.
        assert!(revoke_at(root, &digest));
        assert!(!journal_path(root, &digest).exists());
    }

    #[test]
    #[ignore = "local performance measurement; run explicitly in release mode with -- --ignored --nocapture"]
    fn measure_cache_journal_vs_full_snapshot() {
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let identity = "https://api.bitwarden.com\nbench@example.invalid";
        let digest = account_digest(identity);
        // Simulate a ~5,000-item encrypted snapshot (~4.5 MB) vs a single-item journal entry (~1.5 KB).
        let full_snapshot = vec![0x5Au8; 4_500_000];
        let single_entry = vec![0xA5u8; 1_500];

        save_at(dir.path(), identity, &full_snapshot).unwrap();

        let iters = 20u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            save_at(dir.path(), identity, &full_snapshot).unwrap();
        }
        let full_ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);
        let full_bytes = fs::metadata(cache_path(dir.path(), &digest))
            .map(|m| m.len())
            .unwrap_or(full_snapshot.len() as u64);

        let t1 = Instant::now();
        for _ in 0..iters {
            let _ = append_journal_at(dir.path(), &digest, &single_entry).unwrap();
        }
        let journal_ms = t1.elapsed().as_secs_f64() * 1000.0 / f64::from(iters);
        let journal_entry_bytes = fs::metadata(journal_path(dir.path(), &digest))
            .map(|m| m.len() / u64::from(iters))
            .unwrap_or(single_entry.len() as u64);

        println!(
            "measure_cache_journal_vs_full_snapshot (4.5MB snapshot vs 1.5KB entry): full_rewrite={full_ms:.3}ms ({full_bytes} B) vs journal_append={journal_ms:.3}ms ({journal_entry_bytes} B/entry, {:.1}x faster)",
            full_ms / journal_ms.max(0.001)
        );
    }
}
