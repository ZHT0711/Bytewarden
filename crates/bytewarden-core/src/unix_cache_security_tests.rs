// Unix-only synthetic key/file regressions. No access to the real system keyring.
use super::*;

// Emit the prior writer's format explicitly; compatibility must not be tested
// using the new writer (which always emits BWU2).
fn legacy_record(master: &[u8; 32], plaintext: &[u8], entropy: &[u8]) -> Vec<u8> {
    let key = derive_record_key(master, entropy);
    let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
    let nonce = [9; 12];
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: entropy,
            },
        )
        .unwrap();
    let mut record = LEGACY_UNIX_MAGIC.to_vec();
    record.extend_from_slice(&nonce);
    record.extend_from_slice(&ciphertext);
    record
}

#[test]
fn missing_key_on_read_does_not_create_a_file_or_keyring_key() {
    let directory = tempfile::tempdir().unwrap();
    let mut lookups = 0;
    let result = load_or_create_master_key(directory.path(), false, &mut |create| {
        assert!(!create);
        lookups += 1;
        None
    });
    assert!(result.is_err());
    assert_eq!(lookups, 1);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn existing_record_families_block_replacement_keys_and_silent_fallback() {
    for extension in [
        "bin",
        "journal",
        "pending",
        "revoked",
        "pin",
        "pin-revoked",
        "hello",
        "hello-revoked",
        "tokens",
        "tokens-revoked",
        "two-factor",
        "two-factor-revoked",
        "forwarders",
        "forwarders-revoked",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join(format!("synthetic.{extension}"));
        fs::write(&record, b"recoverable ciphertext").unwrap();
        let result = load_or_create_master_key(directory.path(), true, &mut |create| {
            assert!(!create, "{extension}");
            None
        });
        assert!(result.is_err(), "{extension}");
        assert!(!directory.path().join(KEY_FILE_NAME).exists());
        assert_eq!(fs::read(record).unwrap(), b"recoverable ciphertext");
    }
}

#[test]
fn file_key_survives_keyring_availability_changes() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext =
        protect_with_keyring(directory.path(), b"synthetic", b"account-a", true, |_| None).unwrap();
    let key_before = fs::read(directory.path().join(KEY_FILE_NAME)).unwrap();
    let restored = protect_with_keyring(directory.path(), &ciphertext, b"account-a", false, |_| {
        panic!("a file-key record must not switch merely because a keyring appeared")
    })
    .unwrap();
    assert_eq!(restored.as_slice(), b"synthetic");
    assert_eq!(
        fs::read(directory.path().join(KEY_FILE_NAME)).unwrap(),
        key_before
    );
    assert!(protect_with_keyring(
        directory.path(),
        &ciphertext,
        b"account-b",
        false,
        |create| {
            assert!(!create);
            None
        }
    )
    .is_err());
}

#[test]
fn keyring_loss_preserves_ciphertext_and_recovery_after_return() {
    let directory = tempfile::tempdir().unwrap();
    let identity = "synthetic-account";
    let digest = account_digest(identity);
    let entropy = account_entropy(&digest);
    let ciphertext =
        protect_with_keyring(directory.path(), b"synthetic-state", &entropy, true, |_| {
            Some(Zeroizing::new([42; 32]))
        })
        .unwrap();
    let record = cache_path(directory.path(), &digest);
    fs::create_dir_all(record.parent().unwrap()).unwrap();
    fs::write(&record, &ciphertext).unwrap();
    // load_at uses an unavailable keyring in unit tests. Failure must be non-destructive.
    assert!(load_at(directory.path(), identity).unwrap().is_none());
    assert_eq!(fs::read(&record).unwrap(), ciphertext.as_slice());
    assert!(!record.parent().unwrap().join(KEY_FILE_NAME).exists());
    let recovered = protect_with_keyring(
        record.parent().unwrap(),
        &ciphertext,
        &entropy,
        false,
        |create| {
            assert!(!create);
            Some(Zeroizing::new([42; 32]))
        },
    )
    .unwrap();
    assert_eq!(recovered.as_slice(), b"synthetic-state");
}

#[test]
fn legacy_mixed_key_sources_recover_without_creating_or_rewriting() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext = legacy_record(&[7; 32], b"keyring-state", b"account");
    // Reproduce a legacy profile containing both a file key and a later keyring key.
    let local = load_or_create_master_key(directory.path(), true, &mut |_| None).unwrap();
    assert_ne!(local.key.as_slice(), &[7; 32]);
    let key_before = fs::read(directory.path().join(KEY_FILE_NAME)).unwrap();
    let restored =
        protect_with_keyring(directory.path(), &ciphertext, b"account", false, |create| {
            assert!(!create);
            Some(Zeroizing::new([7; 32]))
        })
        .unwrap();
    assert_eq!(restored.as_slice(), b"keyring-state");
    assert_eq!(
        fs::read(directory.path().join(KEY_FILE_NAME)).unwrap(),
        key_before
    );
}

#[test]
fn unsafe_key_files_are_rejected_without_using_a_keyring_or_repairing() {
    use std::os::unix::fs::symlink;
    for attack in ["permissions", "symlink", "hardlink", "size", "directory"] {
        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join(KEY_FILE_NAME);
        let other = directory.path().join("other-key");
        fs::write(&other, [3; 32]).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
        match attack {
            "symlink" => symlink(&other, &key_path).unwrap(),
            "hardlink" => fs::hard_link(&other, &key_path).unwrap(),
            "directory" => fs::create_dir(&key_path).unwrap(),
            "size" => {
                fs::write(&key_path, [3; 31]).unwrap();
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            "permissions" => {
                fs::write(&key_path, [3; 32]).unwrap();
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            load_or_create_master_key(directory.path(), true, &mut |_| {
                panic!("unsafe local keys must not trigger fallback")
            })
            .is_err(),
            "{attack}"
        );
        assert_eq!(fs::read(&other).unwrap(), [3; 32]);
    }
}

#[test]
fn new_records_authenticate_the_source_even_with_identical_keys() {
    let directory = tempfile::tempdir().unwrap();
    let file_key = load_or_create_master_key(directory.path(), true, &mut |_| None).unwrap();
    let ciphertext = protect_with_keyring(directory.path(), b"synthetic", b"account", true, |_| {
        panic!("file write must not switch sources")
    })
    .unwrap();
    assert_eq!(&ciphertext[..5], b"BWU2\x01");
    let mut tampered = ciphertext.to_vec();
    tampered[4] = KEYRING_KEY;
    assert!(
        protect_with_keyring(directory.path(), &tampered, b"account", false, |create| {
            assert!(!create);
            Some(Zeroizing::new(*file_key.key))
        })
        .is_err(),
        "source is AAD, not just an unauthenticated selector"
    );
    tampered[..4].copy_from_slice(LEGACY_UNIX_MAGIC);
    assert!(
        protect_with_keyring(directory.path(), &tampered, b"account", false, |_| Some(
            Zeroizing::new(*file_key.key)
        ))
        .is_err()
    );
}

#[test]
fn keyring_records_ignore_coexisting_unsafe_file_keys() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext = protect_with_keyring(directory.path(), b"synthetic", b"account", true, |_| {
        Some(Zeroizing::new([7; 32]))
    })
    .unwrap();
    assert_eq!(&ciphertext[..5], b"BWU2\x02");
    // A BWU2 keyring read must not open or validate an unrelated file key.
    fs::create_dir(directory.path().join(KEY_FILE_NAME)).unwrap();
    let plaintext =
        protect_with_keyring(directory.path(), &ciphertext, b"account", false, |create| {
            assert!(!create);
            Some(Zeroizing::new([7; 32]))
        })
        .unwrap();
    assert_eq!(plaintext.as_slice(), b"synthetic");
}

#[test]
fn missing_file_source_never_falls_back_to_an_identical_keyring_key() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext =
        protect_with_keyring(directory.path(), b"synthetic", b"account", true, |_| None).unwrap();
    fs::remove_file(directory.path().join(KEY_FILE_NAME)).unwrap();
    assert!(protect_with_keyring(
        directory.path(),
        &ciphertext,
        b"account",
        false,
        |_| panic!("file-source reads must not ask the keyring")
    )
    .is_err());
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn missing_keyring_source_never_falls_back_to_an_identical_file_key() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext = protect_with_keyring(directory.path(), b"synthetic", b"account", true, |_| {
        Some(Zeroizing::new([7; 32]))
    })
    .unwrap();
    let file_path = directory.path().join(KEY_FILE_NAME);
    fs::write(&file_path, [7; 32]).unwrap();
    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        protect_with_keyring(directory.path(), &ciphertext, b"account", false, |create| {
            assert!(!create);
            None
        })
        .is_err()
    );
    assert_eq!(fs::read(file_path).unwrap(), [7; 32]);
}

#[test]
fn unknown_sources_and_truncated_headers_fail_before_key_lookup() {
    let directory = tempfile::tempdir().unwrap();
    for source in [0, 3, 255] {
        let mut record = b"BWU2".to_vec();
        record.push(source);
        record.extend_from_slice(&[0; 32]);
        assert!(
            protect_with_keyring(directory.path(), &record, b"account", false, |_| panic!(
                "unknown source must fail before key lookup"
            ))
            .is_err()
        );
    }
    for len in 0..=33 {
        let mut record = b"BWU2\x02".to_vec();
        record.resize(len, 0);
        assert!(
            protect_with_keyring(directory.path(), &record, b"account", false, |_| panic!(
                "truncated ciphertext must fail before key lookup"
            ))
            .is_err()
        );
    }
}

#[test]
fn legacy_file_records_remain_readable_without_rewriting_keys_or_records() {
    let directory = tempfile::tempdir().unwrap();
    let master = load_or_create_master_key(directory.path(), true, &mut |_| None).unwrap();
    let ciphertext = legacy_record(&master.key, b"old-state", b"account");
    let path = directory.path().join("synthetic.bin");
    fs::write(&path, &ciphertext).unwrap();
    let plaintext = protect_with_keyring(directory.path(), &ciphertext, b"account", false, |_| {
        panic!("valid legacy file record does not need a keyring")
    })
    .unwrap();
    assert_eq!(plaintext.as_slice(), b"old-state");
    assert_eq!(fs::read(path).unwrap(), ciphertext);
    assert_eq!(
        fs::read(directory.path().join(KEY_FILE_NAME)).unwrap(),
        master.key.as_slice()
    );
}

#[test]
fn legacy_keyring_only_records_remain_readable_without_creation() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext = legacy_record(&[7; 32], b"old-state", b"account");
    let plaintext =
        protect_with_keyring(directory.path(), &ciphertext, b"account", false, |create| {
            assert!(!create);
            Some(Zeroizing::new([7; 32]))
        })
        .unwrap();
    assert_eq!(plaintext.as_slice(), b"old-state");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn nonce_and_ciphertext_tampering_fail_without_source_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let ciphertext =
        protect_with_keyring(directory.path(), b"synthetic", b"account", true, |_| None).unwrap();
    for offset in [5, 16, 17, ciphertext.len() - 1] {
        let mut record = ciphertext.to_vec();
        record[offset] ^= 1;
        assert!(
            protect_with_keyring(directory.path(), &record, b"account", false, |_| panic!(
                "authentication failure must not switch sources"
            ))
            .is_err()
        );
    }
}

#[test]
fn malformed_ciphertext_does_not_contact_the_keyring() {
    let directory = tempfile::tempdir().unwrap();
    for malformed in [b"".as_slice(), b"invalid", b"BWU1", b"BWU2"] {
        assert!(
            protect_with_keyring(directory.path(), malformed, b"account", false, |_| {
                panic!("invalid headers must fail before key lookup")
            })
            .is_err()
        );
    }
}

#[test]
fn command_timeout_returns_output_and_kills_hung_children() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    assert!(SECRET_TOOL_TIMEOUT >= Duration::from_secs(1));

    let mut echo = Command::new("sh");
    echo.args(["-c", "printf 'deadbeef'"]);
    let (status, out) = run_command_with_timeout(echo, None, true, Duration::from_secs(2))
        .expect("fast command should succeed");
    assert!(status.success());
    assert_eq!(out.as_slice(), b"deadbeef");

    let cat = Command::new("cat");
    let (status, out) = run_command_with_timeout(
        cat,
        Some(b"secret-payload"),
        true,
        Duration::from_secs(2),
    )
    .expect("stdin piped command should succeed");
    assert!(status.success());
    assert_eq!(out.as_slice(), b"secret-payload");

    let mut sleeper = Command::new("sleep");
    sleeper.arg("10");
    let started = Instant::now();
    let timed_out = run_command_with_timeout(sleeper, None, false, Duration::from_millis(120));
    assert!(timed_out.is_none(), "hung command must time out");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "timeout must kill child promptly"
    );
}
