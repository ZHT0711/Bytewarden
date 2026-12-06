// Unix-only synthetic key/file regressions. No access to the real system keyring.
use super::*;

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
    let ciphertext =
        protect_with_keyring(directory.path(), b"keyring-state", b"account", true, |_| {
            Some(Zeroizing::new([7; 32]))
        })
        .unwrap();
    // Reproduce a legacy profile containing both a file key and a later keyring key.
    let local = load_or_create_master_key(directory.path(), true, &mut |_| None).unwrap();
    assert_ne!(local.as_slice(), &[7; 32]);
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
fn malformed_ciphertext_does_not_contact_the_keyring() {
    let directory = tempfile::tempdir().unwrap();
    for malformed in [b"".as_slice(), b"invalid", b"BWU1"] {
        assert!(
            protect_with_keyring(directory.path(), malformed, b"account", false, |_| {
                panic!("invalid headers must fail before key lookup")
            })
            .is_err()
        );
    }
}
