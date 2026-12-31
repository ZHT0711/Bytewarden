use super::*;
use crate::vault::tests::{response_for, test_view};
use bitwarden_api_api::models::CipherDetailsResponseModel;
use bw_sdk_core::client::test_accounts::{
    test_bitwarden_com_account, test_bitwarden_com_account_v2,
};

const PASSWORD: &str = "synthetic export password";

// Pass the actual import request through the SDK's API model. Serializing an
// internal Cipher directly as a response would lose its legacy SSH fingerprint.
async fn prepare_one(
    cache: &VaultCache,
    client: &Client,
    doc: &Value,
    request: u64,
) -> Result<CipherDetailsResponseModel, VaultError> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("synthetic.json");
    std::fs::write(&file, serde_json::to_vec(doc).unwrap()).unwrap();
    let body = import::prepare(cache, client, &file, None, PASSWORD, request).await?;
    let models = body.ciphers.unwrap();
    assert_eq!(models.len(), 1);
    let mut row = serde_json::to_value(&models[0]).unwrap();
    row["id"] = json!(Uuid::new_v4());
    row["creationDate"] = json!("2026-11-20T00:00:00Z");
    row["revisionDate"] = json!("2026-11-21T00:00:00Z");
    row["edit"] = json!(true);
    row["viewPassword"] = json!(true);
    Ok(serde_json::from_value(row).unwrap())
}

#[test]
fn ssh_json_round_trips_official_and_legacy_fingerprints_and_preserves_blobs() {
    let _guard = crate::ffi::AUTH_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            verify_ssh_json(false).await;
            verify_ssh_json(true).await;
        });
}

async fn verify_ssh_json(blob: bool) {
    let client = Client::init_test_account(if blob {
        test_bitwarden_com_account_v2()
    } else {
        test_bitwarden_com_account()
    })
    .await;
    let mut sync = response_for(&client, test_view()).await;
    if blob {
        sync.profile.as_mut().unwrap().key = None;
    }
    sync.ciphers = Some(vec![]);
    let empty = VaultCache::from_response(&client, sync.clone(), &mut None)
        .await
        .unwrap();
    let request = auth_request::begin();
    // Deliberately non-derivable material makes a dropped fingerprint observable.
    let ssh = json!({
        "privateKey": "synthetic\nprivate",
        "publicKey": "synthetic public",
        "keyFingerprint": "SHA256:synthetic"
    });
    let source = json!({"encrypted":false,"folders":[],"items":[{
        "name":"Synthetic SSH", "type":5, "sshKey":ssh,
        "fields":[{"name":"fingerprint", "type":0, "value":"unrelated"}]
    }]});
    let row = prepare_one(&empty, &client, &source, request)
        .await
        .unwrap();
    sync.ciphers = Some(vec![row]);
    let cache = VaultCache::from_response(&client, sync, &mut None)
        .await
        .unwrap();
    let original = cache
        .find_cipher(&cache.overview().unwrap().items[0].id)
        .unwrap();
    assert_eq!(original.is_blob_encrypted(), blob);

    for format in [
        Format::Account,
        Format::Plain,
        Format::Password(Zeroizing::new(PASSWORD.to_owned())),
    ] {
        let account = matches!(format, Format::Account);
        let portable = matches!(format, Format::Password(_));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("export.json");
        cache
            .export_personal(&client, "https://api.bitwarden.com", format, &file, request)
            .await
            .unwrap();
        let doc: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let row = prepare_one(&empty, &client, &doc, request).await.unwrap();
        let cipher = Cipher::try_from(row).unwrap();
        let view = client.vault().ciphers().decrypt(cipher).await.unwrap();
        let restored = view.ssh_key.unwrap();
        assert_eq!(ssh["privateKey"], restored.private_key);
        assert_eq!(ssh["publicKey"], restored.public_key);
        assert_eq!(ssh["keyFingerprint"], restored.fingerprint);
        let fields = view.fields.unwrap();
        assert_eq!(fields[0].name.as_deref(), Some("fingerprint"));
        assert_eq!(fields[0].value.as_deref(), Some("unrelated"));

        if blob && account {
            let item = &doc["items"][0];
            assert_eq!(item["data"], json!(original.data));
            assert_eq!(item["key"], json!(original.key));
            assert!(item.get("sshKey").is_none());
            continue;
        }
        if portable {
            let clear = import::open_portable(&doc, PASSWORD).unwrap();
            let inner: Value = serde_json::from_str(&clear).unwrap();
            assert_eq!(inner["items"][0]["sshKey"], ssh);
            continue;
        }
        let key = &doc["items"][0]["sshKey"];
        if account {
            let encrypted = original.ssh_key.as_ref().unwrap();
            assert_eq!(
                key,
                &json!({
                    "privateKey": encrypted.private_key,
                    "publicKey": encrypted.public_key.as_ref().unwrap(),
                    "keyFingerprint": encrypted.fingerprint.as_ref().unwrap()
                })
            );
        } else {
            assert_eq!(key, &ssh);
        }
        verify_aliases(&empty, &client, doc, request, &restored.fingerprint).await;
    }
}

async fn verify_aliases(
    cache: &VaultCache,
    client: &Client,
    mut doc: Value,
    request: u64,
    expected: &str,
) {
    let key = &mut doc["items"][0]["sshKey"];
    let other = key["publicKey"].clone();
    key["fingerprint"] = key["keyFingerprint"].clone();
    prepare_one(cache, client, &doc, request).await.unwrap();
    // The alternate ciphertext is valid, so rejection must occur before decryption.
    for conflict in [other, Value::Null] {
        doc["items"][0]["sshKey"]["keyFingerprint"] = conflict;
        assert!(matches!(
            prepare_one(cache, client, &doc, request).await,
            Err(VaultError::ImportFormat)
        ));
    }
    doc["items"][0]["sshKey"]
        .as_object_mut()
        .unwrap()
        .remove("keyFingerprint");
    let legacy = prepare_one(cache, client, &doc, request).await.unwrap();
    let cipher = Cipher::try_from(legacy).unwrap();
    let view = client.vault().ciphers().decrypt(cipher).await.unwrap();
    assert_eq!(view.ssh_key.unwrap().fingerprint, expected);
}
