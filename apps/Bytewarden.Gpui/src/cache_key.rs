use std::path::Path;

use rand::{RngCore, rngs::OsRng};
use zeroize::Zeroizing;

const SERVICE: &str = "io.github.zht0711.Bytewarden.offline-cache.v1";
type Key = Zeroizing<[u8; 32]>;

fn stored_key(bytes: &[u8]) -> Option<Key> {
    let mut key = Zeroizing::new([0; 32]);
    if bytes.len() != key.len() {
        return None;
    }
    key.copy_from_slice(bytes);
    Some(key)
}

fn random_key() -> Option<Key> {
    let mut key = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(&mut *key).ok()?;
    Some(key)
}

#[cfg(target_os = "macos")]
pub fn load_or_create(profile: &Path, allow_create: bool) -> Option<Key> {
    use security_framework::passwords::{get_generic_password, set_generic_password};

    let account = profile.to_str()?;
    match get_generic_password(SERVICE, account) {
        Ok(bytes) => stored_key(&Zeroizing::new(bytes)),
        // errSecItemNotFound. A denied, cancelled or locked keychain is distinct.
        Err(error) if error.code() == -25300 && allow_create => {
            let key = random_key()?;
            set_generic_password(SERVICE, account, &key[..]).ok()?;
            Some(key)
        }
        Err(_) => None,
    }
}

#[cfg(target_os = "linux")]
pub fn load_or_create(profile: &Path, allow_create: bool) -> Option<Key> {
    let profile = profile.to_str()?;
    futures::executor::block_on(async {
        let service = oo7::dbus::Service::new().await.ok()?;
        let collection = service.default_collection().await.ok()?;
        if collection.is_locked().await.ok()? {
            collection.unlock(None).await.ok()?;
        }
        let attributes = vec![("application", SERVICE), ("profile", profile)];
        let items = collection.search_items(&attributes).await.ok()?;
        match items.as_slice() {
            [item] => {
                if item.is_locked().await.ok()? {
                    item.unlock(None).await.ok()?;
                }
                stored_key(item.secret().await.ok()?.as_ref())
            }
            [] if allow_create => {
                let key = random_key()?;
                collection
                    .create_item(
                        "Bytewarden offline vault key",
                        &attributes,
                        key.to_vec(),
                        false,
                        None,
                    )
                    .await
                    .ok()?;
                Some(key)
            }
            _ => None,
        }
    })
}
