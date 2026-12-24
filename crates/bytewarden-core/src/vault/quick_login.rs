//! Native quick actions. No serialized detail, password history or custom fields
//! cross the boundary. All lookups go through the normal per-cipher reprompt.
use std::ops::Range;

use bitwarden_vault::{CipherType, CipherView};
use bw_sdk_core::Client;
use chrono::Utc;
use zeroize::Zeroizing;

use super::{launchable_uri, scrub_cipher_view, VaultCache, VaultError, VaultTotp};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LoginField {
    Username,
    Password,
    Totp,
    Website,
}

/// Deliberately neither printable nor serializable. A cancelled UI request
/// drops the field without transferring ownership to the clipboard.
pub struct LoginValue {
    value: Zeroizing<String>,
    validity: Option<Range<i64>>,
}

impl LoginValue {
    /// Check freshness at consumption, even if a UI event delayed delivery.
    pub fn into_current(self) -> Option<Zeroizing<String>> {
        self.validity
            .is_none_or(|interval| interval.contains(&Utc::now().timestamp()))
            .then_some(self.value)
    }
}

impl VaultCache {
    pub(crate) async fn quick_login(
        &self,
        client: &Client,
        id: &str,
        password: &str,
        field: LoginField,
    ) -> Result<Option<LoginValue>, VaultError> {
        let mut view = self.authorized_view(client, id, password).await?;
        let result = self.take_login_field(&mut view, field);
        scrub_cipher_view(&mut view);
        result
    }

    fn take_login_field(
        &self,
        view: &mut CipherView,
        field: LoginField,
    ) -> Result<Option<LoginValue>, VaultError> {
        if !matches!(view.r#type, CipherType::Login)
            || view.partial
            || view.deleted_date.is_some()
            || (!view.view_password && matches!(field, LoginField::Password | LoginField::Totp))
        {
            return Err(VaultError::PermissionDenied);
        }
        let login = view.login.as_mut().ok_or(VaultError::NotFound)?;
        let value = match field {
            LoginField::Username => login.username.take(),
            LoginField::Password => login.password.take(),
            LoginField::Website => login
                .uris
                .iter()
                .flatten()
                .filter_map(|entry| entry.uri.as_deref().and_then(launchable_uri))
                .find(|uri| {
                    url::Url::parse(uri)
                        .is_ok_and(|url| url.username().is_empty() && url.password().is_none())
                }),
            LoginField::Totp => {
                return match self.take_totp(view) {
                    Some(VaultTotp::Ready { value }) => Ok(Some(LoginValue {
                        value: Zeroizing::new(value.code),
                        validity: Some(value.valid_from..value.valid_until),
                    })),
                    Some(VaultTotp::PremiumRequired) => Err(VaultError::PremiumRequired),
                    Some(VaultTotp::Invalid) | None => Ok(None),
                }
            }
        };
        Ok(value
            .filter(|value| !value.is_empty())
            .map(|value| LoginValue {
                value: Zeroizing::new(value),
                validity: None,
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::{response_for, test_view};
    use bw_sdk_core::client::test_accounts::test_bitwarden_com_account;

    #[tokio::test]
    async fn reprompt_is_required_for_every_native_shortcut() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut view = test_view();
        view.reprompt = bitwarden_vault::CipherRepromptType::Password;
        let cache =
            VaultCache::from_response(&client, response_for(&client, view).await, &mut None)
                .await
                .unwrap();
        let id = &cache.overview().unwrap().items[0].id;
        for field in [
            LoginField::Username,
            LoginField::Password,
            LoginField::Totp,
            LoginField::Website,
        ] {
            assert!(matches!(
                cache.quick_login(&client, id, "", field).await,
                Err(VaultError::PasswordRequired)
            ));
        }
        assert!(matches!(
            cache
                .quick_login(&client, id, "wrong-password", LoginField::Password)
                .await,
            Err(VaultError::WrongPassword)
        ));
        let secret = cache
            .quick_login(&client, id, "asdfasdfasdf", LoginField::Password)
            .await
            .unwrap()
            .unwrap()
            .into_current()
            .unwrap();
        assert!(secret.as_str() == "synthetic-password-DO-NOT-USE");
    }

    #[tokio::test]
    async fn quick_fields_respect_visibility_uri_policy_and_totp_lifetime() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let mut cache =
            VaultCache::from_response(&client, response_for(&client, test_view()).await, &mut None)
                .await
                .unwrap();
        let mut view = test_view();
        view.view_password = false;
        for field in [LoginField::Password, LoginField::Totp] {
            assert!(matches!(
                cache.take_login_field(&mut view, field),
                Err(VaultError::PermissionDenied)
            ));
        }
        let name = cache
            .take_login_field(&mut view, LoginField::Username)
            .unwrap()
            .unwrap();
        assert!(name.into_current().unwrap().as_str() == "fixture-user");
        assert!(cache
            .take_login_field(&mut view, LoginField::Username)
            .unwrap()
            .is_none());
        for uri in [
            "javascript:alert(1)",
            "file:///C:/test",
            "https://user:pw@example.invalid",
        ] {
            view.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri = Some(uri.into());
            assert!(cache
                .take_login_field(&mut view, LoginField::Website)
                .unwrap()
                .is_none());
        }
        view.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri =
            Some("示例域名.invalid".into());
        assert!(cache
            .take_login_field(&mut view, LoginField::Website)
            .unwrap()
            .unwrap()
            .into_current()
            .unwrap()
            .starts_with("https://xn--"));
        view.partial = true;
        assert!(matches!(
            cache.take_login_field(&mut view, LoginField::Website),
            Err(VaultError::PermissionDenied)
        ));
        view.partial = false;
        view.deleted_date = Some(Utc::now());
        assert!(matches!(
            cache.take_login_field(&mut view, LoginField::Username),
            Err(VaultError::PermissionDenied)
        ));
        let mut view = test_view();
        cache.can_generate_totp = false;
        view.login.as_mut().unwrap().totp = Some("JBSWY3DPEHPK3PXP".into());
        assert!(matches!(
            cache.take_login_field(&mut view, LoginField::Totp),
            Err(VaultError::PremiumRequired)
        ));
        cache.can_generate_totp = true;
        view.login.as_mut().unwrap().totp = Some("JBSWY3DPEHPK3PXP".into());
        let mut code = cache
            .take_login_field(&mut view, LoginField::Totp)
            .unwrap()
            .unwrap();
        assert_eq!(code.value.len(), 6);
        assert!(code.validity.is_some());
        code.validity = Some(0..30);
        assert!(code.into_current().is_none());
    }
}
