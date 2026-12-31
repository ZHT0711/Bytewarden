use std::collections::HashMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, Clone, Default, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthn {
    #[serde(flatten)]
    pub data: HashMap<String, Value>,
}

impl From<crate::auth::api::response::two_factor_provider_data::web_authn::WebAuthn> for WebAuthn {
    fn from(api: crate::auth::api::response::two_factor_provider_data::web_authn::WebAuthn) -> Self {
        Self { data: api.extra }
    }
}
