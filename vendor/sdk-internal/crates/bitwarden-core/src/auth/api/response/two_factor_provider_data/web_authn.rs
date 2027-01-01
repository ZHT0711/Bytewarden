use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize, Debug, PartialEq, Default)]
pub struct WebAuthn {
    /// Stores raw WebAuthn challenge parameters returned by the server.
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}
