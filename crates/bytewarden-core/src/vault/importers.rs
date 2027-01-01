//! Native Rust importer registry for Bitwarden and top third-party password manager formats.
//!
//! All parsing and normalization runs locally in `bytewarden-core`, producing the canonical
//! unencrypted Bitwarden JSON model before local encryption and bulk upload.

use std::collections::HashMap;

use csv::{ReaderBuilder, StringRecord};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{transfer_csv, VaultError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    FirefoxCsv,
    SafariCsv,
    OnePasswordCsv,
    LastPassCsv,
    KeePassXcCsv,
    DashlaneCsv,
    DashlaneJson,
    ProtonPassCsv,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportFormatInfo {
    pub id: ImportFormat,
    pub label: &'static str,
    pub extension: &'static str,
    pub supports_password: bool,
}

pub const SUPPORTED_FORMATS: &[ImportFormatInfo] = &[
    ImportFormatInfo {
        id: ImportFormat::BitwardenJson,
        label: "Bitwarden (JSON)",
        extension: "json",
        supports_password: true,
    },
    ImportFormatInfo {
        id: ImportFormat::BitwardenCsv,
        label: "Bitwarden (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::ChromeCsv,
        label: "Chrome / Edge / Brave (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::FirefoxCsv,
        label: "Firefox (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::SafariCsv,
        label: "Safari / iCloud (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::OnePasswordCsv,
        label: "1Password (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::LastPassCsv,
        label: "LastPass (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::KeePassXcCsv,
        label: "KeePassXC (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::DashlaneCsv,
        label: "Dashlane (CSV)",
        extension: "csv",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::DashlaneJson,
        label: "Dashlane (JSON)",
        extension: "json",
        supports_password: false,
    },
    ImportFormatInfo {
        id: ImportFormat::ProtonPassCsv,
        label: "Proton Pass (CSV)",
        extension: "csv",
        supports_password: false,
    },
];

impl ImportFormat {
    pub fn info(self) -> &'static ImportFormatInfo {
        SUPPORTED_FORMATS
            .iter()
            .find(|info| info.id == self)
            .expect("every ImportFormat variant is listed in SUPPORTED_FORMATS")
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "bitwardenJson" => Some(Self::BitwardenJson),
            "bitwardenCsv" => Some(Self::BitwardenCsv),
            "chromeCsv" => Some(Self::ChromeCsv),
            "firefoxCsv" => Some(Self::FirefoxCsv),
            "safariCsv" => Some(Self::SafariCsv),
            "onePasswordCsv" => Some(Self::OnePasswordCsv),
            "lastPassCsv" => Some(Self::LastPassCsv),
            "keePassXcCsv" => Some(Self::KeePassXcCsv),
            "dashlaneCsv" => Some(Self::DashlaneCsv),
            "dashlaneJson" => Some(Self::DashlaneJson),
            "protonPassCsv" => Some(Self::ProtonPassCsv),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub items: usize,
    pub folders: usize,
    pub skipped_records: usize,
    pub skipped_fields: usize,
    pub warnings: Vec<String>,
}

pub(crate) struct ParsedImport {
    pub(crate) doc: Value,
    pub(crate) preview: ImportPreview,
}

/// Parses raw bytes according to the explicitly selected `ImportFormat`.
/// Rejects invalid UTF-8, mismatched headers, conflicting credential columns,
/// and row counts exceeding `max_rows`.
pub(crate) fn parse_format(
    format: ImportFormat,
    raw: &[u8],
    max_rows: usize,
) -> Result<ParsedImport, VaultError> {
    let input = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw);
    // Reject invalid UTF-8 up front for all text formats.
    let text = std::str::from_utf8(input).map_err(|_| VaultError::ImportFormat)?;
    match format {
        ImportFormat::BitwardenJson => {
            if !text.trim_start().starts_with('{') {
                return Err(VaultError::ImportFormat);
            }
            let doc: Value = serde_json::from_str(text).map_err(|_| VaultError::ImportFormat)?;
            let items = doc
                .get("items")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let folders = doc
                .get("folders")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            Ok(ParsedImport {
                doc,
                preview: ImportPreview {
                    items,
                    folders,
                    ..Default::default()
                },
            })
        }
        ImportFormat::BitwardenCsv => {
            let doc = transfer_csv::parse(input, max_rows)?;
            let items = doc["items"].as_array().map_or(0, Vec::len);
            let folders = doc["folders"].as_array().map_or(0, Vec::len);
            Ok(ParsedImport {
                doc,
                preview: ImportPreview {
                    items,
                    folders,
                    ..Default::default()
                },
            })
        }
        ImportFormat::ChromeCsv => parse_chrome_csv(input, max_rows),
        ImportFormat::FirefoxCsv => parse_firefox_csv(input, max_rows),
        ImportFormat::SafariCsv => parse_safari_csv(input, max_rows),
        ImportFormat::OnePasswordCsv => parse_one_password_csv(input, max_rows),
        ImportFormat::LastPassCsv => parse_lastpass_csv(input, max_rows),
        ImportFormat::KeePassXcCsv => parse_keepassxc_csv(input, max_rows),
        ImportFormat::DashlaneCsv => parse_dashlane_csv(input, max_rows),
        ImportFormat::DashlaneJson => parse_dashlane_json(text, max_rows),
        ImportFormat::ProtonPassCsv => parse_proton_pass_csv(input, max_rows),
    }
}

struct Builder {
    folders: HashMap<String, Uuid>,
    items: Vec<Value>,
    skipped_records: usize,
    skipped_fields: usize,
    warnings: Vec<String>,
    max_rows: usize,
}

impl Builder {
    fn new(max_rows: usize) -> Self {
        Self {
            folders: HashMap::new(),
            items: Vec::new(),
            skipped_records: 0,
            skipped_fields: 0,
            warnings: Vec::new(),
            max_rows,
        }
    }

    fn folder_id(&mut self, name: Option<&str>) -> Result<Option<Uuid>, VaultError> {
        let Some(name) = name.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let id = *self
            .folders
            .entry(name.to_owned())
            .or_insert_with(Uuid::new_v4);
        if self.items.len() + self.folders.len() > self.max_rows {
            return Err(VaultError::ImportFormat);
        }
        Ok(Some(id))
    }

    fn push_item(&mut self, item: Value) -> Result<(), VaultError> {
        self.items.push(item);
        if self.items.len() + self.folders.len() > self.max_rows {
            return Err(VaultError::ImportFormat);
        }
        Ok(())
    }

    fn warn_once(&mut self, message: impl Into<String>) {
        let msg = message.into();
        if self.warnings.len() < 16 && !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    fn finish(self) -> Result<ParsedImport, VaultError> {
        if self.items.is_empty() && self.folders.is_empty() {
            return Err(VaultError::ImportFormat);
        }
        let mut folders: Vec<(String, Uuid)> = self.folders.into_iter().collect();
        folders.sort_by(|a, b| a.0.cmp(&b.0));
        let folder_values: Vec<Value> = folders
            .into_iter()
            .map(|(name, id)| json!({ "id": id, "name": name }))
            .collect();
        let preview = ImportPreview {
            items: self.items.len(),
            folders: folder_values.len(),
            skipped_records: self.skipped_records,
            skipped_fields: self.skipped_fields,
            warnings: self.warnings,
        };
        let doc = json!({
            "encrypted": false,
            "folders": folder_values,
            "items": self.items,
        });
        Ok(ParsedImport { doc, preview })
    }
}

#[allow(clippy::too_many_arguments)]
fn login_item(
    name: &str,
    folder_id: Option<Uuid>,
    uri: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    totp: Option<&str>,
    notes: Option<&str>,
    favorite: bool,
    fields: Vec<Value>,
) -> Value {
    let mut uris = Vec::new();
    if let Some(u) = uri.map(str::trim).filter(|s| !s.is_empty()) {
        uris.push(json!({ "uri": u }));
    }
    let clean_name = if name.trim().is_empty() {
        uri.and_then(|u| url::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "--".to_owned())
    } else {
        name.trim().to_owned()
    };
    json!({
        "type": 1,
        "folderId": folder_id,
        "name": clean_name,
        "notes": notes.filter(|s| !s.is_empty()),
        "favorite": favorite,
        "reprompt": 0,
        "fields": fields,
        "login": {
            "uris": uris,
            "username": username.filter(|s| !s.is_empty()),
            "password": password.filter(|s| !s.is_empty()),
            "totp": totp.filter(|s| !s.is_empty()),
        }
    })
}

fn note_item(
    name: &str,
    folder_id: Option<Uuid>,
    notes: Option<&str>,
    favorite: bool,
    fields: Vec<Value>,
) -> Value {
    let clean_name = if name.trim().is_empty() {
        "--"
    } else {
        name.trim()
    };
    json!({
        "type": 2,
        "folderId": folder_id,
        "name": clean_name,
        "notes": notes.filter(|s| !s.is_empty()),
        "favorite": favorite,
        "reprompt": 0,
        "fields": fields,
        "secureNote": { "type": 0 }
    })
}

fn csv_headers(reader: &mut csv::Reader<&[u8]>) -> Result<HashMap<String, usize>, VaultError> {
    let header = reader
        .headers()
        .map_err(|_| VaultError::ImportFormat)?
        .clone();
    let mut map = HashMap::with_capacity(header.len());
    for (i, col) in header.iter().enumerate() {
        let key = col.trim().to_ascii_lowercase();
        if key.is_empty() || map.insert(key, i).is_some() {
            return Err(VaultError::ImportFormat);
        }
    }
    Ok(map)
}

fn col<'a>(row: &'a StringRecord, headers: &HashMap<String, usize>, name: &str) -> Option<&'a str> {
    let idx = *headers.get(name)?;
    row.get(idx).filter(|s| !s.is_empty())
}

fn parse_bool(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn parse_chrome_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["name", "url", "username", "password"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    // Reject Firefox/Bitwarden/LastPass headers masquerading as Chrome CSV.
    if headers.contains_key("httprealm")
        || headers.contains_key("login_uri")
        || headers.contains_key("grouping")
    {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let item = login_item(
            col(&row, &headers, "name").unwrap_or(""),
            None,
            col(&row, &headers, "url"),
            col(&row, &headers, "username"),
            col(&row, &headers, "password"),
            None,
            col(&row, &headers, "note"),
            false,
            Vec::new(),
        );
        builder.push_item(item)?;
    }
    builder.finish()
}

fn parse_firefox_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["url", "username", "password"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    if !(headers.contains_key("httprealm")
        || headers.contains_key("formactionorigin")
        || headers.contains_key("guid")
        || headers.contains_key("timecreated"))
    {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let url = col(&row, &headers, "url");
        if url == Some("chrome://FirefoxAccounts") {
            builder.skipped_records += 1;
            builder.warn_once("Skipped internal Firefox Accounts sync record.");
            continue;
        }
        let item = login_item(
            "",
            None,
            url,
            col(&row, &headers, "username"),
            col(&row, &headers, "password"),
            None,
            None,
            false,
            Vec::new(),
        );
        builder.push_item(item)?;
    }
    builder.finish()
}

fn parse_safari_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["title", "url", "username", "password"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    if headers.contains_key("group") || headers.contains_key("category") {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let item = login_item(
            col(&row, &headers, "title").unwrap_or(""),
            None,
            col(&row, &headers, "url"),
            col(&row, &headers, "username"),
            col(&row, &headers, "password"),
            col(&row, &headers, "otpauth"),
            col(&row, &headers, "notes"),
            false,
            Vec::new(),
        );
        builder.push_item(item)?;
    }
    builder.finish()
}

fn parse_one_password_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    if !headers.contains_key("title")
        || !(headers.contains_key("password") || headers.contains_key("notes"))
    {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let url_a = col(&row, &headers, "url");
        let url_b = col(&row, &headers, "website");
        if let (Some(a), Some(b)) = (url_a, url_b) {
            if a != b {
                return Err(VaultError::ImportFormat);
            }
        }
        let totp_a = col(&row, &headers, "otpauth");
        let totp_b = col(&row, &headers, "one-time password");
        if let (Some(a), Some(b)) = (totp_a, totp_b) {
            if a != b {
                return Err(VaultError::ImportFormat);
            }
        }
        let folder = builder
            .folder_id(col(&row, &headers, "folder").or_else(|| col(&row, &headers, "tags")))?;
        let kind = col(&row, &headers, "type")
            .unwrap_or("Login")
            .trim()
            .to_ascii_lowercase();
        let name = col(&row, &headers, "title").unwrap_or("");
        let notes = col(&row, &headers, "notes");
        let fav = parse_bool(col(&row, &headers, "favorite"));
        match kind.as_str() {
            "" | "login" | "password" => {
                builder.push_item(login_item(
                    name,
                    folder,
                    url_a.or(url_b),
                    col(&row, &headers, "username"),
                    col(&row, &headers, "password"),
                    totp_a.or(totp_b),
                    notes,
                    fav,
                    Vec::new(),
                ))?;
            }
            "secure note" | "note" => {
                builder.push_item(note_item(name, folder, notes, fav, Vec::new()))?;
            }
            other => {
                builder.skipped_records += 1;
                builder.warn_once(format!("Skipped unsupported 1Password item type: {other}"));
            }
        }
    }
    builder.finish()
}

fn parse_lastpass_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["url", "username", "password", "extra", "name"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let url = col(&row, &headers, "url");
        let folder = builder.folder_id(col(&row, &headers, "grouping"))?;
        let fav = parse_bool(col(&row, &headers, "fav"));
        let name = col(&row, &headers, "name").unwrap_or("");
        let notes = col(&row, &headers, "extra");
        if url == Some("http://sn") {
            builder.push_item(note_item(name, folder, notes, fav, Vec::new()))?;
        } else {
            builder.push_item(login_item(
                name,
                folder,
                url,
                col(&row, &headers, "username"),
                col(&row, &headers, "password"),
                col(&row, &headers, "totp"),
                notes,
                fav,
                Vec::new(),
            ))?;
        }
    }
    builder.finish()
}

fn parse_keepassxc_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["group", "title", "username", "password", "url"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let group = col(&row, &headers, "group")
            .map(|g| g.strip_prefix("Root/").unwrap_or(g))
            .filter(|g| !g.is_empty() && *g != "Root");
        let folder = builder.folder_id(group)?;
        builder.push_item(login_item(
            col(&row, &headers, "title").unwrap_or(""),
            folder,
            col(&row, &headers, "url"),
            col(&row, &headers, "username"),
            col(&row, &headers, "password"),
            col(&row, &headers, "totp"),
            col(&row, &headers, "notes"),
            false,
            Vec::new(),
        ))?;
    }
    builder.finish()
}

fn parse_dashlane_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["username", "title", "password", "url"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    if !(headers.contains_key("username2")
        || headers.contains_key("category")
        || headers.contains_key("otpsecret")
        || headers.contains_key("note"))
    {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let folder = builder.folder_id(col(&row, &headers, "category"))?;
        let mut fields = Vec::new();
        if let Some(u2) = col(&row, &headers, "username2") {
            fields.push(json!({ "name": "username2", "value": u2, "type": 0 }));
        }
        if let Some(u3) = col(&row, &headers, "username3") {
            fields.push(json!({ "name": "username3", "value": u3, "type": 0 }));
        }
        builder.push_item(login_item(
            col(&row, &headers, "title").unwrap_or(""),
            folder,
            col(&row, &headers, "url"),
            col(&row, &headers, "username"),
            col(&row, &headers, "password"),
            col(&row, &headers, "otpsecret"),
            col(&row, &headers, "note"),
            false,
            fields,
        ))?;
    }
    builder.finish()
}

fn parse_dashlane_json(text: &str, max_rows: usize) -> Result<ParsedImport, VaultError> {
    if !text.trim_start().starts_with('{') {
        return Err(VaultError::ImportFormat);
    }
    let doc: Value = serde_json::from_str(text).map_err(|_| VaultError::ImportFormat)?;
    let obj = doc.as_object().ok_or(VaultError::ImportFormat)?;
    if !(obj.contains_key("AUTHENTIFIANT") || obj.contains_key("SECURENOTE")) {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    if let Some(logins) = obj.get("AUTHENTIFIANT").and_then(Value::as_array) {
        for entry in logins {
            let folder = builder.folder_id(entry.get("category").and_then(Value::as_str))?;
            let mut fields = Vec::new();
            if let Some(secondary) = entry
                .get("secondaryLogin")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                fields.push(json!({ "name": "secondaryLogin", "value": secondary, "type": 0 }));
            }
            let primary_user = entry
                .get("login")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| entry.get("email").and_then(Value::as_str));
            builder.push_item(login_item(
                entry.get("title").and_then(Value::as_str).unwrap_or(""),
                folder,
                entry.get("domain").and_then(Value::as_str),
                primary_user,
                entry.get("password").and_then(Value::as_str),
                entry.get("otpSecret").and_then(Value::as_str),
                entry.get("note").and_then(Value::as_str),
                false,
                fields,
            ))?;
        }
    }
    if let Some(notes) = obj.get("SECURENOTE").and_then(Value::as_array) {
        for entry in notes {
            let folder = builder.folder_id(entry.get("category").and_then(Value::as_str))?;
            builder.push_item(note_item(
                entry.get("title").and_then(Value::as_str).unwrap_or(""),
                folder,
                entry.get("content").and_then(Value::as_str),
                false,
                Vec::new(),
            ))?;
        }
    }
    for key in obj.keys() {
        if !matches!(key.as_str(), "AUTHENTIFIANT" | "SECURENOTE") {
            let count = obj.get(key).and_then(Value::as_array).map_or(1, Vec::len);
            builder.skipped_records += count;
            builder.warn_once(format!("Skipped unsupported Dashlane section: {key}"));
        }
    }
    builder.finish()
}

fn parse_proton_pass_csv(data: &[u8], max_rows: usize) -> Result<ParsedImport, VaultError> {
    let mut reader = ReaderBuilder::new().from_reader(data);
    let headers = csv_headers(&mut reader)?;
    for req in ["name", "url", "username", "password", "note", "totp"] {
        if !headers.contains_key(req) {
            return Err(VaultError::ImportFormat);
        }
    }
    if !(headers.contains_key("vault") || headers.contains_key("type")) {
        return Err(VaultError::ImportFormat);
    }
    let mut builder = Builder::new(max_rows);
    for rec in reader.records() {
        let row = rec.map_err(|_| VaultError::ImportFormat)?;
        if row.iter().all(|s| s.trim().is_empty()) {
            continue;
        }
        let folder = builder.folder_id(col(&row, &headers, "vault"))?;
        let kind = col(&row, &headers, "type")
            .unwrap_or("login")
            .trim()
            .to_ascii_lowercase();
        let name = col(&row, &headers, "name").unwrap_or("");
        let notes = col(&row, &headers, "note");
        match kind.as_str() {
            "" | "login" => {
                builder.push_item(login_item(
                    name,
                    folder,
                    col(&row, &headers, "url"),
                    col(&row, &headers, "username"),
                    col(&row, &headers, "password"),
                    col(&row, &headers, "totp"),
                    notes,
                    false,
                    Vec::new(),
                ))?;
            }
            "note" => {
                builder.push_item(note_item(name, folder, notes, false, Vec::new()))?;
            }
            other => {
                builder.skipped_records += 1;
                builder.warn_once(format!(
                    "Skipped unsupported Proton Pass item type: {other}"
                ));
            }
        }
    }
    builder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_chrome_csv_parses_logins_and_rejects_mismatched_headers() {
        let csv = b"name,url,username,password,note\nGitHub,https://github.com,octocat,s3cr3t,work account\n";
        let parsed = parse_format(ImportFormat::ChromeCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 1);
        assert_eq!(parsed.preview.folders, 0);
        assert_eq!(parsed.doc["items"][0]["name"], "GitHub");
        assert_eq!(parsed.doc["items"][0]["login"]["username"], "octocat");
        assert_eq!(
            parsed.doc["items"][0]["login"]["uris"][0]["uri"],
            "https://github.com"
        );

        // Mismatched format rejected.
        assert!(parse_format(ImportFormat::FirefoxCsv, csv, 100).is_err());
    }

    #[test]
    fn golden_firefox_csv_skips_internal_sync_record() {
        let csv = b"url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n\
https://example.org,alice,pw1,,https://example.org,{1},1,2,3\n\
chrome://FirefoxAccounts,sync,pw2,,,{2},1,2,3\n";
        let parsed = parse_format(ImportFormat::FirefoxCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 1);
        assert_eq!(parsed.preview.skipped_records, 1);
        assert_eq!(parsed.doc["items"][0]["name"], "example.org");
    }

    #[test]
    fn golden_safari_csv_maps_otpauth_and_notes() {
        let csv = b"Title,URL,Username,Password,Notes,OTPAuth\nBank,https://bank.test,bob,pw,branch 4,otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP\n";
        let parsed = parse_format(ImportFormat::SafariCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 1);
        assert_eq!(
            parsed.doc["items"][0]["login"]["totp"],
            "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn golden_onepassword_csv_handles_logins_notes_folders_and_skips_unsupported() {
        let csv = b"Title,Url,Username,Password,OTPAuth,Notes,Type,Favorite,Folder\n\
Mail,https://mail.test,user,pw,SECRET,memo,Login,true,Personal\n\
Recovery,,,,,codes here,Secure Note,false,Personal\n\
Visa,,,,,4111,Credit Card,false,Finance\n";
        let parsed = parse_format(ImportFormat::OnePasswordCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 2);
        assert_eq!(parsed.preview.folders, 2);
        assert_eq!(parsed.preview.skipped_records, 1);
        assert!(!parsed.preview.warnings.is_empty());
        assert_eq!(parsed.doc["items"][0]["favorite"], true);
        assert_eq!(parsed.doc["items"][1]["type"], 2);
    }

    #[test]
    fn golden_lastpass_csv_maps_secure_notes_and_grouping() {
        let csv = b"url,username,password,totp,extra,name,grouping,fav\n\
https://site.test,me,pw,TOTP1,note1,My Site,Work,1\n\
http://sn,,,,secret note body,My Note,Personal,0\n";
        let parsed = parse_format(ImportFormat::LastPassCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 2);
        assert_eq!(parsed.preview.folders, 2);
        assert_eq!(parsed.doc["items"][0]["login"]["totp"], "TOTP1");
        assert_eq!(parsed.doc["items"][1]["type"], 2);
    }

    #[test]
    fn golden_keepassxc_csv_strips_root_prefix_and_maps_totp() {
        let csv = b"Group,Title,Username,Password,URL,Notes,TOTP\n\
Root/Work/Dev,GitLab,dev,pw,https://gitlab.test,ssh,otpauth://totp/GitLab?secret=AAA\n";
        let parsed = parse_format(ImportFormat::KeePassXcCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 1);
        assert_eq!(parsed.preview.folders, 1);
        assert_eq!(parsed.doc["folders"][0]["name"], "Work/Dev");
    }

    #[test]
    fn golden_dashlane_csv_and_json_preserve_secondary_usernames() {
        let csv = b"username,username2,username3,title,password,note,url,category,otpSecret\n\
a@b.test,alt@b.test,,Portal,pw,memo,https://portal.test,Work,OTPSEC\n";
        let parsed = parse_format(ImportFormat::DashlaneCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 1);
        assert_eq!(parsed.doc["items"][0]["fields"][0]["name"], "username2");
        assert_eq!(parsed.doc["items"][0]["login"]["totp"], "OTPSEC");

        let json = br#"{
            "AUTHENTIFIANT": [{"title":"App","domain":"https://app.test","login":"u1","secondaryLogin":"u2","password":"pw","otpSecret":"SEC","category":"Cat"}],
            "SECURENOTE": [{"title":"Memo","content":"hello","category":"Cat"}],
            "PAYMENTMEAN": [{"name":"card"}]
        }"#;
        let parsed = parse_format(ImportFormat::DashlaneJson, json, 100).unwrap();
        assert_eq!(parsed.preview.items, 2);
        assert_eq!(parsed.preview.folders, 1);
        assert_eq!(parsed.preview.skipped_records, 1);
    }

    #[test]
    fn golden_proton_pass_csv_maps_vault_and_skips_aliases() {
        let csv = b"name,url,username,password,note,totp,vault,type\n\
Cloud,https://cloud.test,me,pw,hi,OTP,Main,login\n\
Note1,,,,body,,Main,note\n\
Alias1,https://a.test,alias@pass.test,,,,Main,alias\n";
        let parsed = parse_format(ImportFormat::ProtonPassCsv, csv, 100).unwrap();
        assert_eq!(parsed.preview.items, 2);
        assert_eq!(parsed.preview.folders, 1);
        assert_eq!(parsed.preview.skipped_records, 1);
    }

    #[test]
    fn invalid_utf8_and_row_limit_are_rejected() {
        assert!(parse_format(ImportFormat::ChromeCsv, &[0xff, 0xfe], 100).is_err());
        let csv = b"name,url,username,password\na,https://a.test,u,p\nb,https://b.test,u,p\n";
        assert!(parse_format(ImportFormat::ChromeCsv, csv, 1).is_err());
    }
}
