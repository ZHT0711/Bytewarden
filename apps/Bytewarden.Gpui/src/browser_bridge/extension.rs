//! The Chromium unpacked extension is compiled into this executable. The copy
//! in the user's profile is rebuilt from these bytes whenever a file differs,
//! so nothing found on disk decides what the browser loads.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::{DEFAULT_CHROMIUM_PUBLIC_KEY, user_home_dir};

/// Relative path and content of every file of the unpacked extension except
/// the manifest, which is adapted for Chromium before it is written.
const FILES: &[(&str, &[u8])] = &[
    (
        "background.js",
        include_bytes!("../../../Bytewarden.Extension/background.js"),
    ),
    (
        "content.js",
        include_bytes!("../../../Bytewarden.Extension/content.js"),
    ),
    (
        "popup.html",
        include_bytes!("../../../Bytewarden.Extension/popup.html"),
    ),
    (
        "popup.css",
        include_bytes!("../../../Bytewarden.Extension/popup.css"),
    ),
    (
        "popup.js",
        include_bytes!("../../../Bytewarden.Extension/popup.js"),
    ),
    (
        "icons/icon-16.png",
        include_bytes!("../../../Bytewarden.Extension/icons/icon-16.png"),
    ),
    (
        "icons/icon-32.png",
        include_bytes!("../../../Bytewarden.Extension/icons/icon-32.png"),
    ),
    (
        "icons/icon-48.png",
        include_bytes!("../../../Bytewarden.Extension/icons/icon-48.png"),
    ),
    (
        "icons/icon-96.png",
        include_bytes!("../../../Bytewarden.Extension/icons/icon-96.png"),
    ),
    (
        "icons/icon-128.png",
        include_bytes!("../../../Bytewarden.Extension/icons/icon-128.png"),
    ),
    (
        "icons/mark-dark-16.png",
        include_bytes!("../../../Bytewarden.Extension/icons/mark-dark-16.png"),
    ),
    (
        "icons/mark-dark-32.png",
        include_bytes!("../../../Bytewarden.Extension/icons/mark-dark-32.png"),
    ),
    (
        "icons/mark-dark-64.png",
        include_bytes!("../../../Bytewarden.Extension/icons/mark-dark-64.png"),
    ),
    (
        "icons/mark-light-16.png",
        include_bytes!("../../../Bytewarden.Extension/icons/mark-light-16.png"),
    ),
    (
        "icons/mark-light-32.png",
        include_bytes!("../../../Bytewarden.Extension/icons/mark-light-32.png"),
    ),
    (
        "icons/mark-light-64.png",
        include_bytes!("../../../Bytewarden.Extension/icons/mark-light-64.png"),
    ),
];

const MANIFEST: &[u8] = include_bytes!("../../../Bytewarden.Extension/manifest.json");

/// Chromium runs the same scripts with the same permissions. The manifest
/// drops the Firefox-only entries and carries the public key that fixes the
/// extension ID, so an unpacked copy keeps the ID the native host allows.
fn chromium_manifest() -> Option<Value> {
    let mut manifest: Value = serde_json::from_slice(MANIFEST).ok()?;
    let object = manifest.as_object_mut()?;
    object.remove("browser_specific_settings");
    if let Some(action) = object.get_mut("action").and_then(Value::as_object_mut) {
        action.remove("theme_icons");
    }
    object.insert(
        "background".into(),
        json!({ "service_worker": "background.js" }),
    );
    object.insert("minimum_chrome_version".into(), json!("116"));
    object.insert(
        "key".into(),
        Value::String(DEFAULT_CHROMIUM_PUBLIC_KEY.to_owned()),
    );
    Some(manifest)
}

/// Where the unpacked extension is placed, and where the user loads it from.
pub(super) fn staged_directory() -> Option<PathBuf> {
    Some(
        user_home_dir()?
            .join(".bytewarden")
            .join("chromium-extension"),
    )
}

/// Replaces every staged file whose content differs from the embedded bytes
/// and returns how many were written. Files that are not part of the extension
/// are left alone.
pub(super) fn stage(directory: &Path) -> io::Result<usize> {
    let manifest = serde_json::to_vec_pretty(&chromium_manifest().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "embedded manifest is not an object",
        )
    })?)?;
    let mut written = 0;
    if write_if_changed(&directory.join("manifest.json"), &manifest)? {
        written += 1;
    }
    for (name, content) in FILES {
        if write_if_changed(&directory.join(name), content)? {
            written += 1;
        }
    }
    Ok(written)
}

pub(super) fn restage() -> io::Result<PathBuf> {
    let directory = staged_directory().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "the home directory is unavailable")
    })?;
    stage(&directory).map(|_| directory)
}

fn write_if_changed(path: &Path, content: &[u8]) -> io::Result<bool> {
    match std::fs::read(path) {
        Ok(current) if current == content => return Ok(false),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Write beside the target and rename, so an interrupted run never leaves a
    // half-written file for the browser to load.
    let temporary = path.with_file_name(format!(
        ".{}.bytewarden-tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file")
    ));
    let mut file = std::fs::File::create(&temporary)?;
    let result = file
        .write_all(content)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        // The browser may hold the target open on Windows; write through.
        let _ = std::fs::remove_file(&temporary);
        std::fs::write(path, content)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_directory() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("bw-extension-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn count_files(directory: &Path) -> usize {
        std::fs::read_dir(directory)
            .unwrap()
            .flatten()
            .map(|entry| {
                if entry.path().is_dir() {
                    count_files(&entry.path())
                } else {
                    1
                }
            })
            .sum()
    }

    fn referenced_files(manifest: &Value) -> Vec<String> {
        let mut files = Vec::new();
        if let Some(script) = manifest
            .pointer("/background/service_worker")
            .and_then(Value::as_str)
        {
            files.push(script.to_owned());
        }
        if let Some(popup) = manifest
            .pointer("/action/default_popup")
            .and_then(Value::as_str)
        {
            files.push(popup.to_owned());
        }
        for group in ["/icons", "/action/default_icon"] {
            if let Some(entries) = manifest.pointer(group).and_then(Value::as_object) {
                files.extend(
                    entries
                        .values()
                        .filter_map(Value::as_str)
                        .map(str::to_owned),
                );
            }
        }
        if let Some(scripts) = manifest
            .pointer("/content_scripts")
            .and_then(Value::as_array)
        {
            for script in scripts {
                files.extend(
                    script["js"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned),
                );
            }
        }
        files
    }

    #[test]
    fn staged_files_come_from_the_embedded_payload_and_are_repaired_when_changed() {
        let dir = scratch_directory();
        assert_eq!(stage(&dir).unwrap(), FILES.len() + 1);
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["key"], DEFAULT_CHROMIUM_PUBLIC_KEY);
        assert_eq!(
            manifest["background"],
            json!({ "service_worker": "background.js" })
        );
        assert_eq!(manifest["minimum_chrome_version"], "116");
        assert!(manifest.get("browser_specific_settings").is_none());
        assert!(manifest["action"].get("theme_icons").is_none());
        assert_eq!(
            manifest["permissions"],
            serde_json::from_slice::<Value>(MANIFEST).unwrap()["permissions"]
        );
        for (name, content) in FILES {
            assert_eq!(&std::fs::read(dir.join(name)).unwrap(), content, "{name}");
        }

        // Every file the manifest points at has to be one of ours.
        for referenced in referenced_files(&manifest) {
            assert!(
                FILES.iter().any(|(name, _)| *name == referenced),
                "{referenced} is referenced but not embedded"
            );
        }

        // A changed or truncated file is restored; unrelated files are not removed.
        let script = dir.join("content.js");
        std::fs::write(&script, b"alert(1)").unwrap();
        std::fs::write(dir.join("notes.txt"), b"keep").unwrap();
        assert_eq!(stage(&dir).unwrap(), 1);
        assert_eq!(std::fs::read(&script).unwrap(), FILES[1].1);
        assert!(dir.join("notes.txt").is_file());
        assert_eq!(count_files(&dir), FILES.len() + 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unchanged_files_are_not_rewritten() {
        let dir = scratch_directory();
        stage(&dir).unwrap();
        let manifest = dir.join("manifest.json");
        let before = std::fs::metadata(&manifest).unwrap().modified().unwrap();
        assert_eq!(stage(&dir).unwrap(), 0);
        assert_eq!(
            std::fs::metadata(&manifest).unwrap().modified().unwrap(),
            before
        );
        assert_eq!(
            count_files(&dir),
            FILES.len() + 1,
            "no temporary file is left behind"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
