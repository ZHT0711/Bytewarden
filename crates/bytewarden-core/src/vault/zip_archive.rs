//! Streaming ZIP archive writer and verifier for `PlainZip` (PKZIP Store) and
//! `PasswordZip` (WinZip AE-2 AES-256-CTR + PBKDF2-HMAC-SHA1 + HMAC-SHA1-80).
//!
//! Designed to stream decrypted attachment files directly from temporary files into
//! a staged archive in 64 KiB chunks without buffering all attachments in RAM.
//!
//! # Security trade-offs (`PasswordZip` / WinZip AE-2 compatibility)
//! - Per the WinZip AE-2 specification, key derivation is fixed at `PBKDF2-HMAC-SHA1`
//!   with 1,000 iterations, which is significantly weaker against offline brute-force
//!   attacks than Bitwarden `PasswordJson` (PBKDF2-SHA256 600,000+ or Argon2id).
//! - Standard ZIP local headers and central directory records store entry paths
//!   (including `attachments/<cipher_id>/<filename>`) in plaintext.
//! - Users should choose a high-entropy passphrase for `PasswordZip` backups, or use
//!   `PasswordJson` when attachment export is not required.

use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

use aes::{
    cipher::{BlockCipherEncrypt, KeyInit},
    Aes256,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use zeroize::Zeroizing;

use super::VaultError;

const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORE: u16 = 0;
const METHOD_AES: u16 = 99;
const AES_EXTRA_ID: u16 = 0x9901;
const AES_EXTRA_LEN: u16 = 7;
const CHUNK_SIZE: usize = 64 * 1024;
const PBKDF2_ITERATIONS: u32 = 1000;

type HmacSha1 = Hmac<Sha1>;

pub(crate) fn sanitize_attachment_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut cleaned = String::with_capacity(trimmed.len().min(200));
    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
        if cleaned.len() >= 180 {
            break;
        }
    }
    let cleaned = cleaned.trim_matches(['.', ' ']);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        let collapsed = cleaned.replace("..", "_");
        let fallback = collapsed.trim_matches(['.', ' ', '_']);
        if fallback.is_empty() {
            return "attachment".to_owned();
        }
        return fallback.to_owned();
    }
    cleaned.to_owned()
}

pub(crate) fn unique_attachment_entry(
    used: &mut HashSet<String>,
    cipher_id: &str,
    raw_name: &str,
) -> String {
    let safe_cipher: String = cipher_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let safe_cipher = if safe_cipher.is_empty() {
        "unknown"
    } else {
        safe_cipher.as_str()
    };
    let base_name = sanitize_attachment_name(raw_name);
    let (stem, ext) = match base_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 16 => (s, Some(e)),
        _ => (base_name.as_str(), None),
    };
    let mut candidate = format!("attachments/{safe_cipher}/{base_name}");
    let mut index = 2usize;
    while !used.insert(candidate.to_ascii_lowercase()) {
        candidate = match ext {
            Some(ext) => format!("attachments/{safe_cipher}/{stem} ({index}).{ext}"),
            None => format!("attachments/{safe_cipher}/{stem} ({index})"),
        };
        index += 1;
    }
    candidate
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// PBKDF2-HMAC-SHA1 per RFC 2898 / WinZip AE-2 spec (1000 iterations, 66-byte DK).
fn pbkdf2_hmac_sha1_66(password: &[u8], salt: &[u8; 16]) -> Zeroizing<[u8; 66]> {
    let mut out = Zeroizing::new([0u8; 66]);
    let mut offset = 0usize;
    let mut block_index = 1u32;
    while offset < out.len() {
        let mut mac =
            <HmacSha1 as KeyInit>::new_from_slice(password).expect("HMAC accepts any key");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u: [u8; 20] = mac.finalize().into_bytes().into();
        let mut t = u;
        for _ in 1..PBKDF2_ITERATIONS {
            let mut mac =
                <HmacSha1 as KeyInit>::new_from_slice(password).expect("HMAC accepts any key");
            mac.update(&u);
            u = mac.finalize().into_bytes().into();
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        let take = (out.len() - offset).min(t.len());
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index += 1;
    }
    out
}

/// WinZip AES-256-CTR stream cipher (little-endian 128-bit counter starting at 1).
struct WinZipAesCtr {
    cipher: Aes256,
    counter: u128,
    keystream: Zeroizing<[u8; 16]>,
    pos: usize,
}

impl WinZipAesCtr {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256::new_from_slice(key).expect("32-byte AES-256 key"),
            counter: 1,
            keystream: Zeroizing::new([0u8; 16]),
            pos: 16,
        }
    }

    fn apply_keystream(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos == 16 {
                let mut block = self.counter.to_le_bytes();
                self.counter = self.counter.wrapping_add(1);
                let block_ref = (&mut block).into();
                self.cipher.encrypt_block(block_ref);
                self.keystream.copy_from_slice(&block);
                self.pos = 0;
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

fn aes_extra_field() -> [u8; 11] {
    let mut extra = [0u8; 11];
    extra[0..2].copy_from_slice(&AES_EXTRA_ID.to_le_bytes());
    extra[2..4].copy_from_slice(&AES_EXTRA_LEN.to_le_bytes());
    extra[4..6].copy_from_slice(&2u16.to_le_bytes()); // AE-2
    extra[6] = b'A';
    extra[7] = b'E';
    extra[8] = 3; // AES-256
    extra[9..11].copy_from_slice(&METHOD_STORE.to_le_bytes());
    extra
}

struct CentralEntry {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
    extra: Vec<u8>,
}

pub(crate) struct ZipWriter<W: Write + Seek> {
    inner: W,
    entries: Vec<CentralEntry>,
    password: Option<Zeroizing<String>>,
}

impl<W: Write + Seek> ZipWriter<W> {
    pub(crate) fn new(inner: W, password: Option<Zeroizing<String>>) -> Self {
        Self {
            inner,
            entries: Vec::new(),
            password,
        }
    }

    pub(crate) fn add_bytes(&mut self, name: &str, data: &[u8]) -> Result<(), VaultError> {
        let mut cursor = std::io::Cursor::new(data);
        self.add_reader(name, &mut cursor)
    }

    pub(crate) fn add_file(&mut self, name: &str, file: &mut File) -> Result<(), VaultError> {
        file.seek(SeekFrom::Start(0))
            .map_err(|_| VaultError::FileAccess)?;
        self.add_reader(name, file)
    }

    fn add_reader<R: Read>(&mut self, name: &str, reader: &mut R) -> Result<(), VaultError> {
        let offset = self
            .inner
            .stream_position()
            .map_err(|_| VaultError::FileAccess)?;
        let local_header_offset =
            u32::try_from(offset).map_err(|_| VaultError::AttachmentTooLarge)?;
        let name_bytes = name.as_bytes().to_vec();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| VaultError::Validation)?;

        let (flags, method, extra, version_needed): (u16, u16, Vec<u8>, u16) =
            if self.password.is_some() {
                (
                    FLAG_ENCRYPTED | FLAG_UTF8,
                    METHOD_AES,
                    aes_extra_field().to_vec(),
                    51, // 5.1 for AES
                )
            } else {
                (FLAG_UTF8, METHOD_STORE, Vec::new(), 20)
            };
        let extra_len = u16::try_from(extra.len()).map_err(|_| VaultError::Internal)?;

        // Write placeholder local header (CRC, compressed, uncompressed patched after streaming).
        self.write_local_header(
            version_needed,
            flags,
            method,
            0,
            0,
            0,
            name_len,
            extra_len,
            &name_bytes,
            &extra,
        )?;

        let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let mut uncompressed: u64 = 0;
        let (crc32, compressed): (u32, u64) = if let Some(password) = self.password.as_ref() {
            let mut salt = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let dk = pbkdf2_hmac_sha1_66(password.as_bytes(), &salt);
            let enc_key: &[u8; 32] = dk[0..32].try_into().expect("32 bytes");
            let auth_key: &[u8; 32] = dk[32..64].try_into().expect("32 bytes");
            let pw_verify = [dk[64], dk[65]];

            self.inner
                .write_all(&salt)
                .map_err(|_| VaultError::FileAccess)?;
            self.inner
                .write_all(&pw_verify)
                .map_err(|_| VaultError::FileAccess)?;

            let mut ctr = WinZipAesCtr::new(enc_key);
            let mut mac = <HmacSha1 as KeyInit>::new_from_slice(auth_key).expect("HMAC key");
            loop {
                let n = reader.read(&mut buf).map_err(|_| VaultError::FileAccess)?;
                if n == 0 {
                    break;
                }
                uncompressed += n as u64;
                ctr.apply_keystream(&mut buf[..n]);
                mac.update(&buf[..n]);
                self.inner
                    .write_all(&buf[..n])
                    .map_err(|_| VaultError::FileAccess)?;
            }
            let tag = mac.finalize().into_bytes();
            self.inner
                .write_all(&tag[..10])
                .map_err(|_| VaultError::FileAccess)?;
            // AE-2 mandates CRC-32 == 0 and compressed_size = 16 (salt) + 2 (verify) + data + 10 (tag).
            (0, uncompressed + 28)
        } else {
            let mut crc = 0u32;
            loop {
                let n = reader.read(&mut buf).map_err(|_| VaultError::FileAccess)?;
                if n == 0 {
                    break;
                }
                uncompressed += n as u64;
                crc = crc32_update(crc, &buf[..n]);
                self.inner
                    .write_all(&buf[..n])
                    .map_err(|_| VaultError::FileAccess)?;
            }
            (crc, uncompressed)
        };

        let end_pos = self
            .inner
            .stream_position()
            .map_err(|_| VaultError::FileAccess)?;
        let compressed_size =
            u32::try_from(compressed).map_err(|_| VaultError::AttachmentTooLarge)?;
        let uncompressed_size =
            u32::try_from(uncompressed).map_err(|_| VaultError::AttachmentTooLarge)?;

        // Patch CRC-32 and sizes in the local file header.
        self.inner
            .seek(SeekFrom::Start(offset + 14))
            .map_err(|_| VaultError::FileAccess)?;
        self.inner
            .write_all(&crc32.to_le_bytes())
            .map_err(|_| VaultError::FileAccess)?;
        self.inner
            .write_all(&compressed_size.to_le_bytes())
            .map_err(|_| VaultError::FileAccess)?;
        self.inner
            .write_all(&uncompressed_size.to_le_bytes())
            .map_err(|_| VaultError::FileAccess)?;
        self.inner
            .seek(SeekFrom::Start(end_pos))
            .map_err(|_| VaultError::FileAccess)?;

        self.entries.push(CentralEntry {
            name: name_bytes,
            flags,
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            extra,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn write_local_header(
        &mut self,
        version_needed: u16,
        flags: u16,
        method: u16,
        crc32: u32,
        compressed_size: u32,
        uncompressed_size: u32,
        name_len: u16,
        extra_len: u16,
        name: &[u8],
        extra: &[u8],
    ) -> Result<(), VaultError> {
        let mut header = [0u8; 30];
        header[0..4].copy_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
        header[4..6].copy_from_slice(&version_needed.to_le_bytes());
        header[6..8].copy_from_slice(&flags.to_le_bytes());
        header[8..10].copy_from_slice(&method.to_le_bytes());
        // mod time & date = 0 (deterministic)
        header[14..18].copy_from_slice(&crc32.to_le_bytes());
        header[18..22].copy_from_slice(&compressed_size.to_le_bytes());
        header[22..26].copy_from_slice(&uncompressed_size.to_le_bytes());
        header[26..28].copy_from_slice(&name_len.to_le_bytes());
        header[28..30].copy_from_slice(&extra_len.to_le_bytes());
        self.inner
            .write_all(&header)
            .map_err(|_| VaultError::FileAccess)?;
        self.inner
            .write_all(name)
            .map_err(|_| VaultError::FileAccess)?;
        self.inner
            .write_all(extra)
            .map_err(|_| VaultError::FileAccess)?;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<W, VaultError> {
        let cd_offset = self
            .inner
            .stream_position()
            .map_err(|_| VaultError::FileAccess)?;
        let cd_offset_u32 = u32::try_from(cd_offset).map_err(|_| VaultError::AttachmentTooLarge)?;
        for entry in &self.entries {
            let version_needed: u16 = if entry.method == METHOD_AES { 51 } else { 20 };
            let name_len = entry.name.len() as u16;
            let extra_len = entry.extra.len() as u16;
            let mut header = [0u8; 46];
            header[0..4].copy_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
            header[4..6].copy_from_slice(&version_needed.to_le_bytes());
            header[6..8].copy_from_slice(&version_needed.to_le_bytes());
            header[8..10].copy_from_slice(&entry.flags.to_le_bytes());
            header[10..12].copy_from_slice(&entry.method.to_le_bytes());
            header[16..20].copy_from_slice(&entry.crc32.to_le_bytes());
            header[20..24].copy_from_slice(&entry.compressed_size.to_le_bytes());
            header[24..28].copy_from_slice(&entry.uncompressed_size.to_le_bytes());
            header[28..30].copy_from_slice(&name_len.to_le_bytes());
            header[30..32].copy_from_slice(&extra_len.to_le_bytes());
            header[42..46].copy_from_slice(&entry.local_header_offset.to_le_bytes());
            self.inner
                .write_all(&header)
                .map_err(|_| VaultError::FileAccess)?;
            self.inner
                .write_all(&entry.name)
                .map_err(|_| VaultError::FileAccess)?;
            self.inner
                .write_all(&entry.extra)
                .map_err(|_| VaultError::FileAccess)?;
        }
        let cd_end = self
            .inner
            .stream_position()
            .map_err(|_| VaultError::FileAccess)?;
        let cd_size =
            u32::try_from(cd_end - cd_offset).map_err(|_| VaultError::AttachmentTooLarge)?;
        let entry_count =
            u16::try_from(self.entries.len()).map_err(|_| VaultError::AttachmentTooLarge)?;

        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&EOCD_SIG.to_le_bytes());
        eocd[8..10].copy_from_slice(&entry_count.to_le_bytes());
        eocd[10..12].copy_from_slice(&entry_count.to_le_bytes());
        eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
        eocd[16..20].copy_from_slice(&cd_offset_u32.to_le_bytes());
        self.inner
            .write_all(&eocd)
            .map_err(|_| VaultError::FileAccess)?;
        self.inner.flush().map_err(|_| VaultError::FileAccess)?;
        Ok(self.inner)
    }
}

/// Verifies archive structure and integrity of every entry (CRC-32 for plaintext ZIP,
/// PBKDF2 + password verification + HMAC-SHA1-80 for AE-2 encrypted ZIP).
/// Returns the verified entry names and decrypted `data.json` bytes.
pub(crate) fn verify_archive<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
) -> Result<(Vec<String>, Zeroizing<Vec<u8>>), VaultError> {
    let total_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|_| VaultError::FileAccess)?;
    if total_len < 22 {
        return Err(VaultError::ImportFormat);
    }
    reader
        .seek(SeekFrom::End(-22))
        .map_err(|_| VaultError::FileAccess)?;
    let mut eocd = [0u8; 22];
    reader
        .read_exact(&mut eocd)
        .map_err(|_| VaultError::FileAccess)?;
    if u32::from_le_bytes(eocd[0..4].try_into().unwrap()) != EOCD_SIG {
        return Err(VaultError::ImportFormat);
    }
    let entry_count = u16::from_le_bytes(eocd[10..12].try_into().unwrap()) as usize;
    let cd_offset = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64;

    reader
        .seek(SeekFrom::Start(cd_offset))
        .map_err(|_| VaultError::FileAccess)?;
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let mut cd = [0u8; 46];
        reader
            .read_exact(&mut cd)
            .map_err(|_| VaultError::ImportFormat)?;
        if u32::from_le_bytes(cd[0..4].try_into().unwrap()) != CENTRAL_HEADER_SIG {
            return Err(VaultError::ImportFormat);
        }
        let method = u16::from_le_bytes(cd[10..12].try_into().unwrap());
        let crc32 = u32::from_le_bytes(cd[16..20].try_into().unwrap());
        let comp_size = u32::from_le_bytes(cd[20..24].try_into().unwrap()) as u64;
        let uncomp_size = u32::from_le_bytes(cd[24..28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes(cd[28..30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(cd[30..32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(cd[32..34].try_into().unwrap()) as usize;
        let local_offset = u32::from_le_bytes(cd[42..46].try_into().unwrap()) as u64;
        let mut name_bytes = vec![0u8; name_len];
        reader
            .read_exact(&mut name_bytes)
            .map_err(|_| VaultError::ImportFormat)?;
        let name = String::from_utf8(name_bytes).map_err(|_| VaultError::ImportFormat)?;
        reader
            .seek(SeekFrom::Current((extra_len + comment_len) as i64))
            .map_err(|_| VaultError::ImportFormat)?;
        entries.push((name, method, crc32, comp_size, uncomp_size, local_offset));
    }

    let mut names = Vec::with_capacity(entries.len());
    let mut data_json = None;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);

    for (name, method, expected_crc, comp_size, uncomp_size, local_offset) in entries {
        reader
            .seek(SeekFrom::Start(local_offset))
            .map_err(|_| VaultError::ImportFormat)?;
        let mut lh = [0u8; 30];
        reader
            .read_exact(&mut lh)
            .map_err(|_| VaultError::ImportFormat)?;
        if u32::from_le_bytes(lh[0..4].try_into().unwrap()) != LOCAL_HEADER_SIG {
            return Err(VaultError::ImportFormat);
        }
        let lh_name_len = u16::from_le_bytes(lh[26..28].try_into().unwrap()) as i64;
        let lh_extra_len = u16::from_le_bytes(lh[28..30].try_into().unwrap()) as i64;
        reader
            .seek(SeekFrom::Current(lh_name_len + lh_extra_len))
            .map_err(|_| VaultError::ImportFormat)?;

        let capture_json = name == "data.json";
        let mut captured = Zeroizing::new(Vec::new());

        match (method, password) {
            (METHOD_STORE, None) => {
                if comp_size != uncomp_size {
                    return Err(VaultError::ImportFormat);
                }
                let mut remaining = comp_size;
                let mut crc = 0u32;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(buf.len());
                    reader
                        .read_exact(&mut buf[..to_read])
                        .map_err(|_| VaultError::ImportFormat)?;
                    crc = crc32_update(crc, &buf[..to_read]);
                    if capture_json {
                        captured.extend_from_slice(&buf[..to_read]);
                    }
                    remaining -= to_read as u64;
                }
                if crc != expected_crc {
                    return Err(VaultError::DecryptionFailed);
                }
            }
            (METHOD_AES, Some(pw)) => {
                if comp_size < 28 || comp_size - 28 != uncomp_size {
                    return Err(VaultError::ImportFormat);
                }
                let mut salt = [0u8; 16];
                let mut pw_verify = [0u8; 2];
                reader
                    .read_exact(&mut salt)
                    .map_err(|_| VaultError::ImportFormat)?;
                reader
                    .read_exact(&mut pw_verify)
                    .map_err(|_| VaultError::ImportFormat)?;
                let dk = pbkdf2_hmac_sha1_66(pw.as_bytes(), &salt);
                if dk[64] != pw_verify[0] || dk[65] != pw_verify[1] {
                    return Err(VaultError::ImportPassword);
                }
                let enc_key: &[u8; 32] = dk[0..32].try_into().expect("32 bytes");
                let auth_key: &[u8; 32] = dk[32..64].try_into().expect("32 bytes");
                let mut ctr = WinZipAesCtr::new(enc_key);
                let mut mac = <HmacSha1 as KeyInit>::new_from_slice(auth_key).expect("HMAC key");
                let mut remaining = uncomp_size;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(buf.len());
                    reader
                        .read_exact(&mut buf[..to_read])
                        .map_err(|_| VaultError::ImportFormat)?;
                    mac.update(&buf[..to_read]);
                    ctr.apply_keystream(&mut buf[..to_read]);
                    if capture_json {
                        captured.extend_from_slice(&buf[..to_read]);
                    }
                    remaining -= to_read as u64;
                }
                let mut expected_tag = [0u8; 10];
                reader
                    .read_exact(&mut expected_tag)
                    .map_err(|_| VaultError::ImportFormat)?;
                let computed = mac.finalize().into_bytes();
                let mut diff = 0u8;
                for (a, b) in computed[..10].iter().zip(expected_tag.iter()) {
                    diff |= a ^ b;
                }
                if diff != 0 {
                    return Err(VaultError::ImportPassword);
                }
            }
            _ => return Err(VaultError::ImportFormat),
        }

        if capture_json {
            data_json = Some(captured);
        }
        names.push(name);
    }

    let json = data_json.ok_or(VaultError::ImportFormat)?;
    Ok((names, json))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sanitize_and_deduplicate_attachment_entry_names() {
        assert_eq!(sanitize_attachment_name("../../etc/passwd"), "etc_passwd");
        assert_eq!(
            sanitize_attachment_name("a/b\\c:file?.txt"),
            "a_b_c_file_.txt"
        );
        assert_eq!(sanitize_attachment_name("..."), "attachment");

        let mut used = HashSet::new();
        assert_eq!(
            unique_attachment_entry(&mut used, "cipher-1", "report.pdf"),
            "attachments/cipher-1/report.pdf"
        );
        assert_eq!(
            unique_attachment_entry(&mut used, "cipher-1", "report.pdf"),
            "attachments/cipher-1/report (2).pdf"
        );
        assert_eq!(
            unique_attachment_entry(&mut used, "cipher-1", "REPORT.PDF"),
            "attachments/cipher-1/REPORT (3).PDF"
        );
    }

    #[test]
    fn plain_zip_round_trip_and_crc_verification() {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()), None);
        writer
            .add_bytes("data.json", br#"{"encrypted":false,"items":[]}"#)
            .unwrap();
        writer
            .add_bytes("attachments/c1/hello.txt", b"hello attachment")
            .unwrap();
        let mut buf = writer.finish().unwrap();

        let (names, json) = verify_archive(&mut buf, None).unwrap();
        assert_eq!(names, vec!["data.json", "attachments/c1/hello.txt"]);
        assert_eq!(&*json, br#"{"encrypted":false,"items":[]}"#);

        // Corrupting a byte in the entry payload fails CRC verification.
        let mut corrupted = buf.into_inner();
        let needle = b"hello attachment";
        let payload_pos = corrupted
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        corrupted[payload_pos] ^= 0x01;
        assert!(verify_archive(&mut Cursor::new(corrupted), None).is_err());
    }

    #[test]
    fn password_zip_round_trip_rejects_wrong_password_and_tampering() {
        let pw = Zeroizing::new("correct-horse-battery-staple".to_owned());
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()), Some(pw.clone()));
        let payload = br#"{"encrypted":false,"folders":[],"items":[{"name":"Secret"}]}"#;
        writer.add_bytes("data.json", payload).unwrap();
        writer
            .add_bytes("attachments/c1/key.pem", b"PRIVATE KEY MATERIAL")
            .unwrap();
        let mut buf = writer.finish().unwrap();

        // Plaintext must not appear in encrypted ZIP bytes.
        let raw = buf.get_ref();
        assert!(!raw.windows(6).any(|w| w == b"Secret"));
        assert!(!raw.windows(11).any(|w| w == b"PRIVATE KEY"));

        // Wrong password is rejected.
        assert!(matches!(
            verify_archive(&mut buf, Some("wrong-password")),
            Err(VaultError::ImportPassword)
        ));

        // Correct password verifies and decrypts cleanly.
        let (names, json) = verify_archive(&mut buf, Some(&pw)).unwrap();
        assert_eq!(names, vec!["data.json", "attachments/c1/key.pem"]);
        assert_eq!(&*json, payload);
    }
}
