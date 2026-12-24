//! RFC 9987 framing, OpenSSH session binding and SSHSIG git namespace.
//! The pipe only holds public identities; private material is used after approval.
use signature::{Signer, Verifier};
use ssh_key::{HashAlg, PrivateKey, PublicKey, Signature};
use std::time::Instant;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "ssh_tests.rs"]
mod tests;

pub(crate) const MAX: usize = 64 * 1024;
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
// Source: https://api.github.com/meta and https://gitlab.com/help/instance_configuration
// Host key rotation must fail closed until independently checked.
pub(crate) fn trusted(host: &str, fingerprint: &str, custom: &str) -> bool {
    match host {
        "github.com" => matches!(
            fingerprint,
            "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
                | "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM"
                | "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"
        ),
        "gitlab.com" => matches!(
            fingerprint,
            "SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8"
                | "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw"
                | "SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ"
        ),
        _ => !host.is_empty() && !custom.is_empty() && fingerprint == custom,
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Application {
    Ssh,
    Git,
}
pub(crate) struct Identity {
    pub public: Vec<u8>,
    pub host: String,
    pub pin: String,
    pub app: Application,
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(len)?;
        self.0 = b;
        Some(a)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}
fn put(v: &mut Vec<u8>, bytes: &[u8]) {
    v.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    v.extend_from_slice(bytes)
}
struct Binding {
    session: Vec<u8>,
    host_key: Vec<u8>,
}
#[derive(Default)]
pub(crate) struct Connection {
    binding: Option<Binding>,
    used: bool,
}
pub(crate) struct Signing {
    pub created: Instant,
    pub description: String,
    public: Vec<u8>,
    message: Zeroizing<Vec<u8>>,
    flags: u32,
}
impl Signing {
    pub fn sign(&self, pem: &str) -> Option<Vec<u8>> {
        let key = PrivateKey::from_openssh(pem.as_bytes()).ok()?;
        if key.public_key().to_bytes().ok()? != self.public {
            return None;
        }
        let sig: Signature = match self.flags {
            0 => key.key_data().ed25519()?.try_sign(&self.message).ok()?,
            2 | 4 => {
                let rsa = key.key_data().rsa()?;
                if rsa.key_size() < 2048 {
                    return None;
                }
                (
                    rsa,
                    Some(if self.flags == 2 {
                        HashAlg::Sha256
                    } else {
                        HashAlg::Sha512
                    }),
                )
                    .try_sign(&self.message)
                    .ok()?
            }
            _ => return None,
        };
        Verifier::verify(key.public_key(), &self.message, &sig).ok()?;
        let mut response = vec![14];
        put(&mut response, &Vec::<u8>::try_from(sig).ok()?);
        Some(response)
    }
}
pub(crate) enum Reply {
    Bytes(Vec<u8>),
    Approve(Signing),
}
impl Connection {
    pub fn handle(&mut self, identity: &Identity, frame: &[u8]) -> Reply {
        self.parse(identity, frame)
            .unwrap_or_else(|| Reply::Bytes(vec![FAILURE]))
    }
    fn parse(&mut self, id: &Identity, frame: &[u8]) -> Option<Reply> {
        if frame.len() > MAX || self.used {
            return None;
        }
        let mut r = Reader(frame);
        match r.byte()? {
            27 if id.app == Application::Ssh && self.binding.is_none() => {
                self.used = true;
                if r.string()? != b"session-bind@openssh.com" {
                    return None;
                }
                let host_key = r.string()?;
                let session = r.string()?;
                let sig = r.string()?;
                if r.byte()? != 0
                    || !r.done()
                    || !matches!(session.len(), 32 | 48 | 64)
                    || host_key.len() > 2048
                    || sig.len() > 2048
                {
                    return None;
                }
                let key = PublicKey::from_bytes(host_key).ok()?;
                if !trusted(
                    &id.host,
                    &key.fingerprint(HashAlg::Sha256).to_string(),
                    &id.pin,
                ) {
                    return None;
                }
                let sig = Signature::try_from(sig).ok()?;
                Verifier::verify(&key, session, &sig).ok()?;
                self.binding = Some(Binding {
                    host_key: host_key.to_vec(),
                    session: session.to_vec(),
                });
                self.used = false;
                Some(Reply::Bytes(vec![SUCCESS]))
            }
            11 if r.done() => {
                let mut out = vec![12];
                if id.app == Application::Git || self.binding.is_some() {
                    out.extend_from_slice(&1u32.to_be_bytes());
                    put(&mut out, &id.public);
                    put(&mut out, b"Bytewarden");
                } else {
                    out.extend_from_slice(&0u32.to_be_bytes())
                }
                Some(Reply::Bytes(out))
            }
            13 => {
                self.used = true;
                if r.string()? != id.public {
                    return None;
                }
                let data = r.string()?;
                let flags = r.u32()?;
                if !r.done() || data.len() > 8192 {
                    return None;
                }
                let alg = match (Reader(&id.public).string()?, flags) {
                    (b"ssh-ed25519", 0) => b"ssh-ed25519".as_slice(),
                    (b"ssh-rsa", 2) => b"rsa-sha2-256",
                    (b"ssh-rsa", 4) => b"rsa-sha2-512",
                    _ => return None,
                };
                let mut msg = Reader(data);
                let description = match id.app {
                    Application::Git => {
                        if msg.take(6)? != b"SSHSIG"
                            || msg.string()? != b"git"
                            || !msg.string()?.is_empty()
                        {
                            return None;
                        }
                        let hash = msg.string()?;
                        let digest = msg.string()?;
                        if !matches!((hash, digest.len()), (b"sha256", 32) | (b"sha512", 64)) {
                            return None;
                        }
                        let prefix = digest
                            .iter()
                            .take(8)
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>();
                        format!("Git 签名 · 摘要 {prefix}…")
                    }
                    Application::Ssh => {
                        let bound = self.binding.as_ref()?;
                        if msg.string()? != bound.session || msg.byte()? != 50 {
                            return None;
                        }
                        let user = std::str::from_utf8(msg.string()?).ok()?;
                        if user.is_empty()
                            || user.len() > 64
                            || !user
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                            || matches!(id.host.as_str(), "github.com" | "gitlab.com")
                                && user != "git"
                        {
                            return None;
                        }
                        if msg.string()? != b"ssh-connection" {
                            return None;
                        }
                        let method = msg.string()?;
                        if msg.byte()? != 1 || msg.string()? != alg || msg.string()? != id.public {
                            return None;
                        }
                        match method {
                            b"publickey" => {}
                            b"publickey-hostbound-v00@openssh.com"
                                if msg.string()? == bound.host_key => {}
                            _ => return None,
                        }
                        format!("SSH 登录 · {user}@{}", id.host)
                    }
                };
                if !msg.done() {
                    return None;
                }
                Some(Reply::Approve(Signing {
                    created: Instant::now(),
                    description,
                    public: id.public.clone(),
                    message: Zeroizing::new(data.to_vec()),
                    flags,
                }))
            }
            _ => None,
        }
    }
}
