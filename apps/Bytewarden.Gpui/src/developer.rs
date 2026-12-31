//! Editor-only tools. No persistent plaintext cache or background polling.
use super::*;
use crate::{
    detail_tools::{FileChooser, choose_file},
    theme::{self, hex},
    ui::{
        components::{BtnVariant, btn, card_group},
        tokens::{font, glyph, space},
    },
};
use bitwarden_ssh::{
    error::SshKeyImportError,
    generator::{KeyAlgorithm, generate_sshkey},
    import::import_key,
};
use bytewarden_core::desktop::developer_limits;
use bytewarden_core::desktop::token_expiry::{FIELD as EXPIRY, parse as date};
use ssh_key::{HashAlg, PrivateKey};

#[cfg(test)]
#[path = "developer_tests.rs"]
mod tests;
use std::{io::Read, path::PathBuf};

const HOST: &str = "SSH 主机";
const MAX_FILE: usize = 64 * 1024;
const MAX_VARS: usize = 64;
const TEMPLATES: &[(&str, &[(&str, bool)])] = &[
    (
        "OpenAI",
        &[("OPENAI_API_KEY", true), ("OPENAI_PROJECT_ID", false)],
    ),
    ("Anthropic", &[("ANTHROPIC_API_KEY", true)]),
    ("GitHub PAT", &[("GITHUB_TOKEN", true), ("权限范围", false)]),
    (
        "数据库",
        &[
            ("DB_HOST", false),
            ("DB_PORT", false),
            ("DB_NAME", false),
            ("DB_USER", false),
            ("DB_PASSWORD", true),
        ],
    ),
    (
        "云服务",
        &[
            ("ACCESS_KEY_ID", true),
            ("SECRET_ACCESS_KEY", true),
            ("REGION", false),
        ],
    ),
    (
        "AWS",
        &[
            ("AWS_ACCESS_KEY_ID", true),
            ("AWS_SECRET_ACCESS_KEY", true),
            ("AWS_SESSION_TOKEN", true),
            ("AWS_REGION", false),
        ],
    ),
    ("API Key", &[("API_KEY", true), ("服务地址", false)]),
];
fn field(name: &str, value: &str, secret: bool) -> DraftField {
    DraftField {
        name: Some(name.into()),
        value: Some(value.into()),
        r#type: u8::from(secret),
        linked_id: None,
    }
}
#[path = "developer/dotenv.rs"]
mod env_file;
#[path = "developer/paste.rs"]
mod paste;
#[path = "developer/paste_format.rs"]
mod paste_format;
use env_file::{dotenv, parse_env};
pub(super) use paste::PastePreview;
fn read_text(path: PathBuf) -> Result<Zeroizing<String>, String> {
    let error = |_| "无法读取所选 UTF-8 文件。".to_owned();
    let file = std::fs::File::open(path).map_err(error)?;
    let meta = file.metadata().map_err(error)?;
    if !meta.is_file() || meta.len() > MAX_FILE as u64 {
        return Err("请选择不超过 64 KiB 的普通文件。".into());
    }
    let mut value = Zeroizing::new(String::with_capacity(meta.len() as usize));
    file.take(MAX_FILE as u64 + 1)
        .read_to_string(&mut value)
        .map_err(error)?;
    if value.len() > MAX_FILE || value.contains('\0') {
        return Err("文件过大或含有无效字符。".into());
    }
    Ok(value)
}
pub(crate) fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub(super) fn validate(editor: &Editor, cx: &gpui::App) -> Result<(), &'static str> {
    let draft = &editor.draft;
    if editor
        .ssh
        .as_ref()
        .is_some_and(|s| !s.passphrase.read(cx).value().is_empty())
    {
        return Err("请先解密导入私钥，或清空临时口令。");
    }
    if !matches!(draft.item_type, 2 | 5) {
        return Ok(());
    }
    for f in &draft.custom_fields {
        let value = f.value.as_deref().unwrap_or_default();
        match f.name.as_deref().map(str::trim) {
            Some(EXPIRY) if draft.item_type == 2 && f.r#type != 0 => {
                return Err("到期日需使用文本字段才会提醒。若要保密，请改用其他字段名。");
            }
            Some(EXPIRY) if draft.item_type == 2 && !value.is_empty() && date(value).is_none() => {
                return Err("到期日请使用 YYYY-MM-DD 或留空。");
            }
            Some(HOST) if draft.item_type == 5 && !value.is_empty() && !valid_host(value) => {
                return Err("SSH 主机请填写完整域名，不含协议、端口或通配符。");
            }
            _ => {}
        }
    }
    Ok(())
}
struct Material {
    private: Zeroizing<String>,
    public: String,
    fingerprint: String,
}
fn decode(
    mut encoded: Zeroizing<String>,
    mut pass: Zeroizing<String>,
) -> Result<Material, &'static str> {
    if encoded.len() > MAX_FILE || encoded.trim().is_empty() {
        return Err("请提供 64 KiB 以内的私钥。");
    }
    let data = import_key(
        std::mem::take(&mut encoded),
        (!pass.is_empty()).then(|| std::mem::take(&mut *pass)),
    )
    .map_err(|e| match e {
        SshKeyImportError::PasswordRequired => "请填写临时口令后重新导入。",
        SshKeyImportError::WrongPassword => "私钥口令不正确。",
        SshKeyImportError::UnsupportedKeyType => "此密钥格式暂不支持。",
        SshKeyImportError::Parsing => "无法解析私钥，请检查 OpenSSH 或 PKCS#8 格式。",
    })?;
    material(data)
}
fn material(data: bitwarden_ssh::SshKeyData) -> Result<Material, &'static str> {
    let private = Zeroizing::new(data.private_key);
    let key = PrivateKey::from_openssh(private.as_bytes()).map_err(|_| "无法校验私钥。")?;
    if key.key_data().rsa().is_some_and(|r| r.key_size() < 2048) {
        return Err("RSA 至少需要 2048 位。");
    }
    let mut public = key.public_key().clone();
    public.set_comment("");
    Ok(Material {
        private,
        public: public.to_string(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    })
}
pub(super) fn normalize_ssh(draft: &mut Draft) -> Result<(), &'static str> {
    if draft.item_type != 5 {
        return Ok(());
    }
    let raw = draft
        .values
        .get("privateKey")
        .ok_or("请先生成或导入 SSH 私钥。")?;
    let mut m = decode(Zeroizing::new(raw.clone()), Zeroizing::default())?;
    for (key, value) in [
        ("privateKey", std::mem::take(&mut *m.private)),
        ("publicKey", m.public),
        ("fingerprint", m.fingerprint),
    ] {
        if let Some(mut old) = draft.values.insert(key.into(), value) {
            old.zeroize()
        }
    }
    Ok(())
}

// Exists only while editing an SSH entry. During replacement the old inputs
// are moved here (never cloned) until the user accepts the new fingerprint.
pub(super) struct SshEditor {
    pub(super) passphrase: Entity<Input>,
    pub(super) previous: CoreFields,
    retry: Option<PathBuf>,
}
impl SshEditor {
    pub(super) fn new(cx: &mut gpui::App) -> Box<Self> {
        Box::new(Self {
            passphrase: cx.new(|cx| Input::new("临时口令（仅用于解密）", true, cx)),
            previous: Vec::new(),
            retry: None,
        })
    }
}
fn ssh_value<'a>(fields: &'a CoreFields, name: &str, cx: &'a gpui::App) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| *k == name)
        .map_or("", |(_, f)| f.input.read(cx).value())
}
impl Editor {
    pub(super) fn rotating_key(&self) -> bool {
        self.ssh.as_ref().is_some_and(|s| !s.previous.is_empty())
    }
    pub(super) fn ssh_key_prepared(&self, cx: &gpui::App) -> bool {
        self.ssh.is_some()
            && ["privateKey", "publicKey", "fingerprint"]
                .iter()
                .all(|k| !ssh_value(&self.fields, k, cx).is_empty())
    }
    fn start_rotation(&mut self, cx: &mut gpui::App) {
        if self.must_resync
            || self.rotating_key()
            || !self.ssh_key_prepared(cx)
            || !self.committed(cx)
        {
            return;
        }
        let Some(ssh) = &mut self.ssh else { return };
        let mut blank = Draft::default();
        blank.item_type = 5;
        for (_, f) in &self.fields {
            if f.secret {
                f.input.update(cx, |v, cx| v.set_revealed(false, cx));
            }
        }
        ssh.previous = std::mem::replace(&mut self.fields, Self::make_fields(&blank, cx));
        ssh.passphrase.update(cx, |p, cx| p.set("", cx));
        ssh.retry = None;
    }
    pub(super) fn finish_rotation(&mut self, accept: bool, cx: &mut gpui::App) {
        if !self.rotating_key()
            || accept && (!self.ssh_key_prepared(cx) || !self.committed(cx) || self.must_resync)
        {
            return;
        }
        let Some(ssh) = &mut self.ssh else { return };
        if !accept {
            std::mem::swap(&mut self.fields, &mut ssh.previous);
        }
        for (_, field) in ssh.previous.drain(..) {
            field.input.update(cx, |v, cx| v.set("", cx));
        }
        ssh.passphrase.update(cx, |p, cx| p.set("", cx));
        ssh.retry = None;
        self.set_read_only(false, cx);
    }
    fn append_fields(
        &mut self,
        fields: &[DraftField],
        title: &str,
        cx: &mut gpui::App,
    ) -> Result<(), &'static str> {
        if !self.committed(cx) || self.must_resync {
            return Err("请先完成输入或重新同步。");
        }
        if self.custom_fields.len() + fields.len() > MAX_VARS {
            return Err("添加后会超过 64 个字段，请拆分为多个条目。");
        }
        if fields.iter().any(|f| {
            self.custom_fields.iter().any(|old| {
                old.name
                    .read(cx)
                    .value()
                    .trim()
                    .eq_ignore_ascii_case(f.name.as_deref().unwrap_or_default())
            })
        }) {
            return Err("已有同名字段，未覆盖任何内容。");
        }
        if self.name.read(cx).value().trim().is_empty() {
            self.name.update(cx, |n, cx| n.set(title, cx));
        }
        self.custom_fields.extend(
            fields
                .iter()
                .map(|f| CustomEditor::new(Some(f), self.draft.item_type, cx)),
        );
        Ok(())
    }
    fn apply_key(&mut self, m: Material, cx: &mut gpui::App) {
        if let Some(ssh) = &mut self.ssh {
            ssh.retry = None;
        }
        for (key, f) in &self.fields {
            let value = match *key {
                "privateKey" => m.private.as_str(),
                "publicKey" => &m.public,
                "fingerprint" => &m.fingerprint,
                _ => continue,
            };
            f.input.update(cx, |v, cx| {
                v.set(value, cx);
                v.set_read_only(true, cx);
                if f.secret {
                    v.set_revealed(false, cx)
                }
            });
        }
        if self.name.read(cx).value().is_empty() {
            self.name.update(cx, |v, cx| {
                v.set(
                    if m.public.starts_with("ssh-ed25519") {
                        "SSH · Ed25519"
                    } else if m.public.starts_with("ssh-rsa") {
                        "SSH · RSA"
                    } else {
                        "SSH"
                    },
                    cx,
                )
            });
        }
    }
}
enum Job {
    Generate(KeyAlgorithm),
    KeyFile(PathBuf),
    Paste,
    Env(PathBuf),
}
enum Output {
    Key(Material),
    Vars(Vec<DraftField>),
}
impl VaultPreview {
    fn copy_dotenv(&mut self, cx: &mut Context<Self>) {
        if self.lock_queued
            || self.closing
            || !self.client.ready()
            || self.client.state() != bytewarden_core::desktop::Session::Unlocked
        {
            return;
        }
        let Some(e) = self
            .client
            .editor
            .as_ref()
            .filter(|e| e.draft.item_type == 2 && !e.must_resync && e.committed(cx))
        else {
            return;
        };
        let output = dotenv(
            e.custom_fields
                .iter()
                .map(|f| (f.name.read(cx).value(), f.value.read(cx).value(), f.kind)),
        );
        match output {
            Ok(text) => self.copy_protected_labeled(text, "env-copy", ".env 明文", cx),
            Err(error) => {
                self.client.notice = error.into();
                cx.notify();
            }
        }
    }
    fn add_template(&mut self, index: usize, cx: &mut Context<Self>) {
        if !self.client.ready() || self.lock_queued || self.closing {
            return;
        }
        let Some(editor) = self.client.editor.as_mut() else {
            return;
        };
        let mut fields = Vec::new();
        let mut title = "";
        if editor.draft.item_type == 5 {
            fields.push(field(
                HOST,
                match index {
                    0 => "github.com",
                    1 => "gitlab.com",
                    _ => "",
                },
                false,
            ));
            if index == 2 {
                fields.push(field("主机指纹", "", false));
            }
        } else if editor.draft.item_type == 2 {
            if let Some(&(label, defs)) = TEMPLATES.get(index) {
                title = label;
                fields.extend(defs.iter().map(|&(n, s)| field(n, "", s)));
            }
            if fields.is_empty()
                || !editor
                    .custom_fields
                    .iter()
                    .any(|f| f.name.read(cx).value().trim() == EXPIRY)
            {
                fields.push(field(EXPIRY, "", false));
            }
        } else {
            return;
        }
        self.client.notice = match editor.append_fields(&fields, title, cx) {
            Ok(()) => "字段已添加，可在下方填写。",
            Err(err) => err,
        }
        .into();
        cx.notify();
    }
    fn pick_developer_file(&mut self, cx: &mut Context<Self>) {
        if !self.client.ready() || self.closing || self.lock_queued {
            return;
        }
        let Some(e) = self.client.editor.as_ref() else {
            return;
        };
        let id = e.name.entity_id();
        let kind = e.draft.item_type;
        let generation = self.client.form_generation;
        choose_file(
            cx,
            self.client.generation,
            FileChooser::Open,
            None,
            move |this, path, cx| {
                if this.client.form_generation == generation
                    && this
                        .client
                        .editor
                        .as_ref()
                        .is_some_and(|e| e.name.entity_id() == id && e.draft.item_type == kind)
                {
                    this.developer_job(
                        if kind == 5 {
                            Job::KeyFile(path)
                        } else {
                            Job::Env(path)
                        },
                        cx,
                    )
                }
            },
        );
    }
    fn developer_job(&mut self, job: Job, cx: &mut Context<Self>) {
        if !self.client.ready() || self.closing || self.lock_queued {
            return;
        }
        let Some(e) = self.client.editor.as_mut() else {
            return;
        };
        let id = e.name.entity_id();
        let kind = e.draft.item_type;
        if e.must_resync
            || !e.committed(cx)
            || kind != if matches!(job, Job::Env(_)) { 2 } else { 5 }
        {
            return;
        }
        if e.ssh_key_prepared(cx) {
            return;
        }
        let private = ssh_value(&e.fields, "privateKey", cx);
        if matches!(job, Job::Generate(_) | Job::KeyFile(_)) && !private.trim().is_empty() {
            self.client.notice = "下方已有私钥，请先解析或清空。".into();
            cx.notify();
            return;
        }
        let source = Zeroizing::new(if matches!(job, Job::Paste) {
            private.to_owned()
        } else {
            String::new()
        });
        let pass = e
            .ssh
            .as_mut()
            .map(|ssh| {
                ssh.retry = match &job {
                    Job::KeyFile(path) => Some(path.clone()),
                    _ => None,
                };
                ssh.passphrase.update(cx, |v, cx| v.take(cx))
            })
            .unwrap_or_default();
        e.set_read_only(true, cx);
        let generation = self.client.form_generation;
        self.run(
            if kind == 5 {
                "正在处理 SSH 密钥"
            } else {
                "正在检查环境变量"
            },
            None,
            cx,
            move || -> Result<Output, String> {
                Ok(match job {
                    Job::Generate(alg) => Output::Key(material(
                        generate_sshkey(alg).map_err(|_| "生成失败，请重试。")?,
                    )?),
                    Job::KeyFile(path) => Output::Key(decode(read_text(path)?, pass)?),
                    Job::Paste => Output::Key(decode(source, pass)?),
                    Job::Env(path) => Output::Vars(parse_env(&read_text(path)?)?),
                })
            },
            move |this, result, cx| {
                if this.lock_queued || this.client.form_generation != generation {
                    return;
                }
                let Some(e) = this
                    .client
                    .editor
                    .as_mut()
                    .filter(|e| e.name.entity_id() == id)
                else {
                    return;
                };
                e.set_read_only(false, cx);
                if e.draft.item_type != kind {
                    return;
                }
                this.client.notice = match result {
                    Err(err) => err.into(),
                    Ok(Output::Key(m))
                        if !e.blob_encryption
                            && !developer_limits::ssh_fits(
                                &m.private,
                                &m.public,
                                &m.fingerprint,
                            ) =>
                    {
                        "规范化后的 SSH 密钥超过当前保险库的同步限制，请使用较短的密钥或注释。"
                            .into()
                    }
                    Ok(Output::Key(m)) => {
                        e.apply_key(m, cx);
                        "已在本机校验，请核对指纹后保存。".into()
                    }
                    Ok(Output::Vars(vars)) => match env_file::merge_env(e, &vars, cx) {
                        Err(err) => err.into(),
                        Ok((added, filled)) => format!(
                            "新增 {added} 项，填入 {filled} 个空字段。值已隐藏，保存后生效。"
                        )
                        .into(),
                    },
                };
            },
        );
    }
    pub(super) fn developer_tools(&self, e: &Editor, cx: &mut Context<Self>) -> gpui::Div {
        let ssh = e.draft.item_type == 5;
        let mut body = div()
            .p(px(space::L))
            .flex()
            .flex_col()
            .gap(px(space::S))
            .text_size(px(font::CAPTION))
            .text_color(hex(theme::palette().text_secondary));
        let row = || div().flex().flex_wrap().gap(px(6.));
        let button = |id: &'static str, label: &'static str| {
            btn(id, BtnVariant::Secondary)
                .h(px(28.))
                .text_size(px(font::CAPTION))
                .child(label)
        };
        let prepared = e.ssh_key_prepared(cx);
        if !prepared {
            body = body.child(
                row().child(
                    button("smart-paste-editor", "智能粘贴")
                        .on_click(cx.listener(|this, _, window, cx| this.smart_paste(window, cx))),
                ),
            );
        }
        if let Some(state) = &e.ssh
            && e.rotating_key()
        {
            body = body
                .child("更换前请留好旧密钥，并在服务端更新公钥。")
                .child(format!(
                    "原指纹  {}",
                    ssh_value(&state.previous, "fingerprint", cx)
                ))
                .when(prepared, |body| {
                    body.child(format!(
                        "新指纹  {}",
                        ssh_value(&e.fields, "fingerprint", cx)
                    ))
                })
                .child(
                    row()
                        .child(
                            button("ssh-cancel-rotation", "取消更换").on_click(cx.listener(
                                |this, _, _, cx| {
                                    if this.client.ready()
                                        && let Some(e) = &mut this.client.editor
                                    {
                                        e.finish_rotation(false, cx);
                                        this.client.notice = "已恢复原密钥。".into();
                                        cx.notify();
                                    }
                                },
                            )),
                        )
                        .when(prepared, |row| {
                            row.child(button("ssh-confirm-rotation", "采用新密钥").on_click(
                                cx.listener(|this, _, _, cx| {
                                    if this.client.ready()
                                        && let Some(e) = &mut this.client.editor
                                    {
                                        e.finish_rotation(true, cx);
                                        if !e.rotating_key() {
                                            this.client.notice =
                                                "新密钥已写入草稿，保存后生效。".into();
                                        }
                                        cx.notify();
                                    }
                                }),
                            ))
                        }),
                );
        } else if prepared {
            body = body
                .child("密钥已载入。更换时可核对新旧指纹。")
                .child(
                    row().child(button("ssh-rotate", "更换密钥").on_click(cx.listener(
                        |this, _, _, cx| {
                            if this.client.ready()
                                && let Some(e) = &mut this.client.editor
                            {
                                e.start_rotation(cx);
                                cx.notify();
                            }
                        },
                    ))),
                );
        }
        if ssh && !prepared {
            body = body
                .child(
                    row().children(
                        ["Ed25519", "RSA 3072", "RSA 4096"]
                            .into_iter()
                            .enumerate()
                            .map(|(i, label)| {
                                btn(
                                    ("ssh-generate", i),
                                    if i == 0 {
                                        BtnVariant::Tinted
                                    } else {
                                        BtnVariant::Secondary
                                    },
                                )
                                .h(px(28.))
                                .child(format!("生成 {label}"))
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.developer_job(
                                            Job::Generate(match i {
                                                0 => KeyAlgorithm::Ed25519,
                                                1 => KeyAlgorithm::Rsa3072,
                                                _ => KeyAlgorithm::Rsa4096,
                                            }),
                                            cx,
                                        )
                                    },
                                ))
                            }),
                    ),
                )
                .child("支持 OpenSSH 和 PKCS#8。导入后保留原文件。")
                .children(e.ssh.iter().map(|s| s.passphrase.clone()))
                .child(
                    row()
                        .child(
                            button("ssh-file", "从文件导入").on_click(
                                cx.listener(|this, _, _, cx| this.pick_developer_file(cx)),
                            ),
                        )
                        .when(e.ssh.as_ref().is_some_and(|s| s.retry.is_some()), |row| {
                            row.child(button("ssh-retry", "重试上次文件").on_click(cx.listener(
                                |this, _, _, cx| {
                                    if let Some(path) = this
                                        .client
                                        .editor
                                        .as_ref()
                                        .and_then(|e| e.ssh.as_ref())
                                        .and_then(|s| s.retry.clone())
                                    {
                                        this.developer_job(Job::KeyFile(path), cx);
                                    }
                                },
                            )))
                        })
                        .child(button("ssh-paste", "解析下方私钥").on_click(
                            cx.listener(|this, _, _, cx| this.developer_job(Job::Paste, cx)),
                        )),
                );
        }
        if ssh {
            body = body
                .child("SSH 认证需指定主机。自建服务另填主机指纹。")
                .child(
                    row().children(
                        ["GitHub", "GitLab", "其他主机"]
                            .into_iter()
                            .enumerate()
                            .map(|(i, label)| {
                                btn(("ssh-host", i), BtnVariant::Subtle)
                                    .h(px(26.))
                                    .child(label)
                                    .on_click(
                                        cx.listener(move |this, _, _, cx| this.add_template(i, cx)),
                                    )
                            }),
                    ),
                );
        } else {
            let templates = TEMPLATES.iter().enumerate().map(|(i, &(label, _))| {
                btn(("developer-template", i), BtnVariant::Secondary)
                    .h(px(28.))
                    .child(label)
                    .on_click(cx.listener(move |this, _, _, cx| this.add_template(i, cx)))
            });
            let actions =
                row()
                    .child(
                        button("env-import", "导入 .env")
                            .on_click(cx.listener(|this, _, _, cx| this.pick_developer_file(cx))),
                    )
                    .child(button("expiry-add", "添加到期日").on_click(
                        cx.listener(|this, _, _, cx| this.add_template(TEMPLATES.len(), cx)),
                    ))
                    .when(!e.custom_fields.is_empty(), |row| {
                        row.child(
                            button("env-copy", "复制 .env 明文")
                                .on_click(cx.listener(|this, _, _, cx| this.copy_dotenv(cx))),
                        )
                    });
            body = body.child(row().children(templates)).child(actions).child(
                "导入只填空值或新增隐藏变量。到期日用 YYYY-MM-DD，提前 30 天在详情和安全体检中提醒。",
            );
        }
        card_group(
            if ssh { "SSH 密钥" } else { "开发者密钥" },
            Some(glyph::KEY),
        )
        .child(body)
    }
}
