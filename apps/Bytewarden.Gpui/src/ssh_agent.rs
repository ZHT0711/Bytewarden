//! An explicit, foreground, single-key agent. No secret is held by the listener.
use crate::{
    Page, VaultPreview,
    browser_bridge::ssh_pipe::{Pending, Server, openssh_path},
    editor::developer::valid_host,
    ssh_protocol::{Application, Identity},
    ui::{
        components::{BtnVariant, btn, card_group},
        tokens::{font, glyph, space},
    },
};
use bytewarden_core::desktop::{self, Detail, Request, Session};
use futures::{StreamExt, channel::mpsc};
use gpui::{Context, Task, Window, div, prelude::*, px};
use ssh_key::{HashAlg, PublicKey};
use std::{
    sync::mpsc::SyncSender,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const TTL: Duration = Duration::from_secs(40);

// Only canonical public data, the system program path and a generated pipe name
// enter this script. No vault labels, host input, comments or private key text.
pub(crate) fn terminal_setup(app: Application, pipe: &str, public: &str) -> Option<String> {
    let program = openssh_path(app)?;
    let suffix = pipe.strip_prefix(r"\\.\pipe\Bytewarden.SSH.")?;
    if suffix.len() != 32
        || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        || !program
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":/_. -".contains(&b))
    {
        return None;
    }
    let mut script = format!("$env:SSH_AUTH_SOCK = '{pipe}'\n");
    if app == Application::Ssh {
        script.push_str(&format!("$env:GIT_SSH_COMMAND = '\"{program}\"'\n"));
    } else {
        let mut key = PublicKey::from_openssh(public).ok()?;
        key.set_comment("");
        if key.to_string() != public {
            return None;
        }
        script.push_str(&format!(r#"& {{
    $n = [int]$env:GIT_CONFIG_COUNT
    if ($n -lt 0 -or $n -gt 65532) {{ throw 'Invalid GIT_CONFIG_COUNT' }}
    $config = [ordered]@{{'gpg.format'='ssh'; 'gpg.ssh.program'='{program}'; 'user.signingkey'='key::{public}'}}
    foreach ($pair in $config.GetEnumerator()) {{
        [Environment]::SetEnvironmentVariable("GIT_CONFIG_KEY_$n", $pair.Key, 'Process')
        [Environment]::SetEnvironmentVariable("GIT_CONFIG_VALUE_$n", $pair.Value, 'Process')
        $n++
    }}
    $env:GIT_CONFIG_COUNT = [string]$n
}}
"#));
    }
    Some(script)
}
pub(crate) struct Agent {
    server: Server,
    _task: Task<()>,
    pending: Option<Pending>,
    // Stay owned by the foreground agent even while Hello or signing runs. Closing
    // the detail or timing out must release the waiting client immediately.
    signing: Option<(Instant, SyncSender<Vec<u8>>)>,
    account: String,
    item: String,
    revision: String,
    generation: u64,
    app: Application,
    hello: bool,
    description: String,
    public: String,
}

impl Agent {
    fn take_reply(&mut self, created: Instant) -> Option<SyncSender<Vec<u8>>> {
        if self.signing.as_ref()?.0 != created {
            return None;
        }
        self.signing.take().map(|(_, reply)| reply)
    }
    fn expire(&mut self, created: Instant) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.request.created == created)
        {
            self.pending = None;
            true
        } else {
            self.take_reply(created).is_some()
        }
    }
}
fn key_value<'a>(d: &'a Detail, name: &str, secret: bool) -> Option<&'a str> {
    d.native_field(name)
        .filter(|f| f.sensitive == secret)
        .map(|f| f.value.as_str())
}

fn host_setting<'a>(d: &'a Detail, name: &str) -> Option<&'a str> {
    let mut fields = d.fields.iter().filter(|f| f.custom && f.label == name);
    let f = fields.next()?;
    (fields.next().is_none() && !f.sensitive && !f.value.is_empty()).then_some(f.value.as_str())
}
fn identity(d: &Detail, app: Application) -> Result<(Identity, String), &'static str> {
    if d.item_type != 5 || d.restricted || d.password_hidden || key_value(d, "私钥", true).is_none()
    {
        return Err("无法使用此 SSH 条目。");
    }
    let mut key = PublicKey::from_openssh(key_value(d, "公钥", false).ok_or("缺少 SSH 公钥。")?)
        .map_err(|_| "无法读取 SSH 公钥。")?;
    if key.key_data().ed25519().is_none()
        && key.key_data().rsa().is_none_or(|k| k.key_size() < 2048)
    {
        return Err("Agent 支持 Ed25519 或至少 2048 位的 RSA。");
    }
    if key_value(d, "指纹", false) != Some(key.fingerprint(HashAlg::Sha256).to_string().as_str())
    {
        return Err("公钥与指纹不一致，请重新校验。");
    }
    key.set_comment("");
    let host = host_setting(d, "SSH 主机")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let pin = host_setting(d, "主机指纹").unwrap_or_default().to_owned();
    if app == Application::Ssh {
        if !valid_host(&host) {
            return Err("请编辑条目，指定 SSH 主机。");
        }
        if !matches!(host.as_str(), "github.com" | "gitlab.com")
            && !pin.strip_prefix("SHA256:").is_some_and(|s| {
                s.len() == 43
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
            })
        {
            return Err("请填写已从可信渠道核对的 SHA256 主机指纹。");
        }
    }
    Ok((
        Identity {
            public: key.to_bytes().map_err(|_| "公钥无效。")?,
            host,
            pin,
            app,
        },
        key.to_string(),
    ))
}
impl VaultPreview {
    fn agent_ready(&self) -> bool {
        self.page == Page::Vault
            && self.selected_detail().is_some_and(|(item, detail)| {
                item.item_type == 5 && !item.archived && !detail.password_hidden
            })
    }
    pub(crate) fn agent_current(&self) -> bool {
        self.ssh_agent.as_ref().is_some_and(|a| {
            self.agent_ready()
                && self.client.overview_generation == a.generation
                && self.selected_item_id.as_deref() == Some(&a.item)
                && self
                    .client
                    .active()
                    .is_some_and(|acc| acc.id == a.account && acc.hello_enabled == a.hello)
                && self
                    .client
                    .detail
                    .as_ref()
                    .is_some_and(|d| d.revision_date == a.revision)
        })
    }
    fn start_agent(&mut self, app: Application, cx: &mut Context<Self>) {
        if !self.client.ready() || !self.agent_ready() || self.ssh_agent.is_some() {
            return;
        }
        let (Some(d), Some(account), Some(item)) = (
            self.client.detail.as_ref(),
            self.client.active(),
            self.selected_item_id.as_ref(),
        ) else {
            return;
        };
        let (id, public) = match identity(d, app) {
            Ok(v) => v,
            Err(e) => {
                self.client.notice = e.into();
                cx.notify();
                return;
            }
        };
        if openssh_path(app).is_none() {
            self.client.notice = "未找到 Windows OpenSSH 客户端。".into();
            cx.notify();
            return;
        }
        let description = if app == Application::Git {
            "Git 签名 · ssh-keygen.exe".into()
        } else {
            format!("{} · ssh.exe", id.host)
        };
        let (tx, mut rx) = mpsc::unbounded();
        let Some(server) = Server::start(id, tx) else {
            self.client.notice = "无法启动 SSH Agent。".into();
            cx.notify();
            return;
        };
        let token = server.name.clone();
        let task = cx.spawn(async move |weak, app| {
            while let Some(pending) = rx.next().await {
                let _ = weak.update(app, |this, cx| {
                    if !this.agent_current()
                        || !this.client.ready()
                        || pending.request.created.elapsed() >= TTL
                    {
                        return;
                    }
                    let Some(a) = this.ssh_agent.as_mut().filter(|a| a.server.name == token) else {
                        return;
                    };
                    let created = pending.request.created;
                    a.pending = Some(pending);
                    let timer = cx
                        .background_executor()
                        .timer(TTL.saturating_sub(created.elapsed()));
                    cx.spawn(async move |weak, app| {
                        timer.await;
                        let _ = weak.update(app, |this, cx| {
                            if let Some(a) = &mut this.ssh_agent
                                && a.expire(created)
                            {
                                this.client.notice =
                                    "授权超时，已拒绝。请在终端重新发起操作。".into();
                                cx.notify()
                            }
                        });
                    })
                    .detach();
                    cx.notify();
                });
            }
            let _ = weak.update(app, |this, cx| {
                if this
                    .ssh_agent
                    .as_ref()
                    .is_some_and(|a| a.server.name == token)
                {
                    this.ssh_agent = None;
                    cx.notify()
                }
            });
        });
        self.ssh_agent = Some(Box::new(Agent {
            server,
            _task: task,
            pending: None,
            signing: None,
            account: account.id.clone(),
            item: item.clone(),
            revision: d.revision_date.clone(),
            generation: self.client.overview_generation,
            app,
            hello: account.hello_enabled,
            description,
            public,
        }));
        cx.notify();
    }
    fn approve_sign(&mut self, created: Instant, window: &Window, cx: &mut Context<Self>) {
        if !self.agent_current() || !self.client.ready() || created.elapsed() >= TTL {
            return;
        }
        let Some(a) = self.ssh_agent.as_mut() else {
            return;
        };
        if !a
            .pending
            .as_ref()
            .is_some_and(|p| p.request.created == created)
        {
            return;
        }
        let Some(pending) = a.pending.take() else {
            return;
        };
        a.signing = Some((created, pending.reply));
        let token = a.server.name.clone();
        let hello = a.hello;
        let account = a.account.clone();
        let hwnd = crate::tray::window_hwnd_usize(window);
        let req = Request::begin();
        self.run(
            "正在确认 SSH 授权",
            Some(req),
            cx,
            move || !hello || hwnd.is_some_and(|h| req.verify_hello(&account, h).is_ok()),
            move |this, ok, cx| {
                let current = this.agent_current() && req.is_current();
                let Some(agent) = this.ssh_agent.as_mut().filter(|a| {
                    a.server.name == token && a.signing.as_ref().is_some_and(|(t, _)| *t == created)
                }) else {
                    return;
                };
                if !current || !ok || created.elapsed() >= TTL {
                    agent.signing = None;
                    if current {
                        this.client.notice = if created.elapsed() >= TTL {
                            "授权超时，已拒绝。请在终端重新发起操作。"
                        } else {
                            "Windows Hello 未完成验证，已拒绝本次请求。"
                        }
                        .into();
                    }
                    return;
                }
                let Some(pem) = this
                    .client
                    .detail
                    .as_ref()
                    .and_then(|d| key_value(d, "私钥", true))
                else {
                    agent.signing = None;
                    this.client.notice = "当前条目没有可用的私钥。".into();
                    return;
                };
                let pem = Zeroizing::new(pem.to_owned());
                this.run(
                    "正在执行一次签名",
                    Some(req),
                    cx,
                    move || {
                        if created.elapsed() >= TTL
                            || !req.is_current()
                            || desktop::session() != Session::Unlocked
                        {
                            return None;
                        }
                        pending.request.sign(&pem)
                    },
                    move |this, result, _| {
                        let Some(reply) = this
                            .ssh_agent
                            .as_mut()
                            .filter(|a| a.server.name == token)
                            .and_then(|a| a.take_reply(created))
                        else {
                            return;
                        };
                        if !this.agent_current() || !req.is_current() {
                            return;
                        }
                        this.client.notice = match result {
                            _ if created.elapsed() >= TTL => "授权超时，已拒绝本次请求。",
                            Some(bytes) => {
                                if reply.send(bytes).is_ok() {
                                    "已完成本次签名，请在终端查看结果。"
                                } else {
                                    "终端已断开，请重新发起操作。"
                                }
                            }
                            None => "签名未完成，请核对密钥并重试。",
                        }
                        .into();
                    },
                );
            },
        );
    }
    pub(crate) fn agent_card(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut body = div()
            .p(px(space::L))
            .flex()
            .flex_col()
            .gap(px(space::S))
            .text_size(px(font::CAPTION));
        let row = || div().flex().flex_wrap().gap(px(6.));
        let button = |id: &'static str, label: &'static str| {
            btn(id, BtnVariant::Secondary)
                .h(px(28.))
                .text_size(px(font::CAPTION))
                .child(label)
        };
        if let Some(a) = &self.ssh_agent {
            body = body.child(a.description.clone());
            if let Some(p) = &a.pending {
                let created = p.request.created;
                body = body
                    .child(format!("{} · PID {}", p.request.description, p.pid))
                    .child("仅批准本人刚发起的操作。授权限时 40 秒。")
                    .child(
                        row()
                            .child(button("agent-reject", "拒绝").on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if let Some(a) = &mut this.ssh_agent
                                        && a.pending
                                            .as_ref()
                                            .is_some_and(|p| p.request.created == created)
                                    {
                                        a.pending = None;
                                        this.client.notice = "已拒绝本次签名。".into();
                                        cx.notify()
                                    }
                                },
                            )))
                            .child(
                                button(
                                    "agent-approve",
                                    if a.hello {
                                        "Windows Hello 确认本次"
                                    } else {
                                        "仅允许本次"
                                    },
                                )
                                .on_click(cx.listener(
                                    move |this, _, w, cx| this.approve_sign(created, w, cx),
                                )),
                            ),
                    );
            } else if a.signing.is_some() {
                body = body.child("正在确认本次签名，请保持详情打开。");
            } else {
                body = body
                    .child(match a.app {
                        Application::Ssh => {
                            "在新的 PowerShell 窗口运行临时配置，再用系统 OpenSSH 或 Git 连接。"
                        }
                        Application::Git => {
                            "在新的 PowerShell 窗口运行临时配置，再用 git commit -S 签名。"
                        }
                    })
                    .child("保持此详情打开。用完后关闭该终端即可清除临时配置。");
            }
            let setup =
                button("agent-setup", "复制临时配置").on_click(cx.listener(|this, _, _, cx| {
                    if !this.agent_current() {
                        return;
                    }
                    let Some(a) = &this.ssh_agent else { return };
                    if let Some(config) = terminal_setup(a.app, &a.server.name, &a.public) {
                        this.copy_protected_labeled(
                            Zeroizing::new(config),
                            "agent-setup",
                            "临时配置",
                            cx,
                        );
                    } else {
                        this.client.notice = "请检查系统 OpenSSH 路径和公钥。".into();
                        cx.notify();
                    }
                }));
            let stop =
                button("agent-stop", "停止 Agent").on_click(cx.listener(|this, _, _, cx| {
                    this.ssh_agent = None;
                    this.client.notice = "Agent 已停止。请关闭使用临时配置的终端。".into();
                    cx.notify();
                }));
            body = body.child(row().child(setup).child(stop));
        } else {
            body = body
                .child("选择一种用途，每次签名均需确认。离开详情即停止。")
                .when(
                    self.client
                        .detail
                        .as_ref()
                        .and_then(|d| host_setting(d, "SSH 主机"))
                        .is_some_and(|h| {
                            h.eq_ignore_ascii_case("github.com")
                                || h.eq_ignore_ascii_case("gitlab.com")
                        }),
                    |body| body.child("连接 GitHub 或 GitLab 时请使用 git 用户。"),
                )
                .child(
                    row()
                        .child(button("agent-auth", "SSH 认证").on_click(
                            cx.listener(|this, _, _, cx| this.start_agent(Application::Ssh, cx)),
                        ))
                        .child(button("agent-git", "Git 签名").on_click(
                            cx.listener(|this, _, _, cx| this.start_agent(Application::Git, cx)),
                        )),
                );
        }
        card_group("SSH Agent", Some(glyph::KEY)).child(body)
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use crate::workflow_tests::{detail, field};

    #[test]
    fn identity_uses_only_native_key_material_and_unique_public_host_settings() {
        let key = bitwarden_ssh::generator::generate_sshkey(
            bitwarden_ssh::generator::KeyAlgorithm::Ed25519,
        )
        .unwrap();
        let private = Zeroizing::new(key.private_key);
        let mut d = detail();
        d.item_type = 5;
        d.fields = vec![
            field("公钥", &key.public_key, false, false),
            field("私钥", &private, true, false),
            field("指纹", &key.fingerprint, false, false),
            field("SSH 主机", "git.example.org", false, true),
            field("主机指纹", &key.fingerprint, false, true),
        ];
        assert!(identity(&d, Application::Ssh).is_ok());
        for i in 0..5 {
            d.fields[i].custom = !d.fields[i].custom;
            assert!(
                identity(&d, Application::Ssh).is_err(),
                "wrong origin at {i}"
            );
            d.fields[i].custom = !d.fields[i].custom;
        }
        d.fields.push(field("私钥", "unrelated", true, true));
        d.fields.push(field("公钥", "unrelated", false, true));
        d.fields.push(field("指纹", "unrelated", false, true));
        assert!(identity(&d, Application::Git).is_ok());
        d.fields
            .push(field("SSH 主机", "second.example.org", false, true));
        assert!(identity(&d, Application::Ssh).is_err());
    }
}
