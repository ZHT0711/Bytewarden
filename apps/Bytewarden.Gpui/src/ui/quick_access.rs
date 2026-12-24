//! Scoped reads from Quick Access. A developer picker lives only between
//! explicit authorization and one choice, cancellation or loss of focus.
use std::time::Instant;

use bytewarden_core::desktop::{self, LoginField, Request, Session};
use gpui::{AnyWindowHandle, Context, Entity, FocusHandle, ScrollHandle, Window, prelude::*};
use zeroize::Zeroizing;

use super::palette::PaletteAction;
use crate::{VaultPreview, client::status_text, input::Input};

#[path = "field_picker.rs"]
mod field_picker;
use field_picker::Picker;

#[cfg(all(test, feature = "test-support"))]
#[path = "quick_access_tests.rs"]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickField {
    Login(LoginField),
    Developer,
}

impl From<LoginField> for QuickField {
    fn from(field: LoginField) -> Self {
        Self::Login(field)
    }
}

enum ReadResult {
    Login(Option<desktop::LoginValue>),
    Developer(desktop::DeveloperFields),
}

pub struct QuickAccess {
    pub(super) password: Entity<Input>,
    pub(super) return_focus: Option<FocusHandle>,
    pub scroll: ScrollHandle,
    pub window: Option<AnyWindowHandle>,
    pub(super) feedback: Option<String>,
    pub(super) verifying: bool,
    pub(super) wait_enter_release: bool,
    pending: Option<(Target, QuickField)>,
    picker: Option<Box<Picker>>,
    // Retain the generation after a successful read until the picker closes.
    // A completed read must not be cancelled as if it were still a worker.
    request: Option<Request>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Target {
    account: String,
    generation: u64,
    index: usize,
    id: String,
    revision: String,
    item_type: u8,
    reprompt: bool,
}

impl Target {
    pub(super) fn developer(&self) -> bool {
        matches!(self.item_type, 2 | 5)
    }
}

impl QuickAccess {
    pub(super) fn new(cx: &mut Context<VaultPreview>) -> Self {
        Self {
            password: cx.new(|cx| Input::new("主密码", true, cx)),
            return_focus: None,
            scroll: ScrollHandle::new(),
            window: None,
            feedback: None,
            verifying: false,
            wait_enter_release: false,
            pending: None,
            picker: None,
            request: None,
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.request.is_some() && !self.picking()
    }

    pub(crate) fn picking(&self) -> bool {
        self.picker.is_some()
    }

    fn take_password(&self, cx: &mut Context<VaultPreview>) -> Zeroizing<String> {
        self.password.update(cx, |input, cx| {
            let secret = input.take(cx);
            input.set_read_only(!secret.is_empty(), cx);
            secret
        })
    }

    fn reset_password(&self, cx: &mut Context<VaultPreview>) {
        self.password.update(cx, |input, cx| {
            input.set("", cx);
            input.set_read_only(false, cx);
        });
    }

    pub(crate) fn reprompt(&self) -> Option<(usize, QuickField)> {
        self.pending
            .as_ref()
            .filter(|_| self.verifying)
            .map(|(target, field)| (target.index, *field))
    }
}

pub(super) fn field_label(field: LoginField) -> &'static str {
    match field {
        LoginField::Username => "用户名",
        LoginField::Password => "密码",
        LoginField::Totp => "验证码",
        LoginField::Website => "网页",
    }
}

impl VaultPreview {
    fn quick_context_available(&self) -> bool {
        !self.closing
            && self.client.initialized
            && !self.client.session_transition_pending
            && self.navigation_available()
            && !self.passkeys.has_modal()
            && !self.browser_bridge.has_modal()
            && !self.folders.has_form()
    }

    pub(super) fn quick_access_available(&self) -> bool {
        self.client.ready() && self.quick_context_available()
    }

    fn palette_handle(&self) -> AnyWindowHandle {
        self.ui.quick.window.unwrap_or(self.window_handle)
    }

    // Native removal is deferred. A final event from the old popup must not
    // submit or dismiss the palette that now belongs to another window.
    pub(super) fn owns_palette_window(&self, window: &Window) -> bool {
        self.ui.palette_open
            && self.palette_handle().window_id() == window.window_handle().window_id()
    }

    pub(super) fn quick_target(&self, action: &PaletteAction) -> Option<Target> {
        let PaletteAction::OpenItem(index) = *action else {
            return None;
        };
        if self.client.state() != Session::Unlocked {
            return None;
        }
        let item = self.client.overview.as_ref()?.items.get(index)?;
        if !matches!(item.item_type, 1 | 2 | 5)
            || item.deleted
            || item.restricted
            || (item.item_type != 1 && item.archived)
        {
            return None;
        }
        Some(Target {
            account: self.client.active()?.id.clone(),
            generation: self.client.overview_generation,
            index,
            id: item.id.clone(),
            revision: item.revision_date.clone(),
            item_type: item.item_type,
            reprompt: item.reprompt,
        })
    }

    /// Check the very row that will be rendered, before using its title for
    /// either a password prompt or an already decrypted list of fields.
    pub(super) fn revoke_stale_quick_field(
        &mut self,
        visible: Option<&Target>,
        cx: &mut Context<Self>,
    ) -> bool {
        let quick = &self.ui.quick;
        let Some((target, _)) = &quick.pending else {
            return false;
        };
        // run() marks the client busy before the first redraw. Only our own
        // in-flight read can account for that busy state, never another job.
        let owned = if quick.busy() {
            self.client.pending == quick.request
        } else {
            self.client.ready()
        };
        if self.ui.palette_open
            && self.quick_context_available()
            && owned
            && visible == Some(target)
            && quick.request.is_none_or(Request::is_current)
        {
            return false;
        }
        self.dismiss_quick_access(cx);
        true
    }

    fn same_quick_target(&mut self, target: &Target, cx: &Context<Self>) -> bool {
        if !self.ui.palette_open
            || !self.quick_access_available()
            || !self.ui.palette_input.read(cx).committed()
        {
            return false;
        }
        // Compare both the visible result and stable identity. An overview
        // refresh may keep the same row index while replacing the login.
        let entries = self.collect_palette_entries();
        let selected = self
            .ui
            .palette_selected
            .min(entries.len().saturating_sub(1));
        entries
            .get(selected)
            .and_then(|entry| self.quick_target(&entry.action))
            .as_ref()
            == Some(target)
    }

    pub(crate) fn cancel_quick_field(&mut self, cx: &mut Context<Self>) {
        let quick = &mut self.ui.quick;
        if let Some(request) = quick.request.take()
            && self.client.pending == Some(request)
        {
            request.cancel();
        }
        if quick.verifying {
            quick.reset_password(cx);
        }
        quick.pending = None;
        if let Some(picker) = quick.picker.take() {
            picker.input.update(cx, |input, cx| input.set("", cx));
        }
        quick.verifying = false;
        quick.wait_enter_release = false;
        quick.feedback = None;
    }

    pub(crate) fn dismiss_quick_access(&mut self, cx: &mut Context<Self>) {
        if !self.ui.palette_open && self.ui.quick.window.is_none() {
            return;
        }
        self.cancel_quick_field(cx);
        self.ui.palette_open = false;
        self.ui.palette_spring.snap(0., Instant::now());
        self.ui.palette_query.clear();
        self.ui.palette_selected = 0;
        self.ui
            .palette_input
            .update(cx, |input, cx| input.set("", cx));
        if let Some(handle) = self.ui.quick.window.take() {
            cx.defer(move |cx| {
                let _ = handle.update(cx, |_, window, _| window.remove_window());
            });
        } else if let Some(focus) = self.ui.quick.return_focus.take() {
            let handle = self.window_handle;
            let owner = cx.weak_entity();
            cx.defer(move |cx| {
                let Some(owner) = owner.upgrade() else { return };
                let view = owner.read(cx);
                if view.ui.palette_open || !view.quick_context_available() {
                    return;
                }
                let _ = handle.update(cx, |_, window, _| focus.focus(window));
            });
        }
        cx.notify();
    }

    pub(super) fn start_quick_field(
        &mut self,
        target: Option<&Target>,
        field: impl Into<QuickField>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = target else { return };
        let field = field.into();
        if !self.owns_palette_window(window)
            || target.developer() != matches!(field, QuickField::Developer)
            || self.ui.quick.pending.is_some()
            || !self.same_quick_target(target, cx)
        {
            return;
        }
        self.ui.quick.feedback = None;
        self.ui.quick.pending = Some((target.clone(), field));
        if target.reprompt {
            self.ui.quick.verifying = true;
            self.ui.quick.password.read(cx).focus(window);
            cx.notify();
        } else {
            self.read_quick_field(Zeroizing::default(), cx);
        }
    }

    pub(super) fn verify_quick_field(&mut self, cx: &mut Context<Self>) {
        if !self.ui.quick.verifying
            || self.ui.quick.busy()
            || !self.ui.quick.password.read(cx).committed()
        {
            return;
        }
        let secret = self.ui.quick.take_password(cx);
        if secret.is_empty() {
            self.ui.quick.feedback = Some("请输入主密码".into());
            cx.notify();
            return;
        }
        self.read_quick_field(secret, cx);
    }

    fn read_quick_field(&mut self, secret: Zeroizing<String>, cx: &mut Context<Self>) {
        let Some((target, field)) = self.ui.quick.pending.clone() else {
            return;
        };
        if !self.same_quick_target(&target, cx) {
            self.dismiss_quick_access(cx);
            return;
        }
        let req = Request::begin();
        self.ui.quick.request = Some(req);
        self.ui.quick.feedback = None;
        let requested = target.clone();
        self.run(
            "正在读取条目",
            Some(req),
            cx,
            move || match field {
                QuickField::Login(field) => req
                    .quick_login(&requested.account, &requested.id, &secret, field)
                    .map(ReadResult::Login),
                QuickField::Developer => req
                    .quick_developer(
                        &requested.account,
                        &requested.id,
                        &secret,
                        &requested.revision,
                    )
                    .map(ReadResult::Developer),
            },
            move |this, result, cx| {
                if this.ui.quick.request != Some(req) {
                    return;
                }
                if !req.is_current() || !this.same_quick_target(&target, cx) {
                    this.dismiss_quick_access(cx);
                    return;
                }
                this.finish_quick_field(field, req, result, cx);
            },
        );
    }

    fn finish_quick_field(
        &mut self,
        field: QuickField,
        request: Request,
        result: Result<ReadResult, desktop::Error>,
        cx: &mut Context<Self>,
    ) {
        if self.ui.quick.verifying {
            self.ui.quick.reset_password(cx);
        }
        let message = match result {
            Ok(ReadResult::Developer(fields)) if !fields.choices().is_empty() => {
                self.open_field_picker(request, fields, cx);
                return;
            }
            Ok(ReadResult::Developer(_)) => "此条目没有可安全复制的单个字段。".into(),
            Ok(ReadResult::Login(Some(value))) => match value.into_current() {
                Some(value) => {
                    let QuickField::Login(field) = field else {
                        return;
                    };
                    let label = field_label(field);
                    if field == LoginField::Website {
                        self.dismiss_quick_access(cx);
                        cx.open_url(&value);
                        return;
                    }
                    if self.try_copy_protected(value, "quick-access", label, cx) {
                        self.dismiss_quick_access(cx);
                        return;
                    }
                    "无法使用安全剪贴板".into()
                }
                None => "验证码已过期，请重试".into(),
            },
            Ok(ReadResult::Login(None)) => match field {
                QuickField::Login(field) => format!("此登录项没有可用的{}", field_label(field)),
                QuickField::Developer => return,
            },
            Err(err) if matches!(err.code(), "passwordRequired" | "wrongPassword") => {
                self.ui.quick.request = None;
                self.ui.quick.verifying = true;
                self.ui.quick.feedback = Some(status_text(&err));
                self.focus_quick_input(cx);
                return;
            }
            Err(err) => status_text(&err),
        };
        self.cancel_quick_field(cx);
        self.ui.quick.feedback = Some(message);
        self.focus_quick_input(cx);
    }

    fn quick_input(&self) -> &Entity<Input> {
        if self.ui.quick.verifying {
            &self.ui.quick.password
        } else if let Some(picker) = &self.ui.quick.picker {
            &picker.input
        } else {
            &self.ui.palette_input
        }
    }

    fn focus_quick_input(&self, cx: &mut Context<Self>) {
        let handle = self.palette_handle();
        let input = self.quick_input().clone();
        let owner = cx.weak_entity();
        cx.defer(move |cx| {
            let Some(owner) = owner.upgrade() else { return };
            let view = owner.read(cx);
            if !view.ui.palette_open
                || view.palette_handle().window_id() != handle.window_id()
                || view.quick_input() != &input
            {
                return;
            }
            let _ = handle.update(cx, |_, window, cx| input.read(cx).focus(window));
        });
    }
}
