//! Deterministic approval races on GPUI's isolated platform; no real vault or clipboard.
use super::*;
use gpui::{Entity, EntityId, TestAppContext};

#[test]
fn browser_payload_uses_only_native_fields_even_when_labels_collide() {
    use crate::workflow_tests::{detail, field};
    let mut login = detail();
    login.fields = vec![
        field("用户名", "custom-user", false, true),
        field("密码", "custom-password", true, true),
        field("用户名", "actual-user", false, false),
    ];
    let payload = browser_payload(login);
    assert!(payload.username.as_str() == "actual-user");
    assert!(payload.password.is_empty());
    for (kind, label, key, missing) in [
        (3, "卡号", "number", "安全码"),
        (4, "邮箱", "email", "电话"),
    ] {
        let mut profile = detail();
        profile.item_type = kind;
        profile.fields = vec![
            field(label, "native", kind == 3, false),
            field(label, "unrelated", true, true),
            field(missing, "unrelated", false, true),
        ];
        let payload = browser_payload(profile);
        let fields = payload.profile_fields.as_ref().unwrap();
        assert!(fields.len() == 1 && fields[key] == "native");
    }
}

fn open_approval(
    view: &mut VaultPreview,
    cx: &mut Context<VaultPreview>,
) -> (
    EntityId,
    Entity<Input>,
    oneshot::Receiver<Result<SecretPayload, String>>,
) {
    view.settings.browser_integration = true;
    let scope = view
        .browser_access_scope()
        .expect("synthetic vault is ready");
    let password_input = cx.new(|cx| Input::new("synthetic master password", true, cx));
    password_input.update(cx, |input, cx| input.set("synthetic-input", cx));
    let (reply, receiver) = oneshot::channel();
    let id = password_input.entity_id();
    view.browser_bridge.pending_approval = Some(PendingBrowserApproval {
        scope,
        item_id: "same-synthetic-item".into(),
        item_name: "synthetic".into(),
        username: "synthetic-user".into(),
        origin: "https://good.example".into(),
        browser: "firefox.exe".into(),
        action_label: "自动填充登录凭据",
        needs_password: true,
        password_input: password_input.clone(),
        error: None,
        busy: true,
        reply: Some(reply),
        write: None,
    });
    (id, password_input, receiver)
}

/// What the extension is waiting for while a write is being allowed.
type WriteReply = oneshot::Receiver<Result<String, (String, String)>>;

fn open_write_approval(
    view: &mut VaultPreview,
    cx: &mut Context<VaultPreview>,
) -> (EntityId, WriteReply) {
    view.settings.browser_integration = true;
    let scope = view
        .browser_access_scope()
        .expect("synthetic vault is ready");
    let password_input = cx.new(|cx| Input::new("unused for a write", true, cx));
    let (reply, receiver) = oneshot::channel();
    let id = password_input.entity_id();
    view.browser_bridge.pending_approval = Some(PendingBrowserApproval {
        scope,
        item_id: String::new(),
        item_name: "synthetic new login".into(),
        username: "synthetic-user".into(),
        origin: "https://good.example".into(),
        browser: "firefox.exe".into(),
        action_label: "保存新登录项",
        needs_password: false,
        password_input,
        error: None,
        busy: false,
        reply: None,
        write: Some(Box::new(BrowserWrite {
            request: BrowserWriteRequest::Create {
                name: "synthetic new login".into(),
                username: Zeroizing::new("synthetic-user".into()),
                password: Zeroizing::new("synthetic-new-secret".into()),
                uri: "https://good.example".into(),
                totp: Zeroizing::default(),
            },
            reply: Some(reply),
        })),
    });
    (id, receiver)
}

fn synthetic_secret() -> SecretPayload {
    SecretPayload {
        username: Zeroizing::new("synthetic-user".into()),
        password: Zeroizing::new("synthetic-secret".into()),
        totp: None,
        totp_remaining: None,
        profile_fields: None,
    }
}

#[gpui::test]
fn cancelled_approval_cannot_complete_or_modify_a_new_approval(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (old_id, old_input, mut old_reply) = open_approval(view, cx);
        view.cancel_browser_approval(cx);
        assert_eq!(old_input.read(cx).value(), "");
        assert!(matches!(old_reply.try_recv().unwrap(), Some(Err(_))));

        let (new_id, new_input, mut new_reply) = open_approval(view, cx);
        assert_ne!(old_id, new_id);
        view.finish_browser_approval(old_id, Ok(synthetic_secret()), cx);
        view.finish_browser_approval(old_id, Err("old error".into()), cx);
        let modal = view.browser_bridge.pending_approval.as_ref().unwrap();
        assert_eq!(modal.password_input.entity_id(), new_id);
        assert!(modal.busy);
        assert!(modal.error.is_none());
        assert_eq!(new_input.read(cx).value(), "synthetic-input");
        assert!(new_reply.try_recv().unwrap().is_none());
    });
}

#[gpui::test]
fn changed_access_scope_discards_secrets_and_clears_the_password(gpui: &mut TestAppContext) {
    for change in [
        "account",
        "generation",
        "busy",
        "lock",
        "close",
        "disabled",
        "transition",
        "overview",
    ] {
        let (view, cx) = crate::workflow_tests::window(gpui);
        view.update(cx, |view, cx| {
            crate::workflow_tests::ready(view);
            let (id, input, mut reply) = open_approval(view, cx);
            match change {
                "account" => view.client.accounts[0].id = "other-synthetic-account".into(),
                "generation" => view.client.generation = view.client.generation.wrapping_add(1),
                "busy" => view.client.busy = Some("synthetic operation"),
                "lock" => view.lock_queued = true,
                "close" => view.closing = true,
                "disabled" => view.settings.browser_integration = false,
                "transition" => view.client.session_transition_pending = true,
                "overview" => view.client.clear_overview(),
                _ => unreachable!(),
            }
            view.finish_browser_approval(id, Ok(synthetic_secret()), cx);
            assert!(view.browser_bridge.pending_approval.is_none(), "{change}");
            assert_eq!(input.read(cx).value(), "", "{change}");
            assert!(
                matches!(reply.try_recv().unwrap(), Some(Err(_))),
                "{change}"
            );
        });
    }
}

#[gpui::test]
fn current_approval_can_retry_and_deliver_only_its_own_result(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (id, input, mut reply) = open_approval(view, cx);
        view.finish_browser_approval(id, Err("synthetic verification failure".into()), cx);
        let modal = view.browser_bridge.pending_approval.as_ref().unwrap();
        assert!(!modal.busy);
        assert_eq!(
            modal.error.as_deref(),
            Some("synthetic verification failure")
        );
        assert!(reply.try_recv().unwrap().is_none());

        view.finish_browser_approval(id, Ok(synthetic_secret()), cx);
        assert!(view.browser_bridge.pending_approval.is_none());
        assert_eq!(input.read(cx).value(), "");
        let Some(Ok(secret)) = reply.try_recv().unwrap() else {
            panic!("the current approval must receive its own result");
        };
        assert_eq!(secret.password.as_str(), "synthetic-secret");
    });
}

#[gpui::test]
fn clearing_account_view_cancels_pending_browser_approval(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (id, input, mut reply) = open_approval(view, cx);
        view.clear_account_view(cx);
        assert!(view.browser_bridge.pending_approval.is_none());
        assert_eq!(input.read(cx).value(), "");
        assert!(matches!(reply.try_recv().unwrap(), Some(Err(_))));
        view.finish_browser_approval(id, Ok(synthetic_secret()), cx);
        assert!(view.browser_bridge.pending_approval.is_none());
    });
}

#[gpui::test]
fn approving_after_account_change_cancels_before_decryption(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (_, input, mut reply) = open_approval(view, cx);
        view.browser_bridge.pending_approval.as_mut().unwrap().busy = false;
        view.client.accounts[0].id = "other-synthetic-account".into();
        view.approve_browser_request(cx);
        assert!(view.browser_bridge.pending_approval.is_none());
        assert_eq!(input.read(cx).value(), "");
        assert!(matches!(reply.try_recv().unwrap(), Some(Err(_))));
    });
}

#[gpui::test]
fn restarting_integration_invalidates_access_even_if_the_account_is_unchanged(
    gpui: &mut TestAppContext,
) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        view.settings.browser_integration = true;
        let before = view.browser_access_scope().unwrap();
        let (id, input, mut reply) = open_approval(view, cx);
        view.settings.browser_integration = false;
        view.stop_browser_bridge(cx);
        view.settings.browser_integration = true;
        let after = view.browser_access_scope().unwrap();
        assert_eq!(before.account_id, after.account_id);
        assert_eq!(before.generation, after.generation);
        assert_ne!(before.bridge_generation, after.bridge_generation);
        view.finish_browser_approval(id, Ok(synthetic_secret()), cx);
        assert!(view.browser_bridge.pending_approval.is_none());
        assert_eq!(input.read(cx).value(), "");
        assert!(matches!(reply.try_recv().unwrap(), Some(Err(_))));
    });
}

#[gpui::test]
fn a_write_is_never_answered_until_it_is_allowed_in_the_dialog(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (id, mut reply) = open_write_approval(view, cx);
        assert!(
            reply.try_recv().unwrap().is_none(),
            "nothing is written yet"
        );

        view.finish_browser_write(
            id,
            Err(("validation".into(), "synthetic failure".into())),
            cx,
        );
        let modal = view.browser_bridge.pending_approval.as_ref().unwrap();
        assert!(!modal.busy, "a failed write can be retried or refused");
        assert_eq!(modal.error.as_deref(), Some("synthetic failure"));

        let overview = view.client.overview.clone().expect("synthetic overview");
        let mutation = desktop::Mutation {
            overview: Some(overview),
            delta: None,
            id: Some("synthetic-new-id".into()),
        };
        view.finish_browser_write(id, Ok(("synthetic-new-id".into(), mutation)), cx);
        assert!(view.browser_bridge.pending_approval.is_none());
        let Some(Ok(written)) = reply.try_recv().unwrap() else {
            panic!("an allowed write must answer with the new item");
        };
        assert_eq!(written, "synthetic-new-id");
    });
}

#[gpui::test]
fn a_cancelled_in_flight_write_requires_sync(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (_, mut reply) = open_write_approval(view, cx);
        view.browser_bridge.pending_approval.as_mut().unwrap().busy = true;
        view.cancel_browser_approval(cx);
        assert!(view.client.write_guard);
        assert_eq!(
            reply.try_recv().unwrap().unwrap().unwrap_err().0,
            "writeUncertain"
        );
    });
}

#[test]
fn password_change_requires_the_approved_revision() {
    assert!(check_approved_revision(Some("one"), Some("one")).is_ok());
    for versions in [
        (None, None),
        (Some(""), Some("")),
        (Some("one"), Some("two")),
    ] {
        assert_eq!(
            check_approved_revision(versions.0, versions.1)
                .unwrap_err()
                .0,
            "conflict"
        );
    }
}

#[gpui::test]
fn uncertain_browser_writes_close_approval_and_block_resubmission(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        for code in [
            "conflict",
            "notSynced",
            "writeUncertain",
            "timedOut",
            "cancelled",
        ] {
            crate::workflow_tests::ready(view);
            view.client.write_guard = false;
            let (id, mut reply) = open_write_approval(view, cx);
            view.finish_browser_write(id, Err((code.into(), "synthetic issue".into())), cx);
            assert!(view.client.write_guard);
            assert_eq!(
                view.client.overview_error.as_deref(),
                Some("synthetic issue")
            );
            assert!(view.browser_bridge.pending_approval.is_none());
            assert_eq!(reply.try_recv().unwrap().unwrap().unwrap_err().0, code);
            let (_, mut retry) = open_write_approval(view, cx);
            view.approve_browser_request(cx);
            assert_eq!(
                retry.try_recv().unwrap().unwrap().unwrap_err().0,
                "notSynced"
            );
            assert!(view.browser_bridge.pending_approval.is_none());
        }
    });
}

#[gpui::test]
fn a_refused_or_superseded_write_cannot_reach_the_vault(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        let (old_id, mut old_reply) = open_write_approval(view, cx);
        view.cancel_browser_approval(cx);
        assert!(matches!(
            old_reply.try_recv().unwrap(),
            Some(Err((_, ref message))) if message.contains("拒绝")
        ));

        let (new_id, mut new_reply) = open_write_approval(view, cx);
        assert_ne!(old_id, new_id);
        let overview = view.client.overview.clone().unwrap();
        let stale_old = desktop::Mutation {
            overview: Some(overview.clone()),
            delta: None,
            id: Some("stale".into()),
        };
        view.finish_browser_write(old_id, Ok(("stale".into(), stale_old)), cx);
        view.finish_browser_write(old_id, Err(("validation".into(), "stale".into())), cx);
        let modal = view.browser_bridge.pending_approval.as_ref().unwrap();
        assert_eq!(modal.password_input.entity_id(), new_id);
        assert!(
            modal.error.is_none(),
            "a superseded result is dropped, not shown"
        );
        assert!(new_reply.try_recv().unwrap().is_none());

        // Locking or switching accounts while the dialog is open voids it.
        view.client.accounts[0].id = "other-synthetic-account".into();
        let stale_new = desktop::Mutation {
            overview: Some(overview),
            delta: None,
            id: Some("stale".into()),
        };
        view.finish_browser_write(new_id, Ok(("stale".into(), stale_new)), cx);
        assert!(view.browser_bridge.pending_approval.is_none());
        assert!(matches!(new_reply.try_recv().unwrap(), Some(Err(_))));
    });
}

#[gpui::test]
fn hello_fill_is_scoped_and_excludes_ambiguous_or_protected_items(gpui: &mut TestAppContext) {
    let (view, cx) = crate::workflow_tests::window(gpui);
    view.update(cx, |view, cx| {
        crate::workflow_tests::ready(view);
        view.settings.browser_integration = true;
        let page = "https://login.example/auth";
        let browser = "firefox.exe";
        let scope = view.browser_access_scope().unwrap();
        let mut items = view.client.overview.as_ref().unwrap().items.clone();
        for item in &mut items {
            item.website_host = Some("login.example".into());
        }
        assert!(single_login(&items, "https://other.example/").is_none());
        let item = single_login(&items, page).unwrap();
        let ticket = uuid::Uuid::new_v4();
        let mut grant = HelloFill {
            scope: scope.clone(),
            page: page.into(),
            browser: browser.into(),
            item_id: item.id.clone(),
            ticket,
            start: std::time::Instant::now(),
        };
        let key = ticket.to_string();
        assert!(grant.permits(&scope, browser, page, &key, item));
        assert!(!grant.permits(&scope, "other", page, &key, item));
        assert!(!grant.permits(&scope, browser, page, "bad", item));
        assert!(!grant.permits(&scope, browser, "https://login.example/other", &key, item));
        assert!(!grant.permits(&scope, browser, page, &key, &items[1]));
        view.invalidate_browser_access(cx);
        assert!(!grant.permits(
            &view.browser_access_scope().unwrap(),
            browser,
            page,
            &key,
            item
        ));
        grant.start -= std::time::Duration::from_secs(30);
        assert!(!grant.permits(&scope, browser, page, &key, item));
        items[1].archived = false;
        assert!(single_login(&items, page).is_none());
        items[1].deleted = true;
        items[0].reprompt = true;
        assert!(single_login(&items, page).is_none());
        grant.start = std::time::Instant::now();
        assert!(!grant.permits(&scope, browser, page, &key, &items[0]));
    });
}
