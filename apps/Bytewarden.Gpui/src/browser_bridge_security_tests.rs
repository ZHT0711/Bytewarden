//! Deterministic approval races on GPUI's isolated platform; no real vault or clipboard.
use super::*;
use gpui::{Entity, EntityId, TestAppContext};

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
        origin_host: "good.example".into(),
        action_label: "自动填充登录凭据",
        needs_password: true,
        password_input: password_input.clone(),
        error: None,
        busy: true,
        reply: Some(reply),
    });
    (id, password_input, receiver)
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
