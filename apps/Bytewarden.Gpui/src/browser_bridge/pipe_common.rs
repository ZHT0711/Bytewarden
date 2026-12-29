//! Platform-independent IPC server hub, native-messaging stdio relay, and
//! shared bridge integration test helpers.

use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use super::*;

pub(super) trait ClientWriter: Send + Sync + 'static {
    fn send(&self, payload: &[u8]) -> bool;
    fn close_on_exit(&self);
    fn cancel_on_stop(&self);
}

pub(super) struct BridgeHub<W> {
    stop_flag: Arc<AtomicBool>,
    clients: Arc<Mutex<Vec<Arc<W>>>>,
    client_count: Arc<AtomicUsize>,
    rejected: Arc<AtomicUsize>,
    last_rejection: Arc<Mutex<Option<&'static str>>>,
}

impl<W> Clone for BridgeHub<W> {
    fn clone(&self) -> Self {
        Self {
            stop_flag: self.stop_flag.clone(),
            clients: self.clients.clone(),
            client_count: self.client_count.clone(),
            rejected: self.rejected.clone(),
            last_rejection: self.last_rejection.clone(),
        }
    }
}

impl<W: ClientWriter> BridgeHub<W> {
    pub(super) fn new() -> Self {
        Self {
            stop_flag: Arc::new(AtomicBool::new(false)),
            clients: Arc::new(Mutex::new(Vec::new())),
            client_count: Arc::new(AtomicUsize::new(0)),
            rejected: Arc::new(AtomicUsize::new(0)),
            last_rejection: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.stop_flag.load(Ordering::Acquire)
    }

    pub(super) fn record_rejection(&self, reason: &'static str) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last) = self.last_rejection.lock() {
            *last = Some(reason);
        }
    }

    /// Every client owns a thread; a flood must not exhaust them.
    pub(super) fn at_capacity(&self) -> bool {
        self.clients
            .lock()
            .is_ok_and(|clients| clients.len() >= MAX_BRIDGE_CLIENTS)
    }

    pub(super) fn spawn_client<F>(
        &self,
        writer: Arc<W>,
        browser: String,
        inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
        mut read_frame: F,
    ) where
        F: FnMut() -> Option<Vec<u8>> + Send + 'static,
    {
        if let Ok(mut list) = self.clients.lock() {
            list.push(writer.clone());
            let len = list.len();
            self.client_count.store(len, Ordering::Release);
            let _ = inbound.unbounded_send(InboundBridgeEvent::ClientCount(len));
        }

        let hub = self.clone();
        std::thread::Builder::new()
            .name("bw-browser-client".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while !hub.is_stopped() {
                    let Some(frame) = read_frame() else {
                        break;
                    };
                    let Ok(req) = serde_json::from_slice::<WireRequest>(&frame) else {
                        continue;
                    };
                    let (tx, rx) = oneshot::channel::<Vec<u8>>();
                    if inbound
                        .unbounded_send(InboundBridgeEvent::Request {
                            request: req,
                            responder: tx,
                            browser: browser.clone(),
                        })
                        .is_err()
                    {
                        break;
                    }
                    if let Ok(reply) = futures::executor::block_on(rx)
                        && !writer.send(&reply)
                    {
                        break;
                    }
                }
                writer.close_on_exit();
                if let Ok(mut list) = hub.clients.lock() {
                    list.retain(|item| !Arc::ptr_eq(item, &writer));
                    let len = list.len();
                    hub.client_count.store(len, Ordering::Release);
                    let _ = inbound.unbounded_send(InboundBridgeEvent::ClientCount(len));
                }
            })
            .ok();
    }

    /// How many connections were refused since the server started, and why
    /// the most recent one was. Carries no data about the peer.
    pub(super) fn rejection_summary(&self) -> Option<(usize, &'static str)> {
        let rejected = self.rejected.load(Ordering::Relaxed);
        let last = self.last_rejection.lock().ok().and_then(|last| *last);
        Some((rejected, last?))
    }

    pub(super) fn client_count(&self) -> usize {
        self.client_count.load(Ordering::Acquire)
    }

    pub(super) fn broadcast(&self, payload: &[u8]) {
        let snapshot: Vec<Arc<W>> = self
            .clients
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        for client in snapshot {
            let _ = client.send(payload);
        }
    }

    pub(super) fn stop_with(&self, wake_accept: impl FnOnce()) {
        self.stop_flag.store(true, Ordering::Release);
        wake_accept();
        if let Ok(mut list) = self.clients.lock() {
            for client in list.drain(..) {
                client.cancel_on_stop();
            }
        }
        self.client_count.store(0, Ordering::Release);
    }
}

pub(super) trait RelayConnection {
    type Reader: Send + 'static;

    fn read_frame(reader: &mut Self::Reader) -> Option<Vec<u8>>;
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()>;
}

fn offline_state_changed_event() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "event",
        "event": "state_changed",
        "data": {
            "desktopRunning": false,
            "enabled": true,
            "session": "offline",
            "accountEmail": Value::Null,
            "helloEnabled": false,
            "biometricGate": false,
            "itemCount": 0,
        }
    }))
    .unwrap_or_default()
}

fn focus_desktop_request(req_id: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": req_id,
        "type": "focus_desktop",
        "payload": {}
    }))
    .unwrap_or_default()
}

fn offline_reply_frame(req_id: u64, kind: &str) -> Vec<u8> {
    if matches!(
        kind,
        "ping" | "get_status" | "launch_desktop" | "focus_desktop"
    ) {
        serde_json::to_vec(&json!({
            "id": req_id,
            "ok": true,
            "data": {
                "desktopRunning": false,
                "enabled": true,
                "session": "offline",
                "accountEmail": Value::Null,
                "helloEnabled": false,
                "biometricGate": false,
                "itemCount": 0,
            }
        }))
        .unwrap_or_default()
    } else {
        serde_json::to_vec(&json!({
            "id": req_id,
            "ok": false,
            "error": "desktopOffline",
            "message": "Bytewarden 桌面端未运行，请点击启动桌面端"
        }))
        .unwrap_or_default()
    }
}

pub(super) fn run_stdio_relay<C, Connect, Spawn>(
    mut connect: Connect,
    spawn_desktop: Spawn,
) -> io::Result<()>
where
    C: RelayConnection,
    Connect: FnMut() -> Option<(C, C::Reader)>,
    Spawn: Fn(),
{
    let stdout_mutex = Arc::new(Mutex::new(io::stdout()));

    let mut try_attach = |stdout_mutex: &Arc<Mutex<io::Stdout>>| -> Option<C> {
        let (writer, mut reader) = connect()?;
        let stdout_reader = stdout_mutex.clone();
        std::thread::Builder::new()
            .name("bw-relay-reader".into())
            .stack_size(192 * 1024)
            .spawn(move || {
                while let Some(frame) = C::read_frame(&mut reader) {
                    let Ok(mut out) = stdout_reader.lock() else {
                        break;
                    };
                    if write_native_frame(&mut *out, &frame).is_err() {
                        break;
                    }
                }
                // Notify browser immediately if Desktop exited while the browser stayed open.
                if let Ok(mut out) = stdout_reader.lock() {
                    let offline = offline_state_changed_event();
                    let _ = write_native_frame(&mut *out, &offline);
                }
            })
            .ok()?;
        Some(writer)
    };

    let mut active = try_attach(&stdout_mutex);

    let mut stdin = io::stdin().lock();
    while let Some(frame) = read_native_frame(&mut stdin)? {
        if let Some(conn) = active.as_mut()
            && conn.write_frame(&frame).is_ok()
        {
            continue;
        }
        // Try immediate reconnect in case Desktop was started separately.
        active = try_attach(&stdout_mutex);
        if let Some(conn) = active.as_mut()
            && conn.write_frame(&frame).is_ok()
        {
            continue;
        }

        // Desktop is offline: answer `get_status` / `launch_desktop` directly from the relay.
        let parsed = serde_json::from_slice::<WireRequest>(&frame).ok();
        let req_id = parsed.as_ref().map_or(0, |r| r.id);
        let kind = parsed.as_ref().map_or("", |r| r.kind.as_str());
        if matches!(kind, "launch_desktop" | "focus_desktop") {
            spawn_desktop();
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(200));
                active = try_attach(&stdout_mutex);
                if active.is_some() {
                    break;
                }
            }
            if let Some(conn) = active.as_mut() {
                let focus_req = focus_desktop_request(req_id);
                if conn.write_frame(&focus_req).is_ok() {
                    continue;
                }
            }
        }

        let offline_reply = offline_reply_frame(req_id, kind);
        if let Ok(mut out) = stdout_mutex.lock() {
            write_native_frame(&mut *out, &offline_reply)?;
        }
    }
    Ok(())
}

#[cfg(all(test, any(unix, windows)))]
pub(super) mod test_helpers {
    use super::*;

    pub trait TestPipeClient {
        fn write_frame(&mut self, payload: &[u8]) -> io::Result<()>;
        fn read_frame(&mut self) -> io::Result<Vec<u8>>;
    }

    pub fn assert_bridge_rpc_and_realtime_broadcast<C: TestPipeClient>(
        browser_name: &str,
        connect: impl FnOnce(&str) -> C,
    ) {
        let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
        let pipe_name = pipe_name_for_scope(&tag);
        let (tx, mut rx) = mpsc::unbounded();
        let expected_browser = browser_name.to_owned();
        let verifier_browser = expected_browser.clone();
        let server = ipc_pipe::BridgeServer::start_with(
            &pipe_name,
            tx,
            Arc::new(move |_| PeerVerdict::Trusted {
                browser: verifier_browser.clone(),
            }),
        )
        .expect("bridge server starts");

        let responder_handle = std::thread::spawn(move || {
            while let Some(ev) = futures::executor::block_on(rx.next()) {
                if let InboundBridgeEvent::Request {
                    request,
                    responder,
                    browser,
                } = ev
                {
                    // The verified browser travels with every request.
                    assert_eq!(browser, expected_browser);
                    let out = serde_json::to_vec(&json!({
                        "id": request.id,
                        "ok": true,
                        "echo": request.kind,
                    }))
                    .unwrap();
                    let _ = responder.send(out);
                    break;
                }
            }
        });

        let mut client = connect(&pipe_name);
        let req_bytes = serde_json::to_vec(&json!({
            "id": 7,
            "type": "ping",
            "payload": {}
        }))
        .unwrap();
        client
            .write_frame(&req_bytes)
            .expect("client writes request");
        let reply_bytes = client.read_frame().expect("client reads reply");
        let reply: Value = serde_json::from_slice(&reply_bytes).unwrap();
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["echo"], "ping");

        // Verify server-initiated push broadcast (`state_changed`) arrives immediately.
        let push_bytes = serde_json::to_vec(&json!({
            "type": "event",
            "event": "state_changed",
            "data": { "session": "locked" }
        }))
        .unwrap();
        server.broadcast(&push_bytes);
        let pushed = client.read_frame().expect("client reads broadcast");
        let pushed_json: Value = serde_json::from_slice(&pushed).unwrap();
        assert_eq!(pushed_json["event"], "state_changed");
        assert_eq!(pushed_json["data"]["session"], "locked");

        responder_handle.join().unwrap();
        server.stop();
    }

    pub fn assert_bridge_disconnects_non_browser_client<C: TestPipeClient>(
        connect: impl FnOnce(&str) -> C,
    ) {
        let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
        let pipe_name = pipe_name_for_scope(&tag);
        let (tx, mut rx) = mpsc::unbounded();
        // The production verifier. This test binary is its own image, so
        // only the "started by a known browser" rule can reject it.
        let server = ipc_pipe::BridgeServer::start(&pipe_name, tx).expect("bridge server starts");

        // Answer any request that reaches the application, so a regression
        // fails the assertion below instead of blocking the client read.
        let responder_handle = std::thread::spawn(move || {
            while let Some(ev) = futures::executor::block_on(rx.next()) {
                if let InboundBridgeEvent::Request {
                    request, responder, ..
                } = ev
                {
                    let _ = responder.send(
                        serde_json::to_vec(&json!({ "id": request.id, "ok": true })).unwrap(),
                    );
                }
            }
        });

        let mut client = connect(&pipe_name);
        let req_bytes = serde_json::to_vec(&json!({
            "id": 8,
            "type": "get_credentials",
            "payload": {}
        }))
        .unwrap();
        // The server may disconnect before the request is even written.
        let _ = client.write_frame(&req_bytes);
        let reply = client.read_frame();
        assert!(
            reply.is_err(),
            "a client that is not the native-host relay must not be answered"
        );
        assert_eq!(server.rejection_summary(), Some((1, "parentNotBrowser")));
        drop(client);
        server.stop();
        responder_handle.join().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_payloads_preserve_expected_schema_and_messages() {
        let event: Value = serde_json::from_slice(&offline_state_changed_event()).unwrap();
        assert_eq!(event["type"], "event");
        assert_eq!(event["event"], "state_changed");
        assert_eq!(event["data"]["desktopRunning"], false);
        assert_eq!(event["data"]["enabled"], true);
        assert_eq!(event["data"]["session"], "offline");
        assert_eq!(event["data"]["accountEmail"], Value::Null);
        assert_eq!(event["data"]["helloEnabled"], false);
        assert_eq!(event["data"]["biometricGate"], false);
        assert_eq!(event["data"]["itemCount"], 0);

        for kind in ["ping", "get_status", "launch_desktop", "focus_desktop"] {
            let status: Value = serde_json::from_slice(&offline_reply_frame(42, kind)).unwrap();
            assert_eq!(status["id"], 42);
            assert_eq!(status["ok"], true);
            assert_eq!(status["data"]["session"], "offline");
            assert_eq!(status["data"]["desktopRunning"], false);
        }

        let err: Value =
            serde_json::from_slice(&offline_reply_frame(99, "get_credentials")).unwrap();
        assert_eq!(err["id"], 99);
        assert_eq!(err["ok"], false);
        assert_eq!(err["error"], "desktopOffline");
        assert_eq!(err["message"], "Bytewarden 桌面端未运行，请点击启动桌面端");

        let focus: Value = serde_json::from_slice(&focus_desktop_request(11)).unwrap();
        assert_eq!(focus["id"], 11);
        assert_eq!(focus["type"], "focus_desktop");
        assert_eq!(focus["payload"], json!({}));
    }
}
