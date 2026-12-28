//! Unix domain socket IPC transport and stdio native-messaging relay.

use std::{
    fs::DirBuilder,
    io,
    net::Shutdown,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use super::*;

fn ensure_secure_socket_parent(socket_path: &Path) -> Result<(), String> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| "无效的 Unix Socket 路径".to_owned())?;
    if !parent.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(parent)
            .map_err(|e| format!("无法创建桥接运行时目录：{e}"))?;
    }
    let meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("读取桥接运行时目录元数据失败：{e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("桥接运行时目录不是合法的独立目录".into());
    }
    let own_uid = unsafe { libc::geteuid() };
    if meta.uid() != own_uid {
        return Err("桥接运行时目录归属 UID 不匹配".into());
    }
    let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

/// The client has to belong to this user and pass the injected verifier.
/// The PID comes from the kernel, not from the peer.
fn client_verdict(stream: &UnixStream, verifier: &PeerVerifier) -> PeerVerdict {
    match peer::peer_credentials(stream) {
        Some((pid, uid)) if uid == unsafe { libc::geteuid() } => verifier(pid),
        _ => PeerVerdict::Untrusted("uidMismatch"),
    }
}

/// The desktop gets PINs, submitted passwords and clipboard text, so a
/// socket created by some other program must not see any of it.
fn socket_server_is_our_image(stream: &UnixStream, reference: &peer::ReferenceImage) -> bool {
    peer::peer_credentials(stream)
        .filter(|(_, uid)| *uid == unsafe { libc::geteuid() })
        .is_some_and(|(pid, _)| super::server_is_our_image(pid, reference))
}

struct UnixClientWriter {
    raw: UnixStream,
    write_lock: Mutex<UnixStream>,
}

impl UnixClientWriter {
    fn new(stream: UnixStream) -> io::Result<Self> {
        let writer = stream.try_clone()?;
        Ok(Self {
            raw: stream,
            write_lock: Mutex::new(writer),
        })
    }

    fn send(&self, payload: &[u8]) -> bool {
        let Ok(mut guard) = self.write_lock.lock() else {
            return false;
        };
        write_native_frame(&mut *guard, payload).is_ok()
    }

    fn shutdown(&self) {
        let _ = self.raw.shutdown(Shutdown::Both);
    }
}

pub struct BridgeServer {
    socket_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    clients: Arc<Mutex<Vec<Arc<UnixClientWriter>>>>,
    client_count: Arc<AtomicUsize>,
    rejected: Arc<AtomicUsize>,
    last_rejection: Arc<Mutex<Option<&'static str>>>,
}

impl BridgeServer {
    pub fn start(
        pipe_name: &str,
        inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
    ) -> Result<Self, String> {
        Self::start_with(pipe_name, inbound, desktop_peer_verifier())
    }

    /// `verifier` decides per connecting PID whether the client may use the
    /// bridge. An untrusted client is disconnected before any of its bytes
    /// are read.
    pub fn start_with(
        pipe_name: &str,
        inbound: mpsc::UnboundedSender<InboundBridgeEvent>,
        verifier: PeerVerifier,
    ) -> Result<Self, String> {
        let socket_path = PathBuf::from(pipe_name);
        ensure_secure_socket_parent(&socket_path)?;
        let _ = std::fs::remove_file(&socket_path);
        let listener =
            UnixListener::bind(&socket_path).map_err(|e| format!("监听 Unix Socket 失败：{e}"))?;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

        let stop_flag = Arc::new(AtomicBool::new(false));
        let clients: Arc<Mutex<Vec<Arc<UnixClientWriter>>>> = Arc::new(Mutex::new(Vec::new()));
        let client_count = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let last_rejection: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));

        let stop_bg = stop_flag.clone();
        let clients_bg = clients.clone();
        let count_bg = client_count.clone();
        let rejected_bg = rejected.clone();
        let last_rejection_bg = last_rejection.clone();

        std::thread::Builder::new()
            .name("bw-browser-bridge".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    };
                    // An untrusted client is shut down before any of its
                    // bytes are read.
                    let browser = match peer_browser(client_verdict(&stream, &verifier)) {
                        Ok(browser) => browser,
                        Err(reason) => {
                            rejected_bg.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut last) = last_rejection_bg.lock() {
                                *last = Some(reason);
                            }
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                    };
                    // Every client owns a thread; a flood must not exhaust them.
                    if clients_bg
                        .lock()
                        .is_ok_and(|clients| clients.len() >= MAX_BRIDGE_CLIENTS)
                    {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    let Ok(mut reader_stream) = stream.try_clone() else {
                        continue;
                    };
                    let Ok(writer_raw) = UnixClientWriter::new(stream) else {
                        continue;
                    };
                    let writer = Arc::new(writer_raw);
                    if let Ok(mut list) = clients_bg.lock() {
                        list.push(writer.clone());
                        let len = list.len();
                        count_bg.store(len, Ordering::Release);
                        let _ = inbound.unbounded_send(InboundBridgeEvent::ClientCount(len));
                    }

                    let inbound_client = inbound.clone();
                    let clients_cleanup = clients_bg.clone();
                    let count_cleanup = count_bg.clone();
                    let stop_client = stop_bg.clone();
                    std::thread::Builder::new()
                        .name("bw-browser-client".into())
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            while !stop_client.load(Ordering::Acquire) {
                                let Ok(Some(frame)) = read_native_frame(&mut reader_stream) else {
                                    break;
                                };
                                let Ok(req) = serde_json::from_slice::<WireRequest>(&frame) else {
                                    continue;
                                };
                                let (tx, rx) = oneshot::channel::<Vec<u8>>();
                                if inbound_client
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
                            writer.shutdown();
                            if let Ok(mut list) = clients_cleanup.lock() {
                                list.retain(|item| !Arc::ptr_eq(item, &writer));
                                let len = list.len();
                                count_cleanup.store(len, Ordering::Release);
                                let _ = inbound_client
                                    .unbounded_send(InboundBridgeEvent::ClientCount(len));
                            }
                        })
                        .ok();
                }
            })
            .map_err(|e| e.to_string())?;

        Ok(Self {
            socket_path,
            stop_flag,
            clients,
            client_count,
            rejected,
            last_rejection,
        })
    }

    /// How many connections were refused since the server started, and why
    /// the most recent one was. Carries no data about the peer.
    pub fn rejection_summary(&self) -> Option<(usize, &'static str)> {
        let rejected = self.rejected.load(Ordering::Relaxed);
        let last = self.last_rejection.lock().ok().and_then(|last| *last);
        Some((rejected, last?))
    }

    pub fn client_count(&self) -> usize {
        self.client_count.load(Ordering::Acquire)
    }

    pub fn broadcast(&self, payload: &[u8]) {
        let snapshot: Vec<Arc<UnixClientWriter>> = self
            .clients
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        for client in snapshot {
            let _ = client.send(payload);
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.socket_path);
        let _ = std::fs::remove_file(&self.socket_path);
        if let Ok(mut list) = self.clients.lock() {
            for client in list.drain(..) {
                client.shutdown();
            }
        }
        self.client_count.store(0, Ordering::Release);
    }
}

impl Drop for BridgeServer {
    impl_drop_stop!();
}

macro_rules! impl_drop_stop {
    () => {
        fn drop(&mut self) {
            self.stop();
        }
    };
}
use impl_drop_stop;

fn spawn_desktop_app() {
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        for candidate in [dir.join("bytewarden-gpui-preview"), dir.join("bytewarden")] {
            if candidate.is_file() {
                let _ = std::process::Command::new(candidate).spawn();
                return;
            }
        }
    }
    let _ = std::process::Command::new("bytewarden-gpui-preview").spawn();
}

pub fn run_stdio_relay(pipe_name: &str) -> io::Result<()> {
    let sock_path = PathBuf::from(pipe_name);
    let stdout_mutex = Arc::new(Mutex::new(io::stdout()));
    let reference = peer::ReferenceImage::current_exe();

    let try_attach = |stdout_mutex: &Arc<Mutex<io::Stdout>>| -> Option<UnixStream> {
        let stream = UnixStream::connect(&sock_path).ok()?;
        if !socket_server_is_our_image(&stream, &reference) {
            return None;
        }
        let mut reader = stream.try_clone().ok()?;
        let stdout_reader = stdout_mutex.clone();
        std::thread::Builder::new()
            .name("bw-relay-reader".into())
            .stack_size(192 * 1024)
            .spawn(move || {
                while let Ok(Some(frame)) = read_native_frame(&mut reader) {
                    let Ok(mut out) = stdout_reader.lock() else {
                        break;
                    };
                    if write_native_frame(&mut *out, &frame).is_err() {
                        break;
                    }
                }
                if let Ok(mut out) = stdout_reader.lock() {
                    let offline = serde_json::to_vec(&json!({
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
                    .unwrap_or_default();
                    let _ = write_native_frame(&mut *out, &offline);
                }
            })
            .ok()?;
        Some(stream)
    };

    let mut active_stream = try_attach(&stdout_mutex);
    let mut stdin = io::stdin().lock();
    while let Some(frame) = read_native_frame(&mut stdin)? {
        if let Some(stream) = active_stream.as_mut()
            && write_native_frame(stream, &frame).is_ok()
        {
            continue;
        }
        active_stream = try_attach(&stdout_mutex);
        if let Some(stream) = active_stream.as_mut()
            && write_native_frame(stream, &frame).is_ok()
        {
            continue;
        }

        let parsed = serde_json::from_slice::<WireRequest>(&frame).ok();
        let req_id = parsed.as_ref().map_or(0, |r| r.id);
        let kind = parsed.as_ref().map_or("", |r| r.kind.as_str());
        if matches!(kind, "launch_desktop" | "focus_desktop") {
            spawn_desktop_app();
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(200));
                active_stream = try_attach(&stdout_mutex);
                if active_stream.is_some() {
                    break;
                }
            }
            if let Some(stream) = active_stream.as_mut() {
                let focus_req = serde_json::to_vec(&json!({
                    "id": req_id,
                    "type": "focus_desktop",
                    "payload": {}
                }))
                .unwrap_or_default();
                if write_native_frame(stream, &focus_req).is_ok() {
                    continue;
                }
            }
        }

        let offline_reply = if matches!(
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
        };
        if let Ok(mut out) = stdout_mutex.lock() {
            write_native_frame(&mut *out, &offline_reply)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod pipe_tests {
    use super::*;

    #[test]
    fn unix_socket_bridge_supports_rpc_and_realtime_broadcast() {
        let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
        let sock_path = pipe_name_for_scope(&tag);
        let (tx, mut rx) = mpsc::unbounded();
        let server = BridgeServer::start_with(
            &sock_path,
            tx,
            Arc::new(|_| PeerVerdict::Trusted {
                browser: "firefox".into(),
            }),
        )
        .expect("unix bridge server starts");

        let responder_handle = std::thread::spawn(move || {
            while let Some(ev) = futures::executor::block_on(rx.next()) {
                if let InboundBridgeEvent::Request {
                    request,
                    responder,
                    browser,
                } = ev
                {
                    // The verified browser travels with every request.
                    assert_eq!(browser, "firefox");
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

        let mut client = UnixStream::connect(&sock_path).expect("client connects");
        let req_bytes = serde_json::to_vec(&json!({
            "id": 7,
            "type": "ping",
            "payload": {}
        }))
        .unwrap();
        write_native_frame(&mut client, &req_bytes).unwrap();
        let reply_bytes = read_native_frame(&mut client).unwrap().unwrap();
        let reply: Value = serde_json::from_slice(&reply_bytes).unwrap();
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["echo"], "ping");

        let push_bytes = serde_json::to_vec(&json!({
            "type": "event",
            "event": "state_changed",
            "data": { "session": "locked" }
        }))
        .unwrap();
        server.broadcast(&push_bytes);
        let pushed = read_native_frame(&mut client).unwrap().unwrap();
        let pushed_json: Value = serde_json::from_slice(&pushed).unwrap();
        assert_eq!(pushed_json["event"], "state_changed");
        assert_eq!(pushed_json["data"]["session"], "locked");

        responder_handle.join().unwrap();
        server.stop();
    }
}
