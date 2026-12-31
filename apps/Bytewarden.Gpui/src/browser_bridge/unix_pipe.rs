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
    sync::Mutex,
};

use super::{
    pipe_common::{BridgeHub, ClientWriter, RelayConnection},
    *,
};

fn ensure_secure_socket_parent(socket_path: &Path) -> Result<(), String> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| "无效的 Unix Socket 路径".to_owned())?;
    if !parent.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(parent).map_err(|e| {
            eprintln!("[bytewarden-bridge] create runtime dir failed: {e}");
            "无法创建浏览器桥接运行时目录，请检查目录权限后重试。".to_owned()
        })?;
    }
    let meta = std::fs::symlink_metadata(parent).map_err(|e| {
        eprintln!("[bytewarden-bridge] stat runtime dir failed: {e}");
        "无法读取浏览器桥接运行时目录状态，请检查目录权限后重试。".to_owned()
    })?;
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

    fn shutdown(&self) {
        let _ = self.raw.shutdown(Shutdown::Both);
    }
}

impl ClientWriter for UnixClientWriter {
    fn send(&self, payload: &[u8]) -> bool {
        let Ok(mut guard) = self.write_lock.lock() else {
            return false;
        };
        write_native_frame(&mut *guard, payload).is_ok()
    }

    fn close_on_exit(&self) {
        self.shutdown();
    }

    fn cancel_on_stop(&self) {
        self.shutdown();
    }
}

pub struct BridgeServer {
    socket_path: PathBuf,
    hub: BridgeHub<UnixClientWriter>,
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
        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            eprintln!("[bytewarden-bridge] bind Unix socket failed: {e}");
            "无法启动浏览器本地通信监听，请检查运行时目录权限后重试。".to_owned()
        })?;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

        let hub = BridgeHub::<UnixClientWriter>::new();
        let hub_bg = hub.clone();

        std::thread::Builder::new()
            .name("bw-browser-bridge".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                for incoming in listener.incoming() {
                    if hub_bg.is_stopped() {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        if hub_bg.is_stopped() {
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
                            hub_bg.record_rejection(reason);
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                    };
                    if hub_bg.at_capacity() {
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
                    hub_bg.spawn_client(writer, browser, inbound.clone(), move || {
                        read_native_frame(&mut reader_stream).ok().flatten()
                    });
                }
            })
            .map_err(|e| e.to_string())?;

        Ok(Self { socket_path, hub })
    }

    /// How many connections were refused since the server started, and why
    /// the most recent one was. Carries no data about the peer.
    pub fn rejection_summary(&self) -> Option<(usize, &'static str)> {
        self.hub.rejection_summary()
    }

    pub fn client_count(&self) -> usize {
        self.hub.client_count()
    }

    pub fn broadcast(&self, payload: &[u8]) {
        self.hub.broadcast(payload);
    }

    pub fn stop(&self) {
        self.hub.stop_with(|| {
            let _ = UnixStream::connect(&self.socket_path);
            let _ = std::fs::remove_file(&self.socket_path);
        });
    }
}

impl Drop for BridgeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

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

impl RelayConnection for UnixStream {
    type Reader = UnixStream;

    fn read_frame(reader: &mut Self::Reader) -> Option<Vec<u8>> {
        read_native_frame(reader).ok().flatten()
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        write_native_frame(self, frame)
    }
}

pub fn run_stdio_relay(pipe_name: &str) -> io::Result<()> {
    let sock_path = PathBuf::from(pipe_name);
    let reference = peer::ReferenceImage::current_exe();
    pipe_common::run_stdio_relay(
        move || {
            let stream = UnixStream::connect(&sock_path).ok()?;
            if !socket_server_is_our_image(&stream, &reference) {
                return None;
            }
            let reader = stream.try_clone().ok()?;
            Some((stream, reader))
        },
        spawn_desktop_app,
    )
}

#[cfg(test)]
mod pipe_tests {
    use super::{pipe_common::test_helpers::*, *};

    impl TestPipeClient for UnixStream {
        fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
            write_native_frame(self, payload)
        }

        fn read_frame(&mut self) -> io::Result<Vec<u8>> {
            read_native_frame(self)?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "socket closed"))
        }
    }

    #[test]
    fn unix_socket_bridge_supports_rpc_and_realtime_broadcast() {
        assert_bridge_rpc_and_realtime_broadcast("firefox", |sock_path| {
            UnixStream::connect(sock_path).expect("client connects")
        });
    }

    #[test]
    fn unix_bridge_disconnects_a_client_that_was_not_started_by_a_browser() {
        assert_bridge_disconnects_non_browser_client(|sock_path| {
            UnixStream::connect(sock_path).expect("client connects")
        });
    }
}
