//! Unix-domain transport for Firefox Native Messaging. Vault operations stay in the desktop.
use super::{
    FIREFOX_EXTENSION_ID, InboundBridgeEvent, WireRequest, read_native_frame, write_native_frame,
};

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use futures::channel::{mpsc as async_mpsc, oneshot};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

const SOCKET_NAME: &str = "bridge.sock";
const CLIENT_LIMIT: usize = 8;

fn user_id() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments and returns the effective user ID.
    unsafe { libc::geteuid() }
}

fn runtime_directory() -> PathBuf {
    // Firefox and the desktop may be launched with different TMPDIR values.
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && dir.is_absolute()
        && private_directory(&dir).is_ok()
        && dir.as_os_str().len() < 70
    {
        return dir.join("bytewarden-gpui");
    }
    PathBuf::from(format!("/tmp/bytewarden-gpui-{}", user_id()))
}

fn private_directory(dir: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(dir)?;
    if metadata.is_dir() && metadata.uid() == user_id() && metadata.mode() & 0o077 == 0 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "insecure browser bridge directory",
    ))
}

fn same_user(stream: &UnixStream) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
        // SAFETY: credentials and length are live writable buffers of the advertised size.
        let status = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(length as usize == std::mem::size_of_val(&credentials) && credentials.uid == user_id())
    }
    #[cfg(target_os = "macos")]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: UnixStream owns a valid descriptor and both outputs are writable.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid == user_id())
    }
}

struct Client {
    stream: UnixStream,
    outbound: SyncSender<Zeroizing<Vec<u8>>>,
}

impl Client {
    fn close(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

type Clients = Arc<Mutex<Vec<Arc<Client>>>>;

pub(super) struct BridgeServer {
    path: PathBuf,
    stopping: Arc<AtomicBool>,
    clients: Clients,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
    _profile_lock: File,
}

impl BridgeServer {
    pub(super) fn start(tx: async_mpsc::UnboundedSender<InboundBridgeEvent>) -> io::Result<Self> {
        Self::start_at(&runtime_directory(), tx)
    }

    fn start_at(
        dir: &Path,
        tx: async_mpsc::UnboundedSender<InboundBridgeEvent>,
    ) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        private_directory(dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("listener.lock"))?;
        lock.try_lock().map_err(io::Error::from)?;
        let path = dir.join(SOCKET_NAME);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == user_id() => {
                fs::remove_file(&path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "invalid browser bridge socket",
                ));
            }
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let stopping = Arc::new(AtomicBool::new(false));
        let clients = Arc::new(Mutex::new(Vec::new()));
        let worker_clients = clients.clone();
        let worker_stopping = stopping.clone();
        let accept_thread = thread::Builder::new()
            .name("bw-browser-accept".into())
            .spawn(move || {
                for connection in listener.incoming() {
                    if worker_stopping.load(Ordering::Acquire) {
                        break;
                    }
                    if let Ok(stream) = connection
                        && same_user(&stream).unwrap_or(false)
                    {
                        let _ = accept_client(stream, &worker_clients, &tx);
                    }
                }
            })?;
        Ok(Self {
            path,
            stopping,
            clients,
            accept_thread: Mutex::new(Some(accept_thread)),
            _profile_lock: lock,
        })
    }

    pub(super) fn client_count(&self) -> usize {
        self.clients.lock().map_or(0, |clients| clients.len())
    }

    pub(super) fn broadcast(&self, frame: &[u8]) {
        if let Ok(clients) = self.clients.lock() {
            for client in clients.iter() {
                if client
                    .outbound
                    .try_send(Zeroizing::new(frame.to_vec()))
                    .is_err()
                {
                    client.close();
                }
            }
        }
    }

    pub(super) fn stop(&self) {
        if self.stopping.swap(true, Ordering::AcqRel) {
            return;
        }
        // Wake accept before closing connections and removing the endpoint.
        let _ = UnixStream::connect(&self.path);
        if let Ok(mut worker) = self.accept_thread.lock()
            && let Some(worker) = worker.take()
        {
            let _ = worker.join();
        }
        if let Ok(mut clients) = self.clients.lock() {
            for client in clients.drain(..) {
                client.close();
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for BridgeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_client(
    mut reader: UnixStream,
    clients: &Clients,
    tx: &async_mpsc::UnboundedSender<InboundBridgeEvent>,
) -> io::Result<()> {
    let mut writer = reader.try_clone()?;
    writer.set_write_timeout(Some(Duration::from_secs(2)))?;
    let (outbound, frames) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(8);
    let client = Arc::new(Client {
        stream: reader.try_clone()?,
        outbound,
    });
    let mut live = clients
        .lock()
        .map_err(|_| io::Error::other("browser bridge unavailable"))?;
    if live.len() >= CLIENT_LIMIT {
        return Ok(());
    }
    let writer_thread = thread::Builder::new()
        .name("bw-browser-write".into())
        .spawn(move || {
            for frame in frames {
                if write_native_frame(&mut writer, &frame).is_err() {
                    break;
                }
            }
            let _ = writer.shutdown(Shutdown::Both);
        })?;
    let live_clients = clients.clone();
    let events = tx.clone();
    let worker_client = client.clone();
    let reader_thread = thread::Builder::new()
        .name("bw-browser-read".into())
        .spawn(move || {
            while let Ok(Some(frame)) = read_native_frame(&mut reader) {
                let frame = Zeroizing::new(frame);
                let Ok(request) = serde_json::from_slice::<WireRequest>(&frame) else {
                    break;
                };
                let (responder, reply) = oneshot::channel();
                if events
                    .unbounded_send(InboundBridgeEvent::Request { request, responder })
                    .is_err()
                {
                    break;
                }
                let Ok(reply) = futures::executor::block_on(reply) else {
                    break;
                };
                if worker_client
                    .outbound
                    .try_send(Zeroizing::new(reply))
                    .is_err()
                {
                    break;
                }
            }
            worker_client.close();
            if let Ok(mut live) = live_clients.lock() {
                live.retain(|client| !Arc::ptr_eq(client, &worker_client));
                let _ = events.unbounded_send(InboundBridgeEvent::ClientCount(live.len()));
            }
            drop(worker_client);
            let _ = writer_thread.join();
        });
    reader_thread?;
    live.push(client);
    let _ = tx.unbounded_send(InboundBridgeEvent::ClientCount(live.len()));
    Ok(())
}

fn connect_desktop() -> io::Result<UnixStream> {
    let dir = runtime_directory();
    private_directory(&dir)?;
    let path = dir.join(SOCKET_NAME);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_socket() || metadata.uid() != user_id() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted browser bridge socket",
        ));
    }
    let stream = UnixStream::connect(path)?;
    if !same_user(&stream)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted browser bridge peer",
        ));
    }
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    Ok(stream)
}

struct Relay {
    stream: UnixStream,
    reader: Option<JoinHandle<()>>,
}

impl Relay {
    fn connect(stdout: Arc<Mutex<io::Stdout>>) -> io::Result<Self> {
        let stream = connect_desktop()?;
        let mut socket = stream.try_clone()?;
        let reader = thread::Builder::new()
            .name("bw-native-read".into())
            .spawn(move || {
                while let Ok(Some(frame)) = read_native_frame(&mut socket) {
                    let frame = Zeroizing::new(frame);
                    if !stdout
                        .lock()
                        .is_ok_and(|mut out| write_native_frame(&mut *out, &frame).is_ok())
                    {
                        return;
                    }
                }
                if let (Ok(mut out), Ok(event)) = (
                    stdout.lock(),
                    serde_json::to_vec(&json!({
                        "type": "event", "event": "state_changed", "data": offline_status()
                    })),
                ) {
                    let _ = write_native_frame(&mut *out, &event);
                }
            })?;
        Ok(Self {
            stream,
            reader: Some(reader),
        })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn offline_status() -> Value {
    json!({
        "desktopRunning": false, "enabled": true, "session": "offline", "accountEmail": null,
        "helloEnabled": false, "pinEnabled": false, "biometricGate": true, "itemCount": 0
    })
}

pub(super) fn run_stdio_relay() -> io::Result<()> {
    let stdout = Arc::new(Mutex::new(io::stdout()));
    let mut link = Relay::connect(stdout.clone()).ok();
    let mut stdin = io::stdin().lock();
    while let Some(frame) = read_native_frame(&mut stdin)? {
        let mut frame = Zeroizing::new(frame);
        if link
            .as_mut()
            .is_some_and(|link| write_native_frame(&mut link.stream, &frame).is_ok())
        {
            continue;
        }
        drop(link.take());
        link = Relay::connect(stdout.clone()).ok();
        let request = serde_json::from_slice::<WireRequest>(&frame)?;
        if request.kind == "launch_desktop" || request.kind == "focus_desktop" {
            if link.is_none() {
                if let Ok(mut desktop) = Command::new(std::env::current_exe()?)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    thread::spawn(move || {
                        let _ = desktop.wait();
                    });
                    for _ in 0..25 {
                        thread::sleep(Duration::from_millis(200));
                        link = Relay::connect(stdout.clone()).ok();
                        if link.is_some() {
                            break;
                        }
                    }
                }
            }

            frame.zeroize();
            *frame = serde_json::to_vec(
                &json!({"id": request.id, "type": "focus_desktop", "payload": {}}),
            )?;
        }
        if link
            .as_mut()
            .is_some_and(|link| write_native_frame(&mut link.stream, &frame).is_ok())
        {
            continue;
        }
        drop(link.take());
        let response = if matches!(
            request.kind.as_str(),
            "get_status" | "ping" | "focus_desktop" | "launch_desktop"
        ) {
            json!({"id": request.id, "ok": true, "data": offline_status()})
        } else {
            json!({"id": request.id, "ok": false, "error": "desktopOffline", "message": "Bytewarden 桌面端未运行"})
        };
        let mut out = stdout
            .lock()
            .map_err(|_| io::Error::other("native messaging output unavailable"))?;
        write_native_frame(&mut *out, &serde_json::to_vec(&response)?)?;
    }
    Ok(())
}

pub(super) fn manifest_path() -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    #[cfg(target_os = "linux")]
    let hosts = home.join(".mozilla/native-messaging-hosts");
    #[cfg(target_os = "macos")]
    let hosts = home.join("Library/Application Support/Mozilla/NativeMessagingHosts");
    Some(hosts.join(format!("{}.json", super::NATIVE_HOST_NAME)))
}

fn host_launcher() -> io::Result<PathBuf> {
    Ok(crate::client::profile_directory()?.join("native-messaging/bytewarden-native-host"))
}

pub(super) fn is_registered() -> bool {
    let (Some(manifest), Ok(launcher)) = (manifest_path(), host_launcher()) else {
        return false;
    };
    let Ok(file) = File::open(manifest) else {
        return false;
    };
    let Ok(document) = serde_json::from_reader::<_, Value>(std::io::Read::take(file, 8192)) else {
        return false;
    };
    document["name"] == super::NATIVE_HOST_NAME
        && document["type"] == "stdio"
        && document["allowed_extensions"] == json!([FIREFOX_EXTENSION_ID])
        && document["path"]
            .as_str()
            .is_some_and(|path| Path::new(path) == launcher)
        && launcher.is_file()
}

fn atomic_write(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing native host directory"))?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(content)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub(super) fn register() -> io::Result<PathBuf> {
    let manifest =
        manifest_path().ok_or_else(|| io::Error::other("missing Firefox profile directory"))?;
    let launcher = host_launcher()?;
    write_registration(&manifest, &launcher, &std::env::current_exe()?)?;
    Ok(manifest)
}

fn write_registration(manifest: &Path, launcher: &Path, executable: &Path) -> io::Result<()> {
    if !(manifest.is_absolute() && launcher.is_absolute() && executable.is_absolute()) {
        return Err(io::Error::other("native messaging requires absolute paths"));
    }
    let executable = executable
        .to_str()
        .ok_or_else(|| io::Error::other("invalid program path"))?;
    let script = format!(
        "#!/bin/sh\nexec '{}' --native-messaging \"$@\"\n",
        executable.replace('\'', "'\"'\"'")
    );
    atomic_write(launcher, script.as_bytes(), 0o700)?;
    let launcher = launcher
        .to_str()
        .ok_or_else(|| io::Error::other("invalid native host path"))?;
    let content = serde_json::to_vec_pretty(&json!({
        "name": super::NATIVE_HOST_NAME, "description": "Bytewarden Desktop Native Messaging Bridge",
        "path": launcher, "type": "stdio", "allowed_extensions": [FIREFOX_EXTENSION_ID]
    }))?;
    atomic_write(manifest, &content, 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_socket_handles_requests_events_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let (tx, mut events) = async_mpsc::unbounded();
        let bridge = BridgeServer::start_at(dir.path(), tx.clone()).unwrap();
        assert!(BridgeServer::start_at(dir.path(), tx.clone()).is_err());
        let mut connection = UnixStream::connect(&bridge.path).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(same_user(&connection).unwrap());
        assert_eq!(
            fs::symlink_metadata(&bridge.path).unwrap().mode() & 0o777,
            0o600
        );
        write_native_frame(&mut connection, br#"{"id":4,"type":"ping","payload":{}}"#).unwrap();

        let response = loop {
            match futures::executor::block_on(futures::StreamExt::next(&mut events)).unwrap() {
                InboundBridgeEvent::ClientCount(1) => {}
                InboundBridgeEvent::Request { request, responder } => {
                    assert_eq!(request.id, 4);
                    assert_eq!(request.kind, "ping");
                    break responder;
                }
                _ => panic!("unexpected bridge event"),
            }
        };
        response.send(br#"{"id":4,"ok":true}"#.to_vec()).unwrap();
        assert_eq!(
            read_native_frame(&mut connection).unwrap().unwrap(),
            br#"{"id":4,"ok":true}"#
        );

        bridge.broadcast(br#"{"type":"event","event":"state_changed"}"#);
        assert_eq!(
            read_native_frame(&mut connection).unwrap().unwrap(),
            br#"{"type":"event","event":"state_changed"}"#
        );
        let path = bridge.path.clone();
        drop(bridge);
        assert!(read_native_frame(&mut connection).unwrap().is_none());
        assert!(!path.exists());
        assert!(BridgeServer::start_at(dir.path(), tx).is_ok());
    }

    #[test]
    fn registration_uses_fixed_extension_id_and_preserves_quoted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("Bytewarden's desktop app");
        let launcher = dir.path().join("native-messaging/host");
        let manifest = dir.path().join("mozilla/host.json");
        atomic_write(
            &executable,
            b"#!/bin/sh\nprintf '%s\\n' \"$1\" \"$2\"\n",
            0o700,
        )
        .unwrap();
        write_registration(&manifest, &launcher, &executable).unwrap();

        let document: Value = serde_json::from_reader(File::open(&manifest).unwrap()).unwrap();
        assert_eq!(
            document["allowed_extensions"],
            json!([FIREFOX_EXTENSION_ID])
        );
        assert_eq!(document["path"], launcher.to_str().unwrap());
        let relay = Command::new(&launcher)
            .arg("Firefox manifest argument")
            .output()
            .unwrap();
        assert!(relay.status.success());
        assert_eq!(
            relay.stdout,
            b"--native-messaging\nFirefox manifest argument\n"
        );
    }

    #[test]
    fn insecure_endpoint_directory_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let (tx, _) = async_mpsc::unbounded();
        assert!(BridgeServer::start_at(dir.path(), tx).is_err());
        assert!(!dir.path().join(SOCKET_NAME).exists());
    }
}
