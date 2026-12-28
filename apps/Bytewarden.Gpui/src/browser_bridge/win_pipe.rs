//! Windows Named Pipe IPC transport, stdio native-messaging relay, and registry helpers.

pub(crate) mod ssh_pipe {
    include!("../ssh_pipe.rs");
}
use std::{
    ffi::c_void,
    io,
    ptr::{null, null_mut},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use super::matching::MAX_FRAME_BYTES;
use super::*;

type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_PIPE_BUSY: u32 = 231;
const WAIT_OBJECT_0: u32 = 0;

const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
const KEY_READ: u32 = 0x20019;
const KEY_WRITE: u32 = 0x20006;
const REG_SZ: u32 = 1;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

impl Overlapped {
    fn new(event: Handle) -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event,
        }
    }
}

struct OwnedHandle(Handle);
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn overlapped_read_exact(pipe: Handle, event: Handle, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov = Overlapped::new(event);
        let mut got = 0u32;
        let ok = unsafe {
            ReadFile(
                pipe,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut got,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            if unsafe { GetOverlappedResult(pipe, &mut ov, &mut got, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if got == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
        }
        buf = &mut buf[got as usize..];
    }
    Ok(())
}

unsafe fn overlapped_write_all(pipe: Handle, event: Handle, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov = Overlapped::new(event);
        let mut sent = 0u32;
        let ok = unsafe {
            WriteFile(
                pipe,
                buf.as_ptr() as *const c_void,
                buf.len() as u32,
                &mut sent,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            if unsafe { GetOverlappedResult(pipe, &mut ov, &mut sent, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if sent == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write zero"));
        }
        buf = &buf[sent as usize..];
    }
    Ok(())
}

unsafe fn read_pipe_frame(pipe: Handle, event: Handle) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    unsafe { overlapped_read_exact(pipe, event, &mut len_buf)? };
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad pipe frame"));
    }
    let mut body = vec![0u8; len];
    unsafe { overlapped_read_exact(pipe, event, &mut body)? };
    Ok(body)
}

unsafe fn write_pipe_frame(pipe: Handle, event: Handle, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad pipe frame",
        ));
    }
    let len = (payload.len() as u32).to_le_bytes();
    unsafe {
        overlapped_write_all(pipe, event, &len)?;
        overlapped_write_all(pipe, event, payload)
    }
}

struct PipeClientWriter {
    pipe: Arc<OwnedHandle>,
    write_lock: Mutex<OwnedHandle>,
}

impl PipeClientWriter {
    fn send(&self, payload: &[u8]) -> bool {
        let Ok(event) = self.write_lock.lock() else {
            return false;
        };
        unsafe { write_pipe_frame(self.pipe.0, event.0, payload).is_ok() }
    }
}

pub struct BridgeServer {
    stop_flag: Arc<AtomicBool>,
    stop_event: Arc<OwnedHandle>,
    clients: Arc<Mutex<Vec<Arc<PipeClientWriter>>>>,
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
        // Without a descriptor of our own the pipe would get a default DACL.
        let security = peer::PipeSecurity::new()
            .ok_or_else(|| "无法创建浏览器桥接管道的安全描述符".to_owned())?;
        let stop_event_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
        if stop_event_raw.is_null() {
            return Err("CreateEventW failed".into());
        }
        let stop_event = Arc::new(OwnedHandle(stop_event_raw));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let clients: Arc<Mutex<Vec<Arc<PipeClientWriter>>>> = Arc::new(Mutex::new(Vec::new()));
        let client_count = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let last_rejection: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));

        let pipe_wide = wide_null(pipe_name);
        let stop_flag_bg = stop_flag.clone();
        let stop_event_bg = stop_event.clone();
        let clients_bg = clients.clone();
        let count_bg = client_count.clone();
        let rejected_bg = rejected.clone();
        let last_rejection_bg = last_rejection.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);

        std::thread::Builder::new()
            .name("bw-browser-bridge".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut ready_signal = Some(ready_tx);
                let mut own_session = 0u32;
                unsafe {
                    let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut own_session);
                }
                while !stop_flag_bg.load(Ordering::Acquire) {
                    let pipe_raw = unsafe {
                        CreateNamedPipeW(
                            pipe_wide.as_ptr(),
                            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                            PIPE_TYPE_BYTE
                                | PIPE_READMODE_BYTE
                                | PIPE_WAIT
                                | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES,
                            64 * 1024,
                            64 * 1024,
                            0,
                            security.attributes().cast(),
                        )
                    };
                    if pipe_raw.is_null() || pipe_raw == INVALID_HANDLE_VALUE {
                        if let Some(tx) = ready_signal.take() {
                            let _ = tx.send(());
                        }
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    if let Some(tx) = ready_signal.take() {
                        let _ = tx.send(());
                    }
                    let pipe = Arc::new(OwnedHandle(pipe_raw));
                    let connect_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                    if connect_ev.0.is_null() {
                        break;
                    }
                    let mut ov = Overlapped::new(connect_ev.0);
                    let connected = unsafe { ConnectNamedPipe(pipe.0, &mut ov) };
                    if connected == 0 {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_IO_PENDING {
                            let handles = [connect_ev.0, stop_event_bg.0];
                            let waited =
                                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX) };
                            if waited != WAIT_OBJECT_0 || stop_flag_bg.load(Ordering::Acquire) {
                                unsafe {
                                    let _ = CancelIoEx(pipe.0, &ov);
                                }
                                break;
                            }
                            let mut dummy = 0u32;
                            if unsafe { GetOverlappedResult(pipe.0, &mut ov, &mut dummy, 0) } == 0 {
                                continue;
                            }
                        } else if err != ERROR_PIPE_CONNECTED {
                            continue;
                        }
                    }

                    // The client has to be our native-host relay, started by
                    // a known browser, in the same desktop session. It is
                    // disconnected before any of its bytes are read.
                    let mut client_pid = 0u32;
                    let mut client_session = u32::MAX;
                    let same_session = unsafe {
                        GetNamedPipeClientProcessId(pipe.0, &mut client_pid) != 0
                            && ProcessIdToSessionId(client_pid, &mut client_session) != 0
                            && client_session == own_session
                    };
                    let browser = match peer_browser(if same_session {
                        verifier(client_pid)
                    } else {
                        PeerVerdict::Untrusted("sessionMismatch")
                    }) {
                        Ok(browser) => browser,
                        Err(reason) => {
                            rejected_bg.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut last) = last_rejection_bg.lock() {
                                *last = Some(reason);
                            }
                            unsafe {
                                let _ = DisconnectNamedPipe(pipe.0);
                            }
                            continue;
                        }
                    };
                    // Every client owns a thread; a flood must not exhaust them.
                    if clients_bg
                        .lock()
                        .is_ok_and(|clients| clients.len() >= MAX_BRIDGE_CLIENTS)
                    {
                        unsafe {
                            let _ = DisconnectNamedPipe(pipe.0);
                        }
                        continue;
                    }

                    let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                    if write_ev.0.is_null() {
                        continue;
                    }
                    let writer = Arc::new(PipeClientWriter {
                        pipe: pipe.clone(),
                        write_lock: Mutex::new(write_ev),
                    });
                    if let Ok(mut list) = clients_bg.lock() {
                        list.push(writer.clone());
                        let len = list.len();
                        count_bg.store(len, Ordering::Release);
                        let _ = inbound.unbounded_send(InboundBridgeEvent::ClientCount(len));
                    }

                    let inbound_client = inbound.clone();
                    let clients_cleanup = clients_bg.clone();
                    let count_cleanup = count_bg.clone();
                    let stop_client = stop_flag_bg.clone();
                    std::thread::Builder::new()
                        .name("bw-browser-client".into())
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            let read_ev =
                                OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                            if !read_ev.0.is_null() {
                                while !stop_client.load(Ordering::Acquire) {
                                    let Ok(frame) = (unsafe { read_pipe_frame(pipe.0, read_ev.0) })
                                    else {
                                        break;
                                    };
                                    let Ok(req) = serde_json::from_slice::<WireRequest>(&frame)
                                    else {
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
                            }
                            unsafe {
                                let _ = DisconnectNamedPipe(pipe.0);
                            }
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

        let _ = ready_rx.recv_timeout(Duration::from_secs(2));
        Ok(Self {
            stop_flag,
            stop_event,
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
        let snapshot: Vec<Arc<PipeClientWriter>> = self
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
        unsafe {
            let _ = SetEvent(self.stop_event.0);
        }
        if let Ok(mut list) = self.clients.lock() {
            for client in list.drain(..) {
                unsafe {
                    let _ = CancelIoEx(client.pipe.0, null());
                }
            }
        }
        self.client_count.store(0, Ordering::Release);
    }
}

impl Drop for BridgeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn connect_pipe_once(pipe_wide: &[u16]) -> Option<Arc<OwnedHandle>> {
    for _ in 0..3 {
        let h = unsafe {
            CreateFileW(
                pipe_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            return Some(Arc::new(OwnedHandle(h)));
        }
        if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
            unsafe {
                let _ = WaitNamedPipeW(pipe_wide.as_ptr(), 500);
            }
        } else {
            break;
        }
    }
    None
}

fn pipe_server_is_our_image(pipe: Handle) -> bool {
    static REFERENCE: std::sync::OnceLock<peer::ReferenceImage> = std::sync::OnceLock::new();
    let mut server_pid = 0u32;
    let known = unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) } != 0;
    known
        && server_pid != 0
        && server_is_our_image(
            server_pid,
            REFERENCE.get_or_init(peer::ReferenceImage::current_exe),
        )
}

fn spawn_desktop_app() {
    // Launch MSIX packaged Bytewarden if registered; fallback to sibling Bytewarden-GPUI-Preview.exe.
    let launched_msix = std::process::Command::new("explorer.exe")
        .arg("shell:AppsFolder\\ZHT0711.BytewardenGpui_d8kzwpfsmvz3y!App")
        .spawn()
        .is_ok();
    if !launched_msix
        && let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join("Bytewarden-GPUI-Preview.exe");
        if sibling.is_file() {
            let _ = std::process::Command::new(sibling).spawn();
        }
    }
}

/// Ultra-lightweight stdio <-> Named Pipe relay for Firefox Native Messaging.
pub fn run_stdio_relay(pipe_name: &str) -> io::Result<()> {
    let pipe_wide = wide_null(pipe_name);
    let stdout_mutex = Arc::new(Mutex::new(io::stdout()));

    let try_attach =
        |stdout_mutex: &Arc<Mutex<io::Stdout>>| -> Option<(Arc<OwnedHandle>, OwnedHandle)> {
            let pipe = connect_pipe_once(&pipe_wide)?;
            // The desktop gets PINs, submitted passwords and clipboard text.
            // A pipe created by some other program must not see any of it.
            if !pipe_server_is_our_image(pipe.0) {
                return None;
            }
            let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
            if write_ev.0.is_null() {
                return None;
            }
            let pipe_reader = pipe.clone();
            let stdout_reader = stdout_mutex.clone();
            std::thread::Builder::new()
                .name("bw-relay-reader".into())
                .stack_size(192 * 1024)
                .spawn(move || {
                    let read_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
                    if read_ev.0.is_null() {
                        return;
                    }
                    while let Ok(frame) = unsafe { read_pipe_frame(pipe_reader.0, read_ev.0) } {
                        let Ok(mut out) = stdout_reader.lock() else {
                            break;
                        };
                        if write_native_frame(&mut *out, &frame).is_err() {
                            break;
                        }
                    }
                    // Notify browser immediately if Desktop exited while Firefox stayed open.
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
            Some((pipe, write_ev))
        };

    let mut active_pipe = try_attach(&stdout_mutex);

    let mut stdin = io::stdin().lock();
    while let Some(frame) = read_native_frame(&mut stdin)? {
        if let Some((pipe, write_ev)) = &active_pipe
            && unsafe { write_pipe_frame(pipe.0, write_ev.0, &frame) }.is_ok()
        {
            continue;
        }
        // Try immediate reconnect in case Desktop was started separately.
        active_pipe = try_attach(&stdout_mutex);
        if let Some((pipe, write_ev)) = &active_pipe
            && unsafe { write_pipe_frame(pipe.0, write_ev.0, &frame) }.is_ok()
        {
            continue;
        }

        // Desktop is offline: answer `get_status` / `launch_desktop` directly from the relay!
        let parsed = serde_json::from_slice::<WireRequest>(&frame).ok();
        let req_id = parsed.as_ref().map_or(0, |r| r.id);
        let kind = parsed.as_ref().map_or("", |r| r.kind.as_str());
        if matches!(kind, "launch_desktop" | "focus_desktop") {
            spawn_desktop_app();
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(200));
                active_pipe = try_attach(&stdout_mutex);
                if active_pipe.is_some() {
                    break;
                }
            }
            if let Some((pipe, write_ev)) = &active_pipe {
                let focus_req = serde_json::to_vec(&json!({
                    "id": req_id,
                    "type": "focus_desktop",
                    "payload": {}
                }))
                .unwrap_or_default();
                if unsafe { write_pipe_frame(pipe.0, write_ev.0, &focus_req) }.is_ok() {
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

fn write_registry_host_key(
    vendor_prefix: &str,
    manifest_path: &std::path::Path,
) -> Result<(), String> {
    let subkey = wide_null(&format!(
        "Software\\{vendor_prefix}\\NativeMessagingHosts\\{NATIVE_HOST_NAME}"
    ));
    let value = wide_null(&manifest_path.to_string_lossy());
    let mut hkey: isize = 0;
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if status != 0 {
        return Err(format!("RegCreateKeyExW 失败 (code {status})"));
    }
    let set_status = unsafe {
        RegSetValueExW(
            hkey,
            null(),
            0,
            REG_SZ,
            value.as_ptr() as *const u8,
            (value.len() * 2) as u32,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_status != 0 {
        return Err(format!("RegSetValueExW 失败 (code {set_status})"));
    }
    Ok(())
}

pub fn write_firefox_registry_key(manifest_path: &std::path::Path) -> Result<(), String> {
    write_registry_host_key("Mozilla", manifest_path)
}

pub fn write_chromium_registry_keys(manifest_path: &std::path::Path) -> Result<(), String> {
    for vendor in [
        "Google\\Chrome",
        "Microsoft\\Edge",
        "BraveSoftware\\Brave-Browser",
        "Chromium",
    ] {
        write_registry_host_key(vendor, manifest_path)?;
    }
    Ok(())
}

fn registry_vendor_points_to(vendor_prefix: &str, expected: &std::path::Path) -> bool {
    let subkey = wide_null(&format!(
        "Software\\{vendor_prefix}\\NativeMessagingHosts\\{NATIVE_HOST_NAME}"
    ));
    let mut hkey: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return false;
    }
    let mut buf = [0u16; 1024];
    let mut bytes = (buf.len() * 2) as u32;
    let mut kind = 0u32;
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            null(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr() as *mut u8,
            &mut bytes,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if ok != 0 || kind != REG_SZ || bytes < 2 {
        return false;
    }
    let len = (bytes as usize / 2).saturating_sub(1);
    let actual = String::from_utf16_lossy(&buf[..len]);
    actual
        .trim_end_matches('\0')
        .eq_ignore_ascii_case(&expected.to_string_lossy())
}

pub fn registry_points_to(expected: &std::path::Path) -> bool {
    registry_vendor_points_to("Mozilla", expected)
}

pub fn chromium_registry_points_to(expected: &std::path::Path) -> bool {
    registry_vendor_points_to("Google\\Chrome", expected)
        && registry_vendor_points_to("Microsoft\\Edge", expected)
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buf: u32,
        in_buf: u32,
        default_timeout: u32,
        security: *const c_void,
    ) -> Handle;
    fn ConnectNamedPipe(pipe: Handle, overlapped: *mut Overlapped) -> i32;
    fn DisconnectNamedPipe(pipe: Handle) -> i32;
    fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
    fn GetNamedPipeClientProcessId(pipe: Handle, client_pid: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: Handle, server_pid: *mut u32) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn ReadFile(
        file: Handle,
        buf: *mut c_void,
        to_read: u32,
        read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        file: Handle,
        buf: *const c_void,
        to_write: u32,
        written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: Handle,
        overlapped: *mut Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: Handle, overlapped: *const Overlapped) -> i32;
    fn CreateEventW(
        security: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> Handle;
    fn SetEvent(event: Handle) -> i32;
    fn ResetEvent(event: Handle) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const Handle,
        wait_all: i32,
        millis: u32,
    ) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(pid: u32, session_id: *mut u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        key: isize,
        subkey: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        security: *const c_void,
        result: *mut isize,
        disposition: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        key: isize,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut isize,
    ) -> i32;
    fn RegSetValueExW(
        key: isize,
        value_name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        cb_data: u32,
    ) -> i32;
    fn RegQueryValueExW(
        key: isize,
        value_name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    fn RegCloseKey(key: isize) -> i32;
}

#[cfg(test)]
pub(super) mod pipe_tests {
    use super::*;

    #[test]
    fn named_pipe_bridge_supports_rpc_and_realtime_broadcast() {
        let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
        let pipe_name = pipe_name_for_scope(&tag);
        let (tx, mut rx) = mpsc::unbounded();
        let server = BridgeServer::start_with(
            &pipe_name,
            tx,
            Arc::new(|_| PeerVerdict::Trusted {
                browser: "firefox.exe".into(),
            }),
        )
        .expect("bridge server starts");

        // Spawn a responder thread that echoes ping requests.
        let responder_handle = std::thread::spawn(move || {
            while let Some(ev) = futures::executor::block_on(rx.next()) {
                if let InboundBridgeEvent::Request {
                    request,
                    responder,
                    browser,
                } = ev
                {
                    // The verified browser travels with every request.
                    assert_eq!(browser, "firefox.exe");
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

        let wide = wide_null(&pipe_name);
        let client = connect_pipe_once(&wide).expect("client connects to named pipe");
        let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
        let read_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });

        let req_bytes = serde_json::to_vec(&json!({
            "id": 7,
            "type": "ping",
            "payload": {}
        }))
        .unwrap();
        unsafe {
            write_pipe_frame(client.0, write_ev.0, &req_bytes).expect("client writes request");
        }
        let reply_bytes =
            unsafe { read_pipe_frame(client.0, read_ev.0).expect("client reads reply") };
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
        let pushed =
            unsafe { read_pipe_frame(client.0, read_ev.0).expect("client reads broadcast") };
        let pushed_json: Value = serde_json::from_slice(&pushed).unwrap();
        assert_eq!(pushed_json["event"], "state_changed");
        assert_eq!(pushed_json["data"]["session"], "locked");

        responder_handle.join().unwrap();
        server.stop();
    }

    #[test]
    fn bridge_disconnects_a_client_that_was_not_started_by_a_browser() {
        let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
        let pipe_name = pipe_name_for_scope(&tag);
        let (tx, mut rx) = mpsc::unbounded();
        // The production verifier. This test binary is its own image, so
        // only the "started by a known browser" rule can reject it.
        let server = BridgeServer::start(&pipe_name, tx).expect("bridge server starts");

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

        let wide = wide_null(&pipe_name);
        let client = connect_pipe_once(&wide).expect("client connects to named pipe");
        let write_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
        let read_ev = OwnedHandle(unsafe { CreateEventW(null(), 1, 0, null()) });
        let req_bytes = serde_json::to_vec(&json!({
            "id": 8,
            "type": "get_credentials",
            "payload": {}
        }))
        .unwrap();
        // The server may disconnect before the request is even written.
        let _ = unsafe { write_pipe_frame(client.0, write_ev.0, &req_bytes) };
        let reply = unsafe { read_pipe_frame(client.0, read_ev.0) };
        assert!(
            reply.is_err(),
            "a client that is not the native-host relay must not be answered"
        );
        assert_eq!(server.rejection_summary(), Some((1, "parentNotBrowser")));
        drop(client);
        server.stop();
        responder_handle.join().unwrap();
    }

    #[test]
    fn relay_shares_the_pipe_only_with_a_server_running_this_image() {
        let tag = format!("test-{}", uuid::Uuid::new_v4().simple());
        let pipe_name = pipe_name_for_scope(&tag);
        let (tx, rx) = mpsc::unbounded();
        // Keep the test pipe connected until the client has checked its
        // owner. Immediate rejection can disconnect it before Windows
        // answers GetNamedPipeServerProcessId, even for our own process.
        let (checked, wait) = std::sync::mpsc::sync_channel::<()>(1);
        let wait = Mutex::new(wait);
        let server = BridgeServer::start_with(
            &pipe_name,
            tx,
            Arc::new(move |_| {
                let _ = wait
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(5));
                PeerVerdict::Untrusted("testPeer")
            }),
        )
        .expect("bridge server starts");

        let client = connect_pipe_once(&wide_null(&pipe_name)).expect("client connects");
        // This test process owns the pipe and is also the reference image.
        assert!(pipe_server_is_our_image(client.0));
        // Anything that is not a pipe owned by a process cannot vouch for it.
        assert!(!pipe_server_is_our_image(null_mut()));
        checked.send(()).unwrap();
        drop(client);
        server.stop();
        drop(rx);
    }
}
