// One agent per selected identity, one connection at a time. All I/O is
// bounded and cancellation is drained before releasing OVERLAPPED or buffers.
use super::*;
use crate::ssh_protocol::{Application, Connection, Identity, MAX, Reply, Signing};
use std::sync::mpsc::{SyncSender, sync_channel};

pub(crate) fn openssh_path(app: Application) -> Option<String> {
    let binary = match app {
        Application::Ssh => "ssh.exe",
        Application::Git => "ssh-keygen.exe",
    };
    Some(peer::openssh_path(binary)?.to_str()?.replace('\\', "/"))
}

pub(crate) struct Pending {
    pub request: Signing,
    pub reply: SyncSender<Vec<u8>>,
    pub pid: u32,
}
pub(crate) struct Server {
    stop: Arc<OwnedHandle>,
    pub name: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        unsafe {
            SetEvent(self.stop.0);
        }
    }
}
fn event() -> Option<OwnedHandle> {
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    (!h.is_null()).then_some(OwnedHandle(h))
}
struct Channel {
    pipe: OwnedHandle,
    stop: Arc<OwnedHandle>,
    io: OwnedHandle,
}
impl Channel {
    fn stopped(&self) -> bool {
        unsafe { WaitForMultipleObjects(1, &self.stop.0, 0, 0) != 258 }
    }
    fn op(
        &self,
        timeout: u32,
        start: impl FnOnce(*mut Overlapped, *mut u32) -> i32,
        connect: bool,
    ) -> Option<usize> {
        if self.stopped() {
            return None;
        }
        let mut ov = Overlapped::new(self.io.0);
        let mut n = 0;
        unsafe {
            if ResetEvent(self.io.0) == 0 {
                return None;
            }
            if start(&mut ov, &mut n) != 0 {
                return Some(n as usize);
            }
            match GetLastError() {
                ERROR_PIPE_CONNECTED if connect => return Some(0),
                ERROR_IO_PENDING => {}
                _ => return None,
            }
            let wait = [self.io.0, self.stop.0];
            if WaitForMultipleObjects(2, wait.as_ptr(), 0, timeout) != WAIT_OBJECT_0 {
                CancelIoEx(self.pipe.0, &ov);
                GetOverlappedResult(self.pipe.0, &mut ov, &mut n, 1);
                return None;
            }
            (GetOverlappedResult(self.pipe.0, &mut ov, &mut n, 1) != 0).then_some(n as usize)
        }
    }
    fn read(&self, mut bytes: &mut [u8]) -> Option<()> {
        while !bytes.is_empty() {
            let n = self.op(
                15000,
                |ov, n| unsafe {
                    ReadFile(
                        self.pipe.0,
                        bytes.as_mut_ptr().cast(),
                        bytes.len() as u32,
                        n,
                        ov,
                    )
                },
                false,
            )?;
            if n == 0 {
                return None;
            }
            bytes = &mut bytes[n..];
        }
        Some(())
    }
    fn write(&self, body: &[u8]) -> Option<()> {
        let mut packet = Vec::with_capacity(4 + body.len());
        packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
        packet.extend_from_slice(body);
        let mut bytes = packet.as_slice();
        while !bytes.is_empty() {
            let n = self.op(
                5000,
                |ov, n| unsafe {
                    WriteFile(
                        self.pipe.0,
                        bytes.as_ptr().cast(),
                        bytes.len() as u32,
                        n,
                        ov,
                    )
                },
                false,
            )?;
            if n == 0 {
                return None;
            }
            bytes = &bytes[n..];
        }
        Some(())
    }
    fn serve(&self, id: &Identity, tx: &mpsc::UnboundedSender<Pending>) -> Option<()> {
        let (mut pid, mut session, mut ours) = (0, 0, 0);
        if unsafe {
            GetNamedPipeClientProcessId(self.pipe.0, &mut pid) == 0
                || ProcessIdToSessionId(pid, &mut session) == 0
                || ProcessIdToSessionId(GetCurrentProcessId(), &mut ours) == 0
        } || session != ours
        {
            return None;
        }
        let binary = match id.app {
            Application::Ssh => "ssh.exe",
            Application::Git => "ssh-keygen.exe",
        };
        if !peer::ssh_client(pid, binary) {
            return None;
        }
        let mut conn = Connection::default();
        for _ in 0..16 {
            let mut header = [0; 4];
            self.read(&mut header)?;
            let n = u32::from_be_bytes(header) as usize;
            if !(1..=MAX).contains(&n) {
                return None;
            }
            let mut frame = Zeroizing::new(vec![0u8; n]);
            self.read(&mut frame)?;
            let reply = match conn.handle(id, &frame) {
                Reply::Bytes(out) => out,
                Reply::Approve(request) => {
                    if !peer::ssh_client(pid, binary) || self.stopped() {
                        return None;
                    }
                    let (reply, rx) = sync_channel(1);
                    tx.unbounded_send(Pending {
                        request,
                        reply,
                        pid,
                    })
                    .ok()?;
                    let response = rx
                        .recv_timeout(Duration::from_secs(45))
                        .unwrap_or_else(|_| vec![5]);
                    if self.stopped() || !peer::ssh_client(pid, binary) {
                        return None;
                    }
                    response
                }
            };
            self.write(&reply)?;
        }
        Some(())
    }
}
impl Server {
    pub fn start(id: Identity, tx: mpsc::UnboundedSender<Pending>) -> Option<Self> {
        let name = format!(r"\\.\pipe\Bytewarden.SSH.{}", uuid::Uuid::new_v4().simple());
        let descriptor = peer::PipeSecurity::new()?;
        let raw = unsafe {
            CreateNamedPipeW(
                wide_null(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | 0x00080000,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                descriptor.attributes().cast(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return None;
        }
        let pipe = OwnedHandle(raw);
        let stop = Arc::new(event()?);
        let channel = Channel {
            pipe,
            stop: stop.clone(),
            io: event()?,
        };
        std::thread::Builder::new()
            .name("bytewarden-ssh".into())
            .spawn(move || {
                while !channel.stopped() {
                    if channel
                        .op(
                            u32::MAX,
                            |ov, _| unsafe { ConnectNamedPipe(channel.pipe.0, ov) },
                            true,
                        )
                        .is_none()
                    {
                        break;
                    }
                    let _ = channel.serve(&id, &tx);
                    unsafe {
                        DisconnectNamedPipe(channel.pipe.0);
                    }
                }
            })
            .ok()?;
        Some(Self { stop, name })
    }
}
