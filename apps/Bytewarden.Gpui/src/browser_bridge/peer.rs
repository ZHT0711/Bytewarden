//! Peer identity checks for the desktop <-> native-host bridge.
//!
//! Both ends of the bridge are this same executable: the desktop owns the pipe
//! or socket, and a browser starts the native-host relay. A peer is trusted
//! only when its image is that executable (the same file, or a byte-identical
//! copy) and, for clients of the desktop, when the process that started it is a
//! known browser. Only the immediate parent counts: a program run from a
//! browser download is itself a child of the browser, so walking further up the
//! ancestry would trust it.
//!
//! This removes the ability of an unrelated same-user program to speak the
//! bridge protocol directly. The browser check matches image file names, not a
//! signature, and malware already running as the same user can read this
//! process's memory; neither is a boundary this module claims to close.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use sha2::{Digest, Sha256};

/// Lower-case image file names allowed to start the native-host relay. A
/// browser missing from this list is rejected and reported in the desktop's
/// bridge status; add it here rather than matching by prefix.
const BROWSER_PROCESS_NAMES: &[&str] = &[
    // Firefox and its derivatives
    "firefox",
    "firefox.exe",
    "firefox-bin",
    "firefox-esr",
    "firefox-esr.exe",
    "firefox-developer-edition",
    "firefox-developer-edition.exe",
    "librewolf",
    "librewolf.exe",
    "librewolf-bin",
    "waterfox",
    "waterfox.exe",
    "zen",
    "zen.exe",
    "zen-bin",
    "floorp",
    "floorp.exe",
    "floorp-bin",
    // Chromium and its derivatives
    "chrome",
    "chrome.exe",
    "google-chrome",
    "google-chrome-stable",
    "google chrome",
    "chromium",
    "chromium.exe",
    "chromium-browser",
    "msedge",
    "msedge.exe",
    "microsoft-edge",
    "microsoft-edge-stable",
    "microsoft edge",
    "brave",
    "brave.exe",
    "brave-browser",
    "brave-browser-stable",
    "brave browser",
    "vivaldi",
    "vivaldi.exe",
    "vivaldi-stable",
    "opera",
    "opera.exe",
    "arc",
    "arc.exe",
];

/// What the platform layer learned about the process at the other end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PeerFacts {
    /// The peer runs this executable: the same file, or a byte-identical copy.
    pub(super) image_matches: bool,
    /// Lower-case file name of the peer's image; diagnostics only.
    pub(super) image_name: Option<String>,
    /// Lower-case file name of the image of the process that started the peer.
    pub(super) parent_name: Option<String>,
    /// The parent was created no later than the peer, so its PID was not reused.
    pub(super) parent_is_older: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PeerVerdict {
    /// The peer is trusted. `browser` names the image that started it, when the
    /// caller is required to have been started by a browser.
    Trusted {
        browser: String,
    },
    Untrusted(&'static str),
}

fn is_browser_process_name(name: &str) -> bool {
    BROWSER_PROCESS_NAMES.contains(&name.trim().to_ascii_lowercase().as_str())
}

/// Desktop-side rule for a process that connected to the pipe or socket.
pub(super) fn judge_client(facts: &PeerFacts) -> PeerVerdict {
    if !facts.image_matches {
        return PeerVerdict::Untrusted("imageMismatch");
    }
    let Some(parent) = facts.parent_name.as_deref() else {
        return PeerVerdict::Untrusted("parentUnknown");
    };
    if !is_browser_process_name(parent) {
        return PeerVerdict::Untrusted("parentNotBrowser");
    }
    if !facts.parent_is_older {
        return PeerVerdict::Untrusted("parentPidReused");
    }
    PeerVerdict::Trusted {
        browser: parent.to_owned(),
    }
}

/// Relay-side rule for the process that owns the pipe or socket.
pub(super) fn judge_server(facts: &PeerFacts) -> PeerVerdict {
    if facts.image_matches {
        PeerVerdict::Trusted {
            browser: String::new(),
        }
    } else {
        PeerVerdict::Untrusted("imageMismatch")
    }
}

/// Product name shown in the approval dialog for a trusted browser image.
pub(super) fn browser_display_name(browser: &str) -> String {
    let lowered = browser.trim().to_ascii_lowercase();
    let name = lowered.strip_suffix(".exe").unwrap_or(&lowered);
    match name {
        "firefox" | "firefox-bin" | "firefox-esr" => "Firefox".into(),
        "chrome" | "google-chrome" | "google-chrome-stable" | "google chrome" => "Chrome".into(),
        "msedge" | "microsoft-edge" | "microsoft-edge-stable" | "microsoft edge" => "Edge".into(),
        "brave" | "brave-browser" | "brave-browser-stable" | "brave browser" => "Brave".into(),
        "chromium" | "chromium-browser" => "Chromium".into(),
        "vivaldi" | "vivaldi-stable" => "Vivaldi".into(),
        "opera" => "Opera".into(),
        "arc" => "Arc".into(),
        // A derivative that is trusted but has no product name of its own.
        _ => name.to_owned(),
    }
}

/// User-facing explanation of why a bridge connection was refused.
pub(super) fn rejection_text(reason: &str) -> &'static str {
    match reason {
        "imageMismatch" => "连接方不是本程序的原生通信宿主",
        "processUnavailable" => "无法读取连接方进程的信息",
        "imageUnavailable" => "无法读取连接方的程序路径",
        "parentUnknown" => "无法确认是哪个进程启动了连接方",
        "parentNotBrowser" => "连接方不是由受支持的浏览器启动",
        "parentPidReused" => "无法确认启动连接方的进程身份",
        "sessionMismatch" => "连接方属于另一个桌面会话",
        "uidMismatch" => "连接方属于另一个系统用户",
        _ => "未知原因",
    }
}

type FileDigest = [u8; 32];

/// The executable this process runs from. Peers must be this file, or a
/// byte-identical copy of it.
#[derive(Clone, Debug)]
pub(super) struct ReferenceImage {
    path: PathBuf,
    digest: Arc<OnceLock<Option<FileDigest>>>,
}

impl ReferenceImage {
    pub(super) fn current_exe() -> Self {
        Self {
            // The proc link follows the image that is actually running, even
            // after a package upgrade replaces the file on disk.
            #[cfg(target_os = "linux")]
            path: PathBuf::from("/proc/self/exe"),
            #[cfg(not(target_os = "linux"))]
            path: std::env::current_exe().unwrap_or_default(),
            digest: Arc::new(OnceLock::new()),
        }
    }

    pub(super) fn matches(&self, candidate: &Path) -> bool {
        if same_file(candidate, &self.path) {
            return true;
        }
        // A hard link is caught above; a copy made across volumes has to be
        // byte-identical.
        match (file_digest(candidate), self.cached_digest()) {
            (Some(theirs), Some(ours)) => theirs == ours,
            _ => false,
        }
    }

    fn cached_digest(&self) -> Option<FileDigest> {
        *self.digest.get_or_init(|| file_digest(&self.path))
    }
}

fn file_digest(path: &Path) -> Option<FileDigest> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hasher.finalize().into())
}

/// File name of a path held as text, such as the target of a proc link.
#[cfg(target_os = "linux")]
fn path_file_name(path: &str) -> Option<String> {
    Some(
        Path::new(path)
            .file_name()?
            .to_string_lossy()
            .to_ascii_lowercase(),
    )
}

/// Parent PID from the text of `/proc/<pid>/status`.
#[cfg(any(target_os = "linux", test))]
fn parse_ppid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|value| value.trim().parse().ok())
}

/// Start time from the text of `/proc/<pid>/stat`. The command name in the
/// second field may contain spaces and parentheses, so fields are counted after
/// its closing parenthesis; the start time is field 22.
#[cfg(any(target_os = "linux", test))]
fn parse_start_time(stat: &str) -> Option<u64> {
    let after_command = stat.rsplit_once(')')?.1;
    after_command
        .split_whitespace()
        .nth(22 - 3)
        .and_then(|field| field.parse().ok())
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::{OsString, c_void},
        os::windows::ffi::OsStringExt as _,
        path::{Path, PathBuf},
        ptr::{null, null_mut},
    };

    use super::{PeerFacts, ReferenceImage};

    type Handle = *mut c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TH32CS_SNAPPROCESS: u32 = 0x2;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;

    #[repr(C)]
    pub(crate) struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn zero() -> Self {
            Self { low: 0, high: 0 }
        }
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation: FileTime,
        access: FileTime,
        write: FileTime,
        volume_serial: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        parent_pid: u32,
        priority_base: i32,
        flags: u32,
        exe: [u16; 260],
    }

    struct OwnedHandle(Handle);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn wide_null(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn file_name(path: &Path) -> Option<String> {
        Some(path.file_name()?.to_string_lossy().to_ascii_lowercase())
    }

    fn open_process(pid: u32) -> Option<OwnedHandle> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        (!handle.is_null()).then_some(OwnedHandle(handle))
    }

    fn image_path(process: Handle) -> Option<PathBuf> {
        let mut buffer = [0u16; 32 * 1024];
        let mut length = buffer.len() as u32;
        let found =
            unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) };
        if found == 0 {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(
            &buffer[..length as usize],
        )))
    }

    pub(crate) fn openssh_path(binary: &str) -> Option<PathBuf> {
        if !matches!(binary, "ssh.exe" | "ssh-keygen.exe") {
            return None;
        }
        let mut root = [0u16; 1024];
        let len = unsafe { GetSystemDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
        if len == 0 || len >= root.len() {
            return None;
        }
        let path = PathBuf::from(OsString::from_wide(&root[..len]))
            .join("OpenSSH")
            .join(binary);
        path.is_file().then_some(path)
    }

    pub(crate) fn ssh_client(pid: u32, binary: &str) -> bool {
        let Some(process) = open_process(pid) else {
            return false;
        };
        let Some(path) = image_path(process.0) else {
            return false;
        };
        let Some(expected) = openssh_path(binary) else {
            return false;
        };
        path.as_os_str().eq_ignore_ascii_case(expected.as_os_str()) && same_file(&path, &expected)
    }

    fn creation_time(process: Handle) -> Option<u64> {
        let (mut created, mut exited, mut kernel, mut user) = (
            FileTime::zero(),
            FileTime::zero(),
            FileTime::zero(),
            FileTime::zero(),
        );
        let found =
            unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) };
        if found == 0 {
            return None;
        }
        Some(u64::from(created.high) << 32 | u64::from(created.low))
    }

    fn exe_name(exe: &[u16]) -> Option<String> {
        let length = exe.iter().position(|unit| *unit == 0).unwrap_or(exe.len());
        let name = String::from_utf16_lossy(&exe[..length])
            .trim()
            .to_ascii_lowercase();
        (!name.is_empty()).then_some(name)
    }

    fn scan_processes(mut visit: impl FnMut(u32, u32, &[u16])) -> Option<()> {
        let snapshot = OwnedHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
        if snapshot.0 == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
        entry.size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
        while more != 0 {
            visit(entry.pid, entry.parent_pid, &entry.exe);
            more = unsafe { Process32NextW(snapshot.0, &mut entry) };
        }
        Some(())
    }

    /// PID of the process that started `pid`, and the image name of that
    /// process while it is still listed.
    fn parent(pid: u32) -> Option<(u32, Option<String>)> {
        let mut parent_pid = None;
        scan_processes(|entry_pid, entry_parent, _| {
            if entry_pid == pid {
                parent_pid = Some(entry_parent);
            }
        })?;
        let parent_pid = parent_pid?;
        if parent_pid == 0 {
            return Some((0, None));
        }
        // The parent is usually listed before its child, so find it separately.
        let mut name = None;
        scan_processes(|entry_pid, _, exe| {
            if entry_pid == parent_pid && name.is_none() {
                name = exe_name(exe);
            }
        })?;
        Some((parent_pid, name))
    }

    pub(crate) fn inspect_process(
        pid: u32,
        reference: &ReferenceImage,
    ) -> Result<PeerFacts, &'static str> {
        let process = open_process(pid).ok_or("processUnavailable")?;
        let path = image_path(process.0).ok_or("imageUnavailable")?;
        let own_created = creation_time(process.0);
        let (parent_pid, parent_name) = parent(pid).unwrap_or((0, None));
        let parent_created = (parent_pid != 0)
            .then(|| open_process(parent_pid))
            .flatten()
            .and_then(|parent| creation_time(parent.0));
        Ok(PeerFacts {
            image_matches: reference.matches(&path),
            image_name: file_name(&path),
            parent_name,
            parent_is_older: matches!((parent_created, own_created), (Some(a), Some(b)) if a <= b),
        })
    }

    /// Security attributes restricting the bridge pipe to SYSTEM and the
    /// current user, with a protected DACL so inherited entries cannot widen it.
    pub(crate) struct PipeSecurity {
        descriptor: *mut c_void,
        attributes: SecurityAttributes,
    }

    // The descriptor is heap-allocated and owned by this value alone, so moving
    // the value between threads moves the only reference to it.
    unsafe impl Send for PipeSecurity {}

    impl PipeSecurity {
        pub(crate) fn new() -> Option<Self> {
            let sid = current_user_sid()?;
            let text = wide_null(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"));
            let mut descriptor: *mut c_void = null_mut();
            let built = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut descriptor,
                    null_mut(),
                )
            };
            if built == 0 || descriptor.is_null() {
                return None;
            }
            Some(Self {
                descriptor,
                attributes: SecurityAttributes {
                    length: std::mem::size_of::<SecurityAttributes>() as u32,
                    descriptor,
                    inherit: 0,
                },
            })
        }

        pub(crate) fn attributes(&self) -> *const SecurityAttributes {
            &self.attributes
        }
    }

    impl Drop for PipeSecurity {
        fn drop(&mut self) {
            unsafe {
                let _ = LocalFree(self.descriptor);
            }
        }
    }

    /// Text form of the current user's SID, for a security descriptor.
    fn current_user_sid() -> Option<String> {
        let mut token: Handle = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let token = OwnedHandle(token);
        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token.0, TOKEN_USER, null_mut(), 0, &mut needed) };
        let mut buffer = vec![0u8; needed as usize];
        if needed == 0
            || unsafe {
                GetTokenInformation(
                    token.0,
                    TOKEN_USER,
                    buffer.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } == 0
        {
            return None;
        }
        // TOKEN_USER begins with SID_AND_ATTRIBUTES, whose first field is the SID.
        let sid = unsafe { *buffer.as_ptr().cast::<*mut c_void>() };
        let mut text: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
            return None;
        }
        // A SID string never exceeds SDDL_MAX_SID_SIZE characters.
        let length = (0..186).find(|index| unsafe { *text.add(*index) } == 0)?;
        let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
        unsafe {
            let _ = LocalFree(text.cast());
        }
        Some(sid)
    }

    pub(crate) fn same_file(left: &Path, right: &Path) -> bool {
        match (file_identity(left), file_identity(right)) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    }

    fn file_identity(path: &Path) -> Option<(u32, u64)> {
        let text = wide_null(&path.to_string_lossy());
        let file = unsafe {
            CreateFileW(
                text.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_ALL,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if file == INVALID_HANDLE_VALUE {
            return None;
        }
        let file = OwnedHandle(file);
        let mut information: ByHandleFileInformation = unsafe { std::mem::zeroed() };
        let found = unsafe { GetFileInformationByHandle(file.0, &mut information) };
        if found == 0 {
            return None;
        }
        Some((
            information.volume_serial,
            u64::from(information.file_index_high) << 32 | u64::from(information.file_index_low),
        ))
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn GetFileInformationByHandle(
            file: Handle,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            information: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }
}

#[cfg(windows)]
pub(super) use windows::{PipeSecurity, inspect_process, openssh_path, same_file, ssh_client};

#[cfg(unix)]
mod unix {
    use std::{
        os::unix::{fs::MetadataExt, io::AsRawFd, net::UnixStream},
        path::Path,
    };

    use super::{PeerFacts, ReferenceImage};

    pub(crate) fn same_file(left: &Path, right: &Path) -> bool {
        match (std::fs::metadata(left), std::fs::metadata(right)) {
            (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
            _ => false,
        }
    }

    /// PID and UID of the process at the other end of an accepted stream.
    pub(crate) fn peer_credentials(stream: &UnixStream) -> Option<(u32, u32)> {
        let fd = stream.as_raw_fd();
        #[cfg(target_os = "linux")]
        {
            let mut credentials = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let status = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut credentials as *mut libc::ucred).cast(),
                    &mut length,
                )
            };
            return (status == 0 && credentials.pid > 0)
                .then_some((credentials.pid as u32, credentials.uid));
        }
        #[cfg(target_os = "macos")]
        {
            let mut credentials: libc::xucred = unsafe { std::mem::zeroed() };
            let mut length = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
            let mut pid: libc::pid_t = 0;
            let mut pid_length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            let status = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERCRED,
                    (&mut credentials as *mut libc::xucred).cast(),
                    &mut length,
                )
            };
            let pid_status = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut pid_length,
                )
            };
            return (status == 0 && pid_status == 0 && pid > 0)
                .then_some((pid as u32, credentials.cr_uid));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = fd;
            None
        }
    }

    pub(crate) fn inspect_process(
        pid: u32,
        reference: &ReferenceImage,
    ) -> Result<PeerFacts, &'static str> {
        #[cfg(target_os = "linux")]
        {
            linux::inspect_process(pid, reference)
        }
        #[cfg(target_os = "macos")]
        {
            macos::inspect_process(pid, reference)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (pid, reference);
            Err("unsupportedPlatform")
        }
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use std::path::{Path, PathBuf};

        use super::super::{
            PeerFacts, ReferenceImage, parse_ppid, parse_start_time, path_file_name,
        };

        pub(super) fn inspect_process(
            pid: u32,
            reference: &ReferenceImage,
        ) -> Result<PeerFacts, &'static str> {
            // The proc entries below are magic links: they resolve to the image
            // that is running even after it was replaced or deleted on disk.
            let exe = PathBuf::from(format!("/proc/{pid}/exe"));
            let target = std::fs::read_link(&exe).map_err(|_| "imageUnavailable")?;
            let parent_pid = parent_pid(pid);
            let parent_started = parent_pid.and_then(start_time);
            let own_started = start_time(pid);
            Ok(PeerFacts {
                image_matches: reference.matches(&exe),
                image_name: image_name(&target),
                parent_name: parent_pid
                    .and_then(|parent| std::fs::read_link(format!("/proc/{parent}/exe")).ok())
                    .and_then(|target| image_name(&target)),
                parent_is_older: matches!((parent_started, own_started), (Some(a), Some(b)) if a <= b),
            })
        }

        fn image_name(target: &Path) -> Option<String> {
            // A replaced image is reported as "<path> (deleted)".
            path_file_name(target.to_string_lossy().trim_end_matches(" (deleted)"))
        }

        fn parent_pid(pid: u32) -> Option<u32> {
            parse_ppid(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
        }

        fn start_time(pid: u32) -> Option<u64> {
            parse_start_time(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
        }
    }

    #[cfg(target_os = "macos")]
    mod macos {
        use std::{
            ffi::OsStr,
            os::unix::ffi::OsStrExt as _,
            path::{Path, PathBuf},
        };

        use super::super::{PeerFacts, ReferenceImage};

        pub(super) fn inspect_process(
            pid: u32,
            reference: &ReferenceImage,
        ) -> Result<PeerFacts, &'static str> {
            let exe = image_path(pid).ok_or("imageUnavailable")?;
            let own_started = basic_info(pid).ok_or("processUnavailable")?.1;
            let parent_pid = basic_info(pid)
                .map(|(parent, _)| parent)
                .filter(|parent| *parent > 0);
            let parent_started = parent_pid.and_then(basic_info).map(|(_, started)| started);
            Ok(PeerFacts {
                image_matches: reference.matches(&exe),
                image_name: file_name(&exe),
                parent_name: parent_pid
                    .and_then(image_path)
                    .and_then(|path| file_name(&path)),
                parent_is_older: matches!((parent_started, Some(own_started)), (Some(a), Some(b)) if a <= b),
            })
        }

        fn file_name(path: &Path) -> Option<String> {
            Some(path.file_name()?.to_string_lossy().to_ascii_lowercase())
        }

        /// Path of the image a process runs from. The returned length counts
        /// the terminating NUL.
        fn image_path(pid: u32) -> Option<PathBuf> {
            let mut buffer = [0u8; 4096];
            let length = unsafe {
                libc::proc_pidpath(
                    pid as libc::c_int,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                )
            };
            let length = usize::try_from(length).ok().filter(|length| *length > 1)?;
            Some(PathBuf::from(OsStr::from_bytes(&buffer[..length - 1])))
        }

        /// Parent PID and start time from the same record `ps` reads.
        fn basic_info(pid: u32) -> Option<(u32, u128)> {
            let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
            let got = unsafe {
                libc::proc_pidinfo(
                    pid as libc::c_int,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    (&mut info as *mut libc::proc_bsdinfo).cast(),
                    std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
                )
            };
            if got <= 0 {
                return None;
            }
            Some((
                info.pbi_ppid,
                u128::from(info.pbi_start_tvsec) * 1_000_000 + u128::from(info.pbi_start_tvusec),
            ))
        }
    }
}

#[cfg(unix)]
pub(super) use unix::{inspect_process, peer_credentials, same_file};

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted_facts() -> PeerFacts {
        PeerFacts {
            image_matches: true,
            image_name: Some("bytewarden-native-host.exe".into()),
            parent_name: Some("firefox.exe".into()),
            parent_is_older: true,
        }
    }

    #[test]
    fn client_requires_own_image_and_an_older_browser_parent() {
        assert_eq!(
            judge_client(&trusted_facts()),
            PeerVerdict::Trusted {
                browser: "firefox.exe".into()
            }
        );
        let mut facts = trusted_facts();
        facts.image_matches = false;
        assert_eq!(
            judge_client(&facts),
            PeerVerdict::Untrusted("imageMismatch")
        );
        let mut facts = trusted_facts();
        facts.parent_name = None;
        assert_eq!(
            judge_client(&facts),
            PeerVerdict::Untrusted("parentUnknown")
        );
        for parent in [
            "explorer.exe",
            "powershell.exe",
            "chrome.exe.bak",
            "mychrome.exe",
        ] {
            let mut facts = trusted_facts();
            facts.parent_name = Some(parent.into());
            assert_eq!(
                judge_client(&facts),
                PeerVerdict::Untrusted("parentNotBrowser"),
                "{parent}"
            );
        }
        let mut facts = trusted_facts();
        facts.parent_is_older = false;
        assert_eq!(
            judge_client(&facts),
            PeerVerdict::Untrusted("parentPidReused")
        );
    }

    #[test]
    fn server_only_needs_to_be_our_image() {
        let mut facts = trusted_facts();
        facts.parent_name = None;
        facts.parent_is_older = false;
        assert!(matches!(judge_server(&facts), PeerVerdict::Trusted { .. }));
        facts.image_matches = false;
        assert_eq!(
            judge_server(&facts),
            PeerVerdict::Untrusted("imageMismatch")
        );
    }

    #[test]
    fn browser_names_are_whole_and_case_insensitive() {
        assert!(is_browser_process_name("Chrome.EXE"));
        assert!(is_browser_process_name("google chrome"));
        assert!(!is_browser_process_name("chrome.exe.bak"));
        assert!(!is_browser_process_name(""));
    }

    #[test]
    fn approval_shows_a_product_name_instead_of_the_image_file() {
        assert_eq!(browser_display_name("chrome.exe"), "Chrome");
        assert_eq!(browser_display_name("msedge.exe"), "Edge");
        assert_eq!(browser_display_name("Firefox.exe"), "Firefox");
        assert_eq!(browser_display_name("brave"), "Brave");
        assert_eq!(browser_display_name("librewolf.exe"), "librewolf");
    }

    #[test]
    fn reference_image_accepts_itself_and_identical_copies_only() {
        let dir = std::env::temp_dir().join(format!("bw-peer-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("original.bin");
        std::fs::write(&original, b"0123456789".repeat(8192)).unwrap();
        let reference = ReferenceImage {
            path: original.clone(),
            digest: Arc::new(OnceLock::new()),
        };
        assert!(reference.matches(&original));

        let copy = dir.join("copy.bin");
        std::fs::copy(&original, &copy).unwrap();
        assert!(!same_file(&copy, &original));
        assert!(reference.matches(&copy));

        let mut changed = std::fs::read(&copy).unwrap();
        changed[4096] ^= 0xff;
        std::fs::write(&copy, changed).unwrap();
        assert!(!reference.matches(&copy));
        assert!(!reference.matches(&dir.join("missing.bin")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn proc_fields_survive_command_names_with_spaces_and_parentheses() {
        let status = "Name:\tfirefox\nUmask:\t0022\nState:\tS (sleeping)\nPPid:\t4242\n";
        assert_eq!(parse_ppid(status), Some(4242));
        assert_eq!(parse_ppid("Name:\tinit\n"), None);

        let fields: Vec<String> = (4..=52).map(|number| number.to_string()).collect();
        let stat = format!("4243 (Web Content (2)) S {}", fields.join(" "));
        // Field 22 is the start time, and each field holds its own number.
        assert_eq!(parse_start_time(&stat), Some(22));
        assert_eq!(parse_start_time("4243 no parentheses S 1"), None);
    }

    #[cfg(windows)]
    #[test]
    fn this_process_is_its_own_image_with_an_older_parent() {
        let facts = inspect_process(std::process::id(), &ReferenceImage::current_exe()).unwrap();
        assert!(facts.image_matches);
        assert!(facts.image_name.is_some());
        // Whatever started the test runner, it existed first.
        assert!(facts.parent_is_older);
    }

    #[cfg(windows)]
    #[test]
    fn pipe_security_is_built_for_the_current_user() {
        let security = PipeSecurity::new().expect("current-user security descriptor");
        assert!(!security.attributes().is_null());
    }
}
