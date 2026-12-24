//! Windows subscriptions are scoped to the GPUI window. They only enqueue work;
//! GPUI is never entered synchronously from a native window procedure.
use super::{Capabilities, Event};

#[cfg(windows)]
mod native {
    use super::{Capabilities, Event};
    use gpui::Window;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::{
        cell::Cell,
        ffi::c_void,
        panic::{AssertUnwindSafe, catch_unwind},
        ptr,
        rc::Rc,
    };

    type Hwnd = *mut c_void;
    type SubclassProc = unsafe extern "system" fn(Hwnd, u32, usize, isize, usize, usize) -> isize;
    #[link(name = "comctl32")]
    unsafe extern "system" {
        fn SetWindowSubclass(
            window: Hwnd,
            proc: Option<SubclassProc>,
            id: usize,
            reference: usize,
        ) -> i32;
        fn RemoveWindowSubclass(window: Hwnd, proc: Option<SubclassProc>, id: usize) -> i32;
        fn DefSubclassProc(window: Hwnd, message: u32, parameter: usize, data: isize) -> isize;
    }
    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSRegisterSessionNotification(window: Hwnd, flags: u32) -> i32;
        fn WTSUnRegisterSessionNotification(window: Hwnd) -> i32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterHotKey(window: Hwnd, id: i32, modifiers: u32, key: u32) -> i32;
        fn UnregisterHotKey(window: Hwnd, id: i32) -> i32;
        fn RegisterSuspendResumeNotification(window: Hwnd, flags: u32) -> *mut c_void;
        fn UnregisterSuspendResumeNotification(registration: *mut c_void) -> i32;
        fn GetLastInputInfo(info: *mut LastInput) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetTickCount64() -> u64;
        fn GetTickCount() -> u32;
    }
    #[repr(C)]
    struct LastInput {
        size: u32,
        time: u32,
    }
    pub fn now() -> u64 {
        unsafe { GetTickCount64() }
    }
    pub fn idle_millis() -> Option<u64> {
        let mut input = LastInput {
            size: std::mem::size_of::<LastInput>() as u32,
            time: 0,
        };
        (unsafe { GetLastInputInfo(&mut input) } != 0)
            .then(|| u64::from(unsafe { GetTickCount() }.wrapping_sub(input.time)))
    }
    const LOCK_HOTKEY: i32 = 0x4257;
    struct State {
        attached: Cell<bool>,
        hotkey: Cell<bool>,
        callback: Rc<dyn Fn(Event)>,
    }
    pub struct Host {
        window: Hwnd,
        state: Option<Box<State>>,
        lock: bool,
        power: *mut c_void,
    }
    fn subclass_id() -> usize {
        window_proc as *const () as usize
    }
    unsafe extern "system" fn window_proc(
        window: Hwnd,
        message: u32,
        parameter: usize,
        data: isize,
        _: usize,
        reference: usize,
    ) -> isize {
        // No panic may unwind across the OS boundary, including executor shutdown.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let state = unsafe { &*(reference as *const State) };
            let event = match (message, parameter) {
                (0x0312, id) if state.hotkey.get() && id == LOCK_HOTKEY as usize => {
                    Some(Event::Emergency)
                }
                // Console disconnect (fast user switch), remote disconnect, lock.
                (0x02B1, 0x02 | 0x04 | 0x07) => Some(Event::Lock),
                (0x0218, 0x04 | 0x12) => Some(Event::Sleep), // suspend and automatic resume
                _ => None,
            };
            if let Some(event) = event {
                (state.callback)(event);
            }
            if message == 0x0082 {
                if state.hotkey.get() {
                    unsafe { UnregisterHotKey(window, LOCK_HOTKEY) };
                }
                // WM_NCDESTROY: invalidate before the handle can be reused.
                state.attached.set(false);
                unsafe {
                    RemoveWindowSubclass(window, Some(window_proc), subclass_id());
                }
            }
        }));
        // comctl32 retains and invokes the existing subclass/window-procedure chain.
        unsafe { DefSubclassProc(window, message, parameter, data) }
    }
    impl Host {
        pub fn new(window: &Window, callback: impl Fn(Event) + 'static) -> Option<Self> {
            let RawWindowHandle::Win32(handle) =
                HasWindowHandle::window_handle(window).ok()?.as_raw()
            else {
                return None;
            };
            let window = handle.hwnd.get() as Hwnd;
            Self::attach(window, callback)
        }
        fn attach(window: Hwnd, callback: impl Fn(Event) + 'static) -> Option<Self> {
            let state = Box::new(State {
                attached: Cell::new(false),
                hotkey: Cell::new(false),
                callback: Rc::new(callback),
            });
            let reference = (&*state as *const State) as usize;
            if unsafe { SetWindowSubclass(window, Some(window_proc), subclass_id(), reference) }
                == 0
            {
                return None;
            }
            state.attached.set(true);
            // Ctrl+Alt+Shift+L, MOD_NOREPEAT. A conflicting registration is reported in Settings.
            state
                .hotkey
                .set(unsafe { RegisterHotKey(window, LOCK_HOTKEY, 0x4007, b'L' as u32) } != 0);
            Some(Self {
                window,
                state: Some(state),
                lock: unsafe { WTSRegisterSessionNotification(window, 0) } != 0,
                power: unsafe { RegisterSuspendResumeNotification(window, 0) },
            })
        }
        pub fn capabilities(&self) -> Capabilities {
            Capabilities {
                hotkey: self
                    .state
                    .as_ref()
                    .is_some_and(|s| s.attached.get() && s.hotkey.get()),
                lock: self.lock,
                sleep: !self.power.is_null(),
                idle: true,
            }
        }
    }
    impl Drop for Host {
        fn drop(&mut self) {
            if !self.power.is_null() {
                unsafe {
                    UnregisterSuspendResumeNotification(self.power);
                }
                self.power = ptr::null_mut();
            }
            if let Some(state) = self.state.take()
                && state.attached.replace(false)
            {
                if state.hotkey.get() {
                    unsafe { UnregisterHotKey(self.window, LOCK_HOTKEY) };
                }
                if self.lock {
                    unsafe {
                        WTSUnRegisterSessionNotification(self.window);
                    }
                }
                if unsafe { RemoveWindowSubclass(self.window, Some(window_proc), subclass_id()) }
                    == 0
                {
                    // A retained OS callback must never point to freed state.
                    // Fail safely on unexpected removal failure (normally only
                    // possible if another owner changed the subclass chain).
                    Box::leak(state);
                }
            }
        }
    }
    #[test]
    #[ignore = "briefly registers the actual Windows emergency hotkey in a dedicated process"]
    fn native_emergency_registration_dispatch_and_release() {
        use std::cell::RefCell;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HWND_MESSAGE, SendMessageW, WM_HOTKEY,
            WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
        };
        let window = unsafe {
            CreateWindowExW(
                0,
                windows_sys::w!("STATIC"),
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        assert!(!window.is_null());
        let events = Rc::new(RefCell::new(Vec::new()));
        let received = events.clone();
        let host = Host::attach(window, move |event| received.borrow_mut().push(event)).unwrap();
        assert!(host.capabilities().hotkey, "hotkey unavailable or in use");
        let send = |message, id| unsafe { SendMessageW(window, message, id, 0) };
        send(WM_HOTKEY, 0);
        send(WM_HOTKEY, LOCK_HOTKEY as usize);
        for id in [2, 4, 7] {
            send(WM_WTSSESSION_CHANGE, id);
        }
        for id in [4, 0x12] {
            send(WM_POWERBROADCAST, id);
        }
        drop(host);
        send(WM_HOTKEY, LOCK_HOTKEY as usize);
        assert_eq!(
            *events.borrow(),
            [
                Event::Emergency,
                Event::Lock,
                Event::Lock,
                Event::Lock,
                Event::Sleep,
                Event::Sleep
            ]
        );
        let host = Host::attach(window, |_| {}).unwrap();
        assert!(host.capabilities().hotkey);
        assert_ne!(unsafe { DestroyWindow(window) }, 0);
        assert!(!host.capabilities().hotkey);
    }
}
#[cfg(windows)]
pub use native::{Host, idle_millis, now};

#[cfg(not(windows))]
pub struct Host;
#[cfg(not(windows))]
impl Host {
    pub fn new(_: &gpui::Window, _: impl Fn(Event) + 'static) -> Option<Self> {
        None
    }
    pub fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }
}
#[cfg(not(windows))]
pub fn now() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
#[cfg(not(windows))]
pub fn idle_millis() -> Option<u64> {
    None
}
