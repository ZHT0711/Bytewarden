//! Windows clipboard transaction for explicit copies of vault and generator output.
//! Text is published only after the History and cloud formats both advertise zero.

/// Take ownership of a single explicit paste. Never concatenate separate entries
/// into a candidate field name or value. Drop the owned text on every error path.
pub(crate) fn single_text(cx: &gpui::App) -> Result<zeroize::Zeroizing<String>, &'static str> {
    let mut text = None;
    let mut ambiguous = false;
    for entry in cx
        .read_from_clipboard()
        .into_iter()
        .flat_map(|item| item.into_entries())
    {
        if let gpui::ClipboardEntry::String(value) = entry {
            ambiguous |= text
                .replace(zeroize::Zeroizing::new(value.into_text()))
                .is_some();
        }
    }
    if ambiguous {
        return Err("请一次只粘贴一段文本。");
    }
    text.ok_or("剪贴板中没有可识别的文本。")
}

#[cfg(windows)]
mod native {
    use std::{mem, ptr, slice};
    use uuid::Uuid;
    use windows_sys::Win32::{
        Foundation::{GlobalFree, HGLOBAL, HWND},
        System::{
            DataExchange::{
                CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
                OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
            },
            Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock},
        },
        UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE},
    };
    use zeroize::{Zeroize, Zeroizing};

    const CF_UNICODETEXT: u32 = 13;

    struct Access;
    impl Access {
        fn open(window: HWND) -> Option<Self> {
            // A private message-only window gives the lock a process-owned HWND.
            // Construct the guard only on success. Dropping it closes the clipboard.
            if window.is_null() || unsafe { OpenClipboard(window) } == 0 {
                return None;
            }
            Some(Self)
        }
    }
    impl Drop for Access {
        fn drop(&mut self) {
            unsafe { CloseClipboard() };
        }
    }

    struct Block(HGLOBAL, usize);
    impl Block {
        fn from_bytes(bytes: &[u8]) -> Option<Self> {
            let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
            if handle.is_null() {
                return None;
            }
            let block = Self(handle, bytes.len());
            let location = unsafe { GlobalLock(handle) };
            if location.is_null() {
                return None;
            }
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), location.cast(), bytes.len());
                GlobalUnlock(handle);
            }
            Some(block)
        }
        fn publish(mut self, format: u32) -> bool {
            if unsafe { SetClipboardData(format, self.0) }.is_null() {
                return false;
            }
            self.0 = ptr::null_mut();
            true
        }
    }
    impl Drop for Block {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let pointer = GlobalLock(self.0);
                    if !pointer.is_null() {
                        slice::from_raw_parts_mut(pointer.cast::<u8>(), self.1).zeroize();
                        GlobalUnlock(self.0);
                    }
                    GlobalFree(self.0);
                }
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }
    fn format(name: &str) -> u32 {
        unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) }
    }

    #[derive(Clone, Copy)]
    struct Token {
        sequence: u32,
        owner: Uuid,
    }

    // Allocate every format before opening the clipboard. Partial allocation
    // drops and wipes earlier blocks. Publish text only after both opt-outs.
    fn prepare_copy(text: &str, owner: Uuid) -> Option<[(u32, Block); 4]> {
        if text.is_empty() || text.contains('\0') {
            return None;
        }
        let history = format("CanIncludeInClipboardHistory");
        let cloud = format("CanUploadToCloudClipboard");
        let marker = format("Bytewarden.GPUI.ClipboardOwner");
        if history == 0 || cloud == 0 || marker == 0 {
            return None;
        }
        let wide = Zeroizing::new(wide(text));
        let unicode = unsafe {
            slice::from_raw_parts(wide.as_ptr().cast(), std::mem::size_of_val(wide.as_slice()))
        };
        Some([
            (history, Block::from_bytes(&[0; 4])?),
            (cloud, Block::from_bytes(&[0; 4])?),
            (marker, Block::from_bytes(owner.as_bytes())?),
            (CF_UNICODETEXT, Block::from_bytes(unicode)?),
        ])
    }

    #[derive(Default)]
    pub struct Clipboard {
        window: HWND,
        token: Option<Token>,
    }

    impl Clipboard {
        fn ensure_window(&mut self) -> HWND {
            if self.window.is_null() {
                self.window = unsafe {
                    CreateWindowExW(
                        0,
                        wide("STATIC").as_ptr(),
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
            }
            self.window
        }

        pub fn copy(&mut self, text: &str) -> bool {
            let owner = Uuid::new_v4();
            let Some(blocks) = prepare_copy(text, owner) else {
                return false;
            };
            let Some(_access) = Access::open(self.ensure_window()) else {
                return false;
            };
            if unsafe { EmptyClipboard() } == 0 {
                return false;
            }
            self.token = None;
            let ok = blocks
                .into_iter()
                .all(|(format, block)| block.publish(format));
            if !ok {
                unsafe { EmptyClipboard() };
                return false;
            }
            self.token = Some(Token {
                sequence: unsafe { GetClipboardSequenceNumber() },
                owner,
            });
            true
        }

        /// Returns true when this app's copy was cleared or replaced. A busy
        /// clipboard leaves the token intact for a later attempt.
        pub fn clear(&mut self) -> bool {
            let Some(token) = self.token else {
                return true;
            };
            let Some(_access) = Access::open(self.window) else {
                return false;
            };
            if unsafe { GetClipboardSequenceNumber() } == token.sequence {
                let Some(owned) = self.marker_matches(token.owner) else {
                    return false;
                };
                if owned && unsafe { EmptyClipboard() } == 0 {
                    return false;
                }
            }
            self.token = None;
            true
        }

        fn marker_matches(&self, owner: Uuid) -> Option<bool> {
            let marker = format("Bytewarden.GPUI.ClipboardOwner");
            if marker == 0 {
                return None;
            }
            let handle = unsafe { GetClipboardData(marker) };
            if handle.is_null() || unsafe { GlobalSize(handle) } < mem::size_of::<Uuid>() {
                return None;
            }
            let pointer = unsafe { GlobalLock(handle) };
            if pointer.is_null() {
                return None;
            }
            let matches =
                unsafe { slice::from_raw_parts(pointer.cast::<u8>(), 16) } == owner.as_bytes();
            unsafe { GlobalUnlock(handle) };
            Some(matches)
        }
    }

    #[cfg(test)]
    include!("clipboard_tests.rs");

    impl Drop for Clipboard {
        fn drop(&mut self) {
            self.clear();
            if !self.window.is_null() {
                unsafe { DestroyWindow(self.window) };
            }
        }
    }
}

// GPUI tests must use the isolated test platform's clipboard. Native clipboard
// transactions are exercised separately in a private Windows window station.
#[cfg(all(windows, not(all(test, feature = "test-support"))))]
pub use native::Clipboard;

#[cfg(all(windows, not(all(test, feature = "test-support"))))]
impl Clipboard {
    pub fn copy_in(&mut self, text: &str, _: &gpui::App) -> bool {
        self.copy(text)
    }

    pub fn clear_in(&mut self, _: &gpui::App) -> bool {
        self.clear()
    }
}

#[cfg(any(not(windows), all(test, feature = "test-support")))]
#[derive(Default)]
pub struct Clipboard {
    marker: Option<String>,
    // Only the GPUI test platform can simulate a lock held by another app.
    #[cfg(all(test, feature = "test-support"))]
    pub(super) busy: bool,
}

#[cfg(any(not(windows), all(test, feature = "test-support")))]
impl Clipboard {
    pub fn copy_in(&mut self, text: &str, cx: &gpui::App) -> bool {
        #[cfg(all(test, feature = "test-support"))]
        if self.busy {
            return false;
        }
        if cx.compositor_name() == "Wayland" && cx.active_window().is_none() {
            return false;
        }
        let marker = format!(
            "{}{}",
            gpui::ClipboardItem::CONCEALED_METADATA_PREFIX,
            uuid::Uuid::new_v4()
        );
        cx.write_to_clipboard(gpui::ClipboardItem::new_string_with_metadata(
            text.to_owned(),
            marker.clone(),
        ));
        self.marker = Some(marker);
        true
    }

    pub fn clear_in(&mut self, cx: &gpui::App) -> bool {
        let Some(marker) = &self.marker else {
            return true;
        };
        #[cfg(all(test, feature = "test-support"))]
        if self.busy {
            return false;
        }
        let current = cx.read_from_clipboard();
        let should_clear = match current.as_ref() {
            Some(item) => item.metadata() == Some(marker),
            // On Wayland, unfocused apps may receive no current selection offer even while
            // still owning an active wl_data_source. Writing an empty item tells the Wayland
            // backend to clear its buffered secret and destroy only our own data source.
            None => cx.compositor_name() == "Wayland",
        };
        if should_clear {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(String::new()));
            if cx
                .read_from_clipboard()
                .is_some_and(|item| item.metadata() == Some(marker))
            {
                return false;
            }
        }
        self.marker = None;
        true
    }
}

#[cfg(all(test, feature = "test-support"))]
mod gpui_tests {
    use super::*;

    #[gpui::test]
    fn copy_in_marks_concealed_and_clear_in_clears_without_active_window(
        cx: &mut gpui::TestAppContext,
    ) {
        let mut clipboard = Clipboard::default();
        cx.update(|cx| {
            assert!(cx.active_window().is_none());
            assert!(clipboard.copy_in("super-secret-value", cx));

            let item = cx
                .read_from_clipboard()
                .expect("clipboard should contain copied secret");
            assert_eq!(item.text().as_deref(), Some("super-secret-value"));
            assert!(
                item.is_concealed(),
                "copied secrets must be tagged for platform password-manager hints"
            );

            assert!(clipboard.clear_in(cx));
            let cleared = cx.read_from_clipboard();
            assert_eq!(
                cleared.as_ref().and_then(|item| item.text()).as_deref(),
                Some("")
            );
            assert!(
                !cleared
                    .as_ref()
                    .is_some_and(gpui::ClipboardItem::is_concealed),
                "cleared clipboard entry must not remain concealed"
            );
        });
    }
}
