//! Shared Windows `.ico` entry selection and `HICON` creation from the embedded
//! `AppIcon.ico` asset, used by both window icons (`ui::brand`) and the system tray (`tray`).

#[cfg(any(windows, test))]
pub(crate) const APP_ICON_ICO: &[u8] = include_bytes!("../../Bytewarden.WinUI/Assets/AppIcon.ico");

/// Pick the crispest ICO entry whose width is at least `desired_px` (falling back
/// to the largest available entry) so High-DPI Windows 11 system trays, taskbars,
/// and Alt+Tab switchers never upscale the tiny 16x16 bitmap.
#[cfg(any(windows, test))]
pub(crate) fn select_ico_entry(data: &[u8], desired_px: u16) -> Option<(u16, &[u8])> {
    if data.len() < 6
        || u16::from_le_bytes([data[0], data[1]]) != 0
        || u16::from_le_bytes([data[2], data[3]]) != 1
    {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([data[4], data[5]]));
    let mut best_ge: Option<(u16, &[u8])> = None;
    let mut largest: Option<(u16, &[u8])> = None;
    for i in 0..count {
        let entry_offset = 6 + i * 16;
        let entry = data.get(entry_offset..entry_offset + 16)?;
        let width = if entry[0] == 0 {
            256u16
        } else {
            u16::from(entry[0])
        };
        let size = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
        let slice = data.get(offset..offset.checked_add(size)?)?;
        if size == 0 {
            continue;
        }
        if width >= desired_px && best_ge.is_none_or(|(best_w, _)| width < best_w) {
            best_ge = Some((width, slice));
        }
        if largest.is_none_or(|(max_w, _)| width > max_w) {
            largest = Some((width, slice));
        }
    }
    best_ge.or(largest)
}

/// Create a Windows `HICON` from the embedded `AppIcon.ico` entry matching `desired_px`.
#[cfg(windows)]
pub(crate) unsafe fn create_app_icon(desired_px: u16) -> Option<*mut std::ffi::c_void> {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateIconFromResourceEx(
            bits: *const u8,
            size: u32,
            is_icon: i32,
            version: u32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> *mut std::ffi::c_void;
    }

    let (_, image) = select_ico_entry(APP_ICON_ICO, desired_px)?;
    let size = u32::try_from(image.len()).ok()?;
    let icon = unsafe { CreateIconFromResourceEx(image.as_ptr(), size, 1, 0x0003_0000, 0, 0, 0) };
    (!icon.is_null()).then_some(icon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_ico_entry_picks_expected_sizes_from_embedded_app_icon() {
        let (w32, bytes32) = select_ico_entry(APP_ICON_ICO, 32).expect("32px entry");
        assert!(w32 >= 32);
        assert!(!bytes32.is_empty());

        let (w48, bytes48) = select_ico_entry(APP_ICON_ICO, 48).expect("48px entry");
        assert!(w48 >= 48);
        assert!(bytes48.len() > 1000);

        let (w64, bytes64) = select_ico_entry(APP_ICON_ICO, 64).expect("64px entry");
        assert!(w64 >= 64);
        assert!(bytes64.len() > bytes48.len());

        let (w256, bytes256) = select_ico_entry(APP_ICON_ICO, 256).expect("256px entry");
        assert_eq!(w256, 256);
        assert!(!bytes256.is_empty());
    }

    #[test]
    fn select_ico_entry_rejects_malformed_or_truncated_headers() {
        assert!(select_ico_entry(&[], 32).is_none());
        assert!(select_ico_entry(&[0, 0, 2, 0, 1, 0], 32).is_none());
        assert!(select_ico_entry(&[0, 0, 1, 0, 1, 0], 32).is_none());
    }
}
