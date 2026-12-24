//! Application command bindings and their visible hints share one table.
//! Use Command on macOS, but keep the existing Control chords as aliases.
use gpui::{App, KeyBinding};

macro_rules! app_shortcuts {
    ($( $name:ident: $action:ident, $keys:literal, $label:literal; )+) => {
        $(pub(crate) const $name: &str = if cfg!(target_os = "macos") {
            concat!("Cmd+", $label)
        } else {
            concat!("Ctrl+", $label)
        };)+

        pub(super) fn bind(cx: &mut App) {
            cx.bind_keys([$(KeyBinding::new(concat!("ctrl-", $keys), super::$action, None)),+]);
            #[cfg(target_os = "macos")]
            cx.bind_keys([$(KeyBinding::new(concat!("cmd-", $keys), super::$action, None)),+]);
        }
    };
}

app_shortcuts! {
    TOGGLE_SIDEBAR: ToggleSidebar, "b", "B";
    FOCUS_SEARCH: FocusSearch, "f", "F";
    OPEN_COMMAND_PALETTE: OpenCommandPalette, "k", "K";
    LOCK: Lock, "l", "L";
    SYNC: Sync, "r", "R";
    NEW_ITEM: NewItem, "n", "N";
    EDIT_ITEM: EditItem, "e", "E";
    SAVE_EDITOR: SaveEditor, "s", "S";
    SHOW_SHORTCUTS: ShowShortcuts, "/", "/";
    QUICK_COPY_USERNAME: QuickCopyUsername, "shift-u", "Shift+U";
    QUICK_COPY_PASSWORD: QuickCopyPassword, "shift-p", "Shift+P";
    QUICK_COPY_TOTP: QuickCopyTotp, "shift-t", "Shift+T";
    QUICK_LAUNCH_URI: QuickLaunchUri, "shift-l", "Shift+L";
    TOGGLE_SELECTION: ToggleSelection, "shift-s", "Shift+S";
    SELECT_VISIBLE: SelectVisible, "shift-a", "Shift+A";
    CLEAR_SELECTION: ClearSelection, "shift-d", "Shift+D";
}
