#[cfg(windows)]
mod platform {
    use std::{os::windows::ffi::OsStrExt, path::Path};

    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{
            HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW,
            RegSetKeyValueW,
        },
    };

    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "Bytewarden.GPUI";

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn startup_command(executable: &Path) -> Option<Vec<u16>> {
        let mut command = Vec::with_capacity(executable.as_os_str().len() + 32);
        command.push('"' as u16);
        command.extend(executable.as_os_str().encode_wide());
        command.extend("\" --start-in-tray\0".encode_utf16());
        if command.len() > 32_767 {
            return None;
        }
        Some(command)
    }

    pub(super) fn set_enabled(enabled: bool) -> Result<(), String> {
        let key = wide(RUN_KEY);
        let name = wide(VALUE_NAME);
        let status = if enabled {
            let executable = std::env::current_exe().map_err(|error| {
                eprintln!("[bytewarden-startup] current_exe failed: {error}");
                "无法获取应用路径，自启动设置未更改。".to_string()
            })?;
            let command = startup_command(&executable)
                .ok_or_else(|| "应用启动命令超出 Windows 注册表限制。".to_string())?;
            let byte_length = u32::try_from(command.len() * std::mem::size_of::<u16>())
                .map_err(|_| "应用启动命令超出 Windows 注册表限制。".to_string())?;
            unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_SZ,
                    command.as_ptr().cast(),
                    byte_length,
                )
            }
        } else {
            unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) }
        };
        if status == ERROR_SUCCESS || (!enabled && status == ERROR_FILE_NOT_FOUND) {
            Ok(())
        } else {
            eprintln!("[bytewarden-startup] registry update failed with status {status}");
            Err("无法更新开机自启动设置，请检查当前用户权限后重试。".to_string())
        }
    }

    fn command_matches(command: &[u16], executable: &Path) -> bool {
        startup_command(executable).is_some_and(|expected| command == expected)
    }

    pub(super) fn is_enabled() -> bool {
        let key = wide(RUN_KEY);
        let name = wide(VALUE_NAME);
        let mut value_type = 0;
        let mut byte_length = 0;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                &mut value_type,
                std::ptr::null_mut(),
                &mut byte_length,
            )
        };
        if status != ERROR_SUCCESS
            || value_type != REG_SZ
            || !(2..=65_534).contains(&byte_length)
            || !byte_length.is_multiple_of(2)
        {
            return false;
        }
        let mut command = vec![0u16; byte_length as usize / 2];
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                &mut value_type,
                command.as_mut_ptr().cast(),
                &mut byte_length,
            )
        };
        status == ERROR_SUCCESS
            && value_type == REG_SZ
            && byte_length.is_multiple_of(2)
            && (byte_length as usize / 2) <= command.len()
            && std::env::current_exe().is_ok_and(|executable| {
                command_matches(&command[..byte_length as usize / 2], &executable)
            })
    }

    #[cfg(test)]
    pub(super) fn matches_for_test(command: &[u16], executable: &Path) -> bool {
        command_matches(command, executable)
    }

    #[cfg(test)]
    pub(super) fn command_for_test(executable: &Path) -> Option<Vec<u16>> {
        startup_command(executable)
    }
}

#[cfg(unix)]
mod platform {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    const DESKTOP_FILE_NAME: &str = "bytewarden-gpui.desktop";

    fn autostart_path() -> Option<PathBuf> {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .map(|h| h.join(".config"))
            })?;
        Some(config_dir.join("autostart").join(DESKTOP_FILE_NAME))
    }

    pub(super) fn desktop_exec_line(executable: &Path) -> Option<String> {
        let exe_str = executable.to_str()?;
        if exe_str.is_empty() || exe_str.contains(['\n', '\r', '\0']) {
            return None;
        }
        let escaped = exe_str.replace('\\', "\\\\").replace('"', "\\\"");
        Some(format!("Exec=\"{escaped}\" --start-in-tray"))
    }

    pub(super) fn desktop_entry_contents(executable: &Path) -> Option<String> {
        let exec = desktop_exec_line(executable)?;
        Some(format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Bytewarden\nComment=Bytewarden Vault Client\n{exec}\nTerminal=false\nStartupNotify=false\nX-GNOME-Autostart-enabled=true\n"
        ))
    }

    pub(super) fn entry_matches_executable(contents: &str, executable: &Path) -> bool {
        let Some(expected_exec) = desktop_exec_line(executable) else {
            return false;
        };
        let mut has_exec = false;
        for raw_line in contents.lines() {
            let line = raw_line.trim();
            if line.starts_with("Hidden=") && line.eq_ignore_ascii_case("Hidden=true") {
                return false;
            }
            if line.starts_with("X-GNOME-Autostart-enabled=")
                && line.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
            {
                return false;
            }
            if line.starts_with("Exec=") {
                if line != expected_exec {
                    return false;
                }
                has_exec = true;
            }
        }
        has_exec
    }

    pub(super) fn set_enabled(enabled: bool) -> Result<(), String> {
        let path = autostart_path().ok_or_else(|| "无法定位系统自启动配置目录。".to_owned())?;
        if enabled {
            let executable = std::env::current_exe().map_err(|e| {
                eprintln!("[bytewarden-startup] current_exe failed: {e}");
                "无法获取应用路径，自启动设置未更改。".to_owned()
            })?;
            let contents = desktop_entry_contents(&executable)
                .ok_or_else(|| "应用路径包含无效字符，无法写入自启动配置。".to_owned())?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    eprintln!("[bytewarden-startup] create autostart dir failed: {e}");
                    "无法创建系统自启动目录，请检查目录权限后重试。".to_owned()
                })?;
            }
            fs::write(&path, contents).map_err(|e| {
                eprintln!("[bytewarden-startup] write autostart file failed: {e}");
                "无法写入开机自启动配置文件，请检查目录权限后重试。".to_owned()
            })
        } else {
            match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => {
                    eprintln!("[bytewarden-startup] remove autostart file failed: {e}");
                    Err("无法移除开机自启动配置文件，请检查目录权限后重试。".to_owned())
                }
            }
        }
    }

    pub(super) fn is_enabled() -> bool {
        let Some(path) = autostart_path() else {
            return false;
        };
        let Ok(contents) = fs::read_to_string(path) else {
            return false;
        };
        std::env::current_exe()
            .is_ok_and(|executable| entry_matches_executable(&contents, &executable))
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    pub(super) fn set_enabled(_: bool) -> Result<(), String> {
        Err("当前平台暂不支持开机自启动。".into())
    }

    pub(super) fn is_enabled() -> bool {
        false
    }
}

pub(crate) fn set_enabled(enabled: bool) -> Result<(), String> {
    platform::set_enabled(enabled)
}

pub(crate) fn is_enabled() -> bool {
    platform::is_enabled()
}

#[cfg(all(test, windows))]
mod tests {
    use super::platform::{command_for_test, matches_for_test};
    use std::path::Path;

    #[test]
    fn enabled_state_requires_this_executable_and_exact_supported_arguments() {
        let current = Path::new(r"C:\Program Files\Bytewarden\bytewarden-gpui.exe");
        let command = command_for_test(current).unwrap();
        assert!(matches_for_test(&command, current));
        assert!(!matches_for_test(
            &command,
            Path::new(r"D:\New Version\bytewarden-gpui.exe")
        ));
        assert!(!matches_for_test(&[], current));
        assert!(!matches_for_test(&[0], current));
        assert!(!matches_for_test(&command[..command.len() - 1], current));
        let extra =
            r#""C:\Program Files\Bytewarden\bytewarden-gpui.exe" --start-in-tray --unexpected"#
                .encode_utf16()
                .chain(Some(0))
                .collect::<Vec<_>>();
        assert!(!matches_for_test(&extra, current));
        let no_tray = r#""C:\Program Files\Bytewarden\bytewarden-gpui.exe""#
            .encode_utf16()
            .chain(Some(0))
            .collect::<Vec<_>>();
        assert!(!matches_for_test(&no_tray, current));
    }

    #[test]
    fn startup_command_quotes_the_executable_and_requests_tray_launch()
    -> Result<(), Box<dyn std::error::Error>> {
        let command = command_for_test(Path::new(
            r"C:\Program Files\Bytewarden\bytewarden-gpui.exe",
        ))
        .ok_or("bounded path")?;
        assert_eq!(
            String::from_utf16(&command[..command.len() - 1])?,
            r#""C:\Program Files\Bytewarden\bytewarden-gpui.exe" --start-in-tray"#
        );
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::platform::{desktop_entry_contents, entry_matches_executable};
    use std::path::Path;

    #[test]
    fn xdg_autostart_entry_quotes_executable_and_verifies_exact_command() {
        let exe = Path::new("/opt/Bytewarden App/bytewarden-gpui-preview");
        let contents = desktop_entry_contents(exe).expect("valid desktop entry");
        assert!(
            contents
                .contains("Exec=\"/opt/Bytewarden App/bytewarden-gpui-preview\" --start-in-tray")
        );
        assert!(entry_matches_executable(&contents, exe));
        assert!(!entry_matches_executable(
            &contents,
            Path::new("/usr/bin/bytewarden-gpui-preview")
        ));
        let disabled = format!("{contents}Hidden=true\n");
        assert!(!entry_matches_executable(&disabled, exe));
    }
}
