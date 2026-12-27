//! Decides which processes the app must never end.

const CRITICAL: &[&str] = &[
    "csrss.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "lsaiso.exe", "lsass.exe",
    "registry", "services.exe", "sihost.exe", "smss.exe", "svchost.exe", "wininit.exe",
    "winlogon.exe",
];

/// `path` must be the real path of the running file, or `None` if Windows
/// would not reveal it. A hidden path counts as protected, while a file that
/// only borrows a system name from another folder does not.
pub fn is_protected(pid: u32, name: &str, path: Option<&str>, windows_dir: &str) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    let Some(path) = path else { return true };
    is_windows_program(path, windows_dir) && CRITICAL.contains(&name.to_lowercase().as_str())
}

/// Whether a file sits exactly where Windows keeps its own programs. Being
/// somewhere below the Windows folder is not enough, because any program can
/// write to some of the folders in there, such as `Temp`.
pub fn is_windows_program(path: &str, windows_dir: &str) -> bool {
    let (path, windows) = (path.to_lowercase(), windows_dir.trim_end_matches('\\').to_lowercase());
    let Some((folder, file)) = path.rsplit_once('\\') else { return false };
    match folder.strip_prefix(windows.as_str()) {
        Some("") => file == "explorer.exe",
        Some(r"\system32" | r"\syswow64") => true,
        _ => false,
    }
}

/// Asked from Windows, because any program can change `%SystemRoot%`.
pub fn windows_dir() -> String {
    let mut buffer = [0u16; 260];
    let length = unsafe { windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(Some(&mut buffer)) } as usize;
    if length == 0 || length >= buffer.len() { return r"C:\Windows".into(); }
    String::from_utf16_lossy(&buffer[..length])
}

#[cfg(test)]
mod tests {
    use super::*;
    const WIN: &str = r"C:\Windows";

    #[test]
    fn system_processes_are_protected() {
        assert!(is_protected(900, "svchost.exe", Some(r"C:\Windows\System32\svchost.exe"), WIN));
        assert!(is_protected(900, "LSASS.EXE", Some(r"c:\windows\system32\LSASS.EXE"), WIN));
        assert!(is_protected(900, "explorer.exe", Some(r"C:\Windows\explorer.exe"), WIN));
        assert!(is_protected(4, "System", None, WIN));
        assert!(is_protected(std::process::id(), "me.exe", Some(r"C:\me.exe"), WIN));
    }

    #[test]
    fn impostor_with_a_system_name_can_be_ended() {
        assert!(!is_protected(900, "svchost.exe", Some(r"C:\Users\a\Temp\svchost.exe"), WIN));
        assert!(!is_protected(900, "svchost.exe", Some(r"C:\WindowsFake\svchost.exe"), WIN));
        // Any program can write to these.
        assert!(!is_protected(900, "svchost.exe", Some(r"C:\Windows\Temp\svchost.exe"), WIN));
        assert!(!is_protected(900, "explorer.exe", Some(r"C:\Windows\Temp\explorer.exe"), WIN));
        assert!(!is_protected(900, "lsass.exe", Some(r"C:\Windows\System32\spool\drivers\color\lsass.exe"), WIN));
    }

    #[test]
    fn ordinary_apps_can_be_ended_but_hidden_paths_cannot() {
        assert!(!is_protected(900, "notepad.exe", Some(r"C:\Windows\notepad.exe"), WIN));
        assert!(is_protected(900, "mystery.exe", None, WIN));
    }
}
