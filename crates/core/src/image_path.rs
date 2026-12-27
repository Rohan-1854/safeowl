//! Finds a program's path without opening the process, the way Task Manager
//! does, so system processes can be named without administrator rights.

use std::ffi::c_void;
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

const SYSTEM_PROCESS_ID_INFORMATION: u32 = 0x58;

#[repr(C)]
struct UnicodeString { length: u16, maximum_length: u16, buffer: *mut u16 }
#[repr(C)]
struct ProcessIdInformation { pid: *mut c_void, image: UnicodeString }

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, size: u32, needed: *mut u32) -> i32;
}

/// Maps `\Device\HarddiskVolume3` style names to drive letters.
pub struct Drives(Vec<(String, String)>);

impl Drives {
    pub fn load() -> Self {
        Self(('A'..='Z').filter_map(|letter| {
            let drive = format!("{letter}:");
            let mut buffer = [0u16; 1024];
            let length = unsafe { QueryDosDeviceW(&HSTRING::from(&drive), Some(&mut buffer)) };
            if length == 0 { return None; }
            let device = String::from_utf16_lossy(&buffer);
            Some((format!("{}\\", device.split('\0').next()?), format!("{drive}\\")))
        }).collect())
    }

    fn to_dos(&self, path: &str) -> Option<String> {
        self.0.iter().find_map(|(device, drive)| path.strip_prefix(device.as_str()).map(|rest| format!("{drive}{rest}")))
    }

    pub fn path_of(&self, pid: u32) -> Option<String> {
        let mut buffer = vec![0u16; 16_384];
        let mut info = ProcessIdInformation {
            pid: pid as usize as *mut c_void,
            image: UnicodeString { length: 0, maximum_length: (buffer.len() * 2) as u16, buffer: PWSTR(buffer.as_mut_ptr()).0 },
        };
        let status = unsafe {
            NtQuerySystemInformation(SYSTEM_PROCESS_ID_INFORMATION, (&mut info as *mut ProcessIdInformation).cast(),
                size_of::<ProcessIdInformation>() as u32, std::ptr::null_mut())
        };
        if status != 0 || info.image.length == 0 { return None; }
        self.to_dos(&String::from_utf16_lossy(&buffer[..info.image.length as usize / 2]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_this_program() {
        let found = Drives::load().path_of(std::process::id()).unwrap();
        assert_eq!(found.to_lowercase(), std::env::current_exe().unwrap().to_string_lossy().to_lowercase());
    }

    #[test]
    fn does_not_confuse_similar_volume_numbers() {
        let drives = Drives(vec![(r"\Device\HarddiskVolume1\".into(), r"D:\".into()), (r"\Device\HarddiskVolume12\".into(), r"C:\".into())]);
        assert_eq!(drives.to_dos(r"\Device\HarddiskVolume12\a.exe").as_deref(), Some(r"C:\a.exe"));
        assert_eq!(drives.to_dos(r"\Device\Other\a.exe"), None);
    }
}
