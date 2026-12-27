//! Ends exactly the process the user chose, or nothing.
//!
//! The process is opened first and every check runs on that open handle, so
//! Windows cannot hand the same ID to another program between check and action.

use crate::{model::Target, protect};
use serde::Serialize;
use windows::core::{Owned, BOOL, PWSTR};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::*;

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Ended,
    AlreadyClosed,
    Protected,
    NeedsAdmin,
    Failed,
}

const EPOCH_DIFFERENCE_SECONDS: u64 = 11_644_473_600;

pub fn end(target: Target) -> Outcome {
    if target.pid == 0 || target.pid == 4 {
        return Outcome::Protected;
    }
    let rights = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let handle = match unsafe { OpenProcess(rights, false, target.pid) } {
        Ok(handle) => unsafe { Owned::new(handle) },
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Outcome::AlreadyClosed,
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => return Outcome::NeedsAdmin,
        Err(_) => return Outcome::Failed,
    };
    if unsafe { WaitForSingleObject(*handle, 0) } == WAIT_OBJECT_0 {
        return Outcome::AlreadyClosed;
    }
    match start_time(*handle) {
        Some(started) if started == target.start_time => {}
        Some(_) => return Outcome::AlreadyClosed,
        None => return Outcome::Failed,
    }

    let path = image_path(*handle);
    let name = path.as_deref().and_then(|p| p.rsplit('\\').next()).unwrap_or("").to_string();
    // If Windows will not say whether it is critical, assume that it is.
    let mut critical = BOOL(1);
    let answered = unsafe { IsProcessCritical(*handle, &mut critical) }.is_ok();
    if !answered
        || critical.as_bool()
        || protect::is_protected(target.pid, &name, path.as_deref(), &protect::windows_dir())
    {
        return Outcome::Protected;
    }

    if unsafe { TerminateProcess(*handle, 1) }.is_err() {
        return Outcome::Failed;
    }
    if unsafe { WaitForSingleObject(*handle, 3000) } == WAIT_OBJECT_0 { Outcome::Ended } else { Outcome::Failed }
}

fn start_time(handle: HANDLE) -> Option<u64> {
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    unsafe { GetProcessTimes(handle, created, exited, kernel, user) }.ok()?;
    let ticks = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
    (ticks / 10_000_000).checked_sub(EPOCH_DIFFERENCE_SECONDS)
}

fn image_path(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length) }.ok()?;
    Some(String::from_utf16_lossy(&buffer[..length as usize]))
}
