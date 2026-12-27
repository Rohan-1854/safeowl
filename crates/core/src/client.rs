//! The window's side of the connection to the background service.

use crate::protocol::{Request, Response, MAX_RESPONSE};
use std::{fs::{File, OpenOptions}, io::{BufRead, BufReader, Read, Write}, os::windows::{fs::OpenOptionsExt, io::AsRawHandle}, time::Duration};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE, HLOCAL};
use windows::Win32::Security::{
    Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT}, EqualSid, LookupAccountNameW, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};

/// Read, write and check ownership. Asking for more would be refused.
const ACCESS: u32 = 0x0012_019b;
/// Lets the service see who we are, but not act as us.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

#[derive(Debug, PartialEq)]
pub enum Problem { NotRunning, Untrusted, Failed(String) }

/// `account` is who must own the pipe. Without that check, any program could
/// pose as the service and tell the user that all is well.
pub fn ask(pipe: &str, account: &str, request: &Request) -> Result<Response, Problem> {
    let failed = |e: &dyn std::fmt::Display| Problem::Failed(e.to_string());
    let mut stream = open(pipe)?;
    if !owned_by(&stream, account) { return Err(Problem::Untrusted); }
    let mut line = serde_json::to_vec(request).map_err(|e| failed(&e))?;
    line.push(b'\n');
    stream.write_all(&line).map_err(|e| failed(&e))?;
    let mut reply = Vec::new();
    BufReader::new((&stream).take(MAX_RESPONSE as u64)).read_until(b'\n', &mut reply).map_err(|e| failed(&e))?;
    serde_json::from_slice(&reply).map_err(|e| failed(&e))
}

fn open(pipe: &str) -> Result<File, Problem> {
    for _ in 0..20 {
        match OpenOptions::new().access_mode(ACCESS).security_qos_flags(SECURITY_IDENTIFICATION).open(pipe) {
            Ok(file) => return Ok(file),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32) => return Err(Problem::NotRunning),
            Err(e) => return Err(Problem::Failed(e.to_string())),
        }
    }
    Err(Problem::Failed("The background service is busy.".into()))
}

fn owned_by(stream: &File, account: &str) -> bool {
    let mut expected = [0u64; 16];
    let (mut size, mut domain, mut domain_size) = (size_of_val(&expected) as u32, [0u16; 257], 257);
    let mut kind = SID_NAME_USE::default();
    let expected = PSID(expected.as_mut_ptr().cast());
    unsafe {
        if LookupAccountNameW(PCWSTR::null(), &HSTRING::from(account), Some(expected), &mut size,
            Some(PWSTR(domain.as_mut_ptr())), &mut domain_size, &mut kind).is_err() { return false; }
        let mut owner = PSID::default();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let status = GetSecurityInfo(HANDLE(stream.as_raw_handle()), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
            Some(&mut owner), None, None, None, Some(&mut descriptor));
        let same = status.0 == 0 && !owner.is_invalid() && EqualSid(owner, expected).is_ok();
        LocalFree(Some(HLOCAL(descriptor.0)));
        same
    }
}
