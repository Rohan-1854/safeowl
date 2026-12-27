//! Answers questions from the window over a local named pipe.
//!
//! Only people signed in to this PC can connect, never over the network. The
//! account asking is read from Windows, not from anything the caller sends.

use safeowl_core::protocol::{Request, Response, MAX_REQUEST};
use std::{ffi::c_void, io, os::windows::io::AsRawHandle, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::Semaphore, time::timeout,
};
use windows::core::{Owned, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::{Authorization::*, *};
use windows::Win32::System::{Pipes::ImpersonateNamedPipeClient, Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken}};

const PATIENCE: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 16;

pub type Answer = Arc<dyn Fn(Request, &str) -> Response + Send + Sync>;

pub async fn serve(name: &str, answer: Answer) -> io::Result<()> {
    let security = Descriptor::new()?;
    // "first" makes this fail if another program already took the name.
    let mut pipe = security.pipe(name, true)?;
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let slot = slots.clone().acquire_owned().await.map_err(io::Error::other)?;
        let connected = pipe.connect().await;
        // The next pipe is made before the old one goes, so the name is never
        // free for another program to take.
        let next = loop {
            match security.pipe(name, false) {
                Ok(next) => break next,
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        };
        let client = std::mem::replace(&mut pipe, next);
        // A caller that already hung up must not end the service.
        if connected.is_err() { continue; }
        let answer = answer.clone();
        tokio::spawn(async move {
            let _ = timeout(PATIENCE, converse(client, answer)).await;
            drop(slot);
        });
    }
}

async fn converse(mut client: NamedPipeServer, answer: Answer) -> io::Result<()> {
    let mut line = String::new();
    BufReader::new((&mut client).take(MAX_REQUEST as u64)).read_line(&mut line).await?;
    // Windows allows identifying the caller only after reading from them.
    let viewer = caller(&client)?;
    let response = match serde_json::from_str::<Request>(&line) {
        Ok(request) => answer(request, &viewer),
        Err(_) => Response::Error("That request was not understood.".into()),
    };
    let mut bytes = serde_json::to_vec(&response)?;
    bytes.push(b'\n');
    client.write_all(&bytes).await?;
    client.flush().await?;
    // Wait for the client to hang up, so it can finish reading first.
    let _ = client.read(&mut [0u8; 1]).await;
    Ok(())
}

/// The `PC\name` of whoever is on the other end.
fn caller(client: &NamedPipeServer) -> io::Result<String> {
    let mut token = HANDLE::default();
    unsafe {
        ImpersonateNamedPipeClient(HANDLE(client.as_raw_handle()))?;
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
        // Carrying on under someone else's identity would be unsafe.
        if RevertToSelf().is_err() { std::process::abort(); }
        opened?;
        let token = Owned::new(token);
        account_name(user_of(*token)?.sid())
    }
}

struct TokenUser(Vec<u64>);
impl TokenUser {
    fn sid(&self) -> PSID { unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid } }
}

fn user_of(token: HANDLE) -> io::Result<TokenUser> {
    let mut size = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser_, None, 0, &mut size);
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        GetTokenInformation(token, TokenUser_, Some(buffer.as_mut_ptr().cast()), size, &mut size)?;
        Ok(TokenUser(buffer))
    }
}
#[allow(non_upper_case_globals)]
const TokenUser_: TOKEN_INFORMATION_CLASS = windows::Win32::Security::TokenUser;

fn account_name(sid: PSID) -> io::Result<String> {
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut name_size, mut domain_size) = (257, 257);
    let mut kind = SID_NAME_USE::default();
    unsafe {
        LookupAccountSidW(PCWSTR::null(), sid, Some(PWSTR(name.as_mut_ptr())), &mut name_size,
            Some(PWSTR(domain.as_mut_ptr())), &mut domain_size, &mut kind)?;
    }
    let read = |b: &[u16], n: u32| String::from_utf16_lossy(&b[..n as usize]);
    Ok(format!("{}\\{}", read(&domain, domain_size), read(&name, name_size)))
}

/// Who may use the pipe: this service and SYSTEM fully; signed-in people may
/// read and write but not create a lookalike; network logons not at all.
struct Descriptor(PSECURITY_DESCRIPTOR);
// The descriptor is never changed after it is made.
unsafe impl Send for Descriptor {}
unsafe impl Sync for Descriptor {}

impl Descriptor {
    fn new() -> io::Result<Self> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
            let token = Owned::new(token);
            let user = user_of(*token)?;
            let mut me = PWSTR::null();
            ConvertSidToStringSidW(user.sid(), &mut me)?;
            let sid = me.to_string();
            LocalFree(Some(HLOCAL(me.0.cast())));
            let sid = sid.map_err(io::Error::other)?;
            let rules = HSTRING::from(format!("O:{sid}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;{sid})(A;;0x12019b;;;IU)"));
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(&rules, 1, &mut descriptor, None)?;
            Ok(Self(descriptor))
        }
    }

    fn pipe(&self, name: &str, first: bool) -> io::Result<NamedPipeServer> {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.0 .0, bInheritHandle: false.into(),
        };
        unsafe {
            ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true)
                .create_with_security_attributes_raw(name, (&mut attributes as *mut SECURITY_ATTRIBUTES).cast::<c_void>())
        }
    }
}
impl Drop for Descriptor { fn drop(&mut self) { unsafe { LocalFree(Some(HLOCAL(self.0 .0))); } } }
