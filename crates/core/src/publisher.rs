//! Reads who signed a program, using Windows' own trust checks.
//! Never goes online: certificate downloads and revocation lookups are off.

use crate::model::Publisher;
use std::{
    collections::HashMap, ffi::c_void, fs::File, os::windows::io::AsRawHandle, path::Path,
    sync::{mpsc, Arc, Mutex}, time::SystemTime,
};
use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::{Catalog::*, CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

type Stamp = (u64, Option<SystemTime>);

#[derive(Clone)]
struct Entry { stamp: Stamp, title: Option<String>, publisher: Publisher }

/// Checks files on a background thread, because hashing a large program can
/// take longer than one screen refresh.
pub struct Inspector {
    cache: Arc<Mutex<HashMap<String, Entry>>>,
    queue: mpsc::Sender<(String, Stamp)>,
}

impl Default for Inspector {
    fn default() -> Self {
        let cache = Arc::new(Mutex::new(HashMap::<String, Entry>::new()));
        let (queue, jobs) = mpsc::channel::<(String, Stamp)>();
        let results = cache.clone();
        std::thread::spawn(move || {
            for (path, stamp) in jobs {
                let publisher = check(Path::new(&path));
                if let Some(entry) = results.lock().unwrap().get_mut(&path) {
                    if entry.stamp == stamp { entry.publisher = publisher; }
                }
            }
        });
        Self { cache, queue }
    }
}

impl Inspector {
    pub fn describe(&self, path: &str) -> (Option<String>, Publisher) {
        let Ok(meta) = std::fs::metadata(path) else { return (None, Publisher::Unknown) };
        let stamp = (meta.len(), meta.modified().ok());
        if let Some(entry) = self.cache.lock().unwrap().get(path) {
            if entry.stamp == stamp { return (entry.title.clone(), entry.publisher.clone()); }
        }
        let title = file_description(path);
        let entry = Entry { stamp, title: title.clone(), publisher: Publisher::Checking };
        self.cache.lock().unwrap().insert(path.to_string(), entry);
        let _ = self.queue.send((path.to_string(), stamp));
        (title, Publisher::Checking)
    }
}

pub fn check(path: &Path) -> Publisher {
    let Ok(file) = File::open(path) else { return Publisher::Unknown };
    match check_embedded(path, &file) {
        Publisher::Unsigned => {}
        result => return result,
    }
    // Most Windows files are signed through a separate catalog file.
    match check_catalog(path, &file) {
        Publisher::Unsigned if in_package_folder(path) => Publisher::Package,
        result => result,
    }
}

fn in_package_folder(path: &Path) -> bool {
    let root = std::env::var("ProgramW6432").or_else(|_| std::env::var("ProgramFiles"))
        .unwrap_or_else(|_| r"C:\Program Files".into());
    path.to_string_lossy().to_lowercase().starts_with(&format!(r"{}\windowsapps\", root.to_lowercase()))
}

fn check_embedded(path: &Path, file: &File) -> Publisher {
    let path = HSTRING::from(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..Default::default()
    };
    verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info })
}

fn check_catalog(path: &Path, file: &File) -> Publisher {
    let handle = HANDLE(file.as_raw_handle());
    let mut admin = 0isize;
    if unsafe { CryptCATAdminAcquireContext2(&mut admin, None, w!("SHA256"), None, None) }.is_err() {
        return Publisher::Unknown;
    }
    let result = (|| {
        let mut length = 0u32;
        let _ = unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut length, None, None) };
        let mut hash = vec![0u8; length as usize];
        if length == 0
            || unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut length, Some(hash.as_mut_ptr()), None) }.is_err()
        {
            return Publisher::Unknown;
        }
        let catalog = unsafe { CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None) };
        if catalog == 0 { return Publisher::Unsigned; }

        let mut found = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
        let located = unsafe { CryptCATCatalogInfoFromContext(catalog, &mut found, 0) }.is_ok();
        let publisher = if located {
            let tag = HSTRING::from(hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
            let path = HSTRING::from(path);
            let mut info = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(found.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(path.as_ptr()),
                hMemberFile: handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: length,
                hCatAdmin: admin,
                ..Default::default()
            };
            verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut info })
        } else {
            Publisher::Unknown
        };
        unsafe { let _ = CryptCATAdminReleaseCatalogContext(admin, catalog, 0); }
        publisher
    })();
    unsafe { let _ = CryptCATAdminReleaseContext(admin, 0); }
    result
}

/// Checks the signature, then whether Windows already knows the certificate was
/// withdrawn. Without a saved list from the Internet, that second part is unknown.
fn verify(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> Publisher {
    let (_, result) = trust(choice, subject, WTD_REVOKE_NONE);
    if !matches!(result, Publisher::Verified { .. }) { return result; }
    match trust(choice, subject, WTD_REVOKE_WHOLECHAIN).0 {
        0x800B_010C | 0x8009_2010 => Publisher::Invalid,
        _ => result,
    }
}

fn trust(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0, revocation: WINTRUST_DATA_REVOCATION_CHECKS) -> (u32, Publisher) {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: revocation,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let window = HWND(-1isize as *mut c_void);
    let data_ptr = &mut data as *mut _ as *mut c_void;
    let status = unsafe { WinVerifyTrust(window, &mut action, data_ptr) } as u32;
    let result = match status {
        0 => signer(data.hWVTStateData).map_or(Publisher::Invalid, |name| Publisher::Verified { name }),
        // No signature, or a file type that cannot carry one.
        0x800B_0100 | 0x800B_0001 | 0x800B_0003 => Publisher::Unsigned,
        _ => Publisher::Invalid,
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(window, &mut action, &mut data as *mut _ as *mut c_void) };
    (status, result)
}

fn signer(state: HANDLE) -> Option<String> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() { return None; }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() { return None; }
        let certificate = (*(*signer).pasCertChain).pCert;
        let mut buffer = [0u16; 256];
        let length = CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buffer));
        (length > 1).then(|| String::from_utf16_lossy(&buffer[..length as usize - 1]))
    }
}

/// The friendly name the author gave the program. Anyone can write anything
/// here, so the interface always shows the publisher next to it.
fn file_description(path: &str) -> Option<String> {
    let path = HSTRING::from(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(&path, None);
        if size == 0 { return None; }
        let mut block = vec![0u8; size as usize];
        GetFileVersionInfoW(&path, None, size, block.as_mut_ptr().cast()).ok()?;
        let query = |key: &str| {
            let (mut value, mut length) = (std::ptr::null_mut::<c_void>(), 0u32);
            let found = VerQueryValueW(block.as_ptr().cast(), &HSTRING::from(key), &mut value, &mut length);
            (found.as_bool() && !value.is_null() && length > 0).then_some((value, length as usize))
        };
        let (value, length) = query(r"\VarFileInfo\Translation")?;
        if length < 4 { return None; }
        let language = value.cast::<[u16; 2]>().read_unaligned();
        let key = format!(r"\StringFileInfo\{:04x}{:04x}\FileDescription", language[0], language[1]);
        let (value, length) = query(&key)?;
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(value.cast::<u16>(), length));
        let text = text.split('\0').next().unwrap_or("").trim();
        (!text.is_empty()).then(|| text.chars().take(120).collect())
    }
}
