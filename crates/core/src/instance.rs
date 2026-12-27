//! Keeps one copy of the app per signed-in session. A second start asks the
//! first one to show its window, then ends.

use windows::{
    core::HSTRING,
    Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, WAIT_OBJECT_0},
        System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE},
        UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY},
    },
};

/// Held by the first copy. Windows removes it when that copy ends.
pub struct First(HANDLE);

// A handle to an event may be used from any thread.
unsafe impl Send for First {}

impl Drop for First {
    fn drop(&mut self) { unsafe { let _ = CloseHandle(self.0); } }
}

/// `Ok(None)` means another copy is running and has been asked to show itself.
pub fn claim(name: &str) -> windows::core::Result<Option<First>> {
    unsafe {
        let event = CreateEventW(None, false, false, &HSTRING::from(format!(r"Local\{name}")))?;
        let taken = GetLastError() == ERROR_ALREADY_EXISTS;
        let first = First(event);
        if !taken { return Ok(Some(first)); }
        // Windows lets only the program just started bring a window forward.
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        SetEvent(first.0)?;
        Ok(None)
    }
}

impl First {
    /// Waits until another copy is started. False means waiting failed.
    pub fn asked(&self) -> bool { unsafe { WaitForSingleObject(self.0, INFINITE) == WAIT_OBJECT_0 } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_copy_wakes_the_first_and_the_name_is_freed() {
        let name = format!("SafeOwlTest.{}", std::process::id());
        let first = claim(&name).unwrap().expect("nothing else uses this name");
        let waiting = std::thread::spawn(move || { let asked = first.asked(); (asked, first) });
        assert!(claim(&name).unwrap().is_none());
        let (asked, first) = waiting.join().unwrap();
        assert!(asked);
        drop(first);
        assert!(claim(&name).unwrap().is_some());
    }
}
