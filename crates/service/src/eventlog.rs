//! Follows the Sysmon log from wherever the service last stopped.

use crate::event::Event;
use std::{sync::atomic::{AtomicBool, Ordering}, time::{Duration, Instant}};
use windows::core::{w, Owned, HSTRING, PCWSTR};
use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, WAIT_OBJECT_0};
use windows::Win32::System::{EventLog::*, Threading::{CreateEventW, ResetEvent, WaitForSingleObject}};

pub const SYSMON: PCWSTR = w!("Microsoft-Windows-Sysmon/Operational");
const START_AT_OLDEST: u32 = 2;
const START_AFTER_BOOKMARK: u32 = 3;
const QUERY_CHANNEL_NEWEST_FIRST: u32 = 0x1 | 0x200;
const RENDER_XML: u32 = 1;

/// Closes an event-log handle when dropped.
struct Handle(EVT_HANDLE);
impl Drop for Handle { fn drop(&mut self) { let _ = unsafe { EvtClose(self.0) }; } }

/// How often to compare our place with the log, in case Windows' signal was missed.
const CHECK_SECONDS: u64 = 10;

/// Runs until `stop` is set, or returns an error the caller can retry after.
/// `save` must store each batch before returning. `unreadable` is told how many
/// events could not be understood, so they are not skipped silently.
pub fn follow(channel: PCWSTR, mut after: u64, stop: &AtomicBool, mut save: impl FnMut(Vec<Event>) -> Result<(), String>, unreadable: impl Fn(usize)) -> Result<(), String> {
    // A cleared or recreated log can restart its numbering.
    if newest(channel)?.is_some_and(|newest| newest < after) { after = 0; }
    while !stop.load(Ordering::Relaxed) { subscribe(channel, &mut after, stop, &mut save, &unreadable)?; }
    Ok(())
}

/// Reads until told to stop or until it notices it has fallen behind.
fn subscribe(channel: PCWSTR, after: &mut u64, stop: &AtomicBool, save: &mut impl FnMut(Vec<Event>) -> Result<(), String>, unreadable: &impl Fn(usize)) -> Result<(), String> {
    let signal = unsafe { Owned::new(CreateEventW(None, true, true, None).map_err(text)?) };
    // A bookmark, because filtering on EventRecordID never matches live events.
    let bookmark = if *after == 0 { None } else {
        let name = unsafe { channel.to_string() }.map_err(|e| e.to_string())?;
        let xml = HSTRING::from(format!("<BookmarkList><Bookmark Channel='{name}' RecordId='{after}' IsCurrent='true'/></BookmarkList>"));
        Some(Handle(unsafe { EvtCreateBookmark(&xml) }.map_err(text)?))
    };
    let from = if bookmark.is_some() { START_AFTER_BOOKMARK } else { START_AT_OLDEST };
    let place = bookmark.as_ref().map(|b| EVT_HANDLE(b.0 .0));
    let subscription = Handle(unsafe { EvtSubscribe(None, Some(*signal), channel, w!("*"), place, None, None, from) }.map_err(text)?);
    let mut checked = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if unsafe { WaitForSingleObject(*signal, 1000) } != WAIT_OBJECT_0 {
            if checked.elapsed() < Duration::from_secs(CHECK_SECONDS) { continue; }
            checked = Instant::now();
            match newest(channel)? {
                Some(newest) if newest < *after => return Err("The Sysmon log was cleared.".into()),
                Some(newest) if newest > *after => return Ok(()),
                _ => continue,
            }
        }
        while !stop.load(Ordering::Relaxed) {
            let batch = next(&subscription)?;
            if batch.is_empty() {
                // Reset only after reaching the end, as Windows documents.
                unsafe { ResetEvent(*signal) }.map_err(text)?;
                break;
            }
            let events: Vec<Event> = batch.iter().filter_map(|h| Event::parse(&render(h).ok()?)).collect();
            if events.len() < batch.len() { unreadable(batch.len() - events.len()); }
            *after = events.iter().map(|e| e.record_id).max().unwrap_or(*after);
            save(events)?;
        }
    }
    Ok(())
}

pub fn newest(channel: PCWSTR) -> Result<Option<u64>, String> {
    let results = Handle(unsafe { EvtQuery(None, channel, w!("*"), QUERY_CHANNEL_NEWEST_FIRST) }.map_err(text)?);
    let mut event = [0isize; 1];
    let mut count = 0;
    match unsafe { EvtNext(EVT_HANDLE(results.0 .0), &mut event, 2000, 0, &mut count) } {
        Ok(()) if count == 1 => Ok(Event::parse(&render(&Handle(EVT_HANDLE(event[0])))?).map(|e| e.record_id)),
        Ok(()) => Ok(None),
        Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => Ok(None),
        Err(e) => Err(text(e)),
    }
}

fn next(subscription: &Handle) -> Result<Vec<Handle>, String> {
    let mut events = [0isize; 64];
    let mut count = 0;
    match unsafe { EvtNext(subscription.0, &mut events, 0, 0, &mut count) } {
        Ok(()) => Ok(events[..count as usize].iter().map(|h| Handle(EVT_HANDLE(*h))).collect()),
        Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => Ok(Vec::new()),
        Err(e) => Err(text(e)),
    }
}

fn render(event: &Handle) -> Result<String, String> {
    let (mut needed, mut properties) = (0, 0);
    let _ = unsafe { EvtRender(None, event.0, RENDER_XML, 0, None, &mut needed, &mut properties) };
    let mut buffer = vec![0u16; (needed as usize).div_ceil(2)];
    unsafe { EvtRender(None, event.0, RENDER_XML, needed, Some(buffer.as_mut_ptr().cast()), &mut needed, &mut properties) }.map_err(text)?;
    Ok(String::from_utf16_lossy(&buffer).trim_end_matches('\0').to_string())
}

fn text(e: windows::core::Error) -> String { format!("Windows could not read the Sysmon log: {}", e.message()) }
