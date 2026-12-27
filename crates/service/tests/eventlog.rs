//! Uses the PowerShell log, which every account can read and which gains
//! entries whenever PowerShell starts.

use safeowl_service::eventlog;
use std::{process::Command, sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc}, time::Duration};
use windows::core::w;

#[test]
fn resumes_without_skipping_or_repeating() {
    let channel = w!("Microsoft-Windows-PowerShell/Operational");
    let after = eventlog::newest(channel).unwrap().expect("the PowerShell log is empty") - 5;
    let stop = AtomicBool::new(false);
    let mut seen = Vec::new();
    eventlog::follow(channel, after, &stop, |events| {
        seen.extend(events.iter().map(|e| e.record_id));
        if seen.len() >= 5 { stop.store(true, Ordering::Relaxed); }
        Ok(())
    }, |_| {}).unwrap();
    assert_eq!(seen[..5], (after + 1..=after + 5).collect::<Vec<_>>());
}

#[test]
fn keeps_receiving_new_events_after_catching_up() {
    let channel = w!("Microsoft-Windows-PowerShell/Operational");
    let start = eventlog::newest(channel).unwrap().unwrap_or(0);
    let stop = Arc::new(AtomicBool::new(false));
    // Several readers starting at different moments give timing faults a chance to show.
    let readers: Vec<_> = (0..12).map(|i| {
        let (stop, seen) = (stop.clone(), Arc::new(AtomicU64::new(0)));
        let counter = seen.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(i * 150));
            let channel = w!("Microsoft-Windows-PowerShell/Operational");
            eventlog::follow(channel, start.saturating_sub(20), &stop, |events| {
                counter.fetch_max(events.iter().map(|e| e.record_id).max().unwrap_or(0), Ordering::Relaxed);
                Ok(())
            }, |_| {})
        });
        (seen, handle)
    }).collect();
    for _ in 0..4 {
        Command::new("powershell.exe").args(["-NoProfile", "-Command", "exit"]).status().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
    }
    std::thread::sleep(Duration::from_secs(3));
    let newest = eventlog::newest(channel).unwrap().unwrap();
    let seen: Vec<u64> = readers.iter().map(|(seen, _)| seen.load(Ordering::Relaxed)).collect();
    stop.store(true, Ordering::Relaxed);
    for (_, handle) in readers { handle.join().unwrap().unwrap(); }
    assert!(newest > start, "PowerShell wrote no events, so this proves nothing");
    assert!(seen.iter().all(|s| *s >= newest), "newest {newest}, start {start}, seen {seen:?}");
}
