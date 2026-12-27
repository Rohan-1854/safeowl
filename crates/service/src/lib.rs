//! Watches Sysmon events, applies the rules and answers the window.
//! It never changes, ends or blocks anything.

pub mod event;
pub mod eventlog;
pub mod incidents;
pub mod pipe;
pub mod rules;
pub mod store;

use event::Event;
use safeowl_core::protocol::{Request, Response, Status};
use rules::Rule;
use std::{
    path::Path,
    sync::{atomic::{AtomicBool, Ordering}, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use store::Store;

pub struct Guardian { store: Mutex<Store>, rules: Vec<Rule>, status: Mutex<Status> }

impl Guardian {
    pub fn open(path: &Path) -> Result<Self, String> { Self::new(Store::open(path).map_err(|e| e.to_string())?) }

    pub fn new(store: Store) -> Result<Self, String> {
        let rules = rules::bundled()?;
        let status = Status { version: env!("CARGO_PKG_VERSION").into(), rules: rules.len(), ..Default::default() };
        Ok(Self { store: Mutex::new(store), rules, status: Mutex::new(status) })
    }

    pub fn save(&self, events: &[Event]) -> Result<(), String> {
        self.store.lock().unwrap().record(events, &self.rules).map_err(|e| format!("Events could not be saved: {e}"))?;
        let mut status = self.status.lock().unwrap();
        status.events += events.len() as u64;
        status.last_event = events.iter().map(|e| e.time).max().max(status.last_event);
        status.problem = None;
        Ok(())
    }

    /// Reads events until told to stop, and keeps retrying if Sysmon is off.
    pub fn watch(&self, stop: &AtomicBool) {
        let mut pruned: Option<Instant> = None;
        while !stop.load(Ordering::Relaxed) {
            let after = self.store.lock().unwrap().last_record().unwrap_or(0);
            let result = eventlog::follow(eventlog::SYSMON, after, stop, |events| {
                if pruned.is_none_or(|at| at.elapsed() > Duration::from_secs(3600)) {
                    pruned = Some(Instant::now());
                    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                    self.store.lock().unwrap().prune(now).map_err(|e| e.to_string())?;
                }
                self.save(&events)
            }, |count| self.status.lock().unwrap().unreadable += count as u64);
            if let Err(problem) = result {
                self.status.lock().unwrap().problem = Some(problem);
                for _ in 0..30 {
                    if stop.load(Ordering::Relaxed) { return; }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    pub fn answer(&self, request: Request, viewer: &str) -> Response {
        if let Request::Status = request { return Response::Status(self.status.lock().unwrap().clone()); }
        let store = self.store.lock().unwrap();
        match request {
            Request::Status => unreachable!(),
            Request::Incidents => store.incidents(viewer).map(Response::Incidents),
            Request::Recent => store.recent(viewer).map(Response::Processes),
            Request::Tree { guid } => store.tree(&guid, viewer).map(Response::Processes),
        }
        .unwrap_or_else(|e| Response::Error(format!("Saved events could not be read: {e}")))
    }
}
