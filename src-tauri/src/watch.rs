//! Follows the background service, whether or not the window is open.

use crate::{open_window, text, App, Shared};
use safeowl_core::{
    attention,
    client::{self, Problem},
    model::Publisher,
    protocol::{Incident, Request, Response, Status, PIPE, SERVICE_ACCOUNT},
    publisher,
};
use serde::Serialize;
use std::{collections::HashSet, os::windows::process::CommandExt, path::Path, sync::Arc, time::{Duration, SystemTime, UNIX_EPOCH}};
use tauri::AppHandle;
use tauri_winrt_notification::Toast;

#[derive(Clone, Default, Serialize)]
pub struct Watch { status: Option<Status>, problem: Option<String>, stories: Vec<Story> }

#[derive(Clone, Serialize)]
struct Story {
    #[serde(flatten)]
    incident: Incident,
    /// The user said "This was me" for everything in it.
    mine: bool,
}

pub fn ask(request: &Request) -> Result<Response, String> {
    match client::ask(PIPE, SERVICE_ACCOUNT, request) {
        Ok(Response::Error(e)) => Err(format!("The background service could not answer. It may need updating. ({e})")),
        Ok(response) => Ok(response),
        Err(Problem::NotRunning) => Err("The background service is not running, so nothing is being watched.".into()),
        Err(Problem::Untrusted) => Err("Something else is posing as the SafeOwl service. Do not trust its reports.".into()),
        Err(Problem::Failed(e)) => Err(format!("The background service did not answer: {e}")),
    }
}

fn load(known: &HashSet<String>) -> Result<Watch, String> {
    let Response::Status(status) = ask(&Request::Status)? else { return Err("Unexpected answer from the background service.".into()) };
    let Response::Incidents(list) = ask(&Request::Incidents)? else { return Err("Unexpected answer from the background service.".into()) };
    let stories = list.into_iter().map(|incident| Story { mine: attention::is_mine(&incident, known), incident }).collect();
    Ok(Watch { status: Some(status), problem: None, stories })
}

pub fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

pub fn follow(app: AppHandle, shared: Arc<Shared>) {
    loop {
        let known = shared.history.lock().unwrap().known().unwrap_or_default();
        let mut watch = load(&known).unwrap_or_else(|problem| Watch { problem: Some(problem), ..Default::default() });
        announce(&app, &shared, &watch, &known);
        // The user may have marked something while we were asking.
        let mut current = shared.watch.lock().unwrap();
        if let Ok(known) = shared.history.lock().unwrap().known() {
            for story in &mut watch.stories { story.mine = attention::is_mine(&story.incident, &known); }
        }
        *current = watch;
        drop(current);
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// One pop-up per story, and one pop-up in total if several arrive together.
fn announce(app: &AppHandle, shared: &Shared, watch: &Watch, known: &HashSet<String>) {
    let notified = shared.history.lock().unwrap().notified().unwrap_or_default();
    let incidents: Vec<Incident> = watch.stories.iter().map(|s| s.incident.clone()).collect();
    let fresh = attention::to_notify(&incidents, known, &notified, now());
    let title = match fresh.as_slice() {
        [] => return,
        [(one, _)] => strongest(one),
        many => format!("{} serious warnings", many.len()),
    };
    if notify(app, &title, "Open SafeOwl to see what happened and what to do.") {
        let history = shared.history.lock().unwrap();
        for id in fresh.iter().flat_map(|(_, ids)| ids) { let _ = history.set_notified(id, now()); }
    }
}

/// Titles come from our own rules, never from the program being reported.
fn strongest(incident: &Incident) -> String {
    let rank = |level: &str| ["low", "medium", "high", "critical"].iter().position(|l| *l == level);
    incident.signals.iter().max_by_key(|s| rank(&s.level)).map_or_else(String::new, |s| s.title.clone())
}

pub fn notify(app: &AppHandle, title: &str, message: &str) -> bool {
    // Windows only shows our own name once the installer has registered it.
    let id = if is_installed() { app.config().identifier.clone() } else { Toast::POWERSHELL_APP_ID.to_string() };
    let handle = app.clone();
    Toast::new(&id).title(title).text1(message)
        .on_activated(move |_| { open_window(&handle); Ok(()) })
        .show().map_err(|e| eprintln!("notification failed: {e}")).is_ok()
}

fn is_installed() -> bool {
    std::env::current_exe().ok().and_then(|p| Some(!matches!(p.parent()?.file_name()?.to_str()?, "debug" | "release"))).unwrap_or(false)
}

#[tauri::command]
pub fn get_watch(app: App) -> Watch { app.watch.lock().unwrap().clone() }

/// Marks a story as the user's own doing, or takes that back.
#[tauri::command]
pub fn mark_mine(app: App, id: String, mine: bool) -> Result<(), String> {
    let mut watch = app.watch.lock().unwrap();
    let story = watch.stories.iter().find(|s| s.incident.id == id).ok_or("That warning is no longer listed.")?;
    let keys = attention::keys(&story.incident);
    let title = strongest(&story.incident);
    let mut history = app.history.lock().unwrap();
    history.set_known(&keys, mine, now()).map_err(text)?;
    let _ = history.log_action(now(), &title, if mine { "Marked \"This was me\"" } else { "Mark removed" });
    let known = history.known().map_err(text)?;
    for story in &mut watch.stories { story.mine = attention::is_mine(&story.incident, &known); }
    Ok(())
}

/// Only for programs named in a current warning, and only on a local drive,
/// so the window cannot be used to probe files or reach other computers.
#[tauri::command(async)]
pub fn get_publisher(app: App, path: String) -> Publisher {
    let listed = app.watch.lock().unwrap().stories.iter().flat_map(|s| &s.incident.signals).any(|s| s.image == path);
    let local = path.as_bytes().get(..3).is_some_and(|p| p[0].is_ascii_alphabetic() && &p[1..] == b":\\");
    if listed && local { publisher::check(Path::new(&path)) } else { Publisher::Unknown }
}

/// Runs the installed setup script, with Windows asking for permission.
#[tauri::command(async)]
pub fn set_up_warnings() -> Result<String, String> {
    let folder = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("service"))).ok_or("SafeOwl's folder was not found.")?;
    // Only from Program Files, where other programs cannot change the script
    // that is about to run as administrator.
    let programs = std::env::var_os("ProgramFiles").ok_or("The Program Files folder was not found.")?;
    if !folder.starts_with(&programs) || !folder.join("setup.ps1").is_file() {
        return Err("Install SafeOwl with its installer first.".into());
    }
    let shell = Path::new(&safeowl_core::protect::windows_dir()).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let command = "try { $p = Start-Process $env:PG_SHELL -Verb RunAs -Wait -PassThru -ErrorAction Stop -ArgumentList \
        ('-NoProfile -ExecutionPolicy Bypass -File \"{0}\\setup.ps1\" -Log \"{0}\\setup.log\"' -f $env:PG_FOLDER); exit $p.ExitCode } catch { exit 5 }";
    let status = std::process::Command::new(&shell).args(["-NoProfile", "-NonInteractive", "-Command", command])
        .env("PG_SHELL", &shell).env("PG_FOLDER", &folder)
        .creation_flags(0x0800_0000) // no console window
        .status().map_err(text)?;
    match status.code() {
        Some(0) => Ok("Warnings are on. It can take a few seconds for them to appear here.".into()),
        Some(2) => Ok("Restart Windows, then choose \"Set up warnings\" again to finish.".into()),
        Some(3) => Err("This version of Windows does not include Sysmon. Installing the latest Windows 11 updates may add it.".into()),
        Some(5) => Err("Windows did not give permission, so nothing was changed.".into()),
        _ => Err(format!("Setup failed. Details are in {}.", folder.join("setup.log").display())),
    }
}

#[tauri::command]
pub fn open_windows_security() -> Result<(), String> {
    std::process::Command::new(Path::new(&safeowl_core::protect::windows_dir()).join("explorer.exe"))
        .arg("windowsdefender://threat/").spawn().map(|_| ()).map_err(text)
}
