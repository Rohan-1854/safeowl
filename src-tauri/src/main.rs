#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod watch;

use safeowl_core::{
    history::{Action, AppUsage, Averager, History, Point},
    instance,
    model::{Snapshot, Target},
    protocol::{Request, Response},
    sampler::Sampler,
    terminate::{self, Outcome},
};
use std::{sync::{Arc, Mutex}, time::{Duration, Instant}};
use tauri::{menu::{Menu, MenuItem}, tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent}, AppHandle, Manager, RunEvent, State, WebviewWindowBuilder};
use tauri_plugin_autostart::ManagerExt;

pub struct Shared { snapshot: Mutex<Arc<Snapshot>>, history: Mutex<History>, watch: Mutex<watch::Watch> }
type App<'a> = State<'a, Arc<Shared>>;

#[tauri::command]
fn get_snapshot(app: App) -> Snapshot {
    let latest = app.snapshot.lock().unwrap().clone();
    (*latest).clone()
}

#[tauri::command]
fn get_totals(app: App, hours: u64) -> Result<Vec<Point>, String> {
    let seconds = hours.clamp(1, 168) * 3600;
    let now = app.snapshot.lock().unwrap().time;
    app.history.lock().unwrap().totals(now.saturating_sub(seconds), bucket(seconds)).map_err(text)
}

/// At most about 240 points per chart, and never finer than one sample.
fn bucket(seconds: u64) -> u64 { (seconds / 240).max(60) }

#[tauri::command]
fn get_apps_at(app: App, time: u64) -> Result<Vec<AppUsage>, String> {
    app.history.lock().unwrap().apps_at(time).map_err(text)
}

#[tauri::command]
fn get_actions(app: App) -> Result<Vec<Action>, String> {
    app.history.lock().unwrap().actions().map_err(text)
}

/// The window only suggests targets. Each one must still be a listed,
/// unprotected process, and `terminate::end` checks again before acting.
#[tauri::command(async)]
fn end_processes(app: App, targets: Vec<Target>) -> Result<Vec<Outcome>, String> {
    let snapshot = app.snapshot.lock().unwrap().clone();
    let mut outcomes = Vec::new();
    for target in targets {
        let listed = snapshot.apps.iter().find_map(|group| {
            group.processes.iter()
                .find(|p| p.pid == target.pid && p.start_time == target.start_time)
                .map(|p| (&group.name, p.protected))
        });
        let (name, outcome) = match listed {
            None => ("Unknown app", Outcome::AlreadyClosed),
            Some((name, true)) => (name.as_str(), Outcome::Protected),
            Some((name, false)) => (name.as_str(), terminate::end(target)),
        };
        let label = match outcome {
            Outcome::Ended => "Ended",
            Outcome::AlreadyClosed => "Already closed",
            Outcome::Protected => "Refused: protected",
            Outcome::NeedsAdmin => "Refused: needs administrator",
            Outcome::Failed => "Could not be ended",
        };
        let _ = app.history.lock().unwrap().log_action(snapshot.time, &format!("{name} ({})", target.pid), label);
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

/// `Request` lists every question the window may ask. All are read-only.
#[tauri::command(async)]
fn ask_service(request: Request) -> Result<Response, String> { watch::ask(&request) }

#[tauri::command]
fn get_autostart(app: AppHandle) -> Result<bool, String> { app.autolaunch().is_enabled().map_err(text) }

#[tauri::command]
fn set_autostart(app: AppHandle, enabled: bool) -> Result<(), String> {
    let launcher = app.autolaunch();
    if enabled { launcher.enable() } else { launcher.disable() }.map_err(text)
}

fn text(e: impl std::fmt::Display) -> String { e.to_string() }

fn sample(shared: Arc<Shared>, mut sampler: Sampler) {
    let mut averager = Averager::default();
    loop {
        let started = Instant::now();
        let snapshot = Arc::new(sampler.sample());
        if let Some(minute) = averager.add(&snapshot) {
            if let Err(e) = shared.history.lock().unwrap().record(&minute) {
                eprintln!("history was not saved: {e}");
            }
        }
        *shared.snapshot.lock().unwrap() = snapshot;
        std::thread::sleep(Duration::from_secs(2).saturating_sub(started.elapsed()));
    }
}

/// Shows the window, creating it if it was closed to the tray.
pub fn open_window(app: &AppHandle) {
    let app = app.clone();
    // Creating a window inside an event handler can freeze on Windows.
    std::thread::spawn(move || {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        } else if let Some(config) = app.config().app.windows.first() {
            if let Err(e) = WebviewWindowBuilder::from_config(&app, config).and_then(|b| b.build()) { eprintln!("window failed: {e}"); }
        }
    });
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open SafeOwl", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let mut tray = TrayIconBuilder::new().tooltip("SafeOwl").menu(&Menu::with_items(app, &[&open, &quit])?).show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() { "open" => open_window(app), "quit" => app.exit(0), _ => {} })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event { open_window(tray.app_handle()); }
        });
    if let Some(icon) = app.default_window_icon() { tray = tray.icon(icon.clone()); }
    tray.build(app)?;
    Ok(())
}

/// Says once that closing the window does not stop the app.
fn explain_tray(app: &AppHandle) {
    let shared = app.state::<Arc<Shared>>();
    let hint = ["hint:tray".to_string()];
    let mut history = shared.history.lock().unwrap();
    if history.known().is_ok_and(|k| !k.contains(&hint[0])) && history.set_known(&hint, true, watch::now()).is_ok() {
        watch::notify(app, "SafeOwl is still watching", "It is in the system tray. Right-click its icon to quit.");
    }
}

fn main() {
    let first = match instance::claim("app.safeowl.desktop") {
        Ok(None) => return,
        Ok(first) => first,
        // Running twice is better than not starting at all.
        Err(e) => { eprintln!("other copies cannot be detected: {e}"); None }
    };
    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::Builder::new().arg("--hidden").app_name("SafeOwl").build())
        .setup(|app| {
            let folder = app.path().app_local_data_dir()?;
            std::fs::create_dir_all(&folder)?;
            let history = History::open(&folder.join("history.db"))?;
            let shared = Arc::new(Shared { snapshot: Mutex::default(), history: Mutex::new(history), watch: Mutex::default() });
            app.manage(shared.clone());
            let sampler = Sampler::new()?;
            build_tray(app.handle())?;
            if let Some(first) = first {
                let app = app.handle().clone();
                std::thread::spawn(move || while first.asked() { open_window(&app); });
            }
            std::thread::spawn({ let shared = shared.clone(); move || sample(shared, sampler) });
            std::thread::spawn({ let app = app.handle().clone(); move || watch::follow(app, shared) });
            if !std::env::args().any(|a| a == "--hidden") { open_window(app.handle()); }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot, get_totals, get_apps_at, get_actions, end_processes, ask_service, get_autostart, set_autostart,
            watch::get_watch, watch::mark_mine, watch::get_publisher, watch::open_windows_security, watch::set_up_warnings,
        ])
        .build(tauri::generate_context!())
        .expect("SafeOwl could not start")
        .run(|app, event| {
            // No exit code means the last window closed. Stay in the tray.
            if let RunEvent::ExitRequested { code: None, api, .. } = event {
                api.prevent_exit();
                explain_tray(app);
            }
        });
}
