use safeowl_core::protocol::PIPE;
use safeowl_service::{pipe, Guardian};
use std::{ffi::OsString, path::PathBuf, sync::{atomic::{AtomicBool, Ordering}, Arc}, time::Duration};
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType},
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const NAME: &str = "SafeOwl";
define_windows_service!(entry, service_main);

fn main() {
    if let Err(e) = service_dispatcher::start(NAME, entry) {
        eprintln!("This program runs as a Windows service. Use scripts\\install-service.ps1 to set it up. ({e})");
        std::process::exit(1);
    }
}

fn service_main(_: Vec<OsString>) {
    let stop = Arc::new(tokio::sync::Notify::new());
    let on_stop = stop.clone();
    let Ok(handle) = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => { on_stop.notify_one(); ServiceControlHandlerResult::NoError }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else { return };
    let report = |state, code| {
        let running = state == ServiceState::Running;
        let _ = handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS, current_state: state,
            controls_accepted: if running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
            exit_code: code, checkpoint: 0,
            wait_hint: if running || state == ServiceState::Stopped { Duration::ZERO } else { Duration::from_secs(10) },
            process_id: None,
        });
    };
    report(ServiceState::StartPending, ServiceExitCode::Win32(0));
    let result = run(&stop, || report(ServiceState::Running, ServiceExitCode::Win32(0)));
    if let Err(message) = &result { let _ = std::fs::write(folder().join("last-error.txt"), message); }
    report(ServiceState::Stopped, if result.is_ok() { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(1) });
}

fn folder() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into())).join("SafeOwl")
}

fn run(stop: &tokio::sync::Notify, ready: impl FnOnce()) -> Result<(), String> {
    let guardian = Arc::new(Guardian::open(&folder().join("events.db"))?);
    let stopping = Arc::new(AtomicBool::new(false));
    let watcher = std::thread::spawn({
        let (guardian, stopping) = (guardian.clone(), stopping.clone());
        move || guardian.watch(&stopping)
    });
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    ready();
    let result = runtime.block_on(async {
        let answer: pipe::Answer = Arc::new(move |request, viewer| guardian.answer(request, viewer));
        tokio::select! {
            _ = stop.notified() => Ok(()),
            result = pipe::serve(PIPE, answer) => result.map_err(|e| format!("The connection to the window failed: {e}")),
        }
    });
    stopping.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    result
}
