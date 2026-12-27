//! Talks over a real named pipe, under the current account.
use safeowl_core::{client::{ask, Problem}, protocol::{Request, Response}};
use safeowl_service::{event::Event, pipe, store::Store, Guardian};
use std::{collections::HashMap, io::{Read, Write}, os::windows::fs::OpenOptionsExt, sync::Arc, time::Duration};

fn me() -> String { format!("{}\\{}", std::env::var("USERDOMAIN").unwrap(), std::env::var("USERNAME").unwrap()) }

fn start(name: &str) -> String {
    let pipe = format!(r"\\.\pipe\SafeOwlTest.{}.{name}", std::process::id());
    let guardian = Guardian::new(Store::in_memory().unwrap()).unwrap();
    let event = |record_id, guid: &str, user: String| Event { record_id, id: 1, time: 1000, fields: HashMap::from([
        ("ProcessGuid".into(), guid.into()), ("Image".into(), r"C:\a\report.pdf.exe".into()),
        ("CommandLine".into(), "secret".into()), ("User".into(), user), ("ProcessId".into(), "5".into())]) };
    guardian.save(&[event(1, "mine", me()), event(2, "theirs", r"PC\someone-else".into())]).unwrap();
    let guardian = Arc::new(guardian);
    let served = pipe.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(pipe::serve(&served, Arc::new(move |r, viewer| guardian.answer(r, viewer)))).unwrap();
    });
    std::thread::sleep(Duration::from_millis(300));
    pipe
}

#[test]
fn answers_and_hides_other_accounts_commands() {
    let pipe = start("answers");
    let Response::Status(status) = ask(&pipe, &me(), &Request::Status).unwrap() else { panic!() };
    assert_eq!((status.events, status.rules, status.problem), (2, safeowl_service::rules::bundled().unwrap().len(), None));
    let Response::Processes(recent) = ask(&pipe, &me(), &Request::Recent).unwrap() else { panic!() };
    let command = |guid: &str| recent.iter().find(|p| p.guid == guid).unwrap().command.clone();
    assert_eq!((command("mine").as_deref(), command("theirs")), (Some("secret"), None));
    let Response::Incidents(incidents) = ask(&pipe, &me(), &Request::Incidents).unwrap() else { panic!() };
    assert_eq!(incidents[0].signals[0].title, "Program disguised as a document");
}

#[test]
fn refuses_an_impostor_service_and_reports_a_missing_one() {
    let pipe = start("impostor");
    assert_eq!(ask(&pipe, r"NT AUTHORITY\SYSTEM", &Request::Status), Err(Problem::Untrusted));
    assert_eq!(ask(r"\\.\pipe\SafeOwlTest.none", &me(), &Request::Status), Err(Problem::NotRunning));
}

#[test]
fn survives_bad_and_silent_clients() {
    let pipe = start("bad");
    let connect = || std::fs::OpenOptions::new().access_mode(0x0012_019b).open(&pipe).unwrap();
    let silent = connect();
    std::thread::sleep(Duration::from_millis(50));
    for bad in [&b"{\"ask\":\"deleteEverything\"}\n"[..], b"garbage\n"] {
        let mut client = connect();
        client.write_all(bad).unwrap();
        let mut reply = [0u8; 200];
        let n = client.read(&mut reply).unwrap();
        assert!(String::from_utf8_lossy(&reply[..n]).contains("not understood"));
        drop(client);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ask(&pipe, &me(), &Request::Status).is_ok(), "one silent client must not block others");
    drop(silent);
}

#[test]
fn nobody_can_take_over_the_name() {
    let pipe = start("squat");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let second = runtime.block_on(async { pipe::serve(&pipe, Arc::new(|_, _| Response::Error(String::new()))).await });
    assert!(second.is_err());
}

#[test]
fn survives_callers_that_hang_up_at_once() {
    let pipe = start("hangup");
    let callers: Vec<_> = (0..8).map(|_| {
        let pipe = pipe.clone();
        std::thread::spawn(move || for _ in 0..400 {
            drop(std::fs::OpenOptions::new().read(true).open(&pipe));
        })
    }).collect();
    for caller in callers { caller.join().unwrap(); }
    std::thread::sleep(Duration::from_millis(500));
    assert!(matches!(ask(&pipe, &me(), &Request::Status), Ok(Response::Status(_))));
}
