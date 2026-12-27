//! Runs against real Windows. Only ever ends processes these tests start.
use safeowl_core::{model::{Publisher, Target}, publisher, sampler::Sampler, terminate::{self, Outcome}};
use std::{path::Path, process::{Child, Command, Stdio}, time::Duration};

struct Helper(Child);
impl Helper {
    fn start() -> Self {
        Self(Command::new(r"C:\Windows\System32\ping.exe").args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null()).spawn().unwrap())
    }
}
impl Drop for Helper { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

fn find(pid: u32) -> Option<Target> {
    let snapshot = Sampler::new().unwrap().sample();
    let found = snapshot.apps.iter().flat_map(|a| &a.processes).find(|p| p.pid == pid)
        .map(|p| Target { pid, start_time: p.start_time });
    found
}

#[test]
fn ends_the_chosen_process_only_when_its_start_time_matches() {
    let mut helper = Helper::start();
    let target = find(helper.0.id()).expect("helper is listed");
    let reused = Target { start_time: target.start_time - 5, ..target };
    assert_eq!(terminate::end(reused), Outcome::AlreadyClosed);
    assert!(helper.0.try_wait().unwrap().is_none(), "a mismatched target must survive");
    assert_eq!(terminate::end(target), Outcome::Ended);
    assert!(helper.0.wait().is_ok());
    assert_eq!(terminate::end(target), Outcome::AlreadyClosed);
}

#[test]
fn refuses_to_end_itself_or_the_kernel() {
    let me = find(std::process::id()).expect("this test is listed");
    assert_eq!(terminate::end(me), Outcome::Protected);
    assert_eq!(terminate::end(Target { pid: 4, start_time: 0 }), Outcome::Protected);
}

#[test]
fn reads_real_signatures() {
    // notepad/ping use a catalog; explorer.exe carries its own signature.
    for file in [r"C:\Windows\System32\ping.exe", r"C:\Windows\explorer.exe"] {
        match publisher::check(Path::new(file)) {
            Publisher::Verified { name } => assert!(name.contains("Microsoft"), "{file}: {name}"),
            other => panic!("{file}: {other:?}"),
        }
    }
    assert_eq!(publisher::check(&std::env::current_exe().unwrap()), Publisher::Unsigned);
    assert_eq!(publisher::check(Path::new(r"C:\does\not\exist.exe")), Publisher::Unknown);
}

#[test]
fn detects_a_signed_file_that_was_changed() {
    let copy = std::env::temp_dir().join(format!("safeowl-test-{}.exe", std::process::id()));
    let mut bytes = std::fs::read(r"C:\Windows\explorer.exe").unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xFF;
    std::fs::write(&copy, bytes).unwrap();
    let result = publisher::check(&copy);
    std::fs::remove_file(&copy).unwrap();
    assert_eq!(result, Publisher::Invalid);
}

#[test]
fn sample_is_plausible_and_publishers_get_filled_in() {
    let _helper = Helper::start();
    let mut sampler = Sampler::new().unwrap();
    sampler.sample();
    std::thread::sleep(Duration::from_secs(1));
    let mut ping = None;
    for _ in 0..20 {
        let s = sampler.sample();
        assert!(s.apps.len() > 10 && s.memory_used > 0 && s.memory_used < s.memory_total);
        assert!((0.0..=100.0).contains(&s.cpu));
        assert!(s.apps.iter().any(|a| !a.protected), "ordinary apps can be closed");
        ping = s.apps.into_iter().find(|a| a.key.ends_with(r"\ping.exe"));
        if matches!(ping.as_ref().unwrap().publisher, Publisher::Verified { .. }) { break }
        std::thread::sleep(Duration::from_millis(500));
    }
    let ping = ping.unwrap();
    assert!(matches!(ping.publisher, Publisher::Verified { .. }), "{:?}", ping.publisher);
    // Started by this test, so it counts as part of the running app.
    assert!(ping.protected);
}
