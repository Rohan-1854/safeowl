use crate::model::{AppGroup, ProcessInfo, Publisher};
use std::collections::HashMap;

/// Apps are keyed by full path, so a file imitating a trusted name from another
/// folder gets its own row instead of hiding inside the real app.
pub fn app_key(name: &str, path: Option<&str>) -> String {
    path.unwrap_or(name).to_lowercase()
}

pub fn group(
    processes: Vec<ProcessInfo>,
    mut describe: impl FnMut(&str) -> (Option<String>, Publisher),
) -> Vec<AppGroup> {
    let mut groups: HashMap<String, AppGroup> = HashMap::new();
    for process in processes {
        let key = app_key(&process.name, process.path.as_deref());
        let group = groups.entry(key.clone()).or_insert_with(|| {
            let (title, publisher) = match process.path.as_deref() {
                Some(path) => describe(path),
                None => (None, Publisher::Unknown),
            };
            AppGroup {
                key,
                name: title.unwrap_or_else(|| friendly_name(&process.name)),
                path: process.path.clone(),
                publisher,
                cpu: 0.0,
                memory: 0,
                protected: true,
                processes: Vec::new(),
            }
        });
        group.cpu += process.cpu;
        group.memory += process.memory;
        group.protected &= process.protected;
        group.processes.push(process);
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    for group in &mut groups {
        group.processes.sort_by_key(|p| p.pid);
    }
    groups.sort_by(|a, b| b.memory.cmp(&a.memory).then_with(|| a.key.cmp(&b.key)));
    groups
}

fn friendly_name(file_name: &str) -> String {
    let lower = file_name.to_lowercase();
    match lower.strip_suffix(".exe") {
        Some(stem) if !stem.is_empty() => file_name[..file_name.len() - 4].to_string(),
        _ => file_name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, path: Option<&str>, cpu: f32, memory: u64, protected: bool) -> ProcessInfo {
        ProcessInfo {
            pid, parent_pid: None, start_time: 1, name: "chrome.exe".into(),
            path: path.map(Into::into), cpu, memory, protected,
        }
    }

    #[test]
    fn same_program_is_combined_and_lookalike_is_not() {
        let groups = group(
            vec![
                process(2, Some(r"C:\Chrome\chrome.exe"), 1.0, 10, false),
                process(1, Some(r"c:\chrome\CHROME.exe"), 2.0, 20, false),
                process(3, Some(r"C:\Temp\chrome.exe"), 0.0, 5, false),
            ],
            |_| (Some("Google Chrome".into()), Publisher::Unsigned),
        );
        assert_eq!(groups.len(), 2);
        assert_eq!((groups[0].cpu, groups[0].memory), (3.0, 30));
        assert_eq!(groups[0].processes[0].pid, 1);
    }

    #[test]
    fn a_group_is_protected_only_when_every_process_is() {
        let path = Some(r"C:\a.exe");
        let mixed = group(vec![process(1, path, 0.0, 1, true), process(2, path, 0.0, 1, false)],
            |_| (None, Publisher::Unsigned));
        assert!(!mixed[0].protected);
        assert_eq!(mixed[0].name, "chrome");
        let all = group(vec![process(1, None, 0.0, 1, true)], |_| unreachable!());
        assert!(all[0].protected);
    }
}
