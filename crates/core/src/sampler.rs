use crate::{grouping, image_path::Drives, model::{ProcessInfo, Snapshot}, protect, publisher::Inspector};
use std::{collections::HashMap, time::{SystemTime, UNIX_EPOCH}};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub struct Sampler { system: System, inspector: Inspector, windows_dir: String, drives: Drives }

impl Sampler {
    pub fn new() -> Result<Self, String> {
        let mut system = System::new().map_err(|e| e.to_string())?;
        system.refresh_cpu_usage();
        Ok(Self { system, inspector: Inspector::default(), windows_dir: protect::windows_dir(), drives: Drives::load() })
    }

    /// CPU figures compare against the previous call, so the first reads zero.
    pub fn sample(&mut self) -> Snapshot {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let cores = self.system.cpus().len().max(1) as f32;
        let mut processes: Vec<ProcessInfo> = self.system.processes().values()
            // "System Idle Process" is unused time, not an app.
            .filter(|p| p.pid().as_u32() != 0)
            .map(|p| {
                let name = p.name().to_string_lossy().into_owned();
                let path = p.exe().map(|e| e.to_string_lossy().into_owned()).filter(|e| !e.is_empty());
                let pid = p.pid().as_u32();
                ProcessInfo {
                    pid,
                    parent_pid: p.parent().map(|p| p.as_u32()),
                    start_time: p.start_time(),
                    protected: protect::is_protected(pid, &name, path.as_deref(), &self.windows_dir),
                    cpu: (p.cpu_usage() / cores).clamp(0.0, 100.0),
                    memory: p.memory(),
                    name,
                    // Display only. Protection above still treats a process we
                    // may not open as protected.
                    path: path.or_else(|| self.drives.path_of(pid)),
                }
            })
            .collect();
        protect_children(&mut processes, std::process::id());
        Snapshot {
            time: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            cpu: self.system.global_cpu_usage(),
            memory_used: self.system.used_memory(),
            memory_total: self.system.total_memory(),
            apps: grouping::group(processes, |path| self.inspector.describe(path)),
        }
    }
}

/// Our own window is drawn by child processes. Ending one would break the app.
fn protect_children(processes: &mut [ProcessInfo], root: u32) {
    let parents: HashMap<u32, (Option<u32>, u64)> =
        processes.iter().map(|p| (p.pid, (p.parent_pid, p.start_time))).collect();
    for process in processes.iter_mut() {
        let (mut parent, mut started) = (process.parent_pid, process.start_time);
        for _ in 0..32 {
            let Some(pid) = parent else { break };
            // A "parent" younger than its child is a reused ID, not a parent.
            let Some(&(next, parent_started)) = parents.get(&pid) else { break };
            if parent_started > started { break }
            if pid == root { process.protected = true; break }
            (parent, started) = (next, parent_started);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_descendants_are_protected() {
        let process = |pid, parent_pid, start_time| ProcessInfo {
            pid, parent_pid, start_time, name: "x".into(), path: None, cpu: 0.0, memory: 0, protected: false,
        };
        let mut all = vec![
            process(10, None, 100), process(11, Some(10), 101), process(12, Some(11), 102),
            process(13, Some(10), 50), process(14, Some(99), 103), process(15, Some(15), 1),
        ];
        protect_children(&mut all, 10);
        let protected: Vec<_> = all.iter().filter(|p| p.protected).map(|p| p.pid).collect();
        assert_eq!(protected, [11, 12]);
    }
}
