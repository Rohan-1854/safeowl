use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// Seconds since the Unix epoch. With `pid` this identifies one process
    /// even after Windows reuses the number.
    pub start_time: u64,
    pub name: String,
    pub path: Option<String>,
    /// Share of the whole computer, 0-100.
    pub cpu: f32,
    pub memory: u64,
    pub protected: bool,
}

/// What the file's digital signature says. A verified publisher means the file
/// is unchanged since that company signed it. It does not prove the app is safe.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Publisher {
    Verified { name: String },
    /// Installed as a Windows app package, which Windows verifies at install.
    Package,
    Unsigned,
    /// A signature exists but does not check out.
    Invalid,
    /// The file could not be read, usually for lack of permission.
    Unknown,
    Checking,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AppGroup {
    pub key: String,
    pub name: String,
    pub path: Option<String>,
    pub publisher: Publisher,
    pub cpu: f32,
    pub memory: u64,
    pub protected: bool,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Snapshot {
    pub time: u64,
    pub cpu: f32,
    pub memory_used: u64,
    pub memory_total: u64,
    pub apps: Vec<AppGroup>,
}

/// One exact process the user agreed to end.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub struct Target {
    pub pid: u32,
    pub start_time: u64,
}
