//! What the window and the background service may say to each other.
//! One JSON line each way. Every request is read-only by design.

use serde::{Deserialize, Serialize};

pub const PIPE: &str = r"\\.\pipe\SafeOwl.v1";
pub const SERVICE_ACCOUNT: &str = r"NT SERVICE\SafeOwl";
pub const MAX_REQUEST: usize = 4096;
pub const MAX_RESPONSE: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "ask", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    Status,
    Incidents,
    Recent,
    Tree { guid: String },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "camelCase")]
pub enum Response {
    Status(Status),
    Incidents(Vec<Incident>),
    Processes(Vec<ProcessRecord>),
    Error(String),
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Status {
    pub version: String,
    pub rules: usize,
    pub events: u64,
    pub last_event: Option<u64>,
    /// Events that could not be understood, and so were not checked.
    #[serde(default)]
    pub unreadable: u64,
    /// Why events cannot be read, if they cannot.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Alert {
    pub id: i64,
    pub rule: String,
    pub first: u64,
    pub last: u64,
    pub count: u32,
    pub level: String,
    pub title: String,
    pub explain: String,
    pub technique: String,
    pub guid: Option<String>,
    pub image: String,
    /// The command or location involved. `None` when it belongs to another account.
    pub detail: Option<String>,
    /// Identifies this exact rule, program and command. `None` for other accounts.
    pub key: Option<String>,
    pub pid: Option<u32>,
    pub started: Option<u64>,
    pub ended: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Level { Minor, Check, Serious }

/// Signals from one chain of related programs, told as one story.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Incident {
    pub id: String,
    pub first: u64,
    pub last: u64,
    pub score: u32,
    pub level: Level,
    /// The program at the start of the chain, if known.
    pub root: Option<String>,
    pub signals: Vec<Alert>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ProcessRecord {
    pub guid: String,
    pub parent: Option<String>,
    /// Zero when the process started before recording did.
    pub time: u64,
    pub pid: u32,
    pub image: String,
    pub command: Option<String>,
    pub user: String,
    pub ended: Option<u64>,
}
