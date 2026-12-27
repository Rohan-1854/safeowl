use crate::model::Snapshot;
use rusqlite::{params, Connection, OptionalExtension, Result};
use serde::Serialize;
use std::{collections::{HashMap, HashSet}, path::Path};

pub const KEEP_SECONDS: u64 = 7 * 24 * 60 * 60;
const MIN_CPU: f64 = 0.5;
const MIN_MEMORY: u64 = 50 * 1024 * 1024;

#[derive(Debug, PartialEq, Serialize)]
pub struct Point { pub time: u64, pub cpu: f64, pub memory: f64 }

#[derive(Debug, PartialEq, Serialize)]
pub struct AppUsage { pub name: String, pub cpu: f64, pub memory: u64 }

#[derive(Debug, PartialEq, Serialize)]
pub struct Action { pub time: u64, pub app: String, pub outcome: String }

pub struct History { db: Connection }

impl History {
    pub fn open(path: &Path) -> Result<Self> { Self::prepare(Connection::open(path)?) }
    pub fn in_memory() -> Result<Self> { Self::prepare(Connection::open_in_memory()?) }

    fn prepare(db: Connection) -> Result<Self> {
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS totals(
               time INTEGER PRIMARY KEY, cpu REAL NOT NULL, memory REAL NOT NULL);
             CREATE TABLE IF NOT EXISTS apps(
               time INTEGER NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL,
               cpu REAL NOT NULL, memory INTEGER NOT NULL,
               PRIMARY KEY(time, key)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS actions(
               time INTEGER NOT NULL, app TEXT NOT NULL, outcome TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS known(key TEXT PRIMARY KEY, time INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS notified(id TEXT PRIMARY KEY, time INTEGER NOT NULL);",
        )?;
        Ok(Self { db })
    }

    pub fn record(&mut self, minute: &Minute) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("INSERT OR REPLACE INTO totals VALUES(?1,?2,?3)",
            params![minute.time as i64, minute.cpu, minute.memory])?;
        for (key, app) in &minute.apps {
            tx.execute("INSERT OR REPLACE INTO apps VALUES(?1,?2,?3,?4,?5)",
                params![minute.time as i64, key, app.name, app.cpu, app.memory as i64])?;
        }
        let oldest = minute.time.saturating_sub(KEEP_SECONDS) as i64;
        for table in ["totals", "apps", "actions", "notified"] {
            tx.execute(&format!("DELETE FROM {table} WHERE time < ?1"), [oldest])?;
        }
        tx.commit()
    }

    /// Averages into equal time buckets, so a week draws as fast as an hour.
    pub fn totals(&self, since: u64, bucket: u64) -> Result<Vec<Point>> {
        let mut query = self.db.prepare(
            "SELECT MAX(time), AVG(cpu), AVG(memory) FROM totals
             WHERE time >= ?1 GROUP BY time / ?2 ORDER BY 1")?;
        let rows = query.query_map(params![since as i64, bucket.max(1) as i64], |r| {
            Ok(Point { time: r.get::<_, i64>(0)? as u64, cpu: r.get(1)?, memory: r.get(2)? })
        })?;
        rows.collect()
    }

    /// The busiest apps in the last recorded minute at or before `time`.
    pub fn apps_at(&self, time: u64) -> Result<Vec<AppUsage>> {
        let nearest: Option<i64> = self.db
            .query_row("SELECT time FROM totals WHERE time <= ?1 ORDER BY time DESC LIMIT 1",
                [time as i64], |r| r.get(0))
            .optional()?;
        let Some(nearest) = nearest else { return Ok(Vec::new()) };
        let mut query = self.db.prepare(
            "SELECT name, cpu, memory FROM apps WHERE time = ?1
             ORDER BY cpu DESC, memory DESC LIMIT 10")?;
        let rows = query.query_map([nearest], |r| {
            Ok(AppUsage { name: r.get(0)?, cpu: r.get(1)?, memory: r.get::<_, i64>(2)? as u64 })
        })?;
        rows.collect()
    }

    /// Signals the user marked "This was me". Kept until undone.
    pub fn known(&self) -> Result<HashSet<String>> { self.texts("SELECT key FROM known") }
    pub fn notified(&self) -> Result<HashSet<String>> { self.texts("SELECT id FROM notified") }

    fn texts(&self, sql: &str) -> Result<HashSet<String>> {
        let mut query = self.db.prepare(sql)?;
        let rows = query.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    pub fn set_known(&mut self, keys: &[String], known: bool, time: u64) -> Result<()> {
        let tx = self.db.transaction()?;
        for key in keys {
            if known { tx.execute("INSERT OR IGNORE INTO known VALUES(?1,?2)", params![key, time as i64])?; }
            else { tx.execute("DELETE FROM known WHERE key=?1", [key])?; }
        }
        tx.commit()
    }

    pub fn set_notified(&self, id: &str, time: u64) -> Result<()> {
        self.db.execute("INSERT OR IGNORE INTO notified VALUES(?1,?2)", params![id, time as i64])?;
        Ok(())
    }

    pub fn log_action(&self, time: u64, app: &str, outcome: &str) -> Result<()> {
        self.db.execute("INSERT INTO actions VALUES(?1,?2,?3)", params![time as i64, app, outcome])?;
        Ok(())
    }

    pub fn actions(&self) -> Result<Vec<Action>> {
        let mut query = self.db.prepare(
            "SELECT time, app, outcome FROM actions ORDER BY time DESC, rowid DESC LIMIT 50")?;
        let rows = query.query_map([], |r| {
            Ok(Action { time: r.get::<_, i64>(0)? as u64, app: r.get(1)?, outcome: r.get(2)? })
        })?;
        rows.collect()
    }
}

/// One minute of averages, ready to store.
#[derive(Debug)]
pub struct Minute { pub time: u64, pub cpu: f64, pub memory: f64, pub apps: HashMap<String, AppUsage> }

/// Collects live snapshots and produces one `Minute` per 60 seconds.
#[derive(Default)]
pub struct Averager {
    started: u64,
    count: u32,
    cpu: f64,
    memory: f64,
    apps: HashMap<String, (String, f64, u64)>,
}

impl Averager {
    pub fn add(&mut self, snapshot: &Snapshot) -> Option<Minute> {
        if self.count == 0 { self.started = snapshot.time; }
        self.count += 1;
        self.cpu += snapshot.cpu as f64;
        self.memory += 100.0 * snapshot.memory_used as f64 / snapshot.memory_total.max(1) as f64;
        for app in &snapshot.apps {
            let entry = self.apps.entry(app.key.clone()).or_insert_with(|| (app.name.clone(), 0.0, 0));
            entry.0.clone_from(&app.name);
            entry.1 += app.cpu as f64;
            entry.2 += app.memory;
        }
        if snapshot.time.saturating_sub(self.started) < 60 { return None; }
        let done = std::mem::take(self);
        let n = done.count as f64;
        Some(Minute {
            time: snapshot.time,
            cpu: done.cpu / n,
            memory: done.memory / n,
            apps: done.apps.into_iter()
                .map(|(key, (name, cpu, memory))| (key, AppUsage { name, cpu: cpu / n, memory: memory / done.count as u64 }))
                .filter(|(_, app)| app.cpu >= MIN_CPU || app.memory >= MIN_MEMORY)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppGroup, Publisher};

    fn snapshot(time: u64, cpu: f32, memory: u64) -> Snapshot {
        let app = |key: &str, cpu, memory| AppGroup {
            key: key.into(), name: key.into(), path: None, publisher: Publisher::Unknown,
            cpu, memory, protected: false, processes: vec![],
        };
        Snapshot { time, cpu, memory_used: 50, memory_total: 100,
            apps: vec![app("busy", cpu, memory), app("idle", 0.0, 1)] }
    }

    #[test]
    fn averages_a_minute_and_skips_idle_apps() {
        let mut averager = Averager::default();
        assert!(averager.add(&snapshot(1000, 10.0, 100)).is_none());
        let minute = averager.add(&snapshot(1060, 30.0, 300)).unwrap();
        assert_eq!((minute.cpu, minute.memory), (20.0, 50.0));
        assert_eq!(minute.apps["busy"], AppUsage { name: "busy".into(), cpu: 20.0, memory: 200 });
        assert!(!minute.apps.contains_key("idle"));
        assert!(averager.add(&snapshot(1062, 1.0, 1)).is_none());
    }

    #[test]
    fn stores_finds_and_expires_samples() {
        let mut history = History::in_memory().unwrap();
        let minute = |time, cpu| Minute { time, cpu, memory: 40.0,
            apps: HashMap::from([("a".into(), AppUsage { name: "A".into(), cpu, memory: 9 })]) };
        history.record(&minute(1000, 10.0)).unwrap();
        history.record(&minute(1060, 20.0)).unwrap();
        assert_eq!(history.totals(0, 10_000).unwrap(), [Point { time: 1060, cpu: 15.0, memory: 40.0 }]);
        assert_eq!(history.apps_at(1059).unwrap()[0].cpu, 10.0);
        assert!(history.apps_at(5).unwrap().is_empty());
        history.record(&minute(1030 + KEEP_SECONDS, 5.0)).unwrap();
        assert_eq!(history.totals(0, 1).unwrap().len(), 2);
    }

    #[test]
    fn marks_can_be_set_and_undone() {
        let mut history = History::in_memory().unwrap();
        let keys = ["a".to_string(), "b".to_string()];
        history.set_known(&keys, true, 1).unwrap();
        history.set_known(&keys[..1], false, 2).unwrap();
        assert_eq!(history.known().unwrap(), HashSet::from(["b".to_string()]));
    }

    #[test]
    fn actions_are_listed_newest_first() {
        let history = History::in_memory().unwrap();
        history.log_action(1, "Old", "ended").unwrap();
        history.log_action(2, "New", "blocked").unwrap();
        assert_eq!(history.actions().unwrap()[0].app, "New");
    }
}
