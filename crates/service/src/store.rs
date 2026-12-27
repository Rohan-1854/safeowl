use crate::{event::Event, incidents::{self, Link}, rules::Rule};
use safeowl_core::protocol::{Alert, Incident, ProcessRecord};
use rusqlite::{params, Connection, OptionalExtension, Result, Row, Transaction};
use std::{collections::{HashMap, HashSet}, path::Path};

const KEEP_SECONDS: u64 = 7 * 24 * 60 * 60;
const KEEP_PROCESSES: u32 = 200_000;
/// Repeats of one finding within this time count up instead of piling up.
const REPEAT_SECONDS: u64 = 60 * 60;
const MAX_TEXT: usize = 4096;

pub struct Store { db: Connection }

impl Store {
    pub fn open(path: &Path) -> Result<Self> { Self::prepare(Connection::open(path)?) }
    pub fn in_memory() -> Result<Self> { Self::prepare(Connection::open_in_memory()?) }

    fn prepare(db: Connection) -> Result<Self> {
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS processes(
               guid TEXT PRIMARY KEY, parent TEXT, parent_image TEXT, parent_pid INTEGER, time INTEGER NOT NULL,
               pid INTEGER NOT NULL, image TEXT NOT NULL, command TEXT, user TEXT NOT NULL, hash TEXT, ended INTEGER);
             CREATE INDEX IF NOT EXISTS processes_time ON processes(time);
             CREATE INDEX IF NOT EXISTS processes_parent ON processes(parent);
             CREATE TABLE IF NOT EXISTS alerts(
               id INTEGER PRIMARY KEY, rule TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
               count INTEGER NOT NULL, level TEXT NOT NULL, title TEXT NOT NULL, explain TEXT NOT NULL,
               technique TEXT NOT NULL, guid TEXT, image TEXT NOT NULL, detail TEXT NOT NULL, user TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule, last);
             CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY CHECK(id=1), record INTEGER NOT NULL);",
        )?;
        Ok(Self { db })
    }

    pub fn last_record(&self) -> Result<u64> {
        let found: Option<i64> = self.db.query_row("SELECT record FROM progress", [], |r| r.get(0)).optional()?;
        Ok(found.unwrap_or(0) as u64)
    }

    /// Saves events, findings and our place in the log together, so a crash
    /// neither skips an event nor counts one twice.
    pub fn record(&mut self, events: &[Event], rules: &[Rule]) -> Result<()> {
        let tx = self.db.transaction()?;
        for event in events {
            match event.id {
                1 => save_process(&tx, event)?,
                5 => { tx.execute("UPDATE processes SET ended=?2 WHERE guid=?1", params![event.get("ProcessGuid"), event.time as i64])?; }
                _ => {}
            }
            for rule in rules.iter().filter(|r| r.matches(event)) { save_alert(&tx, event, rule)?; }
            tx.execute("INSERT INTO progress VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET record=?1", [event.record_id as i64])?;
        }
        tx.commit()
    }

    pub fn prune(&self, now: u64) -> Result<()> {
        let oldest = now.saturating_sub(KEEP_SECONDS) as i64;
        self.db.execute("DELETE FROM processes WHERE time < ?1", [oldest])?;
        self.db.execute("DELETE FROM alerts WHERE last < ?1", [oldest])?;
        // So a program that keeps triggering rules cannot fill the disk.
        for level in ["low", "medium", "high", "critical"] {
            self.db.execute("DELETE FROM alerts WHERE level=?1 AND id NOT IN (SELECT id FROM alerts WHERE level=?1 ORDER BY last DESC, id DESC LIMIT 5000)", [level])?;
        }
        self.db.execute("DELETE FROM processes WHERE time < (SELECT time FROM processes ORDER BY time DESC LIMIT 1 OFFSET ?1)", [KEEP_PROCESSES])?;
        Ok(())
    }

    pub fn alerts(&self, viewer: &str) -> Result<Vec<Alert>> {
        let mut query = self.db.prepare(
            "SELECT a.id, a.first, a.last, a.count, a.level, a.title, a.explain, a.technique, a.guid, a.image,
                    a.detail, a.user, a.rule, p.pid, p.time, p.ended, p.hash
             FROM alerts a LEFT JOIN processes p ON p.guid = a.guid
             -- Separate limits, so a flood of weaker signals cannot push out a serious one.
             WHERE a.id IN (SELECT id FROM alerts WHERE level IN ('high','critical') ORDER BY last DESC, id DESC LIMIT 200)
                OR a.id IN (SELECT id FROM alerts WHERE level = 'medium' ORDER BY last DESC, id DESC LIMIT 200)
                OR a.id IN (SELECT id FROM alerts WHERE level = 'low' ORDER BY last DESC, id DESC LIMIT 200)
             ORDER BY a.last DESC, a.id DESC")?;
        let rows = query.query_map([], |r| {
            let (rule, image): (String, String) = (r.get(12)?, r.get(9)?);
            let detail = private(r.get(10)?, &r.get::<_, String>(11)?, viewer);
            // Including the file's fingerprint means a swapped file warns again.
            let hash = r.get::<_, Option<String>>(16)?.unwrap_or_default();
            // A shortened command could hide a different ending, so it cannot be marked.
            let key = detail.as_ref().filter(|d| d.chars().count() < MAX_TEXT).map(|d| [rule.as_str(), &image.to_lowercase(), &hash, d].join("\n"));
            Ok(Alert {
                id: r.get(0)?, rule, first: r.get::<_, i64>(1)? as u64, last: r.get::<_, i64>(2)? as u64, count: r.get(3)?,
                level: r.get(4)?, title: r.get(5)?, explain: r.get(6)?, technique: r.get(7)?, guid: r.get(8)?, image, detail, key,
                pid: r.get(13)?, started: r.get::<_, Option<i64>>(14)?.map(|t| t as u64), ended: r.get::<_, Option<i64>>(15)?.is_some(),
            })
        })?;
        rows.collect()
    }

    pub fn incidents(&self, viewer: &str) -> Result<Vec<Incident>> {
        let alerts = self.alerts(viewer)?;
        let mut links = HashMap::new();
        let mut query = self.db.prepare("SELECT parent, image, parent_image FROM processes WHERE guid=?1")?;
        for alert in &alerts {
            let mut next = alert.guid.clone();
            while let Some(guid) = next.take().filter(|g| !links.contains_key(g)) {
                let found = query.query_row([&guid], |r| Ok(Link { parent: r.get(0)?, image: r.get(1)?, parent_image: r.get(2)? })).optional()?;
                if let Some(link) = found { next = link.parent.clone(); links.insert(guid, link); }
            }
        }
        Ok(incidents::build(alerts, &links))
    }

    pub fn recent(&self, viewer: &str) -> Result<Vec<ProcessRecord>> {
        let mut query = self.db.prepare(&format!("{SELECT} ORDER BY time DESC, rowid DESC LIMIT 200"))?;
        let rows = query.query_map([], |r| process(r, viewer))?;
        rows.collect()
    }

    /// Who started this process, who started that one, and everything it started.
    pub fn tree(&self, guid: &str, viewer: &str) -> Result<Vec<ProcessRecord>> {
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        let mut next = Some(guid.to_string());
        while let Some(guid) = next.take() {
            if found.len() >= 32 || !seen.insert(guid.clone()) { break; }
            let Some(record) = self.one(&guid, viewer)? else {
                // Started before recording did. Its child still knows its name.
                if let Some(record) = self.named_by_child(&guid)? { found.push(record); }
                break;
            };
            next = record.parent.clone();
            found.push(record);
        }
        let mut children = self.db.prepare(&format!("{SELECT} WHERE parent=?1 ORDER BY time LIMIT 100"))?;
        let mut queue = std::collections::VecDeque::from([guid.to_string()]);
        while let Some(parent) = queue.pop_front() {
            for child in children.query_map([&parent], |r| process(r, viewer))?.collect::<Result<Vec<_>>>()? {
                if found.len() >= 300 { return Ok(found); }
                if seen.insert(child.guid.clone()) {
                    queue.push_back(child.guid.clone());
                    found.push(child);
                }
            }
        }
        Ok(found)
    }

    fn one(&self, guid: &str, viewer: &str) -> Result<Option<ProcessRecord>> {
        self.db.query_row(&format!("{SELECT} WHERE guid=?1"), [guid], |r| process(r, viewer)).optional()
    }

    fn named_by_child(&self, guid: &str) -> Result<Option<ProcessRecord>> {
        self.db.query_row("SELECT parent_image, parent_pid FROM processes WHERE parent=?1 AND parent_image IS NOT NULL LIMIT 1", [guid], |r| {
            Ok(ProcessRecord { guid: guid.into(), parent: None, time: 0, pid: r.get::<_, Option<u32>>(1)?.unwrap_or(0),
                image: r.get(0)?, command: None, user: String::new(), ended: None })
        }).optional()
    }
}

const SELECT: &str = "SELECT guid, parent, time, pid, image, command, user, ended FROM processes";

fn process(r: &Row, viewer: &str) -> Result<ProcessRecord> {
    let user: String = r.get(6)?;
    Ok(ProcessRecord {
        guid: r.get(0)?, parent: r.get(1)?, time: r.get::<_, i64>(2)? as u64, pid: r.get(3)?, image: r.get(4)?,
        command: r.get::<_, Option<String>>(5)?.and_then(|c| private(c, &user, viewer)),
        ended: r.get::<_, Option<i64>>(7)?.map(|t| t as u64), user,
    })
}

/// Commands can contain passwords. Like Windows itself, we let people see that
/// another account's program ran, but not the command behind it.
fn private(text: String, owner: &str, viewer: &str) -> Option<String> {
    (!owner.is_empty() && owner.eq_ignore_ascii_case(viewer)).then_some(text)
}

fn cut(text: &str) -> String { text.chars().take(MAX_TEXT).collect() }

fn save_process(tx: &Transaction, event: &Event) -> Result<()> {
    let (Some(guid), Some(image)) = (event.get("ProcessGuid"), event.get("Image")) else { return Ok(()) };
    let number = |field| event.get(field).and_then(|v| v.parse::<u32>().ok());
    tx.execute("INSERT OR REPLACE INTO processes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,NULL)", params![
        guid, event.get("ParentProcessGuid"), event.get("ParentImage").map(cut), number("ParentProcessId"), event.time as i64,
        number("ProcessId").unwrap_or(0), cut(image), event.get("CommandLine").map(cut), event.get("User").unwrap_or(""),
        event.get("Hashes").and_then(|h| h.strip_prefix("SHA256=")),
    ])?;
    Ok(())
}

fn save_alert(tx: &Transaction, event: &Event, rule: &Rule) -> Result<()> {
    let image = cut(event.actor("Image").unwrap_or("Unknown program"));
    let detail = cut(["CommandLine", "Details", "TargetFilename", "TargetImage", "Destination", "Type"].iter().find_map(|f| event.get(f)).unwrap_or(""));
    let guid = event.actor("ProcessGuid").or_else(|| event.get("SourceProcessGUID"));
    // Point at the newest run, which is the one that may still be open.
    let repeated = tx.execute(
        "UPDATE alerts SET count=count+1, last=MAX(last,?1), guid=COALESCE(?6,guid) WHERE id=(SELECT id FROM alerts
           WHERE rule=?2 AND image=?3 AND detail=?4 AND last>=?5 AND user=?7
             -- A swapped file is news, not a repeat.
             AND COALESCE((SELECT hash FROM processes WHERE guid=alerts.guid),'')=COALESCE((SELECT hash FROM processes WHERE guid=?6),'') ORDER BY last DESC LIMIT 1)",
        params![event.time as i64, rule.id, image, detail, event.time.saturating_sub(REPEAT_SECONDS) as i64, guid, event.actor("User").unwrap_or("")])?;
    if repeated == 0 {
        tx.execute("INSERT INTO alerts VALUES(NULL,?1,?2,?2,1,?3,?4,?5,?6,?7,?8,?9,?10)", params![
            rule.id, event.time as i64, rule.level, rule.title, rule.explain, rule.technique,
            guid, image, detail, event.actor("User").unwrap_or("")])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{event::tests::xml, rules};

    const ME: &str = r"PC\me";

    fn start(record: u64, guid: &str, parent: &str, image: &str, user: &str) -> Event {
        Event::parse(&xml(record, 1, &[("ProcessGuid", guid), ("ProcessId", "42"), ("Image", image), ("CommandLine", "tool --password=x"),
            ("User", user), ("ParentProcessGuid", parent), ("ParentImage", r"C:\old.exe"), ("ParentProcessId", "7")])).unwrap()
    }

    #[test]
    fn builds_the_family_tree_in_both_directions() {
        let mut store = Store::in_memory().unwrap();
        let events = [start(1, "a", "before", r"C:\a.exe", ME), start(2, "b", "a", r"C:\b.exe", ME),
            start(3, "c", "b", r"C:\c.exe", ME), start(4, "other", "a", r"C:\o.exe", ME)];
        store.record(&events, &[]).unwrap();
        let names = |guid| store.tree(guid, ME).unwrap().into_iter().map(|p| p.guid).collect::<Vec<_>>();
        assert_eq!(names("b"), ["b", "a", "before", "c"]);
        assert_eq!(store.tree("b", ME).unwrap()[2].image, r"C:\old.exe");
        assert!(names("missing").is_empty());
        assert_eq!(store.last_record().unwrap(), 4);
    }

    #[test]
    fn a_loop_in_the_data_does_not_hang() {
        let mut store = Store::in_memory().unwrap();
        store.record(&[start(1, "a", "b", "x", ME), start(2, "b", "a", "y", ME)], &[]).unwrap();
        assert_eq!(store.tree("a", ME).unwrap().len(), 2);
    }

    #[test]
    fn commands_of_other_accounts_stay_private() {
        let mut store = Store::in_memory().unwrap();
        store.record(&[start(1, "a", "", "x", ME), start(2, "b", "", "y", r"PC\them")], &[]).unwrap();
        let recent = store.recent(r"pc\ME").unwrap();
        assert_eq!((recent[0].image.as_str(), &recent[0].command), ("y", &None));
        assert!(recent[1].command.is_some());
        assert!(store.recent("").unwrap().iter().all(|p| p.command.is_none()));
    }

    #[test]
    fn stories_carry_what_the_window_needs() {
        let mut store = Store::in_memory().unwrap();
        store.record(&[start(1, "a", "before", r"C:\Users\me\photo.jpg.exe", ME)], &rules::bundled().unwrap()).unwrap();
        let mine = &store.incidents(ME).unwrap()[0];
        assert_eq!((mine.root.as_deref(), mine.signals[0].pid, mine.signals[0].ended), (Some(r"C:\old.exe"), Some(42), false));
        assert!(mine.signals[0].key.as_ref().unwrap().starts_with("double-extension\n"));
        assert_eq!(store.incidents(r"PC\them").unwrap()[0].signals[0].key, None);
    }

    #[test]
    fn a_swapped_file_or_another_account_is_not_a_repeat() {
        let mut store = Store::in_memory().unwrap();
        let rules = rules::bundled().unwrap();
        let run = |record, guid: &str, user: &str, hash: &str| {
            let mut event = start(record, guid, "", r"C:\Users\me\photo.jpg.exe", user);
            event.fields.insert("Hashes".into(), format!("SHA256={hash}"));
            event
        };
        store.record(&[run(1, "a", ME, "AA"), run(2, "b", ME, "AA")], &rules).unwrap();
        assert_eq!(store.alerts(ME).unwrap().len(), 1);
        store.record(&[run(3, "c", ME, "BB")], &rules).unwrap();
        assert_eq!(store.alerts(ME).unwrap().len(), 2);
        store.record(&[run(4, "d", r"PC\them", "BB")], &rules).unwrap();
        assert_eq!(store.alerts(ME).unwrap().len(), 3);
    }

    #[test]
    fn weak_signals_cannot_bury_a_serious_one() {
        let mut store = Store::in_memory().unwrap();
        let mut events = vec![start(1, "bad", "", r"C:\Users\me\photo.jpg.exe", ME)];
        events.extend((2..600).map(|i| start(i, &format!("g{i}"), "", &format!(r"C:\Users\me\Downloads\{i}.exe"), ME)));
        store.record(&events, &rules::bundled().unwrap()).unwrap();
        let alerts = store.alerts(ME).unwrap();
        assert_eq!(alerts.len(), 201);
        assert!(alerts.iter().any(|a| a.rule == "double-extension"));
    }

    #[test]
    fn repeats_are_counted_and_old_data_is_removed() {
        let mut store = Store::in_memory().unwrap();
        let rules = rules::bundled().unwrap();
        let bad = |record| start(record, &format!("g{record}"), "", r"C:\Users\me\photo.jpg.exe", ME);
        store.record(&[bad(1), bad(2)], &rules).unwrap();
        let alerts = store.alerts(ME).unwrap();
        assert_eq!((alerts.len(), alerts[0].count, alerts[0].guid.as_deref()), (1, 2, Some("g2")));
        assert_eq!(store.alerts(r"PC\them").unwrap()[0].detail, None);
        store.prune(alerts[0].last + KEEP_SECONDS + 1).unwrap();
        assert!(store.alerts(ME).unwrap().is_empty() && store.recent(ME).unwrap().is_empty());
    }
}
