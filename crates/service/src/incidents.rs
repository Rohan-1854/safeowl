//! Turns separate signals into one story per chain of programs.
//!
//! Each distinct rule adds points once, however often it repeats. One weak
//! signal stays quiet; several together, or one strong signal, do not.

use safeowl_core::{protect, protocol::{Alert, Incident, Level}};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Signals in one chain further apart than this are separate stories.
const GAP_SECONDS: u64 = 60 * 60;
const SERIOUS: u32 = 60;
const CHECK: u32 = 30;

/// Programs that start almost everything. Grouping under them would tie
/// unrelated activity together.
const LAUNCHERS: &[&str] = &[
    "explorer.exe", "runtimebroker.exe", "services.exe", "sihost.exe", "svchost.exe",
    "taskhostw.exe", "userinit.exe", "wininit.exe", "winlogon.exe",
];

#[derive(Clone, Debug)]
pub struct Link { pub parent: Option<String>, pub image: String, pub parent_image: Option<String> }

fn is_launcher(image: &str) -> bool {
    static WINDOWS: std::sync::LazyLock<String> = std::sync::LazyLock::new(protect::windows_dir);
    // Checking the folder stops an impostor from hiding behind the name.
    protect::is_windows_program(image, &WINDOWS) && LAUNCHERS.contains(&image.to_lowercase().rsplit('\\').next().unwrap_or(""))
}

fn points(level: &str) -> u32 {
    match level { "critical" => 100, "high" => 60, "medium" => 30, _ => 10 }
}

/// The oldest related program: as far up as possible without reaching a launcher.
fn root(guid: &str, links: &HashMap<String, Link>) -> (String, Option<String>) {
    let mut at = guid.to_string();
    let mut image = None;
    let mut seen = HashSet::new();
    while seen.len() < 32 && seen.insert(at.clone()) {
        let Some(link) = links.get(&at) else { break };
        image = Some(link.image.clone());
        let Some(parent) = &link.parent else { break };
        let parent_image = links.get(parent).map(|l| l.image.clone()).or_else(|| link.parent_image.clone());
        match parent_image {
            Some(p) if !is_launcher(&p) => { at = parent.clone(); image = Some(p); }
            _ => break,
        }
    }
    (at, image)
}

pub fn build(alerts: Vec<Alert>, links: &HashMap<String, Link>) -> Vec<Incident> {
    let mut chains: BTreeMap<String, (Option<String>, Vec<Alert>)> = BTreeMap::new();
    for alert in alerts {
        let (key, image) = match &alert.guid {
            Some(guid) => root(guid, links),
            None => (format!("alert-{}", alert.id), None),
        };
        chains.entry(key).or_insert_with(|| (image, Vec::new())).1.push(alert);
    }
    let mut incidents = Vec::new();
    for (key, (image, mut alerts)) in chains {
        alerts.sort_by_key(|a| (a.first, a.id));
        let mut story: Vec<Alert> = Vec::new();
        let mut last = 0;
        for alert in alerts {
            if !story.is_empty() && alert.first.saturating_sub(last) > GAP_SECONDS {
                incidents.push(finish(&key, &image, std::mem::take(&mut story)));
                last = 0;
            }
            last = last.max(alert.last);
            story.push(alert);
        }
        incidents.push(finish(&key, &image, story));
    }
    incidents.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.id.cmp(&b.id)));
    incidents
}

fn finish(key: &str, root: &Option<String>, signals: Vec<Alert>) -> Incident {
    let distinct: HashMap<&str, u32> = signals.iter().map(|a| (a.rule.as_str(), points(&a.level))).collect();
    let score = distinct.values().sum::<u32>().min(100);
    Incident {
        id: format!("{key}#{}", signals[0].id),
        first: signals[0].first,
        last: signals.iter().map(|a| a.last).max().unwrap_or(0),
        score,
        level: if score >= SERIOUS { Level::Serious } else if score >= CHECK { Level::Check } else { Level::Minor },
        root: root.clone(),
        signals,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: i64, rule: &str, level: &str, guid: &str, time: u64) -> Alert {
        Alert {
            id, rule: rule.into(), first: time, last: time, count: 1, level: level.into(), title: rule.into(), explain: String::new(),
            technique: String::new(), guid: Some(guid.into()), image: String::new(), detail: None, key: None, pid: None, started: None, ended: false,
        }
    }

    fn links(list: &[(&str, &str, &str)]) -> HashMap<String, Link> {
        list.iter().map(|(guid, parent, image)| (guid.to_string(), Link { parent: Some(parent.to_string()), image: image.to_string(), parent_image: None })).collect()
    }

    #[test]
    fn weak_signals_in_one_chain_add_up() {
        let links = links(&[("desk", "x", r"C:\Windows\explorer.exe"), ("a", "desk", r"C:\t\setup.exe"), ("b", "a", r"C:\Windows\System32\cmd.exe"), ("z", "desk", r"C:\other.exe")]);
        let found = build(vec![alert(1, "r1", "low", "a", 10), alert(2, "r2", "medium", "b", 20), alert(3, "r3", "medium", "b", 30), alert(4, "r1", "low", "z", 40)], &links);
        assert_eq!(found.len(), 2, "programs that only share the desktop are unrelated");
        assert_eq!((found[0].score, found[0].level), (10, Level::Minor));
        assert_eq!((found[1].score, found[1].level, found[1].root.as_deref()), (70, Level::Serious, Some(r"C:\t\setup.exe")));
    }

    #[test]
    fn repeats_do_not_inflate_the_score_and_long_gaps_split() {
        let links = links(&[("a", "gone", r"C:\a.exe")]);
        let found = build(vec![alert(1, "r", "medium", "a", 10), alert(2, "r", "medium", "a", 20), alert(3, "r", "medium", "a", 20 + GAP_SECONDS + 1)], &links);
        assert_eq!(found.iter().map(|i| (i.score, i.signals.len())).collect::<Vec<_>>(), [(30, 1), (30, 2)]);
        assert_ne!(found[0].id, found[1].id);
    }

    #[test]
    fn an_impostor_launcher_does_not_split_the_chain_and_loops_end() {
        let fake = links(&[("a", "b", r"C:\a.exe"), ("b", "gone", r"C:\Users\me\explorer.exe")]);
        assert_eq!(root("a", &fake).0, "b");
        // Any program can write to this folder, although it is inside Windows.
        let fake = links(&[("a", "b", r"C:\a.exe"), ("b", "gone", r"C:\Windows\Temp\svchost.exe")]);
        assert_eq!(root("a", &fake).0, "b");
        let looped = links(&[("a", "b", "x"), ("b", "a", "y")]);
        let _ = root("a", &looped);
        assert_eq!(root("unknown", &looped), ("unknown".to_string(), None));
    }
}
