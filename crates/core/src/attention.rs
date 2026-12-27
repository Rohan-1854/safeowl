//! Decides what deserves the user's attention, and what they already explained.

use crate::protocol::{Incident, Level};
use std::collections::HashSet;

/// Older news is shown in the window but no longer worth a pop-up.
const FRESH_SECONDS: u64 = 15 * 60;

/// The signals a person has to recognise. Weak ones never need an answer.
pub fn keys(incident: &Incident) -> Vec<String> {
    incident.signals.iter().filter(|s| s.level != "low").filter_map(|s| s.key.clone()).collect()
}

/// True when every signal that matters was marked "This was me" before. One new
/// program or command in the same story is enough to bring it back.
pub fn is_mine(incident: &Incident, known: &HashSet<String>) -> bool {
    let mut important = incident.signals.iter().filter(|s| s.level != "low").peekable();
    important.peek().is_some() && important.all(|s| s.key.as_ref().is_some_and(|k| known.contains(k)))
}

/// Stories worth a pop-up, each with the IDs to remember once it was shown.
/// Every strong signal is news of its own, so a new threat joining a story the
/// user was already told about is not missed. A story made only of weaker
/// signals is announced once.
pub fn to_notify<'a>(incidents: &'a [Incident], known: &HashSet<String>, notified: &HashSet<String>, now: u64) -> Vec<(&'a Incident, Vec<String>)> {
    let fresh = |time: u64| now.saturating_sub(time) < FRESH_SECONDS;
    incidents.iter().filter(|i| i.level == Level::Serious && !is_mine(i, known)).filter_map(|incident| {
        let mut strong = incident.signals.iter().filter(|s| matches!(s.level.as_str(), "high" | "critical")).peekable();
        let news: Vec<String> = if strong.peek().is_none() {
            fresh(incident.last).then(|| incident.id.clone()).into_iter().collect()
        } else {
            strong.filter(|s| fresh(s.last) && !s.key.as_ref().is_some_and(|k| known.contains(k))).map(|s| format!("signal-{}", s.id)).collect()
        };
        let news: Vec<String> = news.into_iter().filter(|id| !notified.contains(id)).collect();
        (!news.is_empty()).then_some((incident, news))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Alert;

    fn signal(level: &str, key: Option<&str>) -> Alert {
        Alert {
            id: 1, rule: "r".into(), first: 1000, last: 1000, count: 1, level: level.into(), title: String::new(), explain: String::new(),
            technique: String::new(), guid: None, image: String::new(), detail: None, key: key.map(Into::into), pid: None, started: None, ended: false,
        }
    }
    fn incident(level: Level, signals: Vec<Alert>) -> Incident {
        Incident { id: "i".into(), first: 1000, last: 1000, score: 60, level, root: None, signals }
    }
    #[test]
    fn a_new_threat_in_a_known_story_is_announced_but_old_news_is_not() {
        let (old, mut new) = (signal("high", Some("a")), signal("high", Some("b")));
        new.id = 2;
        let mut story = incident(Level::Serious, vec![old.clone(), new]);
        let found = |story: &Incident, now| to_notify(std::slice::from_ref(story), &set(&[]), &set(&["signal-1"]), now).into_iter().flat_map(|(_, ids)| ids).collect::<Vec<_>>();
        assert_eq!(found(&story, 1010), ["signal-2"]);
        // A weak signal must not make an old strong one look new.
        let mut weak = signal("low", None);
        weak.last = 9000;
        story.signals = vec![old, weak];
        story.last = 9000;
        assert!(to_notify(&[story], &set(&[]), &set(&[]), 9001).is_empty());
    }
    fn set(list: &[&str]) -> HashSet<String> { list.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn marking_covers_the_same_signals_but_not_new_ones() {
        let known = set(&["a"]);
        assert!(is_mine(&incident(Level::Serious, vec![signal("high", Some("a")), signal("low", Some("x"))]), &known));
        assert!(!is_mine(&incident(Level::Serious, vec![signal("high", Some("a")), signal("medium", Some("b"))]), &known));
        assert!(!is_mine(&incident(Level::Serious, vec![signal("high", None)]), &known), "other accounts' activity cannot be claimed");
        assert!(!is_mine(&incident(Level::Minor, vec![signal("low", Some("a"))]), &known));
    }

    #[test]
    fn interrupts_once_and_only_for_fresh_serious_news() {
        let serious = [incident(Level::Serious, vec![signal("high", Some("a"))])];
        let count = |list: &[Incident], known: &[&str], notified: &[&str], now| to_notify(list, &set(known), &set(notified), now).len();
        assert_eq!(count(&serious, &[], &[], 1010), 1);
        assert_eq!(count(&serious, &["a"], &[], 1010), 0);
        assert_eq!(count(&serious, &[], &["signal-1"], 1010), 0);
        assert_eq!(count(&serious, &[], &[], 1000 + FRESH_SECONDS), 0);
        let weaker = [incident(Level::Serious, vec![signal("medium", Some("a")), signal("medium", Some("b"))])];
        assert_eq!((count(&weaker, &[], &[], 1010), count(&weaker, &[], &["i"], 1010)), (1, 0));
        assert_eq!(count(&[incident(Level::Check, vec![signal("medium", Some("a"))])], &[], &[], 1010), 0);
    }
}
