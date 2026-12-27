//! A strict subset of the Sigma rule format.
//!
//! Supported: contains, startswith, endswith and all; lists; and conditions
//! built from and, or, not, brackets and "1 of" / "all of". Anything else is a
//! load error, because a rule that silently never fires is worse than none.

use crate::event::Event;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use yaml_rust2::{Yaml, YamlLoader};

const BUNDLED: &str = include_str!("../../../rules/rules.yml");

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: String,
    pub explain: String,
    pub technique: String,
    event_id: u32,
    selections: BTreeMap<String, Selection>,
    condition: Condition,
}

/// Any of the inner groups may match; all tests inside one group must.
type Selection = Vec<Vec<Test>>;

#[derive(Debug)]
struct Test { field: String, how: How, all: bool, values: Vec<String> }

#[derive(Clone, Copy, Debug)]
enum How { Equals, Contains, StartsWith, EndsWith }

#[derive(Debug, PartialEq)]
enum Condition {
    Name(String),
    Not(Box<Condition>),
    And(Vec<Condition>),
    Or(Vec<Condition>),
}

#[derive(Deserialize)]
struct Source { title: String, id: String, level: String, explain: String, tags: Vec<String>, logsource: LogSource, detection: Map<String, Value> }
#[derive(Deserialize)]
struct LogSource { category: String }

pub fn bundled() -> Result<Vec<Rule>, String> { parse(BUNDLED) }

pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    documents(text)?.into_iter()
        .map(|document| serde_json::from_value(document).map_err(|e| e.to_string()).and_then(build))
        .collect()
}

fn documents(text: &str) -> Result<Vec<Value>, String> {
    YamlLoader::load_from_str(text).map_err(|e| e.to_string())?.iter().map(plain).collect()
}

/// Rules need only text, whole numbers, lists and named values.
fn plain(yaml: &Yaml) -> Result<Value, String> {
    Ok(match yaml {
        Yaml::String(text) => Value::String(text.clone()),
        Yaml::Integer(number) => Value::from(*number),
        Yaml::Boolean(flag) => Value::Bool(*flag),
        Yaml::Null => Value::Null,
        Yaml::Array(list) => Value::Array(list.iter().map(plain).collect::<Result<_, _>>()?),
        Yaml::Hash(map) => Value::Object(map.iter()
            .map(|(key, value)| Ok((key.as_str().ok_or("names must be text")?.to_string(), plain(value)?)))
            .collect::<Result<_, String>>()?),
        Yaml::Real(_) | Yaml::Alias(_) | Yaml::BadValue => return Err("unsupported YAML value".into()),
    })
}

fn build(source: Source) -> Result<Rule, String> {
    let fail = |message: String| format!("rule {}: {message}", source.id);
    let event_id = match source.logsource.category.as_str() {
        "process_creation" => 1,
        "create_remote_thread" => 8,
        "process_access" => 10,
        "file_event" => 11,
        "registry_set" => 13,
        // The part of a WMI subscription that says what to run.
        "wmi_event" => 20,
        "process_tampering" => 25,
        other => return Err(fail(format!("unsupported category {other}"))),
    };
    if !["low", "medium", "high", "critical"].contains(&source.level.as_str()) {
        return Err(fail(format!("unknown level {}", source.level)));
    }
    let mut selections = BTreeMap::new();
    let mut condition = None;
    for (key, value) in &source.detection {
        if key == "condition" {
            condition = value.as_str();
        } else {
            selections.insert(key.to_string(), selection(value).map_err(fail)?);
        }
    }
    let condition = condition.ok_or_else(|| fail("no condition".into()))?;
    let names: Vec<&str> = selections.keys().map(String::as_str).collect();
    let condition = Parser::parse(condition, &names).map_err(fail)?;
    let technique = source.tags.iter().find_map(|t| t.strip_prefix("attack.")).unwrap_or("").to_uppercase();
    Ok(Rule { id: source.id, title: source.title, level: source.level, explain: source.explain, technique, event_id, selections, condition })
}

fn selection(value: &Value) -> Result<Selection, String> {
    match value {
        Value::Object(map) => Ok(vec![tests(map)?]),
        Value::Array(list) if !list.is_empty() => list.iter()
            .map(|v| v.as_object().ok_or("keyword lists are not supported".to_string()).and_then(tests))
            .collect(),
        _ => Err("a selection must contain fields".into()),
    }
}

fn tests(map: &Map<String, Value>) -> Result<Vec<Test>, String> {
    if map.is_empty() { return Err("empty selection".into()); }
    map.iter().map(|(key, value)| {
        let mut parts = key.split('|');
        let field = parts.next().unwrap_or_default().to_string();
        let (mut how, mut all) = (How::Equals, false);
        for modifier in parts {
            match modifier {
                "contains" => how = How::Contains,
                "startswith" => how = How::StartsWith,
                "endswith" => how = How::EndsWith,
                "all" => all = true,
                other => return Err(format!("unsupported modifier {other}")),
            }
        }
        let list = match value { Value::Array(list) => list.as_slice(), single => std::slice::from_ref(single) };
        let values = list.iter().map(|v| match v {
            Value::String(s) if s.contains('*') => Err(format!("wildcards are not supported: {s}")),
            Value::String(s) if !s.is_empty() => Ok(s.to_lowercase()),
            Value::Number(n) => Ok(n.to_string()),
            _ => Err(format!("unsupported value for {field}")),
        }).collect::<Result<Vec<_>, _>>()?;
        if values.is_empty() { return Err(format!("no values for {field}")); }
        Ok(Test { field, how, all, values })
    }).collect()
}

impl Rule {
    pub fn matches(&self, event: &Event) -> bool {
        event.id == self.event_id && self.holds(&self.condition, event)
    }

    fn holds(&self, condition: &Condition, event: &Event) -> bool {
        match condition {
            Condition::Name(name) => self.selections[name].iter().any(|group| group.iter().all(|t| t.matches(event))),
            Condition::Not(inner) => !self.holds(inner, event),
            Condition::And(list) => list.iter().all(|c| self.holds(c, event)),
            Condition::Or(list) => list.iter().any(|c| self.holds(c, event)),
        }
    }
}

impl Test {
    fn matches(&self, event: &Event) -> bool {
        let Some(actual) = event.get(&self.field) else { return false };
        let actual = actual.to_lowercase();
        let test = |wanted: &String| match self.how {
            How::Equals => actual == *wanted,
            How::Contains => actual.contains(wanted),
            How::StartsWith => actual.starts_with(wanted),
            How::EndsWith => actual.ends_with(wanted),
        };
        if self.all { self.values.iter().all(test) } else { self.values.iter().any(test) }
    }
}

struct Parser<'a> { tokens: Vec<String>, at: usize, names: &'a [&'a str] }

impl<'a> Parser<'a> {
    fn parse(text: &str, names: &'a [&'a str]) -> Result<Condition, String> {
        let spaced = text.replace('(', " ( ").replace(')', " ) ");
        let mut parser = Parser { tokens: spaced.split_whitespace().map(Into::into).collect(), at: 0, names };
        let condition = parser.or()?;
        match parser.next() { None => Ok(condition), Some(extra) => Err(format!("unexpected {extra} in condition")) }
    }

    fn next(&mut self) -> Option<String> { self.at += 1; self.tokens.get(self.at - 1).cloned() }

    fn accept(&mut self, word: &str) -> bool {
        let found = self.tokens.get(self.at).is_some_and(|t| t.eq_ignore_ascii_case(word));
        if found { self.at += 1; }
        found
    }

    fn or(&mut self) -> Result<Condition, String> {
        let mut list = vec![self.and()?];
        while self.accept("or") { list.push(self.and()?); }
        Ok(if list.len() == 1 { list.remove(0) } else { Condition::Or(list) })
    }

    fn and(&mut self) -> Result<Condition, String> {
        let mut list = vec![self.not()?];
        while self.accept("and") { list.push(self.not()?); }
        Ok(if list.len() == 1 { list.remove(0) } else { Condition::And(list) })
    }

    fn not(&mut self) -> Result<Condition, String> {
        if self.accept("not") { return Ok(Condition::Not(Box::new(self.not()?))); }
        if self.accept("(") {
            let inner = self.or()?;
            return if self.accept(")") { Ok(inner) } else { Err("missing ) in condition".into()) };
        }
        let word = self.next().ok_or("condition ends too early")?;
        if (word == "1" || word.eq_ignore_ascii_case("all")) && self.accept("of") {
            let target = self.next().ok_or("condition ends too early")?;
            let list: Vec<_> = self.names.iter()
                .filter(|n| target == "them" || target.strip_suffix('*').map_or(**n == target, |p| n.starts_with(p)))
                .map(|n| Condition::Name(n.to_string())).collect();
            if list.is_empty() { return Err(format!("nothing is named {target}")); }
            return Ok(if word == "1" { Condition::Or(list) } else { Condition::And(list) });
        }
        if self.names.contains(&word.as_str()) { Ok(Condition::Name(word)) } else { Err(format!("nothing is named {word}")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};

    #[derive(Deserialize)]
    struct Sample { hit: HashMap<String, String>, miss: HashMap<String, String> }

    #[test]
    fn every_rule_catches_its_attack_and_ignores_normal_use() {
        let rules = bundled().unwrap();
        let samples: HashMap<String, Sample> = serde_json::from_value(documents(include_str!("../../../rules/samples.yml")).unwrap().remove(0)).unwrap();
        let ids: BTreeSet<_> = rules.iter().map(|r| r.id.clone()).collect();
        assert_eq!(ids.len(), rules.len(), "rule ids must be unique");
        assert_eq!(ids, samples.keys().cloned().collect(), "each rule needs samples");
        for rule in &rules {
            let sample = &samples[&rule.id];
            let fired = |fields: &HashMap<String, String>| -> Vec<&str> {
                let event = Event { record_id: 1, id: rule.event_id, time: 0, fields: fields.clone() };
                rules.iter().filter(|r| r.matches(&event)).map(|r| r.id.as_str()).collect()
            };
            assert_eq!(fired(&sample.hit), [rule.id.as_str()], "hit sample of {}", rule.id);
            assert!(fired(&sample.miss).is_empty(), "miss sample of {} fired {:?}", rule.id, fired(&sample.miss));
            assert!(rule.technique.starts_with('T'), "{} has no ATT&CK technique", rule.id);
        }
    }

    /// Found in lab tests: each of these was missed, or was a false alarm.
    #[test]
    fn lessons_from_the_lab() {
        let rules = bundled().unwrap();
        let fired = |id: u32, fields: &[(&str, &str)]| -> Vec<&str> {
            let fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let event = Event { record_id: 1, id, time: 0, fields };
            rules.iter().filter(|r| r.matches(&event)).map(|r| r.id.as_str()).collect()
        };
        assert!(fired(25, &[("Image", r"C:\Windows\System32\SecurityHealthHost.exe"), ("Type", "Image is locked for access")]).is_empty());
        assert_eq!(fired(25, &[("Image", r"C:\Windows\System32\svchost.exe"), ("Type", "Image is replaced")]), ["process-tampering"]);
        assert_eq!(fired(1, &[("Image", r"C:\Windows\Temp\lsass.exe"), ("CommandLine", "lsass.exe")]), ["fake-system-name"]);
        assert!(fired(1, &[("Image", r"C:\Windows\System32\net1.exe"), ("CommandLine", "net1 user helper /del")]).is_empty());
    }

    #[test]
    fn conditions_follow_precedence() {
        let names = ["a", "b", "c1", "c2"];
        let n = |s: &str| Condition::Name(s.into());
        let parse = |s| Parser::parse(s, &names);
        assert_eq!(parse("a or b and not c1").unwrap(),
            Condition::Or(vec![n("a"), Condition::And(vec![n("b"), Condition::Not(Box::new(n("c1")))])]));
        assert_eq!(parse("(a or b) and all of c*").unwrap(),
            Condition::And(vec![Condition::Or(vec![n("a"), n("b")]), Condition::And(vec![n("c1"), n("c2")])]));
        for bad in ["", "a b", "(a", "a and", "missing", "1 of x*"] { assert!(parse(bad).is_err(), "{bad}"); }
    }

    #[test]
    fn unsupported_sigma_features_are_refused() {
        let rule = |detection: &str| parse(&format!(
            "title: t\nid: t\nlevel: low\nexplain: e\ntags: []\nlogsource: {{category: process_creation}}\ndetection:\n  s: {detection}\n  condition: s"));
        assert!(rule("{Image|endswith: 'a'}").is_ok());
        for bad in ["{Image|re: 'a'}", "{Image: 'a*'}", "{Image: []}", "{}", "[word]", "{Image: null}"] {
            assert!(rule(bad).is_err(), "{bad}");
        }
    }
}
