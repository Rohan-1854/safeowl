use std::collections::HashMap;

/// One Sysmon record. Field values come from other programs, so they are
/// untrusted text and are only ever compared, stored and displayed.
#[derive(Clone, Debug)]
pub struct Event {
    pub record_id: u64,
    pub id: u32,
    pub time: u64,
    pub fields: HashMap<String, String>,
}

impl Event {
    pub fn parse(xml: &str) -> Option<Self> {
        let xml = clean(xml);
        let document = roxmltree::Document::parse(&xml).ok()?;
        let find = |name: &str| document.descendants().find(|n| n.has_tag_name((n.tag_name().namespace().unwrap_or(""), name)));
        let fields = document.descendants()
            .filter(|n| n.tag_name().name() == "Data")
            .filter_map(|n| Some((n.attribute("Name")?.to_string(), n.text().unwrap_or("").to_string())))
            // Sysmon writes "-" when it has no value.
            .filter(|(_, value)| !value.is_empty() && value != "-")
            .collect();
        Some(Self {
            record_id: find("EventRecordID")?.text()?.parse().ok()?,
            id: find("EventID")?.text()?.parse().ok()?,
            time: unix_time(find("TimeCreated")?.attribute("SystemTime")?)?,
            fields,
        })
    }

    pub fn get(&self, field: &str) -> Option<&str> { self.fields.get(field).map(String::as_str) }

    /// Events between two processes name the acting one "Source".
    pub fn actor(&self, field: &str) -> Option<&str> {
        self.get(field).or_else(|| self.fields.get(&format!("Source{field}")).map(String::as_str))
    }
}

/// Replaces characters that XML forbids. Programs choose their own names and
/// commands, so without this one odd character would hide an event from every rule.
fn clean(xml: &str) -> String {
    let allowed = |c: char| matches!(c, '\t' | '\n' | '\r' | ' '..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..);
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(at) = rest.find("&#") {
        out.extend(rest[..at].chars().map(|c| if allowed(c) { c } else { '\u{FFFD}' }));
        let body = &rest[at + 2..];
        // Valid references are a few digits long, so look no further than that.
        let end = body.bytes().take(12).position(|b| b == b';');
        let code = end.map(|end| &body[..end]).and_then(|t| match t.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => t.parse().ok(),
        });
        match (end, code.and_then(char::from_u32).filter(|c| allowed(*c))) {
            (Some(end), Some(_)) => out.push_str(&rest[at..at + 2 + end + 1]),
            _ => out.push('\u{FFFD}'),
        }
        rest = end.map_or(body, |end| &body[end + 1..]);
    }
    out.extend(rest.chars().map(|c| if allowed(c) { c } else { '\u{FFFD}' }));
    out
}

/// Reads `2026-12-27T06:28:32.1234567Z` as seconds since the Unix epoch.
fn unix_time(text: &str) -> Option<u64> {
    let part = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    // Days since 1970, counting years from March so leap days fall last.
    let shifted = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = 365 * shifted + shifted / 4 - shifted / 100 + shifted / 400 + day_of_year - 719_468;
    u64::try_from(days * 86_400 + part(11, 13)? * 3600 + part(14, 16)? * 60 + part(17, 19)?).ok()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn xml(record: u64, id: u32, fields: &[(&str, &str)]) -> String {
        let data: String = fields.iter().map(|(k, v)| format!("<Data Name='{k}'>{}</Data>", v.replace('&', "&amp;").replace('<', "&lt;"))).collect();
        format!("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{id}</EventID>\
            <TimeCreated SystemTime='2026-12-27T06:28:32.1234567Z'/><EventRecordID>{record}</EventRecordID></System>\
            <EventData>{data}</EventData></Event>")
    }

    #[test]
    fn reads_a_record() {
        let event = Event::parse(&xml(7, 10, &[("SourceImage", r"C:\a & b.exe"), ("RuleName", "-")])).unwrap();
        assert_eq!((event.record_id, event.id, event.time), (7, 10, 1_798_352_912));
        assert_eq!(event.actor("Image"), Some(r"C:\a & b.exe"));
        assert_eq!(event.get("RuleName"), None);
        assert!(Event::parse("<broken").is_none());
    }

    #[test]
    fn converts_dates() {
        assert_eq!(unix_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_time("2024-02-29T12:00:00.5Z"), Some(1_709_208_000));
        assert_eq!(unix_time("nonsense"), None);
    }

    #[test]
    fn control_characters_cannot_hide_an_event() {
        for odd in ["\u{1}", "&#1;", "&#x1F;", "\u{FFFE}", "&#xD800;"] {
            let text = xml(7, 1, &[("Image", "IMAGE")]).replace("IMAGE", &format!(r"C:\\a{odd}.exe"));
            let event = Event::parse(&text).unwrap_or_else(|| panic!("{odd:?} hid the event"));
            assert!(event.get("Image").unwrap().ends_with(".exe"));
        }
    }
}
