//! EV-07: the System part of an event (provider, event id, channel, time,
//! record number, computer, user), read from the decoded event tree. Names
//! and types follow Microsoft's event schema, "SystemPropertiesType Complex
//! Type" (learn.microsoft.com/windows/win32/wes/
//! eventschema-systempropertiestype-complextype): EventID and Qualifiers are
//! unsigned 16-bit; a legacy provider puts the high 16 bits of its 32-bit
//! event number in Qualifiers. An event number means something only
//! together with its provider, so every count here is keyed by both.
use super::binxml::Element;
use serde::Serialize;

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct SystemFields {
    pub provider: Option<String>,
    pub provider_guid: Option<String>,
    /// Name of a legacy event source (Event Logging API).
    pub event_source: Option<String>,
    pub event_id: Option<u16>,
    /// EventID text as stored when it is not an unsigned 16-bit number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id_text: Option<String>,
    pub qualifiers: Option<u16>,
    pub version: Option<String>,
    pub level: Option<String>,
    pub task: Option<String>,
    pub opcode: Option<String>,
    pub keywords: Option<String>,
    /// TimeCreated/SystemTime as rendered (UTC).
    pub time_created: Option<String>,
    pub record_id: Option<u64>,
    pub activity_id: Option<String>,
    pub related_activity_id: Option<String>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub channel: Option<String>,
    pub computer: Option<String>,
    pub user_sid: Option<String>,
}

fn some(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

impl SystemFields {
    /// Fields of the System element of an Event root; None when the root
    /// is not an Event or has no System element.
    pub fn read(root: &Element) -> Option<(SystemFields, Vec<&'static str>)> {
        if root.name != "Event" {
            return None;
        }
        let s = root.child("System")?;
        let mut notes = Vec::new();
        let text = |n: &str| s.child(n).and_then(|e| some(e.text().trim()));
        let attr = |n: &str, a: &str| s.child(n).and_then(|e| e.attribute(a)).and_then(some);
        let mut f = SystemFields {
            provider: attr("Provider", "Name"),
            provider_guid: attr("Provider", "Guid"),
            event_source: attr("Provider", "EventSourceName"),
            version: text("Version"),
            level: text("Level"),
            task: text("Task"),
            opcode: text("Opcode"),
            keywords: text("Keywords"),
            time_created: attr("TimeCreated", "SystemTime"),
            activity_id: attr("Correlation", "ActivityID"),
            related_activity_id: attr("Correlation", "RelatedActivityID"),
            channel: text("Channel"),
            computer: text("Computer"),
            user_sid: attr("Security", "UserID"),
            ..SystemFields::default()
        };
        if f.provider.is_none() && f.provider_guid.is_none() && f.event_source.is_none() {
            notes.push("event_no_provider");
        }
        match text("EventID") {
            None => notes.push("event_no_id"),
            Some(t) => match t.parse::<u16>() {
                Ok(v) => f.event_id = Some(v),
                Err(_) => {
                    notes.push("event_id_invalid");
                    f.event_id_text = Some(t);
                }
            },
        }
        if let Some(q) = attr("EventID", "Qualifiers") {
            match q.parse::<u16>() {
                Ok(v) => f.qualifiers = Some(v),
                Err(_) => notes.push("event_qualifiers_invalid"),
            }
        }
        if let Some(t) = text("EventRecordID") {
            match t.parse::<u64>() {
                Ok(v) => f.record_id = Some(v),
                Err(_) => notes.push("event_record_id_invalid"),
            }
        }
        let num = |a: &str, notes: &mut Vec<&'static str>| {
            attr("Execution", a).and_then(|v| match v.parse::<u32>() {
                Ok(n) => Some(n),
                Err(_) => {
                    notes.push("event_execution_invalid");
                    None
                }
            })
        };
        f.process_id = num("ProcessID", &mut notes);
        f.thread_id = num("ThreadID", &mut notes);
        if f.time_created.is_none() {
            notes.push("event_no_time");
        }
        if f.channel.is_none() {
            notes.push("event_no_channel");
        }
        Some((f, notes))
    }

    /// Provider as shown: name, else legacy source, else GUID.
    pub fn provider_label(&self) -> String {
        self.provider
            .clone()
            .or_else(|| self.event_source.clone())
            .or_else(|| self.provider_guid.clone())
            .unwrap_or_else(|| "(no provider)".into())
    }

    /// The 32-bit number of a legacy event (Qualifiers in the high half).
    pub fn full_id(&self) -> Option<u32> {
        self.event_id
            .map(|id| (u32::from(self.qualifiers.unwrap_or(0)) << 16) | u32::from(id))
    }
}

#[cfg(test)]
mod tests {
    use super::super::binxml::Node;
    use super::*;

    fn el(name: &str, attrs: &[(&str, &str)], text: &str) -> Node {
        Node::Element(Element {
            name: name.into(),
            attributes: attrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            children: if text.is_empty() {
                vec![]
            } else {
                vec![Node::Text(text.into())]
            },
        })
    }

    fn event(system: Vec<Node>) -> Element {
        Element {
            name: "Event".into(),
            attributes: vec![],
            children: vec![Node::Element(Element {
                name: "System".into(),
                attributes: vec![],
                children: system,
            })],
        }
    }

    #[test]
    fn legacy_and_manifest_providers() {
        let e = event(vec![
            el(
                "Provider",
                &[
                    ("Name", "Service Control Manager"),
                    ("Guid", "{555908D1-A6D7-4695-8E1E-26931D2012F4}"),
                    ("EventSourceName", "Service Control Manager"),
                ],
                "",
            ),
            el("EventID", &[("Qualifiers", "16384")], "7036"),
            el("Version", &[], "0"),
            el(
                "TimeCreated",
                &[("SystemTime", "2026-12-18T10:00:00.1234567Z")],
                "",
            ),
            el("EventRecordID", &[], "42"),
            el("Execution", &[("ProcessID", "700"), ("ThreadID", "12")], ""),
            el("Channel", &[], "System"),
            el("Computer", &[], "LAB-01"),
            el("Security", &[], ""),
        ]);
        let (f, notes) = SystemFields::read(&e).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!((f.event_id, f.qualifiers), (Some(7036), Some(16384)));
        assert_eq!(f.full_id(), Some(0x4000_1B7C));
        assert_eq!(f.record_id, Some(42));
        assert_eq!((f.process_id, f.thread_id), (Some(700), Some(12)));
        assert_eq!(f.user_sid, None);
        assert_eq!(f.provider_label(), "Service Control Manager");

        let e = event(vec![
            el("Provider", &[("EventSourceName", "Stara")], ""),
            el("EventID", &[("Qualifiers", "x")], "70000"),
            el("Execution", &[("ProcessID", "-1"), ("ThreadID", "1")], ""),
        ]);
        let (f, notes) = SystemFields::read(&e).unwrap();
        assert_eq!(
            notes,
            [
                "event_id_invalid",
                "event_qualifiers_invalid",
                "event_execution_invalid",
                "event_no_time",
                "event_no_channel"
            ]
        );
        assert_eq!(f.event_id_text.as_deref(), Some("70000"));
        assert_eq!(f.provider_label(), "Stara");
        assert_eq!(f.full_id(), None);

        let (_, notes) = SystemFields::read(&event(vec![])).unwrap();
        assert_eq!(notes[..2], ["event_no_provider", "event_no_id"]);
        let mut other = event(vec![]);
        other.name = "Inne".into();
        assert!(SystemFields::read(&other).is_none());
    }
}
