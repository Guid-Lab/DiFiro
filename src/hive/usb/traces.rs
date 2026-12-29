//! USB-05. Independent name comparisons against the same MountedDevices snapshot.
//! Do not turn a drive letter, volume serial or a time coincidence into a link.
pub(super) mod timeline;
use super::{
    Manifest,
    volumes::{VOLUME_PREFIX, validate_guid},
};
use crate::{
    evtx::{
        self,
        binxml::{self, Element, Node},
        system::SystemFields,
    },
    lnk,
};
use serde::Serialize;
use std::{collections::HashMap, fmt::Write, path::Path};

const LIMIT: usize = 4096;
type Names = HashMap<String, u32>;

#[derive(Debug, Serialize)]
pub struct Traces {
    basis: &'static str,
    evtx: Source,
    lnk: Source,
    events: Vec<Event>,
    targets: Vec<Target>,
}
#[derive(Debug, Serialize, Default)]
struct Source {
    path: String,
    sha256: Option<String>,
    bytes: Option<u64>,
    inspected: usize,
    issue: Option<&'static str>,
}
#[derive(Debug, Serialize)]
struct Volume {
    guid: String,
    system_value_offset: u32,
}
#[derive(Debug, Serialize)]
struct Event {
    volume: Volume,
    record_offset: u64,
    record_id: u64,
    provider: String,
    channel: String,
    event_id: u16,
    utc: String,
    data_index: usize,
}
#[derive(Debug, Serialize)]
struct Target {
    volume: Volume,
    variant_index: usize,
    source: &'static str,
    origin: String,
}

fn volume(path: &str, names: &Names) -> Option<Volume> {
    const PREFIX: &str = r"\\?\Volume";
    if !path.get(..PREFIX.len())?.eq_ignore_ascii_case(PREFIX) || path.chars().any(char::is_control)
    {
        return None;
    }
    let (guid, _) = path[PREFIX.len()..].split_once('\\')?;
    validate_guid(guid).ok()?;
    let guid = guid.to_ascii_lowercase();
    let system_value_offset = *names.get(&guid)?;
    Some(Volume {
        guid,
        system_value_offset,
    })
}

fn children<'a>(root: &'a Element, name: &'a str) -> impl Iterator<Item = &'a Element> {
    root.children.iter().filter_map(move |n| match n {
        Node::Element(e) if e.name == name => Some(e),
        _ => None,
    })
}

type Check = Result<(), &'static str>;
fn event(root: &Element, offset: u64, names: &Names, rows: &mut Vec<Event>) -> Check {
    let (sys, notes) = SystemFields::read(root).ok_or("missing_system")?;
    if !notes.is_empty()
        || children(root, "System").count() != 1
        || children(root, "EventData").count() > 1
    {
        return Err("unreliable_event");
    }
    let Some(data) = root.child("EventData") else {
        return Ok(());
    };
    for (data_index, field) in children(data, "Data").enumerate() {
        let [Node::Text(value)] = field.children.as_slice() else {
            continue;
        };
        let Some(volume) = volume(value, names) else {
            continue;
        };
        let provider = sys.provider_label();
        let channel = sys.channel.as_deref().ok_or("missing_channel")?;
        let utc = sys.time_created.as_deref().ok_or("missing_time")?;
        if rows.len() >= LIMIT || provider.len() > 512 || channel.len() > 512 || utc.len() > 64 {
            return Err("event_limit");
        }
        rows.push(Event {
            volume,
            record_offset: offset,
            record_id: sys.record_id.ok_or("missing_record_id")?,
            provider,
            channel: channel.into(),
            event_id: sys.event_id.ok_or("missing_event_id")?,
            utc: utc.into(),
            data_index,
        });
    }
    Ok(())
}

impl Source {
    fn new(path: &str) -> Self {
        Self {
            path: path.into(),
            ..Self::default()
        }
    }
    fn events(&mut self, names: &Names, rows: &mut Vec<Event>) -> Check {
        if self.path == "-" {
            return Err("not_supplied");
        }
        let mut status = Ok(());
        let scan = evtx::scan_with(
            Path::new(&self.path),
            evtx::Keep::None,
            &mut |buf, chunk, records| {
                for r in records {
                    if status.is_err() {
                        break;
                    }
                    self.inspected += 1;
                    let decoded = evtx::report::decode_record(buf, chunk, r);
                    if !r.flags.is_empty() || decoded.error.is_some() || !decoded.notes.is_empty() {
                        status = Err("invalid_record");
                        break;
                    }
                    status = decoded
                        .nodes
                        .as_deref()
                        .and_then(binxml::root_element)
                        .ok_or("missing_root")
                        .and_then(|root| event(root, r.offset, names, rows));
                }
            },
        )
        .map_err(|_| "evtx_read_error")?;
        self.sha256 = Some(scan.sha256.clone());
        self.bytes = Some(scan.size);
        if scan.chunk_state() != "ok" || scan.record_state() != "ok" {
            return Err("invalid_evtx");
        }
        status?;
        if self.inspected == 0 {
            return Err("empty_evtx");
        }
        Ok(())
    }
    fn targets(&mut self, names: &Names, rows: &mut Vec<Target>) -> Check {
        if self.path == "-" {
            return Err("not_supplied");
        }
        let file = lnk::load(Path::new(&self.path)).map_err(|_| "lnk_read_error")?;
        self.sha256 = Some(file.sha256.clone());
        self.bytes = Some(file.bytes.len() as u64);
        let info = lnk::header::parse(
            &file.bytes,
            self.path.clone(),
            file.sha256,
            lnk::header::LinkFile::unknown(),
        )
        .map_err(|_| "invalid_lnk")?;
        self.compare(&info, names, rows)
    }
    fn compare(
        &mut self,
        info: &lnk::header::Info,
        names: &Names,
        rows: &mut Vec<Target>,
    ) -> Check {
        if info.target_paths.verdict == "conflict" {
            return Err("conflicting_paths");
        }
        if info.state != "complete" {
            return Err("incomplete_lnk");
        }
        for (variant_index, v) in info.target_paths.variants.iter().enumerate() {
            if v.kind != "local" {
                continue;
            }
            self.inspected += 1;
            if let Some(volume) = volume(&v.path, names) {
                rows.push(Target {
                    volume,
                    variant_index,
                    source: v.source,
                    origin: v.origin.clone(),
                });
            }
        }
        Ok(())
    }
}

impl Manifest {
    pub(crate) fn correlate(&mut self, evtx: &str, lnk: &str) {
        self.schema = "difiro.usb-traces/1";
        let mut t = Traces {
            basis: "MountedDevices volume GUID = full volume GUID at path root",
            evtx: Source::new(evtx),
            lnk: Source::new(lnk),
            events: vec![],
            targets: vec![],
        };
        let mut names = Names::new();
        if self.state == "complete"
            && let Some(m) = &self.mounts
        {
            for link in m.groups.iter().flat_map(|g| &g.volumes) {
                names.insert(
                    link.name[VOLUME_PREFIX.len()..].to_ascii_lowercase(),
                    link.value_offset,
                );
            }
        }
        t.evtx.issue = t.evtx.events(&names, &mut t.events).err();
        t.lnk.issue = t.lnk.targets(&names, &mut t.targets).err();
        for (label, src) in [("EVTX", &t.evtx), ("LNK", &t.lnk)] {
            if let Some(issue) = src.issue {
                self.state = "incomplete";
                self.issues.push(format!("{label}: {issue}"));
            }
        }
        // Never keep a prefix of results from a failed scan.
        if t.evtx.issue.is_some() {
            t.events.clear()
        }
        if t.lnk.issue.is_some() {
            t.targets.clear()
        }
        self.traces = Some(t);
    }
}
impl Traces {
    pub(super) fn anchored(&self) -> bool {
        [&self.evtx, &self.lnk]
            .iter()
            .all(|s| s.path == "-" || s.sha256.is_some())
    }
    pub(super) fn render(&self, out: &mut String) {
        out.push_str("\r\nComparison of full volume GUID names in MountedDevices and at the start of the path.\r\n");
        for (name, s, count) in [
            ("EVTX", &self.evtx, self.events.len()),
            ("LNK", &self.lnk, self.targets.len()),
        ] {
            let _ = write!(
                out,
                "{name} · {} · SHA-256: {}\r\nChecked: {} · matching names: {count} · {}\r\n",
                s.path,
                s.sha256.as_deref().unwrap_or("none"),
                s.inspected,
                s.issue.unwrap_or("read")
            );
        }
        for e in &self.events {
            let _ = write!(
                out,
                "{} · vk {} B ↔ EVTX · {} · {} · ID {} · record {} ({} B) · EventData/Data[{}] · {}\r\n",
                e.volume.guid,
                e.volume.system_value_offset,
                e.channel,
                e.provider,
                e.event_id,
                e.record_id,
                e.record_offset,
                e.data_index,
                e.utc
            );
        }
        for v in &self.targets {
            let _ = write!(
                out,
                "{} · vk {} B ↔ LNK · variant [{}] · {} · {}\r\n",
                v.volume.guid, v.volume.system_value_offset, v.variant_index, v.source, v.origin
            );
        }
        out.push_str("Indexes start at zero. Each source was compared separately. A name match does not confirm a USB device or that a file was opened. No match does not rule out activity.\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GUID: &str = "{00000001-1234-5678-abcd-000000000001}";
    fn names() -> Names {
        Names::from([(GUID.into(), 72)])
    }
    fn path() -> String {
        format!(r"\\?\Volume{}\folder\CANARY", GUID.to_ascii_uppercase())
    }
    #[test]
    fn only_a_complete_root_is_a_match() {
        let names = names();
        assert_eq!(volume(&path(), &names).unwrap().system_value_offset, 72);
        for bad in [
            format!("F:\\{}", path()),
            path().replace("}\\", "}x\\"),
            path().replace("ABCD", "ABCE"),
            path().replace("folder", "\n"),
            format!(r"\\?\Volume{GUID}"),
            r"F:\folder".into(),
            "\\żżżżżż".into(),
        ] {
            assert!(volume(&bad, &names).is_none());
        }
    }
    fn example() -> Element {
        let text = |name: &str, t: &str| {
            Node::Element(Element {
                name: name.into(),
                children: vec![Node::Text(t.into())],
                ..Default::default()
            })
        };
        let attr = |name: &str, key: &str, t: &str| {
            Node::Element(Element {
                name: name.into(),
                attributes: vec![(key.into(), t.into())],
                ..Default::default()
            })
        };
        let element = |name: &str, children| Element {
            name: name.into(),
            children,
            ..Default::default()
        };
        let sys = element(
            "System",
            vec![
                attr("Provider", "Name", "Lab"),
                text("EventID", "71"),
                text("Channel", "LabTest"),
                text("EventRecordID", "45"),
                attr("TimeCreated", "SystemTime", "2026-01-01T00:00:00Z"),
            ],
        );
        let data = element(
            "EventData",
            vec![
                text("Data", "F:\\"),
                text("Data", &path()),
                text("Other", &path()),
            ],
        );
        element("Event", vec![Node::Element(sys), Node::Element(data)])
    }
    #[test]
    fn event_provenance_without_payload() {
        let mut rows = vec![];
        event(&example(), 4096, &names(), &mut rows).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(
            (row.record_id, row.record_offset, row.data_index),
            (45, 4096, 1)
        );
        assert_eq!(row.volume.guid, GUID);
        assert!(!serde_json::to_string(&rows).unwrap().contains("CANARY"));
    }
    #[test]
    fn refuse_ambiguous_or_missing_system() {
        let mut e = example();
        e.children.push(e.children[0].clone());
        assert_eq!(event(&e, 0, &names(), &mut vec![]), Err("unreliable_event"));
        e.children.clear();
        assert!(event(&e, 0, &names(), &mut vec![]).is_err());
    }
    #[test]
    fn real_linkinfo_and_conflict() {
        use lnk::header::{LinkFile, parse, tests::header};
        let mut tail = lnk::linkinfo::tests::local(&path(), "", None, "");
        tail.extend([0; 4]);
        let bytes = header(2, &tail);
        let mut info = parse(
            &bytes,
            "a.lnk".into(),
            crate::hash(&bytes),
            LinkFile::unknown(),
        )
        .unwrap();
        let mut rows = vec![];
        let mut src = Source::default();
        src.compare(&info, &names(), &mut rows).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source, "LinkInfo");
        assert!(!serde_json::to_string(&rows).unwrap().contains("CANARY"));
        info.target_paths.verdict = "conflict";
        assert_eq!(
            src.compare(&info, &names(), &mut vec![]),
            Err("conflicting_paths")
        );
    }
    #[test]
    fn explicit_gap_differs_from_unreadable_copy() {
        use crate::interface::usb::instances;
        let run = |ev: &str, lnk: &str| {
            instances(&[
                "usb-traces".into(),
                "absent-usb05.hiv".into(),
                ev.into(),
                lnk.into(),
            ])
        };
        for (a, b) in [("-", "-"), ("", "b"), ("a", "--html"), ("\n", "a")] {
            assert_eq!(run(a, b).code, 64);
        }
        let r = run("-", "absent-usb05.lnk");
        assert_eq!(r.code, 6);
        let t = r.result.unwrap().traces.unwrap();
        assert_eq!(t.evtx.issue, Some("not_supplied"));
        assert_eq!(t.lnk.issue, Some("lnk_read_error"));
        assert!(!t.anchored());
        assert!(t.events.is_empty() && t.targets.is_empty());
    }
}
