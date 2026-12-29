//! DI-006i/j. Strict offline fixture, never queries a process or resolves an image.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod creation;
pub mod owner;
pub mod reuse;
mod snapshot;
mod tree;
pub(crate) use tree::Tree;
pub const CREATION: &str = "process-list-sample-v3";
pub(crate) use snapshot::{SNAPSHOT, SnapshotSample};

pub const PROFILE: &str = "process-list-sample-v1";
pub const TIMED: &str = "process-list-sample-v2";
const TIMED_WIDTH: usize = WIDTH + 12;
// Leave space in the 16 KiB manifest even for escaped paths and full UTF-16 names.
const TIMED_MAX: usize = 20;
const TIMED_LOCATION: &str = "DFPL0002 · source.bin · zero-based record byte, marker +136, FILETIME +140 (100 ns). Synthetic time, unconfirmed.";
const HEADER: usize = 12;
const WIDTH: usize = 136;
const MAX_ROWS: usize = 32;
pub(crate) const LOCATION: &str =
    "DFPL0001 · source.bin · start of each record in zero-based bytes";
const WARNING: &str =
    "Synthetic sample. A PID may be reused. Parentage and list completeness unconfirmed.";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    records: Vec<Record>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_object"
    )]
    enumeration: Option<snapshot::Enumeration>,
}

// Require named fields even inside the nested list in an untagged Inspection.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    offset: usize,
    pid: u32,
    parent_pid: u32,
    image: String,
    parent_status: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_object"
    )]
    timing: Option<Timing>,
}

fn read_object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    object(d).map(Some)
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Timing {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    creation_filetime: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    creation_utc: Option<String>,
    parent_time: Comparison,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_object"
    )]
    read: Option<creation::Read>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Comparison {
    Earlier,
    Equal,
    Later,
    Missing,
    NoCandidate,
}

impl Timing {
    fn new(
        pid: u32,
        parent: u32,
        times: &BTreeMap<u32, Option<u64>>,
        read: Option<creation::Read>,
    ) -> Result<Self> {
        let own = times[&pid];
        let parent_time = match (own, times.get(&parent)) {
            (_, None) => Comparison::NoCandidate,
            _ if pid == parent => Comparison::NoCandidate,
            (Some(child), Some(Some(other))) => match other.cmp(&child) {
                std::cmp::Ordering::Less => Comparison::Earlier,
                std::cmp::Ordering::Equal => Comparison::Equal,
                std::cmp::Ordering::Greater => Comparison::Later,
            },
            _ => Comparison::Missing,
        };
        Ok(Self {
            creation_filetime: own.map(|n| n.to_string()),
            creation_utc: own.map(crate::clock::utc).transpose()?,
            parent_time,
            read,
        })
    }

    fn label(&self) -> &'static str {
        match self.parent_time {
            Comparison::Earlier => "Earlier",
            Comparison::Equal => "Equal",
            Comparison::Later => "Later",
            Comparison::Missing => "No time to compare",
            Comparison::NoCandidate => "No separate record",
        }
    }

    fn creation(&self) -> String {
        match (&self.creation_filetime, &self.creation_utc) {
            (Some(raw), Some(utc)) => format!("{utc} · FILETIME {raw}"),
            _ => self
                .read
                .as_ref()
                .map_or_else(|| "No time".into(), creation::Read::missing_label),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum ProcessSample {
    Basic,
    Timed,
    Creation,
}

impl ProcessSample {
    fn layout(self) -> (&'static [u8; 8], usize, usize, &'static str) {
        match self {
            Self::Basic => (b"DFPL0001", WIDTH, MAX_ROWS, "difiro.process_list/1"),
            Self::Timed => (b"DFPL0002", TIMED_WIDTH, TIMED_MAX, "difiro.process_list/2"),
            Self::Creation => (b"DFPL0003", WIDTH + 16, 16, "difiro.process_list/3"),
        }
    }
    fn valid_size(self, size: usize) -> bool {
        let (_, width, max, _) = self.layout();
        (HEADER + width..=HEADER + max * width).contains(&size)
            && (size - HEADER).is_multiple_of(width)
    }
}

impl Module for ProcessSample {
    fn descriptor(&self) -> &'static Descriptor {
        const fn sample(
            id: &'static str,
            name: &'static str,
            format: &'static str,
            structure: &'static str,
        ) -> Descriptor {
            Descriptor {
                id,
                name,
                format,
                structure,
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            }
        }
        const BASIC: Descriptor = sample(
            PROFILE,
            "Processes · synthetic PID and PPID list",
            "DFPL0001",
            "process_list_v1",
        );
        const TIMED_LIST: Descriptor = sample(
            TIMED,
            "Processes · synthetic creation times and PPID",
            "DFPL0002",
            "process_list_v2",
        );
        const CREATION_LIST: Descriptor = sample(
            CREATION,
            "Processes · synthetic read of creation time and reason it is missing",
            "DFPL0003",
            "process_list_v3",
        );
        match self {
            Self::Basic => &BASIC,
            Self::Timed => &TIMED_LIST,
            Self::Creation => &CREATION_LIST,
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "Process sample requires a name and SHA-256 without REGF fields",
        )?;
        ensure(self.valid_size(p.size), "Process list size not allowed")
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No process list".into()))?;
        ensure(raw.len() == p.size, "Process list size does not match")?;
        parse(raw, *self).map(Inspection::Processes)
    }
}

pub(crate) fn image_char(c: char) -> bool {
    c.is_alphanumeric() || " ._-()&".contains(c)
}

pub(crate) fn image_name(raw: &[u8]) -> Result<String> {
    let words: Vec<_> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_le_bytes(*w))
        .collect();
    let end = words
        .iter()
        .position(|&w| w == 0)
        .ok_or_else(|| Error::Invalid("No image name terminator".into()))?;
    ensure(
        end != 0 && words[end..].iter().all(|&w| w == 0),
        "Empty name or data after the image name",
    )?;
    let name = String::from_utf16(&words[..end])
        .map_err(|_| Error::Invalid("Invalid UTF-16LE in the image name".into()))?;
    ensure(
        name.trim() == name && !name.ends_with('.') && name.chars().all(image_char),
        "Image name outside the sample range",
    )?;
    Ok(name)
}

// Keep the PID graph independent of the creation times. A path entering
// a cycle is not itself a cycle. Zero is reserved for an unknown parent.
fn parent_status(pid: u32, parents: &BTreeMap<u32, u32>) -> &'static str {
    let mut next = parents[&pid];
    if next == 0 {
        return "zero";
    }
    if next == pid {
        return "self_reference";
    }
    if !parents.contains_key(&next) {
        return "absent";
    }
    for _ in 0..parents.len() {
        if next == 0 {
            return "pid_match_only";
        }
        if next == pid {
            return "cycle";
        }
        let Some(&parent) = parents.get(&next) else {
            return "pid_match_only";
        };
        next = parent;
    }
    "leads_to_cycle"
}

fn parse(raw: &[u8], version: ProcessSample) -> Result<Snapshot> {
    let (magic, width, _, schema) = version.layout();
    ensure(
        version.valid_size(raw.len()) && raw.starts_with(magic),
        "Invalid process list format",
    )?;
    let number = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("DWORD"));
    let count = number(&raw[8..HEADER]) as usize;
    ensure(
        count == (raw.len() - HEADER) / width,
        "Process count does not match",
    )?;
    let mut parents = BTreeMap::new();
    let mut rows = Vec::with_capacity(count);
    let mut times = BTreeMap::new();
    for (i, row) in raw[HEADER..].chunks_exact(width).enumerate() {
        let pid = number(&row[..4]);
        let parent_pid = number(&row[4..8]);
        ensure(
            pid != 0 && parents.insert(pid, parent_pid).is_none(),
            "Zero or repeated PID",
        )?;
        let mut read = None;
        if version == ProcessSample::Creation {
            let (time, result) = creation::Read::decode(&row[WIDTH..])?;
            times.insert(pid, time);
            read = Some(result);
        } else if version == ProcessSample::Timed {
            let ticks = u64::from_le_bytes(row[140..148].try_into().expect("FILETIME"));
            let time = match number(&row[136..140]) {
                0 if ticks == 0 => None,
                1 => Some(ticks),
                _ => {
                    return Err(Error::Invalid(
                        "Inconsistent process creation time marker".into(),
                    ));
                }
            };
            times.insert(pid, time);
        }
        rows.push((
            HEADER + i * width,
            pid,
            parent_pid,
            image_name(&row[8..WIDTH])?,
            read,
        ));
    }
    let records = rows
        .into_iter()
        .map(|(offset, pid, parent_pid, image, read)| {
            Ok(Record(Entry {
                offset,
                pid,
                parent_pid,
                image,
                parent_status: parent_status(pid, &parents).into(),
                timing: if version != ProcessSample::Basic {
                    Some(Timing::new(pid, parent_pid, &times, read)?)
                } else {
                    None
                },
            }))
        })
        .collect::<Result<_>>()?;
    Ok(Snapshot {
        schema: schema.into(),
        source_kind: "synthetic_unconfirmed".into(),
        records,
        enumeration: None,
    })
}

impl Entry {
    fn label(&self) -> &'static str {
        match self.parent_status.as_str() {
            "zero" => "Zero, no reference",
            "absent" => "PID not on the list",
            "self_reference" => "Points to itself",
            "cycle" => "ID cycle",
            "leads_to_cycle" => "Chain leads to a cycle",
            "pid_match_only" => "PID number match only",
            _ => "Not determined",
        }
    }
}

impl Snapshot {
    pub(crate) fn select(&mut self, matches: impl Fn(u32, &str) -> bool) -> (usize, Vec<usize>) {
        let total = self.records.len();
        let mut indices = Vec::new();
        let mut index = 0;
        self.records.retain(|Record(e)| {
            let keep = matches(e.pid, &e.image);
            if keep {
                indices.push(index);
            }
            index += 1;
            keep
        });
        (total, indices)
    }

    /// UI-19. Cells of the shared table view, one per record, in byte order.
    /// A list format without creation times says so instead of guessing.
    pub(crate) fn view_rows(&self) -> Vec<(usize, Vec<String>)> {
        use crate::view::ABSENT;
        let mut rows: Vec<_> = self
            .records
            .iter()
            .map(|Record(e)| {
                let (created, parent) = e
                    .timing
                    .as_ref()
                    .map_or((ABSENT.into(), ABSENT.into()), |t| {
                        (t.creation(), t.label().into())
                    });
                (
                    e.offset,
                    vec![
                        e.image.clone(),
                        e.pid.to_string(),
                        e.parent_pid.to_string(),
                        e.label().into(),
                        created,
                        parent,
                    ],
                )
            })
            .collect();
        rows.sort_by_key(|r| r.0);
        rows
    }

    /// The end of an enumerated snapshot, when the source records one.
    pub(crate) fn ending(&self) -> Option<String> {
        self.enumeration.as_ref().map(snapshot::Enumeration::label)
    }

    pub(crate) fn locator(&self) -> &'static str {
        if self.enumeration.is_some() {
            snapshot::LOCATION
        } else if self.schema == "difiro.process_list/2" {
            TIMED_LOCATION
        } else if self.schema == "difiro.process_list/3" {
            creation::LOCATION
        } else {
            LOCATION
        }
    }

    pub(crate) fn summary(&self) -> String {
        let mut text = format!("Process count · {}. {WARNING}", self.records.len());
        if let Some(end) = &self.enumeration {
            text.push_str("\r\n");
            text.push_str(&end.label());
        }
        for Record(e) in &self.records {
            use std::fmt::Write;
            write!(
                text,
                "\r\nPID {} · PPID {} · {} · {}",
                e.pid,
                e.parent_pid,
                e.image,
                e.label()
            )
            .unwrap();
            if let Some(t) = &e.timing {
                write!(
                    text,
                    " · Created {} · PPID record time relative to PID · {}",
                    t.creation(),
                    t.label()
                )
                .unwrap();
            }
        }
        text
    }

    pub(crate) fn html(&self) -> String {
        use crate::report::escape;
        use std::fmt::Write;
        let location = self.locator();
        let columns = if matches!(
            self.schema.as_str(),
            "difiro.process_list/2" | "difiro.process_list/3"
        ) {
            "<th>PID creation · UTC and FILETIME</th><th>PPID record time relative to PID</th>"
        } else {
            ""
        };
        let outcome = self
            .enumeration
            .as_ref()
            .map(|end| format!("<p class=warning>{}</p>", escape(&end.label())))
            .unwrap_or_default();
        let mut html = format!(
            "{outcome}<p class=warning>{WARNING}</p><table><caption>{location}</caption><thead><tr><th>Byte</th><th>PID</th><th>PPID</th><th>Image</th><th>PPID assessment</th>{columns}</tr></thead><tbody>"
        );
        for Record(e) in &self.records {
            let label = e.label();
            write!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><bdi>{}</bdi></td><td>{label}</td>",
                e.offset,
                e.pid,
                e.parent_pid,
                escape(&e.image)
            )
            .unwrap();
            if let Some(t) = &e.timing {
                write!(
                    html,
                    "<td>{}</td><td>{}</td>",
                    escape(&t.creation()),
                    t.label()
                )
                .unwrap();
            }
            html.push_str("</tr>");
        }
        html.push_str("</tbody></table>");
        html
    }
}

#[test]
fn rejects_every_truncation() {
    let mut raw = b"DFPL0001".to_vec();
    raw.extend(2u32.to_le_bytes());
    for id in [1u32, 2] {
        raw.extend(id.to_le_bytes());
        raw.extend(0u32.to_le_bytes());
        raw.push(b'X');
        raw.extend([0; 127]);
    }
    parse(&raw, ProcessSample::Basic).unwrap();
    for end in 0..raw.len() {
        assert!(parse(&raw[..end], ProcessSample::Basic).is_err(), "{end}");
    }
}

#[test]
fn rejects_every_timed_truncation_and_profile_swap() {
    let mut raw = b"DFPL0002".to_vec();
    raw.extend((TIMED_MAX as u32).to_le_bytes());
    for id in 1..=TIMED_MAX as u32 {
        raw.extend(id.to_le_bytes());
        raw.extend(0u32.to_le_bytes());
        raw.push(b'X');
        raw.extend([0; 127]);
        raw.extend(1u32.to_le_bytes());
        raw.extend(u64::from(id).to_le_bytes());
    }
    parse(&raw, ProcessSample::Timed).unwrap();
    assert!(parse(&raw, ProcessSample::Basic).is_err());
    for end in 0..raw.len() {
        assert!(parse(&raw[..end], ProcessSample::Timed).is_err(), "{end}");
    }
}

// Keep the PROC-05 decoder and all byte positions common to paired captures.
pub(crate) fn embedded_creation(raw: &[u8], base: usize) -> Result<Snapshot> {
    let mut snapshot = parse(raw, ProcessSample::Creation)?;
    for Record(p) in &mut snapshot.records {
        p.offset += base;
    }
    Ok(snapshot)
}

impl Snapshot {
    pub(crate) fn creation_by_pid(&self, pid: u32) -> Result<Option<(usize, Option<u64>)>> {
        let Some(Record(p)) = self.records.iter().find(|Record(p)| p.pid == pid) else {
            return Ok(None);
        };
        let ticks = p
            .timing
            .as_ref()
            .and_then(|t| t.creation_filetime.as_deref())
            .map(str::parse)
            .transpose()
            .map_err(|_| Error::Invalid("Invalid process time".into()))?;
        Ok(Some((p.offset, ticks)))
    }

    pub(crate) fn creation_at(&self, offset: usize) -> Option<String> {
        let Record(p) = self.records.iter().find(|Record(p)| p.offset == offset)?;
        Some(format!("{} · {}", p.image, p.timing.as_ref()?.creation()))
    }
}
