//! DI-006l. Synthetic Windows service status rows. No SCM or process access.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

mod graph;
mod link;
pub(crate) mod live;
pub use live::{MAX_NAME, MAX_PROGRAM, MAX_SERVICES};
pub const LINK: &str = "service-list-link-sample-v1";
pub const GRAPH: &str = "service-list-graph-sample-v1";
const SCHEMA_GRAPH: &str = "difiro.service_list/7";
mod pages;
pub(crate) mod startup;
mod text;
pub const TEXT: &str = "service-list-text-sample-v1";
const SCHEMA_TEXT: &str = "difiro.service_list/6";
use startup::Startup;
pub const START: &str = "service-list-start-sample-v1";
const SCHEMA_START: &str = "difiro.service_list/5";
pub const STATE: &str = "service-list-state-sample-v1";
const SCHEMA_STATE: &str = "difiro.service_list/4";
pub const PAGED: &str = "service-list-pages-sample-v1";
const SCHEMA_PAGED: &str = "difiro.service_list/3";
pub const PROFILE: &str = "service-list-sample-v1";
pub const UNICODE: &str = "service-list-utf16-sample-v1";
const WIDE: usize = 144;
const SCHEMA_WIDE: &str = "difiro.service_list/2";
const HEADER: usize = 12;
const WIDTH: usize = 80;
const MAX_ROWS: usize = 32;
const OWN: u32 = 0x10;
const SHARED: u32 = 0x20;
const STATES: [&str; 7] = [
    "stopped", "starting", "stopping", "running", "resuming", "pausing", "paused",
];
pub(crate) const LOCATION: &str = "DFSL0001 · source.bin · Offsets from zero. In a record: type +0, state +4, PID presence +8, PID +12, name +16.";
const WARNING: &str =
    "Synthetic sample. Process identity and completeness of the service list unconfirmed.";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "pages::nonempty"
    )]
    pages: Vec<pages::Page>,
    records: Vec<Record>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    pair: Option<Box<link::Pair>>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    offset: usize,
    name: String,
    service_type: u32,
    state: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pid: Option<u32>,
    pid_status: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    progress: Option<Progress>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    startup: Option<Startup>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    details: Option<text::Details>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    dependencies: Option<graph::Dependencies>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_object"
    )]
    process: Option<link::Comparison>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    checkpoint: u32,
    wait_hint_ms: u32,
}

// Absent in older versions. Explicit null and positional arrays are never valid.
fn optional_object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    object(d).map(Some)
}

fn pending(state: u32) -> bool {
    matches!(state, 2 | 3 | 5 | 6)
}

impl Progress {
    fn parse(row: &[u8], state: u32, offset: usize) -> Result<Self> {
        let checkpoint = number(&row[16..20]);
        let wait_hint_ms = number(&row[20..24]);
        if !pending(state) && (checkpoint != 0 || wait_hint_ms != 0) {
            let at = offset + if checkpoint != 0 { 16 } else { 20 };
            return Err(Error::Invalid(format!(
                "Progress outside a service state change, byte {at}"
            )));
        }
        Ok(Self {
            checkpoint,
            wait_hint_ms,
        })
    }

    fn label(&self, state: u32) -> String {
        if pending(state) {
            format!(
                "State change · checkpoint {} · estimated time {} ms",
                self.checkpoint, self.wait_hint_ms
            )
        } else {
            "No state change reported".into()
        }
    }
}

pub(crate) enum ServiceSample {
    Ascii,
    Unicode,
    Paged,
    State,
    Start,
    Text,
    Graph,
    Link,
}
impl ServiceSample {
    fn accepts_size(&self, size: usize) -> bool {
        match self {
            Self::Paged | Self::State | Self::Start => {
                pages::valid_size(size, self.width(), MAX_ROWS)
            }
            Self::Link => link::valid_size(size),
            Self::Graph => pages::valid_size(size, self.width(), graph::MAX),
            Self::Text => pages::valid_size(size, self.width(), text::MAX),
            _ => valid_size(size, self.width()),
        }
    }
    fn width(&self) -> usize {
        match self {
            Self::Ascii => WIDTH,
            Self::State | Self::Link => WIDE + 8,
            Self::Start => WIDE + 24,
            Self::Graph => graph::WIDTH,
            Self::Text => text::WIDTH,
            Self::Unicode | Self::Paged => WIDE,
        }
    }
}
impl Module for ServiceSample {
    fn descriptor(&self) -> &'static Descriptor {
        if matches!(self, Self::Link) {
            return &Descriptor {
                id: LINK,
                name: "Windows services · PID and process time comparison",
                format: "DFSL0004_DFPL0003",
                structure: "service_list_v8",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::Graph) {
            return &Descriptor {
                id: GRAPH,
                name: "Windows services · dependency graph",
                format: "DFSL0007",
                structure: "service_list_v7",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::Text) {
            return &Descriptor {
                id: TEXT,
                name: "Windows services · description and program path",
                format: "DFSL0006",
                structure: "service_list_v6",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::Start) {
            return &Descriptor {
                id: START,
                name: "Windows services · startup type",
                format: "DFSL0005",
                structure: "service_list_v5",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::State) {
            return &Descriptor {
                id: STATE,
                name: "Windows services · current state and progress",
                format: "DFSL0004",
                structure: "service_list_v4",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::Paged) {
            return &Descriptor {
                id: PAGED,
                name: "Windows services · list pages",
                format: "DFSL0003",
                structure: "service_list_v3",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::Unicode) {
            return &Descriptor {
                id: UNICODE,
                name: "Windows services · UTF-16LE names",
                format: "DFSL0002",
                structure: "service_list_v2",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        &Descriptor {
            id: PROFILE,
            name: "Windows services · synthetic state list",
            format: "DFSL0001",
            structure: "service_list_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A service sample requires a name and SHA-256 without REGF fields",
        )?;
        ensure(self.accepts_size(p.size), "Disallowed service list size")
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Service list missing".into()))?;
        ensure(raw.len() == p.size, "Service list size does not match")?;
        parse(raw, self).map(Inspection::Services)
    }
}

fn valid_size(size: usize, width: usize) -> bool {
    (HEADER + width..=HEADER + MAX_ROWS * width).contains(&size)
        && (size - HEADER).is_multiple_of(width)
}

fn ascii_name(field: &[u8]) -> Result<String> {
    let end = field
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::Invalid("End of service name missing".into()))?;
    ensure(
        end > 0
            && field[end..].iter().all(|&b| b == 0)
            && field[0].is_ascii_alphanumeric()
            && field[end - 1] != b' '
            && field[..end]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b" _.-&".contains(b)),
        "Service name outside the profile",
    )?;
    let name = std::str::from_utf8(&field[..end])
        .expect("ASCII")
        .to_owned();
    Ok(name)
}

// Byte offsets refer to the unmodified source, even after a surrogate pair.
fn unicode_name(field: &[u8], start: usize) -> Result<String> {
    let words: Vec<_> = field
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let end = words
        .iter()
        .position(|&w| w == 0)
        .ok_or_else(|| Error::Invalid(format!("End of service name missing from byte {start}")))?;
    ensure(
        words[end..].iter().all(|&w| w == 0),
        "Non-zero padding of service name",
    )?;
    let mut name = String::new();
    let mut offset = start;
    for scalar in char::decode_utf16(words[..end].iter().copied()) {
        let ch = scalar.map_err(|_| {
            Error::Invalid(format!(
                "Invalid UTF-16 pair in service name, byte {offset}"
            ))
        })?;
        name.push(ch);
        offset += 2 * ch.len_utf16();
    }
    ensure(
        name.starts_with(char::is_alphanumeric)
            && !name.ends_with(' ')
            && name
                .chars()
                .all(|ch| ch.is_alphanumeric() || " _.-&".contains(ch)),
        "Service name outside the Unicode profile",
    )?;
    Ok(name)
}

/// Preserve v1–3 replay. v4 and later exclude pause and continue transitions too.
fn pid_status(state: u32, pid: Option<u32>, transitions: bool) -> &'static str {
    match (state, pid) {
        (_, None) => "missing",
        (1, Some(0)) => "stopped",
        (1, _) => "stopped_nonzero",
        (2 | 3, _) => "uncertain",
        _ if transitions && pending(state) => "uncertain",
        (_, Some(0)) => "active_zero",
        _ => "reported",
    }
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("DWORD"))
}

fn parse(raw: &[u8], format: &ServiceSample) -> Result<Snapshot> {
    if matches!(format, ServiceSample::Link) {
        return link::parse_pair(raw);
    }
    let width = format.width();
    ensure(
        format.accepts_size(raw.len()) && raw.starts_with(format.descriptor().format.as_bytes()),
        "Invalid service list format",
    )?;
    let count = number(&raw[8..12]) as usize;
    let (pages, offsets) = if matches!(
        format,
        ServiceSample::Paged
            | ServiceSample::State
            | ServiceSample::Start
            | ServiceSample::Text
            | ServiceSample::Graph
    ) {
        pages::read(raw, count, width)?
    } else {
        ensure(
            count == (raw.len() - HEADER) / width,
            "Service count does not match",
        )?;
        (Vec::new(), (HEADER..raw.len()).step_by(width).collect())
    };
    let mut names = std::collections::BTreeSet::new();
    let mut records = Vec::with_capacity(offsets.len());
    for offset in offsets {
        let row = &raw[offset..offset + width];
        let service_type = number(&row[..4]);
        let state = number(&row[4..8]);
        ensure(
            matches!(service_type, OWN | SHARED),
            "Service type outside the profile",
        )?;
        ensure((1..=7).contains(&state), "Unknown service state")?;
        let pid = match (number(&row[8..12]), number(&row[12..16])) {
            (0, 0) => None,
            (1, v) => Some(v),
            _ => return Err(Error::Invalid("Inconsistent service PID marker".into())),
        };
        let progress = matches!(
            format,
            ServiceSample::State
                | ServiceSample::Start
                | ServiceSample::Text
                | ServiceSample::Graph
        )
        .then(|| Progress::parse(row, state, offset))
        .transpose()?;
        let name_at = if progress.is_some() { 24 } else { 16 };
        let (field, startup) = match format {
            ServiceSample::Graph => (&row[name_at..152], None),
            ServiceSample::Start | ServiceSample::Text => {
                (&row[name_at..152], Some(Startup::parse(row, offset)?))
            }
            _ => (&row[name_at..], None),
        };
        let name = match format {
            ServiceSample::Ascii => ascii_name(field)?,
            _ => unicode_name(field, offset + name_at)?,
        };
        ensure(names.insert(name.to_uppercase()), "Repeated service name")?;
        let pid_status = pid_status(state, pid, progress.is_some());
        records.push(Record(Entry {
            offset,
            name,
            service_type,
            state,
            pid,
            pid_status: pid_status.into(),
            progress,
            startup,
            dependencies: None,
            process: None,
            details: matches!(format, ServiceSample::Text)
                .then(|| text::Details::parse(row, offset))
                .transpose()?,
        }));
    }
    if matches!(format, ServiceSample::Graph) {
        graph::resolve(raw, &mut records)?;
    }
    let mut groups = std::collections::BTreeMap::new();
    for Record(e) in &records {
        if e.pid_status == "reported" {
            let group = groups.entry(e.pid).or_insert((0, false));
            group.0 += 1;
            group.1 |= e.service_type == OWN;
        }
    }
    for Record(e) in &mut records {
        if e.pid_status == "reported" {
            let (n, own) = groups[&e.pid];
            if n > 1 {
                e.pid_status = if own { "conflict" } else { "shared" }.into();
            }
        }
    }
    Ok(Snapshot {
        schema: match format {
            ServiceSample::Ascii => "difiro.service_list/1",
            ServiceSample::Unicode => SCHEMA_WIDE,
            ServiceSample::Paged => SCHEMA_PAGED,
            ServiceSample::State => SCHEMA_STATE,
            ServiceSample::Start => SCHEMA_START,
            ServiceSample::Text => SCHEMA_TEXT,
            ServiceSample::Graph => SCHEMA_GRAPH,
            ServiceSample::Link => unreachable!(),
        }
        .into(),
        source_kind: "synthetic_unconfirmed".into(),
        pages,
        pair: None,
        records,
    })
}

impl Entry {
    fn kind(&self) -> &'static str {
        if self.service_type == OWN {
            "own process"
        } else {
            "shared process"
        }
    }
    fn state_label(&self) -> &'static str {
        STATES[(self.state - 1) as usize]
    }
    fn pid_label(&self) -> String {
        self.pid.map_or_else(|| "none".into(), |v| v.to_string())
    }
    fn assessment(&self) -> &'static str {
        match self.pid_status.as_str() {
            "missing" => "PID not read",
            "stopped" => "No process",
            "stopped_nonzero" => "Non-zero PID of a stopped service, ignored",
            "uncertain" => "Uncertain PID during a state change",
            "active_zero" => "No usable PID",
            "reported" => "PID from the sample",
            "shared" => "Shared PID number",
            "conflict" => "PID conflict with a service in its own process",
            _ => "Unknown assessment",
        }
    }
}

impl Snapshot {
    pub(crate) fn location(&self) -> &'static str {
        if self.pair.is_some() {
            link::LOCATION
        } else if self.schema == SCHEMA_GRAPH {
            "DFSL0007 · source.bin · Offsets from zero. Page header 16 bytes, record 412 bytes. Type +0, state +4, PID presence +8, PID +12, checkpoint +16, time in ms +20, name +24, dependency error +152, list +156. Each service lists its requirements. A cycle applies only to links within this sample."
        } else if self.schema == SCHEMA_TEXT {
            "DFSL0006 · source.bin · Offsets from zero. Page header 16 bytes, record 816 bytes. Type +0, state +4, PID presence +8, PID +12, checkpoint +16, estimated time in ms +20, name +24, start type error +152, start type +156, flag error +160, delay flag +164. Description error +168, description +172, path read error +428, path with parameters +432. UTF-16LE text without expansion or execution. Configuration does not confirm that the service was started."
        } else if self.schema == SCHEMA_START {
            "DFSL0005 · source.bin · Offsets from zero. Page header 16 bytes, record 168 bytes. Type +0, state +4, PID presence +8, PID +12, checkpoint +16, estimated time in ms +20, UTF-16LE name +24. Start type error +152, start type +156, flag error +160, delay flag +164. Configuration does not confirm an actual start."
        } else if self.schema == SCHEMA_STATE {
            "DFSL0004 · source.bin · Offsets from zero. Page header 16 bytes, record 152 bytes. Type +0, state +4, PID presence +8, PID +12, checkpoint +16, estimated time in ms +20, UTF-16LE name +24. During a state change, the PID number is not used to assign a process."
        } else if self.schema == SCHEMA_PAGED {
            "DFSL0003 · source.bin · Offsets from zero. A page has a 16-byte header, followed by records of 144 bytes. Type +0, state +4, PID presence +8, PID +12, UTF-16LE name +16. Code 234 means more data, 0 ends the list."
        } else if self.schema == SCHEMA_WIDE {
            "DFSL0002 · source.bin · Offsets from zero. In a record: type +0, state +4, PID presence +8, PID +12, UTF-16LE name +16 (128 bytes)."
        } else {
            LOCATION
        }
    }
    fn heading(&self) -> String {
        format!("Service count · {}. {WARNING}", self.records.len())
    }
    pub(crate) fn summary(&self) -> String {
        let mut out = self.heading();
        if let Some(pair) = &self.pair {
            out.push_str(&format!("\n{}", pair.label()));
        }
        for (i, page) in self.pages.iter().enumerate() {
            out.push('\n');
            out.push_str(&page.label(i + 1));
        }
        for Record(e) in &self.records {
            out.push_str(&format!(
                "\n{} · {} · {} · PID {} · {} · byte {}",
                e.name,
                e.kind(),
                e.state_label(),
                e.pid_label(),
                e.assessment(),
                e.offset
            ));
            if let Some(progress) = &e.progress {
                out.push_str(" · ");
                out.push_str(&progress.label(e.state));
            }
            if let Some(startup) = &e.startup {
                out.push_str(" · Startup · ");
                out.push_str(&startup.label());
            }
            if let (Some(pair), Some(c)) = (&self.pair, &e.process) {
                out.push_str(&format!(" · {}", pair.describe(c)));
            }
            if let Some(d) = &e.dependencies {
                out.push_str(&format!(" · Dependencies · {}", d.label()));
            }
            if let Some(details) = &e.details {
                let [description, image] = details.labels();
                out.push_str(&format!(
                    " · Description · {description} · Program path · {image}"
                ));
            }
        }
        out
    }
    pub(crate) fn html(&self) -> String {
        let mut out = format!(
            "<strong>{}</strong><p>{}</p>{}<table><thead><tr><th>Byte</th><th>Service name</th><th>Type</th><th>State</th><th>PID</th><th>PID assessment</th>{}</tr></thead><tbody>",
            self.heading(),
            self.location(),
            self.pages
                .iter()
                .enumerate()
                .map(|(i, page)| format!("<p>{}</p>", page.label(i + 1)))
                .collect::<String>(),
            if self.pair.is_some() {
                "<th>Operation progress</th><th>Comparison with process</th>"
            } else if self.schema == SCHEMA_GRAPH {
                "<th>Operation progress</th><th>Direct dependencies</th>"
            } else if self.schema == SCHEMA_TEXT {
                "<th>Operation progress</th><th>Startup</th><th>Description</th><th>Program path with parameters</th>"
            } else if self.schema == SCHEMA_START {
                "<th>Operation progress</th><th>Startup</th>"
            } else if self.schema == SCHEMA_STATE {
                "<th>Operation progress</th>"
            } else {
                ""
            }
        );
        for Record(e) in &self.records {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>0x{:02X} · {}</td><td>{} · {}</td><td>{}</td><td>{}</td>",
                e.offset, crate::report::escape(&e.name), e.service_type, e.kind(),
                e.state, e.state_label(), e.pid_label(), e.assessment()
            ));
            if let Some(progress) = &e.progress {
                out.push_str(&format!("<td>{}</td>", progress.label(e.state)));
            }
            if let Some(startup) = &e.startup {
                out.push_str(&format!("<td>{}</td>", startup.label()));
            }
            if let Some(details) = &e.details {
                for value in details.labels() {
                    out.push_str(&format!(
                        "<td><bdi style='white-space:pre-wrap'>{}</bdi></td>",
                        crate::report::escape(&value)
                    ));
                }
            }
            if let Some(d) = &e.dependencies {
                out.push_str(&format!(
                    "<td><bdi>{}</bdi></td>",
                    crate::report::escape(&d.label())
                ));
            }
            if let (Some(pair), Some(c)) = (&self.pair, &e.process) {
                out.push_str(&format!(
                    "<td>{}</td>",
                    crate::report::escape(&pair.describe(c))
                ));
            }
            out.push_str("</tr>");
        }
        out.push_str("</tbody></table>");
        if let Some(pair) = &self.pair {
            out.push_str(&pair.html());
        }
        out
    }
}

#[test]
fn rejects_every_truncation_and_trailing_data() {
    let mut raw = vec![0; HEADER + MAX_ROWS * WIDTH];
    raw[..8].copy_from_slice(b"DFSL0001");
    raw[8] = MAX_ROWS as u8;
    for (i, row) in raw[HEADER..]
        .as_chunks_mut::<WIDTH>()
        .0
        .iter_mut()
        .enumerate()
    {
        row[0] = OWN as u8;
        row[4] = 1;
        row[16..18].copy_from_slice(format!("{i:02}").as_bytes());
    }
    assert!(parse(&raw, &ServiceSample::Ascii).is_ok());
    for end in 0..raw.len() {
        assert!(parse(&raw[..end], &ServiceSample::Ascii).is_err());
    }
    raw.push(0);
    assert!(parse(&raw, &ServiceSample::Ascii).is_err());
}

#[test]
fn utf16_lengths_and_all_isolated_surrogates() {
    let mut raw = vec![0; HEADER + MAX_ROWS * WIDE];
    raw[..8].copy_from_slice(b"DFSL0002");
    raw[8] = MAX_ROWS as u8;
    for (i, row) in raw[HEADER..]
        .as_chunks_mut::<WIDE>()
        .0
        .iter_mut()
        .enumerate()
    {
        row[0] = OWN as u8;
        row[4] = 4;
        row[16..18].copy_from_slice(&(0x4e00 + i as u16).to_le_bytes());
    }
    let read = |data: &[u8]| parse(data, &ServiceSample::Unicode);
    assert!(read(&raw).is_ok());
    for end in 0..raw.len() {
        assert!(read(&raw[..end]).is_err());
    }
    for half in 0xd800u16..=0xdfff {
        raw[28..30].copy_from_slice(&half.to_le_bytes());
        assert!(
            matches!(read(&raw), Err(Error::Invalid(s)) if s.contains("UTF-16") && s.ends_with("byte 28"))
        );
    }
}
