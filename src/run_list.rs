//! DI-006m, DI-006bg to DI-006bp. Laboratory Run and RunOnce entries, Startup folders, tasks,
//! services that start with Windows, shell extensions from a copy of a registry hive and an
//! offline publisher check of files named by the operator.
//! Never resolve or execute the data.
mod compare;
mod machine;
mod profile;
mod publisher;
mod services;
mod shellex;
mod startup;
mod tasks;
mod wide;
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
#[cfg(test)]
pub(crate) use compare::tests::{FIRST, LATER, machine_frame, run64, sz};
pub(crate) use compare::{Comparison, KINDS as STATE_KINDS, Side, State};
pub(crate) use machine::Machine;
pub use machine::{MACHINE, MACHINE_FULL};
pub(crate) use profile::Profiles;
pub use profile::{PROFILES, PROFILES_FULL};
pub(crate) use publisher::Publisher;
#[cfg(test)]
pub(crate) use publisher::tests::lab_frame as publisher_lab_frame;
pub use publisher::{
    MAX_CATALOG_UNITS, MAX_FILE, MAX_FILES, MAX_PATH_UNITS, MAX_SIGNER_UNITS, NO_SIGNER,
    PROVIDER_FLAGS, PUBLISHER,
};
use serde::{Deserialize, Serialize};
pub use services::SERVICES;
pub(crate) use services::Services;
pub(crate) use services::scm;
#[cfg(test)]
pub(crate) use services::tests::{S as ScmRow, frame as scm_frame, plain as scm_plain};
pub(crate) use shellex::ShellExtensions;
pub use shellex::{
    Guid, MAX_ENTRY, MAX_PLACE, MAX_REGISTRATIONS, MAX_VALUE, OUT, SHELLEX, SOFTWARE, USER_CLASSES,
    guid, identifiers,
};
pub(crate) use startup::Startup;
pub use startup::{CHANGED, NOT_FILE, STARTUP};
pub(crate) use tasks::Tasks;
pub use tasks::{
    ARGUMENTS, CUT, MAX_ACTIONS, MAX_FOLDERS, MAX_TASKS, MAX_TEXT, MAX_TRIGGERS, TASKS, program,
};
pub use wide::LIMIT;
pub(crate) use wide::MAX_FRAME as STATE_LIMIT;

pub const PROFILE: &str = "run-list-sample-v1";
pub const KEYS: &str = "run-keys-sample-v1";
pub const VIEWS: &str = "run-views-sample-v1";
const VIEWS_WIDTH: usize = KEYS_WIDTH + 4;
const VIEWS_LOCATION: &str = "DFRN0003 · source.bin · Offsets from zero. In a record: scope +0, type +4, length +8, name +12, data +76, key +598, view +602.";
const KEYS_WIDTH: usize = WIDTH + 4;
const KEYS_LOCATION: &str = "DFRN0002 · source.bin · Offsets from zero. In a record: scope +0, type +4, length +8, name +12, data +76, key +598.";
const HEADER: usize = 12;
const WIDTH: usize = 598;
const MAX_ROWS: usize = 12;
pub(crate) const LOCATION: &str = "DFRN0001 · source.bin · Offsets from zero. In a record: scope +0, type +4, length +8, name +12, data +76.";
const WARNING: &str = "Synthetic sample. Execution and completeness unconfirmed.";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    records: Vec<Record>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "machine::read"
    )]
    machine: Option<Box<machine::Survey>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "profile::read"
    )]
    profiles: Option<Box<profile::Survey>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "startup::read"
    )]
    startup: Option<Box<startup::Survey>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "tasks::read"
    )]
    tasks: Option<Box<tasks::Survey>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "services::read"
    )]
    services: Option<Box<services::Survey>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "shellex::read"
    )]
    shellex: Option<Box<shellex::Survey>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "publisher::read"
    )]
    publisher: Option<Box<publisher::Survey>>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    offset: usize,
    hive: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    sid: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    view_bits: Option<u32>,
    name: String,
    value_type: String,
    data_bytes: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    data: Option<String>,
    status: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    name_units: Option<usize>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    type_code: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    escaped: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    shortened: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    record_sha256: Option<String>,
}

// Older formats omit later fields. Never accept explicit null.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

pub(crate) enum RunSample {
    Legacy,
    Keys,
    Views,
}
impl RunSample {
    fn width(&self) -> usize {
        match self {
            Self::Legacy => WIDTH,
            Self::Keys => KEYS_WIDTH,
            Self::Views => VIEWS_WIDTH,
        }
    }
    fn valid_size(&self, size: usize) -> bool {
        let w = self.width();
        (HEADER + w..=HEADER + MAX_ROWS * w).contains(&size) && (size - HEADER).is_multiple_of(w)
    }
}
impl Module for RunSample {
    fn descriptor(&self) -> &'static Descriptor {
        if matches!(self, Self::Views) {
            return &Descriptor {
                id: VIEWS,
                name: "Windows Autostart · 32-bit and 64-bit Run and RunOnce views",
                format: "DFRN0003",
                structure: "run_list_v3",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        if matches!(self, Self::Keys) {
            return &Descriptor {
                id: KEYS,
                name: "Windows Autostart · synthetic Run and RunOnce entries",
                format: "DFRN0002",
                structure: "run_list_v2",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        &Descriptor {
            id: PROFILE,
            name: "Windows Autostart · synthetic Run entries",
            format: "DFRN0001",
            structure: "run_list_v1",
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
            "A Run sample requires a name and SHA-256 without REGF fields",
        )?;
        ensure(self.valid_size(p.size), "Disallowed Run list size")
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Run list missing".into()))?;
        ensure(raw.len() == p.size, "Run list size does not match")?;
        self.parse(raw).map(Inspection::Run)
    }
}

fn decode_data(field: &[u8], len: usize) -> Result<Option<String>> {
    ensure(
        len <= field.len() && len.is_multiple_of(2),
        "Invalid Run data length",
    )?;
    ensure(field[len..].iter().all(|&b| b == 0), "Extra Run data")?;
    // In this format length zero explicitly marks an unavailable read.
    if len == 0 {
        return Ok(None);
    }
    let units: Vec<_> = field[..len]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let text = units
        .strip_suffix(&[0])
        .ok_or_else(|| Error::Invalid("End of Run text missing".into()))?;
    let data =
        String::from_utf16(text).map_err(|_| Error::Invalid("Invalid Run UTF-16LE".into()))?;
    ensure(
        !data.chars().any(|c| {
            c.is_control()
                || matches!(c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        }),
        "Disallowed Run control character",
    )?;
    Ok(Some(data))
}

impl RunSample {
    fn parse(&self, raw: &[u8]) -> Result<Snapshot> {
        let (magic, schema) = match self {
            Self::Legacy => (b"DFRN0001", "difiro.run_list/1"),
            Self::Keys => (b"DFRN0002", "difiro.run_list/2"),
            Self::Views => (b"DFRN0003", "difiro.run_list/3"),
        };
        let width = self.width();
        ensure(
            self.valid_size(raw.len()) && raw.starts_with(magic),
            "Invalid Run list format",
        )?;
        let number = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("DWORD"));
        let count = number(&raw[8..12]) as usize;
        ensure(
            count == (raw.len() - HEADER) / width,
            "Run entry count does not match",
        )?;
        let mut records: Vec<Record> = Vec::with_capacity(count);
        let mut names = std::collections::BTreeSet::new();
        for (i, row) in raw[HEADER..].chunks_exact(width).enumerate() {
            let key = match self {
                Self::Legacy => None,
                Self::Keys | Self::Views => Some(match number(&row[WIDTH..KEYS_WIDTH]) {
                    1 => "Run",
                    2 => "RunOnce",
                    _ => return Err(Error::Invalid("Unknown Autostart key".into())),
                }),
            };
            let view_bits = match self {
                Self::Views => {
                    let bits = number(&row[KEYS_WIDTH..]);
                    ensure(matches!(bits, 32 | 64), "Unknown Run registry view")?;
                    Some(bits)
                }
                _ => None,
            };
            let hive = match number(&row[..4]) {
                1 => "HKLM",
                2 => "HKCU",
                _ => return Err(Error::Invalid("Run scope outside the profile".into())),
            };
            let value_type = match number(&row[4..8]) {
                1 => "REG_SZ",
                2 => "REG_EXPAND_SZ",
                _ => return Err(Error::Invalid("Run value type outside the profile".into())),
            };
            let field = &row[12..76];
            let end = field
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| Error::Invalid("End of Run name missing".into()))?;
            ensure(
                end > 0
                    && field[end..].iter().all(|&b| b == 0)
                    && field[0].is_ascii_alphanumeric()
                    && field[end - 1] != b' '
                    && field[..end]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b" _.-&".contains(b)),
                "Run name outside the profile",
            )?;
            let name = std::str::from_utf8(&field[..end]).expect("ASCII");
            ensure(
                names.insert((hive, key, view_bits, name.to_ascii_lowercase())),
                "Repeated Run name in the same scope",
            )?;
            let data_bytes = number(&row[8..12]) as usize;
            let data = decode_data(&row[76..WIDTH], data_bytes)?;
            let status = match data.as_deref() {
                None => "missing",
                Some("") => "empty",
                Some(s) if s.trim().is_empty() => "blank",
                Some(_) => "text",
            };
            records.push(Record(Entry {
                offset: HEADER + width * i,
                key: key.map(String::from),
                view_bits,
                hive: hive.into(),
                sid: None,
                name: name.into(),
                value_type: value_type.into(),
                data_bytes,
                data,
                status: status.into(),
                name_units: None,
                type_code: None,
                escaped: None,
                shortened: None,
                record_sha256: None,
            }));
        }
        Ok(Snapshot {
            schema: schema.into(),
            source_kind: "synthetic_unconfirmed".into(),
            records,
            machine: None,
            profiles: None,
            startup: None,
            tasks: None,
            services: None,
            shellex: None,
            publisher: None,
        })
    }
}
impl Entry {
    fn label(&self) -> String {
        let base = match self.status.as_str() {
            "missing" => "Read failed",
            "empty" => "Empty text",
            "blank" => "Whitespace only",
            "text" => "Text",
            "other_type" => "Other type · bytes in source.bin",
            _ => "Unknown state",
        };
        let mut out = base.to_string();
        if self.escaped == Some(true) {
            out.push_str(" · marked characters");
        }
        if self.shortened == Some(true) {
            out.push_str(" · shortened preview, full value in source.bin");
        }
        out
    }
    fn shown_name(&self) -> &str {
        if self.name_units == Some(0) {
            "(default)"
        } else {
            &self.name
        }
    }
}

impl Snapshot {
    fn full(&self) -> bool {
        matches!(
            self.schema.as_str(),
            "difiro.run_list/6" | "difiro.run_list/7"
        )
    }
    pub(crate) fn location(&self) -> &'static str {
        if self.startup.is_some() {
            return startup::LOCATION;
        }
        if self.tasks.is_some() {
            return tasks::LOCATION;
        }
        if self.services.is_some() {
            return services::LOCATION;
        }
        if self.shellex.is_some() {
            return shellex::LOCATION;
        }
        if self.publisher.is_some() {
            return publisher::LOCATION;
        }
        if self.schema == "difiro.run_list/6" {
            return machine::FULL_LOCATION;
        }
        if self.schema == "difiro.run_list/7" {
            return profile::FULL_LOCATION;
        }
        if self.machine.is_some() {
            return machine::LOCATION;
        }
        if self.profiles.is_some() {
            return profile::LOCATION;
        }
        if self.has_views() {
            VIEWS_LOCATION
        } else if self.has_keys() {
            KEYS_LOCATION
        } else {
            LOCATION
        }
    }
    pub(crate) fn has_keys(&self) -> bool {
        self.has_views() || self.schema == "difiro.run_list/2"
    }
    fn has_views(&self) -> bool {
        self.machine.is_some() || self.profiles.is_some() || self.schema == "difiro.run_list/3"
    }
    pub(crate) fn is_tasks(&self) -> bool {
        self.tasks.is_some()
    }
    pub(crate) fn is_services(&self) -> bool {
        self.services.is_some()
    }
    pub(crate) fn is_shellex(&self) -> bool {
        self.shellex.is_some()
    }
    pub(crate) fn is_publisher(&self) -> bool {
        self.publisher.is_some()
    }
    /// Positions that a view filter may hide and the number of all entries.
    pub(crate) fn publisher_hidden(
        &self,
        wanted: impl Fn(&str) -> bool,
    ) -> Option<(usize, Vec<usize>)> {
        self.publisher.as_ref().map(|s| s.hidden(wanted))
    }
    pub(crate) fn is_startup(&self) -> bool {
        self.startup.is_some()
    }
    fn heading(&self) -> String {
        if let Some(t) = &self.tasks {
            return t.heading();
        }
        if let Some(s) = &self.services {
            return s.heading();
        }
        if let Some(s) = &self.shellex {
            return s.heading();
        }
        if let Some(s) = &self.publisher {
            return s.heading();
        }
        if let Some(s) = &self.startup {
            return format!(
                "Startup folders · common and current user · entries {}. Synthetic sample. Execution and completeness unconfirmed. Gaps · {}. .lnk shortcuts were not resolved, target not determined. Other profiles were not read.",
                s.files(),
                s.gaps()
            );
        }
        if let Some(p) = &self.profiles {
            let full = if self.full() {
                " Full names and data."
            } else {
                ""
            };
            return format!(
                "Run and RunOnce entries · {}. Synthetic sample of user profiles.{full} Execution and completeness unconfirmed. Gaps · {}. Unloaded profiles were not mounted.",
                self.records.len(),
                p.gaps()
            );
        }
        if let Some(gaps) = self.machine.as_ref().and_then(|m| m.gaps()) {
            return format!(
                "Run and RunOnce entries · {}. Synthetic HKLM sample. Full names and data. Execution and completeness unconfirmed. Gaps · {gaps}. The read view does not determine whether keys are distinct.",
                self.records.len()
            );
        }
        if self.machine.is_some() {
            return format!(
                "Run and RunOnce entries · {}. Synthetic HKLM sample. Execution and completeness unconfirmed. The read view does not determine whether keys are distinct.",
                self.records.len()
            );
        }
        let title = if self.has_keys() {
            "Run and RunOnce"
        } else {
            "Run"
        };
        let note = if self.has_views() {
            " The read view does not determine whether keys are distinct."
        } else {
            ""
        };
        format!("{title} entries · {}. {WARNING}{note}", self.records.len())
    }
    pub(crate) fn summary(&self) -> String {
        self.summary_view(&[])
    }
    /// `hidden` lists publisher entries left out of this view. They stay in the snapshot.
    pub(crate) fn summary_view(&self, hidden: &[usize]) -> String {
        let mut out = self.heading();
        if let Some(s) = &self.publisher {
            out.push_str(&s.summary(hidden));
        }
        if let Some(m) = &self.machine {
            out.push_str(&m.summary());
        }
        if let Some(p) = &self.profiles {
            out.push_str(&p.summary());
        }
        if let Some(t) = &self.tasks {
            out.push_str(&t.summary());
        }
        if let Some(s) = &self.services {
            out.push_str(&s.summary());
        }
        if let Some(s) = &self.shellex {
            out.push_str(&s.summary());
        }
        if let Some(s) = &self.startup {
            out.push_str(&s.summary());
        }
        for Record(e) in &self.records {
            out.push_str(&format!(
                "\n{}{}{}{} · {} · {} · {} · byte {} · {}",
                e.hive,
                e.sid
                    .as_ref()
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default(),
                e.key
                    .as_ref()
                    .map(|k| format!(" · {k}"))
                    .unwrap_or_default(),
                e.view_bits
                    .map(|b| format!(" · {b} bit"))
                    .unwrap_or_default(),
                e.shown_name(),
                e.value_type,
                e.label(),
                e.offset,
                e.data.as_deref().unwrap_or_default()
            ));
        }
        out
    }
    pub(crate) fn html(&self) -> String {
        self.html_view(&[])
    }
    /// `hidden` moves publisher entries to a collapsed part. Every entry stays in the report.
    pub(crate) fn html_view(&self, hidden: &[usize]) -> String {
        use crate::report::escape;
        if let Some(s) = &self.publisher {
            return format!(
                "<strong>{}</strong><pre>{}</pre><p>{}</p><p>The state follows from codes returned by Windows on the examined computer. Confirmation means only that the signature matched the trust store of that computer at the time of the read. The publisher name is text from the certificate; identity is indicated by the certificate checksums. Revocation was not checked. Files were not run.</p>{}",
                escape(&self.heading()),
                escape(&s.summary(hidden)),
                publisher::LOCATION,
                s.html(hidden)
            );
        }
        if let Some(t) = &self.tasks {
            return format!(
                "<strong>{}</strong><pre>{}</pre><p>{}</p><p>Registration and execution are separate data. Execution is reported by Task Scheduler alone, without independent confirmation. Run dates are in the computer's local time, not converted to UTC. Contents of arguments, descriptions, messages, and COM action data were not saved.</p>{}",
                escape(&self.heading()),
                escape(&t.summary()),
                tasks::LOCATION,
                t.html()
            );
        }
        if let Some(s) = &self.services {
            return format!(
                "<strong>{}</strong><pre>{}</pre><p>{}</p><p>This view uses the SVC service list records in the same file, without a second read. State and PID apply only to the time of the read. Contents of arguments, service description and account, and shared service DLLs were not saved.</p>{}",
                escape(&self.heading()),
                escape(&s.summary()),
                services::LOCATION,
                s.html()
            );
        }
        if let Some(s) = &self.shellex {
            return format!(
                "<strong>{}</strong><pre>{}</pre><p>{}</p><p>Only an identifier with its own CLSID key in the same copy has a name. The description from the Approved list is separate information and does not replace the name. An identifier unknown in this copy may be described in another hive. Paths were not expanded or opened.</p>{}",
                escape(&self.heading()),
                escape(&s.summary()),
                shellex::LOCATION,
                s.html()
            );
        }
        if let Some(s) = &self.startup {
            return format!(
                "<strong>{}</strong><pre>{}</pre><p>{}</p><p>Times come from folder enumeration data, taken before content was read. Reading content could have changed the access time. Alternate data streams were not read.</p>{}",
                escape(&self.heading()),
                escape(&s.summary()),
                startup::LOCATION,
                s.html()
            );
        }
        let key_header = if self.has_keys() { "<th>Key</th>" } else { "" };
        let view_header = if self.has_views() {
            "<th>Read view (bits)</th>"
        } else {
            ""
        };
        let location = self.location();
        let (sid_header, sid_legend) = if self.profiles.is_some() {
            ("<th>SID</th>", " HKU · profile identified by SID.")
        } else {
            ("", "")
        };
        let survey = self
            .machine
            .as_ref()
            .map(|m| m.summary())
            .or_else(|| self.profiles.as_ref().map(|p| p.summary()))
            .map(|s| format!("<pre>{}</pre>", escape(&s)))
            .unwrap_or_default();
        let note = if self.full() { wide::NOTE } else { "" };
        let mut out = format!(
            "<strong>{}</strong>{survey}<p>{location}{note}</p><p>HKLM · computer. HKCU · user.{sid_legend} Text without variable expansion.</p><table><thead><tr><th>Byte</th><th>Scope</th>{sid_header}{key_header}{view_header}<th>Name</th><th>Type</th><th>State</th><th>Data bytes</th><th>Content</th></tr></thead><tbody>",
            self.heading()
        );
        for Record(e) in &self.records {
            let view_cell = e
                .view_bits
                .map(|b| format!("<td>{b}</td>"))
                .unwrap_or_default();
            let sid_cell = e
                .sid
                .as_ref()
                .map(|s| format!("<td>{}</td>", escape(s)))
                .unwrap_or_default();
            let key_cell = e
                .key
                .as_ref()
                .map(|k| format!("<td>{}</td>", escape(k)))
                .unwrap_or_default();
            out.push_str(&format!("<tr><td>{}</td><td>{}</td>{sid_cell}{key_cell}{view_cell}<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td></tr>",e.offset,escape(&e.hive),escape(e.shown_name()),escape(&e.value_type),e.label(),e.data_bytes,escape(e.data.as_deref().unwrap_or_default())));
        }
        out.push_str("</tbody></table>");
        out
    }
}

#[test]
fn rejects_every_truncation_and_trailing_data() {
    for profile in [RunSample::Legacy, RunSample::Keys, RunSample::Views] {
        let mut raw = vec![0; HEADER + MAX_ROWS * profile.width()];
        raw[..8].copy_from_slice(b"DFRN0001");
        if matches!(profile, RunSample::Views) {
            raw[7] = b'3';
        } else if matches!(profile, RunSample::Keys) {
            raw[7] = b'2';
        }
        raw[8] = MAX_ROWS as u8;
        for (i, row) in raw[HEADER..].chunks_exact_mut(profile.width()).enumerate() {
            if row.len() == VIEWS_WIDTH {
                row[KEYS_WIDTH] = 64;
            }
            if row.len() >= KEYS_WIDTH {
                row[WIDTH] = 2;
            }
            row[0] = 1;
            row[4] = 1;
            row[12..14].copy_from_slice(format!("{i:02}").as_bytes());
        }
        assert!(profile.parse(&raw).is_ok());
        for end in 0..raw.len() {
            assert!(profile.parse(&raw[..end]).is_err());
        }
        raw.push(0);
        assert!(profile.parse(&raw).is_err());
    }
}
