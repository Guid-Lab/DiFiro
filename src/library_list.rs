//! DI-006k. Synthetic records only. Never resolve a name or dereference a base.
pub mod base;
pub mod binding;
pub mod files;
mod pe;
pub mod search;
pub mod signature;
pub mod version;
pub mod visibility;
pub mod x64;
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "library-list-sample-v1";
const HEADER: usize = 28;
const WIDTH: usize = 140;
const MAX_ROWS: usize = 24;
pub(crate) const LOCATION: &str = "DFLL0001 · source.bin · PID from byte 12, timestamp from 16, FILETIME from 20. Positions counted from zero. Last address inclusive.";
const WARNING: &str = "Synthetic sample. Process identity and completeness of the DLL list unconfirmed. Library files were not checked.";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    pid: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    creation_filetime: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    creation_utc: Option<String>,
    records: Vec<Record>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    offset: usize,
    name: String,
    base: String,
    size_bytes: u32,
    last_address: String,
    repeated_name: bool,
}

pub(crate) struct LibrarySample;
impl Module for LibrarySample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL libraries · synthetic list for one process",
            format: "DFLL0001",
            structure: "library_list_v1",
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
            "A DLL sample requires a name and SHA-256 without REGF fields",
        )?;
        ensure(valid_size(p.size), "Disallowed DLL list size")
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("DLL list missing".into()))?;
        ensure(raw.len() == p.size, "DLL list size does not match")?;
        parse(raw).map(Inspection::Libraries)
    }
}

fn valid_size(size: usize) -> bool {
    (HEADER + WIDTH..=HEADER + MAX_ROWS * WIDTH).contains(&size)
        && (size - HEADER).is_multiple_of(WIDTH)
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()) && raw.starts_with(b"DFLL0001"),
        "Invalid DLL list format",
    )?;
    let number = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("DWORD"));
    let count = number(&raw[8..12]) as usize;
    ensure(
        count == (raw.len() - HEADER) / WIDTH,
        "Library count does not match",
    )?;
    let pid = number(&raw[12..16]);
    ensure(pid != 0, "Process PID missing")?;
    let ticks = u64::from_le_bytes(raw[20..HEADER].try_into().expect("FILETIME"));
    let time = match number(&raw[16..20]) {
        0 if ticks == 0 => None,
        1 => Some(ticks),
        _ => return Err(Error::Invalid("Inconsistent process timestamp".into())),
    };
    let mut records: Vec<Record> = Vec::with_capacity(count);
    let mut ranges = Vec::with_capacity(count);
    for (i, row) in raw[HEADER..].as_chunks::<WIDTH>().0.iter().enumerate() {
        let base = u64::from_le_bytes(row[..8].try_into().expect("base"));
        let size_bytes = number(&row[8..12]);
        ensure(base != 0 && size_bytes != 0, "Zero DLL address or size")?;
        let last = base
            .checked_add(u64::from(size_bytes) - 1)
            .ok_or_else(|| Error::Invalid("DLL range exceeds 64 bits".into()))?;
        ensure(
            ranges.iter().all(|&(lo, hi)| last < lo || base > hi),
            "Repeated or overlapping DLL range",
        )?;
        ranges.push((base, last));
        let name = crate::process_list::image_name(&row[12..])?;
        ensure(
            name.len() > 4 && name.to_ascii_lowercase().ends_with(".dll"),
            "Name outside the DLL profile",
        )?;
        let mut repeated_name = false;
        for Record(previous) in &mut records {
            if previous.name == name {
                previous.repeated_name = true;
                repeated_name = true;
            }
        }
        records.push(Record(Entry {
            offset: HEADER + i * WIDTH,
            name,
            base: format!("0x{base:016X}"),
            size_bytes,
            last_address: format!("0x{last:016X}"),
            repeated_name,
        }));
    }
    Ok(Snapshot {
        schema: "difiro.library_list/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        pid,
        creation_filetime: time.map(|v| v.to_string()),
        creation_utc: time.map(crate::clock::utc).transpose()?,
        records,
    })
}

impl Snapshot {
    fn heading(&self) -> String {
        let time = match (&self.creation_utc, &self.creation_filetime) {
            (Some(utc), Some(raw)) => format!("{utc} · FILETIME {raw}"),
            _ => "Creation time missing".into(),
        };
        format!(
            "PID {} · DLL {} · {time}. {WARNING}",
            self.pid,
            self.records.len()
        )
    }

    pub(crate) fn summary(&self) -> String {
        let mut out = self.heading();
        for Record(e) in &self.records {
            out.push_str(&format!(
                "\n{} · {} to {} · {} B · byte {}{}",
                e.name,
                e.base,
                e.last_address,
                e.size_bytes,
                e.offset,
                if e.repeated_name {
                    " · Repeated name"
                } else {
                    ""
                }
            ));
        }
        out
    }

    pub(crate) fn html(&self) -> String {
        self.render_html(LOCATION)
    }
    fn render_html(&self, location: &str) -> String {
        let mut out = format!(
            "<strong>{}</strong><p>{location}</p><table><thead><tr><th>Byte</th><th>DLL name</th><th>Base</th><th>Size in B</th><th>Last address</th><th>Repeated name</th></tr></thead><tbody>",
            crate::report::escape(&self.heading())
        );
        for Record(e) in &self.records {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e.offset,
                crate::report::escape(&e.name),
                e.base,
                e.size_bytes,
                e.last_address,
                if e.repeated_name { "Yes" } else { "No" }
            ));
        }
        out.push_str("</tbody></table>");
        out
    }
}

#[test]
fn rejects_every_truncation_and_trailing_data() {
    let mut raw = vec![0; HEADER + MAX_ROWS * WIDTH];
    raw[..8].copy_from_slice(b"DFLL0001");
    raw[8] = MAX_ROWS as u8;
    raw[12] = 1;
    for (i, row) in raw[HEADER..]
        .as_chunks_mut::<WIDTH>()
        .0
        .iter_mut()
        .enumerate()
    {
        row[0] = (i + 1) as u8;
        row[8] = 1;
        row[12..22].copy_from_slice(b"a\0.\0d\0l\0l\0");
    }
    assert!(parse(&raw).is_ok());
    for end in 0..raw.len() {
        assert!(parse(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(parse(&raw).is_err());
}
