//! DLL-03. Compare two native snapshots bracketing an independent lab census.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PROFILE: &str = "library-x64-sample-v1";
const HEADER: usize = 64;
const LIMIT: usize = 128;
pub(crate) struct X64;
impl Module for X64 {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "x64 modules · own lab process",
            format: "DFLX0001",
            structure: "library_x64_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            (HEADER + 24..=HEADER + 24 * LIMIT).contains(&p.size)
                && p.size.is_multiple_of(8)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DFLX0001 frame with name and SHA-256 without REGF fields is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "Invalid x64 frame length")?;
        parse(raw).map(Box::new).map(Inspection::X64)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    pid: u32,
    creation_filetime: String,
    creation_utc: String,
    start_filetime: String,
    start_utc: String,
    end_filetime: String,
    end_utc: String,
    #[serde(deserialize_with = "crate::modules::object")]
    before: List,
    #[serde(deserialize_with = "crate::modules::object")]
    reference: List,
    #[serde(deserialize_with = "crate::modules::object")]
    after: List,
    stable: bool,
    consistent: bool,
    only_before: Vec<String>,
    only_reference: Vec<String>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    offset: usize,
    count: usize,
    sha256: String,
    bases: Vec<String>,
}
impl List {
    fn set(&self) -> BTreeSet<&String> {
        self.bases.iter().collect()
    }
}
fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() >= HEADER && raw.starts_with(b"DFLX0001"),
        "Invalid DFLX0001 header",
    )?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let tick = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let (pid, created, start, end) = (word(8), tick(16), tick(32), tick(40));
    ensure(
        pid != 0 && pid == word(12) && created != 0 && created == tick(24),
        "x64 process identity does not match",
    )?;
    ensure(
        created <= start && start <= end && word(60) == 0x8664,
        "Invalid attempt time or architecture",
    )?;
    let mut cursor = HEADER;
    let mut read = |i| -> Result<List> {
        let count = word(i) as usize;
        let offset = cursor;
        ensure(
            (1..=LIMIT).contains(&count) && offset + 8 * count <= raw.len(),
            "Incomplete or empty x64 list",
        )?;
        cursor += 8 * count;
        let bytes = &raw[offset..cursor];
        let mut seen = BTreeSet::new();
        let mut bases = Vec::with_capacity(count);
        for &chunk in bytes.as_chunks::<8>().0 {
            let addr = u64::from_le_bytes(chunk);
            ensure(
                addr != 0 && addr.is_multiple_of(4096) && seen.insert(addr),
                "Invalid or repeated module base",
            )?;
            bases.push(format!("0x{addr:016X}"));
        }
        Ok(List {
            offset,
            count,
            sha256: crate::hash(bytes),
            bases,
        })
    };
    let (before, reference, after) = (read(48)?, read(52)?, read(56)?);
    ensure(cursor == raw.len(), "Excess bytes in x64 list")?;
    let (a, b) = (before.set(), reference.set());
    let stable = a == after.set();
    let consistent = stable && a == b;
    let diff = |x: &BTreeSet<&String>, y: &BTreeSet<&String>| {
        x.difference(y).copied().cloned().collect::<Vec<_>>()
    };
    let (only_before, only_reference) = (diff(&a, &b), diff(&b, &a));
    Ok(Snapshot {
        schema: "difiro.library_x64/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        pid,
        creation_filetime: created.to_string(),
        creation_utc: crate::clock::utc(created)?,
        start_filetime: start.to_string(),
        start_utc: crate::clock::utc(start)?,
        end_filetime: end.to_string(),
        end_utc: crate::clock::utc(end)?,
        before,
        reference,
        after,
        stable,
        consistent,
        only_before,
        only_reference,
    })
}
impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let state = if !self.stable {
            "unstable list"
        } else if self.consistent {
            "addresses match"
        } else {
            "discrepancy"
        };
        let mut s = format!(
            "x64 modules · {state}\nPID {} · creation {} · measurement {} to {}",
            self.pid, self.creation_utc, self.start_utc, self.end_utc
        );
        for (label, list) in [
            ("Toolhelp A", &self.before),
            ("PSAPI", &self.reference),
            ("Toolhelp B", &self.after),
        ] {
            s.push_str(&format!(
                "\n{label} · {} · {}",
                list.count,
                list.bases.join(" ")
            ));
        }
        s.push_str(&format!("\nOnly in A relative to PSAPI · {} · only in PSAPI relative to A · {}\nTest of the tool's own process from the EXE. Completeness and origin unconfirmed.",self.only_before.len(),self.only_reference.len()));
        s
    }
    pub(crate) fn html(&self) -> String {
        let mut s = format!(
            "<pre style=\"white-space:pre-wrap\">{}</pre><p>DFLX0001 · source.bin · PID from 8 and 12, FILETIME times from 16, counts from 48, architecture from 60. Addresses of 8 B each in read order.</p>",
            crate::report::escape(&self.summary())
        );
        for (label, list) in [
            ("Toolhelp A", &self.before),
            ("PSAPI", &self.reference),
            ("Toolhelp B", &self.after),
        ] {
            s.push_str(&format!(
                "<p>{label} · byte {} · SHA-256 <code>{}</code></p>",
                list.offset, list.sha256
            ));
        }
        s
    }
}
