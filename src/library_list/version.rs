//! DLL-06. Only bytes from the checked copy. No loader, file lookup or MUI fallback.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "library-version-sample-v1";
pub(crate) struct LibraryVersion;

impl Module for LibraryVersion {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL version · lab copy",
            format: "PE",
            structure: "library_version_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            (1..=16 * 1024 * 1024).contains(&p.size)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DLL copy up to 16 MiB with name and SHA-256 without REGF fields is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "DLL copy size does not match")?;
        // A bad resource is an observation about a copy, not a failed copy.
        let (state, version, label) = match parse(raw) {
            Ok(v) => {
                let label = format!(
                    "{} · {} · language {} · resource from {} ({} B) · version fields from {}",
                    v.file_version,
                    v.format,
                    v.language,
                    v.resource_offset,
                    v.resource_size,
                    v.version_offset
                );
                ("read", Some(Version(v)), label)
            }
            Err(e) => (e.code(), None, e.label().to_owned()),
        };
        Ok(Inspection::LibraryVersion(Box::new(Snapshot {
            schema: "difiro.library_version/1".into(),
            source_kind: "synthetic_unconfirmed".into(),
            copy_sha256: crate::hash(raw),
            state: state.into(),
            version,
            summary: format!(
                "DLL version · {label} · synthetic sample. Origin and match with memory unconfirmed."
            ),
        })))
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    copy_sha256: String,
    state: String,
    #[serde(deserialize_with = "Option::deserialize")]
    version: Option<Version>,
    summary: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Version(#[serde(deserialize_with = "object")] Fixed);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fixed {
    format: String,
    language: u16,
    resource_offset: usize,
    resource_size: usize,
    pub(crate) version_offset: usize,
    pub(crate) file_version: String,
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        self.summary.clone()
    }
    pub(crate) fn html(&self) -> String {
        format!(
            "<p>{}</p><p>source.bin · positions from zero · SHA-256 <code>{}</code>. Only the fixed file version fields of VS_FIXEDFILEINFO. Strings and product version are out of scope.</p>",
            crate::report::escape(&self.summary),
            self.copy_sha256
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Issue {
    Image,
    Resource,
    Missing,
    Unsupported,
}
use Issue::*;
type Parsed<T> = std::result::Result<T, Issue>;

impl Issue {
    fn code(self) -> &'static str {
        match self {
            Image => "invalid_pe",
            Resource => "invalid_resource",
            Missing => "absent",
            Unsupported => "unsupported",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Image => "invalid or incomplete DLL PE image",
            Resource => "damaged version resource or resource directory",
            Missing => "no version resource",
            Unsupported => "layout outside the read scope",
        }
    }
}

use super::pe::{self, dword, span, word};

// Require the whole resource directory to map uniquely to file-backed data.
// Section names are irrelevant. Never interpret an RVA as a file offset.
fn resources(raw: &[u8], sections: &[u8], headers: usize, rva: u32, size: u32) -> Parsed<usize> {
    if (rva, size) == (0, 0) {
        return Err(Missing);
    }
    let end = rva.checked_add(size).ok_or(Resource)?;
    if (rva as usize) < headers || size < 16 || !rva.is_multiple_of(4) {
        return Err(Resource);
    }
    let mut found = None;
    for s in sections.as_chunks::<40>().0 {
        let va = dword(s, 12);
        let virtual_size = dword(s, 8);
        let disk = dword(s, 16);
        let start = dword(s, 20) as usize;
        let limit = va.checked_add(virtual_size.max(disk)).ok_or(Image)?;
        if disk != 0 && (start < headers || span(raw, start, disk as usize).is_none()) {
            return Err(Image);
        }
        if va >= end || limit <= rva {
            continue;
        }
        if found.is_some() || rva < va || end - va > disk.min(virtual_size) {
            return Err(Resource);
        }
        let base = start + (rva - va) as usize;
        if !base.is_multiple_of(4) {
            return Err(Resource);
        }
        found = Some(base);
    }
    found.ok_or(Resource)
}

const DIR: u32 = 1 << 31;
// At most three levels. Parents and children may never overlap along this path.
fn entry(table: &[u8], pos: usize, level: usize) -> Parsed<(u16, usize)> {
    let h = span(table, pos, 16).ok_or(Resource)?;
    let named = word(h, 12) as usize;
    let count = word(h, 14) as usize;
    let rows = span(table, pos + 16, 8 * (named + count)).ok_or(Resource)?;
    if level != 0 && (named != 0 || count > 1) {
        return Err(Unsupported);
    }
    let mut prev = None;
    let mut selected = None;
    for (i, row) in rows.as_chunks::<8>().0.iter().enumerate() {
        let id = dword(row, 0);
        if i < named {
            if id & DIR == 0 {
                return Err(Resource);
            }
            continue;
        }
        let id = u16::try_from(id).map_err(|_| Resource)?;
        if prev.is_some_and(|p| p >= id) {
            return Err(Resource);
        }
        prev = Some(id);
        if level == 0 && id != 16 {
            continue;
        }
        if level == 1 && id != 1 {
            return Err(Unsupported);
        }
        let link = dword(row, 4);
        let next = (link & !DIR) as usize;
        if (link & DIR != 0) != (level < 2)
            || next < pos + 16 + rows.len()
            || !next.is_multiple_of(4)
        {
            return Err(Resource);
        }
        selected = Some((id, next));
    }
    selected.ok_or(if level == 0 { Missing } else { Resource })
}

/// Reuse DLL-06 on a bounded offline copy. A missing resource is distinct
/// from a malformed image or an unsupported resource layout.
pub(crate) fn fixed_version(raw: &[u8]) -> Result<Option<Fixed>> {
    match parse(raw) {
        Ok(v) => Ok(Some(v)),
        Err(Missing) => Ok(None),
        Err(issue) => Err(crate::Error::Invalid(issue.label().into())),
    }
}

fn parse(raw: &[u8]) -> Parsed<Fixed> {
    let pe::Headers {
        format,
        opt,
        dirs,
        available,
        headers,
        sections,
        ..
    } = pe::read(raw).map_err(|e| match e {
        pe::Error::Image => Image,
        pe::Error::Unsupported => Unsupported,
    })?;
    if available <= 2 {
        return Err(Missing);
    }
    let rva = dword(opt, dirs + 16);
    let size = dword(opt, dirs + 20);
    let base = resources(raw, sections, headers, rva, size)?;
    let table = span(raw, base, size as usize).ok_or(Resource)?;
    let (_, names) = entry(table, 0, 0)?;
    let (_, languages) = entry(table, names, 1)?;
    let (language, leaf) = entry(table, languages, 2)?;
    let data = span(table, leaf, 16).ok_or(Resource)?;
    let start = dword(data, 0).checked_sub(rva).ok_or(Resource)? as usize;
    let length = dword(data, 4) as usize;
    if start < leaf + 16 || !start.is_multiple_of(4) || dword(data, 12) != 0 || length < 92 {
        return Err(Resource);
    }
    let block = span(table, start, length).ok_or(Resource)?;
    if usize::from(word(block, 0)) != length
        || word(block, 2) != 52
        || word(block, 4) != 0
        || block[6..40] != *b"V\0S\0_\0V\0E\0R\0S\0I\0O\0N\0_\0I\0N\0F\0O\0\0\0\0\0"
        || dword(block, 40) != 0xfeef04bd
        || dword(block, 44) != 0x10000
    {
        return Err(Resource);
    }
    // Bound optional top-level children. Do not interpret localized strings.
    let mut child = 92;
    while child < length {
        let h = span(block, child, 6).ok_or(Resource)?;
        let n = word(h, 0) as usize;
        if n < 8 || n > length - child {
            return Err(Resource);
        }
        child = (child + n).next_multiple_of(4);
    }
    let file_version = format!(
        "{}.{}.{}.{}",
        word(block, 50),
        word(block, 48),
        word(block, 54),
        word(block, 52)
    );
    Ok(Fixed {
        format: format.into(),
        language,
        resource_offset: base + start,
        resource_size: length,
        version_offset: base + start + 48,
        file_version,
    })
}

#[test]
fn bounded_offsets_and_depth() {
    let mut table = [0; 88];
    for (pos, id) in [(0, 16), (24, 1), (48, 0)] {
        table[pos + 14] = 1;
        table[pos + 16] = id;
        table[pos + 20] = (pos + 24) as u8;
        if pos < 48 {
            table[pos + 23] = 128;
        }
        for end in 0..pos + 24 {
            assert_eq!(entry(&table[..end], pos, pos / 24), Err(Resource));
        }
        assert_eq!(entry(&table, pos, pos / 24), Ok((id as u16, pos + 24)));
        for link in [0, 1, 16, DIR, DIR + pos as u32, u32::MAX] {
            table[pos + 20..pos + 24].copy_from_slice(&link.to_le_bytes());
            assert!(entry(&table, pos, pos / 24).is_err());
        }
    }
}

#[test]
fn resource_needs_unique_backing() {
    let mut section = [0; 40];
    section[9] = 1;
    section[13] = 16;
    section[17] = 1;
    section[21] = 1;
    let raw = [0; 512];
    assert_eq!(resources(&raw, &section, 256, 4096, 256), Ok(256));
    assert_eq!(
        resources(&raw, &section.repeat(2), 256, 4096, 256),
        Err(Resource)
    );
    for (va, size) in [
        (4096, 257),
        (4095, 256),
        (4097, 16),
        (u32::MAX, 16),
        (4096, u32::MAX),
    ] {
        assert_eq!(resources(&raw, &section, 256, va, size), Err(Resource));
    }
    for end in 0..512 {
        assert!(resources(&raw[..end], &section, 256, 4096, 256).is_err());
    }
}
