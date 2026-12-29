//! MFT-12. One operator-selected pair of USN_RECORD_V2 records, one FILE.
//! The journal supplies no transaction ID. Report consistency, not causality.
use super::{FileReference, FileSegment, Journal, Manifest, volume};
use crate::{Result, ensure, hash};
use serde::Serialize;
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub struct Rename {
    pub offset_in_image: u64,
    pub length_bytes: u64,
    pub sha256: String,
    pub journal: Journal,
    pub observations: Vec<Observation>,
    pub matched_instance: Option<u16>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Observation {
    pub offset_in_range: usize,
    pub file: FileReference,
    pub parent: FileReference,
    #[serde(serialize_with = "serialize_usn")]
    pub usn: i64,
    pub name: String,
}

// Preserve signed 64-bit offsets in JSON readers using floating point.
fn serialize_usn<S: serde::Serializer>(n: &i64, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(n)
}

fn number(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

// Called only after checking V2.0 layout and filename bounds.
fn observation(b: &[u8], offset: usize) -> std::result::Result<Observation, &'static str> {
    let reference = |at: usize| FileReference {
        record: u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) & 0xffff_ffff_ffff,
        sequence: number(b, at + 6),
    };
    let start = usize::from(number(b, 58));
    let len = usize::from(number(b, 56));
    if len > 510 {
        return Err("name_length");
    }
    let units: Vec<_> = b[start..start + len]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let name = String::from_utf16(&units).map_err(|_| "name_utf16")?;
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\'))
        || matches!(name.as_str(), "." | "..")
    {
        return Err("invalid_name");
    }
    Ok(Observation {
        offset_in_range: offset,
        file: reference(8),
        parent: reference(16),
        usn: i64::from_le_bytes(b[24..32].try_into().unwrap()),
        name,
    })
}

impl Rename {
    fn compare(&self, segment: &FileSegment) -> std::result::Result<u16, &'static str> {
        let j = &self.journal;
        if !j.changes_complete() {
            return Err("incomplete_changes");
        }
        let [a, b] = j.records.as_slice() else {
            return Err("expected_two_records");
        };
        let [old, new] = self.observations.as_slice() else {
            return Err("expected_v2");
        };
        // A combined mask may summarize earlier operations. Do not select one.
        let first = a.change.as_ref().ok_or("incomplete_changes")?;
        let second = b.change.as_ref().ok_or("incomplete_changes")?;
        if first.reason_mask != 0x1000 || second.reason_mask != 0x2000 {
            return Err("rename_order_or_mask");
        }
        if first.timestamp.as_ref().and_then(|t| t.utc.as_ref())
            > second.timestamp.as_ref().and_then(|t| t.utc.as_ref())
        {
            return Err("timestamp_regression");
        }
        if old.usn < 0 || old.usn.checked_add(a.length_bytes as i64) != Some(new.usn) {
            return Err("noncontiguous_usn");
        }
        if old.file != new.file || old.file.sequence == 0 {
            return Err("different_reference");
        }
        if old.parent.sequence == 0
            || new.parent.sequence == 0
            || (old.parent.record == new.parent.record
                && old.parent.sequence != new.parent.sequence)
        {
            return Err("parent_sequence");
        }
        if old.name == new.name && old.parent == new.parent {
            return Err("unchanged_name");
        }
        let header = segment.header.as_ref().ok_or("uncertain_record")?;
        if !header.in_use {
            return Err("inactive_record");
        }
        if u64::from(header.record) != new.file.record || header.sequence != new.file.sequence {
            return Err("file_reference_mismatch");
        }
        let names = segment
            .names
            .as_ref()
            .filter(|n| n.issue.is_none())
            .ok_or("uncertain_names")?;
        let mut matches = names
            .entries
            .iter()
            .filter(|e| e.name == new.name && e.parent == new.parent);
        let hit = matches.next().ok_or("new_name_not_found")?;
        if matches.next().is_some()
            || names
                .entries
                .iter()
                .any(|e| e.name == old.name && e.parent == old.parent)
        {
            return Err("ambiguous_links");
        }
        Ok(hit.instance)
    }

    pub(super) fn text(&self) -> String {
        let mut text = format!(
            "\r\nUSN range from {} B in the image · {} B · SHA-256 {}",
            self.offset_in_image, self.length_bytes, self.sha256
        );
        text.push_str(&self.journal.text(true));
        for o in &self.observations {
            write!(
                text,
                "\r\n+{} B · USN {} · FILE {}:{} · parent {}:{} · {:?}",
                o.offset_in_range,
                o.usn,
                o.file.record,
                o.file.sequence,
                o.parent.record,
                o.parent.sequence,
                o.name
            )
            .unwrap();
        }
        if let Some(id) = self.matched_instance {
            write!(
                text,
                "\r\nName pair and FILE_NAME no. {id} match. A match does not prove a single operation."
            )
            .unwrap();
        } else {
            write!(
                text,
                "\r\nNo reliable name pair · {}",
                self.issue.unwrap_or("unknown")
            )
            .unwrap();
        }
        text
    }
}

impl Manifest {
    pub(super) fn decode_rename(&mut self, image: &[u8], offset: u64, length: u64) -> Result<()> {
        ensure(
            length <= 4096,
            "MFT [rename_length] USN range exceeds 4096 B",
        )?;
        let bytes = volume(image, offset, length)?;
        ensure(
            offset >= self.end_exclusive || offset + length <= self.offset_bytes,
            "MFT [rename_overlap] FILE and USN ranges overlap",
        )?;
        let segment =
            FileSegment::check_names(volume(image, self.offset_bytes, self.length_bytes)?)?;
        let mut rename = Rename {
            offset_in_image: offset,
            length_bytes: length,
            sha256: hash(bytes),
            journal: Journal::changes(bytes),
            observations: Vec::new(),
            matched_instance: None,
            issue: None,
        };
        for r in &rename.journal.records {
            if r.major == 2 && r.issue.is_none() {
                let at = r.offset_in_range;
                match observation(&bytes[at..at + r.length_bytes], at) {
                    Ok(o) => rename.observations.push(o),
                    Err(issue) => rename.issue = Some(issue),
                }
            }
        }
        if rename.issue.is_none() {
            match rename.compare(&segment) {
                Ok(instance) => rename.matched_instance = Some(instance),
                Err(issue) => rename.issue = Some(issue),
            }
        }
        self.schema = "difiro.mft-rename/1";
        self.file_segment = Some(segment);
        self.rename = Some(rename);
        Ok(())
    }
}
