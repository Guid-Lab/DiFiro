//! RAW-07. Resident ATTRIBUTE_LIST, one cluster per DATA segment in this
//! synthetic layout. Each mapping starts at LCN zero, even in an extension.
use super::{Entry, SIZE, attributes, dword, quad, word};
use crate::{Result, ensure, hash};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

pub(super) const LIST: &str = "RAW [list] Inconsistent attribute list";
const LINK: &str = "RAW [link] Record or attribute reference does not match";
const PART: &str = "RAW [segment] Inconsistent data fragment in the record";

#[derive(Debug, Serialize)]
pub struct AttributeList {
    pub list_bytes: usize,
    pub list_sha256: String,
    pub declared_bytes: usize,
    pub segments: Vec<Segment>,
    pub missing_records: Vec<MissingRecord>,
    pub value_sha256: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct MissingRecord {
    pub vcn: usize,
    pub record: usize,
    pub sequence: u16,
    pub instance: u16,
}

#[derive(Debug, Serialize)]
pub struct Segment {
    pub vcn: usize,
    pub record: usize,
    pub sequence: u16,
    pub instance: u16,
    pub record_offset_in_volume: usize,
    pub record_sha256: String,
    pub attribute_offset_in_record: usize,
    pub lcn: usize,
    pub value_bytes: usize,
    pub value_sha256: String,
}

impl AttributeList {
    pub fn complete(&self) -> bool {
        self.value_sha256.is_some()
    }

    pub(super) fn read(
        base: &Entry,
        [list, name, head]: [Vec<u8>; 3],
        mut extensions: BTreeMap<usize, &[u8; SIZE]>,
        volume: &[u8],
        table: Range<usize>,
    ) -> Result<Self> {
        let entries = &list[24..];
        ensure(
            dword(&list, 0) == 32
                && list[8] == 0
                && list[9] == 0
                && word(&list, 12) == 0
                && word(&list, 20) == 24
                && dword(&list, 16) == entries.len()
                && entries.len() >= 96
                && entries.len().is_multiple_of(32)
                && word(&list, 14) != word(&name, 14)
                && word(&list, 14) != word(&head, 14)
                && word(&name, 14) != word(&head, 14),
            LIST,
        )?;
        let clusters = entries.len() / 32 - 1;
        ensure(
            head.len() == 72
                && quad(&head, 40) == (clusters * SIZE) as u64
                && quad(&head, 48) == quad(&head, 56)
                && (((clusters - 1) * SIZE + 1) as u64..=(clusters * SIZE) as u64)
                    .contains(&quad(&head, 48)),
            PART,
        )?;
        let declared_bytes = quad(&head, 48) as usize;
        let mut segments = Vec::new();
        let mut missing_records = Vec::new();
        let mut records = BTreeSet::new();
        let mut used = BTreeSet::new();
        let mut digest = Sha256::new();
        for (index, e) in entries.as_chunks::<32>().0.iter().enumerate() {
            ensure(word(e, 4) == 32 && e[6] == 0, LIST)?;
            let reference = quad(e, 16);
            // The lab convention stores the local instance in bytes 24..26.
            let instance = word(e, 24);
            if index == 0 {
                ensure(
                    dword(e, 0) == 48
                        && quad(e, 8) == 0
                        && reference == base.reference()
                        && instance == word(&name, 14),
                    LIST,
                )?;
                continue;
            }
            let vcn = index - 1;
            ensure(dword(e, 0) == 128 && quad(e, 8) == vcn as u64, LIST)?;
            let record = (reference & 0xffff_ffff_ffff) as usize;
            let sequence = word(e, 22);
            ensure(
                record >= 16
                    && record < table.len() / SIZE
                    && sequence != 0
                    && records.insert(record),
                LINK,
            )?;
            let pos = table.start + record * SIZE;
            let raw = &volume[pos..pos + SIZE];
            let extension;
            let (a, offset) = if vcn == 0 {
                ensure(reference == base.reference(), LINK)?;
                (&head, 56 + list.len() + name.len())
            } else {
                if raw.iter().all(|&b| b == 0) {
                    missing_records.push(MissingRecord {
                        vcn,
                        record,
                        sequence,
                        instance,
                    });
                    continue;
                }
                ensure(
                    extensions.remove(&record).is_some()
                        && word(raw, 22) == 1
                        && word(raw, 16) == sequence
                        && quad(raw, 32) == base.reference(),
                    LINK,
                )?;
                extension = attributes(raw, record, base.reference())?;
                ensure(extension.len() == 1, PART)?;
                (&extension[0], 56)
            };
            ensure(
                a.len() == 72
                    && dword(a, 0) == 128
                    && a[8] == 1
                    && a[9] == 0
                    && word(a, 12) == 0
                    && word(a, 14) == instance
                    && quad(a, 16) == vcn as u64
                    && quad(a, 24) == vcn as u64
                    && word(a, 32) == 64
                    && word(a, 34) == 0
                    && a[64..66] == [0x11, 1]
                    && (1..=127).contains(&a[66])
                    && a[67] == 0,
                PART,
            )?;
            let lcn = usize::from(a[66]);
            ensure(
                lcn < volume.len() / SIZE && !table.contains(&(lcn * SIZE)) && used.insert(lcn),
                PART,
            )?;
            let value_bytes = SIZE.min(declared_bytes - vcn * SIZE);
            let bytes = &volume[lcn * SIZE..lcn * SIZE + value_bytes];
            digest.update(bytes);
            segments.push(Segment {
                vcn,
                record,
                sequence,
                instance,
                record_offset_in_volume: pos,
                record_sha256: hash(raw),
                attribute_offset_in_record: offset,
                lcn,
                value_bytes,
                value_sha256: hash(bytes),
            });
        }
        ensure(extensions.is_empty(), LINK)?;
        let value_sha256 = missing_records
            .is_empty()
            .then(|| format!("{:x}", digest.finalize()));
        Ok(Self {
            list_bytes: entries.len(),
            list_sha256: hash(entries),
            declared_bytes,
            segments,
            missing_records,
            value_sha256,
        })
    }
    pub(super) fn text(&self) -> String {
        let mut text = match &self.value_sha256 {
            Some(sum) => format!("\r\nList complete in the reference · data SHA-256 {sum}"),
            None => "\r\nPartial result. No checksum of the whole file.".into(),
        };
        text.push_str(&format!(
            "\r\nList {} B · SHA-256 {} · {} B of data declared",
            self.list_bytes, self.list_sha256, self.declared_bytes
        ));
        for m in &self.missing_records {
            text.push_str(&format!(
                "\r\nMissing record {} · sequence {} · attribute {} · VCN {}",
                m.record, m.sequence, m.instance, m.vcn
            ));
        }
        for s in &self.segments {
            text.push_str(&format!("\r\nVCN {} → LCN {} · record {} · sequence {} · attribute {} · data {} B\r\nRecord SHA-256 {}\r\nFragment SHA-256 {}",s.vcn,s.lcn,s.record,s.sequence,s.instance,s.value_bytes,s.record_sha256,s.value_sha256));
        }
        text
    }
}
