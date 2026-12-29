//! SVC-03. Replay a bounded transcript. No cursor is ever used as a file offset.
use super::{HEADER, MAX_ROWS, number};
use crate::{Error, Result, ensure, modules::object};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_PAGES: usize = 8;
const PREFIX: usize = 16;
const MORE: u32 = 234;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Page(#[serde(deserialize_with = "object")] Meta);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    offset: usize,
    resume_in: u32,
    resume_out: u32,
    status: u32,
    count: usize,
}

// Older schemas omit this field. Do not silently normalize an injected [] to absence.
pub(super) fn nonempty<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<Page>, D::Error> {
    let pages = Vec::<Page>::deserialize(d)?;
    if !(1..=MAX_PAGES).contains(&pages.len()) {
        return Err(serde::de::Error::custom("Invalid number of service pages"));
    }
    Ok(pages)
}

impl Page {
    pub(super) fn label(&self, n: usize) -> String {
        let p = &self.0;
        format!(
            "Page {n} · byte {} · cursor {} → {} · code {} · services {} · first record from byte {}",
            p.offset,
            p.resume_in,
            p.resume_out,
            p.status,
            p.count,
            p.offset + PREFIX
        )
    }
}

pub(super) fn valid_size(size: usize, width: usize, max: usize) -> bool {
    (1..=MAX_PAGES).any(|pages| {
        let start = HEADER + pages * PREFIX;
        (start + pages * width..=start + max * width).contains(&size)
            && (size - start).is_multiple_of(width)
    })
}

pub(super) fn read(raw: &[u8], count: usize, width: usize) -> Result<(Vec<Page>, Vec<usize>)> {
    ensure(
        (1..=MAX_PAGES).contains(&count),
        "Invalid number of service pages",
    )?;
    let mut pages = Vec::with_capacity(count);
    let mut offsets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut expected = 0;
    let mut pos = HEADER;
    for n in 1..=count {
        let invalid = |why: &str| Error::Invalid(format!("{why} (page {n}, byte {pos})"));
        let header = raw
            .get(pos..pos + PREFIX)
            .ok_or_else(|| invalid("Service page header missing"))?;
        let resume_in = number(&header[..4]);
        let resume_out = number(&header[4..8]);
        let status = number(&header[8..12]);
        let rows = number(&header[12..]) as usize;
        if resume_in != expected {
            return Err(invalid("Break in service cursor continuity"));
        }
        match status {
            MORE if resume_out == 0 || !seen.insert(resume_out) => {
                return Err(invalid("No progress or a cycle in the service cursor"));
            }
            MORE if n == count => return Err(invalid("Next service page missing")),
            0 if resume_out != 0 || n != count => {
                return Err(invalid("Inconsistent end of the service list"));
            }
            0 | MORE => (),
            _ => return Err(invalid("Unsupported service page code")),
        }
        if !(1..=MAX_ROWS - offsets.len()).contains(&rows) {
            return Err(invalid("Disallowed number of services on a page"));
        }
        let start = pos + PREFIX;
        let end = start + rows * width;
        if end > raw.len() {
            return Err(invalid("Truncated service page"));
        }
        offsets.extend((start..end).step_by(width));
        pages.push(Page(Meta {
            offset: pos,
            resume_in,
            resume_out,
            status,
            count: rows,
        }));
        expected = resume_out;
        pos = end;
    }
    ensure(pos == raw.len(), "Extra data after service pages")?;
    Ok((pages, offsets))
}

#[test]
fn bounded_pages_reject_all_short_prefixes() {
    use super::{ServiceSample, WIDE, parse};
    let mut raw = b"DFSL0003".to_vec();
    raw.extend((MAX_PAGES as u32).to_le_bytes());
    for i in 0..MAX_PAGES as u32 {
        let (next, status) = if i + 1 == MAX_PAGES as u32 {
            (0, 0)
        } else {
            (i + 1, MORE)
        };
        for n in [i, next, status, 4] {
            raw.extend(n.to_le_bytes());
        }
        for j in 0..4 {
            let mut row = [0; WIDE];
            row[0] = 16;
            row[4] = 1;
            row[16..18].copy_from_slice(&(0x4e00 + (4 * i + j) as u16).to_le_bytes());
            raw.extend(row);
        }
    }
    let check = |bytes: &[u8]| parse(bytes, &ServiceSample::Paged);
    assert_eq!(check(&raw).unwrap().records.len(), MAX_ROWS);
    for end in 0..raw.len() {
        assert!(check(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(check(&raw).is_err());
}

#[test]
fn state_sample_rejects_all_truncations() {
    use super::{ServiceSample, parse};
    let mut raw = b"DFSL0004".to_vec();
    raw.extend(8u32.to_le_bytes());
    for i in 0..8u32 {
        let next = (i + 1) % 8;
        for n in [i, next, if next == 0 { 0 } else { MORE }, 4] {
            raw.extend(n.to_le_bytes());
        }
        for j in 0..4 {
            let mut row = [0; 152];
            row[0] = 16;
            row[4] = 6;
            row[24..26].copy_from_slice(&(0x4e00 + (4 * i + j) as u16).to_le_bytes());
            raw.extend(row);
        }
    }
    let check = |bytes: &[u8]| parse(bytes, &ServiceSample::State);
    assert_eq!(check(&raw).unwrap().records.len(), MAX_ROWS);
    for end in 0..raw.len() {
        assert!(check(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(check(&raw).is_err());
}
#[test]
fn start_sample_rejects_all_truncations() {
    use super::{ServiceSample, parse};
    let mut raw = b"DFSL0005".to_vec();
    raw.extend(8u32.to_le_bytes());
    for i in 0..8u32 {
        let next = (i + 1) % 8;
        for n in [i, next, if next == 0 { 0 } else { MORE }, 4] {
            raw.extend(n.to_le_bytes());
        }
        for j in 0..4 {
            let mut row = [0; 168];
            row[0] = 16;
            row[4] = 6;
            row[156] = 2;
            row[24..26].copy_from_slice(&(0x4e00 + (4 * i + j) as u16).to_le_bytes());
            raw.extend(row);
        }
    }
    let check = |bytes: &[u8]| parse(bytes, &ServiceSample::Start);
    assert_eq!(check(&raw).unwrap().records.len(), MAX_ROWS);
    for end in 0..raw.len() {
        assert!(check(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(check(&raw).is_err());
}
