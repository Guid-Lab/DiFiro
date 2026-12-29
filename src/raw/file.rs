//! MFT-02/03. One operator-selected FILE segment, synthetic NTFS 3.1 layout.
//! The transfer protection stride is independent of the cluster size.
//! https://learn.microsoft.com/windows/win32/devnotes/multi-sector-header
//! https://learn.microsoft.com/windows/win32/devnotes/file-record-segment-header
use crate::{Result, ensure, hash};
use serde::Serialize;

mod export;
pub use export::{ExportRow, FileExport};
mod index;
pub use index::{DirectoryIndex, IndexEntry, IndexNode};
mod names;
pub use names::{FileName, Names};
mod sds;
pub use sds::{Protection, SdsEntry};
mod standard;
pub use standard::{StandardInfo, Times};

const STRIDE: usize = 512;
const USA: usize = 48;

#[derive(Debug, Serialize)]
pub struct FileSegment {
    pub stride_bytes: usize,
    pub array_offset: usize,
    pub stamp: u16,
    pub ends: Vec<EndWord>,
    pub issue: Option<&'static str>,
    pub restored_sha256: Option<String>,
    pub header: Option<Header>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard: Option<StandardInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub names: Option<Names>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<DirectoryIndex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection: Option<Protection>,
}

#[derive(Debug, Serialize)]
pub struct EndWord {
    pub offset_in_record: usize,
    pub observed: [u8; 2],
    pub saved: [u8; 2],
    pub matches: bool,
}

#[derive(Debug, Serialize)]
pub struct Header {
    pub record: u32,
    pub sequence: u16,
    pub flags: u16,
    pub in_use: bool,
    pub name_index: bool,
    pub first_attribute: usize,
    pub used_bytes: usize,
}

fn pair(b: &[u8], p: usize) -> [u8; 2] {
    [b[p], b[p + 1]]
}
pub(super) fn word(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes(pair(b, p))
}
pub(super) fn dword(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}

// Stop at the declared end. Never search slack for another candidate.
// Finish checking the chain before disclosing even a well-formed first value.
fn attributes(
    record: &[u8],
    mut at: usize,
    mut visit: impl FnMut(usize, u32, &[u8]) -> std::result::Result<(), &'static str>,
) -> std::result::Result<(), &'static str> {
    if record[32..40] != [0; 8] {
        return Err("extension_record");
    }
    while record.len() - at >= 8 {
        let rest = &record[at..];
        let kind = dword(rest, 0);
        if kind == u32::MAX {
            return if rest.len() == 8 {
                Ok(())
            } else {
                Err("attribute_end")
            };
        }
        let length = dword(rest, 4) as usize;
        if kind == 0 || length < 24 || !length.is_multiple_of(8) || length > rest.len() {
            return Err("attribute_bounds");
        }
        let a = &rest[..length];
        visit(at, kind, a)?;
        at += length;
    }
    Err("attribute_end")
}

enum Detail<'a> {
    Sds(u64, &'a [u8]),
    Header,
    Times,
    Names,
    Index,
}

impl FileSegment {
    pub(super) fn check(raw: &[u8]) -> Result<Self> {
        Self::decode(raw, Detail::Header)
    }

    pub(super) fn check_times(raw: &[u8]) -> Result<Self> {
        Self::decode(raw, Detail::Times)
    }

    pub(super) fn check_names(raw: &[u8]) -> Result<Self> {
        Self::decode(raw, Detail::Names)
    }

    pub(super) fn check_index(raw: &[u8]) -> Result<Self> {
        Self::decode(raw, Detail::Index)
    }

    pub(super) fn check_sds(raw: &[u8], offset: u64, stream: &[u8]) -> Result<Self> {
        Self::decode(raw, Detail::Sds(offset, stream))
    }
    fn decode(raw: &[u8], detail: Detail<'_>) -> Result<Self> {
        ensure(
            matches!(raw.len(), 1024 | 4096),
            "MFT [length] Specify one 1024 or 4096 B record",
        )?;
        ensure(
            &raw[..4] == b"FILE",
            "MFT [signature] FILE signature missing",
        )?;
        let n = raw.len() / STRIDE;
        // Exact profile bounds all later reads, even with a corrupt USA header.
        ensure(
            usize::from(word(raw, 4)) == USA && usize::from(word(raw, 6)) == n + 1,
            "MFT [array] Position or word count of the fixup array is outside the profile",
        )?;
        let stamp = word(raw, USA);
        let ends: Vec<_> = (1..=n)
            .map(|i| {
                let at = i * STRIDE - 2;
                EndWord {
                    offset_in_record: at,
                    observed: pair(raw, at),
                    saved: pair(raw, USA + 2 * i),
                    matches: word(raw, at) == stamp,
                }
            })
            .collect();
        let issue = if stamp == 0 {
            Some("zero_stamp")
        } else if ends.iter().any(|e| !e.matches) {
            Some("torn_record")
        } else {
            None
        };
        let mut segment = Self {
            stride_bytes: STRIDE,
            array_offset: USA,
            stamp,
            ends,
            issue,
            restored_sha256: None,
            header: None,
            standard: None,
            names: None,
            index: None,
            protection: if let Detail::Sds(offset, stream) = detail {
                Some(Protection::new(offset, stream))
            } else {
                None
            },
        };
        // No partial restoration or header interpretation on a torn transfer.
        if segment.issue.is_some() {
            return Ok(segment);
        }
        let mut fixed = raw.to_vec();
        for end in &segment.ends {
            let at = end.offset_in_record;
            fixed[at..at + 2].copy_from_slice(&end.saved);
        }
        let first = usize::from(word(&fixed, 20));
        let used = dword(&fixed, 24) as usize;
        let flags = word(&fixed, 22);
        let sequence = word(&fixed, 16);
        let in_use = flags & 1 != 0;
        if dword(&fixed, 28) as usize != fixed.len()
            || first != (USA + (n + 1) * 2).next_multiple_of(8)
            || !(first + 8..=fixed.len()).contains(&used)
            || !used.is_multiple_of(8)
        {
            segment.issue = Some("header_bounds");
        } else if flags & !3 != 0 {
            segment.issue = Some("unsupported_flags");
        } else if in_use && sequence == 0 {
            segment.issue = Some("active_zero_sequence");
        } else {
            segment.restored_sha256 = Some(hash(&fixed));
            match detail {
                Detail::Header => (),
                Detail::Sds(_, stream) => {
                    segment
                        .protection
                        .as_mut()
                        .unwrap()
                        .compare(&fixed[..used], first, stream)
                }
                Detail::Index => segment.index = Some(DirectoryIndex::read(&fixed[..used], first)),
                Detail::Times => segment.standard = Some(StandardInfo::read(&fixed[..used], first)),
                Detail::Names => segment.names = Some(Names::read(&fixed[..used], first)),
            }
            segment.header = Some(Header {
                record: dword(&fixed, 44),
                sequence,
                flags,
                in_use,
                name_index: flags & 2 != 0,
                first_attribute: first,
                used_bytes: used,
            });
        }
        Ok(segment)
    }

    pub(super) fn text(&self) -> String {
        use std::fmt::Write;
        let mut s = format!(
            "\r\nFILE · step {} B · array from {} B · update sequence number 0x{:04X}",
            self.stride_bytes, self.array_offset, self.stamp
        );
        for e in &self.ends {
            let [a, b] = e.observed;
            let [c, d] = e.saved;
            write!(s,"\r\n{} B from record start · in image {a:02X} {b:02X} · in array {c:02X} {d:02X} · {}",e.offset_in_record, if e.matches {"matches the update sequence number"} else {"does not match the update sequence number"}).unwrap();
        }
        if let (Some(h), Some(sum)) = (&self.header, &self.restored_sha256) {
            write!(s,"\r\nSHA-256 of the copy after fixup restoration {sum}\r\nNumber in header {} · sequence {} · flags 0x{:04X} · record {} · name index {}",
            h.record,h.sequence,h.flags,if h.in_use {"in use"}else{"free"}, if h.name_index {"yes"}else{"no"}).unwrap();
        } else {
            let reason = match self.issue {
                Some("zero_stamp") => "zero update sequence number",
                Some("torn_record") => "fixup does not match",
                Some("header_bounds") => "inconsistent boundaries",
                Some("unsupported_flags") => "flags outside the profile",
                _ => "zero sequence in a record in use",
            };
            write!(
                s,
                "\r\nRecord uncertain ({reason}). Header interpretation skipped."
            )
            .unwrap();
        }
        if let Some(protection) = &self.protection {
            s.push_str(&protection.text());
        } else if let Some(index) = &self.index {
            s.push_str(&index.text());
        } else if let Some(names) = &self.names {
            s.push_str(&names.text());
        } else if let Some(si) = &self.standard {
            s.push_str(&si.text());
            s.push_str("\r\nPosition in the MFT and content of other attributes were not checked. Times do not confirm events or that the file exists.");
        } else {
            s.push_str("\r\nPosition in the MFT and attributes were not checked. Record state does not confirm that the file exists.");
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn fixture(size: usize) -> Vec<u8> {
        let mut b = vec![0; size];
        b[..4].copy_from_slice(b"FILE");
        b[4] = 48;
        b[6] = if size == 1024 { 3 } else { 9 };
        b[16] = 9;
        b[20] = if size == 1024 { 56 } else { 72 };
        b[22] = 1;
        b[24] = b[20] + 8;
        b[28..32].copy_from_slice(&(size as u32).to_le_bytes());
        b[44..48].copy_from_slice(&0xfedcba98u32.to_le_bytes());
        b[48..50].copy_from_slice(&[0x34, 0x12]);
        let start = usize::from(b[20]);
        b[start..start + 4].fill(255);
        for i in 1..=size / 512 {
            b[48 + 2 * i..50 + 2 * i].copy_from_slice(&[i as u8, 255]);
            b[i * 512 - 2..i * 512].copy_from_slice(&[0x34, 0x12]);
        }
        b
    }
    #[test]
    fn restores_all_or_none_without_changing_original() {
        for size in [1024, 4096] {
            let b = fixture(size);
            let mut expected = b.clone();
            for (i, stride) in expected.as_chunks_mut::<512>().0.iter_mut().enumerate() {
                stride[510..].copy_from_slice(&[(i + 1) as u8, 255]);
                for p in [510, 511] {
                    let mut bad = b.clone();
                    bad[i * 512 + p] ^= 1;
                    let r = FileSegment::check(&bad).unwrap();
                    assert_eq!(r.issue, Some("torn_record"));
                    assert!(r.header.is_none() && r.restored_sha256.is_none());
                    assert!(r.text().contains("uncertain"));
                    assert_eq!(r.ends.iter().filter(|e| !e.matches).count(), 1);
                    assert_eq!(r.ends[i].observed, pair(&bad, i * 512 + 510));
                }
            }
            let r = FileSegment::check(&b).unwrap();
            assert_eq!(r.restored_sha256, Some(hash(&expected)));
            assert_eq!(b, fixture(size));
            assert_ne!(hash(&b), hash(&expected));
        }
    }
    #[test]
    fn malformed_size_signature_array_or_header_never_yields_fields() {
        let b = fixture(1024);
        for n in 0..1024 {
            assert!(FileSegment::check(&b[..n]).is_err());
        }
        for p in 0..8 {
            let mut bad = b.clone();
            bad[p] ^= 255;
            assert!(FileSegment::check(&bad).is_err());
        }
        for p in [20, 21, 24, 27, 28, 31] {
            let mut bad = b.clone();
            bad[p] ^= 255;
            let r = FileSegment::check(&bad).unwrap();
            assert_eq!(r.issue, Some("header_bounds"));
            assert!(r.header.is_none());
        }
        let mut zero = b;
        for at in [48, 510, 1022] {
            zero[at..at + 2].fill(0);
        }
        assert_eq!(FileSegment::check(&zero).unwrap().issue, Some("zero_stamp"));
    }
    #[test]
    fn free_segments_keep_sequence_and_index_bit_without_becoming_live() {
        let mut b = fixture(1024);
        for sequence in [0u16, 1, 65535] {
            b[16..18].copy_from_slice(&sequence.to_le_bytes());
            for flags in [0u16, 1, 2, 3, 4, 0x8001, 65535] {
                b[22..24].copy_from_slice(&flags.to_le_bytes());
                let r = FileSegment::check(&b).unwrap();
                if flags > 3 || (flags & 1 == 1 && sequence == 0) {
                    assert!(r.issue.is_some() && r.header.is_none());
                    continue;
                }
                let h = r.header.as_ref().unwrap();
                assert_eq!(
                    (h.record, h.sequence, h.flags),
                    (0xfedcba98, sequence, flags)
                );
                assert_eq!(h.in_use, matches!(flags, 1 | 3));
                assert_eq!(h.name_index, matches!(flags, 2 | 3));
                assert_eq!(r.text().contains("record free"), !h.in_use);
            }
        }
    }

    #[test]
    fn report_preserves_raw_tail_bytes_and_binds_the_selected_range() {
        let mut img = fixture(1024);
        img.extend(fixture(1024));
        let page = |b: &[u8], offset: u64| {
            let mut manifest =
                super::super::Manifest::inspect("fixture.img", "id".into(), b, offset, 1024, None)
                    .unwrap();
            let raw = &b[offset as usize..offset as usize + 1024];
            manifest.file_segment = Some(FileSegment::check(raw).unwrap());
            manifest.schema = "difiro.mft-file/1";
            assert_eq!(manifest.volume_sha256, hash(raw));
            manifest.page().unwrap()
        };
        let (first, sum) = page(&img, 0);
        assert!(first.contains("MFT-02 / MFT-03") && first.contains("record in use"));
        assert_ne!(sum, page(&img, 1024).1);
        img[1023] = 0x99;
        let (bad, changed) = page(&img, 0);
        assert_ne!(sum, changed);
        assert!(
            bad.contains("34 99") && bad.contains("uncertain") && !bad.contains("record in use")
        );
    }
    const LAST: u64 = 2_650_467_743_999_999_999;
    fn timed(size: usize, len: usize, ticks: [u64; 4]) -> Vec<u8> {
        let mut b = fixture(size);
        let at = b[20] as usize;
        let end = at + 24 + len;
        b[at..end].fill(0);
        b[at] = 0x10;
        b[at + 4] = (24 + len) as u8;
        b[at + 14] = 7;
        b[at + 16] = len as u8;
        b[at + 20] = 24;
        for (i, t) in ticks.into_iter().enumerate() {
            let p = at + 24 + i * 8;
            b[p..p + 8].copy_from_slice(&t.to_le_bytes());
        }
        b[end..end + 4].fill(255);
        b[24] = (end + 8) as u8;
        b
    }

    #[test]
    fn four_distinct_standard_fields_keep_precision_and_origin() {
        for n in [1024, 4096] {
            for len in [48, 72] {
                let b = timed(n, len, [1, 116444736000000000, 116444736012345678, LAST]);
                let r = FileSegment::check_times(&b).unwrap();
                let si = r.standard.unwrap();
                assert_eq!(si.issue, None);
                let v = si.value.unwrap();
                assert_eq!(
                    (
                        v.attribute_offset,
                        v.value_offset_in_record,
                        v.value_bytes,
                        v.instance
                    ),
                    (b[20] as usize, b[20] as usize + 24, len, 7)
                );
                assert_eq!(v.created.utc.unwrap(), "1601-01-01T00:00:00.0000001Z");
                assert_eq!(v.modified.utc.unwrap(), "1970-01-01T00:00:00.0000000Z");
                assert_eq!(v.mft_changed.utc.unwrap(), "1970-01-01T00:00:01.2345678Z");
                assert_eq!(v.accessed.utc.unwrap(), "9999-12-31T23:59:59.9999999Z");
                assert!(
                    !serde_json::to_string(&FileSegment::check(&b).unwrap())
                        .unwrap()
                        .contains("standard")
                );
            }
        }
    }

    #[test]
    fn zero_and_out_of_range_never_become_dates() {
        for bad in [0, LAST + 1, u64::MAX] {
            for i in 0..4 {
                let mut ticks = [1; 4];
                ticks[i] = bad;
                let b = timed(1024, 72, ticks);
                let r = FileSegment::check_times(&b).unwrap();
                assert!(r.text().contains("Times uncertain"));
                let si = r.standard.unwrap();
                assert_eq!(si.issue, Some("incomplete_times"));
                let v = si.value.unwrap();
                let fields = [v.created, v.modified, v.mft_changed, v.accessed];
                assert_eq!(fields.iter().filter(|t| t.utc.is_none()).count(), 1);
                assert!(fields[i].utc.is_none());
                assert_eq!(fields[i].raw, bad.to_string());
            }
        }
    }

    #[test]
    fn damaged_chain_duplicate_or_missing_standard_does_not_yield_times() {
        let mut b = timed(1024, 48, [1; 4]);
        let reject = |b: &[u8], reason: &str| {
            let r = FileSegment::check_times(b).unwrap();
            let si = r.standard.unwrap();
            assert_eq!(si.issue, Some(reason));
            assert!(si.value.is_none());
        };
        reject(&fixture(1024), "missing_standard");
        for (p, value, reason) in [
            (32, 1, "extension_record"),
            (60, 0, "attribute_bounds"),
            (60, 71, "attribute_bounds"),
            (63, 255, "attribute_bounds"),
            (64, 1, "standard_form"),
            (65, 1, "standard_form"),
            (68, 1, "standard_form"),
            (72, 32, "standard_bounds"),
            (75, 255, "standard_bounds"),
            (76, 16, "standard_bounds"),
            (76, 32, "standard_bounds"),
            (77, 255, "standard_bounds"),
            (24, 128, "attribute_end"),
            (24, 144, "attribute_end"),
            (128, 0, "attribute_bounds"),
        ] {
            let mut bad = b.clone();
            bad[p] = value;
            reject(&bad, reason);
        }
        b.copy_within(56..136, 128);
        b[24] = 208;
        reject(&b, "duplicate_standard");
        b[56] = 0x30;
        let r = FileSegment::check_times(&b).unwrap();
        assert_eq!(r.standard.unwrap().value.unwrap().attribute_offset, 128);
    }

    #[test]
    fn reads_only_restored_bytes_and_binds_times_to_report() {
        let mut b = timed(1024, 72, [LAST, 1, 2, 3]);
        b.copy_within(56..160, 480);
        b[56..480].fill(0);
        b[56] = 0x80;
        b[60..64].copy_from_slice(&424u32.to_le_bytes());
        b[76] = 24;
        b[24..28].copy_from_slice(&584u32.to_le_bytes());
        b.copy_within(510..512, 50);
        b.copy_within(48..50, 510);
        let page = |b: &[u8]| {
            let mut m =
                super::super::Manifest::inspect("fixture.img", "id".into(), b, 0, 1024, None)
                    .unwrap();
            m.schema = "difiro.mft-times/1";
            m.file_segment = Some(FileSegment::check_times(b).unwrap());
            m.page().unwrap()
        };
        let (html, sha) = page(&b);
        assert!(html.contains("MFT-04") && html.contains("9999-12-31T23:59:59.9999999Z"));
        b[50] ^= 1;
        assert_ne!(sha, page(&b).1);
        b[510] ^= 1;
        assert!(FileSegment::check_times(&b).unwrap().standard.is_none());
        assert!(!page(&b).0.contains("FILETIME"));
    }

    fn named(size: usize, names: &[(&str, u8, u64)]) -> Vec<u8> {
        let mut b = fixture(size);
        let mut at = usize::from(b[20]);
        b[at..].fill(0);
        for (i, (name, ns, parent)) in names.iter().enumerate() {
            let utf: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let size = 66 + utf.len();
            let len = (24 + size).next_multiple_of(8);
            b[at] = 0x30;
            b[at + 4..at + 8].copy_from_slice(&(len as u32).to_le_bytes());
            b[at + 14] = i as u8;
            b[at + 16..at + 20].copy_from_slice(&(size as u32).to_le_bytes());
            b[at + 20] = 24;
            b[at + 24..at + 32].copy_from_slice(&parent.to_le_bytes());
            for n in 0..4 {
                b[at + 32 + 8 * n] = 1 + (i * 4 + n) as u8;
            }
            b[at + 88] = (utf.len() / 2) as u8;
            b[at + 89] = *ns;
            b[at + 90..at + 90 + utf.len()].copy_from_slice(&utf);
            at += len;
        }
        b[at..at + 4].fill(255);
        b[24..28].copy_from_slice(&((at + 8) as u32).to_le_bytes());
        for i in 1..=size / 512 {
            b.copy_within(i * 512 - 2..i * 512, 48 + 2 * i);
            b.copy_within(48..50, i * 512 - 2);
        }
        b
    }

    fn names(raw: &[u8]) -> Names {
        FileSegment::check_names(raw).unwrap().names.unwrap()
    }

    const PARENT: u64 = 0xfedc_abcd_1234_5678;
    #[test]
    fn keeps_all_names_in_record_order_with_independent_clocks() {
        for size in [1024, 4096] {
            let b = named(
                size,
                &[
                    ("Łąka🌿.txt", 1, PARENT),
                    ("LAKA~1.TXT", 2, PARENT),
                    ("x", 0, u64::MAX),
                    ("x", 3, PARENT),
                ],
            );
            let r = names(&b);
            assert_eq!(r.issue, None);
            let e = r.entries;
            assert_eq!(e.len(), 4);
            assert_eq!(e[0].name, "Łąka🌿.txt");
            assert_eq!(e[0].parent.record, 0xabcd_1234_5678);
            assert_eq!(e[0].parent.sequence, 0xfedc);
            assert_eq!(e[0].value_bytes, 86);
            assert_eq!(e[1].attribute_offset, e[0].attribute_offset + 112);
            assert_eq!(e[1].value_offset_in_record, e[1].attribute_offset + 24);
            assert_eq!(e[1].name, "LAKA~1.TXT");
            assert_eq!(e[1].namespace_label, "DOS");
            assert_eq!(e[2].parent.record, (1 << 48) - 1);
            assert_eq!(e[3].namespace_label, "Win32 + DOS");
            for (i, n) in e.iter().enumerate() {
                assert_eq!(usize::from(n.instance), i);
                assert_eq!(
                    [&n.created, &n.modified, &n.mft_changed, &n.accessed].map(|t| t.raw.clone()),
                    std::array::from_fn(|j| (4 * i + 1 + j).to_string())
                );
            }
        }
    }

    #[test]
    fn invalid_second_name_or_chain_never_leaves_a_valid_prefix() {
        let b = named(1024, &[("a", 1, PARENT), ("b", 2, 1 << 48)]);
        for (offset, byte, reason) in [
            (0, 32, "attribute_list"),
            (4, 0, "attribute_bounds"),
            (8, 1, "name_form"),
            (9, 1, "name_form"),
            (12, 1, "name_form"),
            (14, 0, "duplicate_name_instance"),
            (16, 67, "name_bounds"),
            (16, 71, "name_length"),
            (20, 32, "name_bounds"),
            (30, 0, "parent_sequence"),
            (88, 2, "name_length"),
            (89, 4, "namespace"),
            (90, 0, "name_nul"),
            (91, 216, "name_utf16"),
            (96, 1, "attribute_bounds"),
        ] {
            let mut bad = b.clone();
            bad[56 + 96 + offset] = byte;
            let r = names(&bad);
            assert_eq!(r.issue, Some(reason), "{offset}");
            assert!(r.entries.is_empty() && r.text().contains("Names uncertain"));
        }
        let mut bad = b;
        bad[32] = 1;
        assert_eq!(names(&bad).issue, Some("extension_record"));
        bad[32] = 0;
        bad[24..28].copy_from_slice(&64u32.to_le_bytes());
        bad[56..60].fill(255);
        assert_eq!(names(&bad).issue, Some("missing_names"));
    }

    #[test]
    fn uncertain_dates_preserve_names_and_other_fields() {
        let mut b = named(1024, &[("a", 0, PARENT)]);
        b[88] = 0;
        b[96..104].fill(255);
        b[22] = 0;
        let s = FileSegment::check_names(&b).unwrap();
        assert!(!s.header.unwrap().in_use);
        let r = s.names.unwrap();
        assert_eq!(r.issue, Some("incomplete_times"));
        let n = &r.entries[0];
        assert_eq!(n.name, "a");
        assert!(n.created.utc.is_none() && n.modified.utc.is_none());
        assert_eq!(n.modified.raw, u64::MAX.to_string());
        assert!(n.accessed.utc.is_some());
    }

    #[test]
    fn restored_maximum_name_is_escaped_and_bound_to_report() {
        let name = format!("<a>&{}", "ł".repeat(251));
        let mut b = named(1024, &[(&name, 0, PARENT)]);
        assert_eq!(names(&b).entries[0].name, name);
        let page = |b: &[u8]| {
            let mut m =
                super::super::Manifest::inspect("fixture.img", "id".into(), b, 0, 1024, None)
                    .unwrap();
            m.schema = "difiro.mft-names/1";
            m.file_segment = Some(FileSegment::check_names(b).unwrap());
            m.page().unwrap()
        };
        let (html, sha) = page(&b);
        assert!(
            html.contains("MFT-05") && html.contains("&lt;a&gt;&amp;") && !html.contains("<a>")
        );
        b[50] ^= 1;
        assert_ne!(sha, page(&b).1);
        b[511] ^= 1;
        assert!(FileSegment::check_names(&b).unwrap().names.is_none());
        assert!(!page(&b).0.contains("FILETIME"));
    }

    use crate::raw::{FileReference, Paths};
    const TARGET: FileReference = FileReference {
        record: 18,
        sequence: 9,
    };
    fn put(table: &mut [u8], size: usize, slot: usize, entries: &[(&str, u8, u64)]) {
        let mut b = named(size, entries);
        b[44..48].copy_from_slice(&(slot as u32).to_le_bytes());
        if slot != 18 {
            b[22] = 3;
        }
        table[slot * size..(slot + 1) * size].copy_from_slice(&b);
    }
    fn parent(record: u64) -> u64 {
        (9 << 48) | record
    }
    fn table(size: usize) -> Vec<u8> {
        let mut t = vec![0; 19 * size];
        put(&mut t, size, 5, &[(".", 1, parent(5))]);
        put(&mut t, size, 16, &[("North", 1, parent(5))]);
        put(&mut t, size, 17, &[("South", 1, parent(5))]);
        put(
            &mut t,
            size,
            18,
            &[
                ("x.txt", 1, parent(16)),
                ("X~1.TXT", 2, parent(16)),
                ("y.txt", 1, parent(17)),
            ],
        );
        t
    }
    fn rename_fixture(size: usize, entries: &[(&str, u8, u64)]) -> Vec<u8> {
        let mut b = named(size, entries);
        b[44..48].copy_from_slice(&18u32.to_le_bytes());
        for (num, folder, name, reason) in [(4096i64, 17, "A<", 0x10), (4160, 16, "B", 0x20)] {
            let mut r = [0; 64];
            r[0] = 64;
            r[4] = 2;
            r[8..16].copy_from_slice(&parent(18).to_le_bytes());
            r[16..24].copy_from_slice(&parent(folder).to_le_bytes());
            r[24..32].copy_from_slice(&num.to_le_bytes());
            r[32] = 5;
            r[41] = reason;
            r[56] = name.len() as u8 * 2;
            r[58] = 60;
            for (i, c) in name.bytes().enumerate() {
                r[60 + 2 * i] = c;
            }
            b.extend(r);
        }
        b
    }

    fn rename_result(b: &[u8], size: usize, offset: u64, length: u64) -> super::super::Manifest {
        let mut m =
            super::super::Manifest::inspect("fixture.img", "id".into(), b, 0, size as u64, None)
                .unwrap();
        m.decode_rename(b, offset, length).unwrap();
        m
    }

    #[test]
    fn rename_links_only_the_matching_instance_and_binds_both_sources() {
        for size in [1024, 4096] {
            let b = rename_fixture(size, &[("B", 1, parent(19)), ("B", 1, parent(16))]);
            let mut m = rename_result(&b, size, size as u64, 128);
            let r = m.rename.as_ref().unwrap();
            assert_eq!(r.matched_instance, Some(1));
            assert_eq!(r.issue, None);
            assert_eq!(r.sha256, hash(&b[size..]));
            assert_eq!(r.observations[0].name, "A<");
            assert_eq!(r.observations[1].usn, 4160);
            let (page, sha) = m.page().unwrap();
            assert!(
                page.contains("MFT-12")
                    && page.contains("A&lt;")
                    && page.contains("FILE_NAME no. 1")
            );
            for (start, len) in [
                (0, 1),
                (size as u64 - 1, 64),
                (size as u64, 129),
                (0, 0),
                (0, 4097),
                (u64::MAX, 1),
            ] {
                assert!(m.decode_rename(&b, start, len).is_err());
            }
            for at in [size as u64, size as u64 + 64] {
                m.decode_rename(&b, at, 64).unwrap();
                assert_ne!(sha, m.page().unwrap().1);
                let r = m.rename.as_ref().unwrap();
                assert_eq!(r.issue, Some("expected_two_records"));
                assert!(r.matched_instance.is_none());
            }
        }
    }

    #[test]
    fn rename_refuses_reuse_corruption_and_wrong_order() {
        for (at, value, why) in [
            (16, 8, "file_reference_mismatch"),
            (44, 17, "file_reference_mismatch"),
            (22, 0, "inactive_record"),
            (510, 0, "uncertain_record"),
            (1024 + 14, 8, "different_reference"),
            (1088 + 14, 8, "different_reference"),
            (1088 + 12, 1, "different_reference"),
            (1088 + 22, 8, "new_name_not_found"),
            (1088 + 60, 98, "new_name_not_found"),
            (1024 + 41, 48, "rename_order_or_mask"),
            (1088 + 41, 16, "rename_order_or_mask"),
            (1088 + 24, 65, "noncontiguous_usn"),
            (1088 + 32, 4, "timestamp_regression"),
            (1024 + 61, 216, "name_utf16"),
            (1088 + 60, 0, "invalid_name"),
            (1024 + 22, 0, "parent_sequence"),
            (1088 + 4, 3, "incomplete_changes"),
            (1024 + 58, 62, "incomplete_changes"),
        ] {
            let mut b = rename_fixture(1024, &[("B", 1, parent(16))]);
            b[at] = value;
            let r = rename_result(&b, 1024, 1024, 128).rename.unwrap();
            assert_eq!(r.issue, Some(why), "at {at}");
            assert!(r.matched_instance.is_none());
        }
    }

    #[test]
    fn rename_refuses_ambiguous_names_or_extra_bytes() {
        for other in [("A<", 1, parent(17)), ("B", 2, parent(16))] {
            let mut b = rename_fixture(1024, &[("B", 1, parent(16)), other]);
            let r = rename_result(&b, 1024, 1024, 128).rename.unwrap();
            assert_eq!(r.issue, Some("ambiguous_links"));
            b.extend_from_within(1024..1088);
            for len in [127, 129, 192] {
                let r = rename_result(&b, 1024, 1024, len).rename.unwrap();
                assert!(r.issue.is_some() && r.matched_instance.is_none());
            }
        }
    }

    #[test]
    fn paths_follow_each_link_and_dos_variant_to_shared_root() {
        for size in [1024, 4096] {
            let t = table(size);
            let p = Paths::read(&t, size, TARGET).unwrap();
            assert!(p.complete());
            assert_eq!(p.records.len(), 4);
            assert_eq!(p.records[1].sha256, hash(&t[size * 16..size * 17]));
            assert_eq!(
                p.branches
                    .iter()
                    .map(|b| (b.path.as_deref().unwrap(), b.dos_alias))
                    .collect::<Vec<_>>(),
                [
                    (r"\North\x.txt", false),
                    (r"\North\X~1.TXT", true),
                    (r"\South\y.txt", false)
                ]
            );
            assert_eq!(p.branches[2].steps[0].instance, 2);
            assert_eq!(p.branches[2].steps[1].slot, 17);
        }
    }
    #[test]
    fn cycle_and_orphan_do_not_erase_a_valid_sibling_or_invent_paths() {
        let mut t = table(1024);
        put(
            &mut t,
            1024,
            16,
            &[
                ("A", 1, parent(16)),
                ("B", 1, parent(5)),
                ("C", 1, parent((1 << 48) - 1)),
            ],
        );
        let p = Paths::read(&t, 1024, TARGET).unwrap();
        assert!(!p.complete());
        assert_eq!(p.branches[0].issue, Some("cycle"));
        assert_eq!(p.branches[1].path.as_deref(), Some(r"\B\x.txt"));
        assert_eq!(p.branches[2].issue, Some("orphan"));
        assert!(
            p.branches
                .iter()
                .all(|b| b.path.is_some() == b.issue.is_none())
        );
        put(&mut t, 1024, 16, &[("A", 1, parent(17))]);
        put(&mut t, 1024, 17, &[("B", 1, parent(16))]);
        assert!(
            Paths::read(&t, 1024, TARGET)
                .unwrap()
                .branches
                .iter()
                .all(|b| b.issue == Some("cycle"))
        );
    }
    #[test]
    fn stale_free_torn_or_misplaced_parents_never_back_paths() {
        for (at, value, issue) in [
            (16, 10, "sequence_mismatch"),
            (22, 2, "free_record"),
            (22, 1, "not_directory"),
            (44, 17, "wrong_slot"),
            (510, 0, "torn_record"),
            (0, 0, "invalid_record"),
            (88, 0, "incomplete_times"),
        ] {
            let mut t = table(1024);
            t[16 * 1024 + at] = value;
            let p = Paths::read(&t, 1024, TARGET).unwrap();
            assert_eq!(p.branches[0].issue, Some(issue));
            assert_eq!(p.branches[1].path, None);
            assert!(p.branches[2].path.is_some());
            assert!(!p.complete());
        }
    }
    #[test]
    fn reject_invalid_roots_and_ambiguous_components() {
        let mut t = table(1024);
        put(&mut t, 1024, 5, &[(".", 1, parent(16))]);
        assert!(
            Paths::read(&t, 1024, TARGET)
                .unwrap()
                .branches
                .iter()
                .all(|b| b.issue == Some("invalid_root"))
        );
        for name in [".", "..", "x/y", r"a\b", "a:b", "a\n"] {
            put(&mut t, 1024, 18, &[(name, 1, parent(16))]);
            assert_eq!(
                Paths::read(&t, 1024, TARGET).unwrap().branches[0].issue,
                Some("unsafe_component")
            );
        }
        put(
            &mut t,
            1024,
            18,
            &[("x", 1, parent(16)), ("x", 1, parent(16))],
        );
        assert!(
            Paths::read(&t, 1024, TARGET)
                .unwrap()
                .branches
                .iter()
                .all(|b| b.issue == Some("duplicate_entry"))
        );
    }
    #[test]
    fn refuse_partial_tables_and_bound_graph_expansion() {
        let mut t = table(1024);
        assert!(Paths::read(&t[1..], 1024, TARGET).is_err());
        assert!(Paths::read(&t, 0, TARGET).is_err());
        assert!(Paths::read(&t[..1024], 1024, TARGET).is_err());
        for slot in 6..=18 {
            put(
                &mut t,
                1024,
                slot,
                &[
                    ("A", 1, parent(slot as u64 - 1)),
                    ("B", 1, parent(slot as u64 - 1)),
                ],
            );
        }
        assert!(Paths::read(&t, 1024, TARGET).is_err());
        t.resize(60 * 1024, 0);
        for slot in 19..60 {
            put(&mut t, 1024, slot, &[("A", 1, parent(slot as u64 - 1))]);
        }
        let p = Paths::read(
            &t,
            1024,
            FileReference {
                record: 59,
                sequence: 9,
            },
        )
        .unwrap();
        assert_eq!(p.branches[0].issue, Some("depth_limit"));
    }
    #[test]
    fn path_report_escapes_names_and_binds_expected_sequence() {
        let mut t = table(1024);
        put(&mut t, 1024, 18, &[("<a>&", 0, parent(16))]);
        let mut m = super::super::Manifest::inspect(
            "fixture.img",
            "id".into(),
            &t,
            0,
            t.len() as u64,
            None,
        )
        .unwrap();
        m.schema = "difiro.mft-paths/1";
        m.paths = Some(Paths::read(&t, 1024, TARGET).unwrap());
        let (html, sha) = m.page().unwrap();
        assert!(
            html.contains("MFT-06")
                && html.contains(r"\North\&lt;a&gt;&amp;")
                && !html.contains("<a>")
        );
        let stale = Paths::read(
            &t,
            1024,
            FileReference {
                record: 18,
                sequence: 8,
            },
        )
        .unwrap();
        assert_eq!(stale.branches[0].issue, Some("sequence_mismatch"));
        assert!(!stale.complete());
        m.paths = Some(stale);
        let (html2, sha2) = m.page().unwrap();
        assert_ne!(sha, sha2);
        assert!(html2.contains("Path uncertain") && !html2.contains("North"));
    }
    fn protected(size: usize, id: u32) -> Vec<u8> {
        let mut b = timed(size, 72, [0; 4]);
        let pos = b[20] as usize + 24 + 52;
        b[pos - 4..pos].copy_from_slice(&256u32.to_le_bytes());
        b[pos..pos + 4].copy_from_slice(&id.to_le_bytes());
        b
    }
    fn stream() -> Vec<u8> {
        let mut s = vec![0; 96];
        for p in [0, 48] {
            s[p..p + 4].copy_from_slice(&0x1800u32.to_le_bytes());
            s[p + 5] = 1;
            s[p + 4] = if p == 0 { 0 } else { 1 };
            s[p + 8] = p as u8;
            s[p + 16] = 40;
            s[p + 20] = 1;
            s[p + 23] = 128;
        }
        s
    }
    fn correlate(b: &[u8], s: &[u8]) -> Protection {
        FileSegment::check_sds(b, 8192, s)
            .unwrap()
            .protection
            .unwrap()
    }
    #[test]
    fn security_id_is_not_owner_and_only_matches_a_complete_stream() {
        for size in [1024, 4096] {
            let b = protected(size, 257);
            let s = stream();
            let p = correlate(&b, &s[..88]);
            assert!(!p.permissions_assigned);
            assert_eq!(p.security_id, Some(257));
            assert_eq!(p.id_offset_in_record, Some(b[20] as usize + 76));
            let hit = p.matched_entry.unwrap();
            assert_eq!(hit.offset_in_stream, 48);
            assert_eq!(hit.descriptor_sha256, hash(&s[68..88]));
            let miss = correlate(&protected(size, 258), &s);
            assert_eq!(miss.security_id, Some(258));
            assert_eq!(miss.issue, Some("id_not_found"));
            assert!(miss.matched_entry.is_none() && !miss.permissions_assigned);
        }
    }
    #[test]
    fn damaged_other_entry_invalidates_earlier_security_match() {
        let b = protected(1024, 256);
        for (pos, value, why) in [
            (47, 1, "entry_padding"),
            (52, 0, "duplicate_id"),
            (56, 0, "entry_offset"),
            (67, 255, "entry_length"),
            (68, 2, "descriptor_form"),
            (72, 20, "descriptor_offset"),
            (48, 1, "descriptor_hash"),
            (71, 0, "descriptor_form"),
        ] {
            let mut s = stream();
            s[pos] = value;
            let p = correlate(&b, &s);
            assert_eq!(p.issue, Some(why));
            assert_eq!(p.security_id, Some(256));
            assert!(p.matched_entry.is_none() && !p.permissions_assigned);
        }
        for len in 1..96 {
            let p = correlate(&b, &stream()[..len]);
            assert_eq!(p.matched_entry.is_some(), matches!(len, 40 | 48 | 88));
        }
    }
    #[test]
    fn no_assignment_from_old_free_reserved_torn_or_ambiguous_record() {
        let s = stream();
        let short = correlate(&timed(1024, 48, [1; 4]), &s);
        assert!(short.security_id.is_none());
        assert_eq!(short.issue, Some("no_security_id"));
        for (pos, value, why) in [
            (22, 0, "inactive_record"),
            (133, 0, "reserved_id"),
            (510, 0, "uncertain_record"),
            (152, 0, "attribute_bounds"),
        ] {
            let mut b = protected(1024, 256);
            b[pos] = value;
            let p = correlate(&b, &s);
            assert_eq!(p.issue, Some(why));
            assert!(p.matched_entry.is_none() && !p.permissions_assigned);
        }
    }
    #[test]
    fn sds_rejects_overlap_and_binds_both_ranges_even_without_a_match() {
        let mut image = protected(1024, 333);
        image.extend(stream());
        image.extend(stream());
        let mut m =
            super::super::Manifest::inspect("fixture.img", "id".into(), &image, 0, 1024, None)
                .unwrap();
        for (at, len) in [
            (1023, 96),
            (1024, 0),
            (1024, 193),
            (u64::MAX, 1),
            (1024, 262145),
        ] {
            assert!(m.decode_sds(&image, at, len).is_err());
        }
        m.decode_sds(&image, 1024, 96).unwrap();
        let (page, sha) = m.page().unwrap();
        assert!(
            page.contains("MFT-09")
                && page.contains("No permissions were assigned")
                && page.contains("id_not_found")
        );
        m.decode_sds(&image, 1120, 96).unwrap();
        assert_ne!(sha, m.page().unwrap().1);
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;
    fn leaf(size: usize) -> Vec<u8> {
        let mut b = super::tests::fixture(size);
        b[510..512].fill(0);
        let at = b[20] as usize;
        let base = at + 48;
        b[22] = 3;
        b[24..28].copy_from_slice(&((base + 424) as u32).to_le_bytes());
        b[44..48].copy_from_slice(&16u32.to_le_bytes());
        b[at..at + 4].copy_from_slice(&144u32.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&464u32.to_le_bytes());
        b[at + 9] = 4;
        b[at + 10] = 24;
        b[at + 14] = 7;
        b[at + 16..at + 20].copy_from_slice(&432u32.to_le_bytes());
        b[at + 20] = 32;
        b[at + 24..at + 32].copy_from_slice(&[36, 0, 73, 0, 51, 0, 48, 0]);
        b[at + 32] = 48;
        b[at + 36] = 1;
        b[at + 41] = 16;
        b[at + 44] = 1;
        b[base] = 16;
        b[base + 4] = 208;
        b[base + 8..base + 12].copy_from_slice(&416u32.to_le_bytes());
        b[base + 200] = 16;
        b[base + 204] = 2;
        for (off, id, name) in [(16, 18, "abc"), (104, 19, "def"), (320, 20, "<x>")] {
            let p = base + off;
            b[p] = id;
            b[p + 4] = 1;
            b[p + 6] = 8;
            b[p + 8] = 88;
            b[p + 10] = 72;
            b[p + 16] = 16;
            b[p + 22] = 9;
            b[p + 80] = 3;
            b[p + 81] = 1;
            for (i, c) in name.bytes().enumerate() {
                b[p + 82 + i * 2] = c;
            }
        }
        b[base + 416..base + 420].fill(255);
        b.copy_within(510..512, 50);
        b.copy_within(48..50, 510);
        b
    }
    fn index(b: &[u8]) -> DirectoryIndex {
        FileSegment::check_index(b).unwrap().index.unwrap()
    }
    #[test]
    fn distinguishes_aligned_slack_after_restoration() {
        for size in [1024, 4096] {
            let b = leaf(size);
            let n = index(&b).node.unwrap();
            assert_eq!(n.active.len(), 2);
            assert_eq!(n.active[1].key.name, "def");
            assert_eq!(n.active[0].target.record, (1 << 32) + 18);
            assert_eq!(n.slack_candidates.len(), 1);
            let c = &n.slack_candidates[0];
            assert_eq!(c.key.name, "<x>");
            assert!(!c.existence_confirmed);
            assert_eq!(c.offset_in_record, n.slack_offset + 112);
            assert_eq!(c.key.value_offset_in_record, c.offset_in_record + 16);
            assert_eq!(c.key.instance, 7);
            assert_eq!(n.slack_bytes, 208);
        }
    }
    #[test]
    fn empty_index_does_not_promote_residue() {
        let mut b = leaf(1024);
        b[108] = 32;
        b.copy_within(296..312, 120);
        let n = index(&b).node.unwrap();
        assert!(n.active.is_empty());
        assert_eq!(n.slack_candidates.len(), 2);
        b[424 + 8] = 104;
        b[208 + 22] = 8;
        let n = index(&b).node.unwrap();
        assert!(n.active.is_empty() && n.slack_candidates.is_empty());
    }
    #[test]
    fn rejects_damaged_second_entry_header_or_terminal_without_partial_list() {
        let b = leaf(1024);
        for at in [
            22, 32, 56, 60, 64, 65, 66, 72, 76, 80, 88, 92, 97, 100, 104, 108, 112, 116, 216, 218,
            220, 224, 230, 288, 289, 296, 304, 308, 520,
        ] {
            let mut bad = b.clone();
            bad[at] ^= if at == 22 { 1 } else { 4 };
            let i = index(&bad);
            assert!(i.issue.is_some() && i.node.is_none(), "{at}");
        }
        let mut bad = b;
        bad[214] = 0;
        assert_eq!(index(&bad).issue, Some("target_sequence"));
        bad[510] ^= 1;
        let segment = FileSegment::check_index(&bad).unwrap();
        assert!(segment.index.is_none());
        assert_eq!(segment.issue, Some("torn_record"));
    }
    #[test]
    fn slack_is_bound_to_report_even_without_a_candidate() {
        let mut b = leaf(1024);
        let page = |b: &[u8]| {
            let mut m =
                super::super::Manifest::inspect("fixture.img", "id".into(), b, 0, 1024, None)
                    .unwrap();
            m.schema = "difiro.mft-i30/1";
            m.file_segment = Some(FileSegment::check_index(b).unwrap());
            m.page().unwrap()
        };
        let (html, sha) = page(&b);
        assert!(html.contains("MFT-08") && html.contains("&lt;x&gt;") && !html.contains("<x>"));
        b[50] = 0;
        assert!(index(&b).node.unwrap().slack_candidates.is_empty());
        assert_ne!(sha, page(&b).1);
        let n = index(&b).node.unwrap();
        b[350] = 77;
        assert_ne!(n.slack_sha256, index(&b).node.unwrap().slack_sha256);
    }
}
