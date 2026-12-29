//! PF-09. The volumes of one Prefetch copy and what belongs to them: the
//! serial number and creation time of every volume information entry,
//! its NTFS file references, and the files and folders whose paths lie
//! on it.
//!
//! A file belongs to the volume whose device path starts its name
//! (followed by `\`), compared without regard to letter case. The serial
//! number and creation time are always taken from that volume's own
//! entry, never from its position or from another volume, so two volumes
//! never trade serial numbers. A name that matches no volume or several
//! is reported and gets no volume. When the device path has the form
//! `\VOLUME{TTTTTTTTTTTTTTTT-SSSSSSSS}` (as seen on Windows 10 and 11),
//! the hexadecimal time and serial in it are compared with the stored
//! creation time and serial number; a difference is an anomaly, not a
//! correction.
//!
//! Layout: libscca documentation "Windows Prefetch File (PF) format"
//! (Joachim Metz, GFDL 1.3), commit
//! 3d7f0b9929d782e390bcfc8f749edbe671a81e23, sections "Volume information
//! entry" (creation time at 8, serial number at 16, file references
//! offset and data size at 20 and 24, relative to the start of the volume
//! information) and "File references" (version 17: version 1, count,
//! array; version 23 and later: version 3, count, 8 unknown bytes,
//! array). Only the facts are used.
use super::container::Finding;
use super::info::LayoutOut;
use super::refs::{self, FileReference, Refs};
use serde::Serialize;

pub const READ: &str = "read";
pub const ABSENT: &str = "absent";
pub const SET: &str = "set";
pub const EMPTY: &str = "empty";
pub const INVALID: &str = "invalid";
pub const MATCH: &str = "match";
pub const DIFFERS: &str = "differs";
pub const NOT_APPLICABLE: &str = "not_applicable";
pub const OUT_OF_SECTION: &str = "out_of_section";

/// One stored NTFS file reference of a volume.
#[derive(Serialize, PartialEq, Debug)]
pub struct VolumeFileRef {
    pub index: u64,
    /// Offset in the SCCA data.
    pub file_offset: u64,
    pub reference: FileReference,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct FileRefs {
    /// "read", "empty" (size 0) or "out_of_section".
    pub state: &'static str,
    /// Offset as stored, relative to the volume information.
    pub offset: u32,
    pub size: u32,
    /// Offset in the SCCA data.
    pub file_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<u32>,
    /// Entries of 8 bytes that fit after the header in `size`.
    pub capacity: u64,
    /// Non-zero entries, in stored order with their index.
    pub entries: Vec<VolumeFileRef>,
    /// Entries that are 0 (not set).
    pub zero: u64,
}

/// The `\VOLUME{time-serial}` name compared with the stored values.
#[derive(Serialize, PartialEq, Debug)]
pub struct NameCheck {
    /// "match", "differs" or "not_applicable".
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Volume {
    pub index: u64,
    pub entry_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_path: Option<String>,
    pub serial: u32,
    /// As Windows shows it: "XXXX-XXXX".
    pub serial_text: String,
    pub serial_hex: String,
    /// FILETIME as decimal text, so JSON readers keep all 64 bits.
    pub created_raw: String,
    pub created_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<String>,
    /// "set", "empty" or "invalid".
    pub created_state: &'static str,
    pub name_check: NameCheck,
    pub file_refs: FileRefs,
    /// Indexes of the metrics entries whose names lie on this volume.
    pub files: Vec<u64>,
    /// Indexes of folders whose names do not start with the device path.
    pub directories_outside: Vec<u64>,
}

/// The volume of one metrics entry.
#[derive(Serialize, PartialEq, Debug)]
pub struct FileLink {
    pub file: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<u64>,
    /// Serial number of that volume, "XXXX-XXXX".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_text: Option<String>,
    /// Volumes whose device path matches; more than one = ambiguous.
    pub candidates: Vec<u64>,
    /// The metrics entry's NTFS reference is among the volume's file
    /// references; None when there is nothing to compare.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_listed: Option<bool>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Volumes {
    /// "read" or "absent".
    pub state: &'static str,
    pub volumes: Vec<Volume>,
    pub links: Vec<FileLink>,
    pub files_linked: usize,
    pub files_unmatched: usize,
    pub files_ambiguous: usize,
    pub text: String,
}

fn absent(text: &str) -> Volumes {
    Volumes {
        state: ABSENT,
        volumes: Vec::new(),
        links: Vec::new(),
        files_linked: 0,
        files_unmatched: 0,
        files_ambiguous: 0,
        text: text.into(),
    }
}

fn anomaly(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "anomaly",
        code,
        text,
    }
}

fn info(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "info",
        code,
        text,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn upper(s: &str) -> String {
    s.chars().flat_map(char::to_uppercase).collect()
}

/// `name` lies on the volume with device path `dev`.
fn on(name: &str, dev: &str) -> bool {
    let (n, d) = (upper(name), upper(dev));
    !d.is_empty() && n.len() > d.len() && n.starts_with(&d) && n[d.len()..].starts_with('\\')
}

/// Splits `\VOLUME{T-S}` into its hexadecimal time and serial.
fn volume_name(dev: &str) -> Option<(String, String)> {
    let u = upper(dev);
    let inner = u.strip_prefix("\\VOLUME{")?.strip_suffix('}')?;
    let (t, s) = inner.split_once('-')?;
    let ok = |x: &str, n: usize| x.len() == n && x.chars().all(|c| c.is_ascii_hexdigit());
    (ok(t, 16) && ok(s, 8)).then(|| (t.to_lowercase(), s.to_lowercase()))
}

fn file_refs(l: &LayoutOut, scca: &[u8], e: &[u8], v_off: u64, v_end: u64) -> FileRefs {
    let (offset, size) = (u32_at(e, 20), u32_at(e, 24));
    let file_offset = v_off.saturating_add(u64::from(offset));
    let header: u64 = if l.version == 17 { 8 } else { 16 };
    let mut out = FileRefs {
        state: READ,
        offset,
        size,
        file_offset,
        version: None,
        declared: None,
        capacity: 0,
        entries: Vec::new(),
        zero: 0,
    };
    if size == 0 {
        out.state = EMPTY;
        return out;
    }
    let end = file_offset.saturating_add(u64::from(size));
    if end > v_end || u64::from(size) < 8 {
        out.state = OUT_OF_SECTION;
        return out;
    }
    let at = file_offset as usize;
    out.version = Some(u32_at(scca, at));
    out.declared = Some(u32_at(scca, at + 4));
    out.capacity = u64::from(size).saturating_sub(header) / 8;
    for i in 0..out.capacity {
        let p = file_offset + header + i * 8;
        let r = u64::from_le_bytes(scca[p as usize..p as usize + 8].try_into().unwrap());
        if r == 0 {
            out.zero += 1;
        } else {
            out.entries.push(VolumeFileRef {
                index: i,
                file_offset: p,
                reference: refs::file_reference(r),
            });
        }
    }
    out
}

/// Links the references `r` walked from `scca` (file information `l`)
/// to their volumes.
pub fn link(l: Option<&LayoutOut>, scca: &[u8], r: &Refs) -> (Volumes, Vec<Finding>) {
    let mut findings = Vec::new();
    let Some(l) = l.filter(|_| r.state == refs::READ) else {
        return (
            absent("none: file information not read, volumes were not linked"),
            findings,
        );
    };
    let val = |n: &str| {
        l.fields
            .iter()
            .find(|x| x.name == n)
            .and_then(|x| x.value)
            .unwrap_or(0)
    };
    let len = scca.len() as u64;
    let v_off = val("volumes_offset");
    let v_end = v_off.saturating_add(val("volumes_size")).min(len);
    let mut volumes = Vec::new();
    for v in &r.volumes {
        let at = v.entry_offset as usize;
        let e = &scca[at..at + l.volume_entry as usize];
        let device_path = v.device_path.text.clone();
        let serial = u32_at(e, 16);
        let created = u64::from_le_bytes(e[8..16].try_into().unwrap());
        let created_utc = (created != 0)
            .then(|| crate::clock::utc(created).ok())
            .flatten();
        let created_state = match (created, &created_utc) {
            (0, _) => EMPTY,
            (_, Some(_)) => SET,
            (_, None) => INVALID,
        };
        if created_state == INVALID {
            findings.push(anomaly(
                "volume_created_invalid",
                format!(
                    "volume {}: creation time {created} is not a date in 1601–9999",
                    v.index
                ),
            ));
        }
        let name_check = match device_path.as_deref().and_then(volume_name) {
            None => NameCheck {
                state: NOT_APPLICABLE,
                time_hex: None,
                serial_hex: None,
            },
            Some((t, s)) => {
                let (want_t, want_s) = (format!("{created:016x}"), format!("{serial:08x}"));
                if t != want_t {
                    findings.push(anomaly(
                        "volume_name_time_differs",
                        format!(
                            "volume {}: time in name {t}, recorded creation time {want_t}",
                            v.index
                        ),
                    ));
                }
                if s != want_s {
                    findings.push(anomaly(
                        "volume_name_serial_differs",
                        format!(
                            "volume {}: number in name {s}, recorded serial number {want_s}",
                            v.index
                        ),
                    ));
                }
                NameCheck {
                    state: if t == want_t && s == want_s {
                        MATCH
                    } else {
                        DIFFERS
                    },
                    time_hex: Some(t),
                    serial_hex: Some(s),
                }
            }
        };
        let file_refs = file_refs(l, scca, e, v_off, v_end);
        let want_version = if l.version == 17 { 1 } else { 3 };
        match file_refs.state {
            OUT_OF_SECTION => findings.push(anomaly(
                "file_refs_out_of_section",
                format!(
                    "volume {}: NTFS references from {} ({} B) extend beyond the volume section (to {v_end})",
                    v.index, file_refs.file_offset, file_refs.size
                ),
            )),
            READ => {
                if file_refs.version != Some(want_version) {
                    findings.push(info(
                        "file_refs_version",
                        format!(
                            "volume {}: NTFS reference version {}, expected {want_version}",
                            v.index,
                            file_refs.version.unwrap_or(0)
                        ),
                    ));
                }
                if file_refs.declared.map(u64::from) != Some(file_refs.capacity) {
                    findings.push(info(
                        "file_refs_count_differs",
                        format!(
                            "volume {}: {} NTFS references declared, {} fit in the size",
                            v.index,
                            file_refs.declared.unwrap_or(0),
                            file_refs.capacity
                        ),
                    ));
                }
            }
            _ => {}
        }
        let directories_outside: Vec<u64> = v
            .directories
            .iter()
            .filter(|d| match (&d.name.text, &device_path) {
                (Some(n), Some(p)) => !on(n, p),
                _ => false,
            })
            .map(|d| d.index)
            .collect();
        if let Some(first) = directories_outside.first() {
            findings.push(anomaly(
                "directory_outside_volume",
                format!(
                    "volume {}: {} folders outside the device path, first {first}",
                    v.index,
                    directories_outside.len()
                ),
            ));
        }
        volumes.push(Volume {
            index: v.index,
            entry_offset: v.entry_offset,
            device_path,
            serial,
            serial_text: format!("{:04X}-{:04X}", serial >> 16, serial & 0xffff),
            serial_hex: hex(&e[16..20]),
            created_raw: created.to_string(),
            created_hex: hex(&e[8..16]),
            created_utc,
            created_state,
            name_check,
            file_refs,
            files: Vec::new(),
            directories_outside,
        });
    }

    // The same serial number on volumes with different device paths.
    for (i, a) in volumes.iter().enumerate() {
        if let Some(b) = volumes[i + 1..]
            .iter()
            .find(|b| b.serial == a.serial && b.device_path != a.device_path)
        {
            findings.push(info(
                "volume_serial_repeated",
                format!(
                    "serial number {} belongs to volume {} and volume {} with a different device path",
                    a.serial_text, a.index, b.index
                ),
            ));
        }
    }

    let mut links = Vec::new();
    for f in &r.files {
        let candidates: Vec<u64> = match &f.name.text {
            Some(n) => volumes
                .iter()
                .filter(|v| v.device_path.as_deref().is_some_and(|p| on(n, p)))
                .map(|v| v.index)
                .collect(),
            None => Vec::new(),
        };
        let volume = (candidates.len() == 1).then(|| candidates[0]);
        let mut serial_text = None;
        let mut reference_listed = None;
        if let Some(vi) = volume {
            let v = volumes.iter_mut().find(|v| v.index == vi).unwrap();
            v.files.push(f.index);
            serial_text = Some(v.serial_text.clone());
            if let Some(fr) = &f.file_reference
                && v.file_refs.state == READ
            {
                reference_listed = Some(
                    v.file_refs
                        .entries
                        .iter()
                        .any(|x| x.reference.hex == fr.hex),
                );
            }
        }
        links.push(FileLink {
            file: f.index,
            volume,
            serial_text,
            candidates,
            reference_listed,
        });
    }
    let unmatched: Vec<&FileLink> = links.iter().filter(|x| x.candidates.is_empty()).collect();
    let ambiguous: Vec<&FileLink> = links.iter().filter(|x| x.candidates.len() > 1).collect();
    if let Some(x) = unmatched.first() {
        findings.push(anomaly(
            "file_volume_unmatched",
            format!(
                "{} files without a volume with a matching device path, first metrics entry {}",
                unmatched.len(),
                x.file
            ),
        ));
    }
    if let Some(x) = ambiguous.first() {
        findings.push(anomaly(
            "file_volume_ambiguous",
            format!(
                "{} files match several volumes, first metrics entry {} (volumes {:?})",
                ambiguous.len(),
                x.file,
                x.candidates
            ),
        ));
    }
    let not_listed: Vec<&FileLink> = links
        .iter()
        .filter(|x| x.reference_listed == Some(false))
        .collect();
    if let Some(x) = not_listed.first() {
        findings.push(info(
            "file_reference_not_in_volume",
            format!(
                "{} files have an NTFS reference not on their volume's list, first metrics entry {}",
                not_listed.len(),
                x.file
            ),
        ));
    }
    let (files_unmatched, files_ambiguous) = (unmatched.len(), ambiguous.len());
    let files_linked = links.iter().filter(|x| x.volume.is_some()).count();
    let text = format!(
        "{} volumes, {files_linked} of {} files assigned ({files_unmatched} without a volume, {files_ambiguous} ambiguous)",
        volumes.len(),
        links.len()
    );
    (
        Volumes {
            state: READ,
            volumes,
            links,
            files_linked,
            files_unmatched,
            files_ambiguous,
            text,
        },
        findings,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefetch::MAX_DECOMPRESSED;
    use crate::prefetch::container::{self, SCCA_HEADER};
    use crate::prefetch::info::{self, Info, layout, tests::file};

    fn info(bytes: &[u8]) -> Info {
        info::describe(
            container::parse(bytes, "x.pf".into(), "h".into(), MAX_DECOMPRESSED).unwrap(),
        )
    }
    fn codes(i: &Info) -> Vec<&'static str> {
        i.findings.iter().map(|f| f.code).collect()
    }
    fn field(id: &str, n: &str, b: &[u8]) -> usize {
        let d = layout(id)
            .unwrap()
            .fields
            .iter()
            .find(|x| x.name == n)
            .unwrap();
        u32::from_le_bytes(b[SCCA_HEADER + d.offset..][..4].try_into().unwrap()) as usize
    }
    fn put16(b: &mut [u8], at: usize, t: &str) {
        for (i, u) in t.encode_utf16().enumerate() {
            b[at + 2 * i..at + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    fn set32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_field(b: &mut [u8], id: &str, n: &str, v: u32) {
        let d = layout(id)
            .unwrap()
            .fields
            .iter()
            .find(|x| x.name == n)
            .unwrap();
        set32(b, SCCA_HEADER + d.offset, v);
    }

    /// Two volumes for `id`. New filename strings and volume sections are
    /// appended after the helper's data (the old ones stay unreferenced):
    /// volume 0 `\VOLUME{01dd000000000001-1234abcd}` with files 0 and 1
    /// and NTFS references 0x…40 and 0x…41, volume 1 `\W` (serial
    /// 0x0bad_f00d, no references) with file 2. No folders.
    fn two_volumes(id: &str) -> Vec<u8> {
        let l = layout(id).unwrap();
        let mut b = file(id, "A.EXE", 2);
        let m = field(id, "metrics_offset", &b);
        let ve = l.volume_entry as usize;
        let (strings_size, volumes_size) = (256usize, 2 * ve + 256);
        let s = b.len();
        let v = s + strings_size;
        b.resize(v + volumes_size, 0);
        let total = b.len() as u32;
        set32(&mut b, 12, total);
        put_field(&mut b, id, "strings_offset", s as u32);
        put_field(&mut b, id, "strings_size", strings_size as u32);
        put_field(&mut b, id, "volumes_offset", v as u32);
        put_field(&mut b, id, "volumes_size", volumes_size as u32);
        put_field(&mut b, id, "volumes_count", 2);
        let name0 = "\\VOLUME{01dd000000000001-1234abcd}";
        let n0 = name0.encode_utf16().count();
        // Strings area after both entries.
        let mut at = 2 * ve;
        // Volume 0.
        set32(&mut b, v, at as u32);
        set32(&mut b, v + 4, n0 as u32);
        b[v + 8..v + 16].copy_from_slice(&0x01dd_0000_0000_0001u64.to_le_bytes());
        set32(&mut b, v + 16, 0x1234_abcd);
        put16(&mut b, v + at, name0);
        at += (n0 + 1) * 2;
        // Volume 0 file references: 2 entries.
        let header = if l.version == 17 { 8 } else { 16 };
        set32(&mut b, v + 20, at as u32);
        set32(&mut b, v + 24, (header + 16) as u32);
        set32(&mut b, v + at, if l.version == 17 { 1 } else { 3 });
        set32(&mut b, v + at + 4, 2);
        for (k, r) in [0x0003_0000_0000_0040u64, 0x0003_0000_0000_0041]
            .iter()
            .enumerate()
        {
            let p = v + at + header + k * 8;
            b[p..p + 8].copy_from_slice(&r.to_le_bytes());
        }
        at += header + 16;
        // Volume 1.
        let w = v + ve;
        set32(&mut b, w, at as u32);
        set32(&mut b, w + 4, 2);
        b[w + 8..w + 16].copy_from_slice(&134_420_000_000_000_000u64.to_le_bytes());
        set32(&mut b, w + 16, 0x0bad_f00d);
        put16(&mut b, v + at, "\\W");
        // File names: 0 and 1 on volume 0, 2 on volume 1.
        let names = [
            format!("{name0}\\A0"),
            format!("{name0}\\A1"),
            "\\W\\A2".to_string(),
        ];
        let (no, nc) = if l.version == 17 { (8, 12) } else { (12, 16) };
        let mut p = 0;
        for (i, n) in names.iter().enumerate() {
            let e = m + i * l.metric_entry as usize;
            let c = n.encode_utf16().count();
            set32(&mut b, e + no, p as u32);
            set32(&mut b, e + nc, c as u32);
            put16(&mut b, s + p, n);
            p += (c + 1) * 2;
        }
        assert!(p <= strings_size, "{id}: names {p} > {strings_size}");
        b
    }

    #[test]
    fn serials_of_two_volumes_are_not_interchangeable() {
        for id in ["v17", "v23", "v26", "v30_v1", "v30_v2", "v31"] {
            let i = info(&two_volumes(id));
            let v = &i.volumes;
            assert_eq!(v.state, READ, "{id}");
            assert_eq!(v.volumes.len(), 2, "{id}: {:?}", codes(&i));
            assert_eq!(v.volumes[0].serial_text, "1234-ABCD");
            assert_eq!(v.volumes[0].serial_hex, "cdab3412");
            assert_eq!(v.volumes[1].serial_text, "0BAD-F00D");
            assert_eq!(v.volumes[0].files, [0, 1], "{id}");
            assert_eq!(v.volumes[1].files, [2], "{id}");
            let serials: Vec<_> = v.links.iter().map(|x| x.serial_text.clone()).collect();
            assert_eq!(
                serials,
                [
                    Some("1234-ABCD".into()),
                    Some("1234-ABCD".into()),
                    Some("0BAD-F00D".into())
                ],
                "{id}"
            );
            assert_eq!(v.volumes[0].name_check.state, MATCH, "{id}");
            assert_eq!(v.volumes[1].name_check.state, NOT_APPLICABLE);
            assert_eq!(v.volumes[0].created_state, SET);
            assert!(
                v.volumes[1]
                    .created_utc
                    .as_deref()
                    .is_some_and(|t| t.starts_with("2026-12-17T16:53:20"))
            );
            assert_eq!(v.volumes[0].created_hex, "010000000000dd01");
            let fr = &v.volumes[0].file_refs;
            assert_eq!(fr.state, READ);
            assert_eq!(
                (fr.declared, fr.capacity, fr.entries.len()),
                (Some(2), 2, 2)
            );
            assert_eq!(fr.entries[1].reference.mft_entry, 0x41);
            if id == "v17" {
                assert_eq!(fr.version, Some(1));
                assert_eq!(v.links[0].reference_listed, None);
            } else {
                assert_eq!(fr.version, Some(3));
                // Metrics refs 0x40 and 0x41 are listed on volume 0.
                assert_eq!(v.links[0].reference_listed, Some(true), "{id}");
                assert_eq!(v.links[1].reference_listed, Some(true), "{id}");
                // Volume 1 has no file references to compare with.
                assert_eq!(v.links[2].reference_listed, None, "{id}");
            }
            assert_eq!(v.volumes[1].file_refs.state, EMPTY);
            assert_eq!(
                v.text,
                "2 volumes, 3 of 3 files assigned (0 without a volume, 0 ambiguous)"
            );
            assert_eq!(i.state, "ok", "{id}: {:?}", codes(&i));
        }
    }

    #[test]
    fn swapped_serials_follow_the_entry_and_are_reported() {
        let id = "v30_v2";
        let mut b = two_volumes(id);
        let v = field(id, "volumes_offset", &b);
        let ve = layout(id).unwrap().volume_entry as usize;
        // Swap the two serial numbers in the stored entries.
        set32(&mut b, v + 16, 0x0bad_f00d);
        set32(&mut b, v + ve + 16, 0x1234_abcd);
        let i = info(&b);
        let x = &i.volumes;
        // The files keep their volume by path; the serial comes from the
        // entry as stored, and the name check exposes the swap.
        assert_eq!(x.volumes[0].files, [0, 1]);
        assert_eq!(x.links[0].serial_text.as_deref(), Some("0BAD-F00D"));
        assert_eq!(x.links[2].serial_text.as_deref(), Some("1234-ABCD"));
        assert_eq!(x.volumes[0].name_check.state, DIFFERS);
        assert_eq!(
            x.volumes[0].name_check.serial_hex.as_deref(),
            Some("1234abcd")
        );
        let c = codes(&i);
        assert!(c.contains(&"volume_name_serial_differs"));
        assert!(!c.contains(&"volume_name_time_differs"));
        assert_eq!(i.state, "anomalies");
        // A wrong time in the name is reported as well.
        let mut b = two_volumes(id);
        b[v + 8] ^= 1;
        let c = codes(&info(&b));
        assert!(c.contains(&"volume_name_time_differs"));
        // The same serial on both volumes is shown, not merged.
        let mut b = two_volumes(id);
        set32(&mut b, v + ve + 16, 0x1234_abcd);
        let i = info(&b);
        assert!(codes(&i).contains(&"volume_serial_repeated"));
        assert_eq!(i.volumes.volumes[1].files, [2]);
    }

    #[test]
    fn unmatched_ambiguous_and_outside_names_are_reported() {
        let id = "v31";
        let mut b = two_volumes(id);
        let v = field(id, "volumes_offset", &b);
        let ve = layout(id).unwrap().volume_entry as usize;
        let s = field(id, "strings_offset", &b);
        // File 2 "\W\A2" becomes "\X\A2": no volume.
        let p = b[s..]
            .windows(4)
            .position(|w| w == [0x5c, 0, 0x57, 0])
            .unwrap();
        b[s + p + 2] = b'X';
        let i = info(&b);
        assert_eq!(i.volumes.links[2].volume, None);
        assert!(i.volumes.links[2].candidates.is_empty());
        assert_eq!(i.volumes.files_unmatched, 1);
        assert!(codes(&i).contains(&"file_volume_unmatched"));
        // Both volumes named "\W": file 2 matches two and gets none.
        let mut b = two_volumes(id);
        let w_path = u32::from_le_bytes(b[v + ve..v + ve + 4].try_into().unwrap());
        set32(&mut b, v, w_path);
        set32(&mut b, v + 4, 2);
        let i = info(&b);
        assert_eq!(i.volumes.links[2].candidates, [0, 1]);
        assert_eq!(i.volumes.links[2].volume, None);
        assert_eq!(
            i.volumes.links[0].volume, None,
            "\\VOLUME… no longer matches"
        );
        let c = codes(&i);
        assert!(c.contains(&"file_volume_ambiguous"));
        // A folder outside its volume (helper: "\V" with "\V\D0", "\V\D1").
        let mut b = file(id, "A.EXE", 2);
        let v = field(id, "volumes_offset", &b);
        put16(&mut b, v + ve + 6 + 2, "\\Q");
        let i = info(&b);
        assert_eq!(i.volumes.volumes[0].directories_outside, [0]);
        assert!(codes(&i).contains(&"directory_outside_volume"));
    }

    #[test]
    fn file_references_out_of_section_and_counts() {
        let id = "v26";
        let mut b = two_volumes(id);
        let v = field(id, "volumes_offset", &b);
        // Declared size runs past the volume section.
        set32(&mut b, v + 24, 1 << 20);
        let i = info(&b);
        assert_eq!(i.volumes.volumes[0].file_refs.state, OUT_OF_SECTION);
        assert!(codes(&i).contains(&"file_refs_out_of_section"));
        assert_eq!(i.volumes.links[0].reference_listed, None);
        // Count 5 with room for 2; version 9; one zero entry.
        let mut b = two_volumes(id);
        let at = u32::from_le_bytes(b[v + 20..v + 24].try_into().unwrap()) as usize;
        set32(&mut b, v + at, 9);
        set32(&mut b, v + at + 4, 5);
        b[v + at + 16..v + at + 24].fill(0);
        let i = info(&b);
        let fr = &i.volumes.volumes[0].file_refs;
        assert_eq!(
            (fr.version, fr.declared, fr.capacity),
            (Some(9), Some(5), 2)
        );
        assert_eq!(fr.zero, 1);
        assert_eq!(fr.entries[0].index, 1);
        assert_eq!(fr.entries[0].file_offset, (v + at + 24) as u64);
        let c = codes(&i);
        assert!(c.contains(&"file_refs_version"));
        assert!(c.contains(&"file_refs_count_differs"));
        // Metrics ref 0x40 is now missing from the volume list.
        assert_eq!(i.volumes.links[0].reference_listed, Some(false));
        assert!(c.contains(&"file_reference_not_in_volume"));
        // Invalid creation time.
        let mut b = two_volumes(id);
        b[v + 8..v + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        let i = info(&b);
        assert_eq!(i.volumes.volumes[0].created_state, INVALID);
        assert!(codes(&i).contains(&"volume_created_invalid"));
    }

    #[test]
    fn absent_without_file_information() {
        let mut b = file("v23", "A.EXE", 2);
        b[0..4].copy_from_slice(&99u32.to_le_bytes());
        let x = info(&b).volumes;
        assert_eq!(x.state, ABSENT);
        assert!(x.volumes.is_empty() && x.links.is_empty());
    }
}
