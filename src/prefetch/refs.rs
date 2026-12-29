//! PF-08. File and folder references of one Prefetch copy: the file name
//! of every file metrics entry (a UTF-16 string in the filename strings
//! section) and the device path and directory strings of every volume
//! information entry.
//!
//! Every reference is kept, also a broken one. A string carries its
//! position (offset in the SCCA data, header included), the declared
//! number of characters, the raw bytes and the decoded text; a departure
//! is an error with its code and the unit and offset where it starts:
//! `out_of_section` (the string does not fit in its section),
//! `embedded_nul`, `invalid_utf16` (unpaired surrogate; Windows file names
//! allow them, so the text is kept with U+FFFD in its place and the raw
//! bytes stay exact) and `not_terminated` (no end-of-string character
//! after the declared characters). Nothing is repaired, dropped or merged.
//!
//! Layout: libscca documentation "Windows Prefetch File (PF) format"
//! (Joachim Metz, GFDL 1.3), commit
//! 3d7f0b9929d782e390bcfc8f749edbe671a81e23, sections "File metrics array
//! entry", "Filename strings", "Volume information entry" and "Directory
//! strings". Only the facts are used. PF-09 interprets the volumes.
use super::container::Finding;
use super::info::LayoutOut;
use serde::Serialize;

pub const READ: &str = "read";
pub const ABSENT: &str = "absent";
pub const OK: &str = "ok";
pub const OUT_OF_SECTION: &str = "out_of_section";
pub const EMBEDDED_NUL: &str = "embedded_nul";
pub const INVALID_UTF16: &str = "invalid_utf16";
pub const NOT_TERMINATED: &str = "not_terminated";

/// One departure inside a string, at the first unit where it occurs.
#[derive(Serialize, PartialEq, Debug)]
pub struct StrError {
    pub code: &'static str,
    /// Index of the UTF-16 unit, counted from the first character.
    pub unit: u64,
    /// Offset in the SCCA data.
    pub file_offset: u64,
    /// How many units have this departure (1 for the others).
    pub count: u64,
}

/// A UTF-16 little-endian string as stored.
#[derive(Serialize, PartialEq, Debug)]
pub struct Text {
    /// Offset of the first character in the SCCA data.
    pub file_offset: u64,
    /// Declared number of characters, end-of-string not included.
    pub chars: u64,
    /// "ok" or the code of the first error.
    pub state: &'static str,
    /// Decoded text; None when the string does not fit in its section.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Stored bytes of the characters that lie in the section.
    pub hex: String,
    pub errors: Vec<StrError>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct FileReference {
    pub hex: String,
    /// MFT entry number (low 48 bits).
    pub mft_entry: u64,
    /// Sequence number (high 16 bits).
    pub sequence: u16,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct FileRef {
    pub index: u64,
    /// Offset of the metrics entry in the SCCA data.
    pub entry_offset: u64,
    pub entry_hex: String,
    /// Name offset as stored, relative to the filename strings.
    pub name_offset: u32,
    pub flags: u32,
    /// Version 23 and later; None for version 17 and for zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_reference: Option<FileReference>,
    pub name: Text,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Directory {
    pub index: u64,
    /// Offset of the 2-byte character count in the SCCA data.
    pub count_offset: u64,
    pub name: Text,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct VolumeRef {
    pub index: u64,
    pub entry_offset: u64,
    /// Device path offset as stored, relative to the volume information.
    pub device_path_offset: u32,
    pub device_path: Text,
    /// Directory strings offset as stored, relative to the volume
    /// information.
    pub directories_offset: u32,
    pub directories_declared: u32,
    pub directories: Vec<Directory>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Refs {
    /// "read" or "absent".
    pub state: &'static str,
    pub files_declared: u64,
    pub files: Vec<FileRef>,
    pub files_with_errors: usize,
    pub volumes_declared: u64,
    pub volumes: Vec<VolumeRef>,
    pub directories: usize,
    pub directories_with_errors: usize,
    /// Non-zero bytes of the filename strings section that no file name
    /// covers (end-of-string characters included).
    pub unreferenced_bytes: u64,
    pub text: String,
}

fn absent(text: &str) -> Refs {
    Refs {
        state: ABSENT,
        files_declared: 0,
        files: Vec::new(),
        files_with_errors: 0,
        volumes_declared: 0,
        volumes: Vec::new(),
        directories: 0,
        directories_with_errors: 0,
        unreferenced_bytes: 0,
        text: text.into(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// An NTFS file reference split into MFT entry and sequence number.
pub fn file_reference(r: u64) -> FileReference {
    FileReference {
        hex: format!("{r:016x}"),
        mft_entry: r & 0xffff_ffff_ffff,
        sequence: (r >> 48) as u16,
    }
}

/// Reads `chars` characters at `start`, which must lie with their
/// end-of-string character before `end` (exclusive, already limited to
/// the SCCA data).
pub fn text(scca: &[u8], start: u64, chars: u64, end: u64) -> Text {
    let need = start.saturating_add(chars.saturating_mul(2));
    let mut errors = Vec::new();
    if need > end || start > end {
        let have = end.max(start).min(need);
        let bytes = if start < end {
            &scca[start as usize..have as usize]
        } else {
            &[][..]
        };
        errors.push(StrError {
            code: OUT_OF_SECTION,
            unit: (have.saturating_sub(start)) / 2,
            file_offset: have,
            count: 1,
        });
        return Text {
            file_offset: start,
            chars,
            state: OUT_OF_SECTION,
            text: None,
            hex: hex(bytes),
            errors,
        };
    }
    let bytes = &scca[start as usize..need as usize];
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    let at = |i: usize| StrError {
        code: "",
        unit: i as u64,
        file_offset: start + 2 * i as u64,
        count: 1,
    };
    let nuls: Vec<usize> = (0..units.len()).filter(|i| units[*i] == 0).collect();
    if let Some(first) = nuls.first() {
        errors.push(StrError {
            code: EMBEDDED_NUL,
            count: nuls.len() as u64,
            ..at(*first)
        });
    }
    let mut bad = Vec::new();
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        if (0xd800..0xdc00).contains(&u)
            && units
                .get(i + 1)
                .is_some_and(|n| (0xdc00..0xe000).contains(n))
        {
            i += 2;
            continue;
        }
        if (0xd800..0xe000).contains(&u) {
            bad.push(i);
        }
        i += 1;
    }
    if let Some(first) = bad.first() {
        errors.push(StrError {
            code: INVALID_UTF16,
            count: bad.len() as u64,
            ..at(*first)
        });
    }
    if need + 2 > end || u16_at(scca, need as usize) != 0 {
        errors.push(StrError {
            code: NOT_TERMINATED,
            ..at(units.len())
        });
    }
    errors.sort_by_key(|e| e.unit);
    Text {
        file_offset: start,
        chars,
        state: errors.first().map_or(OK, |e| e.code),
        text: Some(String::from_utf16_lossy(&units)),
        hex: hex(bytes),
        errors,
    }
}

fn anomaly(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "anomaly",
        code,
        text,
    }
}

/// Finding code for an error of a file name, device path or directory.
fn code(what: &str, error: &str) -> &'static str {
    match (what, error) {
        ("filename", OUT_OF_SECTION) => "filename_out_of_section",
        ("filename", EMBEDDED_NUL) => "filename_embedded_nul",
        ("filename", INVALID_UTF16) => "filename_invalid_utf16",
        ("filename", _) => "filename_not_terminated",
        ("device_path", OUT_OF_SECTION) => "device_path_out_of_section",
        ("device_path", EMBEDDED_NUL) => "device_path_embedded_nul",
        ("device_path", INVALID_UTF16) => "device_path_invalid_utf16",
        ("device_path", _) => "device_path_not_terminated",
        (_, OUT_OF_SECTION) => "directory_out_of_section",
        (_, EMBEDDED_NUL) => "directory_embedded_nul",
        (_, INVALID_UTF16) => "directory_invalid_utf16",
        _ => "directory_not_terminated",
    }
}

fn label(what: &str) -> &'static str {
    match what {
        "filename" => "file names",
        "device_path" => "device paths",
        _ => "folders",
    }
}

fn error_text(error: &str) -> &'static str {
    match error {
        OUT_OF_SECTION => "outside the section",
        EMBEDDED_NUL => "with an embedded NUL character",
        INVALID_UTF16 => "with invalid UTF-16",
        _ => "without a terminator",
    }
}

/// One finding per kind of error, with the count and the first place.
fn report(what: &'static str, items: &[(String, &Text)], findings: &mut Vec<Finding>) {
    for e in [OUT_OF_SECTION, EMBEDDED_NUL, INVALID_UTF16, NOT_TERMINATED] {
        let hit: Vec<_> = items
            .iter()
            .filter_map(|(w, t)| t.errors.iter().find(|x| x.code == e).map(|x| (w, x)))
            .collect();
        if let Some((w, x)) = hit.first() {
            findings.push(anomaly(
                code(what, e),
                format!(
                    "{} {} {}; first: {w}, character {} at offset {}",
                    hit.len(),
                    label(what),
                    error_text(e),
                    x.unit,
                    x.file_offset
                ),
            ));
        }
    }
}

/// Walks the references of the file information `l` read from `scca`.
pub fn walk(l: Option<&LayoutOut>, scca: &[u8]) -> (Refs, Vec<Finding>) {
    let Some(l) = l else {
        return (
            absent("none: file information not read, references were not traversed"),
            Vec::new(),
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
    let mut findings = Vec::new();

    // File names through the metrics entries.
    let entry = u64::from(l.metric_entry);
    let (m_off, m_count) = (val("metrics_offset"), val("metrics_count"));
    let s_off = val("strings_offset");
    let s_end = s_off.saturating_add(val("strings_size")).min(len);
    let fit = if m_off < len {
        ((len - m_off) / entry).min(m_count)
    } else {
        0
    };
    if fit < m_count {
        findings.push(anomaly(
            "metrics_truncated",
            format!("of {m_count} metrics entries, {fit} fit in the SCCA data"),
        ));
    }
    let v17 = l.version == 17;
    let mut covered = vec![false; s_end.saturating_sub(s_off) as usize];
    let mut files = Vec::new();
    for i in 0..fit {
        let at = (m_off + i * entry) as usize;
        let e = &scca[at..at + entry as usize];
        let (name_at, flags_at) = if v17 { (8, 16) } else { (12, 20) };
        let name_offset = u32_at(e, name_at);
        let chars = u64::from(u32_at(e, name_at + 4));
        let start = s_off.saturating_add(u64::from(name_offset));
        let name = text(scca, start, chars, s_end);
        let ended = !name.errors.iter().any(|x| x.code == NOT_TERMINATED);
        let used = start.saturating_add((chars + u64::from(ended)) * 2);
        if name.state != OUT_OF_SECTION {
            let (a, b) = ((start - s_off) as usize, (used.min(s_end) - s_off) as usize);
            covered[a..b].fill(true);
        }
        let file_reference = (!v17)
            .then(|| u64::from_le_bytes(e[24..32].try_into().unwrap()))
            .filter(|r| *r != 0)
            .map(file_reference);
        files.push(FileRef {
            index: i,
            entry_offset: at as u64,
            entry_hex: hex(e),
            name_offset,
            flags: u32_at(e, flags_at),
            file_reference,
            name,
        });
    }
    let named: Vec<(String, &Text)> = files
        .iter()
        .map(|f| (format!("metrics entry {}", f.index), &f.name))
        .collect();
    report("filename", &named, &mut findings);
    let unreferenced_bytes = covered
        .iter()
        .enumerate()
        .filter(|(i, c)| !**c && scca[s_off as usize + i] != 0)
        .count() as u64;
    if unreferenced_bytes > 0 {
        let first = covered
            .iter()
            .enumerate()
            .find(|(i, c)| !**c && scca[s_off as usize + i] != 0)
            .map_or(0, |(i, _)| s_off + i as u64);
        findings.push(Finding {
            kind: "info",
            code: "filename_strings_unreferenced",
            text: format!(
                "{unreferenced_bytes} nonzero bytes in the file name section not referenced by metrics, first at {first}"
            ),
        });
    }

    // Device paths and directory strings through the volume entries.
    let ventry = u64::from(l.volume_entry);
    let (v_off, v_count) = (val("volumes_offset"), val("volumes_count"));
    let v_end = v_off.saturating_add(val("volumes_size")).min(len);
    let vfit = if v_off < v_end {
        ((v_end - v_off) / ventry).min(v_count)
    } else {
        0
    };
    if vfit < v_count {
        findings.push(anomaly(
            "volumes_truncated",
            format!("of {v_count} volume entries, {vfit} fit in the section"),
        ));
    }
    let mut volumes = Vec::new();
    for i in 0..vfit {
        let at = (v_off + i * ventry) as usize;
        let e = &scca[at..at + ventry as usize];
        let device_path_offset = u32_at(e, 0);
        let device_path = text(
            scca,
            v_off.saturating_add(u64::from(device_path_offset)),
            u64::from(u32_at(e, 4)),
            v_end,
        );
        let directories_offset = u32_at(e, 28);
        let directories_declared = u32_at(e, 32);
        let mut directories = Vec::new();
        let mut pos = v_off.saturating_add(u64::from(directories_offset));
        for d in 0..u64::from(directories_declared) {
            if pos.saturating_add(2) > v_end {
                break;
            }
            let chars = u64::from(u16_at(scca, pos as usize));
            let name = text(scca, pos + 2, chars, v_end);
            let stop = name.state == OUT_OF_SECTION;
            directories.push(Directory {
                index: d,
                count_offset: pos,
                name,
            });
            if stop {
                break;
            }
            pos += 2 + (chars + 1) * 2;
        }
        if (directories.len() as u64) < u64::from(directories_declared) {
            findings.push(anomaly(
                "directories_missing",
                format!(
                    "volume {i}: {directories_declared} folders declared, {} read in the volume section",
                    directories.len()
                ),
            ));
        }
        volumes.push(VolumeRef {
            index: i,
            entry_offset: at as u64,
            device_path_offset,
            device_path,
            directories_offset,
            directories_declared,
            directories,
        });
    }
    let paths: Vec<(String, &Text)> = volumes
        .iter()
        .map(|v| (format!("volume {}", v.index), &v.device_path))
        .collect();
    report("device_path", &paths, &mut findings);
    let dirs: Vec<(String, &Text)> = volumes
        .iter()
        .flat_map(|v| {
            v.directories
                .iter()
                .map(move |d| (format!("volume {}, folder {}", v.index, d.index), &d.name))
        })
        .collect();
    report("directory", &dirs, &mut findings);

    let files_with_errors = files.iter().filter(|f| f.name.state != OK).count();
    let directories = dirs.len();
    let directories_with_errors = dirs.iter().filter(|(_, t)| t.state != OK).count();
    let text = format!(
        "{} of {m_count} files ({files_with_errors} with errors), {} of {v_count} volumes, {directories} folders ({directories_with_errors} with errors)",
        files.len(),
        volumes.len()
    );
    (
        Refs {
            state: READ,
            files_declared: m_count,
            files,
            files_with_errors,
            volumes_declared: v_count,
            volumes,
            directories,
            directories_with_errors,
            unreferenced_bytes,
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
    fn names(r: &Refs) -> Vec<String> {
        r.files
            .iter()
            .map(|f| f.name.text.clone().unwrap_or_default())
            .collect()
    }

    #[test]
    fn every_version_walks_names_and_folders() {
        for id in ["v17", "v23", "v26", "v30_v1", "v30_v2", "v31"] {
            let i = info(&file(id, "A.EXE", 2));
            let r = &i.refs;
            assert_eq!(r.state, READ, "{id}");
            assert_eq!(names(r), ["\\V\\A0", "\\V\\A1", "\\V\\A2"], "{id}");
            assert!(
                r.files
                    .iter()
                    .all(|f| f.name.state == OK && f.flags == 0x200)
            );
            assert_eq!(
                r.files[1].name.file_offset,
                field(id, "strings_offset", &file(id, "A.EXE", 2)) as u64 + 12
            );
            if id == "v17" {
                assert!(r.files[0].file_reference.is_none());
            } else {
                let f = r.files[2].file_reference.as_ref().unwrap();
                assert_eq!((f.mft_entry, f.sequence), (0x42, 3), "{id}");
            }
            assert_eq!(r.volumes.len(), 1);
            let v = &r.volumes[0];
            assert_eq!(v.device_path.text.as_deref(), Some("\\V"));
            let d: Vec<_> = v
                .directories
                .iter()
                .map(|d| d.name.text.as_deref().unwrap())
                .collect();
            assert_eq!(d, ["\\V\\D0", "\\V\\D1"], "{id}");
            assert_eq!(r.unreferenced_bytes, 0, "{id}");
            assert_eq!(
                r.text,
                "3 of 3 files (0 with errors), 1 of 1 volumes, 2 folders (0 with errors)"
            );
            assert_eq!(i.state, "ok", "{id}: {:?}", codes(&i));
        }
    }

    #[test]
    fn broken_characters_keep_their_place_and_error() {
        let mut b = file("v30_v2", "A.EXE", 2);
        let s = field("v30_v2", "strings_offset", &b);
        // Name 1: unpaired high surrogate in place of "A" (unit 3).
        b[s + 12 + 6..s + 12 + 8].copy_from_slice(&0xd800u16.to_le_bytes());
        // Name 2: no end-of-string character.
        b[s + 24 + 10..s + 24 + 12].copy_from_slice(&0x0041u16.to_le_bytes());
        let i = info(&b);
        let f = &i.refs.files;
        assert_eq!(f[0].name.state, OK);
        let n1 = &f[1].name;
        assert_eq!(n1.state, INVALID_UTF16);
        assert_eq!(n1.text.as_deref(), Some("\\V\\\u{fffd}1"));
        assert_eq!(n1.hex, "5c0056005c0000d83100");
        assert_eq!(
            n1.errors,
            [StrError {
                code: INVALID_UTF16,
                unit: 3,
                file_offset: (s + 12 + 6) as u64,
                count: 1
            }]
        );
        let n2 = &f[2].name;
        assert_eq!(n2.state, NOT_TERMINATED);
        assert_eq!(n2.text.as_deref(), Some("\\V\\A2"));
        assert_eq!(n2.errors[0].unit, 5);
        assert_eq!(n2.errors[0].file_offset, (s + 24 + 10) as u64);
        assert_eq!(i.refs.files_with_errors, 2);
        let c = codes(&i);
        assert!(c.contains(&"filename_invalid_utf16"));
        assert!(c.contains(&"filename_not_terminated"));
        // The stray "A" after name 2 is not covered by any reference.
        assert!(c.contains(&"filename_strings_unreferenced"));
        assert_eq!(i.refs.unreferenced_bytes, 1);
        assert_eq!(i.state, "anomalies");
        // A valid surrogate pair is not an error.
        let mut b = file("v30_v2", "A.EXE", 2);
        b[s + 6..s + 10].copy_from_slice(&[0x3d, 0xd8, 0x00, 0xde]);
        b[s + 4..s + 6].copy_from_slice(&0x0058u16.to_le_bytes());
        let r = info(&b).refs;
        assert_eq!(r.files[0].name.state, OK);
        assert_eq!(r.files[0].name.text.as_deref(), Some("\\VX\u{1f600}"));
    }

    #[test]
    fn out_of_section_and_embedded_nul_are_kept() {
        let mut b = file("v26", "A.EXE", 2);
        let m = field("v26", "metrics_offset", &b);
        let s = field("v26", "strings_offset", &b);
        // Entry 0 points past the 64-byte filename strings section.
        b[m + 12..m + 16].copy_from_slice(&60u32.to_le_bytes());
        // Name 1 has a NUL at unit 1.
        b[s + 12 + 2..s + 12 + 4].fill(0);
        let i = info(&b);
        let f = &i.refs.files;
        assert_eq!(f.len(), 3, "broken entries are not dropped");
        assert_eq!(f[0].name.state, OUT_OF_SECTION);
        assert_eq!(f[0].name.text, None);
        assert_eq!(f[0].name.hex, "00000000");
        assert_eq!(f[0].name.errors[0].file_offset, (s + 64) as u64);
        assert_eq!(f[0].name.errors[0].unit, 2);
        assert_eq!(f[1].name.state, EMBEDDED_NUL);
        assert_eq!(f[1].name.text.as_deref(), Some("\\\0\\A1"));
        assert_eq!(f[1].name.errors[0].unit, 1);
        let c = codes(&i);
        assert!(c.contains(&"filename_out_of_section"));
        assert!(c.contains(&"filename_embedded_nul"));
    }

    #[test]
    fn folders_past_the_volume_section_are_reported() {
        let mut b = file("v31", "A.EXE", 2);
        let v = field("v31", "volumes_offset", &b);
        // Declare 5 folders; only 2 are stored, the rest of the section is
        // zeros, read as empty names until the section ends.
        b[v + 32..v + 36].copy_from_slice(&5u32.to_le_bytes());
        // Second folder claims 100 characters.
        let ve = layout("v31").unwrap().volume_entry as usize;
        b[v + ve + 6 + 14..v + ve + 6 + 16].copy_from_slice(&100u16.to_le_bytes());
        let i = info(&b);
        let d = &i.refs.volumes[0].directories;
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].name.state, OK);
        assert_eq!(d[1].name.state, OUT_OF_SECTION);
        assert_eq!(d[1].count_offset, (v + ve + 20) as u64);
        let c = codes(&i);
        assert!(c.contains(&"directory_out_of_section"));
        assert!(c.contains(&"directories_missing"));
        assert_eq!(i.refs.directories_with_errors, 1);
    }

    #[test]
    fn metrics_beyond_the_data_and_unknown_layout() {
        let mut b = file("v23", "A.EXE", 2);
        let n = layout("v23")
            .unwrap()
            .fields
            .iter()
            .find(|x| x.name == "metrics_count")
            .unwrap()
            .offset;
        b[SCCA_HEADER + n..SCCA_HEADER + n + 4].copy_from_slice(&1_000_000u32.to_le_bytes());
        let i = info(&b);
        assert!(codes(&i).contains(&"metrics_truncated"));
        assert_eq!(i.refs.files_declared, 1_000_000);
        assert!(i.refs.files.len() < 1_000_000);
        let mut b = file("v23", "A.EXE", 2);
        b[0..4].copy_from_slice(&99u32.to_le_bytes());
        let r = info(&b).refs;
        assert_eq!(r.state, ABSENT);
        assert!(r.files.is_empty());
    }
}
