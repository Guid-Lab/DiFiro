//! DLL-05. Correlate synthetic observations, without opening any reported path.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "library-files-sample-v1";
const HEADER: usize = 8 + super::HEADER;
const FILE: usize = 36 + 260 * 2;
const PAIR: usize = super::WIDTH + FILE;
// Bound even the longest UTF-8 paths and their summaries within the manifest.
const LIMIT: usize = 4;
pub(crate) struct LibraryFiles;

fn valid_size(size: usize) -> bool {
    (HEADER + PAIR..=HEADER + LIMIT * PAIR).contains(&size) && (size - HEADER).is_multiple_of(PAIR)
}

impl Module for LibraryFiles {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL files · path and identity from the sample",
            format: "DFLF0001",
            structure: "library_files_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            valid_size(p.size)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DFLF0001 frame with name and SHA-256 without REGF fields is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "DLL file sample size does not match")?;
        parse(raw).map(Box::new).map(Inspection::LibraryFiles)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    list_sha256: String,
    #[serde(deserialize_with = "object")]
    list: super::Snapshot,
    files: Vec<Record>,
    summary: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] FileObservation);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileObservation {
    offset: usize,
    module_offset: usize,
    path: String,
    win32_error: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    identity: Option<Identity>,
    repeated_identity: bool,
    path_conflict: bool,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Identity(#[serde(deserialize_with = "object")] FileKey);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileKey {
    volume_serial: String,
    file_id_hex: String,
}

fn path(raw: &[u8], name: &str) -> Result<String> {
    let words: Vec<_> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_le_bytes(*w))
        .collect();
    let (text, padding) = words.split_at(words.iter().position(|&w| w == 0).unwrap_or(words.len()));
    ensure(
        !padding.is_empty() && padding.iter().all(|&w| w == 0),
        "DLL path terminator missing, or data after the path",
    )?;
    let path = String::from_utf16(text)
        .map_err(|_| crate::Error::Invalid("Invalid UTF-16LE in DLL path".into()))?;
    ensure(
        matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()),
        "A path starting with a drive letter is required",
    )?;
    let parts = path[3..].split('\\');
    ensure(
        parts.clone().next_back() == Some(name),
        "DLL file name does not match",
    )?;
    for part in parts {
        crate::storage::windows_component(part)?;
        ensure(
            part.trim() == part && part.chars().all(crate::process_list::image_char),
            "Path component outside the DLL profile",
        )?;
    }
    Ok(path)
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()) && raw.starts_with(b"DFLF0001"),
        "Invalid DFLF0001 frame",
    )?;
    let count = (raw.len() - HEADER) / PAIR;
    let start = HEADER + count * super::WIDTH;
    let list = super::parse(&raw[8..start])?;
    let mut files: Vec<Record> = Vec::with_capacity(count);
    for (i, super::Record(module)) in list.records.iter().enumerate() {
        let offset = start + i * FILE;
        let row = &raw[offset..offset + FILE];
        let module_offset = 8 + module.offset;
        ensure(
            row[..8] == raw[module_offset..module_offset + 8],
            "DLL module base does not match",
        )?;
        let win32_error = u32::from_le_bytes(row[8..12].try_into().unwrap());
        let identity = if win32_error == 0 {
            ensure(
                row[20..36].iter().any(|&v| v != 0),
                "Empty DLL file identifier",
            )?;
            let volume = u64::from_le_bytes(row[12..20].try_into().unwrap());
            // FILE_ID_128 is opaque. Preserve byte order, including leading zeroes.
            Some(Identity(FileKey {
                volume_serial: format!("{volume:016X}"),
                file_id_hex: format!(
                    "{:032X}",
                    u128::from_be_bytes(row[20..36].try_into().unwrap())
                ),
            }))
        } else {
            ensure(
                row[12..36] == [0; 24],
                "Identity present despite a DLL read error",
            )?;
            None
        };
        let mut file = FileObservation {
            offset,
            module_offset,
            path: path(&row[36..], &module.name)?,
            win32_error,
            identity,
            repeated_identity: false,
            path_conflict: false,
        };
        for Record(prev) in &mut files {
            if let (Some(a), Some(b)) = (&prev.identity, &file.identity) {
                if a == b {
                    prev.repeated_identity = true;
                    file.repeated_identity = true;
                } else if prev.path == file.path {
                    prev.path_conflict = true;
                    file.path_conflict = true;
                }
            }
        }
        files.push(Record(file));
    }
    let mut summary = format!(
        "DLL files · PID {} · entries {count} · synthetic sample. Files on disk and their match with memory were not checked.",
        list.pid
    );
    for (Record(f), super::Record(module)) in files.iter().zip(&list.records) {
        let label = match &f.identity {
            Some(Identity(id)) => format!("volume {} · ID {}", id.volume_serial, id.file_id_hex),
            None => format!("identity not determined · Win32 error {}", f.win32_error),
        };
        summary.push_str(&format!(
            "\n{} · {} · {label} · module and file bytes from {} and {}",
            module.base, f.path, f.module_offset, f.offset
        ));
        if f.repeated_identity {
            summary.push_str(" · repeated volume and ID pair");
        }
        if f.path_conflict {
            summary.push_str(" · different identifiers under the same path");
        }
    }
    Ok(Snapshot {
        schema: "difiro.library_files/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        list_sha256: crate::hash(&raw[8..start]),
        list,
        files,
        summary,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        self.summary.clone()
    }
    pub(crate) fn html(&self) -> String {
        format!("<pre style=\"white-space:pre-wrap;overflow-wrap:anywhere\">{}</pre><p>DFLF0001 · source.bin · positions from zero. A file record holds base +0, error +8, volume +12, ID +20, and path +36. List SHA-256 {}</p>{}",
          crate::report::escape(&self.summary), self.list_sha256,
          self.list.render_html("DFLL0001 · table positions relative to the start of the list (+8 in source.bin). Last address inclusive."))
    }
}

#[test]
fn rejects_short_extra_and_misaligned_frames() {
    let mut raw = vec![0; HEADER + PAIR];
    raw[..16].copy_from_slice(b"DFLF0001DFLL0001");
    raw[16] = 1;
    raw[20] = 88;
    raw[HEADER] = 1;
    raw[HEADER + 8] = 1;
    raw[HEADER + 12..HEADER + 22].copy_from_slice(b"a\0.\0d\0l\0l\0");
    let file = &mut raw[HEADER + super::WIDTH..];
    file[0] = 1;
    file[20] = 2;
    file[36..52].copy_from_slice(b"C\0:\0\\\0a\0.\0d\0l\0l\0");
    assert!(parse(&raw).is_ok());
    for end in 0..raw.len() {
        assert!(parse(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(parse(&raw).is_err());
    assert!(!valid_size(HEADER + (LIMIT + 1) * PAIR));
}
