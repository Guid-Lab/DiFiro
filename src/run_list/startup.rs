//! DI-006bl. DFRN0008. The common and the current user's Startup folders.
//! Each file keeps its find-data metadata and, up to a DiFiro limit, its whole content.
//! A shortcut is not resolved here. Its target stays unknown until a LNK parser exists.
use super::*;

pub const STARTUP: &str = "run-startup-lab-v1";
pub(super) const LOCATION: &str = "DFRN0008 · source.bin · FILETIME at 8 and 16, folder count +24. From 28, a folder block: scope +0, SHGetKnownFolderPath result +4, open +8, enumeration end +12, files +16, path characters +20, UTF-16LE path +24. After the block, the folder files: attributes +0, creation +4, access +12, write +20, size +28, name characters +36, content read result +40, content bytes +44, content SHA-256 +48, UTF-16LE name +80, then content.";
const START: usize = 28;
const FOLDER: usize = 24;
const FILE: usize = 80;
/// DiFiro limits. More files or a larger file are recorded as gaps by the probe.
const MAX_FILES: usize = 12;
pub(super) const MAX_CONTENT: usize = 256 << 10;
const MAX_PATH_UNITS: usize = 1024;
const MAX_NAME_UNITS: usize = 255;
const NAME_PREVIEW: usize = 32;
const PATH_PREVIEW: usize = 128;
/// The probe did not open a directory or a reparse point. Not a Win32 code.
pub const NOT_FILE: u32 = 0xDF1F_0002;
/// The size seen in find data and the bytes read differ. Not a Win32 code.
pub const CHANGED: u32 = 0xDF1F_0003;
const ERROR_NO_MORE_FILES: u32 = 18;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
pub(crate) struct Startup;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    gaps: usize,
    folders: Vec<Folder>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Folder(#[serde(deserialize_with = "object")] Place);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    offset: usize,
    scope: String,
    known_folder: String,
    resolve_code: u32,
    open_code: u32,
    end_code: u32,
    count: usize,
    path: String,
    path_marked: bool,
    path_shortened: bool,
    status: String,
    /// SHA-256 of the folder block with the full path.
    block_sha256: String,
    files: Vec<Item>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Item(#[serde(deserialize_with = "object")] Found);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Found {
    offset: usize,
    name: String,
    name_units: usize,
    escaped: bool,
    shortened: bool,
    attributes: u32,
    kind: String,
    flags: String,
    created_utc: String,
    accessed_utc: String,
    written_utc: String,
    size: u64,
    content_code: u32,
    content_offset: usize,
    content_bytes: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    content_sha256: Option<String>,
    status: String,
    record_sha256: String,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}

impl Survey {
    pub(super) fn gaps(&self) -> usize {
        self.gaps
    }
    pub(super) fn files(&self) -> usize {
        self.folders.iter().map(|Folder(f)| f.files.len()).sum()
    }
    pub(super) fn summary(&self) -> String {
        let mut out = String::new();
        for Folder(f) in &self.folders {
            out.push_str(&format!(
                "\nFolder · {} · {} · {} · {} · files {} · path 0x{:08X} · open {} · end {} · byte {}",
                f.scope,
                f.known_folder,
                f.path,
                f.status,
                f.count,
                f.resolve_code,
                f.open_code,
                f.end_code,
                f.offset
            ));
            for Item(e) in &f.files {
                out.push_str(&format!(
                    "\nFile · {} · {} · {}{} · {} B · {} · modified {} · byte {}{}",
                    f.scope,
                    e.name,
                    e.kind,
                    e.flags_text(),
                    e.size,
                    e.status,
                    e.written_utc,
                    e.offset,
                    e.content_sha256
                        .as_ref()
                        .map(|h| format!(" · SHA-256 {h}"))
                        .unwrap_or_default()
                ));
            }
        }
        out
    }
    pub(super) fn html(&self) -> String {
        use crate::report::escape;
        let mut out = String::from(
            "<table><thead><tr><th>Byte</th><th>Folder</th><th>Name</th><th>Kind</th><th>Attributes</th><th>Created UTC</th><th>Modified UTC</th><th>Accessed UTC</th><th>Size (B)</th><th>State</th><th>Content SHA-256</th></tr></thead><tbody>",
        );
        for Folder(f) in &self.folders {
            for Item(e) in &f.files {
                out.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>0x{:08X}{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    e.offset,
                    escape(&f.scope),
                    escape(&e.name),
                    escape(&e.kind),
                    e.attributes,
                    escape(&e.flags_text()),
                    e.created_utc,
                    e.written_utc,
                    e.accessed_utc,
                    e.size,
                    escape(&e.status),
                    e.content_sha256.as_deref().unwrap_or("—")
                ));
            }
        }
        out.push_str("</tbody></table>");
        out
    }
}
impl Found {
    fn flags_text(&self) -> String {
        if self.flags.is_empty() {
            String::new()
        } else {
            format!(" · {}", self.flags)
        }
    }
}

fn max_size() -> usize {
    wide::MAX_FRAME
}
impl Module for Startup {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: STARTUP,
            name: "Windows Autostart · common and user startup folders in the lab",
            format: "DFRN0008",
            structure: "run_list_v8",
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
                && crate::batch::portable(&p.source_name)
                && (START + 2 * FOLDER..=max_size()).contains(&p.size),
            "Invalid startup folder read plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Startup folder read missing".into()))?;
        ensure(
            raw.len() == p.size,
            "Startup folder read size does not match the plan",
        )?;
        parse(raw).map(Inspection::Run)
    }
}

fn units(raw: &[u8]) -> Vec<u16> {
    raw.as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect()
}

fn folder_status(resolve: u32, open: u32, end: u32, count: usize) -> Result<(String, bool)> {
    if resolve != 0 {
        return Ok((
            format!("Path not determined · HRESULT 0x{resolve:08X} · gap"),
            true,
        ));
    }
    Ok(match (open, end, count) {
        (0, ERROR_NO_MORE_FILES, 0) => ("Empty folder".into(), false),
        (0, ERROR_NO_MORE_FILES, _) => ("Folder read".into(), false),
        (0, wide::LIMIT, _) => ("DiFiro limit · gap".into(), true),
        (0, e, _) if e != 0 => (format!("Enumeration interrupted · code {e} · gap"), true),
        (2 | 3, 0, 0) => ("Folder missing".into(), false),
        (5, 0, 0) => ("Access denied · gap".into(), true),
        (o, 0, 0) if o != 0 => (format!("Open error · code {o} · gap"), true),
        _ => {
            return Err(Error::Invalid(
                "Inconsistent startup folder enumeration result".into(),
            ));
        }
    })
}

fn file_status(attributes: u32, code: u32) -> Result<(&'static str, String, bool)> {
    let directory = attributes & DIRECTORY != 0;
    let reparse = attributes & REPARSE != 0;
    let kind = if reparse {
        "Reparse point"
    } else if directory {
        "Subfolder"
    } else {
        "File"
    };
    ensure(
        (directory || reparse) == (code == NOT_FILE),
        "Inconsistent startup folder entry kind",
    )?;
    let (status, gap) = match code {
        0 => ("Content in source.bin".into(), false),
        NOT_FILE if reparse => ("Not followed · gap".into(), true),
        NOT_FILE => ("Subfolder not opened".into(), false),
        wide::LIMIT => ("File over the DiFiro limit · gap".into(), true),
        CHANGED => ("Size changed during the read · gap".into(), true),
        5 => ("Access denied to content · gap".into(), true),
        32 => ("File in use · gap".into(), true),
        c => (format!("Content read error · code {c} · gap"), true),
    };
    Ok((kind, status, gap))
}

fn flags(attributes: u32) -> String {
    [(0x1, "read-only"), (0x2, "hidden"), (0x4, "system")]
        .into_iter()
        .filter(|(bit, _)| attributes & bit != 0)
        .map(|(_, name)| name)
        .collect::<Vec<_>>()
        .join(" · ")
}

fn name(units: &[u16]) -> Result<wide::Shown> {
    ensure(
        !units.is_empty()
            && units.len() <= MAX_NAME_UNITS
            && !units.iter().any(|&u| matches!(u, 0 | 0x2F | 0x5C))
            && units != [0x2E]
            && units != [0x2E, 0x2E],
        "Startup folder file name out of range",
    )?;
    Ok(wide::show(&wide::pieces(units), NAME_PREVIEW))
}

pub(super) fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        (START + 2 * FOLDER..=max_size()).contains(&raw.len()) && raw.starts_with(b"DFRN0008"),
        "Invalid startup folder frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| wide::word(raw, i);
    ensure(word(24) == 2, "Expected two startup folders")?;
    let mut at = START;
    let mut gaps = 0;
    let mut total = 0;
    let mut folders = Vec::new();
    for (scope, label, known) in [
        (
            1,
            "Common",
            "FOLDERID_CommonStartup {82A5EA35-D9CD-47C5-9629-E15D2F714E6E}",
        ),
        (
            2,
            "User",
            "FOLDERID_Startup {B97D20BB-F46A-4C97-BA10-5E3608430854}",
        ),
    ] {
        let offset = at;
        ensure(at + FOLDER <= raw.len(), "Truncated startup folder block")?;
        ensure(word(at) == scope, "Unexpected startup folder scope")?;
        let (resolve_code, open_code, end_code) = (word(at + 4), word(at + 8), word(at + 12));
        let count = word(at + 16) as usize;
        let path_units = word(at + 20) as usize;
        ensure(
            if resolve_code == 0 {
                (1..=MAX_PATH_UNITS).contains(&path_units)
            } else {
                path_units == 0 && open_code == 0 && end_code == 0 && count == 0
            },
            "Inconsistent startup folder path",
        )?;
        let (status, gap) = folder_status(resolve_code, open_code, end_code, count)?;
        gaps += usize::from(gap);
        at += FOLDER;
        ensure(
            at + 2 * path_units <= raw.len(),
            "Truncated startup folder path",
        )?;
        let wide_path = units(&raw[at..at + 2 * path_units]);
        ensure(
            !wide_path.contains(&0),
            "NUL character in startup folder path",
        )?;
        let path = wide::show(&wide::pieces(&wide_path), PATH_PREVIEW);
        at += 2 * path_units;
        let block_sha256 = crate::hash(&raw[offset..at]);
        ensure(
            count <= MAX_FILES - total,
            "Too many files in startup folders",
        )?;
        total += count;
        let mut names = std::collections::BTreeSet::new();
        let mut files = Vec::new();
        for _ in 0..count {
            let start = at;
            ensure(at + FILE <= raw.len(), "Truncated startup file entry")?;
            let attributes = word(at);
            let time = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().expect("FILETIME"));
            let (created, accessed, written, size) =
                (time(at + 4), time(at + 12), time(at + 20), time(at + 28));
            let name_units = word(at + 36) as usize;
            let content_code = word(at + 40);
            let content_bytes = word(at + 44) as usize;
            let digest = &raw[at + 48..at + 80];
            ensure(
                at + FILE + 2 * name_units <= raw.len(),
                "Truncated startup file name",
            )?;
            let wide_name = units(&raw[at + FILE..at + FILE + 2 * name_units]);
            let shown = name(&wide_name)?;
            let key: String = wide::pieces(&wide_name).into_iter().map(|p| p.0).collect();
            ensure(
                names.insert(key.to_uppercase()),
                "Repeated file name in a startup folder",
            )?;
            let (kind, status, gap) = file_status(attributes, content_code)?;
            gaps += usize::from(gap);
            let content_offset = at + FILE + 2 * name_units;
            let content_sha256 = if content_code == 0 {
                ensure(
                    content_bytes as u64 == size && content_bytes <= MAX_CONTENT,
                    "Content length differs from the startup file size",
                )?;
                ensure(
                    content_offset + content_bytes <= raw.len(),
                    "Truncated startup file content",
                )?;
                let hex = crate::hash(&raw[content_offset..content_offset + content_bytes]);
                let stored: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                ensure(hex == stored, "Startup file content SHA-256 does not match")?;
                Some(hex)
            } else {
                ensure(
                    content_bytes == 0 && digest.iter().all(|&b| b == 0),
                    "Content for an unread startup file",
                )?;
                ensure(
                    content_code != wide::LIMIT || size > MAX_CONTENT as u64,
                    "DiFiro limit for a small startup file",
                )?;
                None
            };
            at = content_offset + content_bytes;
            files.push(Item(Found {
                offset: start,
                name: shown.text,
                name_units,
                escaped: shown.marked,
                shortened: shown.shortened,
                attributes,
                kind: kind.into(),
                flags: flags(attributes),
                created_utc: crate::clock::utc(created)?,
                accessed_utc: crate::clock::utc(accessed)?,
                written_utc: crate::clock::utc(written)?,
                size,
                content_code,
                content_offset,
                content_bytes,
                content_sha256,
                status,
                record_sha256: crate::hash(&raw[start..at]),
            }));
        }
        folders.push(Folder(Place {
            offset,
            scope: label.into(),
            known_folder: known.into(),
            resolve_code,
            open_code,
            end_code,
            count,
            path: path.text,
            path_marked: path.marked,
            path_shortened: path.shortened,
            status,
            block_sha256,
            files,
        }));
    }
    ensure(at == raw.len(), "Extra startup folder data")?;
    Ok(Snapshot {
        schema: "difiro.run_list/8".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: Vec::new(),
        machine: None,
        profiles: None,
        startup: Some(Box::new(Survey {
            interval,
            gaps,
            folders,
        })),
        tasks: None,
        services: None,
        shellex: None,
        publisher: None,
    })
}

/// RUN-11. Access times are left out, because reading the folder can change them.
pub(super) fn readout(raw: &[u8]) -> Result<compare::State> {
    let Some(s) = parse(raw)?.startup else {
        return Err(Error::Invalid("Startup folder read missing".into()));
    };
    let text = |at: usize, count: usize| units(&raw[at..at + 2 * count]);
    let field = |label, value| compare::Field { label, value };
    let mut scopes = Vec::new();
    for Folder(f) in s.folders {
        let mut rows = Vec::new();
        for Item(i) in f.files {
            let content = match (&i.content_sha256, compare::gap(&i.status)) {
                (Some(h), _) => compare::Value::text(h),
                (None, Some(why)) => compare::Value::Unread(why),
                (None, None) => compare::Value::Absent,
            };
            rows.push(compare::Row {
                offset: i.offset,
                sha256: i.record_sha256,
                name: text(i.offset + FILE, i.name_units),
                fields: vec![
                    field("Type", compare::Value::text(&i.kind)),
                    field("Content SHA-256", content),
                    field("Size in bytes", compare::Value::text(&i.size.to_string())),
                    field("Modified", compare::Value::text(&i.written_utc)),
                    field("Created", compare::Value::text(&i.created_utc)),
                    field(
                        "Attributes",
                        compare::Value::text(&format!("0x{:X}", i.attributes)),
                    ),
                ],
                limited: false,
            });
        }
        scopes.push(compare::Scope {
            label: f.scope,
            place: (f.resolve_code == 0).then(|| {
                let count = wide::word(raw, f.offset + 20) as usize;
                text(f.offset + FOLDER, count)
            }),
            gap: compare::gap(&f.status),
            rows,
        });
    }
    Ok(compare::State {
        interval: Some(s.interval),
        view: None,
        list_gap: None,
        scopes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Attributes, name, content (None for a coded entry), content code.
    type Entry<'a> = (u32, &'a str, Option<&'a [u8]>, u32);

    fn frame(folders: &[(u32, &str, Vec<Entry>)]) -> Vec<u8> {
        let mut raw = b"DFRN0008".to_vec();
        raw.extend(130_000_000_000_000_000u64.to_le_bytes());
        raw.extend(130_000_000_000_010_000u64.to_le_bytes());
        raw.extend((folders.len() as u32).to_le_bytes());
        for (scope, path, files) in folders {
            let wide: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for v in [
                *scope,
                0,
                0,
                18,
                files.len() as u32,
                (wide.len() / 2) as u32,
            ] {
                raw.extend(v.to_le_bytes());
            }
            raw.extend(&wide);
            for (attributes, name, content, code) in files {
                let n: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
                let body = content.unwrap_or_default();
                raw.extend(attributes.to_le_bytes());
                for t in [1u64, 2, 3] {
                    raw.extend((130_000_000_000_000_000u64 + t).to_le_bytes());
                }
                raw.extend((body.len() as u64).to_le_bytes());
                raw.extend(((n.len() / 2) as u32).to_le_bytes());
                raw.extend(code.to_le_bytes());
                raw.extend((body.len() as u32).to_le_bytes());
                if content.is_some() {
                    use sha2::Digest;
                    raw.extend(sha2::Sha256::digest(body));
                } else {
                    raw.extend([0; 32]);
                }
                raw.extend(&n);
                raw.extend(body);
            }
        }
        raw
    }

    fn two() -> Vec<u8> {
        frame(&[
            (
                1,
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
                vec![(0x20, "Atlas.lnk", Some(b"L\0\0\0common"), 0)],
            ),
            (
                2,
                r"C:\Users\lab\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\StartUp",
                vec![
                    (0x20, "Atlas.lnk", Some(b"L\0\0\0user"), 0),
                    (0x26, "desktop.ini", Some(b"[.ShellClassInfo]"), 0),
                    (0x10, "Stare", None, NOT_FILE),
                ],
            ),
        ])
    }

    #[test]
    fn compared_folders_separate_content_removal_and_denial() {
        use super::super::compare::tests::{LATER, compare, counts};
        let at = |mut raw: Vec<u8>| {
            raw[8..16].copy_from_slice(&LATER.to_le_bytes());
            raw[16..24].copy_from_slice(&(LATER + 10).to_le_bytes());
            raw
        };
        let user = r"C:\Users\lab\StartUp";
        let one = |files| frame(&[(1, r"C:\Common", vec![]), (2, user, files)]);
        fn file<'a>(name: &'a str, body: &'a [u8]) -> Entry<'a> {
            (0x20, name, Some(body), 0)
        }
        let before = one(vec![file("Atlas.lnk", b"L1"), file("Znika.lnk", b"L2")]);
        let after = at(one(vec![
            file("Atlas.lnk", b"L3"),
            (0x20, "Nowy.lnk", None, 32),
        ]));
        let c = compare(STARTUP, &before, &after);
        assert_eq!(counts(&c), [1, 1, 1, 0, 0]);
        assert!(c.summary().contains("Content SHA-256"));
        // The same file that can no longer be read is not a changed file.
        let locked = at(one(vec![
            (0x20, "Atlas.lnk", None, 32),
            file("Znika.lnk", b"L2"),
        ]));
        let c = compare(STARTUP, &before, &locked);
        assert!(c.summary().contains("not compared"), "{}", c.summary());
        // A folder that points elsewhere is a change, and its files stay undecided.
        let moved = at(frame(&[
            (1, r"C:\Common", vec![]),
            (2, r"D:\Inny", vec![file("Atlas.lnk", b"L1")]),
        ]));
        let c = compare(STARTUP, &before, &moved);
        assert_eq!(counts(&c), [1, 0, 0, 3, 0]);
        assert!(c.summary().contains("(folder location)"));
    }

    #[test]
    fn same_shortcut_in_both_folders_has_two_sources() {
        let snap = parse(&two()).unwrap();
        let survey = snap.startup.as_ref().unwrap();
        assert_eq!(survey.files(), 4);
        assert_eq!(survey.gaps(), 0);
        let atlas: Vec<_> = survey
            .folders
            .iter()
            .flat_map(|Folder(f)| f.files.iter().map(move |Item(e)| (f, e)))
            .filter(|(_, e)| e.name == "Atlas.lnk")
            .collect();
        assert_eq!(atlas.len(), 2);
        assert_ne!(atlas[0].0.scope, atlas[1].0.scope);
        assert_ne!(atlas[0].0.path, atlas[1].0.path);
        assert_ne!(atlas[0].1.offset, atlas[1].1.offset);
        assert_ne!(atlas[0].1.content_sha256, atlas[1].1.content_sha256);
        let text = snap.summary();
        assert!(text.contains("Folder · Common"));
        assert!(text.contains("File · User · desktop.ini · File · hidden · system"));
        assert!(text.contains("Subfolder not opened"));
        let json = serde_json::to_vec(&snap).unwrap();
        let back: Snapshot = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, snap);
    }

    #[test]
    fn rejects_truncation_tamper_and_trailing_data() {
        let raw = two();
        for end in 0..raw.len() {
            assert!(parse(&raw[..end]).is_err(), "{end}");
        }
        let mut longer = raw.clone();
        longer.push(0);
        assert!(parse(&longer).is_err());
        let at = raw.windows(6).position(|w| w == b"common").unwrap();
        let mut changed = raw.clone();
        changed[at] ^= 1;
        assert!(parse(&changed).is_err());
        let mut digest = raw.clone();
        digest[at - 2 * 9 - 32] ^= 1;
        assert!(parse(&digest).is_err());
    }

    #[test]
    fn gaps_and_inconsistent_codes() {
        let mut raw = frame(&[
            (1, r"C:\Common", vec![]),
            (2, r"C:\User", vec![(0x20, "big.exe", None, wide::LIMIT)]),
        ]);
        // A LIMIT code needs a size above the DiFiro limit.
        assert!(parse(&raw).is_err());
        let size = START + FOLDER + 2 * 9 + FOLDER + 2 * 7 + 28;
        raw[size..size + 8].copy_from_slice(&((MAX_CONTENT as u64) + 1).to_le_bytes());
        let snap = parse(&raw).unwrap();
        assert_eq!(snap.startup.as_ref().unwrap().gaps(), 1);
        let missing = frame(&[(1, "C:\\A", vec![]), (2, "C:\\B", vec![])]);
        let mut denied = missing.clone();
        // Missing common folder. Code 2 with end 0 and no files.
        denied[START + 8] = 2;
        denied[START + 12] = 0;
        let snap = parse(&denied).unwrap();
        assert_eq!(snap.startup.as_ref().unwrap().gaps(), 0);
        assert!(snap.summary().contains("Folder missing"));
        denied[START + 8] = 5;
        assert_eq!(parse(&denied).unwrap().startup.unwrap().gaps(), 1);
        // A directory attribute with code 0 is inconsistent.
        let dir = frame(&[
            (1, "C:\\A", vec![(0x10, "x", Some(b""), 0)]),
            (2, "C:\\B", vec![]),
        ]);
        assert!(parse(&dir).is_err());
        // Duplicate names in one folder differ only by case.
        let dup = frame(&[
            (
                1,
                "C:\\A",
                vec![
                    (0x20, "a.lnk", Some(b"1"), 0),
                    (0x20, "A.LNK", Some(b"2"), 0),
                ],
            ),
            (2, "C:\\B", vec![]),
        ]);
        assert!(parse(&dup).is_err());
        for bad in ["a\\b", "..", ".", ""] {
            let f = frame(&[
                (1, "C:\\A", vec![(0x20, bad, Some(b"1"), 0)]),
                (2, "C:\\B", vec![]),
            ]);
            assert!(parse(&f).is_err(), "{bad}");
        }
        let swapped = frame(&[(2, "C:\\A", vec![]), (1, "C:\\B", vec![])]);
        assert!(parse(&swapped).is_err());
    }

    #[test]
    fn worst_case_fits_manifest_budget() {
        // Every shown piece is an escaped marker. Names and paths at their unit limits.
        let names: Vec<String> = (0..MAX_FILES)
            .map(|i| {
                "\u{202E}".repeat(MAX_NAME_UNITS - 1) + &char::from(b'A' + i as u8).to_string()
            })
            .collect();
        let path = "\u{7F}".repeat(MAX_PATH_UNITS);
        let half = MAX_FILES / 2;
        fn files(part: &[String]) -> Vec<Entry<'_>> {
            part.iter()
                .map(|n| (0x27u32, n.as_str(), Some(&b"x"[..]), 0))
                .collect()
        }
        let raw = frame(&[
            (1, &path, files(&names[..half])),
            (2, &path, files(&names[half..])),
        ]);
        let snap = parse(&raw).unwrap();
        let survey = snap.startup.as_ref().unwrap();
        assert_eq!(survey.files(), MAX_FILES);
        let size = serde_json::to_vec(&snap).unwrap().len();
        // The manifest limit is 16 KiB. The end-to-end Python test checks the whole manifest.
        assert!(size <= 14 << 10, "{size}");
        let more = frame(&[
            (1, "C:\\A", files(&names[..half])),
            (
                2,
                "C:\\B",
                files(&[names.clone(), vec!["Z".into()]].concat()[half..]),
            ),
        ]);
        assert!(parse(&more).is_err());
    }
}
