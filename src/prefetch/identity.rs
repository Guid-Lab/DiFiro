//! PF-05. Name and path identifier of each Prefetch copy. Windows keeps
//! one file per executable path: the header holds the executable name
//! (offset 16, 60 bytes UTF-16) and a hash of the full path (offset
//! 0x4C); the file is named `NAME-HASH.pf`. Two copies are the same
//! trace only when name and path hash agree. The same name with another
//! hash is another program location and stays a separate entry; the
//! name alone never merges anything.
use super::container;
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.pf-list/1";
/// Most copies in one call; Windows keeps at most 1024 Prefetch files.
pub const MAX_FILES: usize = 4096;
/// Characters of the executable name Windows keeps in the header field
/// and in the file name.
pub const NAME_CHARS: usize = 29;

#[derive(Serialize, PartialEq, Debug)]
pub struct FileName {
    /// The name of the copy as given.
    pub text: String,
    /// "NAME-HASH.pf" split, or None when the name has another shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_part: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_part: Option<String>,
    /// Header name against the file name: "same", "truncated" (one is
    /// the other cut to 29 characters), "differs", "not_parsed".
    pub name_check: &'static str,
    /// Header hash against the file name: "same", "differs", "not_parsed".
    pub hash_check: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Note {
    /// "anomaly" breaks the expected naming, "info" only notes.
    pub kind: &'static str,
    pub code: &'static str,
    pub text: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Entry {
    pub index: usize,
    pub source: String,
    /// "read" or "refused".
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Executable name from the header, None when it is not valid UTF-16.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Header name bytes as stored, hex, up to the first NUL unit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_hex: Option<String>,
    /// Path hash from the header, "0x" and eight hex digits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hash: Option<String>,
    /// `NAME|0xHASH` from the header; the raw name hex when the name is
    /// not valid UTF-16.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    pub file_name: FileName,
    pub notes: Vec<Note>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Group {
    pub identity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    pub path_hash: String,
    /// Indices of the entries with this identity, in input order.
    pub entries: Vec<usize>,
    /// True when every entry of the group has the same SHA-256.
    pub same_content: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct SameName {
    /// Name compared without regard to ASCII case.
    pub executable: String,
    /// Two or more identities with this name: kept apart.
    pub identities: Vec<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct List {
    pub schema: &'static str,
    /// The arguments as given: files or folders.
    pub inputs: Vec<String>,
    pub entries: Vec<Entry>,
    pub groups: Vec<Group>,
    /// Names shared by different path hashes; never merged.
    pub same_name: Vec<SameName>,
    pub counts: Counts,
    /// SHA-256 over the lines `identity TAB sha256` of read entries,
    /// in input order.
    pub list_sha256: String,
    /// "ok", "anomalies" or "empty".
    pub state: &'static str,
}

#[derive(Serialize, PartialEq, Debug, Default)]
pub struct Counts {
    pub files: usize,
    pub read: usize,
    pub refused: usize,
    pub identities: usize,
    pub names: usize,
    pub names_with_several_paths: usize,
}

fn refuse(code: &str, text: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("PF [{code}]: {text}"))
}

/// Splits `NAME-HASH.pf`: the last '-' before an eight-digit hex hash
/// and the extension `.pf` in any case.
pub fn split_name(name: &str) -> Option<(String, String)> {
    let lower = name.to_ascii_lowercase();
    let stem = name.get(..name.len().checked_sub(3)?)?;
    if !lower.ends_with(".pf") {
        return None;
    }
    let (n, h) = stem.rsplit_once('-')?;
    if n.is_empty() || h.len() != 8 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((n.to_string(), h.to_ascii_lowercase()))
}

fn name_check(header: &str, part: &str) -> &'static str {
    let (h, p) = (header.to_uppercase(), part.to_uppercase());
    if h == p {
        return "same";
    }
    let (hn, pn) = (h.chars().count(), p.chars().count());
    let (short, long, sn) = if hn < pn { (&h, &p, hn) } else { (&p, &h, pn) };
    if sn >= NAME_CHARS && long.starts_with(short.as_str()) {
        "truncated"
    } else {
        "differs"
    }
}

/// Hex of the name field up to the first NUL unit.
fn name_hex(raw_hex: &str) -> String {
    let mut out = String::new();
    for unit in raw_hex.as_bytes().chunks(4) {
        if unit == b"0000" {
            break;
        }
        out.push_str(std::str::from_utf8(unit).unwrap_or(""));
    }
    out
}

fn entry(index: usize, path: &Path) -> Entry {
    let text = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let split = split_name(&text);
    let mut e = Entry {
        index,
        source: path.display().to_string(),
        state: "refused",
        error: None,
        sha256: None,
        size: None,
        version: None,
        executable: None,
        executable_hex: None,
        path_hash: None,
        identity: None,
        file_name: FileName {
            text,
            name_part: split.as_ref().map(|s| s.0.clone()),
            hash_part: split.as_ref().map(|s| s.1.clone()),
            name_check: "not_parsed",
            hash_check: "not_parsed",
        },
        notes: Vec::new(),
    };
    let c = match container::read(path) {
        Ok(c) => c,
        Err(err) => {
            e.error = Some(err.to_string());
            e.notes.push(Note {
                kind: "anomaly",
                code: "source_unread",
                text: "copy was not read, it has no identity".into(),
            });
            return e;
        }
    };
    let hex = name_hex(&c.scca.executable.raw_hex);
    let identity = match &c.scca.executable.text {
        Some(n) => format!("{n}|{}", c.scca.path_hash),
        None => format!("hex:{hex}|{}", c.scca.path_hash),
    };
    e.state = "read";
    e.sha256 = Some(c.sha256);
    e.size = Some(c.size);
    e.version = Some(c.scca.version);
    e.executable = c.scca.executable.text.clone();
    e.executable_hex = Some(hex);
    e.path_hash = Some(c.scca.path_hash.clone());
    e.identity = Some(identity);
    for f in c
        .findings
        .iter()
        .filter(|f| f.kind == "anomaly" && f.code != "name_invalid")
    {
        e.notes.push(Note {
            kind: "info",
            code: "container_anomaly",
            text: format!("pf-open: [{}] {}", f.code, f.text),
        });
    }
    match (&c.scca.executable.text, &e.file_name.name_part) {
        (Some(h), Some(p)) => {
            e.file_name.name_check = name_check(h, p);
            match e.file_name.name_check {
                "differs" => e.notes.push(Note {
                    kind: "anomaly",
                    code: "file_name_differs",
                    text: format!("name in header “{h}”, in file name “{p}”"),
                }),
                "truncated" => e.notes.push(Note {
                    kind: "info",
                    code: "name_truncated",
                    text: format!("name in header “{h}”, in file name “{p}”: one truncated"),
                }),
                _ => {}
            }
        }
        (None, _) => e.notes.push(Note {
            kind: "anomaly",
            code: "name_invalid",
            text: "program name is not valid UTF-16; identity from raw bytes".into(),
        }),
        (Some(_), None) => {}
    }
    match &e.file_name.hash_part {
        Some(h) => {
            let header = c.scca.path_hash.trim_start_matches("0x");
            if h == header {
                e.file_name.hash_check = "same";
            } else {
                e.file_name.hash_check = "differs";
                e.notes.push(Note {
                    kind: "anomaly",
                    code: "file_hash_differs",
                    text: format!(
                        "hash in header 0x{header}, in file name {}; identity from the header",
                        h.to_uppercase()
                    ),
                });
            }
        }
        None => e.notes.push(Note {
            kind: "anomaly",
            code: "file_name_pattern",
            text: "file name is not in the NAME-HASH.pf form; identity from the header".into(),
        }),
    }
    e
}

/// Files of a folder with the extension `.pf` in any case, not
/// recursive, sorted by name.
fn folder(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for d in std::fs::read_dir(dir)? {
        let p = d?.path();
        let pf = p
            .extension()
            .is_some_and(|x| x.to_string_lossy().eq_ignore_ascii_case("pf"));
        if pf && p.is_file() {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

/// Reads every copy named by `inputs` (files, or folders with `.pf`
/// files) and lists them with identities. A copy that cannot be read
/// stays in the list as refused.
pub fn list(inputs: &[String]) -> Result<List> {
    let mut paths = Vec::new();
    for i in inputs {
        let p = Path::new(i);
        if p.is_dir() {
            paths.extend(folder(p)?);
        } else {
            paths.push(p.to_path_buf());
        }
        if paths.len() > MAX_FILES {
            return Err(refuse(
                "too_many_files",
                format!("more than {MAX_FILES} files in one call"),
            ));
        }
    }
    let entries: Vec<Entry> = paths.iter().enumerate().map(|(i, p)| entry(i, p)).collect();
    Ok(build(inputs.to_vec(), entries))
}

fn build(inputs: Vec<String>, entries: Vec<Entry>) -> List {
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    let mut digest = Sha256::new();
    for e in &entries {
        let (Some(id), Some(hash), Some(sha)) = (&e.identity, &e.path_hash, &e.sha256) else {
            continue;
        };
        digest.update(format!("{id}\t{sha}\n").as_bytes());
        let g = groups.entry(id.clone()).or_insert_with(|| Group {
            identity: id.clone(),
            executable: e.executable.clone(),
            path_hash: hash.clone(),
            entries: Vec::new(),
            same_content: true,
        });
        if let Some(first) = g.entries.first() {
            g.same_content &= entries[*first].sha256 == e.sha256;
        }
        g.entries.push(e.index);
    }
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for g in groups.values() {
        let key = match &g.executable {
            Some(n) => n.to_uppercase(),
            None => g.identity.split('|').next().unwrap_or_default().to_string(),
        };
        by_name.entry(key).or_default().push(g.identity.clone());
    }
    let same_name: Vec<SameName> = by_name
        .iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(n, ids)| SameName {
            executable: n.clone(),
            identities: ids.clone(),
        })
        .collect();
    let read = entries.iter().filter(|e| e.state == "read").count();
    let counts = Counts {
        files: entries.len(),
        read,
        refused: entries.len() - read,
        identities: groups.len(),
        names: by_name.len(),
        names_with_several_paths: same_name.len(),
    };
    let anomalies = entries
        .iter()
        .any(|e| e.notes.iter().any(|n| n.kind == "anomaly"));
    let state = if entries.is_empty() {
        "empty"
    } else if anomalies {
        "anomalies"
    } else {
        "ok"
    };
    List {
        schema: SCHEMA,
        inputs,
        entries,
        groups: groups.into_values().collect(),
        same_name,
        counts,
        list_sha256: format!("{:x}", digest.finalize()),
        state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefetch::container::tests::{mam, scca};

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("difiro-pf05-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    #[test]
    fn splits_file_names() {
        assert_eq!(
            split_name("NOTEPAD.EXE-0A1B2C3D.pf"),
            Some(("NOTEPAD.EXE".into(), "0a1b2c3d".into()))
        );
        assert_eq!(
            split_name("A-B.EXE-FFFFFFFF.PF"),
            Some(("A-B.EXE".into(), "ffffffff".into()))
        );
        for bad in [
            "NOTEPAD.EXE.pf",
            "NOTEPAD.EXE-0A1B2C3.pf",
            "NOTEPAD.EXE-0A1B2C3G.pf",
            "-0A1B2C3D.pf",
            "NOTEPAD.EXE-0A1B2C3D.txt",
            "pf",
            "żółw-0A1B2C3D.pf.x",
        ] {
            assert_eq!(split_name(bad), None, "{bad}");
        }
        assert_eq!(
            split_name("ŻÓŁW.EXE-0A1B2C3D.pf"),
            Some(("ŻÓŁW.EXE".into(), "0a1b2c3d".into()))
        );
    }

    #[test]
    fn same_name_with_two_paths_is_never_merged() {
        let d = dir("names");
        // The identical copy lives in a second folder: on Windows the two
        // names differ only in case and would be one file in one folder.
        let d2 = dir("names-copy");
        let w = |n: &str, b: Vec<u8>| std::fs::write(d.0.join(n), b).unwrap();
        // One program in two places, plus an identical second copy of one.
        w("CMD.EXE-11111111.pf", scca(30, "CMD.EXE", 0x1111_1111, 400));
        w("CMD.EXE-22222222.pf", scca(30, "CMD.EXE", 0x2222_2222, 400));
        std::fs::write(
            d2.0.join("cmd.exe-22222222.PF"),
            scca(30, "CMD.EXE", 0x2222_2222, 400),
        )
        .unwrap();
        w(
            "NOTEPAD.EXE-0A1B2C3D.pf",
            mam(&scca(31, "NOTEPAD.EXE", 0x0a1b_2c3d, 9000), None),
        );
        w("inny.txt", vec![1, 2, 3]);
        let both = [d.0.display().to_string(), d2.0.display().to_string()];
        let l = list(&both).unwrap();
        assert_eq!(l.state, "ok", "{:#?}", l.entries);
        assert_eq!(l.counts.files, 4, "only .pf files of the folders");
        assert_eq!(l.counts.identities, 3);
        assert_eq!(l.counts.names, 2);
        assert_eq!(l.counts.names_with_several_paths, 1);
        let ids: Vec<_> = l.groups.iter().map(|g| g.identity.as_str()).collect();
        assert_eq!(
            ids,
            [
                "CMD.EXE|0x11111111",
                "CMD.EXE|0x22222222",
                "NOTEPAD.EXE|0x0a1b2c3d"
            ]
        );
        assert_eq!(l.groups[1].entries.len(), 2);
        assert!(l.groups[1].same_content);
        assert_eq!(
            l.same_name,
            [SameName {
                executable: "CMD.EXE".into(),
                identities: vec!["CMD.EXE|0x11111111".into(), "CMD.EXE|0x22222222".into()],
            }]
        );
        // The list digest follows the input order and the content.
        let again = list(&both).unwrap();
        assert_eq!(again.list_sha256, l.list_sha256);
        let one = list(&[d.0.join("CMD.EXE-11111111.pf").display().to_string()]).unwrap();
        assert_ne!(one.list_sha256, l.list_sha256);
    }

    #[test]
    fn same_identity_with_other_content_stays_one_group_marked() {
        let d = dir("content");
        let a = scca(30, "A.EXE", 7, 300);
        let mut b = a.clone();
        b[200] ^= 1;
        std::fs::write(d.0.join("A.EXE-00000007.pf"), &a).unwrap();
        std::fs::write(d.0.join("kopia-A.EXE-00000007.pf"), &b).unwrap();
        let l = list(&[d.0.display().to_string()]).unwrap();
        assert_eq!(l.counts.identities, 1);
        assert!(!l.groups[0].same_content);
        // "kopia-A.EXE" in the file name differs from the header name.
        assert_eq!(l.entries[1].file_name.name_check, "differs");
        assert_eq!(l.state, "anomalies");
    }

    #[test]
    fn naming_departures_are_visible() {
        let d = dir("departures");
        let w = |n: &str, b: Vec<u8>| {
            let p = d.0.join(n);
            std::fs::write(&p, b).unwrap();
            p.display().to_string()
        };
        let long = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.EXE";
        let mut bad_name = scca(30, "X.EXE", 5, 300);
        bad_name[16..18].copy_from_slice(&0xd800u16.to_le_bytes());
        let inputs = vec![
            w("CALC.EXE-0000000A.pf", scca(30, "CALC.EXE", 0xb, 300)),
            w("RENAMED.EXE-0000000C.pf", scca(30, "CALC.EXE", 0xc, 300)),
            w("calc.pf", scca(30, "CALC.EXE", 0xd, 300)),
            w(&format!("{long}-0000000E.pf"), scca(30, long, 0xe, 300)),
            w("X.EXE-00000005.pf", bad_name),
            w("fake.pf", vec![0x41; 300]),
            d.0.join("brak.pf").display().to_string(),
        ];
        let l = list(&inputs).unwrap();
        let codes: Vec<Vec<&str>> = l
            .entries
            .iter()
            .map(|e| e.notes.iter().map(|n| n.code).collect())
            .collect();
        assert_eq!(
            codes,
            [
                vec!["file_hash_differs"],
                vec!["file_name_differs"],
                vec!["file_name_pattern"],
                vec!["name_truncated"],
                vec!["name_invalid"],
                vec!["source_unread"],
                vec!["source_unread"],
            ]
        );
        assert_eq!(l.entries[0].file_name.hash_check, "differs");
        assert_eq!(
            l.entries[0].identity.as_deref(),
            Some("CALC.EXE|0x0000000b")
        );
        assert_eq!(l.entries[3].file_name.name_check, "truncated");
        assert_eq!(
            l.entries[3].executable.as_deref().unwrap().chars().count(),
            NAME_CHARS
        );
        assert_eq!(l.entries[4].executable, None);
        assert_eq!(
            l.entries[4].identity.as_deref(),
            Some("hex:00d82e00450058004500|0x00000005")
        );
        assert!(
            l.entries[5]
                .error
                .as_deref()
                .unwrap()
                .contains("[no_signature]")
        );
        assert_eq!(l.entries[6].state, "refused");
        assert_eq!(l.counts.read, 5);
        assert_eq!(l.counts.refused, 2);
        // Three CALC.EXE identities, never merged by the name.
        assert_eq!(l.same_name[0].executable, "CALC.EXE");
        assert_eq!(l.same_name[0].identities.len(), 3);
        assert_eq!(l.state, "anomalies");
    }

    #[test]
    fn empty_folder_and_limit() {
        let d = dir("empty");
        let l = list(&[d.0.display().to_string()]).unwrap();
        assert_eq!(l.state, "empty");
        assert_eq!(l.counts.files, 0);
        let many: Vec<String> = (0..=MAX_FILES).map(|i| format!("x{i}.pf")).collect();
        let e = list(&many).unwrap_err().to_string();
        assert!(e.contains("[too_many_files]"), "{e}");
    }
}
