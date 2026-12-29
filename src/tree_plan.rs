//! RC-06. A collection plan built from one allowed directory tree.
//!
//! The walk lists each directory through its own open handle and never
//! follows a reparse point (junction, symbolic link, mount point). Every
//! name it meets is accounted for: a file, a directory, an empty directory,
//! a reparse point that was not followed, an unreadable directory, a cycle,
//! a directory that changed between listing and opening, a name that cannot
//! be used safely, or a limit. Nothing is read from file contents and no
//! source file or directory is opened for writing.
//!
//! RC-07. File masks and exclusions work on the path relative to the root.
//! A pattern without `\` matches a name in any folder; a pattern with `\`
//! matches the whole relative path, one component per component. `*` and
//! `?` never cross `\`. Names are compared without regard to letter case
//! by a simple per-character upper-case mapping, close to the NTFS default.
//! Excluded names stay in the plan with the rule that excluded them, and
//! names in one directory that differ only by letter case are marked, since
//! a case-insensitive destination cannot hold both.
//!
//! The plan is a planning document. `collect` does not execute nested paths
//! yet; that belongs to the following RC steps.

// Off Windows only the unit tests reach the walker and the parser.
#![cfg_attr(not(windows), allow(dead_code))]
use crate::{Error, Result, ensure, storage};
use serde::Serialize;
use std::collections::BTreeSet;
use std::io;
use std::path::Path;

pub const SCHEMA: &str = "difiro-tree-plan-v2";
/// How names and patterns are compared, recorded in every plan.
pub const NAME_COMPARISON: &str = "case-insensitive-simple-uppercase";
pub const MAX_PATTERNS: usize = 64;
pub const MAX_PATTERN_CHARS: usize = 260;
pub const MAX_DEPTH: usize = 32;
pub const MAX_ENTRIES: usize = 10_000;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
const RECORD: usize = 104;

/// One name from a directory listing, as returned by FileIdBothDirectoryInfo.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Raw {
    /// Err holds a lossy display form of a name that is not valid UTF-16.
    pub name: std::result::Result<String, String>,
    pub attributes: u32,
    pub bytes: u64,
    pub file_id: u64,
    /// EaSize field. For a reparse point it holds the reparse tag.
    pub tag: u32,
    /// Bytes on the disk, in whole clusters.
    pub allocated: u64,
    pub written: u64,
}

pub(crate) enum Open {
    Denied(io::Error),
    Changed(String),
}

pub(crate) trait Tree {
    type Dir;
    fn root(&mut self) -> io::Result<(Self::Dir, u64)>;
    fn list(&mut self, dir: &Self::Dir) -> io::Result<Vec<Raw>>;
    fn open(
        &mut self,
        parent: &Self::Dir,
        name: &str,
        id: u64,
    ) -> std::result::Result<Self::Dir, Open>;
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Entry {
    pub path: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reparse_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Pattern that excluded this name, as written by the user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Earlier name in the same directory that differs only by letter case.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collides_with: Option<String>,
}

impl Entry {
    fn new(path: &str, kind: &'static str) -> Self {
        Self {
            path: path.to_owned(),
            kind,
            bytes: None,
            attributes: None,
            file_id: None,
            reparse_tag: None,
            error_code: None,
            note: None,
            rule: None,
            collides_with: None,
        }
    }
    fn from_raw(path: &str, kind: &'static str, r: &Raw) -> Self {
        Self {
            attributes: Some(format!("{:08x}", r.attributes)),
            file_id: Some(format!("{:016x}", r.file_id)),
            ..Self::new(path, kind)
        }
    }
}

#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Summary {
    pub files: usize,
    pub bytes: u64,
    pub directories: usize,
    pub empty_directories: usize,
    pub reparse_points: usize,
    pub unreadable_directories: usize,
    pub cycles: usize,
    pub changed: usize,
    pub invalid_names: usize,
    pub limits: usize,
    pub excluded_files: usize,
    pub excluded_directories: usize,
    pub case_collisions: usize,
}

/// User selection of the tree, saved in the plan as written.
#[derive(Serialize, Default, Clone, Debug, PartialEq)]
pub struct Filters {
    /// File masks. Empty means every file.
    pub include: Vec<String>,
    pub exclude_files: Vec<String>,
    pub exclude_directories: Vec<String>,
}

/// One compiled pattern: folded components, matched one to one.
#[derive(Debug)]
struct Pattern {
    text: String,
    anchored: bool,
    parts: Vec<Vec<char>>,
}

#[derive(Default, Debug)]
pub(crate) struct Rules {
    include: Vec<Pattern>,
    exclude_files: Vec<Pattern>,
    exclude_directories: Vec<Pattern>,
}

/// Simple case folding: each character maps to its upper case when that is
/// one character, as the NTFS upcase table does; otherwise it stays.
fn fold(s: &str) -> Vec<char> {
    s.chars()
        .map(|c| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        })
        .collect()
}

/// `*` matches any run of characters, `?` exactly one, inside one component.
fn glob(p: &[char], s: &[char]) -> bool {
    let (mut i, mut j) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while j < s.len() {
        if i < p.len() && (p[i] == '?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            back = Some((i, j));
            i += 1;
        } else if let Some((bi, bj)) = back {
            i = bi + 1;
            j = bj + 1;
            back = Some((bi, bj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

impl Pattern {
    fn new(text: &str) -> Result<Self> {
        let bad = |why: &str| Err(Error::Invalid(format!("Invalid pattern “{text}”: {why}")));
        if text.chars().count() > MAX_PATTERN_CHARS {
            return bad("too long");
        }
        if let Some(c) = text
            .chars()
            .find(|c| c.is_control() || matches!(c, '/' | '<' | '>' | ':' | '"' | '|'))
        {
            return bad(&format!("character {c:?} is not allowed"));
        }
        let mut parts = Vec::new();
        for part in text.split('\\') {
            if part.is_empty() {
                return bad("empty segment, leading, trailing or double backslash");
            }
            if part == "." || part == ".." {
                return bad("segments . and .. are not allowed");
            }
            if part.ends_with('.') || part.ends_with(' ') {
                return bad("segment ends with a dot or space");
            }
            parts.push(fold(part));
        }
        Ok(Self {
            text: text.to_owned(),
            anchored: parts.len() > 1,
            parts,
        })
    }

    /// `path` is relative to the root, components joined by `\`.
    fn matches(&self, path: &str, name: &str) -> bool {
        if !self.anchored {
            return glob(&self.parts[0], &fold(name));
        }
        let comps: Vec<&str> = path.split('\\').collect();
        comps.len() == self.parts.len()
            && self.parts.iter().zip(comps).all(|(p, c)| glob(p, &fold(c)))
    }
}

fn split(values: &[String], what: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for v in values {
        for item in v.split('|').map(str::trim).filter(|x| !x.is_empty()) {
            Pattern::new(item)?;
            out.push(item.to_owned());
        }
    }
    ensure(
        out.len() <= MAX_PATTERNS,
        &format!("Too many patterns ({what}), at most {MAX_PATTERNS}"),
    )?;
    Ok(out)
}

impl Filters {
    /// Each value is one list of patterns separated by `|`, a character that
    /// no Windows name can hold. Empty items are skipped.
    pub fn parse(
        include: &[String],
        exclude_files: &[String],
        exclude_directories: &[String],
    ) -> Result<Self> {
        Ok(Self {
            include: split(include, "file masks")?,
            exclude_files: split(exclude_files, "excluded files")?,
            exclude_directories: split(exclude_directories, "excluded folders")?,
        })
    }

    pub(crate) fn rules(&self) -> Result<Rules> {
        let all = |v: &[String]| {
            v.iter()
                .map(|x| Pattern::new(x))
                .collect::<Result<Vec<_>>>()
        };
        Ok(Rules {
            include: all(&self.include)?,
            exclude_files: all(&self.exclude_files)?,
            exclude_directories: all(&self.exclude_directories)?,
        })
    }
}

fn first<'a>(rules: &'a [Pattern], path: &str, name: &str) -> Option<&'a Pattern> {
    rules.iter().find(|p| p.matches(path, name))
}

#[derive(Serialize, Debug)]
pub struct TreePlan {
    pub schema: &'static str,
    pub version: &'static str,
    pub program_sha256: String,
    pub root: String,
    pub started_unix_ns: u128,
    pub finished_unix_ns: u128,
    pub max_depth: usize,
    pub max_entries: usize,
    pub name_comparison: &'static str,
    pub filters: Filters,
    /// True when every directory was listed and nothing changed or hit a limit.
    pub complete: bool,
    pub summary: Summary,
    pub entries: Vec<Entry>,
}

/// Result returned to the CLI and the window.
#[derive(Serialize, Debug)]
pub struct Outcome {
    pub plan_sha256: String,
    pub plan: String,
    pub complete: bool,
    pub summary: Summary,
    pub filters: Filters,
}

/// Columns of the summary table in the window.
pub const COLUMNS: [&str; 2] = ["Plan item", "Count"];

impl Summary {
    /// One row per counter, in the order of the JSON summary, so the window
    /// and the saved plan name the same numbers.
    pub fn rows(&self) -> [[String; 2]; 13] {
        let row = |name: &str, n: String| [name.to_owned(), n];
        [
            row("Files", self.files.to_string()),
            row("File bytes", self.bytes.to_string()),
            row("Folders", self.directories.to_string()),
            row("Empty folders", self.empty_directories.to_string()),
            row(
                "Reparse points (not entered)",
                self.reparse_points.to_string(),
            ),
            row(
                "Folders with unreadable listing",
                self.unreadable_directories.to_string(),
            ),
            row("Cycles", self.cycles.to_string()),
            row("Changed during the run", self.changed.to_string()),
            row("Ambiguous names", self.invalid_names.to_string()),
            row("Depth or count limits", self.limits.to_string()),
            row("Excluded files", self.excluded_files.to_string()),
            row(
                "Excluded folders (not entered)",
                self.excluded_directories.to_string(),
            ),
            row(
                "Names differing only in letter case",
                self.case_collisions.to_string(),
            ),
        ]
    }
}

struct Walk<'r> {
    rules: &'r Rules,
    entries: Vec<Entry>,
    seen: BTreeSet<u64>,
    max_depth: usize,
    max_entries: usize,
    full: bool,
}

impl Walk<'_> {
    fn push(&mut self, e: Entry) -> bool {
        if self.entries.len() + 1 >= self.max_entries {
            if !self.full {
                self.full = true;
                let mut limit = Entry::new(&e.path, "limit");
                limit.note = Some(format!(
                    "Limit of {} plan items, further names skipped",
                    self.max_entries
                ));
                self.entries.push(limit);
            }
            return false;
        }
        self.entries.push(e);
        true
    }
}

fn join(rel: &str, name: &str) -> String {
    if rel == "." {
        name.to_owned()
    } else {
        format!("{rel}\\{name}")
    }
}

fn code(e: &io::Error) -> Option<i32> {
    e.raw_os_error()
}

fn walk<T: Tree>(t: &mut T, dir: &T::Dir, rel: &str, depth: usize, w: &mut Walk, slot: usize) {
    let mut list = match t.list(dir) {
        Ok(list) => list,
        Err(e) => {
            let entry = &mut w.entries[slot];
            entry.kind = "unreadable_directory";
            entry.error_code = code(&e);
            entry.note = Some(format!("Folder listing unavailable. {e}"));
            return;
        }
    };
    if list.is_empty() {
        w.entries[slot].kind = "empty_directory";
        return;
    }
    list.sort_by(|a, b| {
        let key = |r: &Raw| match &r.name {
            Ok(n) | Err(n) => n.clone(),
        };
        key(a).cmp(&key(b))
    });
    let mut folded: std::collections::BTreeMap<Vec<char>, String> = Default::default();
    for r in list {
        if w.full {
            return;
        }
        let name = match &r.name {
            Ok(n) if storage::windows_component(n).is_ok() => n.clone(),
            Ok(n) | Err(n) => {
                let mut e = Entry::from_raw(&join(rel, n), "invalid_name", &r);
                e.note = Some(match &r.name {
                    Ok(_) => "Name is ambiguous in Windows, skipped".into(),
                    Err(_) => "Name is not valid UTF-16, skipped".into(),
                });
                w.push(e);
                continue;
            }
        };
        let path = join(rel, &name);
        let twin = match folded.entry(fold(&name)) {
            std::collections::btree_map::Entry::Occupied(o) => Some(o.get().clone()),
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(path.clone());
                None
            }
        };
        let raw = |kind| Entry {
            collides_with: twin.clone(),
            ..Entry::from_raw(&path, kind, &r)
        };
        if r.attributes & REPARSE != 0 {
            let mut e = raw("reparse_point");
            e.reparse_tag = Some(format!("{:08x}", r.tag));
            e.note = Some("Reparse point, not followed".into());
            w.push(e);
            continue;
        }
        if r.attributes & DIRECTORY == 0 {
            let rules = w.rules;
            let mut e = raw("file");
            e.bytes = Some(r.bytes);
            if let Some(p) = first(&rules.exclude_files, &path, &name) {
                e.kind = "excluded_file";
                e.rule = Some(p.text.clone());
                e.note = Some("File excluded by a rule".into());
            } else if !rules.include.is_empty() && first(&rules.include, &path, &name).is_none() {
                e.kind = "excluded_file";
                e.note = Some("File does not match the file masks".into());
            }
            w.push(e);
            continue;
        }
        if let Some(p) = first(&w.rules.exclude_directories, &path, &name) {
            let mut e = raw("excluded_directory");
            e.rule = Some(p.text.clone());
            e.note = Some("Folder excluded by a rule, not opened".into());
            w.push(e);
            continue;
        }
        if depth + 1 > w.max_depth {
            let mut e = raw("limit");
            e.note = Some(format!("Depth limit {}, folder not opened", w.max_depth));
            w.push(e);
            continue;
        }
        if !w.seen.insert(r.file_id) {
            let mut e = raw("cycle");
            e.note = Some("The same folder is already in the plan, not opened again".into());
            w.push(e);
            continue;
        }
        match t.open(dir, &name, r.file_id) {
            Ok(child) => {
                if !w.push(raw("directory")) {
                    return;
                }
                let slot = w.entries.len() - 1;
                walk(t, &child, &path, depth + 1, w, slot);
            }
            Err(Open::Denied(err)) => {
                let mut e = raw("unreadable_directory");
                e.error_code = code(&err);
                e.note = Some(format!("Folder not opened. {err}"));
                w.push(e);
            }
            Err(Open::Changed(why)) => {
                let mut e = raw("changed");
                e.note = Some(why);
                w.push(e);
            }
        }
    }
}

pub(crate) fn plan<T: Tree>(
    t: &mut T,
    rules: &Rules,
    max_depth: usize,
    max_entries: usize,
) -> Result<(Vec<Entry>, Summary, bool)> {
    ensure(
        max_entries >= 2 && max_depth >= 1,
        "Invalid tree plan limits",
    )?;
    let (root, id) = t.root()?;
    let mut w = Walk {
        rules,
        entries: vec![Entry {
            file_id: Some(format!("{id:016x}")),
            ..Entry::new(".", "directory")
        }],
        seen: BTreeSet::from([id]),
        max_depth,
        max_entries,
        full: false,
    };
    walk(t, &root, ".", 0, &mut w, 0);
    let mut s = Summary::default();
    for e in &w.entries {
        if e.collides_with.is_some() {
            s.case_collisions += 1;
        }
        match e.kind {
            "file" => {
                s.files += 1;
                s.bytes += e.bytes.unwrap_or(0);
            }
            "directory" => s.directories += 1,
            "empty_directory" => {
                s.directories += 1;
                s.empty_directories += 1;
            }
            "reparse_point" => s.reparse_points += 1,
            "unreadable_directory" => s.unreadable_directories += 1,
            "cycle" => s.cycles += 1,
            "changed" => s.changed += 1,
            "invalid_name" => s.invalid_names += 1,
            "limit" => s.limits += 1,
            "excluded_file" => s.excluded_files += 1,
            "excluded_directory" => s.excluded_directories += 1,
            other => return Err(Error::Invalid(format!("Unknown item kind {other}"))),
        }
    }
    let complete = s.unreadable_directories == 0 && s.changed == 0 && s.limits == 0;
    Ok((w.entries, s, complete))
}

/// Parse one FileIdBothDirectoryInfo buffer. "." and ".." are dropped.
pub(crate) fn parse(buf: &[u8], out: &mut Vec<Raw>) -> Result<()> {
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let mut pos = 0usize;
    loop {
        ensure(
            pos.checked_add(RECORD).is_some_and(|end| end <= buf.len()),
            "Truncated folder listing record",
        )?;
        let r = &buf[pos..];
        let next = u32_at(r, 0) as usize;
        let length = u32_at(r, 60) as usize;
        ensure(
            length.is_multiple_of(2) && length <= 510 && RECORD + length <= r.len(),
            "Invalid name length in the folder listing",
        )?;
        ensure(
            next == 0 || (next >= RECORD + length && next.is_multiple_of(8)),
            "Invalid record offset in the folder listing",
        )?;
        let units: Vec<u16> = r[RECORD..RECORD + length]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        ensure(!units.is_empty(), "Empty name in the folder listing")?;
        let name = String::from_utf16(&units).map_err(|_| String::from_utf16_lossy(&units));
        if !matches!(name.as_deref(), Ok("." | "..")) {
            out.push(Raw {
                name,
                attributes: u32_at(r, 56),
                bytes: u64_at(r, 40),
                file_id: u64_at(r, 96),
                tag: u32_at(r, 64),
                allocated: u64_at(r, 48),
                written: u64_at(r, 24),
            });
        }
        if next == 0 {
            return Ok(());
        }
        pos += next;
    }
}

/// Entries of a live folder with their tag and size on the disk. Only the list
/// is read, no entry is opened.
#[cfg(windows)]
pub(crate) fn listing(folder: &Path) -> io::Result<Vec<Raw>> {
    windows::listing(folder)
}

#[cfg(not(windows))]
pub(crate) fn listing(folder: &Path) -> io::Result<Vec<Raw>> {
    let one = |e: io::Result<std::fs::DirEntry>| {
        let e = e?;
        let m = e.metadata()?;
        Ok(Raw {
            name: Ok(e.file_name().to_string_lossy().into_owned()),
            attributes: match (m.is_dir(), m.is_symlink()) {
                (true, _) => DIRECTORY,
                (_, true) => REPARSE,
                _ => 0x20,
            },
            bytes: m.len(),
            file_id: 0,
            tag: 0,
            allocated: m.len(),
            written: 0,
        })
    };
    std::fs::read_dir(folder)?.map(one).collect()
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;

    const OPEN_REPARSE: u32 = 0x0020_0000;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const LIST_DIRECTORY: u32 = 0x1;
    const READ_ATTRIBUTES: u32 = 0x80;

    pub(super) struct Win(pub PathBuf);
    pub(super) struct Dir {
        path: PathBuf,
        handle: File,
    }

    fn open(path: &Path) -> io::Result<File> {
        // Share read and write only: while this handle is open the directory
        // cannot be renamed or deleted, so ancestors stay where they were.
        OpenOptions::new()
            .access_mode(LIST_DIRECTORY | READ_ATTRIBUTES)
            .share_mode(3)
            .custom_flags(OPEN_REPARSE | BACKUP_SEMANTICS)
            .open(path)
    }

    fn entries(dir: &File, max: usize) -> io::Result<Vec<Raw>> {
        let mut buffer = vec![0u64; 8192];
        let mut out = Vec::new();
        let mut restart = true;
        while difiro_disk_space::directory_chunk(dir, restart, &mut buffer)? {
            restart = false;
            let bytes: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
            parse(&bytes, &mut out).map_err(|e| io::Error::other(e.to_string()))?;
            if out.len() > max {
                return Err(io::Error::other("Too many names in one folder"));
            }
        }
        Ok(out)
    }

    /// Unlike a plan of a tree, this must not stop other programs from
    /// renaming or deleting the folder.
    pub(super) fn listing(folder: &Path) -> io::Result<Vec<Raw>> {
        let dir = OpenOptions::new()
            .access_mode(LIST_DIRECTORY | READ_ATTRIBUTES)
            .share_mode(7)
            .custom_flags(BACKUP_SEMANTICS)
            .open(folder)?;
        entries(&dir, 1_000_000)
    }

    fn identity(f: &File) -> io::Result<(u32, u64)> {
        let v = difiro_disk_space::volume_entry(f)?;
        Ok((v.attributes, v.index))
    }

    impl Tree for Win {
        type Dir = Dir;
        fn root(&mut self) -> io::Result<(Dir, u64)> {
            let handle = open(&self.0)?;
            let (attributes, id) = identity(&handle)?;
            if attributes & REPARSE != 0 || attributes & DIRECTORY == 0 {
                return Err(io::Error::other("Root is not a regular folder"));
            }
            Ok((
                Dir {
                    path: self.0.clone(),
                    handle,
                },
                id,
            ))
        }
        fn list(&mut self, dir: &Dir) -> io::Result<Vec<Raw>> {
            entries(&dir.handle, MAX_ENTRIES)
        }
        fn open(&mut self, parent: &Dir, name: &str, id: u64) -> std::result::Result<Dir, Open> {
            let path = parent.path.join(name);
            let handle = open(&path).map_err(Open::Denied)?;
            let (attributes, found) =
                identity(&handle).map_err(|e| Open::Changed(format!("No folder identity. {e}")))?;
            if attributes & REPARSE != 0 {
                return Err(Open::Changed(
                    "After listing, a reparse point is where the folder was".into(),
                ));
            }
            if attributes & DIRECTORY == 0 {
                return Err(Open::Changed(
                    "After listing, a file is where the folder was".into(),
                ));
            }
            if found != id {
                return Err(Open::Changed(format!(
                    "Different folder identifier after listing: {found:016x} instead of {id:016x}"
                )));
            }
            Ok(Dir { path, handle })
        }
    }
}

#[cfg(windows)]
fn scan(root: &Path, rules: &Rules) -> Result<(Vec<Entry>, Summary, bool)> {
    plan(
        &mut windows::Win(root.to_owned()),
        rules,
        MAX_DEPTH,
        MAX_ENTRIES,
    )
}

#[cfg(not(windows))]
fn scan(_: &Path, _: &Rules) -> Result<(Vec<Entry>, Summary, bool)> {
    Err(Error::Invalid("Folder tree plan requires Windows".into()))
}

/// Build the plan of `root` with the user selection `filters` and save it as
/// a new JSON file `out`.
pub fn build(root: &Path, out: &Path, filters: &Filters) -> Result<Outcome> {
    let rules = filters.rules()?;
    let root = storage::local(root)?;
    storage::directory(&root)?;
    let target = storage::local(out)?;
    let parent = target
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    storage::directory(parent)?;
    ensure(
        !storage::canonical(parent)?.starts_with(storage::canonical(&root)?),
        "The tree plan cannot be created inside the planned tree",
    )?;
    let started = crate::now()?;
    let (entries, summary, complete) = scan(&root, &rules)?;
    let doc = TreePlan {
        schema: SCHEMA,
        version: crate::VERSION,
        program_sha256: storage::program_hash()?,
        root: root
            .to_str()
            .ok_or_else(|| Error::Invalid("Path is not valid UTF-8".into()))?
            .to_owned(),
        started_unix_ns: started,
        finished_unix_ns: crate::now()?,
        max_depth: MAX_DEPTH,
        max_entries: MAX_ENTRIES,
        name_comparison: NAME_COMPARISON,
        filters: filters.clone(),
        complete,
        summary,
        entries,
    };
    let bytes = serde_json::to_vec_pretty(&doc)?;
    storage::write_new(&target, &bytes)?;
    Ok(Outcome {
        plan_sha256: crate::hash(&bytes),
        plan: target.to_string_lossy().into_owned(),
        complete: doc.complete,
        summary: doc.summary,
        filters: doc.filters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    enum Node {
        Dir(Vec<Raw>),
        Denied,
        Unlistable,
        Swapped,
    }

    struct Fake(BTreeMap<u64, Node>);

    fn raw(name: &str, attributes: u32, bytes: u64, file_id: u64) -> Raw {
        Raw {
            name: Ok(name.into()),
            attributes,
            bytes,
            file_id,
            tag: 0,
            allocated: 0,
            written: 0,
        }
    }
    fn file(name: &str, bytes: u64, id: u64) -> Raw {
        raw(name, 0x20, bytes, id)
    }
    fn dir(name: &str, id: u64) -> Raw {
        raw(name, DIRECTORY, 0, id)
    }

    impl Tree for Fake {
        type Dir = u64;
        fn root(&mut self) -> io::Result<(u64, u64)> {
            Ok((1, 1))
        }
        fn list(&mut self, d: &u64) -> io::Result<Vec<Raw>> {
            match self.0.get(d) {
                Some(Node::Dir(v)) => Ok(v.clone()),
                Some(Node::Unlistable) => Err(io::Error::from_raw_os_error(5)),
                _ => Err(io::Error::other("none")),
            }
        }
        fn open(&mut self, _: &u64, _: &str, id: u64) -> std::result::Result<u64, Open> {
            match self.0.get(&id) {
                Some(Node::Denied) => Err(Open::Denied(io::Error::from_raw_os_error(5))),
                Some(Node::Swapped) => Err(Open::Changed("podmiana".into())),
                _ => Ok(id),
            }
        }
    }

    fn run(nodes: Vec<(u64, Node)>) -> (Vec<Entry>, Summary, bool) {
        plan(
            &mut Fake(nodes.into_iter().collect()),
            &Rules::default(),
            MAX_DEPTH,
            MAX_ENTRIES,
        )
        .unwrap()
    }

    fn kinds(e: &[Entry]) -> Vec<(&str, &str)> {
        e.iter().map(|e| (e.path.as_str(), e.kind)).collect()
    }

    #[test]
    fn empty_root_is_one_accounted_entry() {
        let (e, s, complete) = run(vec![(1, Node::Dir(vec![]))]);
        assert_eq!(kinds(&e), [(".", "empty_directory")]);
        assert_eq!((s.directories, s.empty_directories), (1, 1));
        assert!(complete);
    }

    #[test]
    fn nested_files_sorted_with_paths_and_bytes() {
        let (e, s, complete) = run(vec![
            (
                1,
                Node::Dir(vec![
                    file("b.txt", 5, 10),
                    dir("A", 2),
                    file("a.txt", 0, 11),
                ]),
            ),
            (2, Node::Dir(vec![file("Łódź.bin", 7, 12), dir("pusty", 3)])),
            (3, Node::Dir(vec![])),
        ]);
        assert_eq!(
            kinds(&e),
            [
                (".", "directory"),
                ("A", "directory"),
                ("A\\pusty", "empty_directory"),
                ("A\\Łódź.bin", "file"),
                ("a.txt", "file"),
                ("b.txt", "file"),
            ]
        );
        assert_eq!(
            (s.files, s.bytes, s.directories, s.empty_directories),
            (3, 12, 3, 1)
        );
        assert_eq!(e[3].bytes, Some(7));
        assert_eq!(e[3].file_id.as_deref(), Some("000000000000000c"));
        assert!(complete);
    }

    #[test]
    fn reparse_points_are_listed_but_never_opened() {
        let mut junction = raw("skrot", DIRECTORY | REPARSE, 0, 2);
        junction.tag = 0xA000_0003;
        let mut link = raw("link.txt", REPARSE | 0x20, 0, 3);
        link.tag = 0xA000_000C;
        // Node 2 would be a fatal error if the walk tried to list it.
        let (e, s, complete) = run(vec![
            (1, Node::Dir(vec![junction, link])),
            (2, Node::Unlistable),
        ]);
        assert_eq!(
            kinds(&e),
            [
                (".", "directory"),
                ("link.txt", "reparse_point"),
                ("skrot", "reparse_point")
            ]
        );
        assert_eq!(e[2].reparse_tag.as_deref(), Some("a0000003"));
        assert_eq!(e[1].reparse_tag.as_deref(), Some("a000000c"));
        assert_eq!(e[1].bytes, None);
        assert_eq!(s.reparse_points, 2);
        assert!(complete);
    }

    #[test]
    fn unreadable_subdirectory_keeps_siblings_and_marks_incomplete() {
        let (e, s, complete) = run(vec![
            (
                1,
                Node::Dir(vec![
                    dir("zamkniety", 2),
                    dir("list", 3),
                    file("z.txt", 1, 9),
                ]),
            ),
            (2, Node::Denied),
            (3, Node::Unlistable),
        ]);
        assert_eq!(
            kinds(&e),
            [
                (".", "directory"),
                ("list", "unreadable_directory"),
                ("z.txt", "file"),
                ("zamkniety", "unreadable_directory"),
            ]
        );
        assert_eq!(e[1].error_code, Some(5));
        assert_eq!(e[3].error_code, Some(5));
        assert_eq!(s.unreadable_directories, 2);
        assert!(!complete);
    }

    #[test]
    fn cycle_by_identity_is_not_entered_twice() {
        let (e, s, complete) = run(vec![
            (1, Node::Dir(vec![dir("a", 2)])),
            (2, Node::Dir(vec![dir("wraca", 1), dir("drugi", 2)])),
        ]);
        assert_eq!(
            kinds(&e),
            [
                (".", "directory"),
                ("a", "directory"),
                ("a\\drugi", "cycle"),
                ("a\\wraca", "cycle")
            ]
        );
        assert_eq!(s.cycles, 2);
        assert!(complete);
    }

    #[test]
    fn swapped_directory_is_changed_and_incomplete() {
        let (e, s, complete) = run(vec![(1, Node::Dir(vec![dir("x", 2)])), (2, Node::Swapped)]);
        assert_eq!(kinds(&e), [(".", "directory"), ("x", "changed")]);
        assert_eq!(s.changed, 1);
        assert!(!complete);
    }

    #[test]
    fn invalid_names_are_accounted_and_skipped() {
        let mut bad = raw("x", 0x20, 3, 4);
        bad.name = Err("a\u{fffd}".into());
        let (e, s, complete) = run(vec![
            (
                1,
                Node::Dir(vec![
                    file("CON.txt", 1, 2),
                    file("kropka.", 1, 3),
                    bad,
                    dir("nul", 5),
                ]),
            ),
            (5, Node::Unlistable),
        ]);
        assert!(
            e[1..]
                .iter()
                .all(|e| e.kind == "invalid_name" && e.bytes.is_none())
        );
        assert_eq!(s.invalid_names, 4);
        assert!(complete);
    }

    #[test]
    fn depth_and_count_limits_are_explicit() {
        let mut nodes = Vec::new();
        for i in 1..40u64 {
            nodes.push((i, Node::Dir(vec![dir("d", i + 1)])));
        }
        nodes.push((40, Node::Dir(vec![])));
        let (e, s, complete) = plan(
            &mut Fake(nodes.into_iter().collect()),
            &Rules::default(),
            3,
            MAX_ENTRIES,
        )
        .unwrap();
        assert_eq!(e.last().unwrap().kind, "limit");
        assert_eq!(e.last().unwrap().path, "d\\d\\d\\d");
        assert_eq!((s.directories, s.limits), (4, 1));
        assert!(!complete);

        let many: Vec<Raw> = (0..20)
            .map(|i| file(&format!("f{i:02}"), 1, 100 + i))
            .collect();
        let (e, s, complete) = plan(
            &mut Fake(BTreeMap::from([(1, Node::Dir(many))])),
            &Rules::default(),
            MAX_DEPTH,
            6,
        )
        .unwrap();
        assert_eq!(e.len(), 6);
        assert_eq!(e[5].kind, "limit");
        assert_eq!((s.files, s.limits), (4, 1));
        assert!(!complete);
    }

    fn record(name: &str, attributes: u32, bytes: u64, id: u64, tag: u32, last: bool) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let size = (RECORD + units.len() * 2).next_multiple_of(8);
        let mut r = vec![0u8; size];
        r[0..4].copy_from_slice(&(if last { 0 } else { size as u32 }).to_le_bytes());
        r[40..48].copy_from_slice(&bytes.to_le_bytes());
        r[56..60].copy_from_slice(&attributes.to_le_bytes());
        r[60..64].copy_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        r[64..68].copy_from_slice(&tag.to_le_bytes());
        r[96..104].copy_from_slice(&id.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            r[RECORD + 2 * i..RECORD + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
        }
        r
    }

    #[test]
    fn parses_id_both_directory_records() {
        let mut buf = record(".", DIRECTORY, 0, 1, 0, false);
        buf.extend(record("..", DIRECTORY, 0, 2, 0, false));
        buf.extend(record("Łódź 👣.txt", 0x20, 4_294_967_296, 7, 0, false));
        buf.extend(record(
            "skrot",
            DIRECTORY | REPARSE,
            0,
            8,
            0xA000_0003,
            true,
        ));
        buf.extend([0xAA; 64]);
        let mut out = Vec::new();
        parse(&buf, &mut out).unwrap();
        assert_eq!(
            out,
            [
                Raw {
                    name: Ok("Łódź 👣.txt".into()),
                    attributes: 0x20,
                    bytes: 4_294_967_296,
                    file_id: 7,
                    tag: 0,
                    allocated: 0,
                    written: 0
                },
                Raw {
                    name: Ok("skrot".into()),
                    attributes: DIRECTORY | REPARSE,
                    bytes: 0,
                    file_id: 8,
                    tag: 0xA000_0003,
                    allocated: 0,
                    written: 0
                }
            ]
        );
    }

    #[test]
    fn parse_rejects_damaged_records_and_keeps_lone_surrogates() {
        let good = record("a", 0x20, 1, 1, 0, true);
        let mut out = Vec::new();
        assert!(parse(&good[..RECORD - 1], &mut out).is_err());
        let mut odd = good.clone();
        odd[60] = 3;
        assert!(parse(&odd, &mut out).is_err());
        let mut long = good.clone();
        long[60..64].copy_from_slice(&4096u32.to_le_bytes());
        assert!(parse(&long, &mut out).is_err());
        let mut jump = record("a", 0x20, 1, 1, 0, false);
        jump[0..4].copy_from_slice(&4000u32.to_le_bytes());
        assert!(parse(&jump, &mut out).is_err());
        let mut short = record("a", 0x20, 1, 1, 0, false);
        short[0..4].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse(&short, &mut out).is_err());
        let mut empty = good.clone();
        empty[60..64].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse(&empty, &mut out).is_err());
        let mut lone = good.clone();
        lone[RECORD..RECORD + 2].copy_from_slice(&0xD800u16.to_le_bytes());
        out.clear();
        parse(&lone, &mut out).unwrap();
        assert_eq!(out[0].name, Err("\u{fffd}".into()));
    }

    // Real NTFS run, only as a Windows test executable in the lab VM.
    // The junction points at the root itself: following it would loop.
    #[cfg(windows)]
    #[test]
    fn real_tree_with_junction_to_its_own_root() {
        use std::fs;
        let temp = std::env::temp_dir().join(format!(
            "difiro-tree-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let root = temp.join("drzewo");
        fs::create_dir_all(root.join("A").join("pusty")).unwrap();
        fs::write(root.join("A").join("Łódź.bin"), [7u8; 7]).unwrap();
        fs::write(root.join("b.txt"), b"12345").unwrap();
        let link = root.join("A").join("petla");
        difiro_disk_space::make_junction(&link, &root).unwrap();
        assert!(
            build(&root, &root.join("plan.json"), &Filters::default()).is_err(),
            "plan inside the tree"
        );
        assert!(!root.join("plan.json").exists());
        let out = temp.join("plan.json");
        let r = build(&root, &out, &Filters::default()).unwrap();
        assert!(r.complete);
        assert_eq!(
            (r.summary.files, r.summary.bytes, r.summary.directories),
            (2, 12, 3)
        );
        assert_eq!(
            (r.summary.empty_directories, r.summary.reparse_points),
            (1, 1)
        );
        let raw = fs::read(&out).unwrap();
        assert_eq!(r.plan_sha256, crate::hash(&raw));
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["schema"], SCHEMA);
        let paths: Vec<(&str, &str)> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["path"].as_str().unwrap(), e["kind"].as_str().unwrap()))
            .collect();
        assert_eq!(
            paths,
            [
                (".", "directory"),
                ("A", "directory"),
                ("A\\petla", "reparse_point"),
                ("A\\pusty", "empty_directory"),
                ("A\\Łódź.bin", "file"),
                ("b.txt", "file"),
            ]
        );
        assert_eq!(v["entries"][2]["reparse_tag"], "a0000003");
        assert!(
            build(&root, &out, &Filters::default()).is_err(),
            "no overwrite"
        );
        assert_eq!(fs::read(&out).unwrap(), raw);
        // RC-07 on real NTFS: rules are case-insensitive and saved in the plan.
        let out2 = temp.join("plan-filtry.json");
        let f = Filters::parse(&[], &list(&["B.TXT"]), &list(&["a"])).unwrap();
        let r = build(&root, &out2, &f).unwrap();
        assert!(r.complete);
        assert_eq!(
            (
                r.summary.files,
                r.summary.excluded_files,
                r.summary.excluded_directories
            ),
            (0, 1, 1)
        );
        let v: serde_json::Value = serde_json::from_slice(&fs::read(&out2).unwrap()).unwrap();
        assert_eq!(v["name_comparison"], NAME_COMPARISON);
        assert_eq!(v["filters"]["exclude_files"][0], "B.TXT");
        assert_eq!(v["entries"][1]["kind"], "excluded_directory");
        assert_eq!(v["entries"][1]["rule"], "a");
        assert_eq!(v["entries"].as_array().unwrap().len(), 3);
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&temp).unwrap();
    }

    fn filtered(nodes: Vec<(u64, Node)>, f: &Filters) -> (Vec<Entry>, Summary, bool) {
        plan(
            &mut Fake(nodes.into_iter().collect()),
            &f.rules().unwrap(),
            MAX_DEPTH,
            MAX_ENTRIES,
        )
        .unwrap()
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// Two folders with the same file and subfolder names.
    fn twins() -> Vec<(u64, Node)> {
        vec![
            (
                1,
                Node::Dir(vec![dir("x", 2), dir("y", 3), file("raport.txt", 1, 20)]),
            ),
            (
                2,
                Node::Dir(vec![
                    file("raport.txt", 10, 21),
                    file("a.log", 2, 22),
                    dir("tmp", 4),
                ]),
            ),
            (
                3,
                Node::Dir(vec![
                    file("RAPORT.TXT", 100, 23),
                    file("b.log", 3, 24),
                    dir("tmp", 5),
                ]),
            ),
            (4, Node::Dir(vec![file("t.bin", 1000, 25)])),
            // Node 5 would fail the walk if an excluded directory were opened.
            (5, Node::Unlistable),
        ]
    }

    #[test]
    fn same_names_in_different_folders_by_name_or_by_path() {
        // A rule with a backslash names one place; it is anchored at the root.
        let f = Filters::parse(&[], &list(&["x\\raport.txt"]), &list(&["y\\tmp"])).unwrap();
        let (e, s, complete) = filtered(twins(), &f);
        assert_eq!(
            kinds(&e),
            [
                (".", "directory"),
                ("raport.txt", "file"),
                ("x", "directory"),
                ("x\\a.log", "file"),
                ("x\\raport.txt", "excluded_file"),
                ("x\\tmp", "directory"),
                ("x\\tmp\\t.bin", "file"),
                ("y", "directory"),
                ("y\\RAPORT.TXT", "file"),
                ("y\\b.log", "file"),
                ("y\\tmp", "excluded_directory"),
            ]
        );
        assert_eq!(e[4].rule.as_deref(), Some("x\\raport.txt"));
        assert_eq!(e[4].bytes, Some(10));
        assert_eq!(e[10].rule.as_deref(), Some("y\\tmp"));
        assert_eq!(
            (s.files, s.bytes, s.excluded_files, s.excluded_directories),
            (5, 1 + 2 + 1000 + 100 + 3, 1, 1)
        );
        assert!(complete, "an exclusion is a choice, not a gap");

        // The same rule without a backslash matches the name in every folder,
        // whatever the letter case.
        let f = Filters::parse(&[], &list(&["Raport.txt"]), &list(&["TMP"])).unwrap();
        let (e, s, _) = filtered(twins(), &f);
        let gone: Vec<&str> = e
            .iter()
            .filter(|e| e.kind.starts_with("excluded"))
            .map(|e| e.path.as_str())
            .collect();
        assert_eq!(
            gone,
            [
                "raport.txt",
                "x\\raport.txt",
                "x\\tmp",
                "y\\RAPORT.TXT",
                "y\\tmp"
            ]
        );
        assert_eq!(
            (s.files, s.excluded_files, s.excluded_directories),
            (2, 3, 2)
        );
    }

    #[test]
    fn masks_select_files_and_rules_combine() {
        let f = Filters::parse(&list(&["*.LOG|x\\*.txt"]), &list(&["b.*"]), &[]).unwrap();
        assert_eq!(f.include, ["*.LOG", "x\\*.txt"]);
        let mut nodes = twins();
        nodes[4] = (5, Node::Dir(vec![]));
        let (e, s, complete) = filtered(nodes, &f);
        let files: Vec<(&str, &str, Option<&str>)> = e
            .iter()
            .filter(|e| e.kind.ends_with("file"))
            .map(|e| (e.path.as_str(), e.kind, e.rule.as_deref()))
            .collect();
        assert_eq!(
            files,
            [
                ("raport.txt", "excluded_file", None),
                ("x\\a.log", "file", None),
                ("x\\raport.txt", "file", None),
                ("x\\tmp\\t.bin", "excluded_file", None),
                ("y\\RAPORT.TXT", "excluded_file", None),
                ("y\\b.log", "excluded_file", Some("b.*")),
            ]
        );
        assert!(
            e.iter()
                .filter(|e| e.kind == "excluded_file" && e.rule.is_none())
                .all(|e| e.note.as_deref() == Some("File does not match the file masks"))
        );
        assert_eq!((s.files, s.bytes, s.excluded_files), (2, 12, 4));
        assert_eq!(s.directories, 5, "masks never hide directories");
        assert!(complete);
    }

    #[test]
    fn names_differing_only_by_case_are_marked() {
        let (e, s, complete) = filtered(
            vec![
                (
                    1,
                    Node::Dir(vec![
                        file("raport.txt", 1, 10),
                        file("Raport.txt", 2, 11),
                        file("RAPORT.TXT", 3, 12),
                        file("żółw", 4, 13),
                        file("ŻÓŁW", 5, 14),
                        dir("Dane", 2),
                        dir("dane", 3),
                        file("inny.txt", 6, 15),
                    ]),
                ),
                (2, Node::Dir(vec![file("raport.txt", 7, 16)])),
                (3, Node::Dir(vec![])),
            ],
            &Filters::default(),
        );
        let marked: Vec<(&str, &str)> = e
            .iter()
            .filter_map(|e| Some((e.path.as_str(), e.collides_with.as_deref()?)))
            .collect();
        // Ordinal order puts upper case first; the first name of a group is
        // the reference and every later one points at it.
        assert_eq!(
            marked,
            [
                ("Raport.txt", "RAPORT.TXT"),
                ("dane", "Dane"),
                ("raport.txt", "RAPORT.TXT"),
                ("żółw", "ŻÓŁW"),
            ]
        );
        assert_eq!(s.case_collisions, 4);
        assert!(
            e.iter()
                .all(|x| x.path != "Dane\\raport.txt" || x.collides_with.is_none()),
            "the same name in another folder is no collision"
        );
        assert!(complete, "collisions are reported, not gaps");
        assert_eq!(s.files, 7);
    }

    #[test]
    fn patterns_are_checked_before_the_walk() {
        for bad in [
            "\\a",
            "a\\",
            "a\\\\b",
            "..\\a",
            "a\\.\\b",
            "c:\\a",
            "a/b",
            "a<b",
            "a\"b",
            "a\u{1}",
            "kropka.",
            "spacja \\x",
        ] {
            assert!(Filters::parse(&[], &list(&[bad]), &[]).is_err(), "{bad:?}");
        }
        assert!(Filters::parse(&list(&[&"x".repeat(261)]), &[], &[]).is_err());
        let many = vec!["a"; MAX_PATTERNS + 1].join("|");
        assert!(Filters::parse(&[], &[], &list(&[&many])).is_err());
        let ok = Filters::parse(&list(&[" a | |b ", "c"]), &[], &list(&[""])).unwrap();
        assert_eq!(ok.include, ["a", "b", "c"]);
        assert!(ok.exclude_directories.is_empty());
    }

    #[test]
    fn glob_and_fold_follow_windows_rules() {
        let m = |p: &str, path: &str| {
            let name = path.rsplit('\\').next().unwrap();
            Pattern::new(p).unwrap().matches(path, name)
        };
        assert!(m("*.txt", "a\\b\\c.TXT"));
        assert!(m("?.txt", "x.txt") && !m("?.txt", "xy.txt"));
        assert!(m("*", "x") && m("a*b*c", "aXXbYYc") && !m("a*b*c", "aXXbYY"));
        assert!(m("a\\*", "A\\plik") && !m("a\\*", "b\\a\\plik"));
        assert!(!m("a\\*", "a\\x\\plik"), "* does not cross a backslash");
        assert!(m("*\\*.log", "x\\a.log") && !m("*\\*.log", "a.log"));
        assert!(m("ŁÓDŹ.bin", "łódź.BIN"));
        // ß upper-cases to two letters, so simple folding keeps it as is.
        assert!(m("straße", "STRAßE") && !m("straße", "STRASSE"));
    }

    #[test]
    fn serialized_entries_skip_absent_fields() {
        let e = Entry::new(".", "empty_directory");
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"path":".","kind":"empty_directory"}"#
        );
        let e = Entry {
            rule: Some("x\\*.tmp".into()),
            collides_with: Some("A".into()),
            ..Entry::new("a", "excluded_file")
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"path":"a","kind":"excluded_file","rule":"x\\*.tmp","collides_with":"A"}"#
        );
    }
}
