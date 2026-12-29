//! SR-02, part two: the catalog (MSysObjects) of an ESE database copy,
//! its tables with their columns, and the number of live rows in each
//! table. A table that is missing differs from a table without rows, and
//! both differ from a table whose pages could not be read: only a whole
//! walk of the catalog lets DiFiro say that a table is missing, and only a
//! whole walk of a table lets it say that the table is empty.
//!
//! The walk is bounded: every page is read at most once, at most
//! `DEPTH_MAX` levels deep, only pages of the tree's own object and with a
//! sound checksum. Nothing is repaired; a damaged page is skipped and
//! makes the count a lower bound.
//!
//! Format source: Microsoft Extensible-Storage-Engine, commit
//! 7030fe7407615160e54d152e4ef704eede2fdd7e (MIT licence), read
//! 2026-12-18: dev/ese/src/ese/_cat.cxx (rgcdescMSO: the catalog columns
//! and their order), dev/ese/src/inc/daedef.hxx (catalog root page and
//! object), dev/ese/src/inc/rec.hxx (REC: fixed, variable and null
//! columns), dev/ese/src/inc/jethdr.w (JET_coltyp). Rewritten from the
//! description; no code was copied. The expected SRUM tables come from an
//! editable, versioned list (rules/sr), see its own sources.
use super::page::{
    Check, EMPTY, LEAF, NODE_DELETED, NODE_VERSIONED, PARENT_OF_LEAF, Page, ROOT, verify,
};
use super::record::{ColumnDef, layout, rec};
use super::{has_anomaly, header, logs, u16_at, u32_at};
use crate::evtx::Finding;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

pub const SCHEMA: &str = "difiro.ese-tables/1";
pub const EXPECTED_SCHEMA: &str = "difiro.ese-expected/1";
/// List used when no other is given.
pub const BUILTIN: &str = include_str!("../../rules/sr/difiro-srum-tabele.json");
/// MSysObjects: root page and object number (daedef.hxx).
pub const CATALOG_ROOT: u32 = 4;
pub const CATALOG_OBJID: u32 = 2;
/// Deepest B-tree level walked (real trees have a handful).
pub const DEPTH_MAX: usize = 16;
/// Findings kept per tree; the rest are only counted.
pub const FINDINGS_PER_TREE: usize = 20;
pub const EXPECTED_MAX: usize = 1000;
pub const EXPECTED_BYTES_MAX: u64 = 1 << 20;

/// One walked B-tree.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Tree {
    pub root: u32,
    pub objid: u32,
    pub pages: u64,
    pub pages_bad: u64,
    /// Live leaf nodes (rows of a table, entries of the catalog).
    pub rows: u64,
    /// Nodes marked deleted and not cleaned up yet; not counted as rows.
    pub deleted: u64,
    /// Live nodes with the version flag (a change kept in the version
    /// store when the file was written).
    pub versioned: u64,
    /// False when any page of the tree was skipped: the counts are then
    /// only a lower bound.
    pub complete: bool,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Column {
    pub id: u32,
    pub name: String,
    pub coltyp: u32,
    pub type_name: &'static str,
    /// Largest size in bytes (SpaceUsage; 0 means the default).
    pub size: u32,
    pub flags: String,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Table {
    pub name: String,
    pub objid: u32,
    pub pgno_fdp: u32,
    pub flags: String,
    /// Name starts with "MSys" (the engine's own tables).
    pub system: bool,
    pub columns: Vec<Column>,
    pub indexes: Vec<String>,
    pub long_value_trees: u32,
    pub tree: Tree,
    /// "rows", "empty", "rows_partial" (some rows read, some pages not) or
    /// "unreadable" (no row read and pages missing).
    pub state: &'static str,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct SourceRef {
    pub id: String,
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub revision: String,
    pub license: String,
    pub read: String,
    #[serde(default, rename = "use")]
    pub usage: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFile {
    schema: String,
    name: String,
    version: String,
    #[serde(default)]
    description: String,
    sources: Vec<SourceRef>,
    tables: Vec<ExpectedDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedDef {
    name: String,
    #[serde(default)]
    description: String,
    source: String,
}

/// One expected table and what the copy holds for it.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Expected {
    pub name: String,
    pub description: String,
    pub source: String,
    /// "present_rows", "present_empty", "present_unreadable", "missing"
    /// (the whole catalog was read) or "unknown" (it was not).
    pub state: &'static str,
    /// Name as stored in the catalog (matching ignores ASCII case).
    pub found: Option<String>,
    pub rows: Option<u64>,
}

/// The list of expected tables used, recorded with the result.
#[derive(Serialize, Debug, Clone, Default)]
pub struct ExpectedSet {
    pub name: String,
    pub version: String,
    pub description: String,
    /// "builtin" or "file".
    pub origin: &'static str,
    pub path: String,
    pub sha256: String,
    pub sources: Vec<SourceRef>,
    pub entries: Vec<Expected>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "anomalies" or "rejected".
    pub state: &'static str,
    pub source: String,
    pub size: u64,
    pub sha256: String,
    pub sha256_after: String,
    pub unchanged: bool,
    pub page_size: u32,
    /// Database pages in the file (after the header and its shadow).
    pub pages_in_file: u32,
    /// Database state from the header ("clean_shutdown", "dirty_shutdown"...).
    pub db_state: &'static str,
    pub header_state: &'static str,
    pub catalog: Tree,
    /// Catalog entries that could not be decoded.
    pub catalog_unread: u64,
    pub tables: Vec<Table>,
    pub expected: ExpectedSet,
    pub findings: Vec<Finding>,
}

fn invalid(text: String) -> Error {
    Error::Invalid(format!("SR [expected_invalid]: {text}"))
}

/// Reads and checks a list of expected tables.
pub fn load_expected(bytes: &[u8], origin: &'static str, path: &str) -> Result<ExpectedSet> {
    let f: SetFile = serde_json::from_slice(bytes)
        .map_err(|e| invalid(format!("this is not a valid JSON rule set: {e}")))?;
    if f.schema != EXPECTED_SCHEMA {
        return Err(invalid(format!(
            "schema {} instead of {EXPECTED_SCHEMA}",
            f.schema
        )));
    }
    if f.name.trim().is_empty() || f.version.trim().is_empty() {
        return Err(invalid("rule set name or version missing".into()));
    }
    if f.tables.is_empty() || f.tables.len() > EXPECTED_MAX {
        return Err(invalid(format!(
            "the set has {} tables, allowed 1..{EXPECTED_MAX}",
            f.tables.len()
        )));
    }
    let mut ids = HashSet::new();
    for s in &f.sources {
        if s.id.trim().is_empty() || !ids.insert(s.id.as_str()) {
            return Err(invalid(format!(
                "empty or repeated source identifier “{}”",
                s.id
            )));
        }
    }
    let mut names = HashSet::new();
    for t in &f.tables {
        if t.name.trim().is_empty() || t.name.len() > 255 {
            return Err(invalid("empty or too long table name".into()));
        }
        if !names.insert(t.name.to_ascii_lowercase()) {
            return Err(invalid(format!("table “{}” repeated", t.name)));
        }
        if !ids.contains(t.source.as_str()) {
            return Err(invalid(format!(
                "table “{}” refers to unknown source “{}”",
                t.name, t.source
            )));
        }
    }
    Ok(ExpectedSet {
        name: f.name,
        version: f.version,
        description: f.description,
        origin,
        path: path.into(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
        sources: f.sources,
        entries: f
            .tables
            .into_iter()
            .map(|t| Expected {
                name: t.name,
                description: t.description,
                source: t.source,
                state: "unknown",
                ..Expected::default()
            })
            .collect(),
    })
}

fn expected_from(path: Option<&Path>) -> Result<ExpectedSet> {
    let Some(p) = path else {
        return load_expected(BUILTIN.as_bytes(), "builtin", "");
    };
    let m = std::fs::metadata(p)?;
    if !m.is_file() {
        return Err(invalid(format!("{} is not a file", p.display())));
    }
    if m.len() > EXPECTED_BYTES_MAX {
        return Err(invalid(format!(
            "the file is {} B, allowed {EXPECTED_BYTES_MAX} B",
            m.len()
        )));
    }
    load_expected(&std::fs::read(p)?, "file", &p.display().to_string())
}

/// JET_coltyp names (jethdr.w).
pub fn coltyp_name(t: u32) -> &'static str {
    match t {
        0 => "nil",
        1 => "bit",
        2 => "unsigned_byte",
        3 => "short",
        4 => "long",
        5 => "currency",
        6 => "ieee_single",
        7 => "ieee_double",
        8 => "date_time",
        9 => "binary",
        10 => "text",
        11 => "long_binary",
        12 => "long_text",
        13 => "slv",
        14 => "unsigned_long",
        15 => "long_long",
        16 => "guid",
        17 => "unsigned_short",
        18 => "unsigned_long_long",
        _ => "unknown",
    }
}

/// Catalog names are single-byte text; control bytes become "?".
fn text(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if c < 0x20 || c == 0x7f {
                '?'
            } else {
                c as char
            }
        })
        .collect()
}

/// One MSysObjects row (rgcdescMSO order).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Object {
    pub owner: u32,
    pub kind: u16,
    pub id: u32,
    pub coltyp_or_fdp: u32,
    pub space: u32,
    pub flags: u32,
    /// RecordOffset of a fixed column (fixed column 9).
    pub record_offset: Option<u16>,
    pub name: String,
}

fn object(data: &[u8]) -> Option<Object> {
    let r = rec(data)?;
    Some(Object {
        owner: r.u32(1, 4)?,
        kind: r.fixed(2, 8, 2).map(|x| u16_at(x, 0))?,
        id: r.u32(3, 10)?,
        coltyp_or_fdp: r.u32(4, 14).unwrap_or(0),
        space: r.u32(5, 18).unwrap_or(0),
        flags: r.u32(6, 22).unwrap_or(0),
        record_offset: r.fixed(9, 31, 2).map(|x| u16_at(x, 0)),
        name: r.var(128).map(text).unwrap_or_default(),
    })
}

/// A copy on disk or a database in memory.
pub(super) trait Pages: Read + Seek {}
impl<T: Read + Seek> Pages for T {}

/// Pages of the copy, read one by one.
pub(super) struct Db {
    f: Box<dyn Pages>,
    page: usize,
    pub last: u32,
}

impl Db {
    fn read(&mut self, pgno: u32) -> std::io::Result<Option<Vec<u8>>> {
        if pgno == 0 || pgno > self.last {
            return Ok(None);
        }
        self.f
            .seek(SeekFrom::Start((pgno as u64 + 1) * self.page as u64))?;
        let mut b = vec![0u8; self.page];
        let n = logs::read_full(&mut self.f, &mut b)?;
        Ok((n == self.page).then_some(b))
    }
}

struct Notes<'a> {
    what: &'a str,
    out: &'a mut Vec<Finding>,
    count: usize,
}

impl Notes<'_> {
    fn add(&mut self, code: &'static str, text: String) {
        self.count += 1;
        if self.count <= FINDINGS_PER_TREE {
            self.out
                .push(Finding::anomaly(code, format!("{}: {text}", self.what)));
        }
    }
    fn close(self) {
        if self.count > FINDINGS_PER_TREE {
            self.out.push(Finding::info(
                "findings_cut",
                format!(
                    "{}: shown {FINDINGS_PER_TREE} of {} notes",
                    self.what, self.count
                ),
            ));
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Level {
    Any,
    Leaf,
    Inner,
}

/// Walks the B-tree rooted at `root` of object `objid`, handing the data
/// of every live leaf node to `row`.
pub(super) fn walk(
    db: &mut Db,
    what: &str,
    root: u32,
    objid: u32,
    out: &mut Vec<Finding>,
    row: &mut dyn FnMut(&[u8]),
) -> std::io::Result<Tree> {
    walk_keys(db, what, root, objid, None, out, &mut |_, data| row(data))
}

/// The same with the full key of every node. With `range`, only the pages
/// that can hold a key between its two ends (inclusive) are read, and rows
/// outside it can still be handed over.
pub(super) fn walk_keys(
    db: &mut Db,
    what: &str,
    root: u32,
    objid: u32,
    range: Option<(&[u8], &[u8])>,
    out: &mut Vec<Finding>,
    row: &mut dyn FnMut(&[u8], &[u8]),
) -> std::io::Result<Tree> {
    let mut t = Tree {
        root,
        objid,
        complete: true,
        ..Tree::default()
    };
    let mut n = Notes {
        what,
        out,
        count: 0,
    };
    let mut seen = HashSet::new();
    let mut stack = vec![(root, 0usize, Level::Any)];
    while let Some((pgno, depth, level)) = stack.pop() {
        if pgno == 0 || pgno > db.last {
            t.complete = false;
            n.add(
                "page_out_of_range",
                format!("page {pgno} outside the file (last {})", db.last),
            );
            continue;
        }
        if depth > DEPTH_MAX {
            t.complete = false;
            n.add(
                "tree_too_deep",
                format!("page {pgno} deeper than {DEPTH_MAX} levels"),
            );
            continue;
        }
        if !seen.insert(pgno) {
            t.complete = false;
            n.add(
                "page_cycle",
                format!("page {pgno} referenced a second time"),
            );
            continue;
        }
        let Some(b) = db.read(pgno)? else {
            t.complete = false;
            n.add("page_truncated", format!("page {pgno} truncated"));
            continue;
        };
        t.pages += 1;
        match verify(&b, pgno) {
            Check::Ok => {}
            c => {
                t.complete = false;
                if c == Check::Bad {
                    t.pages_bad += 1;
                }
                n.add(
                    if c == Check::Bad {
                        "page_checksum"
                    } else {
                        "page_unused"
                    },
                    format!("page {pgno}: checksum {}, skipped", c.name()),
                );
                continue;
            }
        }
        let p = Page::new(&b);
        let fl = p.flags();
        if p.objid() != objid {
            t.complete = false;
            n.add(
                "page_foreign",
                format!("page {pgno} belongs to object {}, not {objid}", p.objid()),
            );
            continue;
        }
        let leaf = fl & LEAF != 0;
        let level_ok = match level {
            Level::Any => fl & ROOT != 0,
            Level::Leaf => leaf && fl & ROOT == 0,
            Level::Inner => !leaf && fl & ROOT == 0,
        };
        if fl & EMPTY != 0 || !level_ok {
            t.complete = false;
            n.add(
                "page_level",
                format!("page {pgno} has flags {fl:#x} that do not fit its place in the tree"),
            );
            continue;
        }
        let mut kids = Vec::new();
        let shared = p.tag(0).map(|(line, _)| line).unwrap_or_default();
        let mut below: Vec<u8> = Vec::new();
        let mut key: Vec<u8> = Vec::new();
        for i in 1..p.tag_count() {
            let Some(node) = p.node(i) else {
                t.complete = false;
                n.add(
                    "node_bad",
                    format!("page {pgno}, node {i} outside the page"),
                );
                continue;
            };
            let Some(prefix) = shared.get(..node.prefix) else {
                t.complete = false;
                n.add(
                    "node_bad",
                    format!("page {pgno}, node {i} with a key prefix outside the page"),
                );
                continue;
            };
            key.clear();
            key.extend(prefix);
            key.extend(node.key);
            let deleted = node.flags & NODE_DELETED != 0;
            if leaf {
                if deleted {
                    t.deleted += 1;
                } else {
                    t.rows += 1;
                    if node.flags & NODE_VERSIONED != 0 {
                        t.versioned += 1;
                    }
                    row(&key, node.data);
                }
            } else if node.data.len() >= 4 {
                // An inner node's key lies above every key of its page; the last has none.
                let wanted = range.is_none_or(|(from, to)| {
                    (key.is_empty() || key.as_slice() >= from) && below.as_slice() <= to
                });
                below.clone_from(&key);
                if !deleted && wanted {
                    kids.push(u32_at(node.data, 0));
                }
            } else {
                t.complete = false;
                n.add(
                    "node_bad",
                    format!("page {pgno}, node {i} without a page number"),
                );
            }
        }
        if !leaf && kids.is_empty() && range.is_none() {
            t.complete = false;
            n.add("branch_empty", format!("page {pgno} without child pages"));
        }
        let next = if fl & PARENT_OF_LEAF != 0 {
            Level::Leaf
        } else {
            Level::Inner
        };
        stack.extend(kids.into_iter().rev().map(|k| (k, depth + 1, next)));
    }
    n.close();
    Ok(t)
}

/// The catalog of a copy, read once.
pub(super) struct Catalog {
    pub db: Db,
    pub objects: Vec<Object>,
    pub tree: Tree,
    /// Catalog entries that could not be decoded.
    pub unread: u64,
}

/// Opens the pages of a copy whose header was accepted and reads its
/// catalog. A database that was not shut down cleanly gets a note: only
/// pages written to the file are read, nothing from the logs.
pub(super) fn read_catalog(
    path: &Path,
    h: &header::DbHeader,
    size: u64,
    findings: &mut Vec<Finding>,
) -> Result<Catalog> {
    // No new writer while pages are read; the caller hashes the copy again.
    catalog_of(Box::new(crate::steady::open(path)?), h, size, findings)
}

/// The same for pages from any source.
pub(super) fn catalog_of(
    f: Box<dyn Pages>,
    h: &header::DbHeader,
    size: u64,
    findings: &mut Vec<Finding>,
) -> Result<Catalog> {
    let page = h.page_size as usize;
    let last = (size / page as u64).saturating_sub(2).min(u32::MAX as u64) as u32;
    let mut db = Db { f, page, last };
    if h.state_code != 3 {
        findings.push(Finding::info(
            "not_clean",
            format!(
                "Database in state {}: counts cover only pages written to the file, without changes from the logs",
                h.state
            ),
        ));
    }
    let mut objects = Vec::new();
    let mut unread = 0u64;
    let mut tree = walk(
        &mut db,
        "MSysObjects catalog",
        CATALOG_ROOT,
        CATALOG_OBJID,
        findings,
        &mut |d: &[u8]| match object(d) {
            Some(o) => objects.push(o),
            None => unread += 1,
        },
    )?;
    if unread > 0 {
        tree.complete = false;
        findings.push(Finding::anomaly(
            "catalog_record",
            format!("{unread} catalog entries could not be read"),
        ));
    }
    Ok(Catalog {
        db,
        objects,
        tree,
        unread,
    })
}

/// Long values of one table: the tree that keeps values too large for the
/// record.
pub(super) struct LongValues {
    root: u32,
    objid: u32,
}

/// The long-value tree of table `owner`, when it has one.
pub(super) fn long_values(objects: &[Object], owner: u32) -> Option<LongValues> {
    objects
        .iter()
        .find(|o| o.kind == 4 && o.owner == owner)
        .map(|o| LongValues {
            root: o.coltyp_or_fdp,
            objid: o.id,
        })
}

impl LongValues {
    /// The value a record refers to by `lid` (as stored there), up to `most`
    /// bytes. Its root node holds the size, the nodes after it the chunks,
    /// each with its offset in the key; a chunk stored shorter than its
    /// place is compressed.
    pub fn read(
        &self,
        db: &mut Db,
        lid: &[u8],
        most: usize,
    ) -> std::io::Result<std::result::Result<Vec<u8>, &'static str>> {
        let mut id: Vec<u8> = lid.iter().rev().copied().collect();
        match id.len() {
            4 => {}
            8 => id[0] |= 0x80,
            _ => return Ok(Err("separated_lid")),
        }
        let end = [&id[..], &[0xff; 4]].concat();
        let mut size = None;
        let mut chunks: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut notes = Vec::new();
        let tree = walk_keys(
            db,
            "Long values",
            self.root,
            self.objid,
            Some((&id, &end)),
            &mut notes,
            &mut |key, data| {
                let Some(rest) = key.strip_prefix(&id[..]) else {
                    return;
                };
                match rest.len() {
                    0 if data.len() >= 8 => {
                        size = Some((
                            u32_at(data, 4) as usize,
                            data.get(8).is_some_and(|f| *f != 0),
                        ))
                    }
                    4 => chunks.push((
                        u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize,
                        data.to_vec(),
                    )),
                    _ => {}
                }
            },
        )?;
        if !tree.complete {
            return Ok(Err("long_value_unreadable"));
        }
        Ok(join(size, chunks, most))
    }
}

fn join(
    size: Option<(usize, bool)>,
    chunks: Vec<(usize, Vec<u8>)>,
    most: usize,
) -> std::result::Result<Vec<u8>, &'static str> {
    let Some((size, encrypted)) = size else {
        return Err("long_value_missing");
    };
    if encrypted {
        return Err("encrypted");
    }
    if size > most {
        return Err("long_value_too_large");
    }
    let mut out = Vec::with_capacity(size);
    for (i, (at, data)) in chunks.iter().enumerate() {
        let next = chunks.get(i + 1).map_or(size, |c| c.0.min(size));
        if *at != out.len() || next < *at {
            return Err("long_value_gap");
        }
        let place = next - at;
        if data.len() >= place {
            out.extend(&data[..place]);
        } else {
            let plain = super::record::decompress(data)?;
            if plain.len() != place {
                return Err("compressed_bad");
            }
            out.extend(plain);
        }
    }
    if out.len() != size {
        return Err("long_value_gap");
    }
    Ok(out)
}

/// Columns of table `owner` with the place of every fixed column in the
/// record.
pub(super) fn column_defs(objects: &[Object], owner: u32) -> Vec<ColumnDef> {
    let mut cols: Vec<ColumnDef> = objects
        .iter()
        .filter(|c| c.kind == 2 && c.owner == owner)
        .map(|c| ColumnDef {
            id: c.id,
            name: c.name.clone(),
            coltyp: c.coltyp_or_fdp,
            size: c.space,
            stored_offset: c.record_offset,
            offset: None,
        })
        .collect();
    layout(&mut cols);
    cols
}

/// SR-02: catalog, tables, columns and row counts of an ESE database
/// copy, compared with a list of expected tables (`expected`, or the
/// built-in SRUM list).
pub fn inspect(path: &Path, expected: Option<&Path>) -> Result<Report> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(logs::not_file());
    }
    let mut set = expected_from(expected)?;
    let (sha256, size, head) = logs::hash_file(path, header::PAGE_MAX)?;
    let h = header::parse(&head);
    let mut findings = h.findings.clone();
    let mut r = Report {
        schema: SCHEMA,
        state: "rejected",
        source: path.display().to_string(),
        size,
        sha256,
        sha256_after: String::new(),
        unchanged: false,
        page_size: h.page_size,
        pages_in_file: 0,
        db_state: h.state,
        header_state: h.state_read,
        catalog: Tree::default(),
        catalog_unread: 0,
        tables: Vec::new(),
        expected: ExpectedSet::default(),
        findings: Vec::new(),
    };
    if h.state_read != "rejected" {
        let mut c = read_catalog(path, &h, size, &mut findings)?;
        r.pages_in_file = c.db.last;
        r.catalog = c.tree.clone();
        r.catalog_unread = c.unread;
        r.tables = tables(&mut c.db, &c.objects, &mut findings)?;
        compare(&mut set, &r.tables, r.catalog.complete, &mut findings);
    }
    let (after, size_after, _) = logs::hash_file(path, 0)?;
    r.unchanged = after == r.sha256 && size_after == size;
    r.sha256_after = after;
    if !r.unchanged {
        findings.push(Finding::anomaly(
            "source_changed",
            format!(
                "The database copy changed during the read ({} → {})",
                r.sha256, r.sha256_after
            ),
        ));
    }
    r.state = if h.state_read == "rejected" {
        "rejected"
    } else if has_anomaly(&findings) {
        "anomalies"
    } else {
        "ok"
    };
    r.expected = set;
    r.findings = findings;
    Ok(r)
}

fn tables(db: &mut Db, objects: &[Object], findings: &mut Vec<Finding>) -> Result<Vec<Table>> {
    let mut out = Vec::new();
    for o in objects.iter().filter(|o| o.kind == 1) {
        let mut columns: Vec<Column> = objects
            .iter()
            .filter(|c| c.kind == 2 && c.owner == o.id)
            .map(|c| Column {
                id: c.id,
                name: c.name.clone(),
                coltyp: c.coltyp_or_fdp,
                type_name: coltyp_name(c.coltyp_or_fdp),
                size: c.space,
                flags: format!("{:#x}", c.flags),
            })
            .collect();
        columns.sort_by_key(|c| c.id);
        let mut indexes: Vec<String> = objects
            .iter()
            .filter(|c| c.kind == 3 && c.owner == o.id)
            .map(|c| c.name.clone())
            .collect();
        indexes.sort();
        let what = format!("Table “{}”", o.name);
        let tree = walk(db, &what, o.coltyp_or_fdp, o.id, findings, &mut |_| {})?;
        let state = match (tree.rows > 0, tree.complete) {
            (true, true) => "rows",
            (false, true) => "empty",
            (true, false) => "rows_partial",
            (false, false) => "unreadable",
        };
        out.push(Table {
            name: o.name.clone(),
            objid: o.id,
            pgno_fdp: o.coltyp_or_fdp,
            flags: format!("{:#x}", o.flags),
            system: o.name.starts_with("MSys"),
            columns,
            indexes,
            long_value_trees: objects
                .iter()
                .filter(|c| c.kind == 4 && c.owner == o.id)
                .count() as u32,
            tree,
            state,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.objid.cmp(&b.objid)));
    Ok(out)
}

fn compare(set: &mut ExpectedSet, tables: &[Table], whole: bool, f: &mut Vec<Finding>) {
    for e in &mut set.entries {
        let hit = tables
            .iter()
            .find(|t| t.name == e.name)
            .or_else(|| tables.iter().find(|t| t.name.eq_ignore_ascii_case(&e.name)));
        match hit {
            Some(t) => {
                e.found = Some(t.name.clone());
                e.rows = Some(t.tree.rows);
                e.state = match t.state {
                    "rows" | "rows_partial" => "present_rows",
                    "empty" => "present_empty",
                    _ => "present_unreadable",
                };
            }
            None if whole => {
                e.state = "missing";
                f.push(Finding::info(
                    "expected_missing",
                    format!("No table “{}” from list {}", e.name, set.name),
                ));
            }
            None => {
                e.state = "unknown";
                f.push(Finding::info(
                    "expected_unknown",
                    format!(
                        "Unknown whether table “{}” exists: the catalog was not read completely",
                        e.name
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! Synthetic databases with a catalog, assembled from the format
    //! description.
    use super::super::page::build::{line, page};
    use super::super::sample::{self, PAGE};
    use super::*;

    /// MSysObjects row with fixed columns 1..6 and the name.
    pub fn catalog_row(
        owner: u32,
        kind: u16,
        id: u32,
        fdp: u32,
        space: u32,
        name: &[u8],
    ) -> Vec<u8> {
        let mut r = vec![6u8, 128, 0, 0];
        for v in [owner.to_le_bytes().to_vec(), kind.to_le_bytes().to_vec()] {
            r.extend(v);
        }
        for v in [id, fdp, space, 0] {
            r.extend(v.to_le_bytes());
        }
        r.push(0);
        let end = r.len() as u16;
        r[2..4].copy_from_slice(&end.to_le_bytes());
        r.extend((name.len() as u16).to_le_bytes());
        r.extend(name);
        r
    }

    pub fn leaf(pgno: u32, objid: u32, root: bool, rows: &[(Vec<u8>, u8)]) -> Vec<u8> {
        let lines: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(i, (d, f))| (line(&(i as u32).to_be_bytes(), d), *f))
            .collect();
        let fl = LEAF | if root { ROOT } else { 0 };
        page(PAGE, pgno, objid, fl, &lines, pgno.is_multiple_of(2))
    }

    pub fn branch(pgno: u32, objid: u32, flags: u32, kids: &[u32]) -> Vec<u8> {
        let lines: Vec<_> = kids
            .iter()
            .map(|k| (line(&k.to_be_bytes(), &k.to_le_bytes()), 0))
            .collect();
        page(PAGE, pgno, objid, flags, &lines, false)
    }

    /// Database with a catalog of three tables: "Pelna" (three rows over
    /// two leaves, one deleted node), "Pusta" (no rows) and "Obca".
    pub fn database() -> Vec<Vec<u8>> {
        let cat = vec![
            (catalog_row(2, 1, 2, 4, 0, b"MSysObjects"), 0),
            (catalog_row(10, 1, 10, 5, 0, b"Pelna"), 0),
            (catalog_row(10, 2, 1, 4, 4, b"Id"), 0),
            (catalog_row(10, 2, 256, 11, 0, b"Dane"), 0),
            (catalog_row(10, 3, 11, 12, 0, b"PK"), 0),
            (catalog_row(10, 4, 13, 14, 0, b"LV"), 0),
            (catalog_row(20, 1, 20, 8, 0, b"Pusta"), 0),
            (catalog_row(30, 1, 30, 9, 0, b"Obca"), 0),
        ];
        let mut pages = vec![Vec::new(); 10];
        pages[4] = leaf(4, CATALOG_OBJID, true, &cat);
        pages[5] = branch(5, 10, ROOT | PARENT_OF_LEAF, &[6, 7]);
        pages[6] = leaf(
            6,
            10,
            false,
            &[
                (b"r1".to_vec(), 0),
                (b"r2".to_vec(), NODE_DELETED),
                (b"r3".to_vec(), 0),
            ],
        );
        pages[7] = leaf(7, 10, false, &[(b"r4".to_vec(), NODE_VERSIONED)]);
        pages[8] = leaf(8, 20, true, &[]);
        pages[9] = leaf(9, 30, true, &[(b"x".to_vec(), 0)]);
        pages
    }

    /// File bytes: header, shadow, then database pages 1.. (empty ones
    /// stay zero).
    pub fn file(pages: &[Vec<u8>]) -> Vec<u8> {
        let sig = sample::sign(7, "LAB-SRU");
        let mut f = sample::database(3, 1, 1, &sig)[..2 * PAGE].to_vec();
        for p in pages.iter().skip(1) {
            if p.is_empty() {
                f.extend(vec![0u8; PAGE]);
            } else {
                f.extend(p);
            }
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::super::page::NODE_COMPRESSED;
    use super::super::page::build::{line, page, page_with, short};
    use super::super::sample;
    use super::build::*;
    use super::*;

    const LIST: &str = r#"{"schema":"difiro.ese-expected/1","name":"lab","version":"1",
        "sources":[{"id":"s","title":"t","url":"u","license":"l","read":"2026-12-18"}],
        "tables":[{"name":"Pelna","source":"s"},{"name":"pusta","source":"s"},
                  {"name":"Brak","source":"s"}]}"#;

    fn run(tag: &str, pages: &[Vec<u8>]) -> Report {
        let d = sample::dir(tag);
        let db = sample::write(&d, "SRUDB.dat", &file(pages));
        let list = sample::write(&d, "lista.json", LIST.as_bytes());
        inspect(&db, Some(&list)).unwrap()
    }

    fn table<'a>(r: &'a Report, name: &str) -> &'a Table {
        r.tables.iter().find(|t| t.name == name).unwrap()
    }

    fn states(r: &Report) -> Vec<&'static str> {
        r.expected.entries.iter().map(|e| e.state).collect()
    }

    fn root_of(size: usize) -> Vec<u8> {
        [1u32.to_le_bytes(), (size as u32).to_le_bytes()].concat()
    }

    /// Long values 5 (two chunks, the second compressed), 7 (one chunk),
    /// 9 (its chunk is gone) and 5 as a 64-bit number, over three leaves.
    fn long_pages() -> Vec<Vec<u8>> {
        let packed = [
            &[3u8 << 3, 40, 0][..],
            &super::super::xpress::build::run(b'z', 40),
        ]
        .concat();
        assert!(packed.len() < 40);
        let mut pages = vec![Vec::new(); 9];
        let split = |b: &[u8], to: u32| (line(b, &to.to_le_bytes()), 0);
        pages[5] = page(
            sample::PAGE,
            5,
            13,
            ROOT | PARENT_OF_LEAF,
            &[
                split(&[0, 0, 0, 5, 0, 0, 0, 3], 6),
                split(&[0, 0, 0, 8], 7),
                split(&[], 8),
            ],
            false,
        );
        pages[6] = page_with(
            sample::PAGE,
            6,
            13,
            LEAF,
            &[0, 0, 0, 5],
            &[
                (short(4, &[], &root_of(43)), NODE_COMPRESSED),
                (short(4, &[0; 4], b"abc"), NODE_COMPRESSED),
            ],
            false,
        );
        pages[7] = page_with(
            sample::PAGE,
            7,
            13,
            LEAF,
            &[0, 0, 0, 5],
            &[
                (short(4, &[0, 0, 0, 3], &packed), NODE_COMPRESSED),
                (short(3, &[7], &root_of(4)), NODE_COMPRESSED),
                (short(3, &[7, 0, 0, 0, 0], b"four"), NODE_COMPRESSED),
            ],
            false,
        );
        pages[8] = page(
            sample::PAGE,
            8,
            13,
            LEAF,
            &[
                (line(&[0, 0, 0, 9], &root_of(4)), 0),
                (line(&[0x80, 0, 0, 0, 0, 0, 0, 5], &root_of(2)), 0),
                (line(&[0x80, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0], b"hi"), 0),
            ],
            false,
        );
        pages
    }

    fn long(
        pages: &[Vec<u8>],
        lid: &[u8],
        most: usize,
    ) -> std::result::Result<Vec<u8>, &'static str> {
        let f = file(pages);
        let mut db = Db {
            f: Box::new(std::io::Cursor::new(f)),
            page: sample::PAGE,
            last: pages.len() as u32 - 1,
        };
        LongValues { root: 5, objid: 13 }
            .read(&mut db, lid, most)
            .unwrap()
    }

    #[test]
    fn long_values_are_joined_from_their_chunks() {
        let p = long_pages();
        let whole = [&b"abc"[..], &[b'z'; 40]].concat();
        assert_eq!(long(&p, &[5, 0, 0, 0], 100), Ok(whole));
        assert_eq!(long(&p, &[7, 0, 0, 0], 100), Ok(b"four".to_vec()));
        assert_eq!(long(&p, &[5, 0, 0, 0, 0, 0, 0, 0], 100), Ok(b"hi".to_vec()));
        assert_eq!(long(&p, &[9, 0, 0, 0], 100), Err("long_value_gap"));
        assert_eq!(long(&p, &[6, 0, 0, 0], 100), Err("long_value_missing"));
        assert_eq!(long(&p, &[5, 0, 0, 0], 42), Err("long_value_too_large"));
        assert_eq!(long(&p, &[5, 0], 42), Err("separated_lid"));
    }

    #[test]
    fn a_damaged_page_breaks_only_the_values_on_it() {
        let mut p = long_pages();
        p[7][300] ^= 1;
        assert_eq!(long(&p, &[5, 0, 0, 0], 100), Err("long_value_unreadable"));
        assert_eq!(long(&p, &[7, 0, 0, 0], 100), Err("long_value_unreadable"));
        assert!(long(&p, &[5, 0, 0, 0, 0, 0, 0, 0], 100).is_ok());
        // Pages that cannot hold the value are not read at all.
        let mut p = long_pages();
        p[6][300] ^= 1;
        p[8][300] ^= 1;
        assert_eq!(long(&p, &[7, 0, 0, 0], 100), Ok(b"four".to_vec()));
    }

    #[test]
    fn missing_table_differs_from_empty_one() {
        let r = run("tables", &database());
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert!(r.unchanged && r.catalog.complete);
        assert_eq!(r.catalog.rows, 8);
        assert_eq!(r.tables.len(), 4);
        let p = table(&r, "Pelna");
        assert_eq!((p.tree.rows, p.tree.deleted, p.tree.versioned), (3, 1, 1));
        assert_eq!((p.tree.pages, p.state), (3, "rows"));
        assert_eq!(p.columns.len(), 2);
        assert_eq!(p.columns[0].type_name, "long");
        assert_eq!(p.columns[1].name, "Dane");
        assert_eq!(
            (p.indexes.clone(), p.long_value_trees),
            (vec!["PK".into()], 1)
        );
        assert_eq!(table(&r, "Pusta").state, "empty");
        assert!(table(&r, "MSysObjects").system);
        assert_eq!(
            states(&r),
            ["present_rows", "present_empty", "missing"],
            "{:?}",
            r.expected
        );
        assert_eq!(r.expected.entries[1].found.as_deref(), Some("Pusta"));
        assert_eq!(r.expected.origin, "file");
        assert!(r.findings.iter().any(|f| f.code == "expected_missing"));
    }

    #[test]
    fn damaged_page_is_not_an_empty_table() {
        let mut pages = database();
        pages[7][200] ^= 1;
        pages[8][300] ^= 1;
        let r = run("tables-bad", &pages);
        assert_eq!(r.state, "anomalies");
        let p = table(&r, "Pelna");
        assert_eq!(
            (p.state, p.tree.rows, p.tree.pages_bad),
            ("rows_partial", 2, 1)
        );
        assert_eq!(table(&r, "Pusta").state, "unreadable");
        assert_eq!(states(&r)[..2], ["present_rows", "present_unreadable"]);
        assert!(r.findings.iter().any(|f| f.code == "page_checksum"));
    }

    #[test]
    fn unreadable_catalog_leaves_tables_unknown() {
        let mut pages = database();
        pages[4][500] ^= 1;
        let r = run("tables-cat", &pages);
        assert_eq!(r.state, "anomalies");
        assert!(!r.catalog.complete && r.tables.is_empty());
        assert_eq!(states(&r), ["unknown"; 3]);
    }

    #[test]
    fn cycles_foreign_pages_and_bad_levels_stop_the_walk() {
        let mut pages = database();
        pages[5] = branch(5, 10, ROOT | PARENT_OF_LEAF, &[6, 5]);
        let r = run("tables-cycle", &pages);
        let p = table(&r, "Pelna");
        assert!(!p.tree.complete && p.tree.rows == 2);
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "page_cycle" || f.code == "page_level")
        );

        let mut pages = database();
        pages[7] = leaf(7, 99, false, &[(b"x".to_vec(), 0)]);
        let r = run("tables-foreign", &pages);
        assert_eq!(table(&r, "Pelna").state, "rows_partial");
        assert!(r.findings.iter().any(|f| f.code == "page_foreign"));

        let mut pages = database();
        pages[5] = branch(5, 10, ROOT | PARENT_OF_LEAF, &[6, 40]);
        let r = run("tables-range", &pages);
        assert!(r.findings.iter().any(|f| f.code == "page_out_of_range"));

        let mut pages = database();
        pages[8] = leaf(8, 20, false, &[]);
        let r = run("tables-level", &pages);
        assert_eq!(table(&r, "Pusta").state, "unreadable");
        assert!(r.findings.iter().any(|f| f.code == "page_level"));
    }

    #[test]
    fn dirty_database_and_rejected_file() {
        let d = sample::dir("tables-dirty");
        let sig = sample::sign(7, "LAB-SRU");
        let mut f = sample::database(2, 1, 1, &sig)[..2 * sample::PAGE].to_vec();
        f.extend(&file(&database())[2 * sample::PAGE..]);
        let db = sample::write(&d, "SRUDB.dat", &f);
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.code == "not_clean"));
        assert_eq!(r.expected.origin, "builtin");
        assert!(states(&r).iter().all(|s| *s == "missing"));
        let bad = sample::write(&d, "zero.dat", &[0u8; 9000]);
        let r = inspect(&bad, None).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.tables.is_empty());
        assert!(inspect(&d.0, None).is_err());
    }

    #[test]
    fn expected_lists_are_checked() {
        let set = load_expected(BUILTIN.as_bytes(), "builtin", "").unwrap();
        assert_eq!(set.entries.len(), 10);
        assert_eq!(set.version, "2026.12.23-1");
        assert_eq!(set.sources[0].license, "GNU FDL 1.3");
        assert_eq!(set.sha256.len(), 64);
        let bad = [
            LIST.replace("ese-expected/1", "ese-expected/2"),
            LIST.replace(r#""pusta""#, r#""PELNA""#),
            LIST.replace(r#""Brak","source":"s""#, r#""Brak","source":"x""#),
            LIST.replace(r#""Brak""#, r#""  ""#),
            LIST.replace(r#""version":"1""#, r#""version":"""#),
            LIST.replace(r#""name":"lab""#, r#""name":"lab","extra":1"#),
            "nie json".into(),
        ];
        for b in bad {
            let e = load_expected(b.as_bytes(), "file", "x").unwrap_err();
            assert!(e.to_string().contains("expected_invalid"), "{e}");
        }
    }

    #[test]
    fn catalog_records_with_nulls_and_short_data() {
        let mut o = catalog_row(1, 2, 3, 4, 5, b"Ab\x01");
        assert_eq!(super::object(&o).unwrap().name, "Ab?");
        // Null bit of column 4 (ColtypOrPgnoFDP).
        o[26] |= 1 << 3;
        assert_eq!(super::object(&o).unwrap().coltyp_or_fdp, 0);
        // Null owner: not a usable entry.
        o[26] |= 1;
        assert!(super::object(&o).is_none());
        assert!(super::object(&[6, 128, 0xff, 0]).is_none());
        assert!(super::object(&[]).is_none());
    }
}
