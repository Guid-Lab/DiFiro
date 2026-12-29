//! SR-03 and SR-04: the SruDbIdMapTable of a SRUM database copy and the
//! AppId and UserId columns of the provider tables resolved through it.
//!
//! Every index keeps its raw number. An index absent from a fully read map,
//! or from a copy whose whole catalog has no map, stays "unmapped" (SR-03:
//! an unknown application index remains a raw number); when the map or the
//! catalog was read only in part it is "unresolved". A user
//! index without a SID in the map is never attributed to anyone: DiFiro
//! asks no operating system and does not assume the operator or the
//! account it runs as (SR-04). An index present twice in the map is
//! "ambiguous" and neither entry is chosen. Account names are not looked
//! up (the ProfileList of the SOFTWARE hive is planned; SAM is not read).
//!
//! Format sources: Joachim Metz, "System Resource Usage Monitor (SRUM)
//! database", github.com/libyal/esedb-kb, documentation/System Resource
//! Usage Monitor (SRUM).asciidoc, commit 7308a33 (GNU FDL 1.3), read
//! 2026-12-18 as a description: SruDbIdMapTable columns IdType (1,
//! unsigned byte), IdIndex (2, long), IdBlob (256, long binary); IdType 0,
//! 1 and 2 hold a UTF-16 string whose meaning is documented as unknown, 3
//! a Windows NT SID; provider tables hold AppId and UserId columns with an
//! IdIndex. Microsoft, "Well-known SIDs" and "SID Components"
//! (learn.microsoft.com/windows/win32/secauthz, read 2026-12-18): SID
//! layout, S-1-5-18/19/20. No code was copied.
use super::record::{self, ColumnDef, Field};
use super::tables::{Catalog, Tree, column_defs, read_catalog, walk};
use super::{has_anomaly, header, hex, i32_at, logs, page::SMALL_MAX, u32_at};
use crate::Result;
use crate::evtx::Finding;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub const SCHEMA: &str = "difiro.srum-ids/1";
pub const MAP_TABLE: &str = "SruDbIdMapTable";
/// Map entries listed in the report; all are used for resolution.
pub const ENTRIES_SHOWN: usize = 10_000;
/// Map entries kept at all; beyond that the map counts as read in part.
pub const ENTRIES_MAX: usize = 1_000_000;
/// Distinct unmapped indexes listed per column.
pub const LIST_MAX: usize = 100;
/// Example rows per provider table.
pub const SAMPLES: usize = 5;
/// Raw bytes shown for a value that was not decoded.
pub const HEX_MAX: usize = 256;

/// One SruDbIdMapTable row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Entry {
    pub index: Option<i32>,
    pub id_type: Option<u8>,
    /// "text" (IdType 0-2), "sid" (IdType 3), "unknown_type" or "no_type".
    pub kind: &'static str,
    /// "ok", "duplicate", "index_missing", "text_invalid", "sid_invalid",
    /// "type_unknown", "blob_null", "blob_absent", "blob_separated" (long
    /// value tree, planned) or a reason from the record reader
    /// ("compressed_bad", "multi_value"...).
    pub state: &'static str,
    pub text: Option<String>,
    pub sid: Option<String>,
    pub well_known: Option<&'static str>,
    pub blob_len: Option<usize>,
    pub blob_sha256: Option<String>,
    /// First bytes of a blob that was not decoded (the LID for
    /// "blob_separated").
    pub blob_hex: Option<String>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct IdMap {
    /// Name as stored in the catalog.
    pub table: Option<String>,
    /// "read", "partial", "missing" (whole catalog read), "unknown"
    /// (catalog read in part) or "unreadable" (columns not as documented).
    pub state: &'static str,
    pub tree: Option<Tree>,
    pub entries_total: u64,
    pub entries: Vec<Entry>,
    pub entries_cut: u64,
    /// Indexes present more than once.
    pub duplicates: u64,
    /// Entries whose blob was not decoded.
    pub undecoded: u64,
    pub by_type: BTreeMap<String, u64>,
}

/// How the indexes of one column resolved.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Counts {
    pub known: u64,
    /// Not in a fully read map (or no map in a whole catalog): the raw
    /// number stays.
    pub unmapped: u64,
    /// Not found in a map read only in part.
    pub unresolved: u64,
    /// The entry holds the other kind (a SID for an application).
    pub wrong_type: u64,
    pub ambiguous: u64,
    /// The entry exists but its blob was not decoded.
    pub undecoded: u64,
    pub null: u64,
    pub unreadable: u64,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Sample {
    pub auto_inc_id: Option<i32>,
    pub app_index: Option<i32>,
    pub app_state: &'static str,
    pub app: Option<String>,
    pub user_index: Option<i32>,
    pub user_state: &'static str,
    pub user_sid: Option<String>,
    pub user_well_known: Option<&'static str>,
}

/// One provider table with AppId or UserId.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Usage {
    pub table: String,
    pub objid: u32,
    /// "rows", "empty", "rows_partial" or "unreadable".
    pub state: &'static str,
    pub tree: Tree,
    pub app_column: Option<u32>,
    pub user_column: Option<u32>,
    pub app: Counts,
    pub user: Counts,
    /// Distinct unmapped or unresolved indexes (first `LIST_MAX`).
    pub app_unmapped: Vec<i32>,
    pub app_unmapped_distinct: u64,
    pub user_unmapped: Vec<i32>,
    pub user_unmapped_distinct: u64,
    pub samples: Vec<Sample>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "partial" (something left undecoded or unresolved),
    /// "anomalies" or "rejected".
    pub state: &'static str,
    pub source: String,
    pub size: u64,
    pub sha256: String,
    pub sha256_after: String,
    pub unchanged: bool,
    pub page_size: u32,
    pub db_state: &'static str,
    pub header_state: &'static str,
    pub catalog_complete: bool,
    /// Account names for SIDs: "planned" (ProfileList), never from SAM.
    pub account_names: &'static str,
    pub map: IdMap,
    pub tables: Vec<Usage>,
    pub findings: Vec<Finding>,
}

/// Windows NT SID in its binary form, as text.
pub fn sid(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 {
        return None;
    }
    let n = b[1] as usize;
    if n > 15 || b.len() != 8 + 4 * n {
        return None;
    }
    let auth = b[2..8].iter().fold(0u64, |a, &x| a << 8 | x as u64);
    let mut s = if auth < 1 << 32 {
        format!("S-1-{auth}")
    } else {
        format!("S-1-0x{auth:012X}")
    };
    for i in 0..n {
        s.push_str(&format!("-{}", u32_at(b, 8 + 4 * i)));
    }
    Some(s)
}

/// Service accounts with fixed SIDs; other SIDs are not named.
pub fn well_known(sid: &str) -> Option<&'static str> {
    match sid {
        "S-1-5-18" => Some("LocalSystem"),
        "S-1-5-19" => Some("LocalService"),
        "S-1-5-20" => Some("NetworkService"),
        _ => None,
    }
}

/// UTF-16LE text without the closing NULs; none when not valid UTF-16.
fn utf16(b: &[u8]) -> Option<String> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut u: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    while u.last() == Some(&0) {
        u.pop();
    }
    String::from_utf16(&u).ok()
}

fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

fn short_hex(b: &[u8]) -> String {
    hex(&b[..b.len().min(HEX_MAX)])
}

struct MapCols {
    id_type: ColumnDef,
    index: ColumnDef,
    blob: ColumnDef,
}

pub(super) fn int(f: Field) -> Option<i32> {
    match f {
        Field::Value(v) if v.len() == 4 => Some(i32_at(&v, 0)),
        _ => None,
    }
}

fn entry(row: &[u8], c: &MapCols, large: bool) -> Entry {
    let mut e = Entry {
        index: int(record::field(row, &c.index, large)),
        id_type: match record::field(row, &c.id_type, large) {
            Field::Value(v) if v.len() == 1 => Some(v[0]),
            _ => None,
        },
        ..Entry::default()
    };
    e.kind = match e.id_type {
        Some(0..=2) => "text",
        Some(3) => "sid",
        Some(_) => "unknown_type",
        None => "no_type",
    };
    e.state = match record::field(row, &c.blob, large) {
        Field::Value(v) => {
            e.blob_len = Some(v.len());
            e.blob_sha256 = Some(sha(&v));
            let state = match e.kind {
                "text" => match utf16(&v) {
                    Some(t) => {
                        e.text = Some(t);
                        "ok"
                    }
                    None => "text_invalid",
                },
                "sid" => match sid(&v) {
                    Some(s) => {
                        e.well_known = well_known(&s);
                        e.sid = Some(s);
                        "ok"
                    }
                    None => "sid_invalid",
                },
                _ => "type_unknown",
            };
            if state != "ok" {
                e.blob_hex = Some(short_hex(&v));
            }
            state
        }
        Field::Separated(lid) => {
            e.blob_hex = Some(hex(&lid));
            "blob_separated"
        }
        Field::Unsupported(why, raw) => {
            e.blob_len = Some(raw.len());
            e.blob_sha256 = Some(sha(&raw));
            e.blob_hex = Some(short_hex(&raw));
            why
        }
        Field::Null => "blob_null",
        Field::Absent => "blob_absent",
        Field::Bad(why) => why,
    };
    if e.index.is_none() {
        e.state = "index_missing";
    }
    e
}

pub(super) fn find<'a>(cols: &'a [ColumnDef], name: &str) -> Option<&'a ColumnDef> {
    cols.iter()
        .find(|c| c.name == name)
        .or_else(|| cols.iter().find(|c| c.name.eq_ignore_ascii_case(name)))
}

pub(super) fn tree_state(t: &Tree) -> &'static str {
    match (t.rows > 0, t.complete) {
        (true, true) => "rows",
        (false, true) => "empty",
        (true, false) => "rows_partial",
        (false, false) => "unreadable",
    }
}

/// Reads the map; returns it with all entries (for resolution).
pub(super) fn read_map(
    c: &mut Catalog,
    large: bool,
    findings: &mut Vec<Finding>,
) -> Result<(IdMap, Vec<Entry>)> {
    let mut m = IdMap::default();
    let t = c
        .objects
        .iter()
        .filter(|o| o.kind == 1)
        .find(|o| o.name == MAP_TABLE)
        .or_else(|| {
            c.objects
                .iter()
                .find(|o| o.kind == 1 && o.name.eq_ignore_ascii_case(MAP_TABLE))
        })
        .cloned();
    let Some(t) = t else {
        if c.tree.complete {
            m.state = "missing";
            findings.push(Finding::info(
                "map_missing",
                format!("No {MAP_TABLE} table: indexes remain raw numbers"),
            ));
        } else {
            m.state = "unknown";
            findings.push(Finding::info(
                "map_unknown",
                format!("Unknown whether the {MAP_TABLE} table exists: the catalog was not read completely"),
            ));
        }
        return Ok((m, Vec::new()));
    };
    m.table = Some(t.name.clone());
    let defs = column_defs(&c.objects, t.id);
    let cols = match (
        find(&defs, "IdType"),
        find(&defs, "IdIndex"),
        find(&defs, "IdBlob"),
    ) {
        (Some(a), Some(b), Some(d))
            if a.coltyp == 2 && b.coltyp == 4 && [9, 11].contains(&d.coltyp) =>
        {
            MapCols {
                id_type: a.clone(),
                index: b.clone(),
                blob: d.clone(),
            }
        }
        _ => {
            m.state = "unreadable";
            findings.push(Finding::anomaly(
                "map_columns",
                format!(
                    "{MAP_TABLE}: columns IdType, IdIndex, IdBlob have no described types or are missing"
                ),
            ));
            return Ok((m, Vec::new()));
        }
    };
    let mut all = Vec::new();
    let mut over = 0u64;
    let what = format!("Table {}", t.name);
    let tree = walk(
        &mut c.db,
        &what,
        t.coltyp_or_fdp,
        t.id,
        findings,
        &mut |row: &[u8]| {
            if all.len() < ENTRIES_MAX {
                all.push(entry(row, &cols, large));
            } else {
                over += 1;
            }
        },
    )?;
    let mut seen: HashMap<i32, u32> = HashMap::new();
    for e in &all {
        if let Some(i) = e.index {
            *seen.entry(i).or_default() += 1;
        }
    }
    for e in &mut all {
        if e.index.is_some_and(|i| seen[&i] > 1) {
            e.state = "duplicate";
        }
        *m.by_type
            .entry(e.id_type.map_or("none".into(), |t| t.to_string()))
            .or_default() += 1;
        if e.state != "ok" && e.state != "duplicate" {
            m.undecoded += 1;
        }
    }
    m.duplicates = seen.values().filter(|n| **n > 1).count() as u64;
    if m.duplicates > 0 {
        findings.push(Finding::anomaly(
            "map_duplicate",
            format!(
                "{MAP_TABLE}: {} IdIndex numbers occur more than once; none of the entries was chosen",
                m.duplicates
            ),
        ));
    }
    if over > 0 {
        findings.push(Finding::info(
            "map_too_large",
            format!("{MAP_TABLE}: skipped {over} entries over {ENTRIES_MAX}"),
        ));
    }
    if m.undecoded > 0 {
        findings.push(Finding::info(
            "map_undecoded",
            format!(
                "{MAP_TABLE}: {} entries without a read value (e.g. value in the long value tree, planned)",
                m.undecoded
            ),
        ));
    }
    m.state = if tree.complete && over == 0 {
        "read"
    } else {
        "partial"
    };
    m.entries_total = all.len() as u64 + over;
    m.entries = all.iter().take(ENTRIES_SHOWN).cloned().collect();
    m.entries_cut = m.entries_total - m.entries.len() as u64;
    m.tree = Some(tree);
    Ok((m, all))
}

/// Index → positions of its entries.
pub(super) struct Resolver<'a> {
    entries: &'a [Entry],
    by_index: HashMap<i32, Vec<usize>>,
    complete: bool,
}

impl<'a> Resolver<'a> {
    /// Resolution through the map entries; a map read in full, or no map
    /// in a whole catalog, makes an absent index "unmapped".
    pub(super) fn new(entries: &'a [Entry], map_state: &str) -> Self {
        let mut by_index: HashMap<i32, Vec<usize>> = HashMap::new();
        for (n, e) in entries.iter().enumerate() {
            if let Some(i) = e.index {
                by_index.entry(i).or_default().push(n);
            }
        }
        Resolver {
            entries,
            by_index,
            complete: matches!(map_state, "read" | "missing"),
        }
    }

    /// Raw index, state and the single matching entry.
    pub(super) fn resolve(
        &self,
        f: Field,
        want: &str,
    ) -> (Option<i32>, &'static str, Option<&Entry>) {
        let i = match f {
            Field::Null | Field::Absent => return (None, "null", None),
            Field::Value(v) if v.len() == 4 => i32_at(&v, 0),
            _ => return (None, "unreadable", None),
        };
        match self.by_index.get(&i).map(Vec::as_slice) {
            Some([one]) => {
                let e = &self.entries[*one];
                let state = if matches!(e.kind, "text" | "sid") && e.kind != want {
                    "wrong_type"
                } else if e.state != "ok" {
                    "undecoded"
                } else {
                    "known"
                };
                (Some(i), state, (state == "known").then_some(e))
            }
            Some(_) => (Some(i), "ambiguous", None),
            None if self.complete => (Some(i), "unmapped", None),
            None => (Some(i), "unresolved", None),
        }
    }
}

pub(super) fn count(c: &mut Counts, state: &str) {
    let n = match state {
        "known" => &mut c.known,
        "unmapped" => &mut c.unmapped,
        "unresolved" => &mut c.unresolved,
        "wrong_type" => &mut c.wrong_type,
        "ambiguous" => &mut c.ambiguous,
        "undecoded" => &mut c.undecoded,
        "null" => &mut c.null,
        _ => &mut c.unreadable,
    };
    *n += 1;
}

fn index_column(
    defs: &[ColumnDef],
    name: &str,
    table: &str,
    findings: &mut Vec<Finding>,
) -> Option<ColumnDef> {
    let c = find(defs, name)?;
    if c.coltyp == 4 {
        return Some(c.clone());
    }
    findings.push(Finding::anomaly(
        "column_type",
        format!(
            "Table {table}: column {} has type {} instead of long; skipped",
            c.name, c.coltyp
        ),
    ));
    None
}

fn usage(
    c: &mut Catalog,
    res: &Resolver,
    large: bool,
    findings: &mut Vec<Finding>,
) -> Result<Vec<Usage>> {
    let mut out = Vec::new();
    let tables: Vec<_> = c
        .objects
        .iter()
        .filter(|o| o.kind == 1 && !o.name.starts_with("MSys"))
        .filter(|o| !o.name.eq_ignore_ascii_case(MAP_TABLE))
        .cloned()
        .collect();
    for t in tables {
        let defs = column_defs(&c.objects, t.id);
        if find(&defs, "AppId").is_none() && find(&defs, "UserId").is_none() {
            continue;
        }
        let app = index_column(&defs, "AppId", &t.name, findings);
        let user = index_column(&defs, "UserId", &t.name, findings);
        let auto = find(&defs, "AutoIncId").filter(|c| c.coltyp == 4).cloned();
        let mut u = Usage {
            table: t.name.clone(),
            objid: t.id,
            app_column: app.as_ref().map(|c| c.id),
            user_column: user.as_ref().map(|c| c.id),
            ..Usage::default()
        };
        let (mut app_ids, mut user_ids) = (BTreeSet::new(), BTreeSet::new());
        let what = format!("Table {}", t.name);
        let mut row = |b: &[u8]| {
            let mut s = Sample {
                auto_inc_id: auto.as_ref().and_then(|c| int(record::field(b, c, large))),
                ..Sample::default()
            };
            if let Some(c) = &app {
                let (i, st, e) = res.resolve(record::field(b, c, large), "text");
                count(&mut u.app, st);
                if matches!(st, "unmapped" | "unresolved") {
                    app_ids.extend(i);
                }
                (s.app_index, s.app_state, s.app) = (i, st, e.and_then(|e| e.text.clone()));
            }
            if let Some(c) = &user {
                let (i, st, e) = res.resolve(record::field(b, c, large), "sid");
                count(&mut u.user, st);
                if matches!(st, "unmapped" | "unresolved") {
                    user_ids.extend(i);
                }
                (s.user_index, s.user_state) = (i, st);
                if let Some(e) = e {
                    (s.user_sid, s.user_well_known) = (e.sid.clone(), e.well_known);
                }
            }
            if u.samples.len() < SAMPLES {
                u.samples.push(s);
            }
        };
        let tree = walk(&mut c.db, &what, t.coltyp_or_fdp, t.id, findings, &mut row)?;
        u.tree = tree;
        u.state = tree_state(&u.tree);
        (u.app_unmapped_distinct, u.user_unmapped_distinct) =
            (app_ids.len() as u64, user_ids.len() as u64);
        u.app_unmapped = app_ids.into_iter().take(LIST_MAX).collect();
        u.user_unmapped = user_ids.into_iter().take(LIST_MAX).collect();
        let bad = u.app.unreadable + u.user.unreadable;
        if bad > 0 {
            findings.push(Finding::anomaly(
                "index_unreadable",
                format!(
                    "Table {}: {bad} AppId/UserId values could not be read",
                    t.name
                ),
            ));
        }
        out.push(u);
    }
    out.sort_by(|a, b| a.table.cmp(&b.table).then(a.objid.cmp(&b.objid)));
    Ok(out)
}

fn partial(r: &Report) -> bool {
    r.map.state != "read"
        || r.map.undecoded > 0
        || r.tables
            .iter()
            .any(|t| t.app.undecoded + t.app.unresolved + t.user.undecoded + t.user.unresolved > 0)
}

/// SR-03/SR-04: the identifier map of a SRUM database copy and how the
/// AppId and UserId columns of its tables resolve through it.
pub fn inspect(path: &Path) -> Result<Report> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(logs::not_file());
    }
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
        db_state: h.state,
        header_state: h.state_read,
        catalog_complete: false,
        account_names: "planned",
        map: IdMap::default(),
        tables: Vec::new(),
        findings: Vec::new(),
    };
    if h.state_read != "rejected" {
        let mut c = read_catalog(path, &h, size, &mut findings)?;
        r.catalog_complete = c.tree.complete;
        let large = h.page_size as usize > SMALL_MAX;
        let (map, all) = read_map(&mut c, large, &mut findings)?;
        let res = Resolver::new(&all, map.state);
        r.tables = usage(&mut c, &res, large, &mut findings)?;
        r.map = map;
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
    } else if partial(&r) {
        "partial"
    } else {
        "ok"
    };
    r.findings = findings;
    Ok(r)
}

#[cfg(test)]
pub(crate) mod build {
    //! A synthetic SRUM database: the map and one provider table.
    use super::super::page::NODE_DELETED;
    use super::super::record::build::{Tag, pack7, record};
    use super::super::tables::build::{catalog_row, leaf};
    use super::super::tables::{CATALOG_OBJID, build::file};

    pub const NETWORK: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";

    pub fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Fictional SID S-1-5-21-1-2-3-RID.
    pub fn sid_bytes(sub: &[u32]) -> Vec<u8> {
        let mut b = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, 5];
        for s in sub {
            b.extend(s.to_le_bytes());
        }
        b
    }

    /// Map row: IdType, IdIndex and IdBlob with a TAGFLD header byte.
    pub fn map_row(id_type: u8, index: i32, header: u8, blob: &[u8]) -> Vec<u8> {
        record(
            &[
                (vec![id_type], false),
                (index.to_le_bytes().to_vec(), false),
            ],
            &[],
            &[Tag {
                fid: 256,
                flags: 0x4000,
                data: [&[header][..], blob].concat(),
            }],
        )
    }

    /// Provider row: AutoIncId, TimeStamp, AppId, UserId (None = NULL).
    pub fn usage_row(id: i32, app: Option<i32>, user: Option<i32>) -> Vec<u8> {
        let v = |x: Option<i32>| (x.unwrap_or(0).to_le_bytes().to_vec(), x.is_none());
        record(
            &[
                (id.to_le_bytes().to_vec(), false),
                (0x40e5_0000_0000_0000u64.to_le_bytes().to_vec(), false),
                v(app),
                v(user),
            ],
            &[],
            &[],
        )
    }

    pub fn standard_map() -> Vec<Vec<u8>> {
        vec![
            map_row(0, 1, 0x01, &wide("C:\\Lab\\a.exe\0")),
            map_row(1, 2, 0x03, &pack7(&wide("lab-uslugi"), true)),
            map_row(3, 3, 0x01, &sid_bytes(&[21, 1, 2, 3, 1001])),
            map_row(3, 4, 0x01, &sid_bytes(&[18])),
            map_row(2, 5, 0x05, &7u32.to_le_bytes()),
        ]
    }

    pub fn standard_usage() -> Vec<Vec<u8>> {
        vec![
            usage_row(1, Some(1), Some(3)),
            usage_row(2, Some(2), Some(4)),
            usage_row(3, Some(99), Some(77)),
            usage_row(4, Some(3), Some(1)),
            usage_row(5, Some(5), None),
            usage_row(6, Some(99), Some(3)),
        ]
    }

    /// Catalog with the map (objid 40, page 5) and the network table
    /// (objid 50, page 6); `map` = None leaves the map out.
    pub fn database(map: Option<Vec<Vec<u8>>>, rows: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut cat = vec![(catalog_row(2, 1, 2, 4, 0, b"MSysObjects"), 0)];
        if map.is_some() {
            cat.extend([
                (catalog_row(40, 1, 40, 5, 0, b"SruDbIdMapTable"), 0),
                (catalog_row(40, 2, 1, 2, 1, b"IdType"), 0),
                (catalog_row(40, 2, 2, 4, 4, b"IdIndex"), 0),
                (catalog_row(40, 2, 256, 11, 0, b"IdBlob"), 0),
            ]);
        }
        cat.extend([
            (catalog_row(50, 1, 50, 6, 0, NETWORK.as_bytes()), 0),
            (catalog_row(50, 2, 1, 4, 4, b"AutoIncId"), 0),
            (catalog_row(50, 2, 2, 8, 8, b"TimeStamp"), 0),
            (catalog_row(50, 2, 3, 4, 4, b"AppId"), 0),
            (catalog_row(50, 2, 4, 4, 4, b"UserId"), 0),
        ]);
        let mut pages = vec![Vec::new(); 7];
        pages[4] = leaf(4, CATALOG_OBJID, true, &cat);
        if let Some(m) = map {
            let rows: Vec<_> = m.into_iter().map(|r| (r, 0)).collect();
            pages[5] = leaf(5, 40, true, &rows);
        }
        let mut rows: Vec<_> = rows.into_iter().map(|r| (r, 0)).collect();
        rows.push((usage_row(7, Some(1), Some(3)), NODE_DELETED));
        pages[6] = leaf(6, 50, true, &rows);
        pages
    }

    pub fn bytes(map: Option<Vec<Vec<u8>>>, rows: Vec<Vec<u8>>) -> Vec<u8> {
        file(&database(map, rows))
    }
}

#[cfg(test)]
mod tests {
    use super::super::sample;
    use super::super::tables::CATALOG_OBJID;
    use super::super::tables::build::{catalog_row, file, leaf};
    use super::build::*;
    use super::*;

    fn run(tag: &str, b: &[u8]) -> Report {
        let d = sample::dir(tag);
        let p = sample::write(&d, "SRUDB.dat", b);
        inspect(&p).unwrap()
    }

    fn net(r: &Report) -> &Usage {
        r.tables.iter().find(|t| t.table == NETWORK).unwrap()
    }

    #[test]
    fn sids_are_read_strictly() {
        assert_eq!(
            sid(&sid_bytes(&[21, 1, 2, 3, 1001])).as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(sid(&sid_bytes(&[18])).as_deref(), Some("S-1-5-18"));
        assert_eq!(well_known("S-1-5-18"), Some("LocalSystem"));
        assert_eq!(well_known("S-1-5-21-1-2-3-500"), None);
        let mut big = sid_bytes(&[7]);
        big[2] = 1;
        assert_eq!(sid(&big).as_deref(), Some("S-1-0x010000000005-7"));
        let mut b = sid_bytes(&[21, 1]);
        b.pop();
        assert_eq!(sid(&b), None, "length does not match the count");
        assert_eq!(sid(&[2, 0, 0, 0, 0, 0, 0, 5]), None, "revision");
        assert_eq!(sid(&[]), None);
        assert_eq!(utf16(&[0x41, 0, 0, 0]).as_deref(), Some("A"));
        assert_eq!(utf16(&[0x41]), None);
        assert_eq!(utf16(&[0x00, 0xd8]), None, "lone surrogate");
    }

    #[test]
    fn indexes_resolve_and_unknown_ones_stay_raw() {
        let r = run("srum-ids", &bytes(Some(standard_map()), standard_usage()));
        assert_eq!(r.state, "partial", "{:?}", r.findings);
        assert!(r.unchanged && r.catalog_complete);
        assert_eq!(r.account_names, "planned");
        let m = &r.map;
        assert_eq!((m.state, m.entries_total, m.duplicates), ("read", 5, 0));
        let st: Vec<_> = m.entries.iter().map(|e| e.state).collect();
        assert_eq!(st, ["ok", "ok", "ok", "ok", "blob_separated"]);
        assert_eq!(m.entries[0].text.as_deref(), Some("C:\\Lab\\a.exe"));
        assert_eq!(m.entries[1].text.as_deref(), Some("lab-uslugi"));
        assert_eq!(m.entries[2].sid.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(m.entries[2].well_known, None);
        assert_eq!(m.entries[3].well_known, Some("LocalSystem"));
        assert_eq!(m.entries[4].blob_hex.as_deref(), Some("07000000"));
        assert_eq!(m.entries[0].blob_sha256.as_ref().map(String::len), Some(64));
        assert_eq!(m.by_type.get("3"), Some(&2));
        assert_eq!(m.undecoded, 1);

        let u = net(&r);
        assert_eq!((u.state, u.tree.rows, u.tree.deleted), ("rows", 6, 1));
        assert_eq!((u.app_column, u.user_column), (Some(3), Some(4)));
        assert_eq!(
            u.app,
            Counts {
                known: 2,
                unmapped: 2,
                wrong_type: 1,
                undecoded: 1,
                ..Counts::default()
            }
        );
        assert_eq!(
            u.user,
            Counts {
                known: 3,
                unmapped: 1,
                wrong_type: 1,
                null: 1,
                ..Counts::default()
            }
        );
        assert_eq!(
            (u.app_unmapped.clone(), u.app_unmapped_distinct),
            (vec![99], 1)
        );
        assert_eq!(u.user_unmapped, [77]);
        let s = &u.samples;
        assert_eq!(s.len(), SAMPLES);
        assert_eq!(s[0].auto_inc_id, Some(1));
        assert_eq!(s[0].app.as_deref(), Some("C:\\Lab\\a.exe"));
        assert_eq!(s[0].user_sid.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(s[1].user_well_known, Some("LocalSystem"));
        // SR-03: the unknown application index stays a raw number.
        assert_eq!(
            (s[2].app_index, s[2].app_state, &s[2].app),
            (Some(99), "unmapped", &None)
        );
        // SR-04: an unmapped user is nobody, not the operator.
        assert_eq!(
            (s[2].user_index, s[2].user_state, &s[2].user_sid),
            (Some(77), "unmapped", &None)
        );
        assert_eq!(
            (s[3].app_state, s[3].user_state),
            ("wrong_type", "wrong_type")
        );
        assert_eq!((s[4].app_state, s[4].user_state), ("undecoded", "null"));
    }

    #[test]
    fn whole_map_gives_ok() {
        let mut map = standard_map();
        map.pop();
        let rows = vec![
            usage_row(1, Some(1), Some(3)),
            usage_row(2, Some(2), Some(4)),
        ];
        let r = run("srum-ok", &bytes(Some(map), rows));
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(net(&r).app.known, 2);
    }

    #[test]
    fn duplicate_index_is_ambiguous() {
        let mut map = standard_map();
        map.push(map_row(3, 3, 0x01, &sid_bytes(&[21, 1, 2, 3, 1002])));
        let r = run("srum-dup", &bytes(Some(map), standard_usage()));
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.map.duplicates, 1);
        assert!(r.findings.iter().any(|f| f.code == "map_duplicate"));
        let u = net(&r);
        assert_eq!(u.user.ambiguous, 2);
        assert_eq!(u.samples[0].user_state, "ambiguous");
        assert_eq!(u.samples[0].user_sid, None, "no entry is picked");
        assert_eq!(u.app.ambiguous, 1);
    }

    #[test]
    fn missing_map_leaves_all_indexes_raw() {
        let r = run("srum-nomap", &bytes(None, standard_usage()));
        assert_eq!(r.map.state, "missing");
        assert_eq!(r.state, "partial");
        assert!(r.findings.iter().any(|f| f.code == "map_missing"));
        let u = net(&r);
        assert_eq!((u.app.unmapped, u.user.unmapped, u.user.null), (6, 5, 1));
        assert_eq!(u.app_unmapped, [1, 2, 3, 5, 99]);
        assert!(u.samples.iter().all(|s| s.user_sid.is_none()));
    }

    #[test]
    fn damaged_map_makes_lookups_unresolved() {
        let mut pages = database(Some(standard_map()), standard_usage());
        pages[5][300] ^= 1;
        let r = run("srum-badmap", &file(&pages));
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.map.state, "partial");
        let u = net(&r);
        assert_eq!((u.app.unresolved, u.app.unmapped, u.app.known), (6, 0, 0));
        assert_eq!(u.samples[2].user_state, "unresolved");

        // A damaged catalog: the map may exist, nobody knows.
        let mut pages = database(Some(standard_map()), standard_usage());
        pages[4][500] ^= 1;
        let r = run("srum-badcat", &file(&pages));
        assert_eq!((r.map.state, r.catalog_complete), ("unknown", false));
        assert!(r.tables.is_empty());
    }

    #[test]
    fn map_entries_that_cannot_be_decoded_are_named() {
        let map = vec![
            map_row(0, 1, 0x01, &[0x41]),
            map_row(3, 2, 0x01, &[1, 9, 0, 0]),
            map_row(9, 3, 0x01, b"xx"),
            map_row(0, 4, 0x03, &[3 << 3, 4, 0, 1, 2]),
            map_row(0, 5, 0x21, &[]),
        ];
        let r = run(
            "srum-undecoded",
            &bytes(Some(map), vec![usage_row(1, Some(3), None)]),
        );
        let st: Vec<_> = r.map.entries.iter().map(|e| e.state).collect();
        assert_eq!(
            st,
            [
                "text_invalid",
                "sid_invalid",
                "type_unknown",
                "compressed_bad",
                "blob_null"
            ]
        );
        assert_eq!(r.map.entries[2].kind, "unknown_type");
        assert_eq!(r.map.entries[0].blob_hex.as_deref(), Some("41"));
        assert_eq!(r.map.undecoded, 5);
        assert_eq!(net(&r).app.undecoded, 1);
        assert_eq!(r.state, "partial");
    }

    #[test]
    fn wrong_column_types_and_rejected_files() {
        let mut pages = database(Some(standard_map()), standard_usage());
        let cat = vec![
            (catalog_row(2, 1, 2, 4, 0, b"MSysObjects"), 0),
            (catalog_row(40, 1, 40, 5, 0, b"SruDbIdMapTable"), 0),
            (catalog_row(40, 2, 1, 4, 4, b"IdType"), 0),
            (catalog_row(40, 2, 2, 4, 4, b"IdIndex"), 0),
            (catalog_row(40, 2, 256, 11, 0, b"IdBlob"), 0),
            (catalog_row(50, 1, 50, 6, 0, NETWORK.as_bytes()), 0),
            (catalog_row(50, 2, 3, 10, 4, b"AppId"), 0),
        ];
        pages[4] = leaf(4, CATALOG_OBJID, true, &cat);
        let r = run("srum-types", &file(&pages));
        assert_eq!(r.map.state, "unreadable");
        assert!(r.findings.iter().any(|f| f.code == "map_columns"));
        assert!(r.findings.iter().any(|f| f.code == "column_type"));
        assert_eq!(net(&r).app_column, None);
        assert_eq!(r.state, "anomalies");

        let d = sample::dir("srum-rejected");
        let bad = sample::write(&d, "zero.dat", &[0u8; 9000]);
        let r = inspect(&bad).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.tables.is_empty() && r.map.state.is_empty());
        assert!(inspect(&d.0).is_err());
    }
}
