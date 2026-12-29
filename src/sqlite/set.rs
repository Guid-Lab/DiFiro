//! WEB-02. A database copy and the files that travel with it (`-wal`,
//! `-shm`, `-journal`), read as two views without touching any of them:
//! "base" is the main file alone, "committed" is the main file with every
//! committed WAL frame laid over it, as SQLite would see it after recovery.
//! Rows are compared between the views by rowid only. No value of any row
//! leaves this module: the report holds names, counts, rowids and hashes.
use super::wal::{self, Frame, WalHeader};
use super::{Header, MAGIC, Pager, READ_MAX, parse_header, schema, walk_table};
use crate::evtx::Finding;
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-db/1";
/// Rowids and frames listed one by one; the counts are always whole.
pub const LIST_MAX: usize = 1000;
/// First eight bytes of a rollback journal with a valid header.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// One file next to the database copy.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Companion {
    /// "wal", "shm" or "journal".
    pub kind: &'static str,
    pub name: String,
    pub present: bool,
    pub size: u64,
    pub sha256: Option<String>,
    pub sha256_after: Option<String>,
    /// How the reader used the file: "read" (WAL), "recorded_only" (shm,
    /// journal), "too_large" or "absent".
    pub used: &'static str,
}

/// WAL summary; frames are listed only when they are not committed.
#[derive(Serialize, Debug, Clone, Default)]
pub struct WalSummary {
    pub header: WalHeader,
    pub frames: u32,
    pub committed: u32,
    pub uncommitted: u32,
    pub invalid: u32,
    pub ignored: u32,
    pub db_pages: Option<u32>,
    pub tail_bytes: u64,
    /// Committed frames per page number, newest wins in the view.
    pub pages_overlaid: u32,
    pub not_committed: Vec<Frame>,
    pub not_committed_truncated: bool,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct TableView {
    pub name: String,
    pub rootpage: u32,
    /// "rowid" (counted) or "without_rowid" / "no_root" (not walked).
    pub layout: &'static str,
    pub rows: u64,
    pub rowid_min: Option<i64>,
    pub rowid_max: Option<i64>,
    pub pages: usize,
    pub errors: Vec<String>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct View {
    /// "base" or "committed".
    pub name: &'static str,
    pub pages: u32,
    pub header: Option<Header>,
    pub tables: Vec<TableView>,
    pub schema_errors: Vec<String>,
}

/// Rows of one table that differ between the base and committed views.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct TableDiff {
    pub table: String,
    pub only_committed: u64,
    pub only_base: u64,
    pub changed: u64,
    pub only_committed_rowids: Vec<i64>,
    pub only_base_rowids: Vec<i64>,
    pub changed_rowids: Vec<i64>,
    pub truncated: bool,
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
    /// The copy and every companion hashed the same after reading.
    pub unchanged: bool,
    pub header: Option<Header>,
    pub companions: Vec<Companion>,
    pub wal: Option<WalSummary>,
    pub views: Vec<View>,
    pub diff: Vec<TableDiff>,
    pub findings: Vec<Finding>,
}

fn sha256(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

/// SHA-256 and size of a file, streamed.
fn hash_path(p: &Path) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                h.update(&buf[..k]);
                n += k as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((format!("{:x}", h.finalize()), n))
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Reads a companion when it is a file no larger than `READ_MAX`.
fn companion(path: &Path, kind: &'static str, keep: bool) -> Result<(Companion, Vec<u8>)> {
    let p = sibling(path, &format!("-{kind}"));
    let mut c = Companion {
        kind,
        name: p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        used: "absent",
        ..Companion::default()
    };
    let Ok(m) = std::fs::metadata(&p) else {
        return Ok((c, Vec::new()));
    };
    if !m.is_file() {
        return Ok((c, Vec::new()));
    }
    c.present = true;
    c.size = m.len();
    if m.len() > READ_MAX {
        c.used = "too_large";
        let (h, _) = hash_path(&p)?;
        c.sha256 = Some(h);
        return Ok((c, Vec::new()));
    }
    let b = std::fs::read(&p)?;
    c.size = b.len() as u64;
    c.sha256 = Some(sha256(&b));
    c.used = if keep { "read" } else { "recorded_only" };
    let head = if kind == "journal" {
        b.get(..28).unwrap_or(&b).to_vec()
    } else {
        Vec::new()
    };
    Ok((c, if keep { b } else { head }))
}

fn view(
    name: &'static str,
    p: &Pager,
    findings: &mut Vec<Finding>,
) -> (View, BTreeMap<String, super::Walk>) {
    let mut v = View {
        name,
        pages: p.pages(),
        ..View::default()
    };
    let mut walks = BTreeMap::new();
    let Some(page1) = p.page(1) else {
        v.schema_errors.push("page 1 missing from the view".into());
        return (v, walks);
    };
    let h = match parse_header(page1) {
        Ok(h) => h,
        Err(e) => {
            v.schema_errors.push(format!("page 1 header: {e}"));
            return (v, walks);
        }
    };
    let enc = h.text_encoding;
    v.header = Some(h);
    let (entries, errs) = schema(p, enc);
    v.schema_errors = errs;
    for e in entries.into_iter().filter(|e| e.kind == "table") {
        let cols = e.sql.as_deref().and_then(super::columns);
        let mut t = TableView {
            name: e.name.clone(),
            rootpage: e.rootpage,
            layout: "rowid",
            ..TableView::default()
        };
        if cols.as_ref().is_some_and(|c| c.without_rowid) {
            t.layout = "without_rowid";
        } else if e.rootpage == 0 {
            t.layout = "no_root";
        } else {
            let w = walk_table(p, e.rootpage);
            t.rows = w.rows.len() as u64;
            t.rowid_min = w.rows.iter().map(|r| r.rowid).min();
            t.rowid_max = w.rows.iter().map(|r| r.rowid).max();
            t.pages = w.pages;
            t.errors = w.errors.clone();
            walks.insert(e.name.clone(), w);
        }
        v.tables.push(t);
    }
    let bad: usize = v.tables.iter().map(|t| t.errors.len()).sum::<usize>() + v.schema_errors.len();
    if bad > 0 {
        findings.push(Finding::anomaly(
            "btree_damage",
            format!(
                "View “{name}”: {bad} table or schema tree errors; row counts are a lower bound"
            ),
        ));
    }
    (v, walks)
}

fn diff(
    base: &BTreeMap<String, super::Walk>,
    wal: &BTreeMap<String, super::Walk>,
) -> Vec<TableDiff> {
    let names: BTreeSet<&String> = base.keys().chain(wal.keys()).collect();
    let empty = super::Walk::default();
    let mut out = Vec::new();
    for n in names {
        let a: BTreeMap<i64, &[u8]> = base
            .get(n)
            .unwrap_or(&empty)
            .rows
            .iter()
            .map(|r| (r.rowid, r.payload.as_slice()))
            .collect();
        let b: BTreeMap<i64, &[u8]> = wal
            .get(n)
            .unwrap_or(&empty)
            .rows
            .iter()
            .map(|r| (r.rowid, r.payload.as_slice()))
            .collect();
        let mut d = TableDiff {
            table: n.clone(),
            ..TableDiff::default()
        };
        let push = |list: &mut Vec<i64>, count: &mut u64, id: i64, cut: &mut bool| {
            *count += 1;
            if list.len() < LIST_MAX {
                list.push(id);
            } else {
                *cut = true;
            }
        };
        for (id, p) in &b {
            match a.get(id) {
                None => push(
                    &mut d.only_committed_rowids,
                    &mut d.only_committed,
                    *id,
                    &mut d.truncated,
                ),
                Some(q) if q != p => {
                    push(&mut d.changed_rowids, &mut d.changed, *id, &mut d.truncated)
                }
                _ => {}
            }
        }
        for id in a.keys().filter(|id| !b.contains_key(id)) {
            push(
                &mut d.only_base_rowids,
                &mut d.only_base,
                *id,
                &mut d.truncated,
            );
        }
        if d.only_committed + d.only_base + d.changed > 0 {
            out.push(d);
        }
    }
    out
}

pub fn inspect(path: &Path) -> Result<Report> {
    load(path).map(|l| l.report)
}

/// A read copy: the WEB-02 report together with the bytes it was made
/// from, so that later steps read rows from exactly the hashed bytes.
pub struct Loaded {
    pub report: Report,
    main: Vec<u8>,
    wal: Vec<u8>,
    committed_pages: Option<u32>,
}

impl Loaded {
    /// The newest view the report built: "committed" when the WAL gave
    /// one, otherwise "base". `None` for a rejected copy.
    pub fn pager(&self) -> Option<(&'static str, Pager<'_>)> {
        let h = self.report.header.as_ref()?;
        if let Some(pages) = self.committed_pages {
            let s = wal::scan(&self.wal).ok()?;
            let o = wal::overlay(&self.wal, &s);
            return Some(("committed", Pager::new(&self.main, h, pages, o)));
        }
        let base = self.report.views.iter().find(|v| v.name == "base")?;
        Some((
            "base",
            Pager::new(&self.main, h, base.pages, BTreeMap::new()),
        ))
    }
}

/// Reads a copy like [`inspect`] and keeps its bytes.
pub fn load(path: &Path) -> Result<Loaded> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Invalid(
            "WEB [not_file]: this is not a regular file".into(),
        ));
    }
    if meta.len() > READ_MAX {
        return Err(Error::Invalid(format!(
            "WEB [too_large]: the copy has {} B, read limit {READ_MAX} B",
            meta.len()
        )));
    }
    let main = std::fs::read(path)?;
    let mut r = Report {
        schema: SCHEMA,
        state: "ok",
        source: path.display().to_string(),
        size: main.len() as u64,
        sha256: sha256(&main),
        sha256_after: String::new(),
        unchanged: true,
        header: None,
        companions: Vec::new(),
        wal: None,
        views: Vec::new(),
        diff: Vec::new(),
        findings: Vec::new(),
    };
    let f = &mut r.findings;
    let (wal_c, wal_b) = companion(path, "wal", true)?;
    let (shm_c, _) = companion(path, "shm", false)?;
    let (jrn_c, jrn_head) = companion(path, "journal", false)?;
    let h = match parse_header(&main) {
        Ok(h) => h,
        Err(e) => {
            let sig = main.get(..16) == Some(&MAGIC[..]);
            f.push(Finding::anomaly(
                if sig { "header_invalid" } else { "not_sqlite" },
                format!("The copy is not an SQLite database that the reader supports: {e}"),
            ));
            r.state = "rejected";
            r.companions = vec![wal_c, shm_c, jrn_c];
            return Ok(Loaded {
                report: finish(path, r)?,
                main,
                wal: wal_b,
                committed_pages: None,
            });
        }
    };
    let mut committed_pages = None;
    let ps = h.page_size as usize;
    let file_pages = (main.len() / ps) as u32;
    if main.len() % ps != 0 {
        f.push(Finding::anomaly(
            "size_not_pages",
            format!(
                "Copy size {} B is not a multiple of the {ps} B page",
                main.len()
            ),
        ));
    }
    if h.page_count_valid && h.page_count > file_pages {
        f.push(Finding::anomaly(
            "truncated",
            format!(
                "The header states {} pages, the copy has {file_pages}",
                h.page_count
            ),
        ));
    } else if h.page_count_valid && h.page_count < file_pages {
        f.push(Finding::info(
            "trailing_pages",
            format!(
                "The copy has {file_pages} pages, the header {}; the excess is left out of the base view",
                h.page_count
            ),
        ));
    }
    let base_pages = if h.page_count_valid {
        h.page_count.min(file_pages)
    } else {
        file_pages
    };
    if h.journal_mode == "unknown" {
        f.push(Finding::anomaly(
            "journal_mode_unknown",
            format!(
                "Write and read version bytes {}/{} indicate neither WAL nor a rollback journal",
                h.write_version, h.read_version
            ),
        ));
    }
    // Companions.
    if shm_c.present {
        f.push(Finding::info(
            "shm_recorded",
            "The -shm file is recorded in the checksums, not used: the reader builds the WAL index from the frames itself".into(),
        ));
    }
    if jrn_c.present {
        if jrn_head.starts_with(&JOURNAL_MAGIC) {
            f.push(Finding::anomaly(
                "journal_hot",
                "The rollback journal has a valid header and was not applied: the base view may contain an interrupted transaction".into(),
            ));
        } else {
            f.push(Finding::info(
                "journal_inactive",
                "Rollback journal without a valid header (zeroed or empty), recorded only in the checksums".into(),
            ));
        }
    }
    let base = Pager::new(&main, &h, base_pages, BTreeMap::new());
    let (bv, bw) = view("base", &base, f);
    r.views.push(bv);
    match (wal_c.present, wal_c.used) {
        (false, _) if h.journal_mode == "wal" => f.push(Finding::info(
            "wal_absent",
            "Database in WAL mode without a -wal file: the committed view equals the base view"
                .into(),
        )),
        (true, "too_large") => f.push(Finding::anomaly(
            "wal_too_large",
            format!(
                "The -wal file has {} B, over the read limit; there is no committed view",
                wal_c.size
            ),
        )),
        (true, _) if wal_b.is_empty() => f.push(Finding::info(
            "wal_empty",
            "The -wal file is empty: the committed view equals the base view".into(),
        )),
        (true, _) => {
            if h.journal_mode != "wal" {
                f.push(Finding::anomaly(
                    "wal_with_rollback_db",
                    "A -wal file is present next to a database in rollback journal mode; frames are read anyway"
                        .into(),
                ));
            }
            match wal::scan(&wal_b) {
                Err(e) => f.push(Finding::anomaly(
                    "wal_header",
                    format!("The -wal file is unreadable: {e}"),
                )),
                Ok(s) => {
                    let o = wal::overlay(&wal_b, &s);
                    let mut sum = WalSummary {
                        header: s.header.clone(),
                        frames: s.frames.len() as u32,
                        committed: s.committed,
                        uncommitted: s.uncommitted,
                        invalid: s.invalid,
                        ignored: s.ignored,
                        db_pages: s.db_pages,
                        tail_bytes: s.tail_bytes,
                        pages_overlaid: o.len() as u32,
                        ..WalSummary::default()
                    };
                    for fr in s.frames.iter().filter(|x| x.state != "committed") {
                        if sum.not_committed.len() < LIST_MAX {
                            sum.not_committed.push(fr.clone());
                        } else {
                            sum.not_committed_truncated = true;
                        }
                    }
                    wal_findings(&s, h.page_size, f);
                    if s.header.page_size == h.page_size
                        && let Some(pages) = s.db_pages
                    {
                        let p = Pager::new(&main, &h, pages, o);
                        committed_pages = Some(pages);
                        let (cv, cw) = view("committed", &p, f);
                        r.views.push(cv);
                        r.diff = diff(&bw, &cw);
                    }
                    r.wal = Some(sum);
                }
            }
        }
        _ => {}
    }
    r.header = Some(h);
    r.companions = vec![wal_c, shm_c, jrn_c];
    Ok(Loaded {
        report: finish(path, r)?,
        main,
        wal: wal_b,
        committed_pages,
    })
}

/// Takes the bytes of a database that is in use and of its WAL, without the
/// table counts, the comparison of views and the second hash of [`load`].
pub fn from_bytes(source: &str, main: Vec<u8>, wal: Vec<u8>) -> Loaded {
    let mut l = Loaded {
        report: Report {
            schema: SCHEMA,
            state: "ok",
            source: source.into(),
            size: main.len() as u64,
            sha256: String::new(),
            sha256_after: String::new(),
            unchanged: true,
            header: None,
            companions: Vec::new(),
            wal: None,
            views: Vec::new(),
            diff: Vec::new(),
            findings: Vec::new(),
        },
        main,
        wal,
        committed_pages: None,
    };
    let Ok(h) = parse_header(&l.main) else {
        l.report.state = "rejected";
        return l;
    };
    let file_pages = (l.main.len() / h.page_size as usize) as u32;
    let mut pages = file_pages;
    if h.page_count_valid {
        pages = h.page_count.min(file_pages);
        if h.page_count > file_pages {
            l.report.state = "anomalies";
        }
    }
    l.report.views.push(View {
        name: "base",
        pages,
        ..View::default()
    });
    if let Ok(s) = wal::scan(&l.wal)
        && s.header.page_size == h.page_size
    {
        l.committed_pages = s.db_pages;
    }
    l.report.header = Some(h);
    l
}

fn wal_findings(s: &wal::Scan, db_page: u32, f: &mut Vec<Finding>) {
    if s.header.page_size != db_page {
        f.push(Finding::anomaly(
            "wal_page_size",
            format!(
                "WAL page {} B differs from the database page {db_page} B; there is no committed view",
                s.header.page_size
            ),
        ));
    }
    if !s.header.checksum_ok {
        f.push(Finding::anomaly(
            "wal_header_checksum",
            "WAL header checksum does not match: SQLite would skip all frames, and so does the reader"
                .into(),
        ));
    }
    if s.committed == 0 && s.header.checksum_ok {
        f.push(Finding::info(
            "wal_no_commit",
            "WAL without a committed transaction: no committed view was created".into(),
        ));
    }
    if s.uncommitted > 0 {
        f.push(Finding::info(
            "wal_uncommitted",
            format!(
                "{} frames after the last commit: not visible in any view",
                s.uncommitted
            ),
        ));
    }
    if let Some(bad) = s.frames.iter().find(|x| x.state == "invalid") {
        let later = s
            .frames
            .iter()
            .any(|x| x.index > bad.index && x.salts_match);
        let what = format!(
            "frame {} ({}), {} further frames skipped",
            bad.index,
            bad.reason.unwrap_or("?"),
            s.ignored
        );
        match bad.reason {
            Some("salt_mismatch") => f.push(Finding::info(
                "wal_stale_frames",
                format!("Remnants of an earlier WAL generation: {what}"),
            )),
            _ if later => f.push(Finding::anomaly(
                "wal_frame_invalid",
                format!("Damaged frame before the frames of the current generation: {what}"),
            )),
            _ => f.push(Finding::info(
                "wal_torn_tail",
                format!("Unfinished write at the end of the WAL: {what}"),
            )),
        }
    }
    if s.tail_bytes > 0 {
        f.push(Finding::info(
            "wal_tail_bytes",
            format!("{} B after the last full frame", s.tail_bytes),
        ));
    }
}

fn finish(path: &Path, mut r: Report) -> Result<Report> {
    let (after, size) = hash_path(path)?;
    r.unchanged = after == r.sha256 && size == r.size;
    r.sha256_after = after;
    for c in &mut r.companions {
        if c.present {
            let now = hash_path(&sibling(path, &format!("-{}", c.kind)))
                .ok()
                .map(|x| x.0);
            if now != c.sha256 {
                r.unchanged = false;
            }
            c.sha256_after = now;
        }
    }
    if !r.unchanged {
        r.findings.push(Finding::anomaly(
            "source_changed",
            "The database copy or a companion file changed during the read".into(),
        ));
    }
    if r.state != "rejected" && r.findings.iter().any(|x| x.kind == "anomaly") {
        r.state = "anomalies";
    }
    Ok(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::Value;
    use super::super::synth::{Db, Txn, Wal, changed_pages};
    use super::*;
    use crate::evtx::sample::{dir, write};

    fn visit(i: i64) -> (i64, Vec<Value>) {
        (
            i,
            vec![
                Value::Null,
                Value::Int(100 + i),
                Value::Int(13_380_000_000_000_000 + i),
            ],
        )
    }

    fn db() -> Db {
        let mut d = Db::new(1024);
        d.table(
            "visits",
            "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL)",
            (1..=40).map(visit).collect(),
        );
        d
    }

    fn codes(r: &Report) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    /// Base copy and WAL: one committed transaction (row 41 added, row 5
    /// changed) and one open transaction (row 42).
    pub(crate) fn case_visits() -> (Vec<u8>, Vec<u8>) {
        let d0 = db();
        let v1 = d0.bytes();
        let mut d1 = db();
        d1.rows("visits").push(visit(41));
        d1.rows("visits")[4].1[1] = Value::Int(7);
        d1.change_counter = 2;
        let v2 = d1.bytes();
        let mut d2 = db();
        d2.rows("visits").push(visit(41));
        d2.rows("visits").push(visit(42));
        d2.rows("visits")[4].1[1] = Value::Int(7);
        let v3 = d2.bytes();
        let mut w = Wal::new(1024, false);
        w.txn(Txn::commit(
            changed_pages(&v1, &v2, 1024),
            (v2.len() / 1024) as u32,
        ));
        w.txn(Txn::open(changed_pages(&v2, &v3, 1024)));
        (v1, w.bytes())
    }

    /// Base copy with 60 rows on interior pages and a big-endian WAL that
    /// adds row 61 with a 5000-byte overflow value.
    pub(crate) fn case_overflow() -> (Vec<u8>, Vec<u8>) {
        let mut d = Db::new(512);
        let row = |i: i64, n: usize| (i, vec![Value::Null, Value::Text("u".repeat(n))]);
        d.table(
            "urls",
            "CREATE TABLE urls(id INTEGER PRIMARY KEY,url LONGVARCHAR)",
            (1..=60).map(|i| row(i, 20)).collect(),
        );
        let v1 = d.bytes();
        d.rows("urls").push(row(61, 5000));
        let v2 = d.bytes();
        let mut w = Wal::new(512, true);
        w.txn(Txn::commit(
            changed_pages(&v1, &v2, 512),
            (v2.len() / 512) as u32,
        ));
        (v1, w.bytes())
    }

    #[test]
    fn row_only_in_committed_wal_shows_only_in_committed_view() {
        let (v1, wal) = case_visits();
        let t = dir("web02-a");
        let p = write(&t, "History", &v1);
        write(&t, "History-wal", &wal);
        write(&t, "History-shm", &[0; 64]);
        let r = inspect(&p).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.views.len(), 2);
        assert_eq!(r.views[0].tables[0].rows, 40);
        assert_eq!(r.views[1].tables[0].rows, 41);
        assert_eq!(r.views[1].tables[0].rowid_max, Some(41));
        assert_eq!(
            r.diff,
            vec![TableDiff {
                table: "visits".into(),
                only_committed: 1,
                changed: 1,
                only_committed_rowids: vec![41],
                changed_rowids: vec![5],
                ..TableDiff::default()
            }]
        );
        let c = codes(&r);
        assert!(
            c.contains(&"wal_uncommitted") && c.contains(&"shm_recorded"),
            "{c:?}"
        );
        assert!(r.unchanged);
        assert_eq!(r.companions[0].used, "read");
        assert_eq!(r.companions[1].used, "recorded_only");
        let json = serde_json::to_string(&r).unwrap();
        assert!(
            !json.contains("13380000000000041"),
            "row values never reach the report"
        );
    }

    /// Base copy and WAL of three commits with a damaged frame in the
    /// second: only the first commit (row 41) is valid.
    pub(crate) fn case_broken() -> (Vec<u8>, Vec<u8>) {
        let v1 = db().bytes();
        let mut d = db();
        d.rows("visits").push(visit(41));
        let v2 = d.bytes();
        d.rows("visits").push(visit(42));
        let v3 = d.bytes();
        let mut w = Wal::new(1024, false);
        w.txn(Txn::commit(
            changed_pages(&v1, &v2, 1024),
            (v2.len() / 1024) as u32,
        ));
        w.txn(Txn::commit(
            changed_pages(&v2, &v3, 1024),
            (v3.len() / 1024) as u32,
        ));
        w.txn(Txn::commit(
            changed_pages(&v1, &v2, 1024),
            (v2.len() / 1024) as u32,
        ));
        let mut b = w.bytes();
        let first2 = changed_pages(&v1, &v2, 1024).len();
        let at = wal::HEADER + first2 * (wal::FRAME_HEADER + 1024) + wal::FRAME_HEADER + 5;
        b[at] ^= 0x55;
        (v1, b)
    }

    /// Base copy, WAL with only stale frames and a hot rollback journal.
    pub(crate) fn case_stale() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let v1 = db().bytes();
        let mut w = Wal::new(1024, false);
        w.stale(vec![(1, v1[..1024].to_vec())]);
        let mut j = JOURNAL_MAGIC.to_vec();
        j.resize(512, 0);
        (v1, w.bytes(), j)
    }

    /// Rollback-mode base copy next to a WAL of another page size.
    pub(crate) fn case_rollback() -> (Vec<u8>, Vec<u8>) {
        let mut d = db();
        d.wal_mode = false;
        let v1 = d.bytes();
        let mut w = Wal::new(512, false);
        w.txn(Txn::commit(vec![(1, vec![0; 512])], 1));
        (v1, w.bytes())
    }

    #[test]
    fn broken_checksum_drops_transaction_and_later_frames() {
        let (v1, b) = case_broken();
        let t = dir("web02-b");
        let p = write(&t, "places.sqlite", &v1);
        write(&t, "places.sqlite-wal", &b);
        let r = inspect(&p).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(codes(&r).contains(&"wal_frame_invalid"), "{:?}", r.findings);
        assert_eq!(r.views[1].tables[0].rows, 41);
        assert_eq!(r.diff[0].only_committed_rowids, vec![41]);
    }

    #[test]
    fn stale_frames_missing_wal_and_hot_journal() {
        let (v1, wal, j) = case_stale();
        let t = dir("web02-c");
        let p = write(&t, "Cookies", &v1);
        let r = inspect(&p).unwrap();
        assert_eq!(r.views.len(), 1);
        assert_eq!(codes(&r), vec!["wal_absent"]);
        assert_eq!(r.state, "ok");
        write(&t, "Cookies-wal", &wal);
        write(&t, "Cookies-journal", &j);
        let r = inspect(&p).unwrap();
        let c = codes(&r);
        assert!(
            c.contains(&"wal_stale_frames")
                && c.contains(&"journal_hot")
                && c.contains(&"wal_no_commit"),
            "{c:?}"
        );
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.views.len(), 1);
    }

    #[test]
    fn rollback_db_with_wal_and_wrong_page_size() {
        let (v1, wal) = case_rollback();
        let t = dir("web02-d");
        let p = write(&t, "Login Data", &v1);
        write(&t, "Login Data-wal", &wal);
        let r = inspect(&p).unwrap();
        let c = codes(&r);
        assert!(
            c.contains(&"wal_with_rollback_db") && c.contains(&"wal_page_size"),
            "{c:?}"
        );
        assert_eq!(r.views.len(), 1);
    }

    #[test]
    fn overflow_rows_and_interior_pages_through_wal() {
        let (v1, wal) = case_overflow();
        let t = dir("web02-e");
        let p = write(&t, "History", &v1);
        write(&t, "History-wal", &wal);
        let r = inspect(&p).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.views[1].tables[0].rows, 61);
        assert!(r.views[1].tables[0].errors.is_empty());
        assert_eq!(r.diff[0].only_committed_rowids, vec![61]);
    }

    #[test]
    fn rejects_non_sqlite_and_damaged_tree() {
        let t = dir("web02-f");
        let p = write(&t, "junk", &[7u8; 4096]);
        let r = inspect(&p).unwrap();
        assert_eq!((r.state, codes(&r)), ("rejected", vec!["not_sqlite"]));
        assert!(inspect(&t.0).is_err());
        let mut v = db().bytes();
        let root = 1024;
        v[root] = 0x42;
        let p = write(&t, "bad", &v);
        let r = inspect(&p).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(codes(&r).contains(&"btree_damage"));
    }

    /// Writes reference pairs (base copy and WAL) to `DIFIRO_WEB_KORPUS`
    /// for an independent SQLite reader: `visits/History` must show 41
    /// committed rows, `overflow/History` 61.
    #[test]
    #[ignore = "only for preparing trial media and reference checks"]
    fn write_reference_corpus() {
        let at = std::path::PathBuf::from(std::env::var("DIFIRO_WEB_KORPUS").unwrap());
        assert!(!at.exists(), "the corpus folder must be new");
        for (name, (db, wal)) in [("visits", case_visits()), ("overflow", case_overflow())] {
            let d = at.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("History"), db).unwrap();
            std::fs::write(d.join("History-wal"), wal).unwrap();
        }
    }
}
