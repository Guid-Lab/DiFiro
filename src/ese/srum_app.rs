//! SR-07: Application Resource Usage of a SRUM database copy.
//!
//! The table {D10CA2FE-6FCF-4F6D-848E-B2E99266FA89} (appsruprov.dll) holds
//! per application, user and hour the processor cycles, context switches,
//! bytes and operations of reads and writes and flushes, each twice: once
//! for the foreground and once for the background. DiFiro keeps the two
//! apart in every row and in every summary; there is no total of both.
//! Columns are found by name, never by position, so a table whose column
//! identifiers differ from the description still gives the foreground
//! numbers to the foreground. A missing background column stays
//! "no_column" on the background side only; nothing is filled from the
//! other side, and nothing missing is turned into 0.
//!
//! FaceTime is kept as stored. The description gives no unit for it, nor
//! for the cycle times (named after processor cycles); the report says so.
//!
//! Format source: Joachim Metz, "System Resource Usage Monitor (SRUM)
//! database", github.com/libyal/esedb-kb, documentation/System Resource
//! Usage Monitor (SRUM).asciidoc, commit 7308a33 (GNU FDL 1.3), read
//! 2026-12-18 as a description: columns 1-19 of {D10CA2FE-…FA89}, the
//! cycle times, FaceTime and byte counts 64-bit signed, the context
//! switches, operation and flush counts 32-bit signed. No code was copied.
use super::record::ColumnDef;
use super::srum::{self, Counts};
use super::srum_net::{
    self as net, Cols, Counter, Direction, Keep, LONG, LONGLONG, Table, Time, counter_of, field,
    ids, locate, time, unsigned,
};
use super::tables::{Catalog, column_defs, read_catalog, walk};
use super::{has_anomaly, header, logs, page::SMALL_MAX};
use crate::Result;
use crate::evtx::Finding;
use serde::Serialize;
use std::path::Path;

pub const SCHEMA: &str = "difiro.srum-app/1";
pub const APP_TABLE: &str = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
pub const SAMPLES: usize = net::SAMPLES;
pub const ROWS_MAX: usize = net::ROWS_MAX;
pub const TIME_REFERENCE: &str = "TimeStamp: OLE date read as UTC";
/// Units as far as the format description gives them.
pub const UNITS: &[(&str, &str)] = &[
    (
        "cycle_time",
        "CPU cycles according to the column name; the format description gives no unit",
    ),
    (
        "face_time",
        "the format description gives no unit; raw value",
    ),
    ("context_switches", "number of context switches"),
    ("bytes_read", "bytes"),
    ("bytes_written", "bytes"),
    ("read_operations", "number of operations"),
    ("write_operations", "number of operations"),
    ("flushes", "number of buffer flushes"),
];

/// The metrics stored once per side: foreground column, background
/// column, JSON key, 64-bit.
const METRICS: [(&str, &str, &str, bool); 7] = [
    (
        "ForegroundCycleTime",
        "BackgroundCycleTime",
        "cycle_time",
        true,
    ),
    (
        "ForegroundContextSwitches",
        "BackgroundContextSwitches",
        "context_switches",
        false,
    ),
    (
        "ForegroundBytesRead",
        "BackgroundBytesRead",
        "bytes_read",
        true,
    ),
    (
        "ForegroundBytesWritten",
        "BackgroundBytesWritten",
        "bytes_written",
        true,
    ),
    (
        "ForegroundNumReadOperations",
        "BackgroundNumReadOperations",
        "read_operations",
        false,
    ),
    (
        "ForegroundNumWriteOperations",
        "BackgroundNumWriteOperations",
        "write_operations",
        false,
    ),
    (
        "ForegroundNumberOfFlushes",
        "BackgroundNumberOfFlushes",
        "flushes",
        false,
    ),
];

/// One number of one row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Value {
    /// "value", "zero", "null", "absent", "negative", "unreadable" or
    /// "no_column".
    pub state: &'static str,
    pub value: Option<u64>,
    /// The stored number when it is negative.
    pub signed: Option<i64>,
    pub raw_hex: Option<String>,
}

impl From<&Counter> for Value {
    fn from(c: &Counter) -> Self {
        Value {
            state: c.state,
            value: c.bytes,
            signed: c.signed,
            raw_hex: c.raw_hex.clone(),
        }
    }
}

/// The seven metrics of one side (foreground or background) of one row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Side {
    pub cycle_time: Value,
    pub context_switches: Value,
    pub bytes_read: Value,
    pub bytes_written: Value,
    pub read_operations: Value,
    pub write_operations: Value,
    pub flushes: Value,
}

impl Side {
    fn slot(&mut self, key: &str) -> &mut Value {
        match key {
            "cycle_time" => &mut self.cycle_time,
            "context_switches" => &mut self.context_switches,
            "bytes_read" => &mut self.bytes_read,
            "bytes_written" => &mut self.bytes_written,
            "read_operations" => &mut self.read_operations,
            "write_operations" => &mut self.write_operations,
            _ => &mut self.flushes,
        }
    }

    fn values(&self) -> [&Value; 7] {
        [
            &self.cycle_time,
            &self.context_switches,
            &self.bytes_read,
            &self.bytes_written,
            &self.read_operations,
            &self.write_operations,
            &self.flushes,
        ]
    }

    /// At least one metric of this side is above zero.
    fn active(&self) -> bool {
        self.values().iter().any(|v| v.state == "value")
    }
}

/// Summaries of the seven metrics of one side.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct SideSummary {
    pub cycle_time: Direction,
    pub context_switches: Direction,
    pub bytes_read: Direction,
    pub bytes_written: Direction,
    pub read_operations: Direction,
    pub write_operations: Direction,
    pub flushes: Direction,
}

impl SideSummary {
    fn slot(&mut self, key: &str) -> &mut Direction {
        match key {
            "cycle_time" => &mut self.cycle_time,
            "context_switches" => &mut self.context_switches,
            "bytes_read" => &mut self.bytes_read,
            "bytes_written" => &mut self.bytes_written,
            "read_operations" => &mut self.read_operations,
            "write_operations" => &mut self.write_operations,
            _ => &mut self.flushes,
        }
    }

    fn all(&self) -> [&Direction; 7] {
        [
            &self.cycle_time,
            &self.context_switches,
            &self.bytes_read,
            &self.bytes_written,
            &self.read_operations,
            &self.write_operations,
            &self.flushes,
        ]
    }

    fn sum(&self, f: impl Fn(&Direction) -> u64) -> u64 {
        self.all().iter().map(|d| f(d)).sum()
    }
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct AppRow {
    #[serde(flatten)]
    pub ids: srum::Sample,
    pub timestamp: Time,
    pub foreground: Side,
    pub background: Side,
    pub face_time: Value,
    /// "foreground_only", "background_only", "both" or "neither": which
    /// side has a metric above zero.
    pub activity: &'static str,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct AppSummary {
    pub foreground: SideSummary,
    pub background: SideSummary,
    pub face_time: Direction,
    pub rows_foreground_only: u64,
    pub rows_background_only: u64,
    pub rows_both: u64,
    pub rows_neither: u64,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "partial", "anomalies" or "rejected".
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
    /// State of SruDbIdMapTable, as in srum-ids.
    pub map_state: &'static str,
    pub time_reference: &'static str,
    pub units: Vec<(&'static str, &'static str)>,
    pub resources: Table<AppRow, AppSummary>,
    pub findings: Vec<Finding>,
}

/// Columns of one side, in METRICS order.
type SideCols = Vec<(Option<ColumnDef>, &'static str, usize)>;

fn side_cols(cols: &mut Cols, foreground: bool, findings: &mut Vec<Finding>) -> SideCols {
    METRICS
        .iter()
        .map(|&(fg, bg, key, wide)| {
            let name = if foreground { fg } else { bg };
            let (types, width) = if wide { (LONGLONG, 8) } else { (LONG, 4) };
            (cols.get(name, types, findings), key, width)
        })
        .collect()
}

fn read_side(b: &[u8], cols: &SideCols, large: bool, sum: &mut SideSummary) -> Side {
    let mut s = Side::default();
    for (c, key, width) in cols {
        let n = counter_of(field(b, c, large), unsigned(c), *width);
        sum.slot(key).add(&n);
        *s.slot(key) = Value::from(&n);
    }
    s
}

pub(super) fn read_resources(
    c: &mut Catalog,
    res: &srum::Resolver,
    large: bool,
    keep: Keep,
    findings: &mut Vec<Finding>,
) -> Result<Table<AppRow, AppSummary>> {
    let (mut t, o) = locate(c, APP_TABLE, findings);
    let Some(o) = o else {
        return Ok(t);
    };
    let mut cols = Cols {
        defs: column_defs(&c.objects, o.id),
        table: &o.name,
        list: Vec::new(),
    };
    let base = cols.base(findings);
    let fg = side_cols(&mut cols, true, findings);
    let bg = side_cols(&mut cols, false, findings);
    let face = cols.get("FaceTime", LONGLONG, findings);
    t.columns = cols.list;
    for (side, list) in [
        (&mut t.summary.foreground, &fg),
        (&mut t.summary.background, &bg),
    ] {
        for (c, key, _) in list {
            side.slot(key).of(c);
        }
    }
    t.summary.face_time.of(&face);
    let what = format!("Table {}", o.name);
    let tree = walk(
        &mut c.db,
        &what,
        o.coltyp_or_fdp,
        o.id,
        findings,
        &mut |b: &[u8]| {
            let foreground = read_side(b, &fg, large, &mut t.summary.foreground);
            let background = read_side(b, &bg, large, &mut t.summary.background);
            let ft = counter_of(field(b, &face, large), unsigned(&face), 8);
            t.summary.face_time.add(&ft);
            let activity = match (foreground.active(), background.active()) {
                (true, true) => "both",
                (true, false) => "foreground_only",
                (false, true) => "background_only",
                (false, false) => "neither",
            };
            let s = &mut t.summary;
            *match activity {
                "both" => &mut s.rows_both,
                "foreground_only" => &mut s.rows_foreground_only,
                "background_only" => &mut s.rows_background_only,
                _ => &mut s.rows_neither,
            } += 1;
            let row = AppRow {
                ids: ids(b, &base, res, large, &mut t),
                timestamp: time(field(b, &base.stamp, large), true),
                foreground,
                background,
                face_time: Value::from(&ft),
                activity,
            };
            *t.timestamps.entry(row.timestamp.state).or_default() += 1;
            t.rows_total += 1;
            keep.add(&mut t.rows, row);
        },
    )?;
    net::close(&mut t, tree, keep, findings);
    let (f, g, ft) = (
        &t.summary.foreground,
        &t.summary.background,
        &t.summary.face_time,
    );
    let neg = (f.sum(|d| d.negative), g.sum(|d| d.negative), ft.negative);
    if neg.0 + neg.1 + neg.2 > 0 {
        findings.push(Finding::anomaly(
            "counter_negative",
            format!(
                "Table {}: negative counters (foreground {}, background {}, FaceTime {})",
                o.name, neg.0, neg.1, neg.2
            ),
        ));
    }
    let bad = (
        f.sum(|d| d.unreadable),
        g.sum(|d| d.unreadable),
        ft.unreadable,
    );
    if bad.0 + bad.1 + bad.2 > 0 {
        findings.push(Finding::anomaly(
            "counter_unreadable",
            format!(
                "Table {}: counters could not be read (foreground {}, background {}, FaceTime {})",
                o.name, bad.0, bad.1, bad.2
            ),
        ));
    }
    let null = f.sum(|d| d.null) + g.sum(|d| d.null) + ft.null;
    let absent = f.sum(|d| d.absent) + g.sum(|d| d.absent) + ft.absent;
    if null + absent > 0 {
        findings.push(Finding::info(
            "counter_missing_value",
            format!(
                "Table {}: {null} NULL counters and {absent} fields before which the record ends; not counted as zeros",
                o.name
            ),
        ));
    }
    let missing: Vec<_> = t
        .columns
        .iter()
        .filter(|c| c.state != "ok")
        .map(|c| c.name)
        .collect();
    let one_side = |p: &str| missing.iter().any(|n| n.starts_with(p));
    if one_side("Foreground") != one_side("Background") {
        findings.push(Finding::info(
            "side_incomplete",
            format!(
                "Table {}: columns of one side only are missing ({}); the other side was read without filling in",
                o.name,
                missing.join(", ")
            ),
        ));
    }
    Ok(t)
}

fn partial(r: &Report) -> bool {
    let t = &r.resources;
    let (app, user): (&Counts, &Counts) = (&t.app, &t.user);
    r.map_state != "read"
        || !matches!(t.state, "rows" | "empty")
        || t.columns.iter().any(|c| c.state == "missing")
        || app.undecoded + app.unresolved + user.undecoded + user.unresolved > 0
}

/// SR-07: application resource use of a SRUM database copy, foreground
/// and background apart. `all` lists up to `ROWS_MAX` rows instead of
/// `SAMPLES`.
pub fn inspect(path: &Path, all: bool) -> Result<Report> {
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
        map_state: "",
        time_reference: TIME_REFERENCE,
        units: UNITS.to_vec(),
        resources: Table::default(),
        findings: Vec::new(),
    };
    if h.state_read != "rejected" {
        let mut c = read_catalog(path, &h, size, &mut findings)?;
        r.catalog_complete = c.tree.complete;
        let large = h.page_size as usize > SMALL_MAX;
        let (map, entries) = srum::read_map(&mut c, large, &mut findings)?;
        r.map_state = map.state;
        let res = srum::Resolver::new(&entries, map.state);
        let keep = Keep::of(all);
        r.resources = read_resources(&mut c, &res, large, keep, &mut findings)?;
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
    //! A synthetic SRUM database with the map and the resource table.
    use super::super::page::NODE_DELETED;
    use super::super::record::build::record;
    use super::super::srum::build::standard_map;
    use super::super::srum_net::build::{Col, Fixed, STAMP, date, l, ll, null};
    use super::super::tables::CATALOG_OBJID;
    use super::super::tables::build::{catalog_row, file, leaf};
    use super::APP_TABLE;

    /// The 19 columns as described: id, coltyp, size, name.
    pub const APP_COLS: &[Col] = &[
        (1, 4, 4, b"AutoIncId"),
        (2, 8, 8, b"TimeStamp"),
        (3, 4, 4, b"AppId"),
        (4, 4, 4, b"UserId"),
        (5, 15, 8, b"ForegroundCycleTime"),
        (6, 15, 8, b"BackgroundCycleTime"),
        (7, 15, 8, b"FaceTime"),
        (8, 4, 4, b"ForegroundContextSwitches"),
        (9, 4, 4, b"BackgroundContextSwitches"),
        (10, 15, 8, b"ForegroundBytesRead"),
        (11, 15, 8, b"ForegroundBytesWritten"),
        (12, 4, 4, b"ForegroundNumReadOperations"),
        (13, 4, 4, b"ForegroundNumWriteOperations"),
        (14, 4, 4, b"ForegroundNumberOfFlushes"),
        (15, 15, 8, b"BackgroundBytesRead"),
        (16, 15, 8, b"BackgroundBytesWritten"),
        (17, 4, 4, b"BackgroundNumReadOperations"),
        (18, 4, 4, b"BackgroundNumWriteOperations"),
        (19, 4, 4, b"BackgroundNumberOfFlushes"),
    ];

    /// The metrics of one side: cycles, switches, read, written, read ops,
    /// write ops, flushes.
    pub type Metrics = [Fixed; 7];

    pub fn side(base: i64) -> Metrics {
        [
            ll(base),
            l(base as i32 + 1),
            ll(base + 2),
            ll(base + 3),
            l(base as i32 + 4),
            l(base as i32 + 5),
            l(base as i32 + 6),
        ]
    }

    pub fn zeros() -> Metrics {
        [ll(0), l(0), ll(0), ll(0), l(0), l(0), l(0)]
    }

    /// A row in the layout of APP_COLS, of application 1 and user 3;
    /// `cut` drops the last fixed columns.
    pub fn app_row(id: i32, fg: Metrics, bg: Metrics, face: Fixed, cut: usize) -> Vec<u8> {
        let [fc, fs, fr, fw, fro, fwo, ff] = fg;
        let [bc, bs, br, bw, bro, bwo, bf] = bg;
        let mut f = vec![
            l(id),
            date(STAMP),
            l(1),
            l(3),
            fc,
            bc,
            face,
            fs,
            bs,
            fr,
            fw,
            fro,
            fwo,
            ff,
            br,
            bw,
            bro,
            bwo,
            bf,
        ];
        f.truncate(f.len() - cut);
        record(&f, &[], &[])
    }

    pub fn standard_rows() -> Vec<Vec<u8>> {
        vec![
            // Both sides active, background numbers different from
            // foreground ones.
            app_row(1, side(1000), side(50), ll(7_000_000), 0),
            // Foreground only; background zero, not missing.
            app_row(2, side(5_000_000_000), zeros(), ll(0), 0),
            // Background only, foreground cycles NULL.
            app_row(
                3,
                [null(8), l(0), ll(0), ll(0), l(0), l(0), l(0)],
                side(20),
                ll(0),
                0,
            ),
            // Nothing; the record ends before the last five columns.
            app_row(4, zeros(), zeros(), ll(0), 5),
        ]
    }

    /// Catalog (page 4), the map without its separated entry (objid 40,
    /// page 5) and the resource table (objid 80, page 8) with one deleted
    /// row; None leaves the table out.
    pub fn database(app: Option<(&[Col], Vec<Vec<u8>>)>) -> Vec<Vec<u8>> {
        let mut cat = vec![
            (catalog_row(2, 1, 2, 4, 0, b"MSysObjects"), 0),
            (catalog_row(40, 1, 40, 5, 0, b"SruDbIdMapTable"), 0),
            (catalog_row(40, 2, 1, 2, 1, b"IdType"), 0),
            (catalog_row(40, 2, 2, 4, 4, b"IdIndex"), 0),
            (catalog_row(40, 2, 256, 11, 0, b"IdBlob"), 0),
        ];
        let mut pages = vec![Vec::new(); 9];
        let mut map = standard_map();
        map.pop();
        let map: Vec<_> = map.into_iter().map(|r| (r, 0)).collect();
        pages[5] = leaf(5, 40, true, &map);
        if let Some((cols, rows)) = app {
            cat.push((catalog_row(80, 1, 80, 8, 0, APP_TABLE.as_bytes()), 0));
            for (id, typ, size, n) in cols {
                cat.push((catalog_row(80, 2, *id, *typ, *size, n), 0));
            }
            let mut rows: Vec<_> = rows.into_iter().map(|r| (r, 0)).collect();
            if cols.len() == APP_COLS.len() {
                rows.push((
                    app_row(9, side(1 << 40), side(1 << 40), ll(1), 0),
                    NODE_DELETED,
                ));
            }
            pages[8] = leaf(8, 80, true, &rows);
        }
        pages[4] = leaf(4, CATALOG_OBJID, true, &cat);
        pages
    }

    pub fn standard() -> Vec<Vec<u8>> {
        database(Some((APP_COLS, standard_rows())))
    }

    pub fn bytes(pages: &[Vec<u8>]) -> Vec<u8> {
        file(pages)
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::build::record;
    use super::super::sample;
    use super::super::srum_net::build::{Col, STAMP, date, l, ll};
    use super::build::*;
    use super::*;

    fn run(tag: &str, pages: &[Vec<u8>], all: bool) -> Report {
        let d = sample::dir(tag);
        let p = sample::write(&d, "SRUDB.dat", &bytes(pages));
        inspect(&p, all).unwrap()
    }

    fn codes(r: &Report) -> Vec<&str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn foreground_and_background_stay_apart() {
        let r = run("srum-app", &standard(), true);
        assert!(r.unchanged && r.catalog_complete);
        let t = &r.resources;
        assert_eq!(t.state, "rows");
        assert_eq!(t.table.as_deref(), Some(APP_TABLE));
        assert!(t.columns.iter().all(|c| c.state == "ok"), "{:?}", t.columns);
        assert_eq!(t.columns.len(), 19);
        assert_eq!(t.rows_total, 4, "the deleted row is not counted");
        assert_eq!(t.tree.as_ref().unwrap().deleted, 1);
        let row = &t.rows;
        // Row 1: every foreground metric from the foreground columns.
        let (f, b) = (&row[0].foreground, &row[0].background);
        assert_eq!(f.cycle_time.value, Some(1000));
        assert_eq!(f.context_switches.value, Some(1001));
        assert_eq!(f.bytes_read.value, Some(1002));
        assert_eq!(f.bytes_written.value, Some(1003));
        assert_eq!(f.read_operations.value, Some(1004));
        assert_eq!(f.write_operations.value, Some(1005));
        assert_eq!(f.flushes.value, Some(1006));
        assert_eq!(b.cycle_time.value, Some(50));
        assert_eq!(b.context_switches.value, Some(51));
        assert_eq!(b.bytes_read.value, Some(52));
        assert_eq!(b.bytes_written.value, Some(53));
        assert_eq!(b.read_operations.value, Some(54));
        assert_eq!(b.write_operations.value, Some(55));
        assert_eq!(b.flushes.value, Some(56));
        assert_eq!(row[0].face_time.value, Some(7_000_000));
        assert_eq!(row[0].activity, "both");
        // Row 2: 64-bit foreground, background zero (not missing).
        assert_eq!(row[1].foreground.bytes_read.value, Some(5_000_000_002));
        assert_eq!(row[1].background.bytes_read.state, "zero");
        assert_eq!(row[1].face_time.state, "zero");
        assert_eq!(row[1].activity, "foreground_only");
        // Row 3: NULL foreground cycles are not zero.
        assert_eq!(
            (
                row[2].foreground.cycle_time.state,
                row[2].foreground.cycle_time.value
            ),
            ("null", None)
        );
        assert_eq!(row[2].activity, "background_only");
        // Row 4: the record ends before the last five background columns.
        let b = &row[3].background;
        assert_eq!(b.write_operations.state, "absent");
        assert_eq!(b.bytes_read.state, "absent");
        assert_eq!(b.context_switches.state, "zero");
        assert_eq!(row[3].activity, "neither");
        // Summaries, per side.
        let s = &t.summary;
        assert_eq!(s.foreground.bytes_read.sum, "5000001004");
        assert_eq!(s.background.bytes_read.sum, "74", "52 + 22");
        assert_eq!(s.foreground.bytes_read.above_32bit, 1);
        assert_eq!(s.background.bytes_read.above_32bit, 0);
        assert_eq!(s.foreground.cycle_time.null, 1);
        assert_eq!(s.background.cycle_time.null, 0);
        assert_eq!(s.background.bytes_read.absent, 1);
        assert_eq!(s.foreground.bytes_read.absent, 0);
        assert_eq!(
            (
                s.foreground.cycle_time.column,
                s.background.cycle_time.column
            ),
            (Some(5), Some(6))
        );
        assert_eq!(
            (
                s.rows_both,
                s.rows_foreground_only,
                s.rows_background_only,
                s.rows_neither
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(s.face_time.sum, "7000000");
        assert_eq!(row[0].ids.app.as_deref(), Some("C:\\Lab\\a.exe"));
        assert_eq!(row[0].ids.user_sid.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(
            row[0].timestamp.utc.as_deref(),
            Some("2025-12-18T12:00:00.0000000Z")
        );
        assert!(codes(&r).contains(&"counter_missing_value"));
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("\"total"), "no total of both sides");

        let r = run("srum-app-few", &standard(), false);
        assert_eq!((r.resources.rows.len(), r.resources.rows_cut), (4, 0));
    }

    #[test]
    fn columns_are_found_by_name_not_position() {
        // Background and foreground identifiers swapped against the
        // description: the values must follow the names.
        let cols: Vec<Col> = APP_COLS
            .iter()
            .map(|&(id, t, s, n)| {
                let swap = |n: &[u8]| -> &'static [u8] {
                    match n {
                        b"ForegroundCycleTime" => b"BackgroundCycleTime",
                        b"BackgroundCycleTime" => b"ForegroundCycleTime",
                        b"ForegroundContextSwitches" => b"BackgroundContextSwitches",
                        b"BackgroundContextSwitches" => b"ForegroundContextSwitches",
                        _ => APP_COLS.iter().find(|c| c.3 == n).unwrap().3,
                    }
                };
                (id, t, s, swap(n))
            })
            .collect();
        let row = app_row(1, side(1000), side(50), ll(0), 0);
        let r = run("srum-app-swap", &database(Some((&cols, vec![row]))), false);
        let t = &r.resources;
        assert!(t.columns.iter().all(|c| c.state == "ok"));
        let row = &t.rows[0];
        // Column 5 (stored 1000) is now BackgroundCycleTime.
        assert_eq!(row.background.cycle_time.value, Some(1000));
        assert_eq!(row.foreground.cycle_time.value, Some(50));
        assert_eq!(row.background.context_switches.value, Some(1001));
        assert_eq!(row.foreground.context_switches.value, Some(51));
        assert_eq!(row.foreground.bytes_read.value, Some(1002));
        assert_eq!(t.summary.background.cycle_time.column, Some(5));
    }

    #[test]
    fn missing_side_is_not_filled_from_the_other() {
        // Only the first 14 columns: no background byte and operation counts.
        let cols = &APP_COLS[..14];
        let row = record(
            &[
                l(1),
                date(STAMP),
                l(1),
                l(3),
                ll(10),
                ll(20),
                ll(0),
                l(1),
                l(2),
                ll(30),
                ll(40),
                l(3),
                l(4),
                l(5),
            ],
            &[],
            &[],
        );
        let r = run("srum-app-side", &database(Some((cols, vec![row]))), false);
        assert_eq!(r.state, "partial");
        let t = &r.resources;
        let row = &t.rows[0];
        assert_eq!(row.foreground.bytes_read.value, Some(30));
        assert_eq!(row.background.bytes_read.state, "no_column");
        assert_eq!(row.background.bytes_read.value, None);
        assert_eq!(row.background.cycle_time.value, Some(20));
        assert_eq!(t.summary.background.bytes_read.column, None);
        assert_eq!(t.summary.background.bytes_read.sum, "0");
        assert!(codes(&r).contains(&"side_incomplete"));
    }

    #[test]
    fn impossible_values_and_wrong_types() {
        let mut cols = APP_COLS.to_vec();
        // ForegroundBytesRead as a 32-bit column: not read.
        cols[9] = (10, 4, 4, b"ForegroundBytesRead");
        let fixed = |fbr| {
            vec![
                l(1),
                date(STAMP),
                l(1),
                l(3),
                ll(-5),
                ll(1),
                ll(-1),
                l(-2),
                l(1),
                fbr,
                ll(1),
                l(1),
                l(1),
                l(1),
                ll(1),
                ll(1),
                l(1),
                l(1),
                l(1),
            ]
        };
        let row = record(&fixed(l(9)), &[], &[]);
        let r = run("srum-app-bad", &database(Some((&cols, vec![row]))), false);
        assert_eq!(r.state, "anomalies");
        let cs = codes(&r);
        assert!(
            cs.contains(&"counter_negative") && cs.contains(&"column_type"),
            "{cs:?}"
        );
        let t = &r.resources;
        let row = &t.rows[0];
        assert_eq!(
            (
                row.foreground.cycle_time.state,
                row.foreground.cycle_time.signed
            ),
            ("negative", Some(-5))
        );
        assert_eq!(
            (
                row.foreground.context_switches.state,
                row.foreground.context_switches.signed
            ),
            ("negative", Some(-2)),
            "a signed 32-bit value is sign-extended"
        );
        assert_eq!(row.face_time.state, "negative");
        assert_eq!(row.foreground.bytes_read.state, "no_column");
        assert_eq!(row.background.cycle_time.value, Some(1));
        let st: Vec<_> = t.columns.iter().map(|c| (c.name, c.state)).collect();
        assert!(st.contains(&("ForegroundBytesRead", "wrong_type")));
        assert_eq!(
            t.summary.foreground.cycle_time.sum, "0",
            "negative not summed"
        );
    }

    #[test]
    fn missing_table_and_damaged_pages() {
        let r = run("srum-app-none", &database(None), false);
        assert_eq!((r.state, r.resources.state), ("partial", "missing"));
        assert!(codes(&r).contains(&"table_missing"));

        let mut pages = standard();
        pages[4][500] ^= 1;
        let r = run("srum-app-badcat", &pages, false);
        assert!(!r.catalog_complete);
        assert_eq!((r.state, r.resources.state), ("anomalies", "unknown"));

        let mut pages = standard();
        pages[8][300] ^= 1;
        let r = run("srum-app-badpage", &pages, false);
        assert_eq!(r.state, "anomalies");
        assert!(matches!(r.resources.state, "unreadable" | "rows_partial"));

        let d = sample::dir("srum-app-rejected");
        let zero = sample::write(&d, "zero.dat", &[0u8; 9000]);
        let r = inspect(&zero, false).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.resources.state.is_empty() && r.resources.rows.is_empty());
        assert!(inspect(&d.0, false).is_err());
    }
}
