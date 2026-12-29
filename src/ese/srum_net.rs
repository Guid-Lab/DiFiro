//! SR-05 and SR-06: the two network tables of a SRUM database copy.
//!
//! Network Data Usage holds the bytes sent and received per application,
//! user and interface. Every counter is the stored 64-bit number, kept
//! apart per direction. A zero, a NULL, a field the record ends before
//! ("absent") and a column the table does not have ("no_column") are four
//! different states; nothing missing is turned into 0. Values above 32 bits
//! are counted separately, so a 32-bit cut would show.
//!
//! Network Connectivity holds ConnectStartTime (FILETIME, UTC) and
//! ConnectedTime. The format description gives no unit for ConnectedTime;
//! it is read as seconds and checked on every row: the start plus the
//! duration should neither end after the TimeStamp of the record (written
//! about once an hour) nor long before it. The counts of that check are
//! in the report; the Windows trial decides whether the unit holds. A zero
//! duration stays "zero", never "absent".
//!
//! TimeStamp is an OLE Automation date (days since 1899-12-30), read as
//! UTC and rounded to the millisecond like .NET DateTime.FromOADate, which
//! the trial uses as the independent reference.
//!
//! Format sources: Joachim Metz, "System Resource Usage Monitor (SRUM)
//! database", github.com/libyal/esedb-kb, documentation/System Resource
//! Usage Monitor (SRUM).asciidoc, commit 7308a33 (GNU FDL 1.3), read
//! 2026-12-18 as a description: {973F5D5C-…} with BytesSent and BytesRecvd
//! (64-bit signed), {DD6636C4-…} with ConnectedTime (32-bit signed) and
//! ConnectStartTime (64-bit signed, FILETIME), TimeStamp an OLE date. Eric
//! Zimmerman, SrumECmd (MIT), SrumData/Srum.cs, read 2026-12-18 as a
//! description of what a common tool reads; its habit of turning a missing
//! column into 0 is deliberately not followed. No code was copied.
use super::record::{self, ColumnDef, Field};
use super::srum::{self, Counts, Resolver, Sample};
use super::tables::{Catalog, Object, Tree, column_defs, read_catalog, walk};
use super::{has_anomaly, header, hex, i32_at, logs, page::SMALL_MAX, u32_at, u64_at};
use crate::Result;
use crate::evtx::Finding;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA: &str = "difiro.srum-net/1";
pub const USAGE_TABLE: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
pub const CONNECTIVITY_TABLE: &str = "{DD6636C4-8929-4683-974E-22C046A43763}";
/// Rows listed per table without `--rows`; the summaries cover all rows.
pub const SAMPLES: usize = 5;
/// Rows listed per table with `--rows`.
pub const ROWS_MAX: usize = 200_000;

/// Which rows of a table are listed. Rows are stored oldest first.
#[derive(Clone, Copy)]
pub(super) enum Keep {
    First(usize),
    /// The newest; up to twice as many are held while reading.
    Last(usize),
}

impl Keep {
    pub(super) fn of(all: bool) -> Self {
        Keep::First(if all { ROWS_MAX } else { SAMPLES })
    }

    pub(super) fn add<R>(self, rows: &mut Vec<R>, row: R) {
        match self {
            Keep::First(n) if rows.len() >= n => return,
            Keep::Last(n) if rows.len() >= 2 * n => drop(rows.drain(..n)),
            _ => {}
        }
        rows.push(row);
    }

    fn close<R>(self, rows: &mut Vec<R>) {
        if let Keep::Last(n) = self {
            rows.drain(..rows.len().saturating_sub(n));
        }
    }
}
/// A connection may end this many seconds after the TimeStamp of its
/// record and still count as consistent with the unit.
pub const AFTER_RECORD_S: i64 = 600;
/// ... and this many seconds before it.
pub const BEFORE_RECORD_S: i64 = 2 * 3600;
pub const DURATION_UNIT: &str = "s";
pub const TIME_REFERENCE: &str = "TimeStamp: OLE date read as UTC; ConnectStartTime: FILETIME UTC";
/// Days from 1601-01-01 (FILETIME) to 1899-12-30 (OLE date).
const OLE_EPOCH_DAYS: u64 = 109_205;
/// First OLE date after 9999-12-31.
const OLE_MAX: f64 = 2_958_466.0;
const MS_PER_DAY: u64 = 86_400_000;
const TICKS_PER_MS: u64 = 10_000;
const TICKS_PER_S: i128 = 10_000_000;
/// Column types of a 64-bit number: LongLong, Currency, UnsignedLongLong.
pub(super) const LONGLONG: &[u32] = &[15, 5, 18];
/// Long and UnsignedLong.
pub(super) const LONG: &[u32] = &[4, 14];

/// One column the reader looks for.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Column {
    pub name: &'static str,
    pub id: Option<u32>,
    pub coltyp: Option<u32>,
    /// "ok", "missing" or "wrong_type" (then not read).
    pub state: &'static str,
}

/// One byte counter of one row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Counter {
    /// "value", "zero", "null", "absent" (the record ends before the
    /// field), "negative", "unreadable" or "no_column".
    pub state: &'static str,
    pub bytes: Option<u64>,
    /// The stored number when it is negative.
    pub signed: Option<i64>,
    /// Raw bytes of a value that was not read as a counter.
    pub raw_hex: Option<String>,
}

/// All counters of one direction.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Direction {
    pub column: Option<u32>,
    pub coltyp: Option<u32>,
    /// Non-zero values.
    pub values: u64,
    pub zero: u64,
    pub null: u64,
    pub absent: u64,
    pub negative: u64,
    pub unreadable: u64,
    /// Values above 4 294 967 295 (do not fit in 32 bits).
    pub above_32bit: u64,
    pub max: Option<u64>,
    /// Sum of the read values as decimal text (no 64-bit overflow).
    pub sum: String,
    #[serde(skip)]
    total: u128,
}

impl Direction {
    pub(super) fn add(&mut self, c: &Counter) {
        match c.state {
            "value" | "zero" => {
                let v = c.bytes.unwrap_or(0);
                if v == 0 {
                    self.zero += 1;
                } else {
                    self.values += 1;
                }
                if v > u64::from(u32::MAX) {
                    self.above_32bit += 1;
                }
                self.max = self.max.max(Some(v));
                self.total += u128::from(v);
            }
            "null" => self.null += 1,
            "absent" => self.absent += 1,
            "negative" => self.negative += 1,
            "unreadable" => self.unreadable += 1,
            _ => {}
        }
        self.sum = self.total.to_string();
    }

    pub(super) fn of(&mut self, c: &Option<ColumnDef>) {
        (self.column, self.coltyp) = (c.as_ref().map(|c| c.id), c.as_ref().map(|c| c.coltyp));
        self.sum = "0".into();
    }
}

/// A point in time of one row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Time {
    /// "ok", "zero" (not set), "null", "absent", "negative",
    /// "out_of_range", "unreadable" or "no_column".
    pub state: &'static str,
    /// The stored number: days for an OLE date, 100 ns units for a FILETIME.
    pub number: Option<String>,
    pub utc: Option<String>,
    pub raw_hex: Option<String>,
    #[serde(skip)]
    pub(super) ticks: Option<u64>,
}

/// ConnectedTime of one row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Duration {
    /// "value", "zero", "null", "absent", "negative", "unreadable" or
    /// "no_column".
    pub state: &'static str,
    pub seconds: Option<i64>,
    pub raw_hex: Option<String>,
    /// ConnectStartTime plus the duration in seconds.
    pub end_utc: Option<String>,
    /// "consistent", "ends_after_record", "ends_long_before_record" or
    /// "unchecked" (no start, no duration or no TimeStamp).
    pub unit_check: &'static str,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct UsageRow {
    #[serde(flatten)]
    pub ids: Sample,
    pub timestamp: Time,
    pub interface_luid: Option<i64>,
    pub l2_profile_id: Option<i32>,
    pub l2_profile_flags: Option<i32>,
    pub sent: Counter,
    pub received: Counter,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct ConnectionRow {
    #[serde(flatten)]
    pub ids: Sample,
    pub timestamp: Time,
    pub interface_luid: Option<i64>,
    pub l2_profile_id: Option<i32>,
    pub l2_profile_flags: Option<i32>,
    pub start: Time,
    pub connected: Duration,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct UsageSummary {
    pub sent: Direction,
    pub received: Direction,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct DurationSummary {
    pub column: Option<u32>,
    pub coltyp: Option<u32>,
    pub unit: &'static str,
    pub values: u64,
    pub zero: u64,
    pub null: u64,
    pub absent: u64,
    pub negative: u64,
    pub unreadable: u64,
    pub max_seconds: Option<i64>,
    pub consistent: u64,
    pub ends_after_record: u64,
    pub ends_long_before_record: u64,
    pub unchecked: u64,
}

impl DurationSummary {
    fn add(&mut self, d: &Duration) {
        match d.state {
            "value" => self.values += 1,
            "zero" => self.zero += 1,
            "null" => self.null += 1,
            "absent" => self.absent += 1,
            "negative" => self.negative += 1,
            "unreadable" => self.unreadable += 1,
            _ => {}
        }
        if matches!(d.state, "value" | "zero") {
            self.max_seconds = self.max_seconds.max(d.seconds);
        }
        match d.unit_check {
            "consistent" => self.consistent += 1,
            "ends_after_record" => self.ends_after_record += 1,
            "ends_long_before_record" => self.ends_long_before_record += 1,
            _ => self.unchecked += 1,
        }
    }
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct ConnectionSummary {
    pub connected: DurationSummary,
    /// ConnectStartTime states and their counts.
    pub start: BTreeMap<&'static str, u64>,
}

/// One network table.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Table<R, S> {
    /// Name as stored in the catalog.
    pub table: Option<String>,
    pub objid: Option<u32>,
    /// "rows", "empty", "rows_partial", "unreadable", "missing" (whole
    /// catalog read) or "unknown" (catalog read in part).
    pub state: &'static str,
    pub tree: Option<Tree>,
    pub columns: Vec<Column>,
    pub app: Counts,
    pub user: Counts,
    /// TimeStamp states and their counts.
    pub timestamps: BTreeMap<&'static str, u64>,
    pub summary: S,
    pub rows_total: u64,
    pub rows: Vec<R>,
    pub rows_cut: u64,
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
    pub duration_unit: &'static str,
    pub usage: Table<UsageRow, UsageSummary>,
    pub connectivity: Table<ConnectionRow, ConnectionSummary>,
    pub findings: Vec<Finding>,
}

/// An OLE Automation date as FILETIME ticks, rounded to the millisecond.
pub fn ole_ticks(days: f64) -> std::result::Result<u64, &'static str> {
    if days.is_nan() {
        return Err("unreadable");
    }
    if days < 0.0 {
        return Err("negative");
    }
    if days >= OLE_MAX {
        return Err("out_of_range");
    }
    let ms = (days * MS_PER_DAY as f64 + 0.5) as u64;
    Ok((OLE_EPOCH_DAYS * MS_PER_DAY + ms) * TICKS_PER_MS)
}

pub(super) fn raw(f: &Field) -> Option<String> {
    match f {
        Field::Value(v) | Field::Separated(v) | Field::Unsupported(_, v) => {
            Some(hex(&v[..v.len().min(srum::HEX_MAX)]))
        }
        _ => None,
    }
}

fn counter(f: Option<Field>, unsigned: bool) -> Counter {
    counter_of(f, unsigned, 8)
}

/// A counter stored in `width` bytes (4 or 8); any other length is
/// unreadable. A signed 32-bit value is sign-extended, so a negative
/// stays negative.
pub(super) fn counter_of(f: Option<Field>, unsigned: bool, width: usize) -> Counter {
    let Some(f) = f else {
        return Counter {
            state: "no_column",
            ..Counter::default()
        };
    };
    let with = |state| Counter {
        state,
        ..Counter::default()
    };
    match &f {
        Field::Value(v) if v.len() == width && matches!(width, 4 | 8) => {
            let u = match (width, unsigned) {
                (8, _) => u64_at(v, 0),
                (_, true) => u64::from(u32_at(v, 0)),
                _ => i64::from(i32_at(v, 0)) as u64,
            };
            if !unsigned && (u as i64) < 0 {
                Counter {
                    signed: Some(u as i64),
                    raw_hex: Some(hex(v)),
                    ..with("negative")
                }
            } else {
                Counter {
                    bytes: Some(u),
                    ..with(if u == 0 { "zero" } else { "value" })
                }
            }
        }
        Field::Null => with("null"),
        Field::Absent => with("absent"),
        other => Counter {
            raw_hex: raw(other),
            ..with("unreadable")
        },
    }
}

/// TimeStamp (`ole`) or a FILETIME.
pub(super) fn time(f: Option<Field>, ole: bool) -> Time {
    let state = |state| Time {
        state,
        ..Time::default()
    };
    let v = match f {
        None => return state("no_column"),
        Some(Field::Value(v)) if v.len() == 8 => v,
        Some(Field::Null) => return state("null"),
        Some(Field::Absent) => return state("absent"),
        Some(other) => {
            return Time {
                raw_hex: raw(&other),
                ..state("unreadable")
            };
        }
    };
    let mut t = Time {
        raw_hex: Some(hex(&v)),
        ..Time::default()
    };
    let n = u64_at(&v, 0);
    let ticks = if ole {
        let d = f64::from_bits(n);
        t.number = Some(d.to_string());
        if n == 0 {
            t.state = "zero";
            return t;
        }
        ole_ticks(d)
    } else {
        t.number = Some((n as i64).to_string());
        if n == 0 {
            t.state = "zero";
            return t;
        }
        i64::try_from(n).map(|n| n as u64).map_err(|_| "negative")
    };
    match ticks.and_then(|k| {
        crate::clock::utc(k)
            .map(|s| (k, s))
            .map_err(|_| "out_of_range")
    }) {
        Ok((k, s)) => (t.state, t.utc, t.ticks) = ("ok", Some(s), Some(k)),
        Err(e) => t.state = e,
    }
    t
}

fn duration(f: Option<Field>, unsigned: bool) -> Duration {
    let mut d = Duration {
        unit_check: "unchecked",
        ..Duration::default()
    };
    d.state = match f {
        None => "no_column",
        Some(Field::Value(v)) if v.len() == 4 => {
            let n = if unsigned {
                i64::from(u32_at(&v, 0))
            } else {
                i64::from(i32_at(&v, 0))
            };
            d.seconds = Some(n);
            if n < 0 {
                d.raw_hex = Some(hex(&v));
                "negative"
            } else if n == 0 {
                "zero"
            } else {
                "value"
            }
        }
        Some(Field::Null) => "null",
        Some(Field::Absent) => "absent",
        Some(other) => {
            d.raw_hex = raw(&other);
            "unreadable"
        }
    };
    d
}

/// The end of the connection against the TimeStamp of its record.
fn check(d: &mut Duration, start: &Time, stamp: &Time) {
    let (Some(s), Some(secs)) = (start.ticks, d.seconds) else {
        return;
    };
    if !matches!(d.state, "value" | "zero") {
        return;
    }
    let end = i128::from(s) + i128::from(secs) * TICKS_PER_S;
    d.end_utc = u64::try_from(end)
        .ok()
        .and_then(|t| crate::clock::utc(t).ok());
    let Some(ts) = stamp.ticks else {
        return;
    };
    let after = (end - i128::from(ts)) / TICKS_PER_S;
    d.unit_check = if after > i128::from(AFTER_RECORD_S) {
        "ends_after_record"
    } else if after < -i128::from(BEFORE_RECORD_S) {
        "ends_long_before_record"
    } else {
        "consistent"
    };
}

/// Columns of one table: what was found and in what type.
pub(super) struct Cols<'a> {
    pub(super) defs: Vec<ColumnDef>,
    pub(super) table: &'a str,
    pub(super) list: Vec<Column>,
}

/// Columns both tables share.
pub(super) struct Common {
    auto: Option<ColumnDef>,
    pub(super) stamp: Option<ColumnDef>,
    app: Option<ColumnDef>,
    user: Option<ColumnDef>,
    luid: Option<ColumnDef>,
    l2id: Option<ColumnDef>,
    l2flags: Option<ColumnDef>,
}

impl Cols<'_> {
    pub(super) fn get(
        &mut self,
        name: &'static str,
        types: &[u32],
        findings: &mut Vec<Finding>,
    ) -> Option<ColumnDef> {
        let found = srum::find(&self.defs, name).cloned();
        let state = match &found {
            None => "missing",
            Some(d) if types.contains(&d.coltyp) => "ok",
            Some(d) => {
                findings.push(Finding::anomaly(
                    "column_type",
                    format!(
                        "Table {}: column {} has type {} outside the described {types:?}; skipped",
                        self.table, d.name, d.coltyp
                    ),
                ));
                "wrong_type"
            }
        };
        self.list.push(Column {
            name,
            id: found.as_ref().map(|d| d.id),
            coltyp: found.as_ref().map(|d| d.coltyp),
            state,
        });
        found.filter(|_| state == "ok")
    }

    /// AutoIncId, TimeStamp, AppId and UserId: the columns every provider
    /// table of SRUM has.
    pub(super) fn base(&mut self, findings: &mut Vec<Finding>) -> Common {
        Common {
            auto: self.get("AutoIncId", &[4], findings),
            stamp: self.get("TimeStamp", &[8], findings),
            app: self.get("AppId", &[4], findings),
            user: self.get("UserId", &[4], findings),
            luid: None,
            l2id: None,
            l2flags: None,
        }
    }

    /// The base columns and the interface columns of the network tables.
    fn common(&mut self, findings: &mut Vec<Finding>) -> Common {
        let mut c = self.base(findings);
        c.luid = self.get("InterfaceLuid", LONGLONG, findings);
        c.l2id = self.get("L2ProfileId", LONG, findings);
        c.l2flags = self.get("L2ProfileFlags", LONG, findings);
        c
    }
}

pub(super) fn field(b: &[u8], c: &Option<ColumnDef>, large: bool) -> Option<Field> {
    c.as_ref().map(|c| record::field(b, c, large))
}

fn long(b: &[u8], c: &Option<ColumnDef>, large: bool) -> Option<i32> {
    field(b, c, large).and_then(srum::int)
}

fn longlong(b: &[u8], c: &Option<ColumnDef>, large: bool) -> Option<i64> {
    match field(b, c, large) {
        Some(Field::Value(v)) if v.len() == 8 => Some(u64_at(&v, 0) as i64),
        _ => None,
    }
}

pub(super) fn unsigned(c: &Option<ColumnDef>) -> bool {
    c.as_ref().is_some_and(|c| matches!(c.coltyp, 14 | 18))
}

/// AutoIncId, AppId and UserId of one row, resolved as in srum-ids.
pub(super) fn ids<R, S>(
    b: &[u8],
    c: &Common,
    res: &Resolver,
    large: bool,
    t: &mut Table<R, S>,
) -> Sample {
    let mut s = Sample {
        auto_inc_id: long(b, &c.auto, large),
        ..Sample::default()
    };
    if let Some(f) = field(b, &c.app, large) {
        let (i, st, e) = res.resolve(f, "text");
        srum::count(&mut t.app, st);
        (s.app_index, s.app_state, s.app) = (i, st, e.and_then(|e| e.text.clone()));
    }
    if let Some(f) = field(b, &c.user, large) {
        let (i, st, e) = res.resolve(f, "sid");
        srum::count(&mut t.user, st);
        (s.user_index, s.user_state) = (i, st);
        if let Some(e) = e {
            (s.user_sid, s.user_well_known) = (e.sid.clone(), e.well_known);
        }
    }
    s
}

pub(super) fn locate<R: Default, S: Default>(
    c: &Catalog,
    name: &str,
    findings: &mut Vec<Finding>,
) -> (Table<R, S>, Option<Object>) {
    let o = c
        .objects
        .iter()
        .filter(|o| o.kind == 1)
        .find(|o| o.name == name)
        .or_else(|| {
            c.objects
                .iter()
                .find(|o| o.kind == 1 && o.name.eq_ignore_ascii_case(name))
        })
        .cloned();
    let mut t = Table::default();
    match &o {
        Some(o) => (t.table, t.objid) = (Some(o.name.clone()), Some(o.id)),
        None if c.tree.complete => {
            t.state = "missing";
            findings.push(Finding::info(
                "table_missing",
                format!("No {name} table in the catalog"),
            ));
        }
        None => {
            t.state = "unknown";
            findings.push(Finding::info(
                "table_unknown",
                format!(
                    "Unknown whether the {name} table exists: the catalog was not read completely"
                ),
            ));
        }
    }
    (t, o)
}

/// Tree state and the findings both tables share.
pub(super) fn close<R, S>(
    t: &mut Table<R, S>,
    tree: Tree,
    keep: Keep,
    findings: &mut Vec<Finding>,
) {
    keep.close(&mut t.rows);
    t.state = srum::tree_state(&tree);
    t.tree = Some(tree);
    t.rows_cut = t.rows_total - t.rows.len() as u64;
    let name = t.table.clone().unwrap_or_default();
    let bad: u64 = ["negative", "out_of_range", "unreadable"]
        .iter()
        .filter_map(|s| t.timestamps.get(s))
        .sum();
    if bad > 0 {
        findings.push(Finding::anomaly(
            "timestamp_invalid",
            format!("Table {name}: {bad} TimeStamp values are not a valid date"),
        ));
    }
    let bad = t.app.unreadable + t.user.unreadable;
    if bad > 0 {
        findings.push(Finding::anomaly(
            "index_unreadable",
            format!("Table {name}: {bad} AppId/UserId values could not be read"),
        ));
    }
}

pub(super) fn read_usage(
    c: &mut Catalog,
    res: &Resolver,
    large: bool,
    keep: Keep,
    findings: &mut Vec<Finding>,
) -> Result<Table<UsageRow, UsageSummary>> {
    let (mut t, o) = locate(c, USAGE_TABLE, findings);
    let Some(o) = o else {
        return Ok(t);
    };
    let mut cols = Cols {
        defs: column_defs(&c.objects, o.id),
        table: &o.name,
        list: Vec::new(),
    };
    let common = cols.common(findings);
    let sent = cols.get("BytesSent", LONGLONG, findings);
    let recv = cols.get("BytesRecvd", LONGLONG, findings);
    t.columns = cols.list;
    t.summary.sent.of(&sent);
    t.summary.received.of(&recv);
    let what = format!("Table {}", o.name);
    let tree = walk(
        &mut c.db,
        &what,
        o.coltyp_or_fdp,
        o.id,
        findings,
        &mut |b: &[u8]| {
            let row = UsageRow {
                ids: ids(b, &common, res, large, &mut t),
                timestamp: time(field(b, &common.stamp, large), true),
                interface_luid: longlong(b, &common.luid, large),
                l2_profile_id: long(b, &common.l2id, large),
                l2_profile_flags: long(b, &common.l2flags, large),
                sent: counter(field(b, &sent, large), unsigned(&sent)),
                received: counter(field(b, &recv, large), unsigned(&recv)),
            };
            t.summary.sent.add(&row.sent);
            t.summary.received.add(&row.received);
            *t.timestamps.entry(row.timestamp.state).or_default() += 1;
            t.rows_total += 1;
            keep.add(&mut t.rows, row);
        },
    )?;
    close(&mut t, tree, keep, findings);
    let (s, r) = (&t.summary.sent, &t.summary.received);
    if s.negative + r.negative > 0 {
        findings.push(Finding::anomaly(
            "counter_negative",
            format!(
                "Table {}: negative byte counters (BytesSent {}, BytesRecvd {})",
                o.name, s.negative, r.negative
            ),
        ));
    }
    if s.unreadable + r.unreadable > 0 {
        findings.push(Finding::anomaly(
            "counter_unreadable",
            format!(
                "Table {}: byte counters could not be read (BytesSent {}, BytesRecvd {})",
                o.name, s.unreadable, r.unreadable
            ),
        ));
    }
    let (null, absent) = (s.null + r.null, s.absent + r.absent);
    if null + absent > 0 {
        findings.push(Finding::info(
            "counter_missing_value",
            format!(
                "Table {}: {null} NULL counters and {absent} fields before which the record ends; not counted as zeros",
                o.name
            ),
        ));
    }
    Ok(t)
}

pub(super) fn read_connectivity(
    c: &mut Catalog,
    res: &Resolver,
    large: bool,
    keep: Keep,
    findings: &mut Vec<Finding>,
) -> Result<Table<ConnectionRow, ConnectionSummary>> {
    let (mut t, o) = locate(c, CONNECTIVITY_TABLE, findings);
    let Some(o) = o else {
        return Ok(t);
    };
    let mut cols = Cols {
        defs: column_defs(&c.objects, o.id),
        table: &o.name,
        list: Vec::new(),
    };
    let common = cols.common(findings);
    let connected = cols.get("ConnectedTime", LONG, findings);
    let start = cols.get("ConnectStartTime", LONGLONG, findings);
    t.columns = cols.list;
    let d = &mut t.summary.connected;
    (d.column, d.coltyp, d.unit) = (
        connected.as_ref().map(|c| c.id),
        connected.as_ref().map(|c| c.coltyp),
        DURATION_UNIT,
    );
    let what = format!("Table {}", o.name);
    let tree = walk(
        &mut c.db,
        &what,
        o.coltyp_or_fdp,
        o.id,
        findings,
        &mut |b: &[u8]| {
            let stamp = time(field(b, &common.stamp, large), true);
            let begin = time(field(b, &start, large), false);
            let mut d = duration(field(b, &connected, large), unsigned(&connected));
            check(&mut d, &begin, &stamp);
            let row = ConnectionRow {
                ids: ids(b, &common, res, large, &mut t),
                timestamp: stamp,
                interface_luid: longlong(b, &common.luid, large),
                l2_profile_id: long(b, &common.l2id, large),
                l2_profile_flags: long(b, &common.l2flags, large),
                start: begin,
                connected: d,
            };
            t.summary.connected.add(&row.connected);
            *t.summary.start.entry(row.start.state).or_default() += 1;
            *t.timestamps.entry(row.timestamp.state).or_default() += 1;
            t.rows_total += 1;
            keep.add(&mut t.rows, row);
        },
    )?;
    close(&mut t, tree, keep, findings);
    let d = &t.summary.connected;
    if d.negative + d.unreadable > 0 {
        findings.push(Finding::anomaly(
            "duration_invalid",
            format!(
                "Table {}: ConnectedTime negative ({}) or unreadable ({})",
                o.name, d.negative, d.unreadable
            ),
        ));
    }
    let bad: u64 = ["negative", "out_of_range", "unreadable"]
        .iter()
        .filter_map(|s| t.summary.start.get(s))
        .sum();
    if bad > 0 {
        findings.push(Finding::anomaly(
            "start_invalid",
            format!(
                "Table {}: {bad} ConnectStartTime values are not a valid date",
                o.name
            ),
        ));
    }
    if d.null + d.absent > 0 {
        findings.push(Finding::info(
            "duration_missing_value",
            format!(
                "Table {}: ConnectedTime NULL ({}) or past the end of the record ({}); this is not zero time",
                o.name, d.null, d.absent
            ),
        ));
    }
    if d.ends_after_record + d.ends_long_before_record > 0 {
        findings.push(Finding::info(
            "duration_unit_check",
            format!(
                "Table {}: with ConnectedTime in seconds, {} connections end more than {AFTER_RECORD_S} s after the record was written, and {} more than {BEFORE_RECORD_S} s before it; the unit is to be settled by a test on Windows",
                o.name, d.ends_after_record, d.ends_long_before_record
            ),
        ));
    }
    Ok(t)
}

fn partial(r: &Report) -> bool {
    let open = |state: &str, cols: &[Column], app: &Counts, user: &Counts| {
        !matches!(state, "rows" | "empty")
            || cols.iter().any(|c| c.state == "missing")
            || app.undecoded + app.unresolved + user.undecoded + user.unresolved > 0
    };
    let (u, c) = (&r.usage, &r.connectivity);
    r.map_state != "read"
        || open(u.state, &u.columns, &u.app, &u.user)
        || open(c.state, &c.columns, &c.app, &c.user)
}

/// SR-05/SR-06: bytes per direction and connection times of a SRUM
/// database copy. `all` lists up to `ROWS_MAX` rows per table instead of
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
        duration_unit: DURATION_UNIT,
        usage: Table::default(),
        connectivity: Table::default(),
        findings: Vec::new(),
    };
    if h.state_read != "rejected" {
        let mut c = read_catalog(path, &h, size, &mut findings)?;
        r.catalog_complete = c.tree.complete;
        let large = h.page_size as usize > SMALL_MAX;
        let (map, entries) = srum::read_map(&mut c, large, &mut findings)?;
        r.map_state = map.state;
        let res = Resolver::new(&entries, map.state);
        let keep = Keep::of(all);
        r.usage = read_usage(&mut c, &res, large, keep, &mut findings)?;
        r.connectivity = read_connectivity(&mut c, &res, large, keep, &mut findings)?;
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
    //! A synthetic SRUM database with the map and both network tables.
    use super::super::page::NODE_DELETED;
    use super::super::record::build::record;
    use super::super::srum::build::standard_map;
    use super::super::tables::CATALOG_OBJID;
    use super::super::tables::build::{catalog_row, file, leaf};
    use super::{CONNECTIVITY_TABLE, USAGE_TABLE};

    /// TimeStamp of the test rows: OLE date 46009.5 = 2025-12-18 12:00 UTC.
    pub const STAMP: f64 = 46009.5;
    pub const STAMP_TICKS: i64 = 134_105_328_000_000_000;
    pub const S: i64 = 10_000_000;
    pub const LUID: i64 = 0x0006_0000_0100_0000;

    pub type Fixed = (Vec<u8>, bool);
    /// Column id, coltyp, size and name.
    pub type Col = (u32, u32, u32, &'static [u8]);

    pub fn l(v: i32) -> Fixed {
        (v.to_le_bytes().to_vec(), false)
    }
    pub fn ll(v: i64) -> Fixed {
        (v.to_le_bytes().to_vec(), false)
    }
    pub fn date(d: f64) -> Fixed {
        (d.to_le_bytes().to_vec(), false)
    }
    pub fn null(n: usize) -> Fixed {
        (vec![0; n], true)
    }

    pub const USAGE_COLS: &[Col] = &[
        (1, 4, 4, b"AutoIncId"),
        (2, 8, 8, b"TimeStamp"),
        (3, 4, 4, b"AppId"),
        (4, 4, 4, b"UserId"),
        (5, 15, 8, b"InterfaceLuid"),
        (6, 4, 4, b"L2ProfileId"),
        (7, 4, 4, b"L2ProfileFlags"),
        (8, 15, 8, b"BytesSent"),
        (9, 15, 8, b"BytesRecvd"),
    ];

    pub const CONN_COLS: &[Col] = &[
        (1, 4, 4, b"AutoIncId"),
        (2, 8, 8, b"TimeStamp"),
        (3, 4, 4, b"AppId"),
        (4, 4, 4, b"UserId"),
        (5, 15, 8, b"InterfaceLuid"),
        (6, 4, 4, b"L2ProfileId"),
        (7, 4, 4, b"ConnectedTime"),
        (8, 15, 8, b"ConnectStartTime"),
        (9, 4, 4, b"L2ProfileFlags"),
    ];

    /// Network Data Usage row of application 1 and user 3; `cut` drops the
    /// last fixed columns (the record ends before them).
    pub fn usage_row(id: i32, stamp: f64, sent: Fixed, recv: Fixed, cut: usize) -> Vec<u8> {
        let mut f = vec![
            l(id),
            date(stamp),
            l(1),
            l(3),
            ll(LUID),
            l(0),
            l(0),
            sent,
            recv,
        ];
        f.truncate(f.len() - cut);
        record(&f, &[], &[])
    }

    /// Network Connectivity row of application 2 and user 4.
    pub fn conn_row(id: i32, stamp: f64, connected: Fixed, start: Fixed, cut: usize) -> Vec<u8> {
        let mut f = vec![
            l(id),
            date(stamp),
            l(2),
            l(4),
            ll(LUID),
            l(7),
            connected,
            start,
            l(0),
        ];
        f.truncate(f.len() - cut);
        record(&f, &[], &[])
    }

    pub fn standard_usage() -> Vec<Vec<u8>> {
        vec![
            usage_row(1, STAMP, ll(1000), ll(2000), 0),
            usage_row(2, STAMP, ll(0), ll(5_000_000_000), 0),
            usage_row(3, STAMP, null(8), ll(4_294_967_295), 0),
            usage_row(4, STAMP, ll(4_294_967_296), ll(0), 1),
        ]
    }

    pub fn standard_conn() -> Vec<Vec<u8>> {
        vec![
            conn_row(1, STAMP, l(3600), ll(STAMP_TICKS - 3600 * S), 0),
            conn_row(2, STAMP, l(0), ll(STAMP_TICKS - 600 * S), 0),
            conn_row(3, STAMP, null(4), ll(STAMP_TICKS - 60 * S), 0),
            conn_row(4, STAMP, l(0), ll(0), 3),
            conn_row(5, STAMP, l(3_600_000), ll(STAMP_TICKS - 10 * S), 0),
            conn_row(6, STAMP, l(100), ll(0), 0),
        ]
    }

    /// Catalog (page 4), the map without its separated entry (objid 40,
    /// page 5), usage (objid 60, page 6) and connectivity (objid 70,
    /// page 7); None leaves a table out. Usage gets one deleted row.
    pub fn database(
        usage: Option<(&[Col], Vec<Vec<u8>>)>,
        conn: Option<(&[Col], Vec<Vec<u8>>)>,
    ) -> Vec<Vec<u8>> {
        let mut cat = vec![
            (catalog_row(2, 1, 2, 4, 0, b"MSysObjects"), 0),
            (catalog_row(40, 1, 40, 5, 0, b"SruDbIdMapTable"), 0),
            (catalog_row(40, 2, 1, 2, 1, b"IdType"), 0),
            (catalog_row(40, 2, 2, 4, 4, b"IdIndex"), 0),
            (catalog_row(40, 2, 256, 11, 0, b"IdBlob"), 0),
        ];
        let mut pages = vec![Vec::new(); 8];
        let mut map = standard_map();
        map.pop();
        let map: Vec<_> = map.into_iter().map(|r| (r, 0)).collect();
        pages[5] = leaf(5, 40, true, &map);
        for (objid, name, t, deleted) in [
            (
                60,
                USAGE_TABLE,
                usage,
                Some(usage_row(9, STAMP, ll(1 << 40), ll(1 << 40), 0)),
            ),
            (70, CONNECTIVITY_TABLE, conn, None),
        ] {
            let Some((cols, rows)) = t else {
                continue;
            };
            cat.push((
                catalog_row(objid, 1, objid, objid / 10, 0, name.as_bytes()),
                0,
            ));
            for (id, typ, size, n) in cols {
                cat.push((catalog_row(objid, 2, *id, *typ, *size, n), 0));
            }
            let mut rows: Vec<_> = rows.into_iter().map(|r| (r, 0)).collect();
            rows.extend(deleted.map(|r| (r, NODE_DELETED)));
            pages[objid as usize / 10] = leaf(objid / 10, objid, true, &rows);
        }
        pages[4] = leaf(4, CATALOG_OBJID, true, &cat);
        pages
    }

    pub fn standard() -> Vec<Vec<u8>> {
        database(
            Some((USAGE_COLS, standard_usage())),
            Some((CONN_COLS, standard_conn())),
        )
    }

    pub fn bytes(pages: &[Vec<u8>]) -> Vec<u8> {
        file(pages)
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::build::record;
    use super::super::sample;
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
    fn ole_dates_follow_from_oadate() {
        let utc = |d| crate::clock::utc(ole_ticks(d).unwrap()).unwrap();
        assert_eq!(utc(0.5), "1899-12-30T12:00:00.0000000Z");
        assert_eq!(utc(2.0), "1900-01-01T00:00:00.0000000Z");
        assert_eq!(utc(45658.25), "2025-01-01T06:00:00.0000000Z");
        assert_eq!(utc(STAMP), "2025-12-18T12:00:00.0000000Z");
        assert_eq!(ole_ticks(STAMP), Ok(STAMP_TICKS as u64));
        // 0.6 ms rounds to 1 ms, 0.4 ms to none, as FromOADate does.
        assert_eq!(utc(0.6 / 86_400_000.0), "1899-12-30T00:00:00.0010000Z");
        assert_eq!(utc(0.4 / 86_400_000.0), "1899-12-30T00:00:00.0000000Z");
        assert_eq!(utc(2_958_465.5), "9999-12-31T12:00:00.0000000Z");
        assert_eq!(ole_ticks(f64::NAN), Err("unreadable"));
        assert_eq!(ole_ticks(-1.0), Err("negative"));
        assert_eq!(ole_ticks(2_958_466.0), Err("out_of_range"));
        assert_eq!(ole_ticks(f64::INFINITY), Err("out_of_range"));
    }

    #[test]
    fn bytes_are_read_per_direction_with_64_bit_counters() {
        let r = run("srum-net", &standard(), false);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert!(r.unchanged && r.catalog_complete);
        assert_eq!((r.map_state, r.duration_unit), ("read", "s"));
        let u = &r.usage;
        assert_eq!(u.state, "rows");
        assert_eq!(u.table.as_deref(), Some(USAGE_TABLE));
        assert!(u.columns.iter().all(|c| c.state == "ok"));
        assert_eq!(u.rows_total, 4, "the deleted row is not counted");
        assert_eq!(u.tree.as_ref().unwrap().deleted, 1);
        let (s, v) = (&u.summary.sent, &u.summary.received);
        assert_eq!((s.column, s.coltyp, v.column), (Some(8), Some(15), Some(9)));
        // SR-05: both directions apart, counters above 32 bits kept whole.
        assert_eq!(
            (s.values, s.zero, s.null, s.absent, s.above_32bit),
            (2, 1, 1, 0, 1)
        );
        assert_eq!((s.max, s.sum.as_str()), (Some(4_294_967_296), "4294968296"));
        assert_eq!(
            (v.values, v.zero, v.null, v.absent, v.above_32bit),
            (3, 0, 0, 1, 1)
        );
        assert_eq!((v.max, v.sum.as_str()), (Some(5_000_000_000), "9294969295"));
        let row = &u.rows;
        assert_eq!(row[0].sent.bytes, Some(1000));
        assert_eq!(row[0].received.bytes, Some(2000));
        assert_eq!(
            row[1].received.bytes,
            Some(5_000_000_000),
            "not cut to 32 bits"
        );
        assert_eq!((row[1].sent.state, row[1].sent.bytes), ("zero", Some(0)));
        assert_eq!((row[2].sent.state, row[2].sent.bytes), ("null", None));
        assert_eq!(row[2].received.bytes, Some(4_294_967_295));
        assert_eq!(
            (row[3].received.state, row[3].received.bytes),
            ("absent", None)
        );
        assert_eq!(row[0].ids.app.as_deref(), Some("C:\\Lab\\a.exe"));
        assert_eq!(row[0].ids.user_sid.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(row[0].interface_luid, Some(LUID));
        let ts = &row[0].timestamp;
        assert_eq!(ts.state, "ok");
        assert_eq!(ts.utc.as_deref(), Some("2025-12-18T12:00:00.0000000Z"));
        assert_eq!(ts.number.as_deref(), Some("46009.5"));
        assert_eq!(u.timestamps.get("ok"), Some(&4));
        assert_eq!(u.app.known, 4);
        assert!(codes(&r).contains(&"counter_missing_value"));
    }

    #[test]
    fn connection_time_keeps_zero_apart_from_missing() {
        let r = run("srum-conn", &standard(), true);
        let c = &r.connectivity;
        assert_eq!((c.state, c.rows_total, c.rows_cut), ("rows", 6, 0));
        let d = &c.summary.connected;
        assert_eq!((d.column, d.coltyp, d.unit), (Some(7), Some(4), "s"));
        assert_eq!(
            (d.values, d.zero, d.null, d.absent, d.negative),
            (3, 1, 1, 1, 0)
        );
        assert_eq!(d.max_seconds, Some(3_600_000));
        assert_eq!(
            (
                d.consistent,
                d.ends_after_record,
                d.ends_long_before_record,
                d.unchecked
            ),
            (2, 1, 0, 3)
        );
        let row = &c.rows;
        let first = &row[0];
        assert_eq!(first.start.state, "ok");
        assert_eq!(
            first.start.utc.as_deref(),
            Some("2025-12-18T11:00:00.0000000Z")
        );
        assert_eq!(first.connected.seconds, Some(3600));
        assert_eq!(
            first.connected.end_utc.as_deref(),
            Some("2025-12-18T12:00:00.0000000Z")
        );
        assert_eq!(first.connected.unit_check, "consistent");
        // SR-06: a zero time is a value, not a missing field.
        assert_eq!(
            (row[1].connected.state, row[1].connected.seconds),
            ("zero", Some(0))
        );
        assert_eq!(row[1].connected.unit_check, "consistent");
        assert_eq!(
            (row[2].connected.state, row[2].connected.seconds),
            ("null", None)
        );
        assert_eq!(
            (row[3].connected.state, row[3].start.state),
            ("absent", "absent")
        );
        assert_eq!(row[4].connected.unit_check, "ends_after_record");
        assert_eq!(
            (row[5].start.state, row[5].connected.unit_check),
            ("zero", "unchecked")
        );
        assert_eq!(c.summary.start.get("ok"), Some(&4));
        assert_eq!(c.summary.start.get("zero"), Some(&1));
        assert_eq!(row[0].ids.user_well_known, Some("LocalSystem"));
        assert_eq!(row[0].l2_profile_id, Some(7));
        let cs = codes(&r);
        assert!(cs.contains(&"duration_unit_check") && cs.contains(&"duration_missing_value"));
        assert_eq!(r.state, "ok", "the unit check is a note, not an anomaly");

        let r = run("srum-conn-few", &standard(), false);
        assert_eq!(
            (r.connectivity.rows.len(), r.connectivity.rows_cut),
            (SAMPLES, 1)
        );
    }

    #[test]
    fn impossible_values_are_anomalies() {
        let usage = vec![
            usage_row(1, STAMP, ll(-5), ll(7), 0),
            usage_row(2, f64::NAN, ll(1), ll(1), 0),
            usage_row(3, -1.0, ll(1), ll(1), 0),
        ];
        let conn = vec![conn_row(1, STAMP, l(-1), ll(-10), 0)];
        let r = run(
            "srum-net-bad",
            &database(Some((USAGE_COLS, usage)), Some((CONN_COLS, conn))),
            false,
        );
        assert_eq!(r.state, "anomalies");
        let cs = codes(&r);
        for c in [
            "counter_negative",
            "timestamp_invalid",
            "duration_invalid",
            "start_invalid",
        ] {
            assert!(cs.contains(&c), "{c}: {cs:?}");
        }
        let u = &r.usage;
        assert_eq!(u.rows[0].sent.state, "negative");
        assert_eq!(u.rows[0].sent.signed, Some(-5));
        assert_eq!(u.rows[0].sent.bytes, None);
        assert_eq!(u.summary.sent.sum, "2", "a negative counter is not summed");
        assert_eq!(u.rows[1].timestamp.state, "unreadable");
        assert_eq!(u.rows[2].timestamp.state, "negative");
        let c = &r.connectivity.rows[0];
        assert_eq!((c.connected.state, c.start.state), ("negative", "negative"));
        assert_eq!(c.connected.unit_check, "unchecked");
    }

    #[test]
    fn columns_out_of_description_are_not_read() {
        // BytesSent as a long, BytesRecvd as a variable column of 3 bytes.
        let cols: &[Col] = &[
            (1, 4, 4, b"AutoIncId"),
            (2, 8, 8, b"TimeStamp"),
            (3, 4, 4, b"AppId"),
            (4, 4, 4, b"UserId"),
            (5, 15, 8, b"InterfaceLuid"),
            (6, 4, 4, b"L2ProfileId"),
            (7, 4, 4, b"L2ProfileFlags"),
            (8, 4, 4, b"BytesSent"),
            (128, 15, 0, b"BytesRecvd"),
        ];
        let fixed = vec![l(1), date(STAMP), l(1), l(3), ll(LUID), l(0), l(0), l(1000)];
        let row = record(&fixed, &[Some(vec![1, 2, 3])], &[]);
        let conn: &[Col] = &CONN_COLS[..6];
        let r = run(
            "srum-net-cols",
            &database(Some((cols, vec![row])), Some((conn, standard_conn()))),
            false,
        );
        assert_eq!(r.state, "anomalies");
        let u = &r.usage;
        let st: Vec<_> = u.columns.iter().map(|c| (c.name, c.state)).collect();
        assert!(st.contains(&("BytesSent", "wrong_type")), "{st:?}");
        assert!(st.contains(&("BytesRecvd", "ok")));
        assert_eq!(u.summary.sent.column, None);
        assert_eq!(u.rows[0].sent.state, "no_column");
        assert_eq!(u.rows[0].received.state, "unreadable");
        assert_eq!(u.rows[0].received.raw_hex.as_deref(), Some("010203"));
        assert!(codes(&r).contains(&"column_type"));
        assert!(codes(&r).contains(&"counter_unreadable"));
        let c = &r.connectivity;
        let missing: Vec<_> = c
            .columns
            .iter()
            .filter(|c| c.state == "missing")
            .map(|c| c.name)
            .collect();
        assert_eq!(
            missing,
            ["L2ProfileFlags", "ConnectedTime", "ConnectStartTime"]
        );
        assert_eq!(c.rows[0].connected.state, "no_column");
        assert_eq!(c.summary.connected.unchecked, 6);
    }

    #[test]
    fn missing_tables_and_damaged_pages() {
        let r = run("srum-net-none", &database(None, None), false);
        assert_eq!(r.state, "partial");
        assert_eq!(
            (r.usage.state, r.connectivity.state),
            ("missing", "missing")
        );
        assert_eq!(
            codes(&r).iter().filter(|c| **c == "table_missing").count(),
            2
        );

        let mut pages = standard();
        pages[4][500] ^= 1;
        let r = run("srum-net-badcat", &pages, false);
        assert!(!r.catalog_complete);
        assert_eq!(
            (r.usage.state, r.connectivity.state),
            ("unknown", "unknown")
        );
        assert_eq!(r.state, "anomalies");

        let mut pages = standard();
        pages[6][300] ^= 1;
        let r = run("srum-net-badpage", &pages, false);
        assert_eq!(r.state, "anomalies");
        assert!(matches!(r.usage.state, "unreadable" | "rows_partial"));
        assert_eq!(r.connectivity.state, "rows");

        let d = sample::dir("srum-net-rejected");
        let zero = sample::write(&d, "zero.dat", &[0u8; 9000]);
        let r = inspect(&zero, false).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.usage.state.is_empty() && r.connectivity.rows.is_empty());
        assert!(inspect(&d.0, false).is_err());
    }
}
