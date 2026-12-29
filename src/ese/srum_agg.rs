//! SR-10: the two SRUM network tables summed per interval of time.
//!
//! The rows come from `srum_net::inspect` with every row kept (up to
//! `srum_net::ROWS_MAX` per table). Each row falls into the interval of its
//! own TimeStamp: the exact TimeStamp ("record"), the UTC hour ("hour", the
//! default) or the UTC day ("day"). Rows without a valid TimeStamp go into
//! one separate interval ("no_time"); none is moved to a neighbour.
//!
//! BytesSent and BytesRecvd with the state "value" or "zero" are summed as
//! 128-bit numbers. Other states (null, absent, negative, unreadable, no
//! column) are counted apart and never read as 0.
//!
//! The joined view puts both tables next to each other per interval,
//! InterfaceLuid and L2ProfileId. Each row adds to exactly one cell, so
//! nothing is multiplied as in an SQL join of the two tables. A
//! connection is one InterfaceLuid, L2ProfileId and ConnectStartTime; its
//! time is the largest ConnectedTime of its rows, counted once, on the
//! assumption that ConnectedTime grows from ConnectStartTime (checked in
//! the Windows trial). The plain sum over rows is given next to it.
//!
//! AutoIncId is the key of both tables. A repeated one is an anomaly; the
//! later copies are left out of every sum and listed. The checks compare
//! the row counts and byte sums of the intervals and of the joined view
//! with the table totals of srum-net minus those copies.
use super::has_anomaly;
use super::srum_net::{self, ConnectionRow, Counter, Time, UsageRow};
use crate::Result;
use crate::evtx::Finding;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

pub const SCHEMA: &str = "difiro.srum-agg/1";
/// FILETIME ticks of one hour and one day.
pub const HOUR: u64 = 36_000_000_000;
pub const DAY: u64 = 24 * HOUR;
/// Intervals and joined cells listed; the checks cover all of them.
pub const INTERVALS_MAX: usize = 20_000;
pub const JOINED_MAX: usize = 50_000;
/// Repeated AutoIncId values listed per table.
pub const LIST_MAX: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Period {
    Record,
    Hour,
    Day,
}

impl Period {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "record" => Some(Period::Record),
            "hour" => Some(Period::Hour),
            "day" => Some(Period::Day),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Period::Record => "record",
            Period::Hour => "hour",
            Period::Day => "day",
        }
    }

    fn width(self) -> Option<u64> {
        match self {
            Period::Record => None,
            Period::Hour => Some(HOUR),
            Period::Day => Some(DAY),
        }
    }
}

/// Bytes of one direction.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Sum {
    /// Decimal text (no 64-bit overflow).
    pub sum: String,
    /// Counters summed ("value" and "zero").
    pub summed: u64,
    /// Counters not summed, by state.
    pub left_out: BTreeMap<&'static str, u64>,
    #[serde(skip)]
    total: u128,
}

impl Default for Sum {
    fn default() -> Self {
        Sum {
            sum: "0".into(),
            summed: 0,
            left_out: BTreeMap::new(),
            total: 0,
        }
    }
}

impl Sum {
    fn add(&mut self, c: &Counter) {
        match c.state {
            "value" | "zero" => {
                self.total += u128::from(c.bytes.unwrap_or(0));
                self.summed += 1;
            }
            s => *self.left_out.entry(s).or_default() += 1,
        }
        self.sum = self.total.to_string();
    }
}

/// One interval of time.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Interval {
    /// "ok" or "no_time" (rows without a valid TimeStamp).
    pub time: &'static str,
    pub start_utc: Option<String>,
    /// Equal to the start for "record".
    pub end_utc: Option<String>,
    pub usage_rows: u64,
    pub sent: Sum,
    pub received: Sum,
    /// Distinct AppId, UserId and InterfaceLuid of the usage rows.
    pub apps: u64,
    pub users: u64,
    pub interfaces: u64,
    pub connectivity_rows: u64,
    /// Distinct connections with a row in this interval.
    pub connections: u64,
}

/// One interval, interface and layer-2 profile.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Joined {
    pub time: &'static str,
    pub start_utc: Option<String>,
    pub interface_luid: Option<i64>,
    pub l2_profile_id: Option<i32>,
    pub usage_rows: u64,
    pub sent: Sum,
    pub received: Sum,
    pub connectivity_rows: u64,
    pub connections: u64,
}

/// Connections of the connectivity table.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Connections {
    pub rows: u64,
    /// Distinct InterfaceLuid, L2ProfileId and ConnectStartTime.
    pub distinct: u64,
    /// Connections with more than one row.
    pub spanning: u64,
    /// Sum over connections of their largest ConnectedTime.
    pub connected_seconds: String,
    /// Plain sum of ConnectedTime over the rows with a start.
    pub seconds_rows: String,
    /// Rows without a valid ConnectStartTime and their ConnectedTime.
    pub rows_without_start: u64,
    pub seconds_without_start: String,
    /// ConnectedTime not summed, by state.
    pub duration_left_out: BTreeMap<&'static str, u64>,
}

/// AutoIncId of one table.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Ids {
    /// Later copies of an AutoIncId already seen (left out of the sums).
    pub repeated: u64,
    pub repeated_ids: Vec<i32>,
    pub without_id: u64,
}

/// One check of the sums.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Check {
    pub name: &'static str,
    /// srum-net table total minus the repeated copies.
    pub expected: String,
    pub intervals: String,
    pub joined: String,
    /// "ok", "mismatch" or "skipped" (rows were cut).
    pub state: &'static str,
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
    pub catalog_complete: bool,
    pub map_state: &'static str,
    pub time_reference: &'static str,
    pub period: &'static str,
    /// Table states as in srum-net.
    pub usage_state: &'static str,
    pub connectivity_state: &'static str,
    pub usage_rows_total: u64,
    pub connectivity_rows_total: u64,
    pub usage_ids: Ids,
    pub connectivity_ids: Ids,
    /// Usage rows with the same TimeStamp, AppId, UserId, InterfaceLuid
    /// and L2ProfileId as an earlier row (still summed).
    pub usage_key_repeated: u64,
    pub sent: Sum,
    pub received: Sum,
    pub connections: Connections,
    pub checks: Vec<Check>,
    pub intervals_total: u64,
    pub intervals: Vec<Interval>,
    pub intervals_cut: u64,
    pub joined_total: u64,
    pub joined: Vec<Joined>,
    pub joined_cut: u64,
    pub findings: Vec<Finding>,
}

type ConnKey = (Option<i64>, Option<i32>, u64);
/// Interval, InterfaceLuid and L2ProfileId.
type Cell = (Option<u64>, Option<i64>, Option<i32>);

#[derive(Default)]
struct Acc {
    usage_rows: u64,
    sent: Sum,
    received: Sum,
    apps: BTreeSet<i32>,
    users: BTreeSet<i32>,
    ifaces: BTreeSet<i64>,
    conn_rows: u64,
    conns: BTreeSet<ConnKey>,
}

fn bucket(t: &Time, p: Period) -> Option<u64> {
    let k = t.ticks.filter(|_| t.state == "ok")?;
    Some(match p.width() {
        None => k,
        Some(w) => k - k % w,
    })
}

fn utc(k: Option<u64>) -> Option<String> {
    k.and_then(|k| crate::clock::utc(k).ok())
}

fn time_state(b: Option<u64>) -> &'static str {
    if b.is_some() { "ok" } else { "no_time" }
}

/// Keeps the first row of every AutoIncId; counts the rest.
fn first_copies<'a, R>(
    rows: &'a [R],
    id: impl Fn(&R) -> Option<i32>,
    ids: &mut Ids,
) -> (Vec<&'a R>, Vec<&'a R>) {
    let mut seen = HashSet::new();
    let (mut keep, mut copies) = (Vec::new(), Vec::new());
    for r in rows {
        match id(r) {
            None => {
                ids.without_id += 1;
                keep.push(r);
            }
            Some(i) if seen.insert(i) => keep.push(r),
            Some(i) => {
                ids.repeated += 1;
                if ids.repeated_ids.len() < LIST_MAX {
                    ids.repeated_ids.push(i);
                }
                copies.push(r);
            }
        }
    }
    (keep, copies)
}

fn seconds(r: &ConnectionRow) -> Option<i64> {
    matches!(r.connected.state, "value" | "zero")
        .then_some(r.connected.seconds)
        .flatten()
}

fn check(name: &'static str, expected: Option<u128>, a: u128, b: u128, skip: bool) -> Check {
    let state = if skip {
        "skipped"
    } else if expected == Some(a) && a == b {
        "ok"
    } else {
        "mismatch"
    };
    Check {
        name,
        expected: expected.map_or_else(|| "unreadable".into(), |e| e.to_string()),
        intervals: a.to_string(),
        joined: b.to_string(),
        state,
    }
}

/// Sums the rows of a srum-net report (read with every row kept).
pub fn aggregate(net: srum_net::Report, per: Period) -> Report {
    let mut findings = net.findings;
    let mut r = Report {
        schema: SCHEMA,
        state: net.state,
        source: net.source,
        size: net.size,
        sha256: net.sha256,
        sha256_after: net.sha256_after,
        unchanged: net.unchanged,
        catalog_complete: net.catalog_complete,
        map_state: net.map_state,
        time_reference: net.time_reference,
        period: per.name(),
        usage_state: net.usage.state,
        connectivity_state: net.connectivity.state,
        usage_rows_total: net.usage.rows_total,
        connectivity_rows_total: net.connectivity.rows_total,
        usage_ids: Ids::default(),
        connectivity_ids: Ids::default(),
        usage_key_repeated: 0,
        sent: Sum::default(),
        received: Sum::default(),
        connections: Connections {
            connected_seconds: "0".into(),
            seconds_rows: "0".into(),
            seconds_without_start: "0".into(),
            ..Connections::default()
        },
        checks: Vec::new(),
        intervals_total: 0,
        intervals: Vec::new(),
        intervals_cut: 0,
        joined_total: 0,
        joined: Vec::new(),
        joined_cut: 0,
        findings: Vec::new(),
    };
    if net.state == "rejected" {
        r.findings = findings;
        return r;
    }
    let (u, c) = (&net.usage, &net.connectivity);
    let mut intervals: BTreeMap<Option<u64>, Acc> = BTreeMap::new();
    let mut joined: BTreeMap<Cell, Acc> = BTreeMap::new();

    let (usage, usage_copies) =
        first_copies(&u.rows, |x: &UsageRow| x.ids.auto_inc_id, &mut r.usage_ids);
    let mut keys = HashSet::new();
    let mut no_time = 0u64;
    for x in usage {
        let b = bucket(&x.timestamp, per);
        no_time += u64::from(b.is_none());
        let key = (
            x.timestamp.ticks,
            x.ids.app_index,
            x.ids.user_index,
            x.interface_luid,
            x.l2_profile_id,
        );
        if !keys.insert(key) {
            r.usage_key_repeated += 1;
        }
        r.sent.add(&x.sent);
        r.received.add(&x.received);
        let i = intervals.entry(b).or_default();
        i.usage_rows += 1;
        i.sent.add(&x.sent);
        i.received.add(&x.received);
        i.apps.extend(x.ids.app_index);
        i.users.extend(x.ids.user_index);
        i.ifaces.extend(x.interface_luid);
        let j = joined
            .entry((b, x.interface_luid, x.l2_profile_id))
            .or_default();
        j.usage_rows += 1;
        j.sent.add(&x.sent);
        j.received.add(&x.received);
    }
    let (mut copies_sent, mut copies_recv) = (Sum::default(), Sum::default());
    for x in usage_copies {
        copies_sent.add(&x.sent);
        copies_recv.add(&x.received);
    }

    let (conn, conn_copies) = first_copies(
        &c.rows,
        |x: &ConnectionRow| x.ids.auto_inc_id,
        &mut r.connectivity_ids,
    );
    let conn_copies = conn_copies.len() as u64;
    let mut longest: BTreeMap<ConnKey, (u64, Option<i64>)> = BTreeMap::new();
    let (mut rows_sum, mut without_sum) = (0i128, 0i128);
    for x in conn {
        let b = bucket(&x.timestamp, per);
        no_time += u64::from(b.is_none());
        let secs = seconds(x);
        if secs.is_none() {
            *r.connections
                .duration_left_out
                .entry(x.connected.state)
                .or_default() += 1;
        }
        r.connections.rows += 1;
        let i = intervals.entry(b).or_default();
        i.conn_rows += 1;
        let j = joined
            .entry((b, x.interface_luid, x.l2_profile_id))
            .or_default();
        j.conn_rows += 1;
        match x.start.ticks.filter(|_| x.start.state == "ok") {
            Some(t) => {
                let k = (x.interface_luid, x.l2_profile_id, t);
                i.conns.insert(k);
                j.conns.insert(k);
                let e = longest.entry(k).or_default();
                e.0 += 1;
                e.1 = e.1.max(secs);
                rows_sum += i128::from(secs.unwrap_or(0));
            }
            None => {
                r.connections.rows_without_start += 1;
                without_sum += i128::from(secs.unwrap_or(0));
            }
        }
    }
    let n = &mut r.connections;
    n.distinct = longest.len() as u64;
    n.spanning = longest.values().filter(|v| v.0 > 1).count() as u64;
    let total: i128 = longest.values().map(|v| i128::from(v.1.unwrap_or(0))).sum();
    n.connected_seconds = total.to_string();
    n.seconds_rows = rows_sum.to_string();
    n.seconds_without_start = without_sum.to_string();

    // Checks over every interval and cell, before any is cut.
    let skip = u.rows_cut + c.rows_cut > 0;
    // A table that was not found has no sum text: nothing was read.
    let net_sum = |s: &str, copies: &Sum| {
        (if s.is_empty() { "0" } else { s })
            .parse::<u128>()
            .ok()
            .and_then(|v| v.checked_sub(copies.total))
    };
    let sum_i = |f: fn(&Acc) -> u128| intervals.values().map(f).sum::<u128>();
    let sum_j = |f: fn(&Acc) -> u128| joined.values().map(f).sum::<u128>();
    let usage_copies = r.usage_ids.repeated;
    r.checks = vec![
        check(
            "usage_rows",
            Some(u128::from(u.rows_total - usage_copies)),
            sum_i(|a| a.usage_rows.into()),
            sum_j(|a| a.usage_rows.into()),
            skip,
        ),
        check(
            "bytes_sent",
            net_sum(&u.summary.sent.sum, &copies_sent),
            sum_i(|a| a.sent.total),
            sum_j(|a| a.sent.total),
            skip,
        ),
        check(
            "bytes_received",
            net_sum(&u.summary.received.sum, &copies_recv),
            sum_i(|a| a.received.total),
            sum_j(|a| a.received.total),
            skip,
        ),
        check(
            "connectivity_rows",
            Some(u128::from(c.rows_total - conn_copies)),
            sum_i(|a| a.conn_rows.into()),
            sum_j(|a| a.conn_rows.into()),
            skip,
        ),
    ];

    r.intervals_total = intervals.len() as u64;
    r.intervals_cut = r.intervals_total.saturating_sub(INTERVALS_MAX as u64);
    let width = per.width().unwrap_or(0);
    let mut order: Vec<_> = intervals.into_iter().collect();
    order.sort_by_key(|(b, _)| (b.is_none(), *b));
    r.intervals = order
        .into_iter()
        .take(INTERVALS_MAX)
        .map(|(b, a)| Interval {
            time: time_state(b),
            start_utc: utc(b),
            end_utc: utc(b.map(|b| b + width)),
            usage_rows: a.usage_rows,
            sent: a.sent,
            received: a.received,
            apps: a.apps.len() as u64,
            users: a.users.len() as u64,
            interfaces: a.ifaces.len() as u64,
            connectivity_rows: a.conn_rows,
            connections: a.conns.len() as u64,
        })
        .collect();
    r.joined_total = joined.len() as u64;
    r.joined_cut = r.joined_total.saturating_sub(JOINED_MAX as u64);
    let mut order: Vec<_> = joined.into_iter().collect();
    order.sort_by_key(|(k, _)| (k.0.is_none(), *k));
    r.joined = order
        .into_iter()
        .take(JOINED_MAX)
        .map(|((b, luid, l2), a)| Joined {
            time: time_state(b),
            start_utc: utc(b),
            interface_luid: luid,
            l2_profile_id: l2,
            usage_rows: a.usage_rows,
            sent: a.sent,
            received: a.received,
            connectivity_rows: a.conn_rows,
            connections: a.conns.len() as u64,
        })
        .collect();

    notes(&r, no_time, skip, &mut findings);
    r.state = if has_anomaly(&findings) {
        "anomalies"
    } else if r.state == "partial" || skip || r.intervals_cut + r.joined_cut > 0 {
        "partial"
    } else {
        "ok"
    };
    r.findings = findings;
    r
}

fn notes(r: &Report, no_time: u64, skip: bool, findings: &mut Vec<Finding>) {
    for (name, ids) in [
        ("Network Data Usage", &r.usage_ids),
        ("Network Connectivity", &r.connectivity_ids),
    ] {
        if ids.repeated > 0 {
            findings.push(Finding::anomaly(
                "row_repeated",
                format!(
                    "Table {name}: {} rows repeat AutoIncId ({:?}); copies excluded from totals",
                    ids.repeated, ids.repeated_ids
                ),
            ));
        }
        if ids.without_id > 0 {
            findings.push(Finding::info(
                "row_without_id",
                format!(
                    "Table {name}: {} rows without AutoIncId (counted, without duplicate check)",
                    ids.without_id
                ),
            ));
        }
    }
    if r.usage_key_repeated > 0 {
        findings.push(Finding::info(
            "usage_key_repeated",
            format!(
                "{} usage rows have the same TimeStamp, AppId, UserId, InterfaceLuid and L2ProfileId as an earlier row (summed)",
                r.usage_key_repeated
            ),
        ));
    }
    if no_time > 0 {
        findings.push(Finding::info(
            "no_time",
            format!("{no_time} rows without a valid TimeStamp in a separate no_time interval"),
        ));
    }
    let n = &r.connections;
    if n.spanning > 0 {
        findings.push(Finding::info(
            "connection_spans_rows",
            format!(
                "{} connections have several rows; connection time counted once (largest ConnectedTime): {} s, sum over rows {} s",
                n.spanning, n.connected_seconds, n.seconds_rows
            ),
        ));
    }
    if n.rows_without_start > 0 {
        findings.push(Finding::info(
            "connection_without_start",
            format!(
                "{} connection rows without a valid ConnectStartTime (outside the connection count, {} s separately)",
                n.rows_without_start, n.seconds_without_start
            ),
        ));
    }
    if skip {
        findings.push(Finding::info(
            "rows_cut",
            format!(
                "Only the first {} rows of each table were summed; total checks skipped",
                srum_net::ROWS_MAX
            ),
        ));
    }
    if r.intervals_cut + r.joined_cut > 0 {
        findings.push(Finding::info(
            "intervals_cut",
            format!(
                "Shown {} of {} intervals and {} of {} cells of the joined view; the checks covered all",
                r.intervals.len(),
                r.intervals_total,
                r.joined.len(),
                r.joined_total
            ),
        ));
    }
    for c in r.checks.iter().filter(|c| c.state == "mismatch") {
        findings.push(Finding::anomaly(
            "aggregate_mismatch",
            format!(
                "Check {}: table {}, intervals {}, joined view {}",
                c.name, c.expected, c.intervals, c.joined
            ),
        ));
    }
}

/// SR-10: the network tables of a SRUM database copy per interval.
pub fn inspect(path: &Path, per: Period) -> Result<Report> {
    Ok(aggregate(srum_net::inspect(path, true)?, per))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::record::build::record;
    use crate::ese::sample;
    use crate::ese::srum_net::build::{
        CONN_COLS, Fixed, S, STAMP, STAMP_TICKS, USAGE_COLS, bytes, database, date, l, ll, null,
        standard,
    };

    const A: i64 = 0x0006_0000_0100_0000;
    const B: i64 = 0x0047_0000_0200_0000;
    const M: i64 = 60 * S;

    fn at(minutes: f64) -> Fixed {
        date(STAMP + minutes / 1440.0)
    }

    fn usage(
        id: Fixed,
        t: Fixed,
        app: i32,
        luid: i64,
        l2: i32,
        sent: Fixed,
        recv: Fixed,
    ) -> Vec<u8> {
        let user = if app == 1 { 3 } else { 4 };
        let f = vec![id, t, l(app), l(user), ll(luid), l(l2), l(0), sent, recv];
        record(&f, &[], &[])
    }

    fn absent(id: Fixed, t: Fixed, sent: Fixed) -> Vec<u8> {
        let f = vec![id, t, l(1), l(3), ll(A), l(0), l(0), sent];
        record(&f, &[], &[])
    }

    fn conn(id: i32, t: Fixed, luid: i64, l2: i32, secs: i32, start: Fixed) -> Vec<u8> {
        let f = vec![l(id), t, l(2), l(4), ll(luid), l(l2), l(secs), start, l(0)];
        record(&f, &[], &[])
    }

    /// The hand list: usage rows over three hours, two interfaces, missing
    /// and negative counters, a repeated AutoIncId, a row without id, one
    /// without TimeStamp and a repeated key; a connection over three rows.
    fn pages() -> Vec<Vec<u8>> {
        let u = vec![
            usage(l(1), at(0.0), 1, A, 0, ll(100), ll(1000)),
            usage(l(2), at(0.0), 2, A, 0, ll(200), ll(2000)),
            usage(l(3), at(0.0), 1, B, 5, ll(300), null(8)),
            absent(l(12), at(30.0), ll(5)),
            usage(l(4), at(60.0), 1, A, 0, ll(400), ll(4000)),
            usage(l(5), at(90.0), 1, B, 5, ll(-7), ll(5000)),
            usage(l(6), at(125.0), 1, A, 0, ll(600), ll(6000)),
            usage(l(6), at(125.0), 1, A, 0, ll(10_000), ll(10_000)),
            usage(l(8), at(125.0), 1, A, 0, ll(50), ll(60)),
            usage(l(10), null(8), 1, A, 0, ll(70), ll(80)),
            usage(null(4), at(150.0), 2, B, 5, ll(90), ll(0)),
        ];
        let start = STAMP_TICKS - 10 * M;
        let c = vec![
            conn(1, at(0.0), B, 5, 600, ll(start)),
            conn(2, at(60.0), B, 5, 4200, ll(start)),
            conn(3, at(120.0), B, 5, 7800, ll(start)),
            conn(4, at(60.0), A, 0, 100, ll(STAMP_TICKS + 60 * M - 100 * S)),
            conn(5, at(120.0), A, 0, 50, null(8)),
            conn(6, null(8), A, 0, 30, ll(STAMP_TICKS - 30 * S)),
        ];
        database(Some((USAGE_COLS, u)), Some((CONN_COLS, c)))
    }

    fn run(tag: &str, pages: &[Vec<u8>], per: Period) -> Report {
        let d = sample::dir(tag);
        let p = sample::write(&d, "SRUDB.dat", &bytes(pages));
        inspect(&p, per).unwrap()
    }

    fn net(tag: &str, pages: &[Vec<u8>]) -> srum_net::Report {
        let d = sample::dir(tag);
        let p = sample::write(&d, "SRUDB.dat", &bytes(pages));
        srum_net::inspect(&p, true).unwrap()
    }

    fn codes(r: &Report) -> Vec<&str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    fn left(pairs: &[(&'static str, u64)]) -> BTreeMap<&'static str, u64> {
        pairs.iter().copied().collect()
    }

    #[test]
    fn hours_match_the_hand_list() {
        let r = run("srum-agg-hour", &pages(), Period::Hour);
        assert_eq!(r.schema, SCHEMA);
        assert_eq!(r.period, "hour");
        let t: Vec<_> = r
            .intervals
            .iter()
            .map(|i| {
                (
                    i.start_utc.as_deref(),
                    i.usage_rows,
                    i.sent.sum.as_str(),
                    i.received.sum.as_str(),
                    i.connectivity_rows,
                    i.connections,
                )
            })
            .collect();
        assert_eq!(
            t,
            [
                (Some("2025-12-18T12:00:00.0000000Z"), 4, "605", "3000", 1, 1),
                (Some("2025-12-18T13:00:00.0000000Z"), 2, "400", "9000", 2, 2),
                (Some("2025-12-18T14:00:00.0000000Z"), 3, "740", "6060", 2, 1),
                (None, 1, "70", "80", 1, 1),
            ]
        );
        let h12 = &r.intervals[0];
        assert_eq!(h12.end_utc.as_deref(), Some("2025-12-18T13:00:00.0000000Z"));
        assert_eq!((h12.apps, h12.users, h12.interfaces), (2, 2, 2));
        assert_eq!(h12.sent.summed, 4);
        assert_eq!(h12.received.left_out, left(&[("absent", 1), ("null", 1)]));
        assert_eq!(r.intervals[1].sent.left_out, left(&[("negative", 1)]));
        assert_eq!(r.intervals[3].time, "no_time");
        assert_eq!(
            (r.sent.sum.as_str(), r.received.sum.as_str()),
            ("1815", "18140")
        );
        // The deleted row (1 << 40 bytes) and the repeated copy are not in.
        assert_eq!(r.usage_rows_total, 11);
        assert_eq!(
            r.usage_ids,
            Ids {
                repeated: 1,
                repeated_ids: vec![6],
                without_id: 1
            }
        );
        assert_eq!(r.usage_key_repeated, 1);
        assert!(r.checks.iter().all(|c| c.state == "ok"), "{:?}", r.checks);
        let sent = r.checks.iter().find(|c| c.name == "bytes_sent").unwrap();
        assert_eq!(
            (sent.expected.as_str(), sent.joined.as_str()),
            ("1815", "1815")
        );
        // A negative counter stays an anomaly of srum-net.
        assert_eq!(r.state, "anomalies");
        let c = codes(&r);
        for code in [
            "counter_negative",
            "row_repeated",
            "row_without_id",
            "usage_key_repeated",
            "no_time",
            "connection_spans_rows",
            "connection_without_start",
        ] {
            assert!(c.contains(&code), "{code}: {c:?}");
        }
        assert!(!c.contains(&"aggregate_mismatch"));
        assert!(r.unchanged);
    }

    #[test]
    fn joined_view_counts_each_row_once() {
        let r = run("srum-agg-joined", &pages(), Period::Hour);
        let j: Vec<_> = r
            .joined
            .iter()
            .map(|j| {
                (
                    j.start_utc.as_deref().map(|s| &s[11..13]),
                    j.interface_luid,
                    j.l2_profile_id,
                    j.usage_rows,
                    j.sent.sum.as_str(),
                    j.received.sum.as_str(),
                    j.connectivity_rows,
                    j.connections,
                )
            })
            .collect();
        assert_eq!(
            j,
            [
                (Some("12"), Some(A), Some(0), 3, "305", "3000", 0, 0),
                (Some("12"), Some(B), Some(5), 1, "300", "0", 1, 1),
                (Some("13"), Some(A), Some(0), 1, "400", "4000", 1, 1),
                (Some("13"), Some(B), Some(5), 1, "0", "5000", 1, 1),
                (Some("14"), Some(A), Some(0), 2, "650", "6060", 1, 0),
                (Some("14"), Some(B), Some(5), 1, "90", "0", 1, 1),
                (None, Some(A), Some(0), 1, "70", "80", 1, 1),
            ]
        );
        let usage: u64 = r.joined.iter().map(|j| j.usage_rows).sum();
        let conn: u64 = r.joined.iter().map(|j| j.connectivity_rows).sum();
        assert_eq!((usage, conn), (10, 6));
        let n = &r.connections;
        assert_eq!((n.rows, n.distinct, n.spanning), (6, 3, 1));
        assert_eq!(n.connected_seconds, "7930");
        assert_eq!(n.seconds_rows, "12730");
        assert_eq!(
            (n.rows_without_start, n.seconds_without_start.as_str()),
            (1, "50")
        );
        assert!(n.duration_left_out.is_empty());
    }

    #[test]
    fn record_and_day_periods() {
        let r = run("srum-agg-record", &pages(), Period::Record);
        let starts: Vec<_> = r.intervals.iter().map(|i| i.start_utc.clone()).collect();
        let at = |m: i64| crate::clock::utc((STAMP_TICKS + m * M) as u64).ok();
        assert_eq!(
            starts,
            [
                at(0),
                at(30),
                at(60),
                at(90),
                at(120),
                at(125),
                at(150),
                None
            ]
        );
        assert_eq!(r.intervals[0].end_utc, r.intervals[0].start_utc);
        assert!(r.checks.iter().all(|c| c.state == "ok"));
        let r = run("srum-agg-day", &pages(), Period::Day);
        assert_eq!(r.intervals.len(), 2);
        let d = &r.intervals[0];
        assert_eq!(d.start_utc.as_deref(), Some("2025-12-18T00:00:00.0000000Z"));
        assert_eq!(d.end_utc.as_deref(), Some("2025-12-19T00:00:00.0000000Z"));
        assert_eq!((d.usage_rows, d.sent.sum.as_str()), (9, "1745"));
        assert_eq!((d.connectivity_rows, d.connections), (5, 2));
        assert_eq!(Period::parse("hour"), Some(Period::Hour));
        assert_eq!(Period::parse("week"), None);
    }

    #[test]
    fn a_wrong_total_or_cut_rows_are_reported() {
        let mut n = net("srum-agg-mismatch", &pages());
        n.usage.summary.sent.sum = "99999".into();
        let r = aggregate(n, Period::Hour);
        let c = r.checks.iter().find(|c| c.name == "bytes_sent").unwrap();
        assert_eq!(c.state, "mismatch");
        assert!(codes(&r).contains(&"aggregate_mismatch"));
        assert_eq!(r.state, "anomalies");
        let mut n = net("srum-agg-cut", &standard());
        n.usage.rows.pop();
        n.usage.rows_cut = 1;
        let r = aggregate(n, Period::Hour);
        assert!(r.checks.iter().all(|c| c.state == "skipped"));
        assert!(codes(&r).contains(&"rows_cut"));
        assert_eq!(r.state, "partial");
    }

    #[test]
    fn standard_missing_and_rejected_databases() {
        let r = run("srum-agg-std", &standard(), Period::Hour);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.intervals.len(), 1);
        assert_eq!(r.intervals[0].usage_rows, 4);
        assert!(r.checks.iter().all(|c| c.state == "ok"));
        let r = run("srum-agg-none", &database(None, None), Period::Hour);
        assert_eq!(r.state, "partial");
        assert!(r.intervals.is_empty());
        assert_eq!(r.usage_state, "missing");
        let d = sample::dir("srum-agg-zero");
        let p = sample::write(&d, "SRUDB.dat", &[0u8; 9000]);
        let r = inspect(&p, Period::Hour).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.checks.is_empty());
    }
}
