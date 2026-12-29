//! SR-08: energy and push notification records of a SRUM database copy,
//! and an inventory of every table of the copy.
//!
//! Four provider tables are read, each on its own:
//! {FEE4E14F-…} (energyprov.dll, battery states), {FEE4E14F-…}LT (the
//! long-term energy record), {D10CA2FE-…FA86} (wpnsruprov.dll, push
//! notifications) and {DA73FB89-…} (eeprov.dll, Energy Estimator). The
//! energy table and its long-term table stay apart: their AutoIncId
//! values are separate counters, so rows are neither merged nor
//! renumbered. Codes (StateTransition, NotificationType, NetworkType)
//! and ConfigurationHash are kept as stored and counted per value; they
//! are not summed. Capacities, charge level and cycle count are levels:
//! minimum and maximum, no sum. Only durations, energies and PayloadSize
//! are summed. The Energy Estimator BinaryData is not described in the
//! sources, so it is kept as length, SHA-256 and the first bytes in hex,
//! without decoding.
//!
//! The inventory lists every table of the catalog (ESE system tables
//! MSys* left out) with its columns and row count, and says which DiFiro
//! command reads its records. A provider table DiFiro does not read stays
//! in the inventory as "inventory_only"; it is never dropped.
//!
//! Format sources: Joachim Metz, "System Resource Usage Monitor (SRUM)
//! database", github.com/libyal/esedb-kb, documentation/System Resource
//! Usage Monitor (SRUM).asciidoc, commit 7308a33 (GNU FDL 1.3), read
//! 2026-12-18 as a description: the columns of {FEE4E14F-…},
//! {FEE4E14F-…}LT, {D10CA2FE-…FA86} and {DA73FB89-…} with their types.
//! The source gives no unit for the times, energies and capacities and
//! no format for EventTimestamp (64-bit signed). Eric Zimmerman,
//! SrumECmd (MIT), SrumData/Srum.cs, read 2026-12-18 as a description:
//! it reads EventTimestamp as a FILETIME, as DiFiro does; its merging of
//! the two energy tables and renumbering of AutoIncId are deliberately
//! not followed. No code was copied.
use super::record::{ColumnDef, Field};
use super::srum::{self, Counts};
use super::srum_net::{
    self as net, Cols, Keep, LONG, LONGLONG, Table, Time, field, ids, locate, time,
};
use super::tables::{self, Catalog, Tree, coltyp_name, column_defs, read_catalog, walk};
use super::{has_anomaly, header, hex, i32_at, logs, page::SMALL_MAX, u32_at, u64_at};
use crate::Result;
use crate::evtx::Finding;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA: &str = "difiro.srum-energy/1";
pub const ENERGY_TABLE: &str = "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}";
pub const ENERGY_LT_TABLE: &str = "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT";
pub const PUSH_TABLE: &str = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}";
pub const ESTIMATOR_TABLE: &str = "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}";
pub const SAMPLES: usize = net::SAMPLES;
pub const ROWS_MAX: usize = net::ROWS_MAX;
/// Values listed per code or hash column.
pub const DISTINCT_MAX: usize = 100;
/// Leading bytes of BinaryData shown in hex.
pub const BLOB_HEX: usize = 64;
pub const TIME_REFERENCE: &str = "TimeStamp: OLE date read as UTC; EventTimestamp: 64-bit number read as FILETIME UTC (as SrumECmd reads it; esedb-kb gives no format)";

const U_TIME: &str = "time; the source gives no unit, raw value";
const U_ENERGY: &str = "energy; the source gives no unit, raw value";
const U_CAP: &str = "capacity or charge level; the source gives no unit, raw value";
const U_CODE: &str = "code; the source does not describe the meanings, raw value";

/// Which DiFiro command reads the records of a table.
const READERS: &[(&str, &str)] = &[
    (srum::MAP_TABLE, "srum-ids"),
    (net::USAGE_TABLE, "srum-net"),
    (net::CONNECTIVITY_TABLE, "srum-net"),
    (super::srum_app::APP_TABLE, "srum-app"),
    (ENERGY_TABLE, "srum-energy"),
    (ENERGY_LT_TABLE, "srum-energy"),
    (PUSH_TABLE, "srum-energy"),
    (ESTIMATOR_TABLE, "srum-energy"),
];

/// What a column holds and how it is summed up.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Kind {
    /// Summed: durations, energies, sizes. Below zero is an anomaly.
    Count,
    /// Minimum and maximum, no sum. Below zero is an anomaly.
    Level,
    /// Counted per value, never summed; any sign is valid.
    Code,
    /// Counted per value, shown in hex; any sign is valid.
    Hash,
    /// A FILETIME.
    Filetime,
    /// Binary data, not decoded.
    Blob,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Count => "count",
            Kind::Level => "level",
            Kind::Code => "code",
            Kind::Hash => "hash",
            Kind::Filetime => "filetime",
            Kind::Blob => "binary",
        }
    }
}

/// Column name, kind, 64-bit, unit.
pub(super) type Spec = &'static [(&'static str, Kind, bool, &'static str)];

pub(super) const ENERGY: Spec = &[
    ("EventTimestamp", Kind::Filetime, true, "FILETIME (UTC)"),
    ("StateTransition", Kind::Code, false, U_CODE),
    ("DesignedCapacity", Kind::Level, false, U_CAP),
    ("FullChargedCapacity", Kind::Level, false, U_CAP),
    ("ChargeLevel", Kind::Level, false, U_CAP),
    ("CycleCount", Kind::Level, false, "number of charge cycles"),
    (
        "ConfigurationHash",
        Kind::Hash,
        true,
        "configuration hash; raw value",
    ),
];

const ENERGY_LT: Spec = &[
    ("ActiveAcTime", Kind::Count, false, U_TIME),
    ("CsAcTime", Kind::Count, false, U_TIME),
    ("ActiveDcTime", Kind::Count, false, U_TIME),
    ("CsDcTime", Kind::Count, false, U_TIME),
    ("ActiveDischargeTime", Kind::Count, false, U_TIME),
    ("CsDischargeTime", Kind::Count, false, U_TIME),
    ("ActiveEnergy", Kind::Count, false, U_ENERGY),
    ("CsEnergy", Kind::Count, false, U_ENERGY),
    ("DesignedCapacity", Kind::Level, false, U_CAP),
    ("FullChargedCapacity", Kind::Level, false, U_CAP),
    ("CycleCount", Kind::Level, false, "number of charge cycles"),
    (
        "ConfigurationHash",
        Kind::Hash,
        true,
        "configuration hash; raw value",
    ),
];

pub(super) const PUSH: Spec = &[
    ("NotificationType", Kind::Code, false, U_CODE),
    (
        "PayloadSize",
        Kind::Count,
        false,
        "bytes according to the column name; the source gives no unit",
    ),
    ("NetworkType", Kind::Code, false, U_CODE),
];

const ESTIMATOR: Spec = &[(
    "BinaryData",
    Kind::Blob,
    false,
    "binary data not described in the source; length, SHA-256 and beginning in hex, not decoded",
)];

/// One value of one row.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Cell {
    /// Numbers: "value", "zero", "null", "absent" (the record ends before
    /// the field), "negative" (a count or level below zero),
    /// "unreadable", "no_column" or "wrong_type" (the column has a type
    /// the sources do not describe; not read). EventTimestamp: "ok",
    /// "zero", "null", "absent", "negative", "out_of_range", "unreadable",
    /// "no_column" or "wrong_type".
    /// BinaryData also "separated" (kept in the long-value tree; only its
    /// identifier is shown, the data are not read).
    pub state: &'static str,
    /// The stored number in decimal, as signed or unsigned as the column.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc: Option<String>,
    /// A hash in hex, the leading bytes of binary data or the raw bytes of
    /// a value that could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip)]
    n: Option<i128>,
}

/// One column of one table, over all rows.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Stat {
    pub column: Option<u32>,
    pub coltyp: Option<u32>,
    /// "count", "level", "code", "hash", "filetime" or "binary".
    pub kind: &'static str,
    pub unit: &'static str,
    /// Cell states and their counts.
    pub states: BTreeMap<&'static str, u64>,
    /// Smallest and largest value read: a number, a UTC time or a length.
    pub min: Option<String>,
    pub max: Option<String>,
    /// Sum of the read values as decimal text: counts, and the total
    /// length of binary data. None for levels, codes, hashes and times.
    pub sum: Option<String>,
    /// Values and their counts (codes and hashes), at most DISTINCT_MAX.
    pub distinct: BTreeMap<String, u64>,
    /// Rows whose value did not fit in `distinct`.
    pub distinct_cut: u64,
    #[serde(skip)]
    lo: Option<i128>,
    #[serde(skip)]
    hi: Option<i128>,
    #[serde(skip)]
    total: i128,
}

impl Stat {
    fn add(&mut self, c: &Cell, kind: Kind) {
        *self.states.entry(c.state).or_default() += 1;
        if kind == Kind::Filetime {
            if let Some(u) = c.utc.as_ref().filter(|_| c.state == "ok") {
                // ISO text of fixed width: text order is time order.
                if self.min.as_ref().is_none_or(|m| u < m) {
                    self.min = Some(u.clone());
                }
                if self.max.as_ref().is_none_or(|m| u > m) {
                    self.max = Some(u.clone());
                }
            }
            return;
        }
        let Some(n) = c.n.filter(|_| matches!(c.state, "value" | "zero")) else {
            return;
        };
        self.lo = Some(self.lo.map_or(n, |l| l.min(n)));
        self.hi = Some(self.hi.map_or(n, |h| h.max(n)));
        self.total += n;
        if matches!(kind, Kind::Code | Kind::Hash) {
            let key = match kind {
                Kind::Hash => c.hex.clone().unwrap_or_default(),
                _ => n.to_string(),
            };
            if let Some(v) = self.distinct.get_mut(&key) {
                *v += 1;
            } else if self.distinct.len() < DISTINCT_MAX {
                self.distinct.insert(key, 1);
            } else {
                self.distinct_cut += 1;
            }
        }
    }

    fn finish(&mut self, kind: Kind) {
        if kind == Kind::Filetime {
            return;
        }
        (self.min, self.max) = (
            self.lo.map(|n| n.to_string()),
            self.hi.map(|n| n.to_string()),
        );
        if matches!(kind, Kind::Count | Kind::Blob) {
            self.sum = Some(self.total.to_string());
        }
    }

    fn count(&self, state: &str) -> u64 {
        self.states.get(state).copied().unwrap_or(0)
    }
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Row {
    #[serde(flatten)]
    pub ids: srum::Sample,
    pub timestamp: Time,
    /// Cells by column name.
    pub values: BTreeMap<&'static str, Cell>,
}

/// Column statistics by column name.
pub type Summary = BTreeMap<&'static str, Stat>;

/// One column of an inventory table.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct InventoryColumn {
    pub id: u32,
    pub name: String,
    pub coltyp: u32,
    pub type_name: &'static str,
}

/// One table of the copy.
#[derive(Serialize, Debug, Clone, Default)]
pub struct InventoryTable {
    /// Name as stored in the catalog.
    pub name: String,
    pub objid: u32,
    /// "provider" (a name in braces), "map", "checkpoint" or "other".
    pub role: &'static str,
    /// In the built-in list of SRUM tables.
    pub known: bool,
    pub description: Option<String>,
    /// DiFiro command that reads its records.
    pub reader: Option<&'static str>,
    /// "parsed" (records read here), "read_elsewhere" (by `reader`) or
    /// "inventory_only" (DiFiro does not read its records).
    pub state: &'static str,
    /// "rows", "empty", "rows_partial" or "unreadable".
    pub rows_state: &'static str,
    pub rows: u64,
    pub tree: Tree,
    pub columns: Vec<InventoryColumn>,
}

/// The list of known tables used for the inventory.
#[derive(Serialize, Debug, Clone, Default)]
pub struct RuleSet {
    pub name: String,
    pub version: String,
    pub sha256: String,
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
    /// False: the inventory may miss tables.
    pub catalog_complete: bool,
    /// State of SruDbIdMapTable, as in srum-ids.
    pub map_state: &'static str,
    pub time_reference: &'static str,
    pub energy: Table<Row, Summary>,
    pub energy_long_term: Table<Row, Summary>,
    pub push_notifications: Table<Row, Summary>,
    pub energy_estimator: Table<Row, Summary>,
    pub inventory: Vec<InventoryTable>,
    pub rules: RuleSet,
    pub findings: Vec<Finding>,
}

fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

fn number(v: &[u8], wide: bool, unsigned: bool) -> i128 {
    match (wide, unsigned) {
        (true, true) => i128::from(u64_at(v, 0)),
        (true, false) => i128::from(u64_at(v, 0) as i64),
        (false, true) => i128::from(u32_at(v, 0)),
        (false, false) => i128::from(i32_at(v, 0)),
    }
}

fn cell(f: Option<Field>, kind: Kind, wide: bool, unsigned: bool, none: &'static str) -> Cell {
    let with = |state| Cell {
        state,
        ..Cell::default()
    };
    let Some(f) = f else {
        return with(none);
    };
    match (kind, f) {
        (Kind::Filetime, f) => {
            let t = time(Some(f), false);
            let raw = !matches!(t.state, "ok" | "zero");
            Cell {
                number: t.number,
                utc: t.utc,
                hex: t.raw_hex.filter(|_| raw),
                ..with(t.state)
            }
        }
        (_, Field::Null) => with("null"),
        (_, Field::Absent) => with("absent"),
        (Kind::Blob, Field::Value(v)) => {
            let n = v.len() as u64;
            Cell {
                length: Some(n),
                sha256: Some(sha(&v)),
                hex: Some(hex(&v[..v.len().min(BLOB_HEX)])),
                n: Some(i128::from(n)),
                ..with(if v.is_empty() { "zero" } else { "value" })
            }
        }
        (Kind::Blob, Field::Separated(lid)) => Cell {
            hex: Some(hex(&lid)),
            ..with("separated")
        },
        (_, Field::Value(v)) if v.len() == if wide { 8 } else { 4 } => {
            let n = number(&v, wide, unsigned);
            let state = if n == 0 {
                "zero"
            } else if n < 0 && matches!(kind, Kind::Count | Kind::Level) {
                "negative"
            } else {
                "value"
            };
            Cell {
                number: Some(n.to_string()),
                hex: (kind == Kind::Hash).then(|| format!("0x{:016X}", u64_at(&v, 0))),
                n: Some(n),
                ..with(state)
            }
        }
        (_, other) => Cell {
            hex: net::raw(&other),
            ..with("unreadable")
        },
    }
}

/// Name, kind, 64-bit, the column if read, the cell state without it.
type Found = Vec<(&'static str, Kind, bool, Option<ColumnDef>, &'static str)>;

pub(super) fn read_table(
    c: &mut Catalog,
    res: &srum::Resolver,
    large: bool,
    keep: Keep,
    name: &str,
    spec: Spec,
    findings: &mut Vec<Finding>,
) -> Result<Table<Row, Summary>> {
    let (mut t, o) = locate(c, name, findings);
    let Some(o) = o else {
        return Ok(t);
    };
    let mut cols = Cols {
        defs: column_defs(&c.objects, o.id),
        table: &o.name,
        list: Vec::new(),
    };
    let base = cols.base(findings);
    let mut list: Found = Vec::new();
    for &(n, kind, wide, unit) in spec {
        let types: &[u32] = match kind {
            Kind::Blob => &[9, 11],
            _ if wide => LONGLONG,
            _ => LONG,
        };
        let d = cols.get(n, types, findings);
        let found = cols.list.last().cloned().unwrap_or_default();
        let none = match found.state {
            "wrong_type" => "wrong_type",
            _ => "no_column",
        };
        t.summary.insert(
            n,
            Stat {
                column: found.id,
                coltyp: found.coltyp,
                kind: kind.name(),
                unit,
                ..Stat::default()
            },
        );
        list.push((n, kind, wide, d, none));
    }
    t.columns = cols.list;
    let what = format!("Table {}", o.name);
    let tree = walk(
        &mut c.db,
        &what,
        o.coltyp_or_fdp,
        o.id,
        findings,
        &mut |b: &[u8]| {
            let mut values = BTreeMap::new();
            for (n, kind, wide, d, none) in &list {
                let f = field(b, d, large);
                let v = cell(f, *kind, *wide, net::unsigned(d), none);
                if let Some(s) = t.summary.get_mut(n) {
                    s.add(&v, *kind);
                }
                values.insert(*n, v);
            }
            let row = Row {
                ids: ids(b, &base, res, large, &mut t),
                timestamp: time(field(b, &base.stamp, large), true),
                values,
            };
            *t.timestamps.entry(row.timestamp.state).or_default() += 1;
            t.rows_total += 1;
            keep.add(&mut t.rows, row);
        },
    )?;
    net::close(&mut t, tree, keep, findings);
    for (n, kind, _, _, _) in &list {
        if let Some(s) = t.summary.get_mut(n) {
            s.finish(*kind);
        }
    }
    let of = |kinds: &[Kind], state: &str| -> (u64, Vec<&str>) {
        let mut total = 0;
        let mut names = Vec::new();
        for (n, kind, _, _, _) in &list {
            let k = t.summary.get(n).map_or(0, |s| s.count(state));
            if k > 0 && kinds.contains(kind) {
                total += k;
                names.push(*n);
            }
        }
        (total, names)
    };
    let numbers = [Kind::Count, Kind::Level];
    let (neg, names) = of(&numbers, "negative");
    if neg > 0 {
        findings.push(Finding::anomaly(
            "counter_negative",
            format!(
                "Table {}: {neg} negative counter or level values ({})",
                o.name,
                names.join(", ")
            ),
        ));
    }
    let all = [
        Kind::Count,
        Kind::Level,
        Kind::Code,
        Kind::Hash,
        Kind::Filetime,
        Kind::Blob,
    ];
    let (bad, names) = of(&all, "unreadable");
    if bad > 0 {
        findings.push(Finding::anomaly(
            "counter_unreadable",
            format!(
                "Table {}: {bad} values could not be read ({})",
                o.name,
                names.join(", ")
            ),
        ));
    }
    let (late, _) = of(&[Kind::Filetime], "out_of_range");
    let (before, _) = of(&[Kind::Filetime], "negative");
    if late + before > 0 {
        findings.push(Finding::anomaly(
            "event_time_invalid",
            format!(
                "Table {}: {} EventTimestamp values are not a valid FILETIME",
                o.name,
                late + before
            ),
        ));
    }
    let (null, _) = of(&all, "null");
    let (absent, _) = of(&all, "absent");
    if null + absent > 0 {
        findings.push(Finding::info(
            "counter_missing_value",
            format!(
                "Table {}: {null} NULL values and {absent} fields before which the record ends; not counted as zeros",
                o.name
            ),
        ));
    }
    let (sep, _) = of(&[Kind::Blob], "separated");
    if sep > 0 {
        findings.push(Finding::info(
            "blob_separated",
            format!(
                "Table {}: {sep} BinaryData values are in the long value tree; only their identifier is given",
                o.name
            ),
        ));
    }
    Ok(t)
}

fn reader(name: &str) -> Option<&'static str> {
    READERS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, r)| r)
}

fn role(name: &str) -> &'static str {
    if name.starts_with('{') {
        "provider"
    } else if name.eq_ignore_ascii_case(srum::MAP_TABLE) {
        "map"
    } else if name.eq_ignore_ascii_case("SruDbCheckpointTable") {
        "checkpoint"
    } else {
        "other"
    }
}

/// Every table of the catalog except the ESE system tables. Tables read
/// here take their tree from `parsed`; the others are walked for their
/// row count only.
fn inventory(
    c: &mut Catalog,
    parsed: &[(Option<u32>, Option<Tree>)],
    known: &tables::ExpectedSet,
    findings: &mut Vec<Finding>,
) -> Result<Vec<InventoryTable>> {
    let objects: Vec<_> = c
        .objects
        .iter()
        .filter(|o| o.kind == 1 && !o.name.starts_with("MSys"))
        .cloned()
        .collect();
    let mut out = Vec::new();
    for o in objects {
        let reader = reader(&o.name);
        let here = parsed
            .iter()
            .find(|(id, _)| *id == Some(o.id))
            .and_then(|(_, t)| t.clone());
        let state = match (reader, &here) {
            (_, Some(_)) => "parsed",
            (Some(_), None) => "read_elsewhere",
            (None, None) => "inventory_only",
        };
        let tree = match here {
            Some(t) => t,
            None => {
                let what = format!("Table {} (inventory)", o.name);
                walk(
                    &mut c.db,
                    &what,
                    o.coltyp_or_fdp,
                    o.id,
                    findings,
                    &mut |_| {},
                )?
            }
        };
        let entry = known
            .entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(&o.name));
        let t = InventoryTable {
            role: role(&o.name),
            known: entry.is_some(),
            description: entry.map(|e| e.description.clone()),
            reader,
            state,
            rows_state: srum::tree_state(&tree),
            rows: tree.rows,
            columns: column_defs(&c.objects, o.id)
                .into_iter()
                .map(|d| InventoryColumn {
                    id: d.id,
                    type_name: coltyp_name(d.coltyp),
                    coltyp: d.coltyp,
                    name: d.name,
                })
                .collect(),
            tree,
            name: o.name.clone(),
            objid: o.id,
        };
        if t.role == "provider" && t.state == "inventory_only" {
            let (code, what) = if t.known {
                ("provider_inventory_only", "described in sources")
            } else {
                (
                    "provider_unknown",
                    "not in the built-in list of SRUM tables",
                )
            };
            findings.push(Finding::info(
                code,
                format!(
                    "Provider table {} ({what}, {} rows, {} columns): DiFiro does not read its records; it stays in the inventory",
                    t.name,
                    t.rows,
                    t.columns.len()
                ),
            ));
        }
        out.push(t);
    }
    Ok(out)
}

fn partial(r: &Report) -> bool {
    let tables = [
        &r.energy,
        &r.energy_long_term,
        &r.push_notifications,
        &r.energy_estimator,
    ];
    r.map_state != "read"
        || !r.catalog_complete
        || tables.iter().any(|t| {
            let (app, user): (&Counts, &Counts) = (&t.app, &t.user);
            !matches!(t.state, "rows" | "empty")
                || t.columns.iter().any(|c| c.state == "missing")
                || app.undecoded + app.unresolved + user.undecoded + user.unresolved > 0
        })
}

/// SR-08: energy, long-term energy, push notification and Energy
/// Estimator records of a SRUM database copy, each table apart, and an
/// inventory of all its tables. `all` lists up to `ROWS_MAX` rows per
/// table instead of `SAMPLES`.
pub fn inspect(path: &Path, all: bool) -> Result<Report> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(logs::not_file());
    }
    let known = tables::load_expected(tables::BUILTIN.as_bytes(), "builtin", "")?;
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
        energy: Table::default(),
        energy_long_term: Table::default(),
        push_notifications: Table::default(),
        energy_estimator: Table::default(),
        inventory: Vec::new(),
        rules: RuleSet {
            name: known.name.clone(),
            version: known.version.clone(),
            sha256: known.sha256.clone(),
        },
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
        let f = &mut findings;
        r.energy = read_table(&mut c, &res, large, keep, ENERGY_TABLE, ENERGY, f)?;
        r.energy_long_term = read_table(&mut c, &res, large, keep, ENERGY_LT_TABLE, ENERGY_LT, f)?;
        r.push_notifications = read_table(&mut c, &res, large, keep, PUSH_TABLE, PUSH, f)?;
        r.energy_estimator = read_table(&mut c, &res, large, keep, ESTIMATOR_TABLE, ESTIMATOR, f)?;
        let parsed: Vec<_> = [
            &r.energy,
            &r.energy_long_term,
            &r.push_notifications,
            &r.energy_estimator,
        ]
        .iter()
        .map(|t| (t.objid, t.tree.clone()))
        .collect();
        r.inventory = inventory(&mut c, &parsed, &known, &mut findings)?;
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
    //! A synthetic SRUM database with the map, the four tables read here,
    //! a network table read by srum-net, a provider table described in
    //! the sources but not read, and a provider table nobody knows.
    use super::super::page::NODE_DELETED;
    use super::super::record::build::record;
    use super::super::srum::build::standard_map;
    use super::super::srum_net::build::{Col, Fixed, STAMP, STAMP_TICKS, date, l, ll, null};
    use super::super::tables::CATALOG_OBJID;
    use super::super::tables::build::{catalog_row, file, leaf};
    use super::*;

    pub const BASE: &[Col] = &[
        (1, 4, 4, b"AutoIncId"),
        (2, 8, 8, b"TimeStamp"),
        (3, 4, 4, b"AppId"),
        (4, 4, 4, b"UserId"),
    ];
    pub const ENERGY_COLS: &[Col] = &[
        (5, 15, 8, b"EventTimestamp"),
        (6, 4, 4, b"StateTransition"),
        (7, 4, 4, b"DesignedCapacity"),
        (8, 4, 4, b"FullChargedCapacity"),
        (9, 4, 4, b"ChargeLevel"),
        (10, 4, 4, b"CycleCount"),
        (11, 15, 8, b"ConfigurationHash"),
    ];
    pub const LT_COLS: &[Col] = &[
        (5, 4, 4, b"ActiveAcTime"),
        (6, 4, 4, b"CsAcTime"),
        (7, 4, 4, b"ActiveDcTime"),
        (8, 4, 4, b"CsDcTime"),
        (9, 4, 4, b"ActiveDischargeTime"),
        (10, 4, 4, b"CsDischargeTime"),
        (11, 4, 4, b"ActiveEnergy"),
        (12, 4, 4, b"CsEnergy"),
        (13, 4, 4, b"DesignedCapacity"),
        (14, 4, 4, b"FullChargedCapacity"),
        (15, 4, 4, b"CycleCount"),
        (16, 15, 8, b"ConfigurationHash"),
    ];
    pub const PUSH_COLS: &[Col] = &[
        (5, 4, 4, b"NotificationType"),
        (6, 4, 4, b"PayloadSize"),
        (7, 4, 4, b"NetworkType"),
    ];
    pub const ESTIMATOR_COLS: &[Col] = &[(128, 9, 0, b"BinaryData")];
    pub const MYSTERY: &str = "{0BADF00D-0000-4000-8000-000000000001}";
    pub const TIMELINE: &str = "{5C8CF1C7-7257-4F13-B223-970EF5939312}";
    pub const HASH: i64 = -0x0123_4567_89AB_CDEF;

    fn base(id: i32) -> Vec<Fixed> {
        vec![l(id), date(STAMP), l(1), l(3)]
    }

    /// A row of `fixed` after the four base columns; `cut` drops the last.
    pub fn row(id: i32, fixed: Vec<Fixed>, cut: usize) -> Vec<u8> {
        let mut f = base(id);
        f.extend(fixed);
        f.truncate(f.len() - cut);
        record(&f, &[], &[])
    }

    pub fn energy_rows() -> Vec<Vec<u8>> {
        vec![
            row(
                1,
                vec![
                    ll(STAMP_TICKS),
                    l(1),
                    l(50_000),
                    l(48_000),
                    l(30_000),
                    l(12),
                    ll(HASH),
                ],
                0,
            ),
            row(
                2,
                vec![ll(0), l(2), l(50_000), l(47_000), l(0), null(4), ll(5)],
                0,
            ),
            // Ends before CycleCount and ConfigurationHash.
            row(
                3,
                vec![
                    ll(STAMP_TICKS + 36_000_000_000),
                    l(1),
                    l(50_000),
                    l(46_000),
                    l(45_000),
                    l(0),
                    ll(0),
                ],
                2,
            ),
        ]
    }

    /// Ids 1 and 2 again: a separate counter, not the energy table's.
    pub fn lt_rows() -> Vec<Vec<u8>> {
        let lt = |id, n: i32, cs: Fixed| {
            row(
                id,
                vec![
                    l(n),
                    l(n + 1),
                    l(n + 2),
                    l(n + 3),
                    l(n + 4),
                    l(n + 5),
                    l(n + 6),
                    cs,
                    l(50_000),
                    l(48_000),
                    l(12),
                    ll(HASH),
                ],
                0,
            )
        };
        vec![lt(1, 3600, l(100)), lt(2, 7200, null(4))]
    }

    pub fn push_rows() -> Vec<Vec<u8>> {
        vec![
            row(1, vec![l(1), l(1024), l(1)], 0),
            row(2, vec![l(3), l(0), l(2)], 0),
            row(3, vec![l(1), l(2048), l(-1)], 0),
        ]
    }

    pub fn estimator_rows() -> Vec<Vec<u8>> {
        let mut r = Vec::new();
        for (id, v) in [
            (1, Some(vec![0xAB; 100])),
            (2, None),
            (3, Some(b"DiFiro".to_vec())),
        ] {
            r.push(record(&base(id), &[v], &[]));
        }
        r
    }

    pub type Def = (&'static str, &'static [Col], Vec<Vec<u8>>);

    /// One table: name, its columns after the base ones and its rows.
    pub fn standard_tables() -> Vec<Def> {
        vec![
            (ENERGY_TABLE, ENERGY_COLS, energy_rows()),
            (ENERGY_LT_TABLE, LT_COLS, lt_rows()),
            (PUSH_TABLE, PUSH_COLS, push_rows()),
            (ESTIMATOR_TABLE, ESTIMATOR_COLS, estimator_rows()),
            (
                net::USAGE_TABLE,
                &[(5, 15, 8, b"BytesSent")],
                vec![row(1, vec![ll(10)], 0)],
            ),
            (
                TIMELINE,
                &[(5, 4, 4, b"Flags")],
                vec![row(1, vec![l(0)], 0), row(2, vec![l(1)], 0)],
            ),
            (
                MYSTERY,
                &[(5, 4, 4, b"Mystery")],
                vec![row(1, vec![l(7)], 0)],
            ),
            ("SruDbCheckpointTable", &[], Vec::new()),
        ]
    }

    /// Catalog (page 4), the map (objid 40, page 5) and table n of `defs`
    /// as objid 60 + 10 n on page 6 + n. The energy table gets one deleted
    /// row.
    pub fn database(defs: Vec<Def>) -> Vec<Vec<u8>> {
        let mut cat = vec![
            (catalog_row(2, 1, 2, 4, 0, b"MSysObjects"), 0),
            (catalog_row(40, 1, 40, 5, 0, b"SruDbIdMapTable"), 0),
            (catalog_row(40, 2, 1, 2, 1, b"IdType"), 0),
            (catalog_row(40, 2, 2, 4, 4, b"IdIndex"), 0),
            (catalog_row(40, 2, 256, 11, 0, b"IdBlob"), 0),
        ];
        let mut pages = vec![Vec::new(); 6 + defs.len()];
        let mut map = standard_map();
        map.pop();
        let map: Vec<_> = map.into_iter().map(|r| (r, 0)).collect();
        pages[5] = leaf(5, 40, true, &map);
        for (n, (name, cols, rows)) in defs.into_iter().enumerate() {
            let (objid, pg) = (60 + 10 * n as u32, 6 + n as u32);
            cat.push((catalog_row(objid, 1, objid, pg, 0, name.as_bytes()), 0));
            let base: &[Col] = if name.starts_with('{') { BASE } else { &[] };
            for (id, typ, size, c) in base.iter().chain(cols.iter()) {
                cat.push((catalog_row(objid, 2, *id, *typ, *size, c), 0));
            }
            let mut rows: Vec<_> = rows.into_iter().map(|r| (r, 0)).collect();
            if name == ENERGY_TABLE && cols.len() == ENERGY_COLS.len() {
                rows.push((
                    row(9, vec![ll(1), l(1), l(1), l(1), l(1), l(1), ll(1)], 0),
                    NODE_DELETED,
                ));
            }
            pages[pg as usize] = leaf(pg, objid, true, &rows);
        }
        pages[4] = leaf(4, CATALOG_OBJID, true, &cat);
        pages
    }

    pub fn standard() -> Vec<Vec<u8>> {
        database(standard_tables())
    }

    pub fn bytes(pages: &[Vec<u8>]) -> Vec<u8> {
        file(pages)
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::build::record;
    use super::super::sample;
    use super::super::srum_net::build::{STAMP, STAMP_TICKS, date, l, ll};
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

    fn v<'a>(t: &'a Table<Row, Summary>, row: usize, col: &str) -> &'a Cell {
        &t.rows[row].values[col]
    }

    #[test]
    fn energy_tables_stay_apart() {
        let r = run("srum-energy", &standard(), true);
        assert!(r.unchanged && r.catalog_complete);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let e = &r.energy;
        assert_eq!(e.state, "rows");
        assert!(e.columns.iter().all(|c| c.state == "ok"), "{:?}", e.columns);
        assert_eq!(e.rows_total, 3, "the deleted row is not counted");
        assert_eq!(e.tree.as_ref().unwrap().deleted, 1);
        // Row 1: EventTimestamp as FILETIME, codes and levels as stored.
        let c = v(e, 0, "EventTimestamp");
        assert_eq!(c.state, "ok");
        assert_eq!(c.utc.as_deref(), Some("2025-12-18T12:00:00.0000000Z"));
        assert_eq!(c.number.as_deref(), Some(STAMP_TICKS.to_string().as_str()));
        assert_eq!(v(e, 0, "StateTransition").number.as_deref(), Some("1"));
        assert_eq!(v(e, 0, "ChargeLevel").number.as_deref(), Some("30000"));
        let h = v(e, 0, "ConfigurationHash");
        assert_eq!(h.state, "value", "a negative hash is a valid hash");
        assert_eq!(h.hex.as_deref(), Some("0xFEDCBA9876543211"));
        // Row 2: zero is zero, NULL is not zero.
        assert_eq!(v(e, 1, "EventTimestamp").state, "zero");
        assert_eq!(v(e, 1, "ChargeLevel").state, "zero");
        assert_eq!(v(e, 1, "CycleCount").state, "null");
        assert_eq!(v(e, 1, "CycleCount").number, None);
        // Row 3: the record ends before the last two columns.
        assert_eq!(v(e, 2, "CycleCount").state, "absent");
        assert_eq!(v(e, 2, "ConfigurationHash").state, "absent");
        assert_eq!(
            v(e, 2, "EventTimestamp").utc.as_deref(),
            Some("2025-12-18T13:00:00.0000000Z")
        );
        let s = &e.summary;
        assert_eq!(s["ChargeLevel"].sum, None, "levels are not summed");
        assert_eq!(
            (
                s["ChargeLevel"].min.as_deref(),
                s["ChargeLevel"].max.as_deref()
            ),
            (Some("0"), Some("45000"))
        );
        assert_eq!(s["StateTransition"].sum, None, "codes are not summed");
        assert_eq!(s["StateTransition"].distinct["1"], 2);
        assert_eq!(s["StateTransition"].distinct["2"], 1);
        assert_eq!(s["CycleCount"].states["null"], 1);
        assert_eq!(s["CycleCount"].states["absent"], 1);
        assert_eq!(
            s["EventTimestamp"].max.as_deref(),
            Some("2025-12-18T13:00:00.0000000Z")
        );
        assert_eq!(s["EventTimestamp"].states["zero"], 1);
        assert_eq!(s["DesignedCapacity"].column, Some(7));

        // The long-term table: its own rows with its own ids 1 and 2.
        let lt = &r.energy_long_term;
        assert_eq!(lt.table.as_deref(), Some(ENERGY_LT_TABLE));
        assert_eq!(lt.rows_total, 2);
        let ids: Vec<_> = lt.rows.iter().map(|r| r.ids.auto_inc_id).collect();
        assert_eq!(ids, [Some(1), Some(2)], "not renumbered");
        let ids: Vec<_> = e.rows.iter().map(|r| r.ids.auto_inc_id).collect();
        assert_eq!(ids, [Some(1), Some(2), Some(3)]);
        assert!(
            lt.rows
                .iter()
                .all(|r| !r.values.contains_key("ChargeLevel"))
        );
        assert!(
            e.rows
                .iter()
                .all(|r| !r.values.contains_key("ActiveAcTime"))
        );
        assert_eq!(lt.summary["ActiveAcTime"].sum.as_deref(), Some("10800"));
        assert_eq!(lt.summary["CsEnergy"].sum.as_deref(), Some("100"));
        assert_eq!(lt.summary["CsEnergy"].states["null"], 1);
        assert_eq!(v(lt, 1, "CsEnergy").state, "null");
        assert_eq!(lt.summary["ConfigurationHash"].distinct.len(), 1);

        // Push notifications: PayloadSize summed, codes counted.
        let p = &r.push_notifications;
        assert_eq!(p.rows_total, 3);
        assert_eq!(p.summary["PayloadSize"].sum.as_deref(), Some("3072"));
        assert_eq!(p.summary["NotificationType"].distinct["1"], 2);
        assert_eq!(p.summary["NetworkType"].distinct["-1"], 1);
        assert_eq!(v(p, 2, "NetworkType").state, "value");
        assert_eq!(v(p, 1, "PayloadSize").state, "zero");
        assert_eq!(p.rows[0].ids.app.as_deref(), Some("C:\\Lab\\a.exe"));
        assert_eq!(
            p.rows[0].ids.user_sid.as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );

        // Energy Estimator: binary data kept, not decoded.
        let x = &r.energy_estimator;
        assert_eq!(x.rows_total, 3);
        let b = v(x, 0, "BinaryData");
        assert_eq!((b.state, b.length), ("value", Some(100)));
        assert_eq!(b.hex.as_ref().unwrap().len(), 2 * BLOB_HEX);
        assert_eq!(b.sha256.as_ref().unwrap(), &sha(&[0xAB; 100]));
        assert_eq!(v(x, 1, "BinaryData").state, "null");
        assert_eq!(v(x, 2, "BinaryData").length, Some(6));
        assert_eq!(x.summary["BinaryData"].sum.as_deref(), Some("106"));

        assert!(codes(&r).contains(&"counter_missing_value"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"kind\":\"level\""));

        let r = run("srum-energy-few", &standard(), false);
        assert_eq!((r.energy.rows.len(), r.energy.rows_cut), (3, 0));
    }

    #[test]
    fn unsupported_provider_stays_in_inventory() {
        let r = run("srum-energy-inv", &standard(), false);
        let names: Vec<_> = r.inventory.iter().map(|t| t.name.as_str()).collect();
        assert!(!names.contains(&"MSysObjects"));
        assert_eq!(r.inventory.len(), 9, "{names:?}");
        let get = |n: &str| r.inventory.iter().find(|t| t.name == n).unwrap();
        let m = get(MYSTERY);
        assert_eq!(
            (m.role, m.known, m.reader, m.state),
            ("provider", false, None, "inventory_only")
        );
        assert_eq!((m.rows, m.rows_state), (1, "rows"));
        assert_eq!(m.columns.len(), 5);
        assert_eq!(m.columns[4].name, "Mystery");
        assert_eq!(m.columns[4].type_name, "long");
        let t = get(TIMELINE);
        assert_eq!((t.known, t.state, t.rows), (true, "inventory_only", 2));
        assert!(t.description.as_ref().unwrap().contains("eeprov.dll"));
        let n = get(net::USAGE_TABLE);
        assert_eq!(
            (n.reader, n.state, n.rows),
            (Some("srum-net"), "read_elsewhere", 1)
        );
        let e = get(ENERGY_TABLE);
        assert_eq!((e.state, e.rows, e.tree.deleted), ("parsed", 3, 1));
        let lt = get(ENERGY_LT_TABLE);
        assert_eq!((lt.state, lt.rows), ("parsed", 2));
        let map = get(srum::MAP_TABLE);
        assert_eq!((map.role, map.reader), ("map", Some("srum-ids")));
        let cp = get("SruDbCheckpointTable");
        assert_eq!(
            (cp.role, cp.state, cp.rows_state),
            ("checkpoint", "inventory_only", "empty")
        );
        let cs = codes(&r);
        assert!(cs.contains(&"provider_unknown"), "{cs:?}");
        assert!(cs.contains(&"provider_inventory_only"));
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.code.starts_with("provider_"))
                .count(),
            2,
            "map and checkpoint are not providers"
        );
        assert_eq!(r.state, "ok", "an unread provider is not a failure");
        assert_eq!(
            r.rules.version,
            tables::load_expected(tables::BUILTIN.as_bytes(), "builtin", "")
                .unwrap()
                .version
        );
    }

    #[test]
    fn impossible_values_and_wrong_types() {
        let mut defs = standard_tables();
        // ChargeLevel negative, EventTimestamp beyond any FILETIME,
        // DesignedCapacity stored as 64-bit (wrong type).
        let cols: &'static [_] = &[
            (5, 15, 8, b"EventTimestamp" as &[u8]),
            (6, 4, 4, b"StateTransition"),
            (7, 15, 8, b"DesignedCapacity"),
            (8, 4, 4, b"FullChargedCapacity"),
            (9, 4, 4, b"ChargeLevel"),
            (10, 4, 4, b"CycleCount"),
            (11, 15, 8, b"ConfigurationHash"),
        ];
        defs[0] = (
            ENERGY_TABLE,
            cols,
            vec![row(
                1,
                vec![ll(-1), l(-7), ll(50_000), l(1), l(-5), l(1), ll(1)],
                0,
            )],
        );
        // PayloadSize kept as a variable column: negative in one row,
        // 2 bytes long in another.
        let push: &'static [_] = &[
            (5, 4, 4, b"NotificationType" as &[u8]),
            (6, 4, 4, b"NetworkType"),
            (128, 4, 0, b"PayloadSize"),
        ];
        let fixed = |id| vec![l(id), date(STAMP), l(1), l(3), l(1), l(1)];
        defs[2] = (
            PUSH_TABLE,
            push,
            vec![
                record(&fixed(1), &[Some(l(-3).0)], &[]),
                record(&fixed(2), &[Some(vec![1, 0])], &[]),
            ],
        );
        let r = run("srum-energy-bad", &database(defs), false);
        assert_eq!(r.state, "anomalies");
        let cs = codes(&r);
        for c in [
            "counter_negative",
            "column_type",
            "event_time_invalid",
            "counter_unreadable",
        ] {
            assert!(cs.contains(&c), "{c} in {cs:?}");
        }
        let e = &r.energy;
        assert_eq!(v(e, 0, "ChargeLevel").state, "negative");
        assert_eq!(v(e, 0, "ChargeLevel").number.as_deref(), Some("-5"));
        assert_eq!(
            v(e, 0, "StateTransition").state,
            "value",
            "a code may be negative"
        );
        assert_eq!(v(e, 0, "EventTimestamp").state, "negative");
        assert_eq!(v(e, 0, "DesignedCapacity").state, "wrong_type");
        let st: Vec<_> = e.columns.iter().map(|c| (c.name, c.state)).collect();
        assert!(st.contains(&("DesignedCapacity", "wrong_type")));
        assert_eq!(e.summary["DesignedCapacity"].column, Some(7));
        let p = &r.push_notifications;
        assert_eq!(v(p, 0, "PayloadSize").state, "negative");
        assert_eq!(v(p, 1, "PayloadSize").state, "unreadable");
        assert_eq!(v(p, 1, "PayloadSize").hex.as_deref(), Some("0100"));
        assert_eq!(
            p.summary["PayloadSize"].sum.as_deref(),
            Some("0"),
            "negative not summed"
        );
    }

    #[test]
    fn missing_tables_and_damaged_pages() {
        let defs: Vec<_> = standard_tables()
            .into_iter()
            .filter(|d| d.0 != ENERGY_TABLE && d.0 != ESTIMATOR_TABLE)
            .collect();
        let r = run("srum-energy-none", &database(defs), false);
        assert_eq!((r.state, r.energy.state), ("partial", "missing"));
        assert_eq!(r.energy_estimator.state, "missing");
        assert_eq!(r.energy_long_term.state, "rows", "LT read without its pair");
        assert!(codes(&r).contains(&"table_missing"));
        assert!(r.inventory.iter().all(|t| t.name != ENERGY_TABLE));

        // A column missing from the push table: partial, nothing invented.
        let mut defs = standard_tables();
        defs[2] = (
            PUSH_TABLE,
            &[(5, 4, 4, b"NotificationType")],
            vec![row(1, vec![l(1)], 0)],
        );
        let r = run("srum-energy-col", &database(defs), false);
        assert_eq!(r.state, "partial");
        let p = &r.push_notifications;
        assert_eq!(v(p, 0, "PayloadSize").state, "no_column");
        assert_eq!(p.summary["PayloadSize"].sum.as_deref(), Some("0"));
        assert_eq!(p.summary["PayloadSize"].column, None);

        let mut pages = standard();
        pages[4][500] ^= 1;
        let r = run("srum-energy-badcat", &pages, false);
        assert!(!r.catalog_complete);
        assert_eq!(r.state, "anomalies");

        // A damaged page of a table only in the inventory.
        let mut pages = standard();
        pages[12][300] ^= 1;
        let r = run("srum-energy-badinv", &pages, false);
        assert_eq!(r.state, "anomalies");
        let m = r.inventory.iter().find(|t| t.name == MYSTERY).unwrap();
        assert!(
            !m.tree.complete,
            "kept in the inventory although unreadable"
        );
        assert_eq!(m.state, "inventory_only");

        let mut pages = standard();
        pages[6][300] ^= 1;
        let r = run("srum-energy-badpage", &pages, false);
        assert_eq!(r.state, "anomalies");
        assert!(matches!(r.energy.state, "unreadable" | "rows_partial"));

        let d = sample::dir("srum-energy-rejected");
        let zero = sample::write(&d, "zero.dat", &[0u8; 9000]);
        let r = inspect(&zero, false).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.inventory.is_empty() && r.energy.state.is_empty());
        assert!(inspect(&d.0, false).is_err());
    }
}
