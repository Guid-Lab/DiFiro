//! AM-08. The separate inventory databases of a folder copy.
//!
//! AmcacheDatabases.cs of AmcacheParser (Eric Zimmerman, MIT, revision
//! 3906001e500c80f7b33e2592d0054746dd34f4c1) states that from Windows 11
//! 26H1 `Inventory*.db` files in `C:\Windows\AppCompat\Programs` replace the
//! `Root\Inventory*` keys of Amcache.hve. It reads seven typed databases
//! (`TypedDatabases`): one data table per database, a row is an entry with
//! its `ItemKey` and its `LastModified` (FILETIME, UTC), and the newest row
//! per `ItemKey` wins; `Metadata_N` tables are a shared name/value list;
//! every other database and every further table goes to `OtherTables`. No
//! code was copied; the list of names and the rules were read as a
//! description.
//!
//! Here the databases are only classified and counted: typed, inventory
//! outside the profile (`Inventory*.db` with another name) and other `*.db`.
//! Every database and table outside the profile is named with an explicit
//! limitation and never interpreted. Rows are read with the in-memory SQLite
//! reader of group WEB, which never opens a database with an SQLite engine
//! and never writes next to the copy. An inventory row is not proof that a
//! program ran.
use super::cells::{Finding, MAX_FINDINGS};
use crate::sqlite::{self, Value, set};
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

pub const DATABASES_SCHEMA: &str = "difiro.am-databases/1";

pub const DATABASE_RULE: &str = "Since Windows 11 26H1, part of the Amcache inventory is in separate SQLite databases Inventory*.db (C:\\Windows\\AppCompat\\Programs). Seven typed databases (as in AmcacheParser) have a data table: a row is an inventory entry with ItemKey and LastModified (entry observation time, UTC). Other databases and tables are outside the profile: name, size, checksum, and row count given, without interpretation. An inventory entry is not evidence of execution.";

/// Typed databases of AmcacheParser and the record kind of each.
pub const TYPED: [(&str, &str); 7] = [
    ("InventoryApplication", "application"),
    ("InventoryApplicationFile", "application_file"),
    ("InventoryApplicationShortcut", "shortcut"),
    ("InventoryDeviceContainer", "device_container"),
    ("InventoryDevicePnp", "device"),
    ("InventoryDriverBinary", "binary"),
    ("InventoryDriverPackage", "package"),
];

/// Most databases described in one reply; more make it incomplete.
pub const MAX_DATABASES: usize = 256;

const OUTSIDE_DB: &str = "Database outside the AM profile: name, size, checksum, and tables with row counts given; rows not interpreted";
const OUTSIDE_TABLE: &str = "Table outside the AM profile (second data table of a typed database): rows counted, not interpreted";

#[derive(Serialize, Debug, Clone)]
pub struct DbTable {
    pub name: String,
    /// data (the inventory table of a typed database), metadata
    /// (Metadata_N), extra (another table of a typed database) or other (a
    /// table of a database outside the profile).
    pub kind: &'static str,
    pub columns: Vec<String>,
    pub rows: u64,
    /// Distinct ItemKey values of a data table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_keys: Option<u64>,
    /// Rows beyond the newest per ItemKey (AmcacheParser keeps only the
    /// newest one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub older_copies: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified_first: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified_last: Option<String>,
    /// LastModified values that are zero, negative, not a number or out of
    /// range; they stay without a date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified_invalid: Option<u64>,
    /// Damaged pages, cells or records; the rows read are a lower bound.
    pub errors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<&'static str>,
}

#[derive(Serialize, Debug, Clone)]
pub struct DbFile {
    pub name: String,
    /// typed, inventory_outside (Inventory*.db with another name) or
    /// other (any other *.db).
    pub class: &'static str,
    /// Record kind of a typed database.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<&'static str>,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// ok, anomalies or rejected (as the SQLite reader of WEB-02 says), or
    /// io_error / too_large when the copy was not read.
    pub state: &'static str,
    /// The copy and its companions hashed the same after reading.
    pub unchanged: bool,
    pub wal: bool,
    /// base or committed (the WAL applied in memory).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<&'static str>,
    pub tables: Vec<DbTable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct Databases {
    pub schema: &'static str,
    /// complete: every *.db of the folder is described and every typed
    /// database was read whole.
    pub state: &'static str,
    pub folder: String,
    pub rule: &'static str,
    pub hive_present: bool,
    pub databases: u64,
    pub typed: u64,
    pub inventory_outside: u64,
    pub other: u64,
    /// Typed databases the folder has not got.
    pub typed_missing: Vec<&'static str>,
    /// Inventory rows of the data tables.
    pub entries: u64,
    pub older_copies: u64,
    /// -wal, -shm and -journal files next to the databases.
    pub companions: u64,
    pub other_files: u64,
    /// SHA-256 of one line per database and table, in reply order.
    pub listing_sha256: String,
    pub files: Vec<DbFile>,
    pub findings: Vec<Finding>,
}

fn note(f: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    if f.len() < MAX_FINDINGS {
        f.push(Finding {
            kind,
            code,
            offset: None,
            text,
        });
    }
}

fn typed(stem: &str) -> Option<(&'static str, &'static str)> {
    TYPED
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(stem))
        .copied()
}

fn db_stem(name: &str) -> Option<&str> {
    let n = name.len();
    (n > 3 && name.is_char_boundary(n - 3) && name[n - 3..].eq_ignore_ascii_case(".db"))
        .then(|| &name[..n - 3])
}

fn is_companion(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [".db-wal", ".db-shm", ".db-journal"]
        .iter()
        .any(|s| l.ends_with(s))
}

fn starts_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn ticks(v: &Value) -> Option<u64> {
    match v {
        Value::Int(i) => u64::try_from(*i).ok(),
        Value::Text(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
    .filter(|t| *t > 0)
}

fn key_text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Int(i) => Some(i.to_string()),
        Value::Real(r) => Some(r.to_string()),
        Value::Text(s) => Some(s.clone()),
        Value::Blob(b) => Some(b.iter().map(|x| format!("{x:02X}")).collect()),
    }
}

fn data_table(t: &sqlite::TableRows, name: &str) -> DbTable {
    let mut out = DbTable {
        name: name.into(),
        kind: "data",
        columns: t.columns.names.clone(),
        rows: t.rows.len() as u64,
        item_keys: None,
        older_copies: None,
        last_modified_first: None,
        last_modified_last: None,
        last_modified_invalid: None,
        errors: t.errors.len() as u64,
        limitation: None,
    };
    if let Some(k) = t.col("ItemKey") {
        let mut seen: HashMap<String, u64> = HashMap::new();
        for (_, row) in &t.rows {
            if let Some(s) = row.get(k).and_then(key_text) {
                *seen.entry(s).or_default() += 1;
            }
        }
        let keys = seen.len() as u64;
        out.item_keys = Some(keys);
        out.older_copies = Some(seen.values().map(|n| n - 1).sum());
    }
    if let Some(c) = t.col("LastModified") {
        let mut invalid = 0u64;
        let mut times: Vec<String> = Vec::new();
        for (_, row) in &t.rows {
            match row.get(c).and_then(ticks).map(crate::clock::utc) {
                Some(Ok(s)) => times.push(s),
                _ => invalid += 1,
            }
        }
        times.sort();
        out.last_modified_first = times.first().cloned();
        out.last_modified_last = times.last().cloned();
        out.last_modified_invalid = Some(invalid);
    }
    out
}

fn counted(t: Option<sqlite::TableRows>, name: &str, kind: &'static str) -> DbTable {
    let t = t.unwrap_or_default();
    DbTable {
        name: name.into(),
        kind,
        columns: t.columns.names.clone(),
        rows: t.rows.len() as u64,
        item_keys: None,
        older_copies: None,
        last_modified_first: None,
        last_modified_last: None,
        last_modified_invalid: None,
        errors: t.errors.len() as u64,
        limitation: match kind {
            "extra" => Some(OUTSIDE_TABLE),
            "other" => Some(OUTSIDE_DB),
            _ => None,
        },
    }
}

fn database(path: &Path, name: &str, stem: &str) -> DbFile {
    let t = typed(stem);
    let class = match t {
        Some(_) => "typed",
        None if starts_ci(stem, "Inventory") => "inventory_outside",
        None => "other",
    };
    let mut out = DbFile {
        name: name.into(),
        class,
        record: t.map(|x| x.1),
        size: std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
        sha256: None,
        state: "io_error",
        unchanged: false,
        wal: false,
        view: None,
        tables: Vec::new(),
        limitation: (class != "typed").then_some(OUTSIDE_DB),
        error: None,
    };
    let l = match set::load(path) {
        Ok(l) => l,
        Err(e) => {
            if !matches!(e, Error::Io(_)) {
                out.state = if e.to_string().contains("too_large") {
                    "too_large"
                } else {
                    "rejected"
                };
            }
            out.error = Some(e.to_string());
            return out;
        }
    };
    let r = &l.report;
    out.sha256 = Some(r.sha256.clone());
    out.size = r.size;
    out.state = r.state;
    out.unchanged = r.unchanged;
    out.wal = r.companions.iter().any(|c| c.kind == "wal" && c.present);
    let enc = r.header.as_ref().map(|h| h.text_encoding).unwrap_or("utf8");
    let Some((view, p)) = l.pager() else {
        return out;
    };
    out.view = Some(view);
    let (entries, errors) = sqlite::schema(&p, enc);
    if !errors.is_empty() {
        out.error = Some(format!("schema: {}", errors.join("; ")));
    }
    let mut names: Vec<&str> = entries
        .iter()
        .filter(|e| e.kind == "table" && !starts_ci(&e.name, "sqlite_"))
        .map(|e| e.name.as_str())
        .collect();
    names.sort_by_key(|n| n.to_ascii_uppercase());
    let mut have_data = false;
    for n in names {
        let read = sqlite::read_table(&p, enc, &entries, n);
        let row = if starts_ci(n, "Metadata_") {
            counted(read, n, "metadata")
        } else if class != "typed" {
            counted(read, n, "other")
        } else if have_data {
            counted(read, n, "extra")
        } else {
            have_data = true;
            data_table(&read.unwrap_or_default(), n)
        };
        out.tables.push(row);
    }
    out
}

fn listing_line(d: &DbFile) -> String {
    format!(
        "db\t{}\t{}\t{}\t{}\t{}\n",
        d.name.escape_debug(),
        d.class,
        d.size,
        d.sha256.as_deref().unwrap_or(""),
        d.state
    )
}

fn table_line(d: &DbFile, t: &DbTable) -> String {
    format!(
        "table\t{}\t{}\t{}\t{}\t{}\t{}\n",
        d.name.escape_debug(),
        t.name.escape_debug(),
        t.kind,
        t.rows,
        t.item_keys.map(|k| k.to_string()).unwrap_or_default(),
        t.errors
    )
}

/// Classifies the `*.db` files of one folder copy, only for reading.
pub fn databases(folder: &Path) -> Result<Databases> {
    let meta = std::fs::metadata(folder)?;
    if !meta.is_dir() {
        return Err(Error::Invalid(
            "AM [not_folder]: provide a folder with copies of the Inventory*.db databases".into(),
        ));
    }
    let source = folder.to_string_lossy().into_owned();
    let mut found: Vec<(String, String)> = Vec::new();
    let (mut companions, mut other_files, mut hive_present) = (0u64, 0u64, false);
    for e in std::fs::read_dir(folder)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if !e.file_type()?.is_file() {
            continue;
        }
        if let Some(stem) = db_stem(&name) {
            found.push((name.clone(), stem.to_string()));
        } else if is_companion(&name) {
            companions += 1;
        } else {
            hive_present |= name.eq_ignore_ascii_case("Amcache.hve");
            other_files += 1;
        }
    }
    found.sort_by_key(|(n, _)| (n.to_ascii_uppercase(), n.clone()));
    let mut findings = Vec::new();
    let total = found.len();
    let cut = total > MAX_DATABASES;
    let files: Vec<DbFile> = found
        .iter()
        .take(MAX_DATABASES)
        .map(|(n, s)| database(&folder.join(n), n, s))
        .collect();
    let count = |c: &str| files.iter().filter(|d| d.class == c).count() as u64;
    let (typed_n, inv_out, other) = (count("typed"), count("inventory_outside"), count("other"));
    let typed_missing: Vec<&'static str> = TYPED
        .iter()
        .filter(|(t, _)| {
            !files.iter().any(|d| {
                d.class == "typed" && db_stem(&d.name).is_some_and(|s| s.eq_ignore_ascii_case(t))
            })
        })
        .map(|(t, _)| *t)
        .collect();
    let mut whole = !cut;
    let mut entries = 0u64;
    let mut older = 0u64;
    let mut sha = Sha256::new();
    for d in &files {
        sha.update(listing_line(d).as_bytes());
        for t in &d.tables {
            sha.update(table_line(d, t).as_bytes());
        }
        let name = &d.name;
        match (d.class, d.state) {
            ("typed", "io_error" | "too_large" | "rejected") => {
                whole = false;
                note(
                    &mut findings,
                    "anomaly",
                    "typed_not_read",
                    format!(
                        "{name}: typed database not read ({}): {}",
                        d.state,
                        d.error.as_deref().unwrap_or("no description")
                    ),
                );
            }
            (_, "io_error" | "too_large" | "rejected") => note(
                &mut findings,
                "anomaly",
                "outside_not_read",
                format!(
                    "{name}: database outside the profile not read ({}); name and size remain",
                    d.state
                ),
            ),
            _ => {}
        }
        if d.class == "typed" && d.state != "rejected" {
            if !d.unchanged {
                whole = false;
                note(
                    &mut findings,
                    "anomaly",
                    "changed_while_read",
                    format!("{name}: the copy or a companion file changed during the read"),
                );
            }
            match d.tables.iter().find(|t| t.kind == "data") {
                None if d.state != "io_error" && d.state != "too_large" => {
                    whole = false;
                    note(
                        &mut findings,
                        "anomaly",
                        "data_table_missing",
                        format!("{name}: typed database without a data table"),
                    );
                }
                None => {}
                Some(t) => {
                    entries += t.rows;
                    older += t.older_copies.unwrap_or(0);
                    if t.item_keys.is_none() {
                        whole = false;
                        note(
                            &mut findings,
                            "anomaly",
                            "item_key_missing",
                            format!("{name}: table {} has no ItemKey column", t.name),
                        );
                    }
                    if t.last_modified_invalid.is_none() {
                        note(
                            &mut findings,
                            "anomaly",
                            "last_modified_missing",
                            format!(
                                "{name}: table {} has no LastModified column; no observation time",
                                t.name
                            ),
                        );
                    }
                    if let Some(n) = t.older_copies.filter(|n| *n > 0) {
                        note(
                            &mut findings,
                            "info",
                            "older_copies",
                            format!(
                                "{name}: older copies of entries (same ItemKey): {n}; AmcacheParser keeps the newest by LastModified, all are counted here"
                            ),
                        );
                    }
                    if let Some(n) = t.last_modified_invalid.filter(|n| *n > 0) {
                        note(
                            &mut findings,
                            "info",
                            "last_modified_invalid",
                            format!(
                                "{name}: LastModified values without a date (zero or out of range): {n}"
                            ),
                        );
                    }
                }
            }
            let damaged: u64 = d.tables.iter().map(|t| t.errors).sum();
            if damaged > 0 || d.error.is_some() {
                whole = false;
                note(
                    &mut findings,
                    "anomaly",
                    "table_damaged",
                    format!(
                        "{name}: table damage {damaged}{}; rows read are a lower bound",
                        d.error
                            .as_deref()
                            .map(|e| format!(", {e}"))
                            .unwrap_or_default()
                    ),
                );
            }
            for t in d.tables.iter().filter(|t| t.kind == "extra") {
                note(
                    &mut findings,
                    "info",
                    "outside_profile",
                    format!(
                        "{name}: table {} is outside the profile (second data table), rows {}; not interpreted",
                        t.name, t.rows
                    ),
                );
            }
        }
        if d.class != "typed" {
            note(
                &mut findings,
                "info",
                "outside_profile",
                format!(
                    "{name}: {} outside the AM profile, tables {}; rows not interpreted",
                    if d.class == "inventory_outside" {
                        "Inventory*.db database with an unknown name"
                    } else {
                        "database"
                    },
                    d.tables.len()
                ),
            );
        }
    }
    if typed_n + inv_out == 0 {
        note(
            &mut findings,
            "info",
            "no_inventory_databases",
            format!(
                "{source}: no Inventory*.db databases; the inventory is in Amcache.hve (before Windows 11 26H1) or this is not a copy of the AppCompat\\Programs folder"
            ),
        );
    } else if !typed_missing.is_empty() {
        note(
            &mut findings,
            "info",
            "typed_missing",
            format!(
                "{source}: typed databases missing: {}",
                typed_missing.join(", ")
            ),
        );
    }
    if cut {
        note(
            &mut findings,
            "anomaly",
            "databases_cut",
            format!(
                "{source}: *.db files {total}; the first {MAX_DATABASES} by name are described"
            ),
        );
    }
    Ok(Databases {
        schema: DATABASES_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        folder: source,
        rule: DATABASE_RULE,
        hive_present,
        databases: total as u64,
        typed: typed_n,
        inventory_outside: inv_out,
        other,
        typed_missing,
        entries,
        older_copies: older,
        companions,
        other_files,
        listing_sha256: format!("{:x}", sha.finalize()),
        files,
        findings,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::{dir, write};
    use crate::sqlite::synth::Db;

    pub(crate) const APP: &str = "CREATE TABLE InventoryApplication (ItemKey TEXT, LastModified \
         INTEGER, Name TEXT, Publisher TEXT)";
    /// 2020-09-13T12:26:40Z as FILETIME.
    pub(crate) const FT: i64 = 132_444_736_000_000_000;

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    pub(crate) fn app_db() -> Vec<u8> {
        let mut d = Db::new(1024);
        d.table(
            "InventoryApplication",
            APP,
            vec![
                (1, vec![t("0000app"), Value::Int(FT), t("Lab"), t("DiFiro")]),
                (
                    2,
                    vec![
                        t("0000app"),
                        Value::Int(FT + 10_000_000),
                        t("Lab"),
                        t("DiFiro"),
                    ],
                ),
                (3, vec![t("0000bbb"), Value::Int(0), t("Inna"), Value::Null]),
            ],
        );
        d.table(
            "Metadata_1",
            "CREATE TABLE Metadata_1 (Name TEXT, Value TEXT)",
            vec![(1, vec![t("Version"), t("1")])],
        );
        d.bytes()
    }

    fn simple(table: &str, sql: &str, rows: usize) -> Vec<u8> {
        let mut d = Db::new(1024);
        d.table(
            table,
            sql,
            (0..rows)
                .map(|i| (i as i64 + 1, vec![t(&format!("k{i}")), Value::Int(FT)]))
                .collect(),
        );
        d.bytes()
    }

    /// Typed, extra table, outside inventory, other db, a broken typed db,
    /// a companion and the hive.
    pub(crate) fn folder_mix(d: &crate::evtx::sample::Dir) {
        write(d, "InventoryApplication.db", &app_db());
        let mut two = Db::new(1024);
        two.table(
            "InventoryDriverBinary",
            "CREATE TABLE InventoryDriverBinary (ItemKey TEXT, LastModified INTEGER)",
            vec![(1, vec![t("lab.sys"), Value::Int(FT)])],
        );
        two.table(
            "Zzz",
            "CREATE TABLE Zzz (a TEXT, b INTEGER)",
            vec![
                (1, vec![t("x"), Value::Int(1)]),
                (2, vec![t("y"), Value::Int(2)]),
            ],
        );
        write(d, "InventoryDriverBinary.db", &two.bytes());
        write(
            d,
            "InventoryNowa.db",
            &simple(
                "Nowa",
                "CREATE TABLE Nowa (ItemKey TEXT, LastModified INTEGER)",
                4,
            ),
        );
        write(
            d,
            "Inne.DB",
            &simple("T", "CREATE TABLE T (a TEXT, b INTEGER)", 2),
        );
        write(d, "InventoryApplication.db-wal", b"");
        write(d, "Amcache.hve", b"regf");
    }

    #[test]
    fn typed_databases_are_counted_and_outside_ones_limited() {
        let d = dir("am08-mix");
        folder_mix(&d);
        let r = databases(&d.0).unwrap();
        assert_eq!(r.schema, DATABASES_SCHEMA);
        assert_eq!(r.state, "complete", "{:#?}", r.findings);
        assert_eq!(
            (r.databases, r.typed, r.inventory_outside, r.other),
            (4, 2, 1, 1)
        );
        assert_eq!((r.companions, r.other_files, r.hive_present), (1, 1, true));
        assert_eq!((r.entries, r.older_copies), (4, 1));
        assert_eq!(r.typed_missing.len(), 5);
        let names: Vec<_> = r.files.iter().map(|f| (f.name.as_str(), f.class)).collect();
        assert_eq!(
            names,
            [
                ("Inne.DB", "other"),
                ("InventoryApplication.db", "typed"),
                ("InventoryDriverBinary.db", "typed"),
                ("InventoryNowa.db", "inventory_outside"),
            ]
        );
        let app = &r.files[1];
        assert_eq!(app.record, Some("application"));
        assert!(app.limitation.is_none());
        let data = &app.tables[0];
        assert_eq!(
            (data.name.as_str(), data.kind, data.rows),
            ("InventoryApplication", "data", 3)
        );
        assert_eq!((data.item_keys, data.older_copies), (Some(2), Some(1)));
        assert_eq!(
            data.last_modified_first.as_deref(),
            Some("2020-09-13T12:26:40.0000000Z")
        );
        assert_eq!(
            data.last_modified_last.as_deref(),
            Some("2020-09-13T12:26:41.0000000Z")
        );
        assert_eq!(data.last_modified_invalid, Some(1));
        assert_eq!(app.tables[1].kind, "metadata");
        let bin = &r.files[2];
        assert_eq!(bin.tables[1].kind, "extra");
        assert_eq!(bin.tables[1].limitation, Some(OUTSIDE_TABLE));
        for f in [&r.files[0], &r.files[3]] {
            assert_eq!(f.limitation, Some(OUTSIDE_DB));
            assert!(
                f.tables
                    .iter()
                    .all(|t| t.kind == "other" && t.item_keys.is_none())
            );
        }
        assert_eq!(r.files[3].tables[0].rows, 4);
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes.iter().filter(|c| **c == "outside_profile").count(), 3);
        for c in ["older_copies", "last_modified_invalid", "typed_missing"] {
            assert!(codes.contains(&c), "{c} {codes:?}");
        }
        assert!(r.findings.iter().all(|f| f.kind == "info"));
        let again = databases(&d.0).unwrap();
        assert_eq!(again.listing_sha256, r.listing_sha256);
    }

    #[test]
    fn broken_typed_database_makes_reply_incomplete() {
        let d = dir("am08-broken");
        write(&d, "InventoryDevicePnp.db", &[0u8; 2048]);
        write(
            &d,
            "InventoryApplicationFile.db",
            &simple(
                "InventoryApplicationFile",
                "CREATE TABLE InventoryApplicationFile (Name TEXT, Other INTEGER)",
                2,
            ),
        );
        write(&d, "Inne.db", b"nie baza");
        let r = databases(&d.0).unwrap();
        assert_eq!(r.state, "incomplete");
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        for c in [
            "typed_not_read",
            "item_key_missing",
            "last_modified_missing",
            "outside_not_read",
        ] {
            assert!(codes.contains(&c), "{c} {codes:?}");
        }
        let pnp = r
            .files
            .iter()
            .find(|f| f.name == "InventoryDevicePnp.db")
            .unwrap();
        assert_eq!((pnp.state, pnp.record), ("rejected", Some("device")));
    }

    #[test]
    fn empty_folder_file_and_missing_path() {
        let d = dir("am08-empty");
        let r = databases(&d.0).unwrap();
        assert_eq!((r.state, r.databases), ("complete", 0));
        assert_eq!(r.findings[0].code, "no_inventory_databases");
        assert_eq!(r.typed_missing.len(), 7);
        let f = write(&d, "plik.db", b"x");
        assert!(matches!(databases(&f), Err(Error::Invalid(_))));
        assert!(matches!(databases(&d.0.join("none")), Err(Error::Io(_))));
    }

    #[test]
    fn names_are_matched_without_case_and_only_with_db_suffix() {
        assert_eq!(db_stem("a.DB"), Some("a"));
        assert_eq!(db_stem(".db"), None);
        assert_eq!(db_stem("x.db-wal"), None);
        assert!(is_companion("InventoryApplication.DB-WAL"));
        assert_eq!(typed("inventoryapplication"), Some(TYPED[0]));
        assert_eq!(typed("InventoryApplications"), None);
        assert!(starts_ci("inventoryX", "Inventory"));
    }
}
