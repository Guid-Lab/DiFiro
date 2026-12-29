//! MEM-07. The process records as a table (TSV) and as JSON, written as
//! two new files in a new folder, then both read back from the disk by
//! separate readers and compared: number of records, missing values per
//! column and every value. A value that the image does not have is an
//! empty cell in the table and `null` in JSON; it is never written as 0
//! or as a made-up date.
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

use super::image::{Image, Source};
use super::procview::{self, Found};
use super::profile::{self, Info, Profile};
use super::refuse;
use crate::evtx::Finding;
use crate::original::utc;
use crate::{Result, hash, storage};

pub const SCHEMA: &str = "difiro.mem-export/1";
pub const TABLE: &str = "processes.tsv";
pub const JSON: &str = "processes.json";
pub const COLUMNS: [&str; 13] = [
    "pid",
    "ppid",
    "name",
    "created_utc",
    "exited_utc",
    "exit_state",
    "dtb",
    "pa",
    "file_offset",
    "length",
    "state",
    "record_sha256",
    "missing_fields",
];

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Column {
    pub column: &'static str,
    pub table_missing: u64,
    pub json_missing: u64,
    pub equal: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ExportReport {
    pub schema: &'static str,
    pub source: Source,
    pub profile: Info,
    /// "ok", "partial" (the scan was not complete) or "anomalies" (the
    /// two files differ).
    pub state: &'static str,
    pub table_file: String,
    pub table_sha256: String,
    pub json_file: String,
    pub json_sha256: String,
    pub records: u64,
    pub table_records: u64,
    pub json_records: u64,
    pub columns: Vec<Column>,
    /// Cells whose values differ between the files.
    pub values_different: u64,
    pub same: bool,
    pub findings: Vec<Finding>,
}

fn cells(r: &Found) -> Vec<Option<String>> {
    let time = |t: Option<u64>| t.filter(|t| *t > 0).map(utc);
    let missing = r.record.missing.join(",");
    vec![
        r.record.pid.map(|v| v.to_string()),
        r.record.ppid.map(|v| v.to_string()),
        r.record.name.clone(),
        time(r.record.created),
        time(r.record.exited),
        r.record
            .exited
            .map(|t| if t == 0 { "running" } else { "exited" }.into()),
        r.record.dtb.map(|v| format!("{v:#x}")),
        Some(format!("{:#x}", r.pa)),
        Some(r.file_offset.to_string()),
        Some(r.length.to_string()),
        Some(r.state.into()),
        r.record_sha256.clone(),
        (!missing.is_empty()).then_some(missing),
    ]
}

fn table(rows: &[Vec<Option<String>>]) -> String {
    let mut s = COLUMNS.join("\t") + "\r\n";
    for r in rows {
        let line: Vec<&str> = r.iter().map(|c| c.as_deref().unwrap_or("")).collect();
        s.push_str(&line.join("\t"));
        s.push_str("\r\n");
    }
    s
}

fn json(i: &Image, p: &Profile, rows: &[Vec<Option<String>>]) -> Value {
    let records: Vec<Value> = rows
        .iter()
        .map(|r| {
            let m: Map<String, Value> = COLUMNS
                .iter()
                .zip(r)
                .map(|(k, v)| {
                    (
                        (*k).to_owned(),
                        v.clone().map_or(Value::Null, Value::String),
                    )
                })
                .collect();
            Value::Object(m)
        })
        .collect();
    serde_json::json!({
        "schema": "difiro.mem-process-list/1",
        "image_sha256": i.data_sha256,
        "manifest_sha256": i.sha256,
        "profile": p.info.name,
        "profile_version": p.info.version,
        "profile_sha256": p.info.sha256,
        "records": records,
    })
}

/// Rows of the table as the file has them; None when it is not one.
fn read_table(raw: &[u8]) -> Option<Vec<Vec<Option<String>>>> {
    let s = std::str::from_utf8(raw).ok()?.strip_suffix("\r\n")?;
    let mut lines = s.split("\r\n");
    if !lines.next()?.split('\t').eq(COLUMNS) {
        return None;
    }
    lines
        .map(|l| {
            let c: Vec<Option<String>> = l
                .split('\t')
                .map(|c| (!c.is_empty()).then(|| c.to_owned()))
                .collect();
            (c.len() == COLUMNS.len()).then_some(c)
        })
        .collect()
}

fn read_json(raw: &[u8]) -> Option<Vec<Vec<Option<String>>>> {
    let v: Value = serde_json::from_slice(raw).ok()?;
    v.get("records")?
        .as_array()?
        .iter()
        .map(|r| {
            let o = r.as_object().filter(|o| o.len() == COLUMNS.len())?;
            COLUMNS
                .iter()
                .map(|k| match o.get(*k)? {
                    Value::Null => Some(None),
                    Value::String(s) => Some(Some(s.clone())),
                    _ => None,
                })
                .collect()
        })
        .collect()
}

/// Compares two exports read back from the disk.
fn compare(t: &[Vec<Option<String>>], j: &[Vec<Option<String>>]) -> (Vec<Column>, u64) {
    let missing =
        |r: &[Vec<Option<String>>], c: usize| r.iter().filter(|x| x[c].is_none()).count() as u64;
    let mut different = 0;
    let columns = COLUMNS
        .iter()
        .enumerate()
        .map(|(c, name)| {
            let d = t.iter().zip(j).filter(|(a, b)| a[c] != b[c]).count() as u64;
            different += d;
            let (a, b) = (missing(t, c), missing(j, c));
            Column {
                column: name,
                table_missing: a,
                json_missing: b,
                equal: a == b && d == 0 && t.len() == j.len(),
            }
        })
        .collect();
    (columns, different)
}

pub fn export(image: &Path, profile: &Path, folder: &Path) -> Result<ExportReport> {
    let (i, p) = profile::open_checked(image, profile)?;
    if folder.exists() {
        return Err(refuse("mem_export_exists", &folder.display().to_string()));
    }
    let list = procview::processes_of(&i, &p);
    let rows: Vec<Vec<Option<String>>> = list.records.iter().map(cells).collect();
    std::fs::create_dir(folder)?;
    let (tp, jp) = (folder.join(TABLE), folder.join(JSON));
    storage::write_new(&tp, table(&rows).as_bytes())?;
    let j = serde_json::to_vec_pretty(&json(&i, &p, &rows))
        .map_err(|e| refuse("mem_export_read", &e.to_string()))?;
    storage::write_new(&jp, &j)?;
    let (traw, jraw) = (std::fs::read(&tp)?, std::fs::read(&jp)?);
    let t = read_table(&traw).ok_or_else(|| refuse("mem_export_read", TABLE))?;
    let j = read_json(&jraw).ok_or_else(|| refuse("mem_export_read", JSON))?;
    let (columns, values_different) = compare(&t, &j);
    let same = t.len() == rows.len() && columns.iter().all(|c| c.equal);
    let mut findings = Vec::new();
    if !same {
        findings.push(Finding::anomaly(
            "mem_export_different",
            format!(
                "exports differ: records {} and {}, differing values {values_different}",
                t.len(),
                j.len()
            ),
        ));
    }
    if list.state != "ok" {
        findings.push(Finding::info(
            "mem_export_source_state",
            format!(
                "source list has state {}; export does not repair this",
                list.state
            ),
        ));
    }
    let counts: BTreeMap<_, _> = list.counts;
    Ok(ExportReport {
        schema: SCHEMA,
        source: Source::of(&i),
        profile: p.info,
        state: match (same, list.state) {
            (false, _) => "anomalies",
            (_, "ok") => "ok",
            _ => "partial",
        },
        table_file: tp.to_string_lossy().into_owned(),
        table_sha256: hash(&traw),
        json_file: jp.to_string_lossy().into_owned(),
        json_sha256: hash(&jraw),
        records: counts["records"],
        table_records: t.len() as u64,
        json_records: j.len() as u64,
        columns,
        values_different,
        same,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_between_the_files_are_counted() {
        let row = |pid: Option<&str>| {
            let mut r: Vec<Option<String>> = vec![Some("x".into()); COLUMNS.len()];
            r[0] = pid.map(Into::into);
            r
        };
        let a = vec![row(Some("4")), row(None)];
        assert_eq!(read_table(table(&a).as_bytes()).unwrap(), a);
        assert!(compare(&a, &a).0.iter().all(|c| c.equal));
        // A lost gap: 0 instead of a missing value.
        let (c, d) = compare(&a, &[row(Some("4")), row(Some("0"))]);
        assert_eq!((c[0].table_missing, c[0].json_missing, d), (1, 0, 1));
        assert!(!c[0].equal && c[1].equal);
        // A lost record.
        assert!(compare(&a, &a[..1]).0.iter().all(|c| !c.equal));
        assert!(read_table(b"pid\tname\r\n").is_none());
        assert!(read_table(table(&a).trim_end().as_bytes()).is_none());
        assert!(read_json(b"{\"records\":[{\"pid\":4}]}").is_none());
    }
}
