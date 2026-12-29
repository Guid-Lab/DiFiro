//! UI-27. Timeline: the times of the other categories in one table.
use super::page::{self, Tab, tab};
use super::reading::{MAX_ROWS, Reading, failed};
use crate::grid::Missing;
use crate::grid::spec::{self, Field, Kind, Spec};
use crate::{Result, category};
use serde_json::{Value, json};

pub const TIMELINE: &[Tab] = &[tab(Spec {
    id: "timeline",
    title: "Timeline",
    rows: "/tables/timeline",
    key: &["/source", "/table", "/type", "/time", "/key"],
    fields: &[
        spec::utc("Time", "/time"),
        spec::text("Time Type", 150, "/type"),
        spec::text("Source", 110, "/source"),
        spec::text("Description", 560, "/description").or(Missing::None),
        spec::text("Table", 130, "/table").hidden(),
    ],
    sort: Some("-Time"),
})];

/// Categories whose times are merged. The very long ones keep their own table.
const SOURCES: &[&str] = &[
    "system",
    "accounts",
    "domain",
    "rules",
    "powershell",
    "prefetch",
    "amcache",
    "lnk",
    "jumplists",
    "shellbags",
    "usb",
    "shadow",
    "deleted",
    "browsers",
    "extensions",
    "addins",
    "cloud",
    "credentials",
    "hyperv",
    "wsl",
    "vdisks",
    "virtualbox",
];

/// Tables that repeat the times of another table.
const REPEATED: &[&str] = &["lnk-times", "prefetch-volumes", "all_credentials"];

const NOTE: &str =
    "Times from different sources have different meanings. Their order is not always certain.";
const LEFT_OUT: &str = "Not included: Active Directory, Domain Controller Events, Autostart, Registry, Event logs, SRUM, Files, MFT, USN journal, $LogFile and Mail. They have their own tables.";

/// What a row is about: its first columns that hold a value.
fn description(row: &Value, fields: &[Field]) -> String {
    let mut out: Vec<String> = Vec::new();
    for f in fields.iter().filter(|f| f.column.shown) {
        if f.kind == Kind::Utc || (out.is_empty() && f.column.right) || f.column.name == "#" {
            continue;
        }
        let cell = spec::cell(row, f.at, f.kind, f.absent);
        if cell.missing.is_some() || cell.text.is_empty() {
            continue;
        }
        out.push(if out.is_empty() {
            cell.text
        } else {
            format!("{}: {}", f.column.name, cell.text)
        });
        if out.len() == 3 {
            break;
        }
    }
    out.join(" \u{b7} ")
}

fn time<'a>(row: &'a Value, at: &str) -> Option<&'a str> {
    let v = row.pointer(at)?;
    let v = if v.is_object() { &v["value"] } else { v };
    v.as_str().filter(|t| t.len() >= 19)
}

/// Adds every time of a category reading.
fn merge(r: &mut Reading, rows: &mut Vec<Value>, id: &str, report: &Value) {
    let source = category::find(id).map_or(id, |c| c.title);
    let mut seen = Vec::new();
    for t in page::find(id).map_or(&[][..], |p| p.tabs) {
        let s = &t.spec;
        if REPEATED.contains(&s.id) || seen.contains(&(s.id, s.rows)) {
            continue;
        }
        seen.push((s.id, s.rows));
        let times: Vec<_> = s.fields.iter().filter(|f| f.kind == Kind::Utc).collect();
        let list = report.pointer(s.rows).and_then(Value::as_array);
        for row in list.into_iter().flatten() {
            let mut about = None;
            for f in &times {
                let Some(time) = time(row, f.at) else {
                    continue;
                };
                let about = about.get_or_insert_with(|| {
                    let key = s.key.iter().filter_map(|k| row.pointer(k));
                    let key: Vec<_> = key.map(spec::text_of).collect();
                    (description(row, s.fields), key.join("|"))
                });
                rows.push(json!({
                    "time": time, "type": f.column.name, "source": source,
                    "table": s.title, "description": about.0, "key": about.1,
                }));
            }
        }
    }
    for u in report["unread"].as_array().into_iter().flatten() {
        let error = spec::text_of(&u["error"]);
        if super::reading::is_row_limit(u) {
            let table = spec::text_of(&u["table"]);
            r.row_limit("timeline", format!("{source} ({table}): {error}"));
        } else {
            let from = format!("{source}: {}", spec::text_of(&u["source"]));
            r.unread("timeline", from, error);
        }
    }
}

fn newest(r: &mut Reading, rows: &mut Vec<Value>) {
    rows.sort_by(|a, b| b["time"].as_str().cmp(&a["time"].as_str()));
    if rows.len() > MAX_ROWS {
        let all = rows.len();
        r.row_limit(
            "timeline",
            format!("The newest {MAX_ROWS} of {all} times are shown."),
        );
        rows.truncate(MAX_ROWS);
    }
}

/// The full profile derives its timeline from the exact reports committed to the session.
pub(crate) fn saved_timeline(mut load: impl FnMut(&str) -> Result<Value>) -> Result<Value> {
    let mut r = Reading::new("timeline");
    let mut rows = Vec::new();
    for &id in SOURCES {
        if let Some(report) = r.take("timeline", id, load(id).map_err(|e| failed(&e))) {
            merge(&mut r, &mut rows, id, &report);
        }
    }
    newest(&mut r, &mut rows);
    r.note(
        "timeline",
        "Derived from this session's saved reports. Source checksums are in index.json.",
    );
    r.note("timeline", NOTE);
    r.note("timeline", LEFT_OUT);
    r.table("timeline", rows);
    r.finish()
}

pub fn timeline(_: &str) -> Result<Value> {
    let mut r = Reading::new("timeline");
    let read: Vec<_> = std::thread::scope(|s| {
        let all: Vec<_> = SOURCES
            .iter()
            .map(|id| (*id, s.spawn(move || page::report(id))))
            .collect();
        all.into_iter().map(|(id, t)| (id, t.join())).collect()
    });
    let mut rows = Vec::new();
    for (id, got) in read {
        let got = match got {
            Ok(got) => got.map_err(|e| failed(&e)),
            Err(_) => Err("the reading stopped".into()),
        };
        if let Some(report) = r.take("timeline", id, got) {
            merge(&mut r, &mut rows, id, &report);
        }
    }
    newest(&mut r, &mut rows);
    r.note("timeline", NOTE);
    r.note("timeline", LEFT_OUT);
    r.table("timeline", rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_source_has_times() {
        for id in SOURCES {
            let page = page::find(id).expect(id);
            let fields = page.tabs.iter().flat_map(|t| t.spec.fields);
            assert!(fields.clone().any(|f| f.kind == Kind::Utc), "{id}");
        }
    }

    #[test]
    fn times_of_a_table_become_rows_and_failures_stay_named() {
        let report = json!({
            "tables": {"prefetch": [{
                "executable": "CMD.EXE",
                "run_count": 3,
                "runs": ["2026-12-23T10:00:00.0000000Z"],
                "created": "2026-12-20T10:00:00.0000000Z",
                "modified": null,
            }]},
            "unread": [{"table": "prefetch", "source": "A.pf", "error": "access denied"}],
        });
        let mut r = Reading::new("timeline");
        let mut rows = Vec::new();
        merge(&mut r, &mut rows, "prefetch", &report);
        newest(&mut r, &mut rows);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["type"], "Last Run");
        assert_eq!(rows[0]["source"], "Prefetch");
        let text = rows[0]["description"].as_str().unwrap();
        assert!(text.starts_with("CMD.EXE \u{b7} Run Count: 3"), "{text}");
        let v = r.finish().unwrap();
        assert_eq!(v["unread"][0]["source"], "Prefetch: A.pf");
    }

    #[test]
    fn timeline_inherits_only_explicit_limits_and_preserves_read_failures() {
        let mut input = Reading::new("prefetch");
        input.row_limit("files", "First 50000 of 50001 rows are shown.");
        input.unread("prefetch", "A.pf", "access denied");
        input.unread("prefetch", "Row limit", "unmarked");
        input.unread("prefetch", "B.pf", "unreadable");
        let mut report = input.finish().unwrap();
        report["unread"][3]["limit"] = json!(true);
        let mut r = Reading::new("timeline");
        merge(&mut r, &mut Vec::new(), "prefetch", &report);
        let v = r.finish().unwrap();
        assert_eq!(v["state"], "partial");
        assert_eq!(
            v["unread"],
            json!([
                {"table":"timeline","source":"Row limit","limit":true,
                 "error":"Prefetch (files): First 50000 of 50001 rows are shown."},
                {"table":"timeline","source":"Prefetch: A.pf","error":"access denied"},
                {"table":"timeline","source":"Prefetch: Row limit","error":"unmarked"},
                {"table":"timeline","source":"Prefetch: B.pf","error":"unreadable"}
            ])
        );
    }

    #[test]
    fn only_the_oldest_times_are_left_out() {
        let mut r = Reading::new("timeline");
        let row = |n: usize| json!({"time": format!("2026-01-01T00:00:00.{n:07}Z")});
        let mut rows: Vec<_> = (0..=MAX_ROWS).map(row).collect();
        newest(&mut r, &mut rows);
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(rows[MAX_ROWS - 1], row(1));
        let report = r.finish().unwrap();
        assert_eq!(report["state"], "partial");
        assert_eq!(report["unread"][0]["source"], "Row limit");
        assert_eq!(
            report["unread"][0]["error"],
            "The newest 50000 of 50001 times are shown."
        );
    }
}
