//! UI-27. One reading of a category: named tables of plain rows, with the
//! sources that could not be read and the limits that apply.
use crate::Result;
use serde_json::{Map, Value, json};

/// Rows of one table. The rest is counted and named, never dropped silently.
pub const MAX_ROWS: usize = 50_000;

pub(crate) fn is_row_limit(entry: &Value) -> bool {
    entry["limit"] == true && entry["source"] == "Row limit"
}

pub struct Reading {
    id: &'static str,
    started: String,
    tables: Map<String, Value>,
    unread: Vec<Value>,
    notes: Vec<Value>,
}

impl Reading {
    pub fn new(id: &'static str) -> Self {
        Self {
            id,
            started: crate::category::now_utc(),
            tables: Map::new(),
            unread: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn table(&mut self, name: &str, mut rows: Vec<Value>) {
        if rows.len() > MAX_ROWS {
            self.row_limit(
                name,
                format!("First {MAX_ROWS} of {} rows are shown.", rows.len()),
            );
            rows.truncate(MAX_ROWS);
        }
        self.tables.insert(name.to_owned(), Value::Array(rows));
    }

    pub fn row_limit(&mut self, table: &str, why: impl ToString) {
        self.unread.push(json!({
            "table": table, "source": "Row limit", "error": why.to_string(), "limit": true,
        }));
    }

    /// A source of `table` that gave no answer.
    pub fn unread(&mut self, table: &str, source: impl Into<String>, why: impl ToString) {
        let (source, error): (String, String) = (source.into(), why.to_string());
        self.unread
            .push(json!({"table": table, "source": source, "error": error}));
    }

    /// The value of a source, or its failure under its own name.
    pub fn take<T, E: ToString>(
        &mut self,
        table: &str,
        source: impl Into<String>,
        got: std::result::Result<T, E>,
    ) -> Option<T> {
        match got {
            Ok(v) => Some(v),
            Err(e) => {
                self.unread(table, source, e);
                None
            }
        }
    }

    pub fn note(&mut self, table: &str, text: impl Into<String>) {
        self.notes
            .push(json!({"table": table, "text": text.into()}));
    }

    pub fn finish(self) -> Result<Value> {
        let state = if self.unread.is_empty() {
            "ok"
        } else {
            "partial"
        };
        Ok(json!({
            "schema": format!("difiro.live-{}/1", self.id),
            "evidence": false,
            "note": super::NOTE,
            "read_started_utc": self.started,
            "read_finished_utc": crate::category::now_utc(),
            "state": state,
            "tables": self.tables,
            "unread": self.unread,
            "notes": self.notes,
        }))
    }
}

/// Text of a Windows error code.
pub fn windows(code: u32) -> String {
    match code {
        2 | 3 => "not found".into(),
        5 => "access denied".into(),
        32 | 33 => "in use by Windows".into(),
        80 | 183 => "a file with this name exists already".into(),
        c => format!("Windows error {c}"),
    }
}

/// Why a file could not be read, without the path that is already known.
pub fn io(e: &std::io::Error) -> String {
    e.raw_os_error()
        .map_or_else(|| e.kind().to_string(), |c| windows(c as u32))
}

pub fn failed(e: &crate::Error) -> String {
    match e {
        crate::Error::Io(e) => io(e),
        e => e.to_string(),
    }
}

/// "YYYY-MM-DDThh:mm:ss.fffffffZ", or null for a time that was never set.
pub fn time(filetime: u64) -> Value {
    if filetime == 0 || filetime == u64::MAX || filetime == i64::MAX as u64 {
        Value::Null
    } else {
        crate::original::utc(filetime).into()
    }
}

pub fn value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_source_makes_the_reading_partial_and_a_cut_is_told() {
        let mut r = Reading::new("system");
        r.table("a", vec![json!({}); MAX_ROWS + 1]);
        let whole = Reading::new("system").finish().unwrap();
        assert_eq!(whole["state"], "ok");
        assert!(r.take::<(), _>("a", "SYSTEM", Err(windows(5))).is_none());
        let v = r.finish().unwrap();
        assert_eq!(v["state"], "partial");
        assert_eq!(v["schema"], "difiro.live-system/1");
        assert_eq!(v["evidence"], false);
        assert_eq!(v["tables"]["a"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(
            v["unread"][0]["error"],
            "First 50000 of 50001 rows are shown."
        );
        assert_eq!(v["unread"][1]["error"], "access denied");
        assert_eq!(time(0), Value::Null);
        assert_eq!(
            time(116_444_736_000_000_000),
            "1970-01-01T00:00:00.0000000Z"
        );
    }
}
