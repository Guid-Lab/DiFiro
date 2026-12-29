//! A category as data: which report fields become which columns. Reports of a
//! live reading and of a session have the same fields, so they give the same
//! table.
use super::{Cell, Column, Fact, Grid, Missing, Row, Source, fact};
use serde_json::Value;

/// How a report value is written and sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Number,
    Address,
    /// ISO 8601 in UTC, shown without the fraction and the zone.
    Utc,
    /// `h:mm:ss.fff`.
    Duration,
    /// Bytes shown in KB, rounded up as in Process Explorer.
    Kilobytes,
    /// Hexadecimal text that sorts by value.
    Hex,
    /// Dotted version that sorts by its numbers.
    Version,
    YesNo,
    List,
}

/// One report field. `at` is a JSON pointer from the row.
#[derive(Debug, Clone, Copy)]
pub struct Field {
    pub column: Column,
    pub at: &'static str,
    pub kind: Kind,
    /// What `null` means in this field.
    pub absent: Missing,
}

pub const fn field(column: Column, at: &'static str, kind: Kind) -> Field {
    Field {
        column,
        at,
        kind,
        absent: Missing::None,
    }
}

impl Field {
    pub const fn or(mut self, absent: Missing) -> Self {
        self.absent = absent;
        self
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Spec {
    pub id: &'static str,
    pub title: &'static str,
    /// JSON pointer to the list of rows.
    pub rows: &'static str,
    /// Fields that together identify a row between two readings.
    pub key: &'static [&'static str],
    pub fields: &'static [Field],
    /// Name of the column sorted at first. `-` before it sorts downwards.
    pub sort: Option<&'static str>,
}

pub fn text_of(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn grouped(n: u128) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn duration(text: &str) -> Option<u128> {
    let (whole, ms) = text.split_once('.')?;
    let mut total = 0u128;
    for part in whole.split(':') {
        total = total * 60 + part.parse::<u128>().ok()?;
    }
    Some(total * 1000 + ms.parse::<u128>().ok()?)
}

fn version(text: &str) -> Option<u128> {
    let mut parts = text.split('.');
    let mut rank = 0u128;
    for _ in 0..4 {
        let part: u16 = parts.next().map_or(Ok(0), str::parse).ok()?;
        rank = rank << 16 | u128::from(part);
    }
    parts.next().is_none().then_some(rank)
}

fn plain(v: &Value, kind: Kind) -> Cell {
    let text = text_of(v);
    let number = || text.parse::<u128>().ok();
    let rank = match kind {
        Kind::Text => None,
        Kind::Address => return Cell::address(text),
        Kind::Number => number(),
        Kind::Kilobytes => {
            return match number() {
                Some(n) => Cell::ranked(format!("{} KB", grouped(n.div_ceil(1024))), n),
                None => Cell::text(text),
            };
        }
        // ISO text sorts by time as it is. The fraction stays in the key.
        Kind::Utc => {
            let mut cell = Cell::text(text.clone());
            cell.text = super::clock(&text).trim_end_matches(" UTC").to_owned();
            return cell;
        }
        Kind::Duration => duration(&text),
        Kind::Hex => u128::from_str_radix(text.trim_start_matches("0x"), 16).ok(),
        Kind::Version => version(&text),
        Kind::YesNo => return Cell::text(if v == &Value::Bool(true) { "Yes" } else { "No" }),
        Kind::List => match v {
            Value::Array(all) if all.is_empty() => return Cell::missing(Missing::None),
            Value::Array(all) => {
                let all: Vec<String> = all.iter().map(text_of).collect();
                return Cell::text(all.join(", "));
            }
            _ => None,
        },
    };
    match rank {
        Some(n) => Cell::ranked(text, n),
        None => Cell::text(text),
    }
}

/// A field that is not in the report at all was not collected.
pub fn cell(row: &Value, at: &str, kind: Kind, absent: Missing) -> Cell {
    let Some(v) = row.pointer(at) else {
        return Cell::missing(Missing::NotCollected);
    };
    match v {
        Value::Null => Cell::missing(absent),
        Value::String(s) if s.is_empty() => Cell::missing(Missing::None),
        // A value with the result of its own Windows call.
        Value::Object(o) if o.contains_key("state") => {
            let value = o.get("value").or_else(|| o.get("path"));
            match o["state"].as_str().unwrap_or_default() {
                "ok" => match value {
                    Some(v) if !v.is_null() && v != "" => plain(v, kind),
                    _ => Cell::missing(Missing::None),
                },
                "none" => Cell::missing(Missing::None),
                "not_applicable" => Cell::missing(Missing::NotApplicable),
                "not_collected" => Cell::missing(Missing::NotCollected),
                "not_checked" => Cell::missing(Missing::NotChecked),
                "not_found" => Cell {
                    reason: o.get("error").and_then(Value::as_str).map(Into::into),
                    ..Cell::missing(Missing::None)
                },
                "exited" => Cell::failed(Some("The process has ended".into())),
                _ => Cell::failed(match o.get("error") {
                    Some(Value::String(why)) => Some(why.clone()),
                    Some(Value::Number(code)) => Some(format!("Windows error {code}")),
                    _ => None,
                }),
            }
        }
        v => plain(v, kind),
    }
}

/// Short forms for the tables of the category readings.
pub const fn text(name: &'static str, width: u16, at: &'static str) -> Field {
    field(Column::new(name, width), at, Kind::Text)
}
pub const fn number(name: &'static str, width: u16, at: &'static str) -> Field {
    field(Column::new(name, width).right(), at, Kind::Number)
}
pub const fn size(name: &'static str, width: u16, at: &'static str) -> Field {
    field(Column::new(name, width).right(), at, Kind::Kilobytes)
}
pub const fn utc(name: &'static str, at: &'static str) -> Field {
    field(Column::new(name, 164), at, Kind::Utc)
}
pub const fn yes(name: &'static str, width: u16, at: &'static str) -> Field {
    field(Column::new(name, width), at, Kind::YesNo)
}
pub const fn list(name: &'static str, width: u16, at: &'static str) -> Field {
    field(Column::new(name, width), at, Kind::List)
}
pub const fn hash(name: &'static str, at: &'static str) -> Field {
    field(Column::new(name, 420).optional(), at, Kind::Text)
}

impl Field {
    /// A column that is off until the user turns it on.
    pub const fn hidden(mut self) -> Self {
        self.column = self.column.optional();
        self
    }
}

impl Spec {
    /// A table from a report. Columns hidden at first are still in the
    /// details of every row.
    pub fn grid(&self, report: &Value, source: Source) -> Grid {
        let columns: Vec<Column> = self.fields.iter().map(|f| f.column).collect();
        let mut grid = Grid::new(self.id, self.title, source, &columns);
        let rows = report.pointer(self.rows).and_then(Value::as_array);
        for row in rows.into_iter().flatten() {
            let cells: Vec<Cell> = self
                .fields
                .iter()
                .map(|f| cell(row, f.at, f.kind, f.absent))
                .collect();
            let key: Vec<String> = self
                .key
                .iter()
                .map(|k| row.pointer(k).map(text_of).unwrap_or_default())
                .collect();
            let mut out = Row::new(key.join("|"), cells);
            out.details = self.details(&out.cells);
            out.provenance = provenance(row);
            grid.rows.push(out);
        }
        grid.sort = self.sort.and_then(|name| {
            let (name, descending) = match name.strip_prefix('-') {
                Some(name) => (name, true),
                None => (name, false),
            };
            let column = grid.column(name)?;
            Some(super::Sort { column, descending })
        });
        grid
    }

    /// A table of a category reading. `details` of a row adds to its columns.
    pub fn page(&self, report: &Value, source: Source) -> Grid {
        let mut grid = self.grid(report, source);
        grid.brief = true;
        let rows = report.pointer(self.rows).and_then(Value::as_array);
        for (out, row) in grid.rows.iter_mut().zip(rows.into_iter().flatten()) {
            let more = row["details"].as_array().into_iter().flatten();
            out.details = more
                .map(|d| fact(text_of(&d["name"]), text_of(&d["value"])))
                .filter(|f| !f.value.is_empty())
                .collect();
            out.depth = row["depth"].as_u64().unwrap_or_default() as u16;
            out.heading = row["heading"] == true;
            if out.heading {
                out.details.clear();
                for cell in out.cells.iter_mut().filter(|c| c.missing.is_some()) {
                    cell.text.clear();
                    cell.missing = None;
                }
            }
        }
        let table = self.rows.trim_start_matches("/tables/");
        let of = |list: &str, name: &str| -> Vec<Value> {
            let all = report[list].as_array().into_iter().flatten();
            all.filter(|v| v[name] == table).cloned().collect()
        };
        for u in of("unread", "table") {
            let text = format!("{} ({})", text_of(&u["source"]), text_of(&u["error"]));
            grid.unread.push(text);
        }
        for n in of("notes", "table") {
            grid.notes.push(text_of(&n["text"]));
        }
        grid.counts = vec![("Rows", grid.entries())];
        grid.settled()
    }

    fn details(&self, cells: &[Cell]) -> Vec<Fact> {
        let line = |(f, c): (&Field, &Cell)| fact(f.column.name, c.explained());
        self.fields.iter().zip(cells).map(line).collect()
    }
}

/// `source` of a session row: item, file, position and SHA-256.
fn provenance(row: &Value) -> Vec<Fact> {
    let lines = row.get("provenance").and_then(Value::as_object);
    let lines = lines.into_iter().flatten();
    lines.map(|(k, v)| fact(k.clone(), text_of(v))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn missing_values_use_one_vocabulary() {
        let row = json!({
            "null": null, "empty": "", "list": [],
            "ok": {"state": "ok", "value": "x"},
            "path": {"state": "ok", "path": "C:\\x", "error": null},
            "denied": {"state": "failed", "value": null, "error": 5},
            "gone": {"state": "exited", "path": null, "error": null},
            "na": {"state": "not_applicable", "value": null},
            "lost": {"state": "not_found", "error": "the folder 5-1 was not found"},
        });
        let get = |at, absent| {
            let c = cell(&row, at, Kind::Text, absent);
            (c.text, c.reason)
        };
        assert_eq!(get("/other", Missing::None).0, "Not collected");
        assert_eq!(get("/null", Missing::NotApplicable).0, "Not applicable");
        assert_eq!(get("/empty", Missing::NotApplicable).0, "None");
        assert_eq!(get("/ok", Missing::None).0, "x");
        assert_eq!(get("/path", Missing::None).0, "C:\\x");
        assert_eq!(
            get("/denied", Missing::None),
            ("Read failed".into(), Some("Windows error 5".into()))
        );
        assert_eq!(get("/gone", Missing::None).0, "Read failed");
        assert_eq!(
            get("/lost", Missing::NotApplicable),
            ("None".into(), Some("the folder 5-1 was not found".into()))
        );
        assert_eq!(get("/na", Missing::None).0, "Not applicable");
        assert_eq!(cell(&row, "/list", Kind::List, Missing::None).text, "None");
    }

    #[test]
    fn values_sort_by_meaning() {
        let less = |a: Value, b: Value, kind| {
            let (a, b) = (plain(&a, kind), plain(&b, kind));
            assert!(a.key < b.key, "{} {}", a.text, b.text);
        };
        less(json!("9"), json!("10"), Kind::Number);
        less(json!("0:59:59.999"), json!("10:00:00.000"), Kind::Duration);
        less(json!("6.2.9.0"), json!("6.10.1.0"), Kind::Version);
        less(json!("0xFF"), json!("0x100"), Kind::Hex);
        less(
            json!("2026-12-23T14:32:05.1Z"),
            json!("2026-12-23T14:32:05.2Z"),
            Kind::Utc,
        );
        assert_eq!(
            plain(&json!(1_263_616u64), Kind::Kilobytes).text,
            "1,234 KB"
        );
        assert_eq!(plain(&json!(1), Kind::Kilobytes).text, "1 KB");
        assert_eq!(
            plain(&json!("2026-12-23T14:32:05.1234567Z"), Kind::Utc).text,
            "2026-12-23 14:32:05"
        );
        // A damaged number is shown as it is, never as zero.
        assert_eq!(plain(&json!("x"), Kind::Number).text, "x");
    }
}
