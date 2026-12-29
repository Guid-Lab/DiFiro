//! SQLite database copies (group WEB, browser history). Every reader works
//! on a copy taken earlier, holds it in memory for reading only and never
//! opens it with an SQLite engine, never checkpoints, replays or repairs it
//! and never writes next to it.
//!
//! Format source: SQLite, "Database File Format",
//! https://www.sqlite.org/fileformat2.html, and "Write-Ahead Logging",
//! https://sqlite.org/wal.html, read 2026-12-19. SQLite and its
//! documentation are in the public domain. No code was copied: the reader
//! below is written from the format description only. The browser plugins
//! of fox-it/dissect.target (AGPL v3, revision 46c4a45) were read as a list
//! of tables and columns, never as code.
pub mod set;
#[cfg(any(test, feature = "lab-corpus"))]
pub mod synth;
pub mod wal;

use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

/// The 16 bytes every database file starts with.
pub const MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// Largest copy read into memory. Browser databases stay far below it.
pub const READ_MAX: u64 = 1 << 30;
/// Largest payload assembled from overflow pages.
const PAYLOAD_MAX: u64 = 1 << 28;

pub(crate) fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
pub(crate) fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// SQLite variable-length integer: one to nine bytes, big-endian, seven
/// bits per byte, all eight bits of the ninth. Returns the value and length.
pub fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let x = *b.get(at.checked_add(i)?)?;
        if i == 8 {
            return Some(((v << 8) | u64::from(x), 9));
        }
        v = (v << 7) | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// The 100-byte database header.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Header {
    pub page_size: u32,
    pub write_version: u8,
    pub read_version: u8,
    pub reserved: u8,
    pub change_counter: u32,
    /// Page count as written in the header; trusted only when valid.
    pub page_count: u32,
    pub page_count_valid: bool,
    pub freelist_trunk: u32,
    pub freelist_pages: u32,
    pub schema_cookie: u32,
    pub schema_format: u32,
    /// "utf-8", "utf-16le", "utf-16be" or "unknown".
    pub text_encoding: &'static str,
    pub user_version: u32,
    pub application_id: u32,
    pub version_valid_for: u32,
    pub sqlite_version: u32,
    /// "wal" when both version bytes are 2, "rollback" when both are 1.
    pub journal_mode: &'static str,
}

/// Parses and checks the database header. `Err` names why the bytes are no
/// SQLite database the reader can use.
pub fn parse_header(b: &[u8]) -> Result<Header, String> {
    if b.len() < 100 {
        return Err(format!("header has {} B, 100 B required", b.len()));
    }
    if &b[..16] != MAGIC {
        return Err("“SQLite format 3” signature missing".into());
    }
    let raw = u32::from(be16(b, 16).unwrap_or(0));
    let page_size = if raw == 1 { 65536 } else { raw };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(format!("invalid page size {raw}"));
    }
    let reserved = b[20];
    if page_size - u32::from(reserved) < 480 {
        return Err(format!("too few usable page bytes ({reserved} reserved)"));
    }
    let n = |i| be32(b, i).unwrap_or(0);
    let change_counter = n(24);
    let version_valid_for = n(92);
    let page_count = n(28);
    let (w, r) = (b[18], b[19]);
    Ok(Header {
        page_size,
        write_version: w,
        read_version: r,
        reserved,
        change_counter,
        page_count,
        page_count_valid: page_count != 0 && change_counter == version_valid_for,
        freelist_trunk: n(32),
        freelist_pages: n(36),
        schema_cookie: n(40),
        schema_format: n(44),
        text_encoding: match n(56) {
            1 => "utf-8",
            2 => "utf-16le",
            3 => "utf-16be",
            _ => "unknown",
        },
        user_version: n(60),
        application_id: n(68),
        version_valid_for,
        sqlite_version: n(96),
        journal_mode: match (w, r) {
            (2, 2) => "wal",
            (1, 1) => "rollback",
            _ => "unknown",
        },
    })
}

/// Pages of one view: the main file with, for the committed view, the
/// newest committed WAL frame of each page laid over it.
pub struct Pager<'a> {
    main: &'a [u8],
    page_size: usize,
    usable: usize,
    pages: u32,
    overlay: BTreeMap<u32, &'a [u8]>,
}

impl<'a> Pager<'a> {
    pub fn new(
        main: &'a [u8],
        h: &Header,
        pages: u32,
        overlay: BTreeMap<u32, &'a [u8]>,
    ) -> Pager<'a> {
        Pager {
            main,
            page_size: h.page_size as usize,
            usable: (h.page_size - u32::from(h.reserved)) as usize,
            pages,
            overlay,
        }
    }
    pub fn pages(&self) -> u32 {
        self.pages
    }
    pub fn usable(&self) -> usize {
        self.usable
    }
    /// Page `n` (1-based) of this view, or `None` past its end or the copy.
    pub fn page(&self, n: u32) -> Option<&'a [u8]> {
        if n == 0 || n > self.pages {
            return None;
        }
        if let Some(p) = self.overlay.get(&n) {
            return Some(p);
        }
        let at = (n as usize - 1).checked_mul(self.page_size)?;
        self.main.get(at..at + self.page_size)
    }
}

/// One value of a record.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
}

/// One row of a table b-tree, its payload still encoded.
#[derive(Clone, Debug)]
pub struct RawRow {
    pub rowid: i64,
    pub page: u32,
    pub payload: Vec<u8>,
}

/// Result of walking one table b-tree.
#[derive(Default, Debug)]
pub struct Walk {
    pub rows: Vec<RawRow>,
    pub pages: usize,
    pub errors: Vec<String>,
}

fn local_size(usable: usize, p: u64) -> usize {
    let x = usable - 35;
    if p <= x as u64 {
        return p as usize;
    }
    let m = ((usable - 12) * 32 / 255) - 23;
    let k = m + ((p - m as u64) % (usable as u64 - 4)) as usize;
    if k <= x { k } else { m }
}

/// Every row of the table b-tree rooted at `root`, in rowid order. Damage is
/// recorded in `errors` and the walk goes on with the pages it can still read.
pub fn walk_table(p: &Pager, root: u32) -> Walk {
    let mut w = Walk::default();
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if !seen.insert(n) {
            w.errors.push(format!("page {n} visited again (tree loop)"));
            continue;
        }
        let Some(page) = p.page(n) else {
            w.errors.push(format!("page {n} outside the view or copy"));
            continue;
        };
        w.pages += 1;
        let h = if n == 1 { 100 } else { 0 };
        let (Some(&kind), Some(cells)) = (page.get(h), be16(page, h + 3)) else {
            w.errors.push(format!("page {n}: header truncated"));
            continue;
        };
        match kind {
            13 => {
                for i in 0..cells as usize {
                    match leaf_cell(p, page, h + 8 + 2 * i) {
                        Ok(r) => w.rows.push(RawRow {
                            rowid: r.0,
                            page: n,
                            payload: r.1,
                        }),
                        Err(e) => w.errors.push(format!("page {n}, cell {i}: {e}")),
                    }
                }
            }
            5 => {
                let mut kids = Vec::with_capacity(cells as usize + 1);
                for i in 0..cells as usize {
                    match be16(page, h + 12 + 2 * i).and_then(|o| be32(page, o as usize)) {
                        Some(c) => kids.push(c),
                        None => w
                            .errors
                            .push(format!("page {n}, cell {i}: outside the page")),
                    }
                }
                match be32(page, h + 8) {
                    Some(r) => kids.push(r),
                    None => w
                        .errors
                        .push(format!("page {n}: rightmost pointer missing")),
                }
                stack.extend(kids.into_iter().rev());
            }
            k => w.errors.push(format!(
                "page {n}: type {k} does not belong to a table tree"
            )),
        }
    }
    w
}

fn leaf_cell(p: &Pager, page: &[u8], ptr: usize) -> Result<(i64, Vec<u8>), String> {
    let at = be16(page, ptr).ok_or("cell pointer outside the page")? as usize;
    let (size, a) = varint(page, at).ok_or("payload length truncated")?;
    let (rowid, b) = varint(page, at + a).ok_or("rowid truncated")?;
    if size > PAYLOAD_MAX {
        return Err(format!("payload {size} B exceeds the limit"));
    }
    let start = at + a + b;
    let local = local_size(p.usable(), size);
    let mut out = page
        .get(start..start + local)
        .ok_or("payload outside the page")?
        .to_vec();
    if (local as u64) < size {
        let mut next = be32(page, start + local).ok_or("overflow pointer missing")?;
        let mut seen = HashSet::new();
        while (out.len() as u64) < size {
            if !seen.insert(next) {
                return Err(format!("overflow page loop at {next}"));
            }
            let o = p
                .page(next)
                .ok_or(format!("overflow page {next} outside the view"))?;
            let take = (size - out.len() as u64).min(p.usable() as u64 - 4) as usize;
            out.extend_from_slice(o.get(4..4 + take).ok_or("overflow page truncated")?);
            next = be32(o, 0).unwrap_or(0);
        }
    }
    Ok((rowid as i64, out))
}

fn text(b: &[u8], enc: &str) -> String {
    let units = |f: fn([u8; 2]) -> u16| {
        let u: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| f(*c)).collect();
        String::from_utf16_lossy(&u)
    };
    match enc {
        "utf-16le" => units(u16::from_le_bytes),
        "utf-16be" => units(u16::from_be_bytes),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

/// Decodes one record. `enc` is the database text encoding.
pub fn decode_record(b: &[u8], enc: &str) -> Result<Vec<Value>, String> {
    let (hs, n) = varint(b, 0).ok_or("record header truncated")?;
    let hs = usize::try_from(hs).map_err(|_| "record header too large")?;
    if hs > b.len() || hs < n {
        return Err(format!(
            "record header {hs} B beyond the {} B payload",
            b.len()
        ));
    }
    let (mut at, mut body) = (n, hs);
    let mut out = Vec::new();
    while at < hs {
        let (t, k) = varint(b, at).ok_or("column type truncated")?;
        at += k;
        let len = match t {
            0 | 8 | 9 => 0,
            1..=4 => t as usize,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return Err(format!("reserved column type {t}")),
            _ => ((t - 12) / 2) as usize,
        };
        let v = b.get(body..body + len).ok_or("value outside the payload")?;
        body += len;
        out.push(match t {
            0 => Value::Null,
            1..=6 => {
                let mut x: i64 = if v[0] & 0x80 != 0 { -1 } else { 0 };
                for &c in v {
                    x = (x << 8) | i64::from(c);
                }
                Value::Int(x)
            }
            7 => Value::Real(f64::from_be_bytes(
                v.try_into().map_err(|_| "number truncated")?,
            )),
            8 => Value::Int(0),
            9 => Value::Int(1),
            _ if t % 2 == 0 => Value::Blob(v.to_vec()),
            _ => Value::Text(text(v, enc)),
        });
    }
    Ok(out)
}

/// One row of `sqlite_schema`.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SchemaEntry {
    pub kind: String,
    pub name: String,
    pub tbl_name: String,
    pub rootpage: u32,
    #[serde(skip)]
    pub sql: Option<String>,
}

/// Rows of `sqlite_schema` (page 1) and the errors met on the way.
pub fn schema(p: &Pager, enc: &str) -> (Vec<SchemaEntry>, Vec<String>) {
    let w = walk_table(p, 1);
    let mut errors = w.errors;
    let mut out = Vec::new();
    for r in w.rows {
        match decode_record(&r.payload, enc) {
            Ok(v) if v.len() >= 5 => out.push(SchemaEntry {
                kind: v[0].as_text().unwrap_or_default().into(),
                name: v[1].as_text().unwrap_or_default().into(),
                tbl_name: v[2].as_text().unwrap_or_default().into(),
                rootpage: v[3]
                    .as_i64()
                    .and_then(|x| u32::try_from(x).ok())
                    .unwrap_or(0),
                sql: v[4].as_text().map(str::to_owned),
            }),
            Ok(v) => errors.push(format!("schema row {} has {} columns", r.rowid, v.len())),
            Err(e) => errors.push(format!("schema row {}: {e}", r.rowid)),
        }
    }
    (out, errors)
}

/// Columns of a table as declared in its `CREATE TABLE` text.
#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct Columns {
    pub names: Vec<String>,
    /// Index of the INTEGER PRIMARY KEY column, stored as the rowid.
    pub rowid_alias: Option<usize>,
    pub without_rowid: bool,
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() >= 2 {
        let (f, l) = (b[0], b[b.len() - 1]);
        if (f == b'"' && l == b'"') || (f == b'`' && l == b'`') || (f == b'[' && l == b']') {
            let q = &s[1..s.len() - 1];
            return if f == b'"' {
                q.replace("\"\"", "\"")
            } else {
                q.into()
            };
        }
        if f == b'\'' && l == b'\'' {
            return s[1..s.len() - 1].replace("''", "'");
        }
    }
    s.into()
}

/// Splits at top-level commas, outside quotes and nested parentheses.
fn split_top(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut quote) = (Vec::new(), String::new(), 0i32, None);
    for c in s.chars() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == q {
                    quote = None;
                }
                continue;
            }
            None => match c {
                '\'' | '"' | '`' => quote = Some(c),
                '[' => quote = Some(']'),
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
                _ => {}
            },
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// First identifier or quoted name of `s` and the rest.
fn first_token(s: &str) -> (String, &str) {
    let s = s.trim_start();
    let close = match s.chars().next() {
        Some('"') => Some('"'),
        Some('`') => Some('`'),
        Some('[') => Some(']'),
        Some('\'') => Some('\''),
        _ => None,
    };
    let end = match close {
        Some(q) => s[1..].find(q).map_or(s.len(), |i| i + 2),
        None => s
            .find(|c: char| c.is_whitespace() || c == '(')
            .unwrap_or(s.len()),
    };
    (unquote(&s[..end]), &s[end..])
}

/// Column names of a `CREATE TABLE` statement, or `None` when the text is
/// not one the reader understands (for example `CREATE TABLE ... AS`).
pub fn columns(sql: &str) -> Option<Columns> {
    let open = sql.find('(')?;
    let mut depth = 0;
    let mut close = None;
    let mut quote = None;
    for (i, c) in sql.char_indices().skip_while(|(i, _)| *i < open) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '[' => quote = Some(']'),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let mut c = Columns {
        without_rowid: sql[close + 1..]
            .to_ascii_uppercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|w| w[0] == "WITHOUT" && w[1].trim_end_matches(',') == "ROWID"),
        ..Columns::default()
    };
    let mut types = Vec::new();
    let mut table_pk: Option<Vec<String>> = None;
    for part in split_top(&sql[open + 1..close]) {
        let (name, rest) = first_token(&part);
        let up = name.to_ascii_uppercase();
        let quoted = part.trim_start().starts_with(['"', '`', '[', '\'']);
        if !quoted
            && matches!(
                up.as_str(),
                "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN"
            )
        {
            let u = part.to_ascii_uppercase();
            if let (Some(k), true) = (u.find("PRIMARY KEY"), up != "CHECK") {
                let tail = &part[k + 11..];
                if let (Some(a), Some(b)) = (tail.find('('), tail.find(')')) {
                    table_pk = Some(
                        split_top(&tail[a + 1..b])
                            .iter()
                            .map(|s| first_token(s).0)
                            .collect(),
                    );
                }
            }
            continue;
        }
        let words: Vec<String> = rest
            .to_ascii_uppercase()
            .split(|ch: char| ch.is_whitespace() || ch == '(' || ch == ')' || ch == ',')
            .filter(|w| !w.is_empty())
            .map(str::to_owned)
            .collect();
        let ty = words.first().cloned().unwrap_or_default();
        let pk = words
            .windows(2)
            .position(|w| w[0] == "PRIMARY" && w[1] == "KEY");
        let desc = pk.is_some_and(|i| words.get(i + 2).is_some_and(|w| w == "DESC"));
        if ty == "INTEGER" && pk.is_some() && !desc {
            c.rowid_alias = Some(c.names.len());
        }
        types.push(ty);
        c.names.push(name);
    }
    if let (None, Some(pk)) = (c.rowid_alias, table_pk)
        && pk.len() == 1
        && let Some(i) = c.names.iter().position(|n| n.eq_ignore_ascii_case(&pk[0]))
        && types[i] == "INTEGER"
    {
        c.rowid_alias = Some(i);
    }
    if c.without_rowid {
        c.rowid_alias = None;
    }
    (!c.names.is_empty()).then_some(c)
}

/// Values of one row laid out on the declared columns. A record shorter
/// than the declaration (column added later with ALTER TABLE) is padded
/// with NULL and reported through the returned flag.
pub fn row_values(cols: &Columns, rowid: i64, mut v: Vec<Value>) -> (Vec<Value>, bool) {
    let short = v.len() < cols.names.len();
    v.resize(cols.names.len().max(v.len()), Value::Null);
    if let Some(i) = cols.rowid_alias
        && v[i] == Value::Null
    {
        v[i] = Value::Int(rowid);
    }
    (v, short)
}

/// Rows of one table decoded onto its declared columns.
#[derive(Debug, Default)]
pub struct TableRows {
    pub columns: Columns,
    pub rows: Vec<(i64, Vec<Value>)>,
    /// Damaged pages, cells or records; the rows read are a lower bound.
    pub errors: Vec<String>,
    /// Records shorter than the declaration, padded with NULL.
    pub short_rows: u64,
}

impl TableRows {
    /// Index of a column by name, ignoring ASCII case.
    pub fn col(&self, name: &str) -> Option<usize> {
        self.columns
            .names
            .iter()
            .position(|c| c.eq_ignore_ascii_case(name))
    }
}

/// Table `name` of a view, or `None` when the schema has no such table.
pub fn read_table(p: &Pager, enc: &str, entries: &[SchemaEntry], name: &str) -> Option<TableRows> {
    let e = entries
        .iter()
        .find(|e| e.kind == "table" && e.name.eq_ignore_ascii_case(name))?;
    let mut t = TableRows::default();
    let Some(cols) = e.sql.as_deref().and_then(columns) else {
        t.errors
            .push(format!("table {name}: unreadable column declaration"));
        return Some(t);
    };
    t.columns = cols;
    if t.columns.without_rowid || e.rootpage == 0 {
        t.errors.push(format!(
            "table {name}: layout without rowid or without root"
        ));
        return Some(t);
    }
    let w = walk_table(p, e.rootpage);
    t.errors = w.errors;
    for r in w.rows {
        match decode_record(&r.payload, enc) {
            Ok(v) => {
                let (v, short) = row_values(&t.columns, r.rowid, v);
                t.short_rows += u64::from(short);
                t.rows.push((r.rowid, v));
            }
            Err(e) => t.errors.push(format!("table {name}, row {}: {e}", r.rowid)),
        }
    }
    Some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_lengths_and_ninth_byte() {
        assert_eq!(varint(&[0x05], 0), Some((5, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Some((128, 2)));
        let nine = [0xff; 9];
        assert_eq!(varint(&nine, 0), Some((u64::MAX, 9)));
        assert_eq!(varint(&[0x81], 0), None);
    }

    #[test]
    fn header_rejects_bad_magic_size_and_page() {
        assert!(parse_header(&[0; 50]).is_err());
        let mut h = [0u8; 100];
        assert!(parse_header(&h).is_err());
        h[..16].copy_from_slice(MAGIC);
        h[16..18].copy_from_slice(&1000u16.to_be_bytes());
        assert!(parse_header(&h).unwrap_err().contains("page size"));
        h[16..18].copy_from_slice(&1u16.to_be_bytes());
        h[18] = 2;
        h[19] = 2;
        let p = parse_header(&h).unwrap();
        assert_eq!((p.page_size, p.journal_mode), (65536, "wal"));
    }

    #[test]
    fn record_types_and_reserved() {
        // header 6: types 1 (int8), 8 (zero), 9 (one), 13+2*2 (text 2), 0
        let r = [6, 1, 8, 9, 17, 0, 0xfe, b'h', b'i'];
        let v = decode_record(&r, "utf-8").unwrap();
        assert_eq!(
            v,
            vec![
                Value::Int(-2),
                Value::Int(0),
                Value::Int(1),
                Value::Text("hi".into()),
                Value::Null
            ]
        );
        assert!(decode_record(&[2, 10], "utf-8").is_err());
        assert!(decode_record(&[2, 6, 1], "utf-8").is_err());
        assert!(decode_record(&[9], "utf-8").is_err());
    }

    #[test]
    fn create_table_columns_alias_and_constraints() {
        let c = columns(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,\"title, x\" TEXT DEFAULT 'a,b',visit_count INTEGER DEFAULT 0 NOT NULL, UNIQUE(url))",
        )
        .unwrap();
        assert_eq!(c.names, ["id", "url", "title, x", "visit_count"]);
        assert_eq!(c.rowid_alias, Some(0));
        let d = columns("CREATE TABLE t (a INTEGER, b, PRIMARY KEY (a))").unwrap();
        assert_eq!(d.rowid_alias, Some(0));
        let e = columns("CREATE TABLE t (a INTEGER PRIMARY KEY DESC, b)").unwrap();
        assert_eq!(e.rowid_alias, None);
        let f = columns("CREATE TABLE t (a TEXT PRIMARY KEY, b) WITHOUT ROWID").unwrap();
        assert!(f.without_rowid);
        assert_eq!(f.rowid_alias, None);
        let g = columns("CREATE TABLE [x y] ([a b] INTEGER PRIMARY KEY, `c` TEXT)").unwrap();
        assert_eq!(g.names, ["a b", "c"]);
        assert!(columns("CREATE TABLE t AS SELECT 1").is_none());
    }

    #[test]
    fn short_record_padded_and_alias_filled() {
        let c = columns("CREATE TABLE t (id INTEGER PRIMARY KEY, a, b)").unwrap();
        let (v, short) = row_values(&c, 7, vec![Value::Null, Value::Int(1)]);
        assert!(short);
        assert_eq!(v, vec![Value::Int(7), Value::Int(1), Value::Null]);
    }

    #[test]
    fn utf16_text() {
        assert_eq!(text(&[b'a', 0, b'b', 0], "utf-16le"), "ab");
        assert_eq!(text(&[0, b'a'], "utf-16be"), "a");
    }
}
