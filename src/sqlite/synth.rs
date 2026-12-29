//! Synthetic SQLite databases and write-ahead logs for tests and the lab
//! corpus. Written from the same public-domain format description as the
//! reader; every value is invented. A database built here passes
//! `PRAGMA integrity_check` of SQLite itself, which the host pre-check uses
//! as an independent reference.
use super::wal::{FRAME_HEADER, HEADER, checksum};
use super::{Value, columns, local_size};

/// SQLite 3.45.0 written into byte 96 of the header.
const SQLITE_VERSION: u32 = 3_045_000;
/// Interior table page header size.
const INTERIOR: usize = 12;
/// Leaf table page header size.
const LEAF: usize = 8;

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v > 0x00ff_ffff_ffff_ffff {
        let mut b = [0u8; 9];
        b[8] = v as u8;
        let mut x = v >> 8;
        for i in (0..8).rev() {
            b[i] = (x & 0x7f) as u8 | 0x80;
            x >>= 7;
        }
        out.extend_from_slice(&b);
        return;
    }
    let mut b = Vec::new();
    let mut x = v;
    loop {
        b.push((x & 0x7f) as u8);
        x >>= 7;
        if x == 0 {
            break;
        }
    }
    for (i, c) in b.iter().rev().enumerate() {
        out.push(if i + 1 < b.len() { c | 0x80 } else { *c });
    }
}

fn varint_len(v: u64) -> usize {
    let mut b = Vec::new();
    put_varint(&mut b, v);
    b.len()
}

/// Encodes a record in the smallest serial types (schema format 4).
pub fn record(values: &[Value]) -> Vec<u8> {
    let mut types = Vec::new();
    let mut body = Vec::new();
    for v in values {
        let t: u64 = match v {
            Value::Null => 0,
            Value::Int(0) => 8,
            Value::Int(1) => 9,
            Value::Int(i) => {
                let (t, n) = match *i {
                    -128..=127 => (1, 1),
                    -32768..=32767 => (2, 2),
                    -8_388_608..=8_388_607 => (3, 3),
                    -2_147_483_648..=2_147_483_647 => (4, 4),
                    -140_737_488_355_328..=140_737_488_355_327 => (5, 6),
                    _ => (6, 8),
                };
                body.extend_from_slice(&i.to_be_bytes()[8 - n..]);
                t
            }
            Value::Real(f) => {
                body.extend_from_slice(&f.to_be_bytes());
                7
            }
            Value::Text(s) => {
                body.extend_from_slice(s.as_bytes());
                13 + 2 * s.len() as u64
            }
            Value::Blob(b) => {
                body.extend_from_slice(b);
                12 + 2 * b.len() as u64
            }
        };
        put_varint(&mut types, t);
    }
    // The header size counts itself; one more byte when that pushes it over.
    let mut hs = types.len() + 1;
    if varint_len(hs as u64) > 1 {
        hs = types.len() + varint_len(hs as u64 + 1);
    }
    let mut out = Vec::new();
    put_varint(&mut out, hs as u64);
    out.extend_from_slice(&types);
    out.extend_from_slice(&body);
    out
}

/// One table: name, `CREATE TABLE` text and rows by rowid. The value of an
/// INTEGER PRIMARY KEY column is stored as NULL, as SQLite does.
pub struct Table {
    pub name: String,
    pub sql: String,
    pub rows: Vec<(i64, Vec<Value>)>,
}

/// A database built in memory.
pub struct Db {
    pub page_size: u32,
    pub wal_mode: bool,
    pub change_counter: u32,
    /// Header offset 60, set by applications (Firefox: schema version).
    pub user_version: u32,
    pub tables: Vec<Table>,
}

enum Node {
    Leaf(Vec<usize>),
    Interior(Vec<Node>),
}

impl Node {
    fn max_key(&self, keys: &[i64]) -> i64 {
        match self {
            Node::Leaf(c) => c.last().map_or(0, |&i| keys[i]),
            Node::Interior(k) => k.last().map_or(0, |n| n.max_key(keys)),
        }
    }
}

struct Builder {
    page_size: usize,
    pages: Vec<Vec<u8>>,
}

impl Builder {
    fn alloc(&mut self) -> u32 {
        self.pages.push(vec![0; self.page_size]);
        self.pages.len() as u32
    }
    fn usable(&self) -> usize {
        self.page_size
    }

    /// Leaf cell for (rowid, payload) and the pages its overflow needs.
    fn cell(&mut self, rowid: i64, payload: &[u8]) -> Vec<u8> {
        let usable = self.usable();
        let local = local_size(usable, payload.len() as u64);
        let mut c = Vec::new();
        put_varint(&mut c, payload.len() as u64);
        put_varint(&mut c, rowid as u64);
        c.extend_from_slice(&payload[..local]);
        if local < payload.len() {
            let chunks: Vec<&[u8]> = payload[local..].chunks(usable - 4).collect();
            let first = self.pages.len() as u32 + 1;
            c.extend_from_slice(&first.to_be_bytes());
            for (i, ch) in chunks.iter().enumerate() {
                let n = self.alloc() as usize;
                let next = if i + 1 < chunks.len() {
                    n as u32 + 1
                } else {
                    0
                };
                let p = &mut self.pages[n - 1];
                p[..4].copy_from_slice(&next.to_be_bytes());
                p[4..4 + ch.len()].copy_from_slice(ch);
            }
        }
        c
    }

    /// Size a cell takes on its leaf page.
    fn cell_size(&self, rowid: i64, len: usize) -> usize {
        let local = local_size(self.usable(), len as u64);
        varint_len(len as u64) + varint_len(rowid as u64) + local + usize::from(local < len) * 4
    }

    fn write_page(&mut self, n: u32, off: usize, kind: u8, cells: &[Vec<u8>], right: u32) {
        let hdr = if kind == 5 { INTERIOR } else { LEAF };
        let p = &mut self.pages[n as usize - 1];
        let mut end = p.len();
        let mut ptrs = Vec::new();
        for c in cells {
            end -= c.len();
            p[end..end + c.len()].copy_from_slice(c);
            ptrs.push(end as u16);
        }
        assert!(off + hdr + 2 * cells.len() <= end, "page {n} overflowed");
        p[off] = kind;
        p[off + 3..off + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
        let start = if end == 65536 { 0 } else { end as u16 };
        p[off + 5..off + 7].copy_from_slice(&start.to_be_bytes());
        if kind == 5 {
            p[off + 8..off + 12].copy_from_slice(&right.to_be_bytes());
        }
        for (i, q) in ptrs.iter().enumerate() {
            let at = off + hdr + 2 * i;
            p[at..at + 2].copy_from_slice(&q.to_be_bytes());
        }
    }

    /// Builds a table b-tree. `root` is page 1 for the schema (header at
    /// 100) or 0 to allocate one.
    fn tree(&mut self, rows: &[(i64, Vec<u8>)], root: u32) -> u32 {
        let off = if root == 1 { 100 } else { 0 };
        let room = self.usable() - LEAF - off;
        let keys: Vec<i64> = rows.iter().map(|r| r.0).collect();
        let mut leaves = Vec::new();
        let mut cur = Vec::new();
        let mut used = 0;
        for (i, (rowid, p)) in rows.iter().enumerate() {
            let need = self.cell_size(*rowid, p.len()) + 2;
            if used + need > room && !cur.is_empty() {
                leaves.push(Node::Leaf(std::mem::take(&mut cur)));
                used = 0;
            }
            cur.push(i);
            used += need;
        }
        leaves.push(Node::Leaf(cur));
        let mut level = leaves;
        let room = self.usable() - INTERIOR - off;
        while level.len() > 1 {
            let mut up = Vec::new();
            let mut cur = Vec::new();
            let mut used = 0;
            for n in level {
                let need = 4 + varint_len(n.max_key(&keys) as u64) + 2;
                if used + need > room && cur.len() > 1 {
                    up.push(Node::Interior(std::mem::take(&mut cur)));
                    used = 0;
                }
                used += need;
                cur.push(n);
            }
            up.push(Node::Interior(cur));
            level = up;
        }
        let top = level.pop().unwrap_or(Node::Leaf(Vec::new()));
        let root = if root == 0 { self.alloc() } else { root };
        self.emit(&top, root, off, rows, &keys);
        root
    }

    fn emit(&mut self, node: &Node, n: u32, off: usize, rows: &[(i64, Vec<u8>)], keys: &[i64]) {
        match node {
            Node::Leaf(idx) => {
                let cells: Vec<Vec<u8>> = idx
                    .iter()
                    .map(|&i| self.cell(rows[i].0, &rows[i].1))
                    .collect();
                self.write_page(n, off, 13, &cells, 0);
            }
            Node::Interior(kids) => {
                let nums: Vec<u32> = kids.iter().map(|_| self.alloc()).collect();
                for (k, &m) in kids.iter().zip(&nums) {
                    self.emit(k, m, 0, rows, keys);
                }
                let mut cells = Vec::new();
                for (k, &m) in kids.iter().zip(&nums).take(kids.len() - 1) {
                    let mut c = m.to_be_bytes().to_vec();
                    put_varint(&mut c, k.max_key(keys) as u64);
                    cells.push(c);
                }
                self.write_page(n, off, 5, &cells, *nums.last().unwrap_or(&0));
            }
        }
    }
}

impl Db {
    pub fn new(page_size: u32) -> Db {
        Db {
            page_size,
            wal_mode: true,
            change_counter: 1,
            user_version: 0,
            tables: Vec::new(),
        }
    }

    /// Adds a table; rows are sorted by rowid.
    pub fn table(&mut self, name: &str, sql: &str, mut rows: Vec<(i64, Vec<Value>)>) -> &mut Db {
        rows.sort_by_key(|r| r.0);
        self.tables.push(Table {
            name: name.into(),
            sql: sql.into(),
            rows,
        });
        self
    }

    /// Table `name`, to change rows between versions.
    pub fn rows(&mut self, name: &str) -> &mut Vec<(i64, Vec<Value>)> {
        &mut self
            .tables
            .iter_mut()
            .find(|t| t.name == name)
            .expect("synthetic table")
            .rows
    }

    pub fn bytes(&self) -> Vec<u8> {
        let ps = self.page_size as usize;
        let mut b = Builder {
            page_size: ps,
            pages: vec![vec![0; ps]],
        };
        let mut schema = Vec::new();
        for (i, t) in self.tables.iter().enumerate() {
            let alias = columns(&t.sql).and_then(|c| c.rowid_alias);
            let mut rows: Vec<(i64, Vec<u8>)> = t
                .rows
                .iter()
                .map(|(id, v)| {
                    let mut v = v.clone();
                    if let Some(a) = alias.filter(|&a| a < v.len()) {
                        v[a] = Value::Null;
                    }
                    (*id, record(&v))
                })
                .collect();
            rows.sort_by_key(|r| r.0);
            let root = b.tree(&rows, 0);
            schema.push((
                i as i64 + 1,
                record(&[
                    Value::Text("table".into()),
                    Value::Text(t.name.clone()),
                    Value::Text(t.name.clone()),
                    Value::Int(i64::from(root)),
                    Value::Text(t.sql.clone()),
                ]),
            ));
        }
        b.tree(&schema, 1);
        let count = b.pages.len() as u32;
        let mut out: Vec<u8> = b.pages.concat();
        let h = &mut out[..100];
        h[..16].copy_from_slice(super::MAGIC);
        let raw = if self.page_size == 65536 {
            1
        } else {
            self.page_size as u16
        };
        h[16..18].copy_from_slice(&raw.to_be_bytes());
        let v = if self.wal_mode { 2 } else { 1 };
        (h[18], h[19], h[20], h[21], h[22], h[23]) = (v, v, 0, 64, 32, 32);
        let mut put = |at: usize, x: u32| h[at..at + 4].copy_from_slice(&x.to_be_bytes());
        put(24, self.change_counter);
        put(28, count);
        put(40, 1);
        put(44, 4);
        put(56, 1);
        put(60, self.user_version);
        put(92, self.change_counter);
        put(96, SQLITE_VERSION);
        out
    }
}

/// Pages of `new` that differ from `old` or lie past its end, as WAL frames.
pub fn changed_pages(old: &[u8], new: &[u8], page_size: usize) -> Vec<(u32, Vec<u8>)> {
    new.chunks(page_size)
        .enumerate()
        .filter(|(i, p)| old.get(i * page_size..(i + 1) * page_size) != Some(*p))
        .map(|(i, p)| (i as u32 + 1, p.to_vec()))
        .collect()
}

/// One transaction to append to a WAL.
pub struct Txn {
    pages: Vec<(u32, Vec<u8>)>,
    commit: u32,
}

impl Txn {
    /// Committed: the last frame carries the database size in pages.
    pub fn commit(pages: Vec<(u32, Vec<u8>)>, db_pages: u32) -> Txn {
        Txn {
            pages,
            commit: db_pages,
        }
    }
    /// Valid frames without a commit frame (writer stopped).
    pub fn open(pages: Vec<(u32, Vec<u8>)>) -> Txn {
        Txn { pages, commit: 0 }
    }
}

/// A WAL built in memory with fixed salts.
pub struct Wal {
    big: bool,
    page_size: u32,
    salt: (u32, u32),
    sum: (u32, u32),
    out: Vec<u8>,
}

impl Wal {
    pub fn new(page_size: u32, big: bool) -> Wal {
        let salt = (0x5a17_0001, 0x0dd0_f1e0);
        let mut out = Vec::with_capacity(HEADER);
        let magic: u32 = if big { 0x377f_0683 } else { 0x377f_0682 };
        for x in [magic, 3_007_000, page_size, 0, salt.0, salt.1] {
            out.extend_from_slice(&x.to_be_bytes());
        }
        let sum = checksum(&out, big, (0, 0));
        out.extend_from_slice(&sum.0.to_be_bytes());
        out.extend_from_slice(&sum.1.to_be_bytes());
        Wal {
            big,
            page_size,
            salt,
            sum,
            out,
        }
    }

    fn frame(&mut self, page: u32, data: &[u8], commit: u32, salt: (u32, u32), chain: bool) {
        assert_eq!(data.len(), self.page_size as usize, "frame page size");
        let mut h = Vec::with_capacity(FRAME_HEADER);
        for x in [page, commit, salt.0, salt.1] {
            h.extend_from_slice(&x.to_be_bytes());
        }
        let s = checksum(data, self.big, checksum(&h[..8], self.big, self.sum));
        if chain {
            self.sum = s;
        }
        h.extend_from_slice(&s.0.to_be_bytes());
        h.extend_from_slice(&s.1.to_be_bytes());
        self.out.extend_from_slice(&h);
        self.out.extend_from_slice(data);
    }

    pub fn txn(&mut self, t: Txn) -> &mut Wal {
        let last = t.pages.len().saturating_sub(1);
        for (i, (p, d)) in t.pages.iter().enumerate() {
            let c = if i == last { t.commit } else { 0 };
            self.frame(*p, d, c, self.salt, true);
        }
        self
    }

    /// Frames left from an earlier generation: other salts, never valid.
    pub fn stale(&mut self, pages: Vec<(u32, Vec<u8>)>) -> &mut Wal {
        let old = (self.salt.0.wrapping_sub(1), self.salt.1 ^ 0xffff);
        for (p, d) in &pages {
            self.frame(*p, d, 0, old, false);
        }
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.out.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Pager, decode_record, parse_header, schema, walk_table};
    use super::*;

    #[test]
    fn varint_round_trip() {
        for v in [
            0u64,
            127,
            128,
            16383,
            16384,
            1 << 40,
            u64::MAX,
            0x00ff_ffff_ffff_ffff,
        ] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(super::super::varint(&b, 0), Some((v, b.len())), "{v}");
        }
    }

    #[test]
    fn built_database_reads_back_with_overflow_and_interior_pages() {
        let mut db = Db::new(512);
        let rows: Vec<(i64, Vec<Value>)> = (1..=200)
            .map(|i| {
                let t = if i == 50 {
                    "x".repeat(3000)
                } else {
                    format!("wiersz {i}")
                };
                (i, vec![Value::Null, Value::Text(t), Value::Int(i * 1000)])
            })
            .collect();
        db.table(
            "t",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b INTEGER)",
            rows,
        );
        let b = db.bytes();
        let h = parse_header(&b).unwrap();
        assert_eq!(h.page_count as usize * 512, b.len());
        assert!(h.page_count_valid);
        let p = Pager::new(&b, &h, h.page_count, Default::default());
        let (s, e) = schema(&p, "utf-8");
        assert!(e.is_empty(), "{e:?}");
        let w = walk_table(&p, s[0].rootpage);
        assert!(w.errors.is_empty(), "{:?}", w.errors);
        assert_eq!(w.rows.len(), 200);
        assert!(w.pages > 2);
        let r = decode_record(&w.rows[49].payload, "utf-8").unwrap();
        assert_eq!(r[1].as_text().map(str::len), Some(3000));
        assert_eq!(w.rows[199].rowid, 200);
    }

    #[test]
    fn long_record_header() {
        let v: Vec<Value> = (0..200).map(Value::Int).collect();
        let r = record(&v);
        assert_eq!(decode_record(&r, "utf-8").unwrap(), v);
    }
}
