//! SR-03: values of single columns in an ESE record (REC): fixed,
//! variable and tagged columns, NULL and absent values, intrinsic long
//! values with the engine's 7-bit compression. Everything the reader does
//! not decode keeps an explicit state and its raw bytes, so a value is
//! never guessed: a separated long value (stored in the table's long-value
//! tree) gives its LID, other compression schemes, multi-values (read by
//! `values`) and encrypted columns are named and left raw.
//!
//! Format source: Microsoft Extensible-Storage-Engine, commit
//! 7030fe7407615160e54d152e4ef704eede2fdd7e (MIT licence), read
//! 2026-12-18: dev/ese/src/inc/rec.hxx (REC: fixed columns from offset 4,
//! null bitmap before IbEndOfFixedData, variable offsets with 0x8000 =
//! NULL, tagged columns after the last variable column),
//! dev/ese/src/inc/tagfld.hxx (TAGFLD: column id and offset; offset mask
//! 0x1fff with flags 0x4000 extended info and 0x2000 NULL on pages up to
//! 8 KiB, mask 0x7fff and a header byte always present on 16 and 32 KiB
//! pages; 0x8000 derived column; TAGFLD_HEADER flags long value 0x01,
//! compressed 0x02, separated 0x04, multi-values 0x08, two values 0x10,
//! NULL 0x20, encrypted 0x40), dev/ese/src/inc/daedef.hxx (FIsSmallPage:
//! page size up to 8192), dev/ese/src/ese/_cat.cxx and inc/cat.hxx
//! (RecordOffset, fixed column 9 of MSysObjects),
//! dev/ese/src/ese/compression.cxx (scheme in the top 5 bits of the first
//! byte; 7-bit ASCII and 7-bit Unicode: bits in the last byte in the low 3
//! bits, 7-bit values from byte 1, little-endian bit order). Rewritten from
//! the description; no code was copied.
use super::u16_at;

/// Fixed columns: 1..=127, variable 128..=255, tagged 256 and up.
pub const FIXED_LAST: u32 = 127;
pub const VAR_LAST: u32 = 255;
/// Largest uncompressed 7-bit value accepted (a long value in a record is
/// smaller than one page; this only bounds a damaged header).
pub const DECODED_MAX: usize = 64 * 1024;

/// A record (REC): fixed columns, their null bits, variable columns and
/// the tagged area after them.
pub(crate) struct Rec<'a> {
    pub b: &'a [u8],
    pub fixed_last: usize,
    pub var_last: usize,
    pub end_fixed: usize,
}

pub(crate) fn rec(b: &[u8]) -> Option<Rec<'_>> {
    if b.len() < 4 {
        return None;
    }
    let (fixed_last, var_last) = (b[0] as usize, b[1] as usize);
    let end_fixed = u16_at(b, 2) as usize;
    if var_last < 127 || end_fixed > b.len() || 4 + fixed_last.div_ceil(8) > end_fixed {
        return None;
    }
    if end_fixed + 2 * (var_last - 127) > b.len() {
        return None;
    }
    Some(Rec {
        b,
        fixed_last,
        var_last,
        end_fixed,
    })
}

impl<'a> Rec<'a> {
    fn bitmap(&self) -> usize {
        self.end_fixed - self.fixed_last.div_ceil(8)
    }
    fn fixed_null(&self, fid: usize) -> bool {
        let i = fid - 1;
        self.b[self.bitmap() + i / 8] & (1 << (i % 8)) != 0
    }
    /// Fixed column `fid` stored at `at`; none when absent or null.
    pub fn fixed(&self, fid: usize, at: usize, len: usize) -> Option<&'a [u8]> {
        if fid == 0 || fid > self.fixed_last || self.fixed_null(fid) || at + len > self.bitmap() {
            return None;
        }
        Some(&self.b[at..at + len])
    }
    pub fn u32(&self, fid: usize, at: usize) -> Option<u32> {
        self.fixed(fid, at, 4).map(|x| super::u32_at(x, 0))
    }
    /// Start of the variable data.
    fn var_data(&self) -> usize {
        self.end_fixed + 2 * (self.var_last - 127)
    }
    /// Raw end offset of variable column `fid` (128..=var_last).
    fn var_end(&self, fid: usize) -> u16 {
        u16_at(self.b, self.end_fixed + 2 * (fid - 128))
    }
    /// Variable column `fid` (128 and up); none when absent or null.
    pub fn var(&self, fid: usize) -> Option<&'a [u8]> {
        match self.var_field(fid) {
            Field::Value(_) => {}
            _ => return None,
        }
        let i = fid - 128;
        let end = self.var_end(fid);
        let start = if i == 0 {
            0
        } else {
            (self.var_end(fid - 1) & 0x7fff) as usize
        };
        self.b
            .get(self.var_data() + start..self.var_data() + (end & 0x7fff) as usize)
    }
    fn var_field(&self, fid: usize) -> Field {
        if fid < 128 || fid > self.var_last {
            return Field::Absent;
        }
        let end = self.var_end(fid);
        if end & 0x8000 != 0 {
            return Field::Null;
        }
        let start = if fid == 128 {
            0
        } else {
            (self.var_end(fid - 1) & 0x7fff) as usize
        };
        let (a, z) = (self.var_data() + start, self.var_data() + end as usize);
        match self.b.get(a..z) {
            Some(v) if a <= z => Field::Value(v.to_vec()),
            _ => Field::Bad("var_bounds"),
        }
    }
    /// The tagged area: after the end of the last variable column.
    fn tagged_area(&self) -> Option<&'a [u8]> {
        let end_var = if self.var_last >= 128 {
            (self.var_end(self.var_last) & 0x7fff) as usize
        } else {
            0
        };
        self.b.get(self.var_data() + end_var..)
    }
}

/// One column of a table as the catalog describes it, with the offset of
/// a fixed column inside the record.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ColumnDef {
    pub id: u32,
    pub name: String,
    pub coltyp: u32,
    /// SpaceUsage: the size of fixed binary and text columns.
    pub size: u32,
    /// RecordOffset from the catalog, when stored.
    pub stored_offset: Option<u16>,
    /// Offset used for a fixed column; none when it cannot be known.
    pub offset: Option<usize>,
}

/// Bytes a fixed column of type `coltyp` takes in the record.
pub fn fixed_len(coltyp: u32, size: u32) -> Option<usize> {
    match coltyp {
        1 | 2 => Some(1),
        3 | 17 => Some(2),
        4 | 6 | 14 => Some(4),
        5 | 7 | 8 | 15 | 18 => Some(8),
        16 => Some(16),
        9 | 10 if size > 0 && size <= 255 => Some(size as usize),
        _ => None,
    }
}

/// Sets the offset of every fixed column: RecordOffset from the catalog
/// when present, otherwise the sum of the sizes of the fixed columns
/// before it (starting at 4). A gap in the column numbers or a type of
/// unknown size stops the computation; later columns without a stored
/// offset stay unknown.
pub fn layout(cols: &mut [ColumnDef]) {
    cols.sort_by_key(|c| c.id);
    let mut next = Some(4usize);
    let mut expect = 1u32;
    for c in cols.iter_mut().filter(|c| c.id >= 1 && c.id <= FIXED_LAST) {
        if c.id != expect {
            next = None;
        }
        expect = c.id + 1;
        let computed = next;
        c.offset = c.stored_offset.map(|o| o as usize).or(computed);
        next = match (c.offset, fixed_len(c.coltyp, c.size)) {
            (Some(o), Some(l)) => Some(o + l),
            _ => None,
        };
    }
}

/// A column's value in one record.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    /// Not stored in this record (the column's default applies; ESE has
    /// no default in SRUM tables, so it reads as no value).
    Absent,
    Null,
    Value(Vec<u8>),
    /// Long value kept in the long-value tree; the bytes are its LID.
    Separated(Vec<u8>),
    /// Stored, but not decoded: the reason and the raw bytes.
    Unsupported(&'static str, Vec<u8>),
    /// The record does not hold this column consistently.
    Bad(&'static str),
}

impl Field {
    pub fn state(&self) -> &'static str {
        match self {
            Field::Absent => "absent",
            Field::Null => "null",
            Field::Value(_) => "value",
            Field::Separated(_) => "separated",
            Field::Unsupported(r, _) | Field::Bad(r) => r,
        }
    }
}

/// Value of column `col` in record `b`. `large` is true for pages over
/// 8 KiB, whose tagged columns always carry a header byte.
pub fn field(b: &[u8], col: &ColumnDef, large: bool) -> Field {
    let Some(r) = rec(b) else {
        return Field::Bad("record");
    };
    let fid = col.id as usize;
    match col.id {
        0 => Field::Bad("column_id"),
        1..=FIXED_LAST => {
            if fid > r.fixed_last {
                return Field::Absent;
            }
            if r.fixed_null(fid) {
                return Field::Null;
            }
            let (Some(at), Some(len)) = (col.offset, fixed_len(col.coltyp, col.size)) else {
                return Field::Bad("fixed_layout");
            };
            if at < 4 || at + len > r.bitmap() {
                return Field::Bad("fixed_bounds");
            }
            Field::Value(r.b[at..at + len].to_vec())
        }
        128..=VAR_LAST => r.var_field(fid),
        _ => tagged(&r, col.id, large),
    }
}

/// Every value of column `col` in record `b`: one entry for a single value,
/// one per value of a multi-valued column. Absent and NULL give none.
pub fn values(b: &[u8], col: &ColumnDef, large: bool) -> Vec<Field> {
    if col.id > VAR_LAST {
        let Some(r) = rec(b) else {
            return vec![Field::Bad("record")];
        };
        if let Ok((h, v)) = stored(&r, col.id, large)
            && h & 0x18 != 0
            && h & 0x60 == 0
        {
            return several(h, v).unwrap_or_else(|| vec![Field::Bad("multi_value")]);
        }
    }
    match field(b, col, large) {
        Field::Absent | Field::Null => Vec::new(),
        f => vec![f],
    }
}

/// Two values: a length byte, the first value, the second value. More: an
/// array of offsets (the top bit marks a value kept in the long-value tree)
/// and the values; only the first one can be compressed.
fn several(h: u8, v: &[u8]) -> Option<Vec<Field>> {
    if h & 0x10 != 0 {
        let (n, v) = v.split_first()?;
        let (a, b) = v.split_at_checked(*n as usize)?;
        return Some(vec![Field::Value(a.to_vec()), Field::Value(b.to_vec())]);
    }
    let offset = |i: usize| (v.len() >= 2 * i + 2).then(|| u16_at(v, 2 * i));
    let first = (offset(0)? & 0x7fff) as usize;
    if first < 2 || !first.is_multiple_of(2) {
        return None;
    }
    let count = first / 2;
    (0..count)
        .map(|i| {
            let from = offset(i)?;
            let to = if i + 1 < count {
                (offset(i + 1)? & 0x7fff) as usize
            } else {
                v.len()
            };
            let value = v.get((from & 0x7fff) as usize..to)?;
            let mut header = if from & 0x8000 != 0 { 0x04 } else { 0 };
            if i == 0 {
                header |= h & 0x02;
            }
            Some(with_header(header, value))
        })
        .collect()
}

fn tagged(r: &Rec, fid: u32, large: bool) -> Field {
    match stored(r, fid, large) {
        Ok((h, v)) => with_header(h, v),
        Err(f) => f,
    }
}

/// Header byte and stored bytes of tagged column `fid`.
fn stored<'a>(r: &Rec<'a>, fid: u32, large: bool) -> Result<(u8, &'a [u8]), Field> {
    let Some(area) = r.tagged_area() else {
        return Err(Field::Bad("tagged_bounds"));
    };
    if area.is_empty() {
        return Err(Field::Absent);
    }
    let mask = if large { 0x7fff } else { 0x1fff };
    if area.len() < 4 {
        return Err(Field::Bad("tagged_array"));
    }
    let first = (u16_at(area, 2) & mask) as usize;
    if first == 0 || !first.is_multiple_of(4) || first > area.len() {
        return Err(Field::Bad("tagged_array"));
    }
    let n = first / 4;
    for i in 0..n {
        if u16_at(area, 4 * i) as u32 != fid {
            continue;
        }
        let raw = u16_at(area, 4 * i + 2);
        let ib = (raw & mask) as usize;
        let end = if i + 1 < n {
            (u16_at(area, 4 * i + 6) & mask) as usize
        } else {
            area.len()
        };
        if ib < first || ib > end || end > area.len() {
            return Err(Field::Bad("tagged_bounds"));
        }
        if raw & 0x8000 != 0 {
            return Err(Field::Unsupported("derived_column", area[ib..end].to_vec()));
        }
        let data = &area[ib..end];
        let (header, value) = if large || raw & 0x4000 != 0 {
            if !large && raw & 0x2000 != 0 {
                return Err(Field::Bad("tagged_flags"));
            }
            match data.split_first() {
                Some((h, v)) => (*h, v),
                None => return Err(Field::Bad("tagged_header")),
            }
        } else if raw & 0x2000 != 0 {
            return Err(Field::Null);
        } else {
            (0, data)
        };
        return Ok((header, value));
    }
    Err(Field::Absent)
}

fn with_header(h: u8, v: &[u8]) -> Field {
    if h & 0x20 != 0 {
        Field::Null
    } else if h & 0x40 != 0 {
        Field::Unsupported("encrypted", v.to_vec())
    } else if h & 0x18 != 0 {
        Field::Unsupported("multi_value", v.to_vec())
    } else if h & 0x04 != 0 {
        if v.len() == 4 || v.len() == 8 {
            Field::Separated(v.to_vec())
        } else {
            Field::Bad("separated_lid")
        }
    } else if h & 0x02 != 0 {
        match decompress(v) {
            Ok(d) => Field::Value(d),
            Err(why) => Field::Unsupported(why, v.to_vec()),
        }
    } else {
        Field::Value(v.to_vec())
    }
}

/// Decompresses a value stored with the engine's compression. The 7-bit
/// schemes and plain XPRESS are decoded; the others are named.
pub fn decompress(d: &[u8]) -> Result<Vec<u8>, &'static str> {
    let Some(&h) = d.first() else {
        return Err("compressed_empty");
    };
    match h >> 3 {
        1 => seven_bit(d, false),
        2 => seven_bit(d, true),
        3 if d.len() > 3 => {
            super::xpress::decompress(&d[3..], u16_at(d, 1) as usize).ok_or("compressed_bad")
        }
        3 => Err("compressed_bad"),
        4 => Err("compressed_scrub"),
        5 => Err("compressed_xpress9"),
        6 => Err("compressed_xpress10"),
        7 => Err("compressed_lz4"),
        _ => Err("compressed_unknown"),
    }
}

fn seven_bit(d: &[u8], unicode: bool) -> Result<Vec<u8>, &'static str> {
    if d.len() < 2 {
        return Err("compressed_bad");
    }
    let total = (d.len() - 2) * 8 + (d[0] & 7) as usize + 1;
    if !total.is_multiple_of(7) || total / 7 > DECODED_MAX {
        return Err("compressed_bad");
    }
    let mut out = Vec::with_capacity(total / 7 * if unicode { 2 } else { 1 });
    let (mut i, mut bit) = (1usize, 0u32);
    for _ in 0..total / 7 {
        let w = d[i] as u16 | (*d.get(i + 1).unwrap_or(&0) as u16) << 8;
        out.push(((w >> bit) & 0x7f) as u8);
        if unicode {
            out.push(0);
        }
        bit += 7;
        if bit >= 8 {
            bit -= 8;
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod build {
    //! Synthetic records assembled from the format description.

    /// A tagged column: id, flags for the TAGFLD offset word (derived,
    /// extended info, NULL on small pages) and the stored bytes (header
    /// byte included when there is one).
    pub struct Tag {
        pub fid: u16,
        pub flags: u16,
        pub data: Vec<u8>,
    }

    /// Record with fixed columns 1.. (bytes and NULL flag), variable
    /// columns 128.. (None = NULL) and tagged columns.
    pub fn record(fixed: &[(Vec<u8>, bool)], var: &[Option<Vec<u8>>], tagged: &[Tag]) -> Vec<u8> {
        let mut r = vec![fixed.len() as u8, (127 + var.len()) as u8, 0, 0];
        for (v, _) in fixed {
            r.extend(v);
        }
        let mut bitmap = vec![0u8; fixed.len().div_ceil(8)];
        for (i, (_, null)) in fixed.iter().enumerate() {
            if *null {
                bitmap[i / 8] |= 1 << (i % 8);
            }
        }
        r.extend(bitmap);
        let end = r.len() as u16;
        r[2..4].copy_from_slice(&end.to_le_bytes());
        let mut data: Vec<u8> = Vec::new();
        for v in var {
            let e = match v {
                Some(v) => {
                    data.extend(v);
                    data.len() as u16
                }
                None => data.len() as u16 | 0x8000,
            };
            r.extend(e.to_le_bytes());
        }
        r.extend(data);
        let mut ib = 4 * tagged.len();
        for t in tagged {
            r.extend(t.fid.to_le_bytes());
            r.extend((ib as u16 | t.flags).to_le_bytes());
            ib += t.data.len();
        }
        for t in tagged {
            r.extend(&t.data);
        }
        r
    }

    /// 7-bit compression of ASCII bytes (`unicode`: every second byte is
    /// zero and dropped), as the engine writes it.
    pub fn pack7(text: &[u8], unicode: bool) -> Vec<u8> {
        let vals: Vec<u8> = if unicode {
            text.iter().step_by(2).copied().collect()
        } else {
            text.to_vec()
        };
        let bits = vals.len() * 7;
        let mut out = vec![0u8; 1 + bits.div_ceil(8)];
        for (n, v) in vals.iter().enumerate() {
            for k in 0..7 {
                if v >> k & 1 != 0 {
                    let b = n * 7 + k;
                    out[1 + b / 8] |= 1 << (b % 8);
                }
            }
        }
        let last = match bits % 8 {
            0 => 8,
            x => x,
        };
        out[0] = (if unicode { 2 } else { 1 }) << 3 | (last as u8 - 1);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn col(id: u32, coltyp: u32, size: u32) -> ColumnDef {
        ColumnDef {
            id,
            coltyp,
            size,
            ..ColumnDef::default()
        }
    }

    fn cols() -> Vec<ColumnDef> {
        let mut c = vec![
            col(2, 4, 0),
            col(1, 2, 0),
            col(3, 9, 6),
            col(128, 10, 0),
            col(129, 11, 0),
            col(256, 11, 0),
            col(257, 12, 0),
            col(258, 11, 0),
        ];
        layout(&mut c);
        c
    }

    fn get(cs: &[ColumnDef], id: u32) -> &ColumnDef {
        cs.iter().find(|c| c.id == id).unwrap()
    }

    #[test]
    fn fixed_and_variable_columns_with_nulls() {
        let cs = cols();
        assert_eq!(
            cs.iter().map(|c| c.offset).collect::<Vec<_>>()[..3],
            [Some(4), Some(5), Some(9)]
        );
        let r = record(
            &[
                (vec![7], false),
                (17i32.to_le_bytes().to_vec(), false),
                (vec![0; 6], true),
            ],
            &[Some(b"ab".to_vec()), None],
            &[],
        );
        assert_eq!(field(&r, get(&cs, 1), false), Field::Value(vec![7]));
        assert_eq!(
            field(&r, get(&cs, 2), false),
            Field::Value(vec![17, 0, 0, 0])
        );
        assert_eq!(field(&r, get(&cs, 3), false), Field::Null);
        assert_eq!(
            field(&r, get(&cs, 128), false),
            Field::Value(b"ab".to_vec())
        );
        assert_eq!(field(&r, get(&cs, 129), false), Field::Null);
        assert_eq!(field(&r, get(&cs, 256), false), Field::Absent);
        // A record written before a column was added: the column is absent.
        let short = record(&[(vec![7], false)], &[], &[]);
        assert_eq!(field(&short, get(&cs, 2), false), Field::Absent);
        assert_eq!(field(&short, get(&cs, 128), false), Field::Absent);
        assert_eq!(field(&[1, 2], get(&cs, 1), false), Field::Bad("record"));
    }

    #[test]
    fn stored_offsets_win_and_gaps_stop_the_computation() {
        let mut c = vec![col(1, 4, 0), col(3, 4, 0), col(4, 4, 0), col(5, 9, 0)];
        c[2].stored_offset = Some(12);
        layout(&mut c);
        let o: Vec<_> = c.iter().map(|c| c.offset).collect();
        // Column 2 is missing (deleted): 3 has no offset, 4 has it stored,
        // 5 follows 4; then binary of size 0 has no known length.
        assert_eq!(o, [Some(4), None, Some(12), Some(16)]);
        let r = record(
            &[
                (vec![1; 4], false),
                (vec![2; 4], false),
                (vec![3; 4], false),
            ],
            &[],
            &[],
        );
        assert_eq!(field(&r, &c[1], false), Field::Bad("fixed_layout"));
        assert_eq!(field(&r, &c[3], false), Field::Absent);
    }

    #[test]
    fn tagged_columns_small_and_large_pages() {
        let cs = cols();
        let small = record(
            &[],
            &[],
            &[
                Tag {
                    fid: 256,
                    flags: 0,
                    data: b"plain".to_vec(),
                },
                Tag {
                    fid: 257,
                    flags: 0x2000,
                    data: vec![],
                },
                Tag {
                    fid: 258,
                    flags: 0x4000,
                    data: [&[0x01u8][..], b"lv"].concat(),
                },
            ],
        );
        assert_eq!(
            field(&small, get(&cs, 256), false),
            Field::Value(b"plain".to_vec())
        );
        assert_eq!(field(&small, get(&cs, 257), false), Field::Null);
        assert_eq!(
            field(&small, get(&cs, 258), false),
            Field::Value(b"lv".to_vec())
        );
        // On a large page the header byte is always there and NULL is in it.
        let large = record(
            &[],
            &[Some(b"v".to_vec())],
            &[
                Tag {
                    fid: 256,
                    flags: 0,
                    data: vec![0x00, b'x'],
                },
                Tag {
                    fid: 257,
                    flags: 0,
                    data: vec![0x20],
                },
            ],
        );
        assert_eq!(
            field(&large, get(&cs, 256), true),
            Field::Value(b"x".to_vec())
        );
        assert_eq!(field(&large, get(&cs, 257), true), Field::Null);
        assert_eq!(
            field(&large, get(&cs, 128), true),
            Field::Value(b"v".to_vec())
        );
        assert_eq!(field(&large, get(&cs, 258), true), Field::Absent);
        // Read with the small-page rules the same bytes keep the header.
        assert_eq!(
            field(&large, get(&cs, 256), false),
            Field::Value(vec![0x00, b'x'])
        );
    }

    #[test]
    fn every_value_of_a_multi_valued_column() {
        let cs = cols();
        let c = get(&cs, 256);
        let read = |h: u8, v: &[u8]| {
            let data = [&[h][..], v].concat();
            let tag = Tag {
                fid: 256,
                flags: 0x4000,
                data,
            };
            values(&record(&[], &[], &[tag]), c, false)
        };
        let v = |b: &[u8]| Field::Value(b.to_vec());
        assert_eq!(read(0x01, b"one"), [v(b"one")]);
        assert_eq!(read(0x19, b"\x03onetwo"), [v(b"one"), v(b"two")]);
        assert_eq!(read(0x19, b"\x09one"), [Field::Bad("multi_value")]);
        // Three values: the first compressed, the second kept elsewhere.
        let first = pack7(b"first value", false);
        let at = 6 + first.len() as u16;
        let mut b = Vec::new();
        for o in [6, at | 0x8000, at + 4] {
            b.extend(o.to_le_bytes());
        }
        b.extend(&first);
        b.extend([9, 0, 0, 0]);
        b.extend(b"last");
        assert_eq!(
            read(0x0b, &b),
            [
                v(b"first value"),
                Field::Separated(vec![9, 0, 0, 0]),
                v(b"last")
            ]
        );
        assert_eq!(
            read(0x09, &[6, 0, 40, 0, 6, 0]),
            [Field::Bad("multi_value")]
        );
        assert_eq!(values(&record(&[], &[], &[]), c, false), []);
    }

    #[test]
    fn long_values_separated_compressed_and_unsupported() {
        let cs = cols();
        let t = |h: u8, v: &[u8]| {
            record(
                &[],
                &[],
                &[Tag {
                    fid: 256,
                    flags: 0x4000,
                    data: [&[h][..], v].concat(),
                }],
            )
        };
        let c = get(&cs, 256);
        assert_eq!(
            field(&t(0x05, &[9, 0, 0, 0]), c, false),
            Field::Separated(vec![9, 0, 0, 0])
        );
        assert_eq!(
            field(&t(0x05, &[9, 0]), c, false),
            Field::Bad("separated_lid")
        );
        let ascii = pack7(b"C:\\Lab\\app.exe", false);
        assert_eq!(
            field(&t(0x03, &ascii), c, false),
            Field::Value(b"C:\\Lab\\app.exe".to_vec())
        );
        let wide: Vec<u8> = "svc-lab"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let packed = pack7(&wide, true);
        assert!(packed.len() < wide.len());
        assert_eq!(field(&t(0x03, &packed), c, false), Field::Value(wide));
        let xpress = [3u8 << 3, 10, 0, 1, 2];
        assert_eq!(
            field(&t(0x03, &xpress), c, false),
            Field::Unsupported("compressed_bad", xpress.to_vec())
        );
        assert_eq!(field(&t(0x09, b"mv"), c, false).state(), "multi_value");
        assert_eq!(field(&t(0x41, b"e"), c, false).state(), "encrypted");
        assert_eq!(field(&t(0x03, &[]), c, false).state(), "compressed_empty");
        // A header whose bit count is not a whole number of 7-bit values.
        assert_eq!(
            field(&t(0x03, &[1 << 3 | 2, 0xff]), c, false).state(),
            "compressed_bad"
        );
    }

    #[test]
    fn seven_bit_matches_every_length() {
        for n in 1..40 {
            let s: Vec<u8> = (0..n).map(|i| b'!' + (i * 7 % 90) as u8).collect();
            assert_eq!(decompress(&pack7(&s, false)).unwrap(), s, "{n}");
        }
    }

    #[test]
    fn damaged_tagged_arrays_are_bad_not_absent() {
        let cs = cols();
        let c = get(&cs, 256);
        let mut r = record(
            &[],
            &[],
            &[Tag {
                fid: 256,
                flags: 0,
                data: b"abc".to_vec(),
            }],
        );
        let at = r.len() - 3 - 4;
        // Offset pointing past the end.
        let mut bad = r.clone();
        bad[at + 2] = 0xff;
        bad[at + 3] = 0x1f;
        assert_eq!(field(&bad, c, false), Field::Bad("tagged_array"));
        // Offset that is not a multiple of 4 for the first column.
        r[at + 2] = 5;
        assert_eq!(field(&r, c, false), Field::Bad("tagged_array"));
        // Derived (template) column.
        let d = record(
            &[],
            &[],
            &[Tag {
                fid: 256,
                flags: 0x8000,
                data: b"t".to_vec(),
            }],
        );
        assert_eq!(field(&d, c, true).state(), "derived_column");
    }
}
