//! MS-PST §§2.3.4, 2.4.6. Match only a local, single-block TC with an
//! inline matrix. A match says nothing about completeness of the store.
use super::{BTreeSet, Candidate, Check, Heap, Serialize, Subnodes, Trees, dword, wide, word};

#[derive(Debug, Serialize)]
pub(super) struct Flags {
    block_entry_offset: usize,
    block_offset: usize,
    property_offset: usize,
    raw: u32,
    has_attach: bool,
}
#[derive(Debug, Serialize)]
pub(super) struct Table {
    data_bid: String,
    block_entry_offset: usize,
    pub(super) block_offset: usize,
    info_offset: usize,
    pub(super) rows: Vec<Row>,
}
#[derive(Debug, Serialize)]
pub(super) struct Row {
    nid: u32,
    index_offset: usize,
    row_offset: usize,
    binary_property_offset: usize,
}

// A missing or unreadable transport header must not hide a valid flags entry.
pub(super) fn flags(t: &Trees, d: &[u8], bid: u64) -> Check<Flags> {
    if bid & 2 != 0 {
        return Err("pff_indirect_data");
    }
    let (entry, at, data) = t.block(d, bid)?;
    let (_, base, props) = Heap::new(data, 0xbc)?.properties()?;
    let i = (0..props.len())
        .step_by(8)
        .find(|&i| word(props, i) == 0x0e07)
        .ok_or("pff_no_flags")?;
    if word(props, i + 2) != 3 {
        return Err("pff_flags_type");
    }
    let raw = dword(props, i + 4);
    Ok(Flags {
        block_entry_offset: entry,
        block_offset: at,
        property_offset: at + base + i,
        raw,
        has_attach: raw & 0x10 != 0,
    })
}

pub(super) fn link(flags: &Check<Flags>, subs: &Check<Option<Subnodes>>) -> &'static str {
    let Ok(subs) = subs else {
        return "subnodes_unreadable";
    };
    let Some(s) = subs
        .as_ref()
        .filter(|s| s.table_entry_offset.is_some() || !s.attachment_candidates.is_empty())
    else {
        return match flags {
            Ok(f) if f.has_attach => "flag_without_subnodes",
            Ok(_) => "no_local_indication",
            Err(_) => "flags_unreadable",
        };
    };
    if s.table_entry_offset.is_none() {
        return "table_missing";
    }
    if s.attachment_table.is_none() {
        return "table_unresolved";
    }
    match flags {
        Ok(f) if f.has_attach => "flag_and_rows_match",
        Ok(_) => "flag_conflict",
        Err(_) => "flags_unreadable",
    }
}

struct Column {
    offset: usize,
    bit: usize,
    mask: u8,
}
fn columns(info: &[u8]) -> Check<[Column; 3]> {
    if info.len() < 22 || info[0] != 0x7c {
        return Err("pff_tc_info");
    }
    let n = usize::from(info[1]);
    let size = 4 * n;
    if n < 6
        || info.len() != 22 + 8 * n
        || [2, 4, 6]
            .iter()
            .any(|&i| usize::from(word(info, i)) != size)
        || usize::from(word(info, 8)) != size + n.div_ceil(8)
    {
        return Err("pff_tc_layout");
    }
    // Required columns plus optional 32-bit integers. Never follow filename pointers.
    let mut previous = 0;
    let mut offsets = BTreeSet::new();
    let mut bits = BTreeSet::new();
    let mut required = [false; 6];
    let mut fields = [const {
        Column {
            offset: 0,
            bit: 0,
            mask: 0,
        }
    }; 3];
    for c in info[22..].as_chunks::<8>().0 {
        let tag = dword(c, 0);
        let id = tag >> 16;
        let pos = usize::from(word(c, 4));
        let bit = usize::from(c[7]);
        if id <= previous
            || word(c, 0) != if id == 0x3704 { 31 } else { 3 }
            || c[6] != 4
            || pos >= size
            || !pos.is_multiple_of(4)
            || !offsets.insert(pos)
            || bit >= n
            || !bits.insert(bit)
        {
            return Err("pff_tc_column");
        }
        previous = id;
        if let Some(i) = [0x0e20, 0x3705, 0x370b, 0x3704, 0x67f2, 0x67f3]
            .iter()
            .position(|&x| x == id)
        {
            required[i] = true;
            if i >= 4 && (bit != i - 4 || pos != 4 * (i - 4)) {
                return Err("pff_tc_identity");
            }
            if i < 3 {
                fields[i] = Column {
                    offset: pos,
                    bit,
                    mask: 0x80 >> (bit % 8),
                };
            }
        }
    }
    if required.contains(&false) {
        return Err("pff_tc_schema");
    }
    Ok(fields)
}

pub(super) fn read(t: &Trees, d: &[u8], pos: usize, items: &[Candidate]) -> Check<Table> {
    let bid = wide(d, pos + 8);
    if bid & 2 != 0 || wide(d, pos + 16) != 0 {
        return Err("pff_tc_indirect");
    }
    let (entry, at, data) = t.block(d, bid & !1)?;
    let heap = Heap::new(data, 0x7c)?;
    let root = dword(data, 4);
    let (base, info) = heap.item(root)?;
    let fields = columns(info)?;
    let tree = dword(info, 10);
    let matrix = dword(info, 14);
    let (_, bth) = heap.item(tree)?;
    if bth.len() != 8 || bth[..4] != [0xb5, 4, 4, 0] {
        return Err("pff_tc_tree");
    }
    let leaf = dword(bth, 4);
    if BTreeSet::from([root, tree, leaf, matrix]).len() != 4 {
        return Err("pff_tc_alias");
    }
    let (idx, keys) = heap.item(leaf)?;
    let (start, rows) = heap.item(matrix)?;
    let stride = usize::from(word(info, 8));
    let bitmap = usize::from(word(info, 6));
    if items.is_empty()
        || keys.len() != items.len() * 8
        || rows.len() != items.len() * stride
        || keys.len() > 3580
        || rows.len() > 3580
    {
        return Err("pff_tc_count");
    }
    let mut links = Vec::new();
    for (i, item) in items.iter().enumerate() {
        // Leaf NIDs are strictly increasing. Positional equality checks both sets,
        // whereas physical row order can be arbitrary.
        let row = dword(keys, i * 8 + 4) as usize;
        if dword(keys, i * 8) != item.nid || row >= items.len() {
            return Err("pff_tc_key");
        }
        let cells = &rows[row * stride..(row + 1) * stride];
        if cells[bitmap] & 0xc0 != 0xc0 || dword(cells, 0) != item.nid {
            return Err("pff_tc_row");
        }
        let v = item.binary.as_ref().ok_or("pff_tc_candidate")?;
        let (_, _, props) =
            Heap::new(t.block(d, wide(d, item.entry_offset + 8) & !1)?.2, 0xbc)?.properties()?;
        for (field, key) in fields.iter().zip([0x0e20, 0x3705, 0x370b]) {
            if cells[bitmap + field.bit / 8] & field.mask == 0 {
                return Err("pff_tc_absent");
            }
            let pc = props
                .as_chunks::<8>()
                .0
                .iter()
                .copied()
                .find(|p| word(p, 0) == key)
                .ok_or("pff_tc_metadata")?;
            if dword(&pc, 4) != dword(cells, field.offset) {
                return Err("pff_tc_metadata");
            }
        }
        links.push(Row {
            nid: item.nid,
            index_offset: at + idx + 8 * i,
            row_offset: at + start + row * stride,
            binary_property_offset: v.property_offset,
        });
    }
    Ok(Table {
        data_bid: format!("{bid:016x}"),
        block_entry_offset: entry,
        block_offset: at,
        info_offset: at + base,
        rows: links,
    })
}
