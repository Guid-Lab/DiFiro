//! MAIL-06 · MS-PST §§2.2.2, 2.3.1–3, 5.3, 5.5. Unicode v23 layout only.
//! Follow the two roots, never search arbitrary data for property tags.
use super::{
    Serialize,
    header::{crc, dword, word},
};
use crate::mail::words::{self, Text};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};
mod table;
type Check<T> = Result<T, &'static str>;
pub(super) const LIMIT: usize = 32 * 1024 * 1024;
const NBT: u8 = 0x81;
const BBT: u8 = 0x80;
// MS-PST §5.1, decoding third of mpbbCrypt.
#[rustfmt::skip]
pub(crate) const PERMUTE: [u8; 256] = [
    71, 241, 180, 230, 11, 106, 114, 72, 133, 78, 158, 235, 226, 248, 148, 83,
    224, 187, 160, 2, 232, 90, 9, 171, 219, 227, 186, 198, 124, 195, 16, 221,
    57, 5, 150, 48, 245, 55, 96, 130, 140, 201, 19, 74, 107, 29, 243, 251,
    143, 38, 151, 202, 145, 23, 1, 196, 50, 45, 110, 49, 149, 255, 217, 35,
    209, 0, 94, 121, 220, 68, 59, 26, 40, 197, 97, 87, 32, 144, 61, 131,
    185, 67, 190, 103, 210, 70, 66, 118, 192, 109, 91, 126, 178, 15, 22, 41,
    60, 169, 3, 84, 13, 218, 93, 223, 246, 183, 199, 98, 205, 141, 6, 211,
    105, 92, 134, 214, 20, 247, 165, 102, 117, 172, 177, 233, 69, 33, 112, 12,
    135, 159, 116, 164, 34, 76, 111, 191, 31, 86, 170, 46, 179, 120, 51, 80,
    176, 163, 146, 188, 207, 25, 28, 167, 99, 203, 30, 77, 62, 75, 27, 155,
    79, 231, 240, 238, 173, 58, 181, 89, 4, 234, 64, 85, 37, 81, 229, 122,
    137, 56, 104, 82, 123, 252, 39, 174, 215, 189, 250, 7, 244, 204, 142, 95,
    239, 53, 156, 132, 43, 21, 213, 119, 52, 73, 182, 18, 10, 127, 113, 136,
    253, 157, 24, 65, 125, 147, 216, 88, 44, 206, 254, 36, 175, 222, 184, 54,
    200, 161, 128, 166, 153, 152, 168, 47, 14, 129, 101, 115, 228, 194, 162, 138,
    212, 225, 17, 208, 8, 139, 42, 242, 237, 154, 100, 63, 193, 108, 249, 236,
];

#[derive(Debug, Serialize)]
pub(super) struct Index {
    #[serde(skip_serializing_if = "Option::is_none")]
    encoding: Option<&'static str>,
    index_pages: usize,
    normal_message_nodes: Vec<Node>,
}

#[derive(Debug, Serialize)]
struct Node {
    nid: u32,
    parent_nid: u32,
    node_entry_offset: usize,
    data_bid: String,
    sub_bid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_name: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_address: Option<Declared>,
    transport_headers: Option<Value>,
    message_flags: Option<table::Flags>,
    flags_issue: Option<&'static str>,
    attachment_link: &'static str,
    subnodes: Option<Subnodes>,
    subnode_issue: Option<&'static str>,
    issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct Value {
    block_entry_offset: usize,
    block_offset: usize,
    property_offset: usize,
    external: Option<External>,
    value_offset: usize,
    bytes: usize,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct External {
    nid: u32,
    leaf_entry_offset: usize,
    leaf_offset: usize,
    subnode_entry_offset: usize,
    data_bid: String,
    block_entry_offset: usize,
    block_offset: usize,
}

struct Leaf {
    entry: usize,
    at: usize,
    offsets: Vec<usize>,
}

enum Location {
    Heap(usize, usize),
    Subnode(u32),
}

struct Selected {
    property: usize,
    location: Location,
    size: Option<u32>,
}

#[derive(Debug, Serialize)]
struct Subnodes {
    block_entry_offset: usize,
    block_offset: usize,
    entries: usize,
    attachment_candidates: Vec<Candidate>,
    table_entry_offset: Option<usize>,
    attachment_table: Option<table::Table>,
    table_issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct Candidate {
    nid: u32,
    entry_offset: usize,
    data_bid: String,
    sub_bid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<Declared>,
    binary: Option<Value>,
    issue: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq)]
enum Property {
    Headers,
    Binary,
    Text(u16),
}

const SUBJECT: u16 = 0x0037;
const SENDER: &[u16] = &[0x0c1a];
// SMTP address, then the address in its own type.
const ADDRESS: &[u16] = &[0x5d01, 0x0c1f];
// Long file name, 8.3 name, display name.
const FILE: &[u16] = &[0x3707, 0x3704, 0x3001];

#[derive(Debug, Serialize)]
struct Declared {
    property: u16,
    value_offset: Option<usize>,
    bytes: Option<usize>,
    #[serde(flatten)]
    text: Text,
}

fn wide(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
}

fn check_trailer(data: &[u8], tail: &[u8], at: usize, id: u64) -> Check<()> {
    let v = at as u32 ^ id as u32;
    if wide(tail, 8) != id || word(tail, 2) != (v ^ (v >> 16)) as u16 {
        return Err("pff_trailer_identity");
    }
    if dword(tail, 4) != crc(data) {
        return Err("pff_crc");
    }
    Ok(())
}

#[derive(Default)]
struct Trees {
    pages: BTreeSet<u64>,
    ranges: BTreeMap<usize, usize>,
    blocks: BTreeMap<u64, usize>,
    messages: Vec<usize>,
}

impl Trees {
    // All index pages and block allocations share a single address space.
    fn reserve(&mut self, raw: u64, len: usize, alignment: usize, size: usize) -> Check<usize> {
        let start = usize::try_from(raw).map_err(|_| "pff_range")?;
        if start < 1024
            || !start.is_multiple_of(alignment)
            || start > size.saturating_sub(len)
            || len > size
        {
            return Err("pff_range");
        }
        let end = start + len;
        if self
            .ranges
            .range(..end)
            .next_back()
            .is_some_and(|(_, e)| *e > start)
        {
            return Err("pff_overlap");
        }
        self.ranges.insert(start, end);
        Ok(start)
    }

    fn visit(
        &mut self,
        d: &[u8],
        kind: u8,
        bref: usize,
        expected: Option<u8>,
        bounds: std::ops::RangeInclusive<u64>,
    ) -> Check<()> {
        let id = wide(d, bref);
        if self.pages.len() >= 2048 {
            return Err("pff_page_limit");
        }
        if id == 0 || !self.pages.insert(id) {
            return Err("pff_page_reuse");
        }
        let at = self.reserve(wide(d, bref + 8), 512, 512, d.len())?;
        let p = &d[at..at + 512];
        if p[496..498] != [kind, kind] {
            return Err("pff_page_type");
        }
        check_trailer(&p[..496], &p[496..], at, id)?;
        let level = p[491];
        let stride = if kind == NBT && level == 0 { 32 } else { 24 };
        let count = usize::from(p[488]);
        if level > 8
            || expected.is_some_and(|e| level != e)
            || dword(p, 492) != 0
            || usize::from(p[490]) != stride
            || usize::from(p[489]) != 488 / stride
            || count == 0
            || count > 488 / stride
        {
            return Err("pff_page_layout");
        }
        let mut lower = *bounds.start();
        for i in 0..count {
            let pos = at + i * stride;
            let key = wide(d, pos);
            if key < lower || !bounds.contains(&key) || (kind == NBT && key > u64::from(u32::MAX)) {
                return Err("pff_key_order");
            }
            let upper = if i + 1 < count {
                let next = wide(d, pos + stride);
                if next <= key {
                    return Err("pff_key_order");
                }
                lower = next;
                next - 1
            } else {
                *bounds.end()
            };
            if level != 0 {
                self.visit(d, kind, pos + 8, Some(level - 1), key..=upper)?;
            } else if kind == BBT {
                let len = usize::from(word(d, pos + 16));
                if key & 1 != 0
                    || len == 0
                    || len > 8176
                    || dword(d, pos + 20) != 0
                    || self.blocks.insert(key, pos).is_some()
                {
                    return Err("pff_block_entry");
                }
                self.reserve(
                    wide(d, pos + 8),
                    (len + 16).next_multiple_of(64),
                    64,
                    d.len(),
                )?;
            } else if dword(d, pos + 28) != 0 {
                return Err("pff_node_padding");
            } else if key & 31 == 4 {
                if self.messages.len() >= 1024 {
                    return Err("pff_node_limit");
                }
                self.messages.push(pos);
            }
        }
        Ok(())
    }

    fn block<'a>(&self, d: &'a [u8], bid: u64) -> Check<(usize, usize, &'a [u8])> {
        let &entry = self.blocks.get(&bid).ok_or("pff_missing_block")?;
        // Checked above, including the full aligned extent and 16-byte trailer.
        let at = wide(d, entry + 8) as usize;
        let len = usize::from(word(d, entry + 16));
        let data = &d[at..at + len];
        let end = self.ranges[&at];
        let trailer = &d[end - 16..end];
        if usize::from(word(trailer, 0)) != len {
            return Err("pff_block_length");
        }
        check_trailer(data, trailer, at, bid)?;
        Ok((entry, at, data))
    }

    // Offsets stay those of the file. A block that fails its checks stays as stored.
    fn permuted(&self, d: &[u8]) -> Vec<u8> {
        let mut out = d.to_vec();
        for &bid in self.blocks.keys().filter(|&bid| bid & 2 == 0) {
            if let Ok((_, at, data)) = self.block(d, bid) {
                let plain: Vec<u8> = data.iter().map(|&b| PERMUTE[usize::from(b)]).collect();
                let tail = self.ranges[&at] - 12;
                out[at..at + plain.len()].copy_from_slice(&plain);
                out[tail..tail + 4].copy_from_slice(&crc(&plain).to_le_bytes());
            }
        }
        out
    }

    // MS-PST §2.2.2.8.3.3.1. Only a single SLBLOCK, no SIBLOCK.
    fn leaf(&self, d: &[u8], bid: u64) -> Check<Leaf> {
        if bid & 2 == 0 {
            return Err("pff_subnode_bid");
        }
        let (entry, at, data) = self.block(d, bid & !1)?;
        if data.len() < 8 || data[0] != 2 || dword(data, 4) != 0 {
            return Err("pff_subnode_header");
        }
        if data[1] != 0 {
            return Err("pff_subnode_level");
        }
        let entries = usize::from(word(data, 2));
        if entries == 0 || data.len() != 8 + entries * 24 {
            return Err("pff_subnode_count");
        }
        let mut previous = 0;
        let mut offsets = Vec::new();
        for pos in (at + 8..at + data.len()).step_by(24) {
            let nid = wide(d, pos);
            if nid <= previous || nid > u64::from(u32::MAX) {
                return Err("pff_subnode_order");
            }
            previous = nid;
            offsets.push(pos);
        }
        Ok(Leaf { entry, at, offsets })
    }

    // Keep candidate bytes independent of the attachment table and message flags.
    fn subnodes(&self, d: &[u8], bid: u64, budget: &mut usize) -> Check<Option<Subnodes>> {
        if bid == 0 {
            return Ok(None);
        }
        let Leaf {
            entry,
            at,
            mut offsets,
        } = self.leaf(d, bid)?;
        let entries = offsets.len();
        let table_entry_offset = offsets.iter().copied().find(|&p| dword(d, p) == 0x671);
        offsets.retain(|&pos| dword(d, pos) & 31 == 5);
        *budget = budget
            .checked_sub(offsets.len())
            .ok_or("pff_attachment_limit")?;
        let attachment_candidates: Vec<_> = offsets
            .into_iter()
            .map(|pos| {
                let data_bid = wide(d, pos + 8);
                let sub = wide(d, pos + 16);
                let result = if sub & !1 == bid & !1 {
                    Err("pff_subnode_cycle")
                } else {
                    self.read_property(d, data_bid & !1, sub, Property::Binary)
                };
                Candidate {
                    nid: dword(d, pos),
                    entry_offset: pos,
                    data_bid: format!("{data_bid:016x}"),
                    sub_bid: format!("{sub:016x}"),
                    name: self.declared(d, data_bid & !1, sub, FILE),
                    issue: result.as_ref().err().copied(),
                    binary: result.ok(),
                }
            })
            .collect();
        let table = table_entry_offset
            .map(|pos| table::read(self, d, pos, &attachment_candidates))
            .transpose();
        Ok(Some(Subnodes {
            table_entry_offset,
            table_issue: table.as_ref().err().copied(),
            attachment_table: table.ok().flatten(),
            block_entry_offset: entry,
            block_offset: at,
            entries,
            attachment_candidates,
        }))
    }

    // An unreadable property context is already the issue of its node. Here it gives nothing.
    fn declared(&self, d: &[u8], bid: u64, sub: u64, keys: &[u16]) -> Option<Declared> {
        if bid & 2 != 0 {
            return None;
        }
        Heap::new(self.block(d, bid).ok()?.2, 0xbc)
            .and_then(|h| h.properties().map(drop))
            .ok()?;
        keys.iter().find_map(|&property| {
            match self.read_property(d, bid, sub, Property::Text(property)) {
                Err("pff_text_absent") => None,
                Err(issue) => Some(Declared {
                    property,
                    value_offset: None,
                    bytes: None,
                    text: Text::failed(issue),
                }),
                Ok(v) => {
                    let mut raw = &d[v.value_offset..v.value_offset + v.bytes];
                    // MS-PST 2.5.3.1.1.1: U+0001 and the prefix length precede the subject.
                    if property == SUBJECT && raw.len() >= 4 && raw[..2] == [1, 0] {
                        raw = &raw[4..];
                    }
                    Some(Declared {
                        property,
                        value_offset: Some(v.value_offset),
                        bytes: Some(v.bytes),
                        text: words::wide(raw),
                    })
                }
            }
        })
    }

    fn read_property(&self, d: &[u8], bid: u64, sub: u64, kind: Property) -> Check<Value> {
        if bid & 2 != 0 {
            return Err("pff_indirect_data");
        }
        let (entry, at, data) = self.block(d, bid)?;
        let selected = property_value(data, kind)?;
        let (value_offset, bytes, external) = match selected.location {
            Location::Heap(start, len) => (at + start, &data[start..start + len], None),
            Location::Subnode(nid) => {
                if sub == 0 {
                    return Err("pff_no_property_leaf");
                }
                // NIDs are scoped to this PC. Never look in an ancestor or the NBT.
                let leaf = self.leaf(d, sub)?;
                let pos = leaf
                    .offsets
                    .into_iter()
                    .find(|&p| dword(d, p) == nid)
                    .ok_or("pff_missing_ltp")?;
                let data_bid = wide(d, pos + 8);
                if wide(d, pos + 16) != 0 || data_bid & !1 == bid {
                    return Err("pff_ltp_link");
                }
                if data_bid & 2 != 0 {
                    return Err("pff_indirect_data");
                }
                let (block_entry_offset, block_offset, bytes) = self.block(d, data_bid & !1)?;
                if bytes.len() <= 3580 {
                    return Err("pff_ltp_size");
                }
                (
                    block_offset,
                    bytes,
                    Some(External {
                        nid,
                        leaf_entry_offset: leaf.entry,
                        leaf_offset: leaf.at,
                        subnode_entry_offset: pos,
                        data_bid: format!("{data_bid:016x}"),
                        block_entry_offset,
                        block_offset,
                    }),
                )
            }
        };
        match kind {
            Property::Headers if !super::unicode_headers(bytes) => return Err("pff_header_data"),
            // PidTagAttachSize includes overhead. Never use it as the payload length.
            Property::Binary if bytes.len() > selected.size.unwrap_or(0) as usize => {
                return Err("pff_attachment_size");
            }
            _ => {}
        }
        Ok(Value {
            block_entry_offset: entry,
            block_offset: at,
            property_offset: at + selected.property,
            external,
            value_offset,
            bytes: bytes.len(),
            sha256: crate::hash(bytes),
        })
    }
}

// A single HN block. Validate the entire map before resolving any HID.
struct Heap<'a> {
    data: &'a [u8],
    map: usize,
    n: usize,
}
impl<'a> Heap<'a> {
    fn new(d: &'a [u8], client: u8) -> Check<Self> {
        if d.len() < 18 || d[2..4] != [0xec, client] {
            return Err(if client == 0xbc {
                "pff_not_pc"
            } else {
                "pff_not_tc"
            });
        }
        let map = usize::from(word(d, 0));
        if map < 12 || !map.is_multiple_of(2) || map + 6 > d.len() {
            return Err("pff_heap_map");
        }
        let n = usize::from(word(d, map));
        if n > 2047 || map + 6 + 2 * n != d.len() {
            return Err("pff_heap_size");
        }
        let offset = |i: usize| usize::from(word(d, map + 4 + i * 2));
        let mut free = 0;
        for i in 0..=n {
            if !(12..=map).contains(&offset(i)) || (i > 0 && offset(i) < offset(i - 1)) {
                return Err("pff_heap_bounds");
            }
            if i > 0 && offset(i) == offset(i - 1) {
                free += 1
            }
        }
        if offset(0) != 12 || map - offset(n) > 1 || free != word(d, map + 2) {
            return Err("pff_heap_layout");
        }
        Ok(Self { data: d, map, n })
    }
    fn item(&self, hid: u32) -> Check<(usize, &'a [u8])> {
        let Self { data: d, map, n } = *self;
        let offset = |i: usize| usize::from(word(d, map + 4 + i * 2));
        let i = (hid >> 5) as usize;
        if hid & 31 != 0 || i == 0 || i > n || offset(i) == offset(i - 1) {
            return Err("pff_heap_reference");
        }
        Ok((offset(i - 1), &d[offset(i - 1)..offset(i)]))
    }

    fn properties(&self) -> Check<(u32, usize, &'a [u8])> {
        let d = self.data;
        let root = dword(d, 4);
        let (_, bth) = self.item(root)?;
        if bth.len() != 8 || bth[..4] != [0xb5, 2, 6, 0] {
            return Err("pff_property_tree");
        }
        let leaf = dword(bth, 4);
        let (base, rows) = self.item(leaf)?;
        if leaf == root || !rows.len().is_multiple_of(8) {
            return Err("pff_property_rows");
        }

        if (8..rows.len())
            .step_by(8)
            .any(|i| word(rows, i - 8) >= word(rows, i))
        {
            return Err("pff_property_order");
        }
        Ok((leaf, base, rows))
    }
}
fn property_value(d: &[u8], kind: Property) -> Check<Selected> {
    let heap = Heap::new(d, 0xbc)?;
    let root = dword(d, 4);
    let (leaf, base, rows) = heap.properties()?;
    let mut headers = None;
    let mut binary = None;
    let mut method = None;
    let mut size = None;
    let mut rendering = None;
    let mut text = None;
    for i in (0..rows.len()).step_by(8) {
        let key = word(rows, i);
        let integer = || (word(rows, i + 2) == 3).then(|| dword(rows, i + 4));
        if kind == Property::Text(key) {
            text = Some(i);
        }
        match key {
            0x007d => headers = Some(i),
            0x0e20 => size = integer(),
            0x3701 => binary = Some(i),
            0x3705 => method = integer(),
            0x370b => rendering = integer(),
            _ => {}
        }
    }
    let i = match kind {
        Property::Headers => {
            let i = headers.ok_or("pff_no_headers")?;
            if word(rows, i + 2) != 0x001f {
                return Err("pff_header_type");
            }
            i
        }
        Property::Binary => {
            if method != Some(1) {
                return Err("pff_attachment_method");
            }
            if rendering.is_none() || size.is_none_or(|s| s > i32::MAX as u32) {
                return Err("pff_attachment_schema");
            }
            let i = binary.ok_or("pff_attachment_absent")?;
            if word(rows, i + 2) != 0x0102 {
                return Err("pff_attachment_type");
            }
            i
        }
        Property::Text(_) => {
            let i = text.ok_or("pff_text_absent")?;
            if word(rows, i + 2) != 0x001f {
                return Err("pff_text_type");
            }
            i
        }
    };
    let hid = dword(rows, i + 4);
    let property = base + i;
    // A zero HID is an empty string.
    if hid == 0 && matches!(kind, Property::Text(_)) {
        return Ok(Selected {
            property,
            location: Location::Heap(property, 0),
            size,
        });
    }
    if hid & 31 == 31 {
        return Ok(Selected {
            property,
            location: Location::Subnode(hid),
            size,
        });
    }
    if hid & 31 != 0 {
        return Err(match kind {
            Property::Headers => "pff_header_subnode",
            Property::Binary => "pff_attachment_subnode",
            Property::Text(_) => "pff_text_subnode",
        });
    }
    if hid == root || hid == leaf {
        return Err(match kind {
            Property::Headers => "pff_header_alias",
            Property::Binary => "pff_attachment_alias",
            Property::Text(_) => "pff_text_alias",
        });
    }
    let (at, data) = heap.item(hid)?;
    if data.len() > 3580 {
        return Err(match kind {
            Property::Headers => "pff_header_data",
            Property::Binary => "pff_attachment_size",
            Property::Text(_) => "pff_text_size",
        });
    }
    Ok(Selected {
        property,
        location: Location::Heap(at, data.len()),
        size,
    })
}

pub(super) fn inspect(d: &[u8]) -> Check<Index> {
    if d.len() < 564 || d[513] > 1 {
        return Err("pff_encoding_unsupported");
    }
    let encoding = (d[513] == 1).then_some("permute");
    let mut trees = Trees::default();
    trees.visit(d, NBT, 216, None, 1..=u64::from(u32::MAX))?;
    trees.visit(d, BBT, 232, None, 1..=u64::MAX)?;
    let plain = encoding.map(|_| trees.permuted(d));
    let d = plain.as_deref().unwrap_or(d);
    let mut budget = 1024;
    let normal_message_nodes = trees
        .messages
        .iter()
        .map(|&at| {
            let bid = wide(d, at + 8);
            let value = trees.read_property(d, bid & !1, wide(d, at + 16), Property::Headers);
            let text = |keys: &[u16]| trees.declared(d, bid & !1, wide(d, at + 16), keys);
            let subs = trees.subnodes(d, wide(d, at + 16), &mut budget);
            let flags = table::flags(&trees, d, bid & !1);
            Node {
                attachment_link: table::link(&flags, &subs),
                flags_issue: flags.as_ref().err().copied(),
                message_flags: flags.ok(),
                nid: dword(d, at),
                parent_nid: dword(d, at + 24),
                node_entry_offset: at,
                data_bid: format!("{bid:016x}"),
                sub_bid: format!("{:016x}", wide(d, at + 16)),
                subject: text(&[SUBJECT]),
                sender_name: text(SENDER),
                sender_address: text(ADDRESS),
                issue: value.as_ref().err().copied(),
                transport_headers: value.ok(),
                subnode_issue: subs.as_ref().err().copied(),
                subnodes: subs.ok().flatten(),
            }
        })
        .collect();
    Ok(Index {
        encoding,
        index_pages: trees.pages.len(),
        normal_message_nodes,
    })
}

impl Index {
    pub(super) fn summary(&self) -> String {
        let mut out = format!(
            "PFF 23 · index pages {} · type 04 nodes · {}. Type 05 subnodes are possible attachments. The link check covers the flag, the index, and table rows.",
            self.index_pages,
            self.normal_message_nodes.len()
        );
        if self.encoding.is_some() {
            out.push_str("\nEncoding: permute, decoded after the CRC check");
        }
        for node in self.normal_message_nodes.iter().take(16) {
            let _ = write!(out, "\nNID {:08x} · 007D001F · ", node.nid);
            if let Some(h) = &node.transport_headers {
                let _ = write!(
                    out,
                    "{} B from {} · SHA-256 {}",
                    h.bytes, h.value_offset, h.sha256
                );
                if let Some(ext) = &h.external {
                    let _ = write!(
                        out,
                        " · LTP {:08x} · entry {}",
                        ext.nid, ext.subnode_entry_offset
                    );
                }
            } else if let Some(reason) = node.issue {
                out.push_str(reason)
            }
            for (label, value) in [
                ("\nSubject", &node.subject),
                ("\nSender", &node.sender_name),
                ("\nSender address", &node.sender_address),
            ] {
                if let Some(v) = value {
                    v.text.describe(label, &mut out);
                    out.pop();
                }
            }
            let explanation = match node.attachment_link {
                "flag_and_rows_match" => "Flag and rows match the subnodes",
                "flag_conflict" => "Flag contradicts the table content",
                "flag_without_subnodes" => "Flag indicates attachments without matching subnodes",
                "no_local_indication" => "No indication in the checked fields",
                "table_missing" => "No local attachment table",
                "table_unresolved" => "Cannot confirm the link between the table and subnodes",
                "subnodes_unreadable" => "Cannot read subnodes",
                _ => "Cannot determine the attachment flag",
            };
            let _ = write!(
                out,
                "\nAttachments · {explanation} ({})",
                node.attachment_link
            );
            if let Some(reason) = node.flags_issue {
                let _ = write!(out, " · {reason}");
            }
            if let Some(reason) = node.subnode_issue {
                let _ = write!(out, "\nSubnodes · {reason}");
            }
            if let Some(subs) = &node.subnodes {
                if let Some(reason) = subs.table_issue {
                    let _ = write!(out, " · {reason}");
                }
                if let Some(t) = &subs.attachment_table {
                    let _ = write!(out, " · rows {} · block {}", t.rows.len(), t.block_offset);
                }
                for candidate in subs.attachment_candidates.iter().take(4) {
                    let _ = write!(out, "\n  NID {:08x} · 37010102 · ", candidate.nid);
                    if let Some(v) = &candidate.binary {
                        let _ = write!(
                            out,
                            "{} B from {} · SHA-256 {}",
                            v.bytes, v.value_offset, v.sha256
                        );
                        if let Some(ext) = &v.external {
                            let _ = write!(
                                out,
                                " · LTP {:08x} · entry {}",
                                ext.nid, ext.subnode_entry_offset
                            );
                        }
                    } else if let Some(reason) = candidate.issue {
                        out.push_str(reason);
                    }
                    if let Some(name) = &candidate.name {
                        name.text.describe("\n  Attachment", &mut out);
                        out.pop();
                    }
                }
                if subs.attachment_candidates.len() > 4 {
                    out.push_str("\nRemaining subnodes are in the manifest.")
                }
            }
        }
        if self.normal_message_nodes.len() > 16 {
            out.push_str("\nRemaining nodes are in the manifest.")
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, hash, interface::mail_headers};
    use std::fs;
    const ROOT: usize = 0x4800;
    const N: usize = 0x4a00;
    const B: usize = 0x4c00;
    const D: usize = 0x4e00;
    fn put(d: &mut [u8], at: usize, value: usize) {
        put64(d, at, value as u64)
    }
    fn put64(d: &mut [u8], at: usize, value: u64) {
        d[at..at + 8].copy_from_slice(&value.to_le_bytes())
    }
    fn seal(d: &mut [u8], at: usize, len: usize, id: usize) {
        let t = at + (len + 16).next_multiple_of(64) - 16;
        let sum = crc(&d[at..at + len]);
        d[t + 2..t + 4].copy_from_slice(&((at ^ id) as u16).to_le_bytes());
        d[t + 4..t + 8].copy_from_slice(&sum.to_le_bytes());
        put(d, t + 8, id);
    }
    fn header(d: &mut [u8]) {
        for (start, end) in [(4, 479), (524, 524)] {
            let sum = crc(&d[8..end]);
            d[start..start + 4].copy_from_slice(&sum.to_le_bytes());
        }
    }
    fn sample(marker: &[u8]) -> Vec<u8> {
        let mut d = vec![0; D + 512];
        d[..4].copy_from_slice(b"!BDN");
        d[8..10].copy_from_slice(marker);
        d[10] = 23;
        d[512] = 128;
        put(&mut d, 184, D + 512);
        put(&mut d, 216, 1);
        put(&mut d, 224, ROOT);
        put(&mut d, 232, 3);
        put(&mut d, 240, B);
        header(&mut d);
        put(&mut d, ROOT, 0x10004);
        put(&mut d, ROOT + 8, 2);
        put(&mut d, ROOT + 16, N);
        put(&mut d, N, 0x10004);
        put(&mut d, N + 8, 9); // reserved low bit ignored for lookup
        put(&mut d, N + 24, 0x8022);
        put(&mut d, N + 32, 0x10024);
        put(&mut d, N + 40, 14); // second node has indirect data
        let text: Vec<_> = "Subject: HIDDEN\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let m = 28 + text.len();
        let len = m + 12;
        put(&mut d, B, 8);
        put(&mut d, B + 8, D);
        put(&mut d, B + 16, len + (2 << 16));
        for (at, id, meta, kind) in [
            (ROOT, 1, [1, 20, 24, 1], NBT),
            (N, 2, [2, 15, 32, 0], NBT),
            (B, 3, [1, 20, 24, 0], BBT),
        ] {
            d[at + 488..at + 492].copy_from_slice(&meta);
            d[at + 496..at + 498].fill(kind);
            seal(&mut d, at, 496, id);
        }
        d[D..D + 8].copy_from_slice(&[m as u8, 0, 0xec, 0xbc, 32, 0, 0, 0]);
        d[D + 12..D + 20].copy_from_slice(&[0xb5, 2, 6, 0, 64, 0, 0, 0]);
        d[D + 20..D + 28].copy_from_slice(&[125, 0, 31, 0, 96, 0, 0, 0]);
        d[D + 28..D + m].copy_from_slice(&text);
        d[D + m..D + len].copy_from_slice(&[3, 0, 0, 0, 12, 0, 20, 0, 28, 0, m as u8, 0]);
        d[D + 112] = len as u8;
        seal(&mut d, D, len, 8);
        d
    }
    const S: usize = D + 128;
    const A: usize = D + 256;
    fn with_subnodes(marker: &[u8]) -> Vec<u8> {
        let mut d = sample(marker);
        put(&mut d, N + 16, 15);
        seal(&mut d, N, 496, 2);
        for (row, id, pos, len) in [(B + 24, 14, S, 80), (B + 48, 16, A, 74)] {
            put(&mut d, row, id);
            put(&mut d, row + 8, pos);
            put(&mut d, row + 16, len + (2 << 16));
            d[pos + 112] = len as u8;
        }
        d[B + 488] = 3;
        seal(&mut d, B, 496, 3);
        put(&mut d, S, 2 + (3 << 16));
        for (row, nid, bid) in [(8, 0x805, 16), (32, 0x81f, 16), (56, 0x825, 24)] {
            put(&mut d, S + row, nid);
            put(&mut d, S + row + 8, bid);
        }
        seal(&mut d, S, 80, 14);
        d.copy_within(D..D + 20, A);
        for (row, tag, v) in [
            (20, 0x00030e20, 80),
            (28, 0x01023701, 96),
            (36, 0x00033705, 1),
            (44, 0x0003370b, 0xffffffff),
        ] {
            put64(&mut d, A + row, tag + (v << 32));
        }
        d[A + 52..A + 62].copy_from_slice(b"BIN-HIDDEN");
        d[A + 62..A + 74].copy_from_slice(&[3, 0, 0, 0, 12, 0, 20, 0, 52, 0, 62, 0]);
        seal(&mut d, A, 74, 16);
        d
    }
    const L: usize = D + 384;
    const H: usize = D + 512;
    const P: usize = H + 8192;
    fn external(marker: &[u8], len: usize) -> Vec<u8> {
        let mut d = with_subnodes(marker);
        d.resize(P + 8192, 0);
        put(&mut d, 184, P + 8192);
        header(&mut d);
        // Same local NID in two separate scopes.
        d[D + 24..D + 28].copy_from_slice(&0x81fu32.to_le_bytes());
        seal(&mut d, D, 74, 8);
        put(&mut d, S + 24, 18);
        put(&mut d, S + 40, 20);
        seal(&mut d, S, 80, 14);
        d[A + 24..A + 28].copy_from_slice(&9000u32.to_le_bytes());
        d[A + 32..A + 36].copy_from_slice(&0x81fu32.to_le_bytes());
        seal(&mut d, A, 74, 16);
        put(&mut d, L, 2 + (1 << 16));
        put(&mut d, L + 8, 0x81f);
        put(&mut d, L + 16, 29);
        for i in (H..H + 3582).step_by(2) {
            d[i] = b'X';
        }
        d[P..P + len].fill(0xff);
        for (row, id, pos, n) in [
            (B + 72, 18, L, 32),
            (B + 96, 20, H, 3582),
            (B + 120, 28, P, len),
        ] {
            put(&mut d, row, id);
            put(&mut d, row + 8, pos);
            put(&mut d, row + 16, n + (2 << 16));
            let tail = pos + (n + 16).next_multiple_of(64) - 16;
            d[tail..tail + 2].copy_from_slice(&(n as u16).to_le_bytes());
            seal(&mut d, pos, n, id);
        }
        d[B + 488] = 6;
        seal(&mut d, B, 496, 3);
        d
    }
    fn heap(items: &[(u16, u16, &[u8])]) -> Vec<u8> {
        let mut parts = vec![vec![0xb5, 2, 6, 0, 64, 0, 0, 0], Vec::new()];
        for (key, kind, data) in items {
            // A zero-length item cannot be referenced. Its HID is zero.
            let hid = if data.is_empty() {
                0
            } else {
                (parts.len() as u32 + 1) * 32
            };
            parts[1].extend([key.to_le_bytes(), kind.to_le_bytes()].concat());
            parts[1].extend(hid.to_le_bytes());
            if !data.is_empty() {
                parts.push(data.to_vec());
            }
        }
        let mut d = vec![0, 0, 0xec, 0xbc, 32, 0, 0, 0, 0, 0, 0, 0];
        let mut map = vec![d.len() as u16];
        for part in &parts {
            d.extend(part);
            map.push(d.len() as u16);
        }
        if !d.len().is_multiple_of(2) {
            d.push(0);
        }
        let at = d.len() as u16;
        d[..2].copy_from_slice(&at.to_le_bytes());
        d.extend((parts.len() as u16).to_le_bytes());
        d.extend([0, 0]);
        d.extend(map.iter().flat_map(|v| v.to_le_bytes()));
        d
    }
    fn message(items: &[(u16, u16, &[u8])]) -> Vec<u8> {
        let mut d = sample(b"SM");
        let data = heap(items);
        d.resize(D + 1024, 0);
        put(&mut d, 184, D + 1024);
        header(&mut d);
        d[D..].fill(0);
        d[D..D + data.len()].copy_from_slice(&data);
        put(&mut d, B + 16, data.len() + (2 << 16));
        seal(&mut d, B, 496, 3);
        let tail = D + (data.len() + 16).next_multiple_of(64) - 16;
        d[tail..tail + 2].copy_from_slice(&(data.len() as u16).to_le_bytes());
        seal(&mut d, D, data.len(), 8);
        d
    }
    #[test]
    fn declared_text_and_its_failures() {
        let wide = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let (subject, name) = (wide("\u{1}\u{5}RE: Zażółć"), wide("Lab"));
        let node = |d: &[u8]| inspect(d).unwrap().normal_message_nodes.remove(0);
        let d = message(&[
            (0x0037, 31, &subject),
            (0x0c1a, 31, &name),
            (0x0c1f, 31, b""),
            (0x1000, 31, &wide("HIDDEN")),
        ]);
        let n = node(&d);
        let subject = n.subject.unwrap();
        assert_eq!(subject.text.text.as_deref(), Some("RE: Zażółć"));
        let at = subject.value_offset.unwrap();
        assert_eq!(d[at..at + 4], [1, 0, 5, 0]);
        assert_eq!(n.sender_name.unwrap().text.text.as_deref(), Some("Lab"));
        let address = n.sender_address.unwrap();
        assert_eq!((address.property, address.bytes), (0x0c1f, Some(0)));
        assert_eq!(address.text.text.as_deref(), Some(""));
        let view = inspect(&d).unwrap().summary();
        assert!(view.contains("\nSubject: RE: Zażółć\nSender: Lab\nSender address: (empty)\n"));
        assert!(!view.contains("HIDDEN"));
        let n = node(&message(&[(0x0037, 30, b"ansi"), (0x0c1a, 31, b"odd")]));
        assert_eq!(n.subject.unwrap().text, Text::failed("pff_text_type"));
        assert_eq!(n.sender_name.unwrap().text, Text::failed("invalid_text"));
        assert!(n.sender_address.is_none());
        // Attachment name inside its own property context.
        let mut d = with_subnodes(b"SM");
        assert!(
            node(&d).subnodes.unwrap().attachment_candidates[0]
                .name
                .is_none()
        );
        put64(&mut d, A + 28, 0x001f3704 + (96 << 32));
        seal(&mut d, A, 74, 16);
        let name = node(&d)
            .subnodes
            .unwrap()
            .attachment_candidates
            .remove(0)
            .name
            .unwrap();
        assert_eq!((name.property, name.bytes), (0x3704, Some(10)));
        assert!(name.text.text.is_some());
    }
    #[test]
    fn permuted_blocks_are_checked_then_decoded() {
        let encode = |b: u8| PERMUTE.iter().position(|&v| v == b).unwrap() as u8;
        assert_eq!([0, 1, 255].map(encode), [65, 54, 61]);
        let text: Vec<u8> = "Łódź".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let plain = message(&[(0x0037, 31, &text)]);
        let len = usize::from(word(&plain, B + 16));
        let mut d = plain.clone();
        d[513] = 1;
        d[D..D + len].iter_mut().for_each(|b| *b = encode(*b));
        seal(&mut d, D, len, 8);
        let (a, b) = (inspect(&plain).unwrap(), inspect(&d).unwrap());
        assert_eq!((a.encoding, b.encoding), (None, Some("permute")));
        let json = |i: &Index| serde_json::to_string(&i.normal_message_nodes).unwrap();
        assert_eq!(json(&a), json(&b));
        assert!(json(&b).contains("Łódź"));
        d[D + 40] ^= 1;
        let node = &inspect(&d).unwrap().normal_message_nodes[0];
        assert_eq!(node.issue, Some("pff_crc"));
        assert!(node.subject.is_none());
    }
    #[test]
    fn ltp_local_scope_and_limits() {
        for marker in [b"SM", b"SO"] {
            for len in [3581, 4096, 8176] {
                let d = external(marker, len);
                let idx = inspect(&d).unwrap();
                let node = &idx.normal_message_nodes[0];
                let h = node.transport_headers.as_ref().unwrap();
                let b = node.subnodes.as_ref().unwrap().attachment_candidates[0]
                    .binary
                    .as_ref()
                    .unwrap();
                assert_eq!(
                    (h.value_offset, h.bytes, h.property_offset),
                    (H, 3582, D + 20)
                );
                assert_eq!(
                    (b.value_offset, b.bytes, b.property_offset),
                    (P, len, A + 28)
                );
                assert_eq!(h.sha256, hash(&d[H..H + 3582]));
                assert_eq!(b.sha256, hash(&vec![0xff; len]));
                let x = b.external.as_ref().unwrap();
                assert_eq!(
                    (
                        x.nid,
                        x.leaf_entry_offset,
                        x.leaf_offset,
                        x.subnode_entry_offset,
                        x.block_entry_offset,
                        x.block_offset
                    ),
                    (0x81f, B + 72, L, L + 8, B + 120, P)
                );
                assert_eq!(h.external.as_ref().unwrap().subnode_entry_offset, S + 32);
                assert_eq!(idx.summary().matches("LTP 0000081f").count(), 2);
            }
        }
    }
    #[test]
    fn ltp_rejects_bad_links_without_parent_fallback() {
        for (pos, value, issue) in [
            (L + 8, 0x83f, "pff_missing_ltp"),
            (L + 16, 16, "pff_ltp_link"),
            (L + 16, 18, "pff_indirect_data"),
            (L + 16, 32, "pff_missing_block"),
            (L + 24, 18, "pff_ltp_link"),
            (S + 24, 14, "pff_subnode_cycle"),
            (S + 24, 0, "pff_no_property_leaf"),
            (S + 24, 20, "pff_subnode_bid"),
        ] {
            let mut d = external(b"SM", 4096);
            put(&mut d, pos, value);
            seal(&mut d, L, 32, 18);
            seal(&mut d, S, 80, 14);
            let idx = inspect(&d).unwrap();
            let node = &idx.normal_message_nodes[0];
            assert!(node.transport_headers.is_some());
            let item = &node.subnodes.as_ref().unwrap().attachment_candidates[0];
            assert_eq!(item.issue, Some(issue));
            assert!(item.binary.is_none());
        }
    }
    #[test]
    fn ltp_checks_both_blocks_and_content() {
        for (pos, reason) in [
            (L, "pff_crc"),
            (P, "pff_crc"),
            (A + 24, "pff_attachment_size"),
            (0, "pff_ltp_size"),
        ] {
            let mut d = external(b"SO", if pos == 0 { 3580 } else { 3581 });
            if pos != 0 {
                d[pos] = 0;
            }
            if pos == A + 24 {
                d[pos + 1] = 0;
                seal(&mut d, A, 74, 16);
            }
            let idx = inspect(&d).unwrap();
            let item = &idx.normal_message_nodes[0]
                .subnodes
                .as_ref()
                .unwrap()
                .attachment_candidates[0];
            assert_eq!(item.issue, Some(reason));
            assert!(item.binary.is_none());
        }
        let mut d = external(b"SO", 4096);
        d[H] = 0;
        seal(&mut d, H, 3582, 20);
        let idx = inspect(&d).unwrap();
        let node = &idx.normal_message_nodes[0];
        assert_eq!(node.issue, Some("pff_header_data"));
        assert!(
            node.subnodes.as_ref().unwrap().attachment_candidates[0]
                .binary
                .is_some()
        );
    }
    const T: usize = D + 384;
    fn linked(marker: &[u8]) -> Vec<u8> {
        let mut d = with_subnodes(marker);
        d.resize(D + 1024, 0);
        put(&mut d, 184, D + 1024);
        header(&mut d);
        d.copy_within(D + 28..D + 74, D + 36);
        put64(&mut d, D + 28, 0x00030e07 + (17 << 32));
        d[D] = 70;
        d[D + 78] = 36;
        d[D + 80] = 70;
        d[D + 112] = 82;
        d[B + 16] = 82;
        seal(&mut d, D, 82, 8);
        for (row, nid, bid) in [(8, 0x671, 20), (32, 0x805, 16), (56, 0x825, 16)] {
            put(&mut d, S + row, nid);
            put(&mut d, S + row + 8, bid);
        }
        seal(&mut d, S, 80, 14);
        d[B + 488] = 4;
        put(&mut d, B + 72, 20);
        put(&mut d, B + 80, T);
        put(&mut d, B + 88, 170 + (2 << 16));
        seal(&mut d, B, 496, 3);
        d[T..T + 5].copy_from_slice(&[156, 0, 236, 124, 32]);
        d[T + 12..T + 23].copy_from_slice(&[124, 6, 24, 0, 24, 0, 24, 0, 25, 0, 64]);
        d[T + 26] = 128;
        for (i, (tag, j)) in [
            (0x0e200003, 2),
            (0x3704001f, 3),
            (0x37050003, 4),
            (0x370b0003, 5),
            (0x67f20003, 0),
            (0x67f30003, 1),
        ]
        .into_iter()
        .enumerate()
        {
            put64(
                &mut d,
                T + 34 + i * 8,
                tag + ((j * 4) << 32) + (4 << 48) + (j << 56),
            );
        }
        d[T + 82..T + 87].copy_from_slice(&[181, 4, 4, 0, 96]);
        put64(&mut d, T + 90, 0x805 + (1 << 32));
        put(&mut d, T + 98, 0x825);
        for (row, nid) in [(106, 0x825), (131, 0x805)] {
            put64(&mut d, T + row, nid + (1 << 32));
            put(&mut d, T + row + 8, 80);
            put64(&mut d, T + row + 16, 1 + (0xffffffff << 32));
            d[T + row + 24] = 0xec; // all except filename
        }
        d[T + 156..T + 170].copy_from_slice(&[4, 0, 0, 0, 12, 0, 82, 0, 90, 0, 106, 0, 156, 0]);
        d[T + 176] = 170;
        seal(&mut d, T, 170, 20);
        d
    }
    #[test]
    fn table_matches_permuted_rows_by_local_nid() {
        for marker in [b"SM", b"SO"] {
            let d = linked(marker);
            let index = inspect(&d).unwrap();
            let node = &index.normal_message_nodes[0];
            assert_eq!(node.attachment_link, "flag_and_rows_match");
            let json = serde_json::to_value(node).unwrap();
            assert_eq!(json["message_flags"]["property_offset"], D + 28);
            assert_eq!(json["message_flags"]["has_attach"], true);
            let rows = &json["subnodes"]["attachment_table"]["rows"];
            assert_eq!(rows[0]["row_offset"], T + 131);
            assert_eq!(rows[1]["row_offset"], T + 106);
            assert_eq!(rows[1]["index_offset"], T + 98);
            assert_eq!(rows[0]["binary_property_offset"], A + 28);
            assert!(index.summary().contains("flag_and_rows_match"));
            assert!(!index.summary().contains("HIDDEN"));
        }
    }
    #[test]
    fn table_rejects_mismatch_with_valid_crc() {
        for (offset, byte, reason) in [
            (12, 0, "pff_tc_info"),
            (20, 24, "pff_tc_layout"),
            (26, 96, "pff_tc_alias"),
            (38, 0, "pff_tc_column"),
            (41, 1, "pff_tc_column"),
            (84, 2, "pff_tc_tree"),
            (90, 37, "pff_tc_key"),
            (94, 2, "pff_tc_key"),
            (94, 0, "pff_tc_row"),
            (106, 5, "pff_tc_row"),
            (114, 79, "pff_tc_metadata"),
            (122, 7, "pff_tc_metadata"),
            (126, 0, "pff_tc_metadata"),
            (130, 0xe4, "pff_tc_absent"),
            (155, 0x6c, "pff_tc_row"),
            (166, 105, "pff_tc_count"),
        ] {
            let mut d = linked(b"SM");
            d[T + offset] = byte;
            seal(&mut d, T, 170, 20);
            let index = inspect(&d).unwrap();
            let n = &index.normal_message_nodes[0];
            assert_eq!(n.attachment_link, "table_unresolved", "{offset}");
            let sub = n.subnodes.as_ref().unwrap();
            assert_eq!(sub.table_issue, Some(reason), "{offset}");
            assert!(sub.attachment_table.is_none());
            assert!(sub.attachment_candidates[0].binary.is_some());
            assert!(n.transport_headers.is_some());
        }
    }
    #[test]
    fn flags_independent_of_headers_and_table() {
        for (offset, val, status, err) in [
            (32, 1, "flag_conflict", None),
            (30, 2, "flags_unreadable", Some("pff_flags_type")),
            (28, 8, "flags_unreadable", Some("pff_no_flags")),
            (22, 3, "flag_and_rows_match", None),
        ] {
            let mut d = linked(b"SO");
            d[D + offset] = val;
            seal(&mut d, D, 82, 8);
            let index = inspect(&d).unwrap();
            let n = &index.normal_message_nodes[0];
            assert_eq!(n.attachment_link, status);
            assert_eq!(n.flags_issue, err);
            assert_eq!(n.transport_headers.is_none(), offset == 22);
        }
        let mut d = linked(b"SM");
        d[T + 106] = 0;
        let index = inspect(&d).unwrap();
        let n = &index.normal_message_nodes[0];
        assert_eq!(n.subnodes.as_ref().unwrap().table_issue, Some("pff_crc"));
        put(&mut d, N + 16, 0);
        seal(&mut d, N, 496, 2);
        assert_eq!(
            inspect(&d).unwrap().normal_message_nodes[0].attachment_link,
            "flag_without_subnodes"
        );
        assert_eq!(
            inspect(&with_subnodes(b"SO")).unwrap().normal_message_nodes[0].attachment_link,
            "table_missing"
        );
    }
    #[test]
    fn inline_binary_tracks_only_attachment_subnodes() {
        for marker in [b"SM", b"SO"] {
            let d = with_subnodes(marker);
            let index = inspect(&d).unwrap();
            let node = &index.normal_message_nodes[0];
            let sub = node.subnodes.as_ref().unwrap();
            assert_eq!(
                (sub.entries, sub.block_entry_offset, sub.block_offset),
                (3, B + 24, S)
            );
            let items = &sub.attachment_candidates;
            assert_eq!(items.len(), 2);
            assert_eq!((items[0].nid, items[0].entry_offset), (0x805, S + 8));
            let v = items[0].binary.as_ref().unwrap();
            assert_eq!(
                (
                    v.block_entry_offset,
                    v.block_offset,
                    v.property_offset,
                    v.value_offset,
                    v.bytes
                ),
                (B + 48, A, A + 28, A + 52, 10)
            );
            assert_eq!(v.sha256, hash(b"BIN-HIDDEN"));
            assert_eq!(items[1].issue, Some("pff_missing_block"));
            assert!(index.summary().contains(&v.sha256));
            assert!(!index.summary().contains("HIDDEN"));
            assert!(index.normal_message_nodes[1].subnodes.is_none());
        }
    }
    #[test]
    fn invalid_subnode_tree_keeps_headers() {
        for (pos, value, reason) in [
            (N + 16, 8, "pff_subnode_bid"),
            (S, 3, "pff_subnode_header"),
            (S + 1, 1, "pff_subnode_level"),
            (S + 2, 2, "pff_subnode_count"),
            (S + 4, 1, "pff_subnode_header"),
            (S + 56, 5, "pff_subnode_order"),
            (S + 60, 1, "pff_subnode_order"),
            (S + 112, 1, "pff_block_length"),
        ] {
            let mut d = with_subnodes(b"SM");
            d[pos] = value;
            seal(&mut d, N, 496, 2);
            seal(&mut d, S, 80, 14);
            let index = inspect(&d).unwrap();
            let node = &index.normal_message_nodes[0];
            assert_eq!(node.subnode_issue, Some(reason));
            assert!(node.subnodes.is_none() && node.transport_headers.is_some());
        }
    }
    #[test]
    fn reject_ambiguous_binary_even_with_valid_crc() {
        for (pos, value, reason) in [
            (22, 2, "pff_attachment_schema"),
            (24, 9, "pff_attachment_size"),
            (28, 0, "pff_attachment_absent"),
            (30, 13, "pff_attachment_type"),
            (32, 32, "pff_attachment_alias"),
            (32, 126, "pff_attachment_subnode"),
            (32, 127, "pff_no_property_leaf"),
            (40, 5, "pff_attachment_method"),
            (44, 5, "pff_property_order"),
            (46, 2, "pff_attachment_schema"),
        ] {
            let mut d = with_subnodes(b"SO");
            d[A + pos] = value;
            seal(&mut d, A, 74, 16);
            let index = inspect(&d).unwrap();
            let sub = index.normal_message_nodes[0].subnodes.as_ref().unwrap();
            let first = &sub.attachment_candidates[0];
            assert_eq!(first.issue, Some(reason));
            assert!(first.binary.is_none());
        }
    }
    #[test]
    fn subnode_budget_and_independent_crc() {
        let mut d = with_subnodes(b"SM");
        let mut trees = Trees::default();
        trees.visit(&d, BBT, 232, None, 1..=u64::MAX).unwrap();
        let mut remaining = 2;
        trees.subnodes(&d, 14, &mut remaining).unwrap();
        assert_eq!(
            trees.subnodes(&d, 14, &mut remaining).unwrap_err(),
            "pff_attachment_limit"
        );
        d[A + 52] ^= 1;
        let index = inspect(&d).unwrap();
        let node = &index.normal_message_nodes[0];
        assert_eq!(
            node.subnodes.as_ref().unwrap().attachment_candidates[0].issue,
            Some("pff_crc")
        );
        assert!(node.transport_headers.is_some());
        d[S + 8] ^= 1;
        assert_eq!(
            inspect(&d).unwrap().normal_message_nodes[0].subnode_issue,
            Some("pff_crc")
        );
    }
    #[test]
    fn nodes_keep_distinct_origins_and_gaps() {
        for marker in [b"SM", b"SO"] {
            let d = sample(marker);
            let index = inspect(&d).unwrap();
            assert_eq!(index.index_pages, 3);
            let nodes = &index.normal_message_nodes;
            assert_eq!(nodes.len(), 2);
            let h = nodes[0].transport_headers.as_ref().unwrap();
            assert_eq!(
                (
                    nodes[0].node_entry_offset,
                    h.block_entry_offset,
                    h.block_offset,
                    h.property_offset,
                    h.value_offset
                ),
                (N, B, D, D + 20, D + 28)
            );
            assert_eq!(h.sha256, hash(&d[D + 28..D + 62]));
            assert_eq!(nodes[1].issue, Some("pff_indirect_data"));
            assert!(nodes[1].transport_headers.is_none());
            assert!(!index.summary().contains("HIDDEN"));
        }
    }
    #[test]
    fn malformed_tree_never_drives_lookup() {
        let mut d = sample(b"SM");
        for (pos, value, reason) in [
            (ROOT + 8, 1, "pff_page_reuse"),
            (ROOT + 16, usize::MAX, "pff_range"),
            (ROOT + 16, B, "pff_page_type"),
            (ROOT + 16, ROOT, "pff_overlap"),
            (N + 32, 0x10004, "pff_key_order"),
            (N, 4, "pff_key_order"),
            (B + 8, N, "pff_overlap"),
            (B + 8, D + 1, "pff_range"),
            (B + 16, 8177, "pff_block_entry"),
        ] {
            let mut bad = d.clone();
            put(&mut bad, pos, value);
            for (at, id) in [(ROOT, 1), (N, 2), (B, 3)] {
                seal(&mut bad, at, 496, id)
            }
            assert_eq!(inspect(&bad).unwrap_err(), reason);
        }
        for (pos, reason) in [
            (N + 496, "pff_page_type"),
            (N + 498, "pff_trailer_identity"),
            (B + 250, "pff_crc"),
        ] {
            d[pos] ^= 1;
            assert_eq!(inspect(&d).unwrap_err(), reason);
            d[pos] ^= 1;
        }
        d[513] = 2;
        assert_eq!(inspect(&d).unwrap_err(), "pff_encoding_unsupported");
        d[513] = 0;
        d[N + 488] = 16;
        seal(&mut d, N, 496, 2);
        assert_eq!(inspect(&d).unwrap_err(), "pff_page_layout");
    }
    #[test]
    fn property_failures_with_valid_block_crc() {
        for (pos, v, reason) in [
            (0, 255, "pff_heap_map"),
            (62, 255, "pff_heap_size"),
            (70, 11, "pff_heap_bounds"),
            (15, 1, "pff_property_tree"),
            (22, 30, "pff_header_type"),
            (24, 32, "pff_header_alias"),
            (24, 97, "pff_header_subnode"),
            (24, 128, "pff_heap_reference"),
            (29, 216, "pff_header_data"),
            (112, 1, "pff_block_length"),
        ] {
            let mut d = sample(b"SO");
            d[D + pos] = v;
            seal(&mut d, D, 74, 8);
            let index = inspect(&d).unwrap();
            let node = &index.normal_message_nodes[0];
            assert_eq!(node.issue, Some(reason));
            assert!(node.transport_headers.is_none());
        }
    }
    #[test]
    fn cut_pages_and_heap_fail_closed() {
        let d = sample(b"SM");
        for n in [0, 513, 563, 564, ROOT, ROOT + 511, N + 511, B + 511] {
            assert!(inspect(&d[..n]).is_err());
        }
        for n in 0..74 {
            assert!(property_value(&d[D..D + n], Property::Headers).is_err());
        }
        for n in 0..128 {
            assert!(inspect(&d[..D + n]).is_err());
        }
        let mut bad = d;
        bad[D + 28] ^= 1;
        assert_eq!(
            inspect(&bad).unwrap().normal_message_nodes[0].issue,
            Some("pff_crc")
        );
    }
    #[test]
    fn outlook_package_links_only_observed_host_and_path() {
        for (name, marker) in [("sample.pst", b"SM"), ("sample.ost", b"SO")] {
            let root = dir("mail06-observation");
            let file = root.0.join(name);
            let pack = root.0.join("pack");
            let plan = root.0.join("plan.json");
            let record = root.0.join("observation.json");
            let page = root.0.join("report.html");
            let data = linked(marker);
            fs::write(&file, &data).unwrap();
            let item = serde_json::json!({"case_id":"lab","session":"mail","operator":"lab",
                "authority":"synthetic","host":"lab","source_id":"store","source_name":name,
                "profile":"file-bytes-v1","size":data.len()});
            fs::write(&plan, item.to_string()).unwrap();
            let capture = crate::capture(&file, &plan, &pack).unwrap();
            let original = fs::canonicalize(&file).unwrap().display().to_string();
            fs::remove_file(file).unwrap();
            let mut obs = serde_json::json!({"schema":"difiro.outlook-store/1",
                "host_sha256":hash(b"lab"),"profile_name_sha256":hash(b"profile-a"),
                "file_path_sha256":hash(original.trim_start_matches(r"\\?\").as_bytes()),
                "application_version":"16.0"});
            let raw = obs.to_string();
            fs::write(&record, &raw).unwrap();
            let mut args = vec![
                "mail-headers".into(),
                pack.display().to_string(),
                "--outlook".into(),
                capture.manifest_sha256.to_uppercase(),
                record.display().to_string(),
                hash(raw.as_bytes()),
            ];
            assert_eq!(mail_headers(&args[..5]).code, 64);
            let mut inside = args.clone();
            inside.extend([
                "--html".into(),
                pack.join("page.html").display().to_string(),
            ]);
            assert_eq!(mail_headers(&inside).code, 4);
            assert!(!pack.join("page.html").exists());
            args.extend(["--html".into(), page.display().to_string()]);
            let saved = mail_headers(&args);
            assert_eq!(saved.code, 6, "{:?}", saved.error);
            let result = saved.result.unwrap();
            let value = serde_json::to_value(&result).unwrap();
            assert_eq!(value["outlook"]["result"], "declared_host_and_path_match");
            assert_eq!(value["sha256"], hash(&data));
            assert_eq!(value["extension_hint"], &name[7..]);
            assert!(result.summary().contains("not confirmed"));
            args[6] = "--check".into();
            args.push(saved.report_sha256.unwrap());
            assert_eq!(mail_headers(&args).code, 6);
            for (field, other, expected) in [
                ("host_sha256", "other", "host_conflict"),
                ("file_path_sha256", name, "path_conflict"),
                (
                    "profile_name_sha256",
                    "profile-b",
                    "declared_host_and_path_match",
                ),
            ] {
                let prior = obs[field].clone();
                obs[field] = hash(other.as_bytes()).into();
                let changed = obs.to_string();
                fs::write(&record, &changed).unwrap();
                assert_eq!(mail_headers(&args[..6]).code, 4);
                args[5] = hash(changed.as_bytes());
                assert_eq!(mail_headers(&args).code, 4);
                let read = mail_headers(&args[..6]);
                assert_eq!(read.code, 6);
                let json = serde_json::to_value(read.result.unwrap()).unwrap();
                assert_eq!(json["outlook"]["result"], expected);
                assert_eq!(json["outlook"]["observation"][field], obs[field]);
                obs[field] = prior;
            }
            fs::write(&record, &raw).unwrap();
            args[5] = hash(raw.as_bytes());
            args[3] = "0".repeat(64);
            assert_eq!(mail_headers(&args[..6]).code, 4);
            args[3] = capture.manifest_sha256;
            let mut altered = data;
            altered[0] ^= 1;
            fs::write(pack.join("source.bin"), altered).unwrap();
            assert_eq!(mail_headers(&args[..6]).code, 4);
        }
    }

    #[test]
    fn replay_binds_store_layout_and_property() {
        let root = dir("mail-06-pff");
        for (ext, marker) in [("pst", b"SM"), ("ost", b"SO")] {
            let mut d = with_subnodes(marker);
            let file = root.0.join(format!("copy.{ext}"));
            let page = file.with_extension(format!("{ext}.html"));
            fs::write(&file, &d).unwrap();
            let mut args = vec![
                "mail-headers".into(),
                file.display().to_string(),
                "--html".into(),
                page.display().to_string(),
            ];
            let saved = mail_headers(&args);
            assert_eq!(saved.code, 6);
            args[2] = "--check".into();
            args.push(saved.report_sha256.unwrap());
            assert_eq!(mail_headers(&args).code, 6);
            let html = fs::read_to_string(&page).unwrap();
            let sum = hash(&d[D + 28..D + 62]);
            assert!(html.contains(&sum) && !html.contains("HIDDEN"));
            let binary = hash(b"BIN-HIDDEN");
            assert!(html.contains(&binary));
            for digest in [sum, binary] {
                let fake = html.replace(&digest, &hash(b"fake"));
                fs::write(&page, &fake).unwrap();
                let mut forged = args.clone();
                forged[4] = hash(fake.as_bytes());
                assert_eq!(mail_headers(&forged).code, 4);
            }
            fs::write(&page, html).unwrap();
            d[A + 52] ^= 1;
            seal(&mut d, A, 74, 16);
            fs::write(&file, &d).unwrap();
            assert_eq!(mail_headers(&args).code, 4);
            d[A + 52] ^= 1;
            seal(&mut d, A, 74, 16);
            d[D + 28] ^= 1;
            seal(&mut d, D, 74, 8);
            fs::write(&file, &d).unwrap();
            assert_eq!(mail_headers(&args).code, 4);
            d[4] ^= 1;
            fs::write(&file, &d).unwrap();
            assert!(super::super::inspect(&file).unwrap().pff.is_none());
        }
    }
}
