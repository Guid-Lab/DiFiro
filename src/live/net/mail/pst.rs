//! MS-PST. The messages of an Outlook data file, read piece by piece from the disk.
//! Unicode files with pages of 512 bytes, and of 4096 bytes since Outlook 2013.
use crate::live::inflate::zlib;
use crate::live::reading::io;
use crate::mail::live::{PERMUTE, crc};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::rc::Rc;

pub trait Input: Read + Seek {}
impl<T: Read + Seek> Input for T {}

type Check<T> = Result<T, String>;

const DAMAGED: &str = "damaged";
const NODES: u8 = 0x81;
const BLOCKS: u8 = 0x80;
const PAGES: usize = 4096;
const FOLDERS: usize = 100_000;
const HEAP_BLOCKS: usize = 64;
const SUBNODES: usize = 4096;
const VALUE: usize = 64 << 10;

fn int(b: &[u8], at: usize, len: usize) -> Check<u64> {
    let part = at.checked_add(len).and_then(|end| b.get(at..end));
    let part = part.ok_or(DAMAGED)?;
    Ok(part.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b)))
}

fn word(b: &[u8], at: usize) -> Check<usize> {
    Ok(int(b, at, 2)? as usize)
}

struct Page {
    level: u8,
    step: usize,
    count: usize,
    data: Vec<u8>,
}

impl Page {
    fn entries(&self) -> impl DoubleEndedIterator<Item = &[u8]> {
        self.data.chunks_exact(self.step).take(self.count).rev()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Node {
    pub id: u32,
    data: u64,
    sub: u64,
    parent: u32,
}

/// Message nodes in index traversal order, before dates are read.
#[derive(Default)]
pub struct Nodes {
    pub messages: Vec<Node>,
    pub total: usize,
    folders: HashMap<u32, Node>,
    pub damaged: usize,
}

pub struct Store {
    input: Box<dyn Input>,
    large: bool,
    coded: bool,
    nodes: u64,
    blocks: u64,
    pages: HashMap<u64, Rc<Page>>,
    names: HashMap<u32, Option<Vec<u8>>>,
    /// Windows refused a part of the file that Outlook uses.
    pub locked: bool,
    /// A checksum of the message that was read last does not match.
    pub suspect: bool,
}

/// One property list: the kind and the value or the place of each property.
struct Properties {
    heap: Vec<Vec<u8>>,
    large: bool,
    all: BTreeMap<u16, (u16, u32)>,
    subnodes: Vec<Node>,
}

pub enum Text {
    Wide(Vec<u8>),
    Ascii(Vec<u8>),
    Unknown,
}

pub struct File {
    pub name: Option<Text>,
    pub size: Option<u64>,
    /// A message as an attachment.
    pub message: bool,
}

pub struct Message {
    pub subject: Option<Text>,
    pub sender: Option<Text>,
    pub address: Option<Text>,
    pub submitted: Option<u64>,
    pub delivered: Option<u64>,
    pub size: Option<u64>,
    pub flags: Option<u64>,
    /// `None` for one that could not be read.
    pub files: Vec<Option<File>>,
}

fn item(heap: &[Vec<u8>], large: bool, id: u32) -> Check<&[u8]> {
    let shift = if large { 19 } else { 16 };
    if id & 31 != 0 {
        return Err(DAMAGED.into());
    }
    let block = heap.get((id >> shift) as usize).ok_or(DAMAGED)?;
    let index = ((id & ((1 << shift) - 1)) >> 5) as usize;
    let map = word(block, 0)?;
    if index == 0 || index > word(block, map)? {
        return Err(DAMAGED.into());
    }
    let at = map + 2 + 2 * index;
    let range = word(block, at)?..word(block, at + 2)?;
    Ok(block.get(range).ok_or(DAMAGED)?)
}

impl Store {
    pub fn open(input: Box<dyn Input>) -> Result<Self, (String, bool)> {
        let mut s = Self {
            input,
            large: false,
            coded: false,
            nodes: 0,
            blocks: 0,
            pages: HashMap::new(),
            names: HashMap::new(),
            locked: false,
            suspect: false,
        };
        match s.header() {
            Ok(()) => Ok(s),
            Err(e) => Err((e, s.locked)),
        }
    }

    fn header(&mut self) -> Check<()> {
        let head = self.read(0, 564)?;
        if !head.starts_with(b"!BDN") {
            return Err("not an Outlook data file".into());
        }
        self.large = match word(&head, 10)? {
            14 | 15 => return Err("the format of Outlook 2002 and older is not supported".into()),
            23 => false,
            36 | 37 => true,
            _ => return Err("an unknown version of the format".into()),
        };
        self.coded = match head[513] {
            0 => false,
            1 => true,
            _ => return Err("the encoding of this file is not supported".into()),
        };
        self.nodes = int(&head, 224, 8)?;
        self.blocks = int(&head, 240, 8)?;
        Ok(())
    }

    fn read(&mut self, at: u64, len: usize) -> Check<Vec<u8>> {
        let mut data = vec![0; len];
        let got = self
            .input
            .seek(SeekFrom::Start(at))
            .and_then(|_| self.input.read_exact(&mut data));
        got.map_err(|e| {
            self.locked |= matches!(e.raw_os_error(), Some(32 | 33));
            io(&e)
        })?;
        Ok(data)
    }

    fn page(&mut self, at: u64, kind: u8) -> Check<Rc<Page>> {
        if let Some(p) = self.pages.get(&at) {
            return Ok(p.clone());
        }
        let (size, area, tail) = if self.large {
            (4096, 4056, 24)
        } else {
            (512, 488, 16)
        };
        let data = self.read(at, size)?;
        let (count, step, level) = if self.large {
            (word(&data, area)?, data[area + 4], data[area + 5])
        } else {
            (data[area].into(), data[area + 2], data[area + 3])
        };
        let step = usize::from(step);
        let least = if level == 0 && kind == NODES { 32 } else { 24 };
        let of_kind = data[size - tail..].starts_with(&[kind, kind]);
        if !of_kind || step < least || step * count > area || level > 8 {
            return Err(DAMAGED.into());
        }
        if self.pages.len() >= PAGES {
            self.pages.clear();
        }
        let page = Rc::new(Page {
            level,
            step,
            count,
            data,
        });
        self.pages.insert(at, page.clone());
        Ok(page)
    }

    /// Count all reachable message nodes, keeping only the first `limit`.
    pub fn nodes(&mut self, limit: usize) -> Check<Nodes> {
        let mut out = Nodes::default();
        let root = self.page(self.nodes, NODES)?;
        // The level falls on the way down, so a loop in the file ends.
        let mut waiting = vec![(self.nodes, root.level)];
        while let Some((at, level)) = waiting.pop() {
            let page = match self.page(at, NODES) {
                Ok(p) if p.level == level => p,
                _ => {
                    out.damaged += 1;
                    continue;
                }
            };
            if level > 0 {
                let below = page.entries().rev().map(|e| int(e, 16, 8));
                for at in below {
                    waiting.push((at?, level - 1));
                }
                continue;
            }
            for e in page.entries() {
                let node = Node {
                    id: int(e, 0, 4)? as u32,
                    data: int(e, 8, 8)?,
                    sub: int(e, 16, 8)?,
                    parent: int(e, 24, 4)? as u32,
                };
                match node.id & 31 {
                    4 => {
                        out.total += 1;
                        if out.messages.len() < limit {
                            out.messages.push(node);
                        }
                    }
                    2 if out.folders.len() < FOLDERS => {
                        out.folders.insert(node.id, node);
                    }
                    _ => {}
                }
            }
        }
        Ok(out)
    }

    fn block(&mut self, id: u64) -> Check<Vec<u8>> {
        let id = id & !1;
        let (mut at, mut above) = (self.blocks, u8::MAX);
        let (at, size) = loop {
            let page = self.page(at, BLOCKS)?;
            if page.level >= above {
                return Err(DAMAGED.into());
            }
            above = page.level;
            let key = |e: &[u8]| int(e, 0, 8).map(|k| k & !1);
            let found = page.entries().find(|e| key(e).is_ok_and(|k| k <= id));
            let e = found.ok_or("a part is missing")?;
            if page.level == 0 {
                if key(e)? != id {
                    return Err("a part is missing".into());
                }
                break (int(e, 8, 8)?, word(e, 16)?);
            }
            at = int(e, 16, 8)?;
        };
        let (tail, step) = if self.large { (24, 512) } else { (16, 64) };
        let whole = (size + tail).next_multiple_of(step);
        let mut data = self.read(at, whole)?;
        let end = whole - tail;
        if word(&data, end)? != size || int(&data, end + 8, 8)? & !1 != id {
            return Err("damaged, or changed during the reading".into());
        }
        let full = if self.large {
            word(&data, end + 18)?
        } else {
            size
        };
        let sum = int(&data, end + 4, 4)?;
        data.truncate(size);
        self.suspect |= sum != 0 && sum != u64::from(crc(&data));
        if full != 0 && full != size {
            data = zlib(&data, full).ok_or("a damaged compressed part")?;
        }
        if self.coded && id & 2 == 0 {
            for b in &mut data {
                *b = PERMUTE[usize::from(*b)];
            }
        }
        Ok(data)
    }

    /// The blocks of a node: one, or those that a list names.
    fn data(&mut self, id: u64, most: usize) -> Check<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut waiting = vec![(id, 3)];
        while let Some((id, above)) = waiting.pop() {
            if id & !1 == 0 {
                continue;
            }
            let block = self.block(id)?;
            if id & 2 == 0 {
                out.push(block);
                if out.len() > most {
                    return Err("larger than expected".into());
                }
                continue;
            }
            let level = block.get(1).copied().unwrap_or(0);
            let count = word(&block, 2)?;
            if block[0] != 1 || level == 0 || level >= above || count > most {
                return Err(DAMAGED.into());
            }
            for i in (0..count).rev() {
                waiting.push((int(&block, 8 + 8 * i, 8)?, level));
            }
        }
        Ok(out)
    }

    fn subnodes(&mut self, id: u64) -> Check<Vec<Node>> {
        let mut out = Vec::new();
        let mut waiting = vec![(id, 2)];
        while let Some((id, above)) = waiting.pop() {
            if id & !1 == 0 {
                continue;
            }
            let block = self.block(id)?;
            let level = block.get(1).copied().unwrap_or(u8::MAX);
            let count = word(&block, 2)?;
            if block[0] != 2 || level >= above || out.len() + count > SUBNODES {
                return Err(DAMAGED.into());
            }
            for i in 0..count {
                if level == 1 {
                    waiting.push((int(&block, 16 + 16 * i, 8)?, 1));
                    continue;
                }
                let at = 8 + 24 * i;
                out.push(Node {
                    id: int(&block, at, 4)? as u32,
                    data: int(&block, at + 8, 8)?,
                    sub: int(&block, at + 16, 8)?,
                    parent: 0,
                });
            }
        }
        out.sort_by_key(|n| n.id);
        Ok(out)
    }

    fn properties(&mut self, node: Node) -> Check<Properties> {
        let heap = self.data(node.data, HEAP_BLOCKS)?;
        let first = heap.first().ok_or("empty")?;
        if first.get(2..4) != Some(&[0xec, 0xbc]) {
            return Err(DAMAGED.into());
        }
        let root = item(&heap, self.large, int(first, 4, 4)? as u32)?;
        if root.get(..3) != Some(&[0xb5, 2, 6]) || root.len() < 8 || root[3] > 4 {
            return Err(DAMAGED.into());
        }
        let mut items = vec![int(root, 4, 4)? as u32];
        for _ in 0..root[3] {
            let mut below = Vec::new();
            for &id in &items {
                for e in item(&heap, self.large, id)?.as_chunks::<6>().0 {
                    below.push(int(e, 2, 4)? as u32);
                }
            }
            if below.len() > SUBNODES {
                return Err(DAMAGED.into());
            }
            items = below;
        }
        let mut all = BTreeMap::new();
        for id in items.into_iter().filter(|&id| id != 0) {
            for e in item(&heap, self.large, id)?.as_chunks::<8>().0 {
                let kind = word(e, 2)? as u16;
                all.insert(word(e, 0)? as u16, (kind, int(e, 4, 4)? as u32));
            }
        }
        Ok(Properties {
            large: self.large,
            all,
            subnodes: self.subnodes(node.sub)?,
            heap,
        })
    }

    fn bytes(&mut self, p: &Properties, id: u16, kind: u16) -> Check<Option<Vec<u8>>> {
        let at = match p.all.get(&id) {
            Some(&(k, at)) if k == kind => at,
            _ => return Ok(None),
        };
        if at == 0 {
            return Ok(Some(Vec::new()));
        }
        if at & 31 == 0 {
            return item(&p.heap, p.large, at).map(|v| Some(v.to_vec()));
        }
        let node = p.subnodes.iter().find(|n| n.id == at).ok_or(DAMAGED)?;
        let mut all = self.data(node.data, VALUE >> 12)?.concat();
        all.truncate(VALUE);
        Ok(Some(all))
    }

    /// The first of the properties that exists.
    fn text(&mut self, p: &Properties, ids: &[u16]) -> Option<Text> {
        let id = *ids.iter().find(|id| p.all.contains_key(id))?;
        if let Ok(Some(b)) = self.bytes(p, id, 0x1f) {
            return Some(Text::Wide(b));
        }
        match self.bytes(p, id, 0x1e) {
            Ok(Some(b)) if b.is_ascii() => Some(Text::Ascii(b)),
            _ => Some(Text::Unknown),
        }
    }

    fn time(&mut self, p: &Properties, id: u16) -> Option<u64> {
        let b = self.bytes(p, id, 0x40).ok()??;
        int(&b, 0, 8).ok().filter(|&t| t != 0)
    }

    pub fn message(&mut self, node: Node) -> Check<Message> {
        self.suspect = false;
        let p = self.properties(node)?;
        let number = |p: &Properties, id| match p.all.get(&id) {
            Some(&(3, v)) => Some(u64::from(v)),
            _ => None,
        };
        let mut subject = self.text(&p, &[0x0037]);
        if let Some(Text::Wide(b)) = &mut subject
            && b.starts_with(&[1, 0])
        {
            // U+0001 and the length of a prefix such as "RE: ".
            b.drain(..b.len().min(4));
        }
        let mut files = Vec::new();
        for n in p.subnodes.iter().filter(|n| n.id & 31 == 5) {
            files.push(self.properties(*n).ok().map(|a| File {
                name: self.text(&a, &[0x3707, 0x3704, 0x3001]),
                size: number(&a, 0x0e20),
                message: number(&a, 0x3705) == Some(5),
            }));
        }
        Ok(Message {
            subject,
            sender: self.text(&p, &[0x0c1a]),
            address: self.text(&p, &[0x5d01, 0x0c1f]),
            submitted: self.time(&p, 0x0039),
            delivered: self.time(&p, 0x0e06),
            size: number(&p, 0x0e08),
            flags: number(&p, 0x0e07),
            files,
        })
    }

    /// The names of the folders above a message, the nearest last.
    pub fn folder(&mut self, all: &Nodes, message: Node) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut at = message.parent;
        while let Some(&node) = all.folders.get(&at).filter(|_| out.len() < 32) {
            let known = self.names.get(&at).cloned();
            let name = known.unwrap_or_else(|| {
                let name = self
                    .properties(node)
                    .and_then(|p| self.bytes(&p, 0x3001, 0x1f));
                let name = name.ok().flatten();
                self.names.insert(at, name.clone());
                name
            });
            out.extend(name.filter(|n| !n.is_empty()));
            if node.parent == at {
                break;
            }
            at = node.parent;
        }
        out.reverse();
        out
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Cursor;

    type Prop<'a> = (u16, u16, &'a [u8]);

    pub fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn heap(large: bool, props: &[Prop]) -> Vec<u8> {
        let shift = if large { 19 } else { 16 };
        assert!(shift > 0);
        let mut items = vec![vec![0xb5, 2, 6, 0, 0x40, 0, 0, 0], Vec::new()];
        for &(id, kind, value) in props {
            let mut e = [id.to_le_bytes(), kind.to_le_bytes()].concat();
            if value.len() == 4 {
                e.extend_from_slice(value);
            } else {
                items.push(value.to_vec());
                e.extend(((items.len() as u32) << 5).to_le_bytes());
            }
            items[1].extend(e);
        }
        let mut out = vec![0, 0, 0xec, 0xbc, 0x20, 0, 0, 0, 0, 0, 0, 0];
        let mut ends = vec![out.len() as u16];
        for i in &items {
            out.extend(i);
            ends.push(out.len() as u16);
        }
        let map = out.len() as u16;
        out[..2].copy_from_slice(&map.to_le_bytes());
        out.extend((items.len() as u16).to_le_bytes());
        out.extend([0, 0]);
        out.extend(ends.iter().flat_map(|e| e.to_le_bytes()));
        out
    }

    /// A store with a folder, a message with an attachment and a damaged message.
    pub fn sample(large: bool) -> Vec<u8> {
        two_messages(large, false)
    }

    pub fn two_messages(large: bool, intact: bool) -> Vec<u8> {
        let sent = 133_500_000_000_000_000u64.to_le_bytes();
        let subject = [vec![1, 0, 5, 0], wide("RE: Offer")].concat();
        let message = heap(
            large,
            &[
                (0x0037, 0x1f, &subject),
                (0x0039, 0x40, &sent),
                (0x0c1a, 0x1f, &wide("Jan")),
                (0x0e07, 3, &[1, 0, 0, 0]),
                (0x0e08, 3, &[0, 8, 0, 0]),
                (0x5d01, 0x1f, &wide("jan@example.com")),
            ],
        );
        let file = heap(
            large,
            &[
                (0x0e20, 3, &[9, 0, 0, 0]),
                (0x3705, 3, &[1, 0, 0, 0]),
                (0x3707, 0x1f, &wide("offer.pdf")),
            ],
        );
        let mut subnodes = vec![2, 0, 1, 0, 0, 0, 0, 0];
        subnodes.extend([0x25u64, 8, 0].iter().flat_map(|v| v.to_le_bytes()));
        let folder = heap(large, &[(0x3001, 0x1f, &wide("Inbox"))]);
        let mut blocks = vec![(4u64, folder), (8, file), (12, message)];
        if intact {
            let earlier = 132_000_000_000_000_000u64.to_le_bytes();
            blocks.push((16, heap(large, &[(0x0039, 0x40, &earlier)])));
        }
        blocks.push((18, subnodes));

        let mut out = vec![0; 1024];
        let (tail, step) = if large { (24, 512) } else { (16, 64) };
        let mut places = Vec::new();
        for (id, data) in blocks {
            let mut data = data;
            if id & 2 == 0 {
                for b in &mut data {
                    *b = PERMUTE.iter().position(|v| v == b).unwrap() as u8;
                }
            }
            let (at, size) = (out.len() as u64, data.len());
            data.resize((size + tail).next_multiple_of(step), 0);
            let end = data.len() - tail;
            data[end..end + 2].copy_from_slice(&(size as u16).to_le_bytes());
            data[end + 8..end + 16].copy_from_slice(&id.to_le_bytes());
            let sum = crc(&data[..size]).to_le_bytes();
            data[end + 4..end + 8].copy_from_slice(&sum);
            if large {
                data[end + 18..end + 20].copy_from_slice(&(size as u16).to_le_bytes());
            }
            out.extend(data);
            places.push([id, at, size as u64]);
        }
        let nodes: [[u64; 4]; 3] = [
            [0x8022, 4, 0, 0x8022],
            [0x20_0004, 12, 18, 0x8022],
            [0x20_0024, 16, 0, 0x8022],
        ];
        let page = |kind: u8, step: u8, rows: Vec<u8>| {
            let (size, area, tail) = if large {
                (4096, 4056, 24)
            } else {
                (512, 488, 16)
            };
            let count = (rows.len() / usize::from(step)) as u8;
            let mut p = rows;
            p.resize(size, 0);
            p[area] = count;
            p[if large { area + 4 } else { area + 2 }] = step;
            p[size - tail..size - tail + 2].fill(kind);
            p
        };
        let bytes = |v: &[u64]| v.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>();
        let at_nodes = out.len() as u64;
        out.extend(page(
            NODES,
            32,
            nodes.iter().flat_map(|n| bytes(n)).collect(),
        ));
        let at_blocks = out.len() as u64;
        let rows = places.iter().flat_map(|p| bytes(p)).collect();
        out.extend(page(BLOCKS, 24, rows));
        out[..4].copy_from_slice(b"!BDN");
        out[10] = if large { 36 } else { 23 };
        out[513] = 1;
        out[224..232].copy_from_slice(&at_nodes.to_le_bytes());
        out[240..248].copy_from_slice(&at_blocks.to_le_bytes());
        out
    }

    #[test]
    fn both_page_sizes_give_messages_folders_and_attachments() {
        for large in [false, true] {
            let mut s = Store::open(Box::new(Cursor::new(sample(large))))
                .map_err(|e| e.0)
                .unwrap();
            let all = s.nodes(crate::live::reading::MAX_ROWS).unwrap();
            assert_eq!((all.total, all.damaged), (2, 0));
            assert_eq!(
                s.message(all.messages[0]).err().unwrap(),
                "a part is missing"
            );
            let node = all.messages[1];
            let m = s.message(node).unwrap();
            assert!(matches!(&m.subject, Some(Text::Wide(b)) if *b == wide("RE: Offer")));
            assert!(matches!(&m.address, Some(Text::Wide(b)) if *b == wide("jan@example.com")));
            assert!(!s.suspect);
            assert_eq!(m.submitted, Some(133_500_000_000_000_000));
            assert_eq!((m.delivered, m.size, m.flags), (None, Some(2048), Some(1)));
            let file = m.files[0].as_ref().unwrap();
            assert!(matches!(&file.name, Some(Text::Wide(b)) if *b == wide("offer.pdf")));
            assert_eq!((file.size, file.message), (Some(9), false));
            assert_eq!(s.folder(&all, node), [wide("Inbox")]);
        }
    }

    #[test]
    fn damaged_stores_end_with_a_reason() {
        let open = |d: Vec<u8>| Store::open(Box::new(Cursor::new(d))).map_err(|e| e.0);
        assert_eq!(
            open(vec![0; 600]).err().unwrap(),
            "not an Outlook data file"
        );
        assert!(open(b"!BDN".to_vec()).is_err());
        let good = sample(false);
        let mut old = good.clone();
        old[10] = 15;
        assert!(open(old).err().unwrap().contains("Outlook 2002"));
        // No change of a single byte may stop the program.
        for at in 1024..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 0xff;
            let mut s = open(bad).unwrap();
            if let Ok(all) = s.nodes(crate::live::reading::MAX_ROWS) {
                for &n in &all.messages {
                    if let Ok(m) = s.message(n) {
                        let same =
                            matches!(&m.subject, Some(Text::Wide(b)) if *b == wide("RE: Offer"));
                        assert!(same || s.suspect, "{at}");
                    }
                    s.folder(&all, n);
                }
            }
        }
    }
}
