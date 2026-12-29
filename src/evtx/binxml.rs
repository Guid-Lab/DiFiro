//! EV-06: binary XML of event records, read from the libevtx format
//! description ("Binary XML", rev 64b1bf8). A record holds a fragment with
//! a template instance: a template definition (written in full on first use
//! in a chunk, later referenced by its chunk offset) and the values put into
//! its substitutions. Names are stored once per chunk and referenced by
//! chunk offset. Every offset and size is checked against the chunk. A
//! record whose template cannot be read keeps its number, offset and raw
//! values; nothing is guessed.
use super::{CHUNK_HEADER, hex, u16_at, u32_at, u64_at};
use serde::Serialize;

/// Template instances and binary XML values nested in one another.
pub const MAX_NESTING: usize = 16;
/// Tokens read for one record, nested parts included.
pub const MAX_STEPS: usize = 200_000;
/// Text produced for one record.
pub const MAX_OUTPUT: usize = 4 << 20;
/// Open elements at one time.
pub const MAX_ELEMENT_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
    Pi { target: String, data: String },
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Element {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    /// First child element with this name.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find_map(|n| match n {
            Node::Element(e) if e.name == name => Some(e),
            _ => None,
        })
    }
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    /// Text of the direct text children.
    pub fn text(&self) -> String {
        self.children
            .iter()
            .filter_map(|n| match n {
                Node::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }
}

/// The template instance at the root of a record.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Template {
    pub id: u32,
    /// Chunk offset of the template definition.
    pub definition_offset: u32,
    /// True when the definition is written in this record.
    pub inline: bool,
    /// GUID of the definition, when it could be read.
    pub guid: Option<String>,
    pub value_count: usize,
}

/// One substitution value as stored, with its text.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Value {
    pub index: usize,
    pub value_type: String,
    pub type_name: &'static str,
    pub size: usize,
    pub text: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct DecodeError {
    pub code: &'static str,
    /// Offset in the chunk where reading stopped.
    #[serde(rename = "chunk_offset")]
    pub offset: usize,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct Decoded {
    pub nodes: Option<Vec<Node>>,
    pub template: Option<Template>,
    /// Values of the root template instance.
    pub values: Vec<Value>,
    pub error: Option<DecodeError>,
    /// Codes of problems that did not stop reading.
    pub notes: Vec<&'static str>,
}

type R<T> = std::result::Result<T, DecodeError>;

/// A substitution value: type and its bytes in the chunk.
#[derive(Debug, Clone, Copy)]
struct Raw {
    ty: u8,
    start: usize,
    size: usize,
}

struct Head {
    id: u32,
    def: usize,
    inline: bool,
    /// Start and end of the definition data (fragment header onwards) and
    /// the GUID, when the definition header is inside the chunk.
    data: Option<(usize, usize, String)>,
    values: Vec<Raw>,
}

struct Attr {
    name: String,
    value: String,
    content: bool,
    optional_null: bool,
}

struct P<'a> {
    c: &'a [u8],
    steps: usize,
    out: usize,
    notes: Vec<&'static str>,
    root: Option<(Template, Vec<Raw>)>,
}

fn err<T>(code: &'static str, offset: usize, text: String) -> R<T> {
    Err(DecodeError { code, offset, text })
}

/// Decodes the event data of one record: chunk bytes `c`, data from
/// `start` up to `end` (both chunk offsets).
pub fn decode(c: &[u8], start: usize, end: usize) -> Decoded {
    let mut p = P {
        c,
        steps: 0,
        out: 0,
        notes: Vec::new(),
        root: None,
    };
    let end = end.min(c.len());
    let mut pos = start;
    let result = p.fragment(&mut pos, end, false, None, 0);
    let mut d = Decoded::default();
    if let Some((t, raws)) = p.root.take() {
        d.values = raws
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let b = &c[r.start..r.start + r.size];
                Value {
                    index: i,
                    value_type: format!("0x{:02x}", r.ty),
                    type_name: type_name(r.ty),
                    size: r.size,
                    text: if r.ty == 0x21 {
                        hex(b)
                    } else {
                        p.render(r.ty, b)
                    },
                }
            })
            .collect();
        d.template = Some(t);
    }
    match result {
        Ok(nodes) if nodes.iter().any(|n| matches!(n, Node::Element(_))) => d.nodes = Some(nodes),
        Ok(_) => {
            d.error = Some(DecodeError {
                code: "binxml_no_element",
                offset: start,
                text: "event data contains no element".into(),
            })
        }
        Err(e) => d.error = Some(e),
    }
    p.notes.sort_unstable();
    p.notes.dedup();
    d.notes = p.notes;
    d
}

impl P<'_> {
    fn need(&self, pos: usize, n: usize, end: usize, what: &str) -> R<()> {
        match pos.checked_add(n) {
            Some(e) if e <= end => Ok(()),
            _ => err(
                "binxml_truncated",
                pos,
                format!("{what}: {n} B needed, but the data ends at {end}"),
            ),
        }
    }
    fn u8(&self, pos: &mut usize, end: usize, what: &str) -> R<u8> {
        self.need(*pos, 1, end, what)?;
        *pos += 1;
        Ok(self.c[*pos - 1])
    }
    fn u16(&self, pos: &mut usize, end: usize, what: &str) -> R<u16> {
        self.need(*pos, 2, end, what)?;
        *pos += 2;
        Ok(u16_at(self.c, *pos - 2))
    }
    fn u32(&self, pos: &mut usize, end: usize, what: &str) -> R<u32> {
        self.need(*pos, 4, end, what)?;
        *pos += 4;
        Ok(u32_at(self.c, *pos - 4))
    }
    fn step(&mut self, pos: usize) -> R<()> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return err(
                "binxml_limit",
                pos,
                format!("more than {MAX_STEPS} syntax elements in one record"),
            );
        }
        Ok(())
    }
    fn grow(&mut self, pos: usize, n: usize) -> R<()> {
        self.out += n;
        if self.out > MAX_OUTPUT {
            return err(
                "binxml_limit",
                pos,
                format!("record text exceeds {MAX_OUTPUT} B"),
            );
        }
        Ok(())
    }
    /// UTF-16LE text of `units` code units.
    fn utf16(&mut self, pos: &mut usize, end: usize, units: usize, what: &str) -> R<String> {
        self.need(*pos, units * 2, end, what)?;
        let s = utf16_text(&self.c[*pos..*pos + units * 2], &mut self.notes);
        *pos += units * 2;
        self.grow(*pos, s.len())?;
        Ok(s)
    }
    /// A name given by chunk offset: written here when the offset points
    /// right after itself, otherwise earlier in the chunk.
    fn name(&mut self, pos: &mut usize, end: usize) -> R<String> {
        let at = *pos;
        let off = self.u32(pos, end, "name offset")? as usize;
        if off == *pos {
            let s = self.name_at(off, end)?;
            *pos = off + 8 + (s.encode_utf16().count() + 1) * 2;
            Ok(s)
        } else if off < CHUNK_HEADER || off >= self.c.len() {
            err(
                "binxml_name_offset",
                at,
                format!("name at offset {off} outside the chunk record data"),
            )
        } else {
            self.name_at(off, self.c.len())
        }
    }
    fn name_at(&mut self, off: usize, end: usize) -> R<String> {
        self.need(off, 8, end, "name header")?;
        let units = u16_at(self.c, off + 6) as usize;
        let mut p = off + 8;
        let s = self.utf16(&mut p, end, units, "name")?;
        self.need(p, 2, end, "end of name")?;
        if u16_at(self.c, p) != 0 {
            self.notes.push("binxml_name_terminator");
        }
        if s.is_empty() {
            return err("binxml_name_empty", off, "empty name".into());
        }
        Ok(s)
    }

    /// Reads tokens up to the end of file token or `end`. `dep` marks a
    /// template definition, where element starts carry a dependency
    /// identifier; `values` are the substitution values of the template.
    fn fragment(
        &mut self,
        pos: &mut usize,
        end: usize,
        dep: bool,
        values: Option<&[Raw]>,
        nest: usize,
    ) -> R<Vec<Node>> {
        let mut root: Vec<Node> = Vec::new();
        let mut stack: Vec<Element> = Vec::new();
        // Per open element: it held an optional substitution without a value.
        let mut absent: Vec<bool> = Vec::new();
        // Per open element: further items of an array value that is its
        // content. Windows repeats the element once per item.
        let mut repeat: Vec<Vec<String>> = Vec::new();
        let mut attr: Option<Attr> = None;
        let mut in_start = false;
        let mut pi: Option<String> = None;
        while *pos < end {
            self.step(*pos)?;
            let at = *pos;
            let t = self.u8(pos, end, "tag")?;
            match t {
                0x00 => break,
                0x0f => {
                    let major = self.u8(pos, end, "fragment header")?;
                    let minor = self.u8(pos, end, "fragment header")?;
                    self.u8(pos, end, "fragment header")?;
                    if (major, minor) != (1, 1) {
                        self.notes.push("binxml_fragment_version");
                    }
                }
                0x01 | 0x41 => {
                    finish(&mut attr, &mut stack);
                    if dep {
                        self.u16(pos, end, "dependency identifier")?;
                    }
                    self.u32(pos, end, "element size")?;
                    let name = self.name(pos, end)?;
                    if t == 0x41 {
                        self.u32(pos, end, "attribute list size")?;
                    }
                    if stack.len() >= MAX_ELEMENT_DEPTH {
                        return err(
                            "binxml_limit",
                            at,
                            format!("more than {MAX_ELEMENT_DEPTH} nested elements"),
                        );
                    }
                    self.grow(at, name.len())?;
                    stack.push(Element {
                        name,
                        ..Element::default()
                    });
                    absent.push(false);
                    repeat.push(Vec::new());
                    in_start = true;
                }
                0x02 => {
                    if !in_start {
                        return err(
                            "binxml_token",
                            at,
                            "close of an opening tag outside it".into(),
                        );
                    }
                    finish(&mut attr, &mut stack);
                    in_start = false;
                }
                0x03 | 0x04 => {
                    if (t == 0x03) != in_start {
                        return err(
                            "binxml_token",
                            at,
                            format!("token 0x{t:02x} in a wrong place in the element"),
                        );
                    }
                    finish(&mut attr, &mut stack);
                    in_start = false;
                    let Some(e) = stack.pop() else {
                        return err("binxml_token", at, "close without an element".into());
                    };
                    // Windows leaves out an element whose only content is an
                    // optional substitution without a value (e.g. an empty
                    // <Binary> of classic events).
                    let gone = absent.pop().unwrap_or(false)
                        && e.attributes.is_empty()
                        && e.children.is_empty();
                    let more = repeat.pop().unwrap_or_default();
                    if gone {
                        continue;
                    }
                    if more.is_empty() {
                        attach(&mut stack, &mut root, Node::Element(e));
                    } else if let [Node::Text(_)] = e.children.as_slice() {
                        let attrs: usize =
                            e.attributes.iter().map(|(n, v)| n.len() + v.len()).sum();
                        self.grow(at, more.len() * (e.name.len() + attrs))?;
                        let copies: Vec<Element> = more
                            .into_iter()
                            .map(|item| Element {
                                name: e.name.clone(),
                                attributes: e.attributes.clone(),
                                children: vec![Node::Text(item)],
                            })
                            .collect();
                        attach(&mut stack, &mut root, Node::Element(e));
                        for c in copies {
                            attach(&mut stack, &mut root, Node::Element(c));
                        }
                    } else {
                        // Other content next to the array: one element, the
                        // items joined with commas as in an attribute.
                        let mut e = e;
                        let tail: String = more.iter().map(|i| format!(",{i}")).collect();
                        let last = e.children.iter_mut().rev().find_map(|n| match n {
                            Node::Text(t) => Some(t),
                            _ => None,
                        });
                        match last {
                            Some(t) => t.push_str(&tail),
                            None => e.children.push(Node::Text(tail)),
                        }
                        attach(&mut stack, &mut root, Node::Element(e));
                    }
                }
                0x06 | 0x46 => {
                    if !in_start {
                        return err("binxml_token", at, "attribute outside a tag".into());
                    }
                    finish(&mut attr, &mut stack);
                    let name = self.name(pos, end)?;
                    self.grow(at, name.len())?;
                    attr = Some(Attr {
                        name,
                        value: String::new(),
                        content: false,
                        optional_null: false,
                    });
                }
                0x05 | 0x45 => {
                    let ty = self.u8(pos, end, "value type")?;
                    if ty != 0x01 {
                        return err(
                            "binxml_token",
                            at,
                            format!("text value of type 0x{ty:02x} instead of 0x01"),
                        );
                    }
                    let n = self.u16(pos, end, "value length")? as usize;
                    let s = self.utf16(pos, end, n, "value")?;
                    text(&mut attr, &mut stack, &mut root, s);
                }
                0x07 | 0x47 => {
                    let n = self.u16(pos, end, "CDATA length")? as usize;
                    let s = self.utf16(pos, end, n, "CDATA")?;
                    text(&mut attr, &mut stack, &mut root, s);
                }
                0x08 | 0x48 => {
                    let v = self.u16(pos, end, "character reference")?;
                    let s = char::from_u32(v as u32).map_or_else(
                        || {
                            self.notes.push("binxml_char_ref");
                            format!("&#{v};")
                        },
                        String::from,
                    );
                    text(&mut attr, &mut stack, &mut root, s);
                }
                0x09 | 0x49 => {
                    let name = self.name(pos, end)?;
                    let s = match name.as_str() {
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "amp" => "&".to_string(),
                        "quot" => "\"".to_string(),
                        "apos" => "'".to_string(),
                        _ => {
                            self.notes.push("binxml_entity_unknown");
                            format!("&{name};")
                        }
                    };
                    text(&mut attr, &mut stack, &mut root, s);
                }
                0x0a => pi = Some(self.name(pos, end)?),
                0x0b => {
                    let n = self.u16(pos, end, "instruction length")? as usize;
                    let data = self.utf16(pos, end, n, "instruction")?;
                    let Some(target) = pi.take() else {
                        return err(
                            "binxml_token",
                            at,
                            "instruction data without its target".into(),
                        );
                    };
                    attach(&mut stack, &mut root, Node::Pi { target, data });
                }
                0x0c => {
                    if attr.is_some() {
                        return err("binxml_token", at, "template in an attribute".into());
                    }
                    for n in self.instance(pos, end, nest)? {
                        attach(&mut stack, &mut root, n);
                    }
                }
                0x0d | 0x0e => {
                    let id = self.u16(pos, end, "substitution number")? as usize;
                    self.u8(pos, end, "substitution type")?;
                    let Some(vals) = values else {
                        return err(
                            "binxml_token",
                            at,
                            "substitution outside a template definition".into(),
                        );
                    };
                    let Some(v) = vals.get(id).copied() else {
                        self.notes.push("binxml_substitution_missing");
                        continue;
                    };
                    if v.ty == 0x00 {
                        match (t, attr.as_mut()) {
                            (0x0e, Some(a)) => a.optional_null = true,
                            (0x0e, None) => {
                                if let Some(x) = absent.last_mut() {
                                    *x = true;
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                    if t == 0x0e && v.size == 0 && attr.is_none() {
                        if let Some(x) = absent.last_mut() {
                            *x = true;
                        }
                        continue;
                    }
                    if v.ty == 0x21 {
                        if nest + 1 >= MAX_NESTING {
                            return err(
                                "binxml_limit",
                                at,
                                format!("more than {MAX_NESTING} nesting levels"),
                            );
                        }
                        let mut p = v.start;
                        let nodes =
                            self.fragment(&mut p, v.start + v.size, false, None, nest + 1)?;
                        if attr.is_some() {
                            let s = plain(&nodes);
                            text(&mut attr, &mut stack, &mut root, s);
                        } else {
                            for n in nodes {
                                attach(&mut stack, &mut root, n);
                            }
                        }
                        continue;
                    }
                    let c = self.c;
                    let b = &c[v.start..v.start + v.size];
                    // An array as the only content of an element: the first
                    // item goes in, the rest repeat the element on close.
                    if v.ty & 0x80 != 0
                        && attr.is_none()
                        && stack.last().is_some_and(|e| e.children.is_empty())
                        && let Some(mut items) = self.items(v.ty, b)
                        && items.len() > 1
                    {
                        self.grow(at, items.iter().map(String::len).sum())?;
                        let rest = items.split_off(1);
                        text(&mut attr, &mut stack, &mut root, items.remove(0));
                        if let Some(r) = repeat.last_mut() {
                            r.extend(rest);
                        }
                        continue;
                    }
                    let s = self.render(v.ty, b);
                    self.grow(at, s.len())?;
                    text(&mut attr, &mut stack, &mut root, s);
                }
                _ => {
                    return err("binxml_token", at, format!("unknown token 0x{t:02x}"));
                }
            }
        }
        if !stack.is_empty() {
            return err(
                "binxml_unclosed",
                *pos,
                format!(
                    "data ends while element {} is still open",
                    stack.last().map_or("", |e| e.name.as_str())
                ),
            );
        }
        Ok(root)
    }

    /// A template instance after its token: header, instance values and
    /// the definition, which is then read with the values put in.
    fn instance(&mut self, pos: &mut usize, end: usize, nest: usize) -> R<Vec<Node>> {
        let at = *pos - 1;
        if nest + 1 >= MAX_NESTING {
            return err(
                "binxml_limit",
                at,
                format!("more than {MAX_NESTING} nesting levels"),
            );
        }
        let h = self.head(pos, end)?;
        if nest == 0 && self.root.is_none() {
            self.root = Some((
                Template {
                    id: h.id,
                    definition_offset: h.def as u32,
                    inline: h.inline,
                    guid: h.data.as_ref().map(|d| d.2.clone()),
                    value_count: h.values.len(),
                },
                h.values.clone(),
            ));
        }
        let Some((data, data_end, _)) = h.data else {
            return err(
                "binxml_template_missing",
                at,
                format!(
                    "template {} at offset {}: no definition in this chunk",
                    h.id, h.def
                ),
            );
        };
        if self.c.get(data) != Some(&0x0f) {
            return err(
                "binxml_template_missing",
                at,
                format!(
                    "template {} at offset {}: no definition starts at this position",
                    h.id, h.def
                ),
            );
        }
        let mut p = data;
        self.fragment(&mut p, data_end, true, Some(&h.values), nest + 1)
    }

    fn head(&mut self, pos: &mut usize, end: usize) -> R<Head> {
        self.u8(pos, end, "template")?;
        let id = self.u32(pos, end, "template number")?;
        let def = self.u32(pos, end, "definition offset")? as usize;
        let inline = def == *pos;
        let data = if inline {
            self.need(*pos, 24, end, "template definition header")?;
            let size = u32_at(self.c, *pos + 20) as usize;
            let guid = guid(&self.c[*pos + 4..*pos + 20]);
            let data = *pos + 24;
            self.need(data, size, end, "template definition")?;
            *pos = data + size;
            Some((data, data + size, guid))
        } else if def >= CHUNK_HEADER && def.saturating_add(24) <= self.c.len() {
            let size = u32_at(self.c, def + 20) as usize;
            let data = def + 24;
            data.checked_add(size)
                .filter(|e| *e <= self.c.len() && size >= 4)
                .map(|e| (data, e, guid(&self.c[def + 4..def + 20])))
        } else {
            None
        };
        let count = self.u32(pos, end, "value count")? as usize;
        if count > end.saturating_sub(*pos) / 4 {
            return err(
                "binxml_values_invalid",
                *pos - 4,
                format!("{count} values do not fit in the data"),
            );
        }
        let mut descr = Vec::with_capacity(count);
        for _ in 0..count {
            let size = self.u16(pos, end, "value descriptor")? as usize;
            let ty = self.u8(pos, end, "value descriptor")?;
            self.u8(pos, end, "value descriptor")?;
            descr.push((size, ty));
        }
        let mut values = Vec::with_capacity(count);
        for (size, ty) in descr {
            self.need(*pos, size, end, "template value")?;
            values.push(Raw {
                ty,
                start: *pos,
                size,
            });
            *pos += size;
        }
        Ok(Head {
            id,
            def,
            inline,
            data,
            values,
        })
    }

    /// Text of a value of type `ty`. Arrays are joined with commas. A size
    /// that does not fit the type gives hex and a note.
    fn render(&mut self, ty: u8, b: &[u8]) -> String {
        if ty & 0x80 == 0 {
            return self.single(ty & 0x7f, b);
        }
        match self.items(ty, b) {
            Some(parts) => parts.join(","),
            None => {
                self.notes.push("binxml_value_size");
                hex_upper(b)
            }
        }
    }

    /// Items of an array value; `None` when the size does not fit the type.
    fn items(&mut self, ty: u8, b: &[u8]) -> Option<Vec<String>> {
        let base = ty & 0x7f;
        Some(match base {
            0x01 => {
                let units: Vec<u16> = b
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                let mut parts: Vec<String> = units
                    .split(|u| *u == 0)
                    .map(String::from_utf16_lossy)
                    .collect();
                if parts.last().is_some_and(String::is_empty) {
                    parts.pop();
                }
                parts
            }
            0x02 => {
                let mut parts: Vec<String> = b.split(|x| *x == 0).map(latin1).collect();
                if parts.last().is_some_and(String::is_empty) {
                    parts.pop();
                }
                parts
            }
            _ => match fixed_size(base) {
                Some(n) if b.len().is_multiple_of(n) => {
                    b.chunks(n).map(|x| self.single(base, x)).collect()
                }
                _ => return None,
            },
        })
    }

    fn single(&mut self, base: u8, b: &[u8]) -> String {
        if let Some(n) = fixed_size(base)
            && b.len() != n
        {
            self.notes.push("binxml_value_size");
            return hex_upper(b);
        }
        let le4 = || u32_at(b, 0);
        let le8 = || u64_at(b, 0);
        match base {
            0x00 => String::new(),
            0x01 => {
                let s = utf16_text(b, &mut self.notes);
                s.trim_end_matches('\0').to_string()
            }
            0x02 => latin1(b).trim_end_matches('\0').to_string(),
            0x03 => (b[0] as i8).to_string(),
            0x04 => b[0].to_string(),
            0x05 => (u16_at(b, 0) as i16).to_string(),
            0x06 => u16_at(b, 0).to_string(),
            0x07 => (le4() as i32).to_string(),
            0x08 => le4().to_string(),
            0x09 => (le8() as i64).to_string(),
            0x0a => le8().to_string(),
            0x0b => f32::from_bits(le4()).to_string(),
            0x0c => f64::from_bits(le8()).to_string(),
            0x0d => (le4() != 0).to_string(),
            0x0e => hex_upper(b),
            // Windows 10 and 11 render GUIDs in lower case (EvtRender).
            0x0f => format!("{{{}}}", guid(b)),
            0x10 => match b.len() {
                4 => format!("0x{:x}", le4()),
                8 => format!("0x{:x}", le8()),
                _ => {
                    self.notes.push("binxml_value_size");
                    hex_upper(b)
                }
            },
            0x11 => crate::original::utc(le8()),
            0x12 => {
                let w = |i: usize| u16_at(b, i * 2);
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                    w(0),
                    w(1),
                    w(3),
                    w(4),
                    w(5),
                    w(6),
                    w(7)
                )
            }
            0x13 => sid(b).unwrap_or_else(|| {
                self.notes.push("binxml_value_size");
                hex_upper(b)
            }),
            0x14 => format!("0x{:x}", le4()),
            0x15 => format!("0x{:x}", le8()),
            _ => {
                self.notes.push("binxml_value_type");
                hex_upper(b)
            }
        }
    }
}

fn fixed_size(base: u8) -> Option<usize> {
    Some(match base {
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0b | 0x0d | 0x14 => 4,
        0x09 | 0x0a | 0x0c | 0x11 | 0x15 => 8,
        0x0f | 0x12 => 16,
        _ => return None,
    })
}

pub fn type_name(ty: u8) -> &'static str {
    let array = ty & 0x80 != 0;
    match (ty & 0x7f, array) {
        (0x00, _) => "null",
        (0x01, false) => "string",
        (0x01, true) => "string[]",
        (0x02, false) => "ansi_string",
        (0x02, true) => "ansi_string[]",
        (0x03, false) => "int8",
        (0x04, false) => "uint8",
        (0x05, false) => "int16",
        (0x06, false) => "uint16",
        (0x07, false) => "int32",
        (0x08, false) => "uint32",
        (0x09, false) => "int64",
        (0x0a, false) => "uint64",
        (0x0b, false) => "real32",
        (0x0c, false) => "real64",
        (0x0d, false) => "bool",
        (0x0e, false) => "binary",
        (0x0f, false) => "guid",
        (0x10, false) => "size_t",
        (0x11, false) => "filetime",
        (0x12, false) => "systemtime",
        (0x13, false) => "sid",
        (0x14, false) => "hex32",
        (0x15, false) => "hex64",
        (0x21, false) => "binxml",
        (_, true) => "array",
        _ => "unknown",
    }
}

fn utf16_text(b: &[u8], notes: &mut Vec<&'static str>) -> String {
    let (units, rest) = b.as_chunks::<2>();
    if !rest.is_empty() {
        notes.push("binxml_value_size");
    }
    let units: Vec<u16> = units.iter().map(|c| u16::from_le_bytes(*c)).collect();
    String::from_utf16(&units).unwrap_or_else(|_| {
        notes.push("binxml_utf16");
        String::from_utf16_lossy(&units)
    })
}

/// Code page text read as ISO-8859-1; the code page of the station is not
/// known here.
fn latin1(b: &[u8]) -> String {
    b.iter().map(|x| *x as char).collect()
}

fn hex_upper(b: &[u8]) -> String {
    hex(b).to_uppercase()
}

fn guid(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32_at(b, 0),
        u16_at(b, 4),
        u16_at(b, 6),
        b[8],
        b[9],
        hex(&b[10..16])
    )
}

fn sid(b: &[u8]) -> Option<String> {
    let count = *b.get(1)? as usize;
    if b.len() != 8 + 4 * count || b[0] != 1 {
        return None;
    }
    let authority = b[2..8].iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut s = if authority >> 32 == 0 {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012X}")
    };
    for i in 0..count {
        s.push_str(&format!("-{}", u32_at(b, 8 + 4 * i)));
    }
    Some(s)
}

/// Ends the attribute being read. An attribute made only of optional
/// substitutions without a value is left out.
fn finish(attr: &mut Option<Attr>, stack: &mut [Element]) {
    if let Some(a) = attr.take()
        && (a.content || !a.optional_null)
        && let Some(e) = stack.last_mut()
    {
        e.attributes.push((a.name, a.value));
    }
}

fn text(attr: &mut Option<Attr>, stack: &mut [Element], root: &mut Vec<Node>, s: String) {
    if let Some(a) = attr.as_mut() {
        a.value.push_str(&s);
        a.content = true;
        return;
    }
    let list = match stack.last_mut() {
        Some(e) => &mut e.children,
        None => root,
    };
    if let Some(Node::Text(t)) = list.last_mut() {
        t.push_str(&s);
    } else {
        list.push(Node::Text(s));
    }
}

fn attach(stack: &mut [Element], root: &mut Vec<Node>, n: Node) {
    match (stack.last_mut(), n) {
        (_, Node::Text(s)) => text(&mut None, stack, root, s),
        (Some(e), n) => e.children.push(n),
        (None, n) => root.push(n),
    }
}

/// Text content of nodes, for binary XML put into an attribute.
fn plain(nodes: &[Node]) -> String {
    nodes
        .iter()
        .map(|n| match n {
            Node::Text(t) => t.clone(),
            Node::Element(e) => plain(&e.children),
            Node::Pi { .. } => String::new(),
        })
        .collect()
}

fn escape(s: &str, attribute: bool) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' if attribute => o.push_str("&quot;"),
            _ => o.push(ch),
        }
    }
    o
}

/// XML text of nodes: attributes in double quotes, empty elements as
/// `<a/>`, no added whitespace.
pub fn to_xml(nodes: &[Node]) -> String {
    let mut o = String::new();
    for n in nodes {
        write_node(n, &mut o);
    }
    o
}

fn write_node(n: &Node, o: &mut String) {
    match n {
        Node::Text(t) => o.push_str(&escape(t, false)),
        Node::Pi { target, data } => {
            o.push_str("<?");
            o.push_str(target);
            if !data.is_empty() {
                o.push(' ');
                o.push_str(data);
            }
            o.push_str("?>");
        }
        Node::Element(e) => {
            o.push('<');
            o.push_str(&e.name);
            for (k, v) in &e.attributes {
                o.push(' ');
                o.push_str(k);
                o.push_str("=\"");
                o.push_str(&escape(v, true));
                o.push('"');
            }
            if e.children.is_empty() {
                o.push_str("/>");
                return;
            }
            o.push('>');
            for c in &e.children {
                write_node(c, o);
            }
            o.push_str("</");
            o.push_str(&e.name);
            o.push('>');
        }
    }
}

/// The first element among nodes.
pub fn root_element(nodes: &[Node]) -> Option<&Element> {
    nodes.iter().find_map(|n| match n {
        Node::Element(e) => Some(e),
        _ => None,
    })
}

#[cfg(test)]
pub(crate) mod build {
    //! Binary XML written from the format description for synthetic
    //! records. Positions are chunk offsets, so names and definitions can be
    //! written once and referenced later, as Windows does.
    use std::collections::HashMap;

    pub struct W {
        pub base: usize,
        pub b: Vec<u8>,
        /// Chunk offsets of names already written in this chunk.
        pub names: HashMap<String, u32>,
    }

    /// One piece of a template definition.
    pub enum T<'a> {
        /// Element: name, attributes (name, content), children.
        E(&'a str, Vec<(&'a str, Vec<T<'a>>)>, Vec<T<'a>>),
        Text(&'a str),
        /// Normal substitution of value `id`.
        Sub(u16, u8),
        /// Optional substitution of value `id`.
        Opt(u16, u8),
        CharRef(u16),
        Entity(&'a str),
    }

    impl W {
        pub fn new(base: usize, names: HashMap<String, u32>) -> W {
            W {
                base,
                b: Vec::new(),
                names,
            }
        }
        pub fn pos(&self) -> usize {
            self.base + self.b.len()
        }
        pub fn u8(&mut self, v: u8) {
            self.b.push(v);
        }
        pub fn u16(&mut self, v: u16) {
            self.b.extend(v.to_le_bytes());
        }
        pub fn u32(&mut self, v: u32) {
            self.b.extend(v.to_le_bytes());
        }
        pub fn utf16(&mut self, s: &str) {
            for u in s.encode_utf16() {
                self.u16(u);
            }
        }
        /// Name offset, followed by the name when it is new in the chunk.
        pub fn name(&mut self, s: &str) {
            if let Some(&off) = self.names.get(s) {
                self.u32(off);
                return;
            }
            let off = (self.pos() + 4) as u32;
            self.u32(off);
            self.names.insert(s.to_string(), off);
            self.u32(0);
            self.u16(0x1234);
            self.u16(s.encode_utf16().count() as u16);
            self.utf16(s);
            self.u16(0);
        }
        pub fn fragment_header(&mut self) {
            self.b.extend([0x0f, 1, 1, 0]);
        }
        /// Writes `t` with dependency identifiers when `dep`.
        pub fn tree(&mut self, t: &T, dep: bool) {
            match t {
                T::E(name, attrs, children) => {
                    self.u8(if attrs.is_empty() { 0x01 } else { 0x41 });
                    if dep {
                        self.u16(0xffff);
                    }
                    let size_at = self.b.len();
                    self.u32(0);
                    self.name(name);
                    let list_at = self.b.len();
                    if !attrs.is_empty() {
                        self.u32(0);
                    }
                    for (i, (an, content)) in attrs.iter().enumerate() {
                        self.u8(if i + 1 < attrs.len() { 0x46 } else { 0x06 });
                        self.name(an);
                        for c in content {
                            self.tree(c, dep);
                        }
                    }
                    if !attrs.is_empty() {
                        let n = (self.b.len() - list_at - 4) as u32;
                        self.b[list_at..list_at + 4].copy_from_slice(&n.to_le_bytes());
                    }
                    if children.is_empty() {
                        self.u8(0x03);
                    } else {
                        self.u8(0x02);
                        for c in children {
                            self.tree(c, dep);
                        }
                        self.u8(0x04);
                    }
                    let n = (self.b.len() - size_at - 4) as u32;
                    self.b[size_at..size_at + 4].copy_from_slice(&n.to_le_bytes());
                }
                T::Text(s) => {
                    self.u8(0x05);
                    self.u8(0x01);
                    self.u16(s.encode_utf16().count() as u16);
                    self.utf16(s);
                }
                T::Sub(id, ty) | T::Opt(id, ty) => {
                    self.u8(if matches!(t, T::Sub(..)) { 0x0d } else { 0x0e });
                    self.u16(*id);
                    self.u8(*ty);
                }
                T::CharRef(v) => {
                    self.u8(0x08);
                    self.u16(*v);
                }
                T::Entity(n) => {
                    self.u8(0x09);
                    self.name(n);
                }
            }
        }
        /// Template instance. With `def` the definition is referenced at
        /// that chunk offset, otherwise written here (its offset returned).
        pub fn instance(
            &mut self,
            id: u32,
            def: Option<u32>,
            tree: &T,
            values: &[(u8, Vec<u8>)],
        ) -> u32 {
            self.u8(0x0c);
            self.u8(0x01);
            self.u32(id);
            let at = match def {
                Some(d) => {
                    self.u32(d);
                    d
                }
                None => {
                    let d = (self.pos() + 4) as u32;
                    self.u32(d);
                    self.u32(0);
                    let mut g = id.to_le_bytes().to_vec();
                    g.extend([0x11; 12]);
                    self.b.extend(g);
                    let size_at = self.b.len();
                    self.u32(0);
                    self.fragment_header();
                    self.tree(tree, true);
                    self.u8(0x00);
                    let n = (self.b.len() - size_at - 4) as u32;
                    self.b[size_at..size_at + 4].copy_from_slice(&n.to_le_bytes());
                    d
                }
            };
            self.u32(values.len() as u32);
            for (ty, v) in values {
                self.u16(v.len() as u16);
                self.u8(*ty);
                self.u8(0);
            }
            for (_, v) in values {
                self.b.extend(v);
            }
            at
        }
    }

    pub fn s16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// The event tree used by the samples: provider, event id with
    /// qualifiers, time, record id, channel, computer, optional user and
    /// one data field.
    pub fn event_tree() -> T<'static> {
        use T::*;
        E(
            "Event",
            vec![(
                "xmlns",
                vec![Text(
                    "http://schemas.microsoft.com/win/2004/08/events/event",
                )],
            )],
            vec![
                E(
                    "System",
                    vec![],
                    vec![
                        E(
                            "Provider",
                            vec![("Name", vec![Sub(0, 0x01)]), ("Guid", vec![Opt(1, 0x0f)])],
                            vec![],
                        ),
                        E(
                            "EventID",
                            vec![("Qualifiers", vec![Opt(2, 0x06)])],
                            vec![Sub(3, 0x06)],
                        ),
                        E(
                            "TimeCreated",
                            vec![("SystemTime", vec![Sub(4, 0x11)])],
                            vec![],
                        ),
                        E("EventRecordID", vec![], vec![Sub(5, 0x0a)]),
                        E("Channel", vec![], vec![Sub(6, 0x01)]),
                        E("Computer", vec![], vec![Sub(7, 0x01)]),
                        E("Security", vec![("UserID", vec![Opt(8, 0x13)])], vec![]),
                    ],
                ),
                E(
                    "EventData",
                    vec![],
                    vec![E(
                        "Data",
                        vec![("Name", vec![Text("Text")])],
                        vec![Sub(9, 0x01)],
                    )],
                ),
            ],
        )
    }

    pub struct Ev<'a> {
        pub provider: &'a str,
        pub guid: Option<[u8; 16]>,
        pub qualifiers: Option<u16>,
        pub event_id: u16,
        pub time: u64,
        pub record: u64,
        pub channel: &'a str,
        pub computer: &'a str,
        pub sid: Option<Vec<u8>>,
        pub data: &'a str,
    }

    pub fn values(e: &Ev) -> Vec<(u8, Vec<u8>)> {
        let opt = |ty: u8, v: Option<Vec<u8>>| match v {
            Some(v) => (ty, v),
            None => (0x00, Vec::new()),
        };
        vec![
            (0x01, s16(e.provider)),
            opt(0x0f, e.guid.map(|g| g.to_vec())),
            opt(0x06, e.qualifiers.map(|q| q.to_le_bytes().to_vec())),
            (0x06, e.event_id.to_le_bytes().to_vec()),
            (0x11, e.time.to_le_bytes().to_vec()),
            (0x0a, e.record.to_le_bytes().to_vec()),
            (0x01, s16(e.channel)),
            (0x01, s16(e.computer)),
            opt(0x13, e.sid.clone()),
            (0x01, s16(e.data)),
        ]
    }

    /// S-1-5-18 in binary form.
    pub fn system_sid() -> Vec<u8> {
        vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]
    }

    /// Whole records for one chunk: the first writes the event template
    /// and its names, the next ones reference them. The record numbered
    /// `broken` points at a definition that is not there.
    pub fn event_records(ids: &[u64], broken: Option<u64>) -> Vec<(u64, Vec<u8>)> {
        let evs: Vec<(u64, Ev)> = ids.iter().map(|&id| (id, ev(id))).collect();
        records_of(&evs, broken)
    }

    /// Like `event_records`, with the event of each record given: header
    /// number first, then the event (its EventRecordID may differ).
    pub fn records_of(evs: &[(u64, Ev)], broken: Option<u64>) -> Vec<(u64, Vec<u8>)> {
        let items: Vec<(u64, Values)> = evs.iter().map(|(id, e)| (*id, values(e))).collect();
        records_tree(&items, &event_tree(), broken)
    }

    /// Substitution values of one record: type and bytes.
    pub type Values = Vec<(u8, Vec<u8>)>;

    /// Records of one template `tree` with the values of each record.
    pub fn records_tree(
        items: &[(u64, Values)],
        tree: &T,
        broken: Option<u64>,
    ) -> Vec<(u64, Vec<u8>)> {
        let mut pos = super::CHUNK_HEADER;
        let mut names = HashMap::new();
        let mut def = None;
        let mut out = Vec::new();
        for (id, vals) in items {
            let id = *id;
            let mut w = W::new(pos + 24, names.clone());
            w.fragment_header();
            let refd = if broken == Some(id) {
                Some(0xffff_fff0)
            } else {
                def
            };
            let d = w.instance(0x5446_4944, refd, tree, vals);
            w.u8(0x00);
            if def.is_none() && refd.is_none() {
                def = Some(d);
            }
            names = w.names;
            let r = crate::evtx::sample::record_with(id, &w.b);
            pos += r.len();
            out.push((id, r));
        }
        out
    }

    pub fn ev(record: u64) -> Ev<'static> {
        Ev {
            provider: "DiFiro-Lab",
            guid: Some([
                0x25, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xa5, 0xba, 0x3e, 0x3b, 0x03, 0x28,
                0xc3, 0x0d,
            ]),
            qualifiers: None,
            event_id: 4624,
            time: 134_420_544_000_000_000,
            record,
            channel: "Application",
            computer: "LAB-01",
            sid: Some(system_sid()),
            data: "a<b & \"c\"",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use std::collections::HashMap;

    /// A chunk-sized buffer with `w` written at its base.
    #[test]
    fn array_content_repeats_the_element_like_windows() {
        use T::*;
        // EV-06, lab.147: Windows ToXml() writes one <Data> per array item,
        // with the attributes repeated (System 6011, SPP 12306).
        let tree = E(
            "EventData",
            vec![],
            vec![
                E(
                    "Data",
                    vec![("Name", vec![Text("Files")])],
                    vec![Sub(0, 0x81)],
                ),
                E("Data", vec![], vec![Sub(1, 0x88)]),
                E("Data", vec![], vec![Sub(2, 0x81)]),
                E("Mixed", vec![], vec![Text("x="), Sub(3, 0x81)]),
                E("Data", vec![("Name", vec![Sub(4, 0x81)])], vec![]),
            ],
        );
        let mut w = W::new(600, HashMap::new());
        w.fragment_header();
        let vals = vec![
            (0x81, s16("DESKTOP-A\0WIN-B\0(null)\0")),
            (
                0x88,
                [7u32, 8].iter().flat_map(|x| x.to_le_bytes()).collect(),
            ),
            (0x81, s16("one\0")),
            (0x81, s16("p\0q\0")),
            (0x81, s16("a\0b\0")),
        ];
        w.instance(9, None, &tree, &vals);
        w.u8(0x00);
        let c = place(&w);
        let d = decode(&c, 600, w.pos());
        assert_eq!(d.error, None);
        assert_eq!(
            to_xml(d.nodes.as_ref().unwrap()),
            "<EventData><Data Name=\"Files\">DESKTOP-A</Data><Data Name=\"Files\">WIN-B</Data>\
             <Data Name=\"Files\">(null)</Data><Data>7</Data><Data>8</Data><Data>one</Data>\
             <Mixed>x=p,q</Mixed><Data Name=\"a,b\"/></EventData>"
        );
        // The value list keeps the stored array as one text.
        assert_eq!(d.values[0].text, "DESKTOP-A,WIN-B,(null)");
    }
    fn place(w: &W) -> Vec<u8> {
        let mut c = vec![0u8; super::super::CHUNK_SIZE];
        c[w.base..w.base + w.b.len()].copy_from_slice(&w.b);
        c
    }

    fn record_data(base: usize, def: Option<u32>, e: &Ev, names: HashMap<String, u32>) -> W {
        let mut w = W::new(base, names);
        w.fragment_header();
        w.instance(0x5446_4944, def, &event_tree(), &values(e));
        w.u8(0x00);
        w
    }

    #[test]
    fn inline_template_gives_event_xml() {
        let w = record_data(600, None, &ev(7), HashMap::new());
        let c = place(&w);
        let d = decode(&c, 600, w.pos());
        assert_eq!(d.error, None);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        let x = to_xml(d.nodes.as_ref().unwrap());
        assert_eq!(
            x,
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>\
             <Provider Name=\"DiFiro-Lab\" Guid=\"{54849625-5478-4994-a5ba-3e3b0328c30d}\"/>\
             <EventID>4624</EventID>\
             <TimeCreated SystemTime=\"2026-12-18T08:00:00.0000000Z\"/>\
             <EventRecordID>7</EventRecordID><Channel>Application</Channel>\
             <Computer>LAB-01</Computer><Security UserID=\"S-1-5-18\"/></System>\
             <EventData><Data Name=\"Text\">a&lt;b &amp; \"c\"</Data></EventData></Event>"
        );
        let t = d.template.unwrap();
        assert!(t.inline);
        assert_eq!((t.id, t.value_count), (0x5446_4944, 10));
        assert_eq!(
            t.guid.as_deref(),
            Some("54464944-1111-1111-1111-111111111111")
        );
        assert_eq!(d.values[3].text, "4624");
        assert_eq!(d.values[8].type_name, "sid");
    }

    #[test]
    fn optional_substitution_without_value_leaves_element_out() {
        use T::*;
        let tree = E(
            "EventData",
            vec![],
            vec![
                E("Data", vec![], vec![Sub(0, 0x01)]),
                E("Binary", vec![], vec![Opt(1, 0x0e)]),
                E("Kept", vec![], vec![Sub(2, 0x0e)]),
                E("Named", vec![("Name", vec![Text("n")])], vec![Opt(3, 0x01)]),
            ],
        );
        let xml = |binary: (u8, Vec<u8>)| {
            let mut w = W::new(600, HashMap::new());
            w.fragment_header();
            let vals = vec![
                (0x01, s16("guest-ping called")),
                binary,
                (0x00, vec![]),
                (0x00, vec![]),
            ];
            w.instance(7, None, &tree, &vals);
            w.u8(0x00);
            let c = place(&w);
            let d = decode(&c, 600, w.pos());
            assert_eq!(d.error, None);
            to_xml(d.nodes.as_ref().unwrap())
        };
        let rest = "<Kept/><Named Name=\"n\"/></EventData>";
        let start = "<EventData><Data>guest-ping called</Data>";
        // Null type and an empty binary value: no <Binary> element, as in
        // Windows; a required substitution and an element with attributes stay.
        assert_eq!(xml((0x00, vec![])), format!("{start}{rest}"));
        assert_eq!(xml((0x0e, vec![])), format!("{start}{rest}"));
        assert_eq!(
            xml((0x0e, vec![0xde, 0xad])),
            format!("{start}<Binary>DEAD</Binary>{rest}")
        );
    }

    #[test]
    fn referenced_template_and_names_reuse_the_first_record() {
        let w1 = record_data(600, None, &ev(1), HashMap::new());
        // Offset of the definition written by the first record: right
        // after token, unknown byte, id and the offset field.
        let def = (600 + 4 + 1 + 1 + 4 + 4) as u32;
        let mut e = ev(2);
        e.provider = "Inny-Dostawca";
        e.qualifiers = Some(16384);
        e.guid = None;
        e.sid = None;
        let w2 = record_data(w1.pos(), Some(def), &e, w1.names.clone());
        let mut c = place(&w1);
        c[w2.base..w2.pos()].copy_from_slice(&w2.b);
        let d = decode(&c, w2.base, w2.pos());
        assert_eq!(d.error, None);
        let t = d.template.as_ref().unwrap();
        assert!(!t.inline);
        assert_eq!(t.definition_offset, def);
        let x = to_xml(d.nodes.as_ref().unwrap());
        assert!(x.contains("<Provider Name=\"Inny-Dostawca\"/>"), "{x}");
        assert!(
            x.contains("<EventID Qualifiers=\"16384\">4624</EventID>"),
            "{x}"
        );
        assert!(x.contains("<Security/>"), "{x}");
        assert!(x.contains("<EventRecordID>2</EventRecordID>"));
        // The second record is much smaller: no names, no definition.
        assert!(w2.b.len() * 2 < w1.b.len());
    }

    #[test]
    fn missing_definition_keeps_values() {
        let e = ev(3);
        for def in [0x40u32, 0x0001_0000, 0xffff_fff0, 3000] {
            let w = record_data(600, Some(def), &e, HashMap::new());
            let c = place(&w);
            let d = decode(&c, 600, w.pos());
            let er = d.error.as_ref().unwrap();
            assert_eq!(er.code, "binxml_template_missing", "{def}");
            assert!(d.nodes.is_none());
            let t = d.template.as_ref().unwrap();
            assert_eq!((t.definition_offset, t.inline), (def, false));
            assert_eq!(d.values.len(), 10);
            assert_eq!(d.values[0].text, "DiFiro-Lab");
            assert_eq!(d.values[4].text, "2026-12-18T08:00:00.0000000Z");
            assert_eq!(d.values[5].text, "3");
        }
    }

    #[test]
    fn value_types_render_like_the_event_xml() {
        let mut p = P {
            c: &[],
            steps: 0,
            out: 0,
            notes: Vec::new(),
            root: None,
        };
        let cases: Vec<(u8, Vec<u8>, &str)> = vec![
            (0x03, vec![0xff], "-1"),
            (0x04, vec![0xff], "255"),
            (0x05, (-2i16).to_le_bytes().to_vec(), "-2"),
            (0x07, (-3i32).to_le_bytes().to_vec(), "-3"),
            (0x08, 4u32.to_le_bytes().to_vec(), "4"),
            (0x09, (-5i64).to_le_bytes().to_vec(), "-5"),
            (
                0x0a,
                u64::MAX.to_le_bytes().to_vec(),
                "18446744073709551615",
            ),
            (0x0b, 1.5f32.to_le_bytes().to_vec(), "1.5"),
            (0x0c, (-0.25f64).to_le_bytes().to_vec(), "-0.25"),
            (0x0d, 1u32.to_le_bytes().to_vec(), "true"),
            (0x0d, 0u32.to_le_bytes().to_vec(), "false"),
            (0x0e, vec![0xde, 0xad], "DEAD"),
            (0x10, 0x3e7u64.to_le_bytes().to_vec(), "0x3e7"),
            (0x10, 0x10u32.to_le_bytes().to_vec(), "0x10"),
            (0x14, 0x3e7u32.to_le_bytes().to_vec(), "0x3e7"),
            (
                0x15,
                0x8020_0000_0000_0000u64.to_le_bytes().to_vec(),
                "0x8020000000000000",
            ),
            (
                0x12,
                [2026u16, 12, 5, 18, 8, 1, 2, 345]
                    .iter()
                    .flat_map(|x| x.to_le_bytes())
                    .collect(),
                "2026-12-18T08:01:02.345Z",
            ),
            (
                0x13,
                vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0],
                "S-1-5-32-544",
            ),
            (0x01, s16("abc\0"), "abc"),
            (0x02, vec![b'z', 0xe9, 0], "zé"),
            (0x81, s16("a\0b\0"), "a,b"),
            (0x82, b"x\0y\0".to_vec(), "x,y"),
            (
                0x88,
                [1u32, 2].iter().flat_map(|x| x.to_le_bytes()).collect(),
                "1,2",
            ),
            (
                0x94,
                [1u32, 255].iter().flat_map(|x| x.to_le_bytes()).collect(),
                "0x1,0xff",
            ),
            (0x00, vec![], ""),
        ];
        for (ty, b, want) in cases {
            assert_eq!(p.render(ty, &b), want, "type 0x{ty:02x}");
        }
        assert!(p.notes.is_empty(), "{:?}", p.notes);
        assert_eq!(p.render(0x08, &[1, 2, 3]), "010203");
        assert_eq!(p.render(0x88, &[1, 2, 3]), "010203");
        assert_eq!(p.render(0x13, &[1, 5, 0]), "010500");
        assert_eq!(p.render(0x20, &[9]), "09");
        assert_eq!(
            p.notes,
            [
                "binxml_value_size",
                "binxml_value_size",
                "binxml_value_size",
                "binxml_value_type"
            ]
        );
    }

    #[test]
    fn nested_binary_xml_and_references() {
        use T::*;
        // The nested value holds an element without dependency identifiers
        // and names written inline, so its bytes depend on where it lands.
        // A first pass gives its length, a second its place in the chunk.
        let mut c = vec![0u8; super::super::CHUNK_SIZE];
        let mut w = W::new(600, HashMap::new());
        w.fragment_header();
        let inner_tree = E(
            "Inner",
            vec![("k", vec![Entity("amp"), CharRef(0x41)])],
            vec![Text("x")],
        );
        let outer = E("UserData", vec![], vec![Sub(0, 0x21)]);
        let mut probe = W::new(0, HashMap::new());
        probe.fragment_header();
        probe.tree(&inner_tree, false);
        probe.u8(0);
        let inner_len = probe.b.len();
        let mut tmp = W::new(600, HashMap::new());
        tmp.fragment_header();
        tmp.instance(9, None, &outer, &[(0x21, vec![0; inner_len])]);
        let value_at = tmp.pos() - inner_len;
        let mut inner = W::new(value_at, tmp.names.clone());
        inner.fragment_header();
        inner.tree(&inner_tree, false);
        inner.u8(0);
        assert_eq!(inner.b.len(), inner_len);
        w.instance(9, None, &outer, &[(0x21, inner.b.clone())]);
        w.u8(0);
        c[600..w.pos()].copy_from_slice(&w.b);
        let d = decode(&c, 600, w.pos());
        assert_eq!(d.error, None, "{:?}", d.notes);
        assert_eq!(
            to_xml(d.nodes.as_ref().unwrap()),
            "<UserData><Inner k=\"&amp;A\">x</Inner></UserData>"
        );
        assert_eq!(d.values[0].type_name, "binxml");
    }

    #[test]
    fn damaged_data_stops_with_a_code_and_offset() {
        let w = record_data(600, None, &ev(4), HashMap::new());
        let good = place(&w);
        // Truncated: data ends inside the definition.
        let d = decode(&good, 600, 640);
        assert_eq!(d.error.unwrap().code, "binxml_truncated");
        // Unknown token right after the fragment header.
        let mut c = good.clone();
        c[604] = 0x1f;
        let e = decode(&c, 600, w.pos()).error.unwrap();
        assert_eq!((e.code, e.offset), ("binxml_token", 604));
        // Name offset pointing into the chunk header.
        let mut c = good.clone();
        let name_field = 600 + 4 + 10 + 24 + 4 + 1 + 2 + 4;
        c[name_field..name_field + 4].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(
            decode(&c, 600, w.pos()).error.unwrap().code,
            "binxml_name_offset"
        );
        // Value count larger than the data.
        let mut c = good.clone();
        let mut count_at = w.pos() - 1 - 4;
        for (_, data) in values(&ev(4)) {
            count_at -= 4 + data.len();
        }
        assert_eq!(u32_at(&c, count_at), 10);
        c[count_at..count_at + 4].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        assert_eq!(
            decode(&c, 600, w.pos()).error.unwrap().code,
            "binxml_values_invalid"
        );
        // Empty data.
        let z = vec![0u8; 1024];
        assert_eq!(
            decode(&z, 600, 610).error.unwrap().code,
            "binxml_no_element"
        );
    }

    /// A record whose value is binary XML nested `depth` times, each level
    /// a template instance of the definition written by an earlier record.
    /// Returns the chunk and the start and end of the nested record.
    fn chain(depth: usize) -> (Vec<u8>, usize, usize) {
        use T::*;
        let mut w = W::new(600, HashMap::new());
        w.fragment_header();
        let tree = E("A", vec![], vec![Sub(0, 0x21)]);
        let def = w.instance(5, None, &tree, &[(0x01, s16("x"))]);
        w.u8(0);
        let first_end = w.pos();
        let mut v: (u8, Vec<u8>) = (0x01, s16("x"));
        for _ in 0..depth {
            let mut n = W::new(0, HashMap::new());
            n.fragment_header();
            n.instance(5, Some(def), &tree, &[v.clone()]);
            n.u8(0);
            v = (0x21, n.b);
        }
        let mut r = W::new(first_end, w.names.clone());
        r.fragment_header();
        r.instance(5, Some(def), &tree, &[v]);
        r.u8(0);
        let mut c = vec![0u8; super::super::CHUNK_SIZE];
        c[600..first_end].copy_from_slice(&w.b);
        c[first_end..r.pos()].copy_from_slice(&r.b);
        (c, first_end, r.pos())
    }

    #[test]
    fn nested_values_are_bounded() {
        let (c, start, end) = chain(3);
        let d = decode(&c, start, end);
        assert_eq!(d.error, None);
        assert_eq!(
            to_xml(d.nodes.as_ref().unwrap()),
            "<A><A><A><A>x</A></A></A></A>"
        );
        assert_eq!(d.values[0].type_name, "binxml");
        let (c, start, end) = chain(MAX_NESTING);
        let d = decode(&c, start, end);
        assert_eq!(d.error.unwrap().code, "binxml_limit");
        assert!(d.template.is_some());
    }

    #[test]
    fn misplaced_tokens_are_rejected() {
        // Close token without an element, element left open.
        let mut c = vec![0u8; 2048];
        c[600..605].copy_from_slice(&[0x0f, 1, 1, 0, 0x04]);
        assert_eq!(decode(&c, 600, 605).error.unwrap().code, "binxml_token");
        let mut w = W::new(600, HashMap::new());
        w.fragment_header();
        w.u8(0x01);
        w.u32(0);
        w.name("Open");
        w.u8(0x02);
        let mut c = vec![0u8; 2048];
        c[600..w.pos()].copy_from_slice(&w.b);
        assert_eq!(
            decode(&c, 600, w.pos()).error.unwrap().code,
            "binxml_unclosed"
        );
        // Substitution outside a template.
        let mut c = vec![0u8; 2048];
        c[600..608].copy_from_slice(&[0x0f, 1, 1, 0, 0x0d, 0, 0, 1]);
        assert_eq!(decode(&c, 600, 608).error.unwrap().code, "binxml_token");
    }
}
