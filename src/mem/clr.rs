//! The part of a .NET module that names it: the CLI header, the metadata
//! root and the Module and Assembly tables (ECMA-335, partition II, 24-25).
//! Every length is checked, because the bytes come from a foreign process.

/// Bytes at an address relative to the image start.
pub type Reader<'a> = dyn Fn(u32, usize) -> Option<Vec<u8>> + 'a;

#[derive(Clone, Debug, PartialEq)]
pub struct Module {
    pub name: String,
    /// The module version ID, the same in a file and in its native image.
    pub id: String,
    /// Runtime version the file was built for, such as "v4.0.30319".
    pub runtime: String,
    pub code: &'static str,
    /// Only the main module of an assembly has one.
    pub assembly: Option<Assembly>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Assembly {
    pub name: String,
    pub version: [u16; 4],
    pub culture: String,
}

const ROOT: usize = 1024;
const TEXT: usize = 1024;
const MODULE: usize = 0;
const ASSEMBLY: usize = 0x20;

#[derive(Clone, Copy)]
enum Part {
    /// Plain bytes.
    N(u8),
    /// Index into the text, GUID and blob heaps.
    S,
    G,
    B,
    /// Row number in one table.
    T(u8),
    /// Row number in one of several tables, the tag takes the first bits.
    C(u8, &'static [u8]),
}
use Part::*;

const TYPE: Part = C(2, &[2, 1, 0x1B]);
const METHOD: Part = C(1, &[6, 0xA]);
const OWNER: Part = C(
    5,
    &[
        6, 4, 1, 2, 8, 9, 0xA, 0, 0xE, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28,
        0x2A, 0x2C, 0x2B,
    ],
);

/// Columns of the tables 0x00 to 0x20. A row of a table can only be found
/// when the size of all rows before it is known.
const TABLES: [&[Part]; ASSEMBLY + 1] = [
    &[N(2), S, G, G, G],
    &[C(2, &[0, 0x1A, 0x23, 1]), S, S],
    &[N(4), S, S, TYPE, T(4), T(6)],
    &[T(4)],
    &[N(2), S, B],
    &[T(6)],
    &[N(8), S, B, T(8)],
    &[T(8)],
    &[N(4), S],
    &[T(2), TYPE],
    &[C(3, &[2, 1, 0x1A, 6, 0x1B]), S, B],
    &[N(2), C(2, &[4, 8, 0x17]), B],
    &[OWNER, C(3, &[6, 0xA]), B],
    &[C(1, &[4, 8]), B],
    &[N(2), C(2, &[2, 6, 0x20]), B],
    &[N(6), T(2)],
    &[N(4), T(4)],
    &[B],
    &[T(2), T(0x14)],
    &[T(0x14)],
    &[N(2), S, TYPE],
    &[T(2), T(0x17)],
    &[T(0x17)],
    &[N(2), S, B],
    &[N(2), T(6), C(1, &[0x14, 0x17])],
    &[T(2), METHOD, METHOD],
    &[S],
    &[B],
    &[N(2), C(1, &[4, 6]), S, T(0x1A)],
    &[N(4), T(4)],
    &[N(8)],
    &[N(4)],
    &[N(16), B, S, S],
];

fn word(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?))
}
fn dword(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}
fn text(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Sizes that decide how wide the columns are.
struct Widths {
    rows: [u32; 64],
    heaps: u8,
}

impl Widths {
    fn part(&self, part: Part) -> usize {
        let wide = |yes| if yes { 4 } else { 2 };
        match part {
            N(size) => size.into(),
            S => wide(self.heaps & 1 != 0),
            G => wide(self.heaps & 2 != 0),
            B => wide(self.heaps & 4 != 0),
            T(table) => wide(self.rows[usize::from(table)] > 0xFFFF),
            C(bits, tables) => {
                let most = tables.iter().map(|t| self.rows[usize::from(*t)]).max();
                wide(most.unwrap_or(0) > 0xFFFF >> bits)
            }
        }
    }
    fn row(&self, table: usize) -> usize {
        TABLES[table].iter().map(|p| self.part(*p)).sum()
    }
}

/// One stream of the metadata: its address and size.
type Stream = (u32, u32);

struct Heaps<'a> {
    read: &'a Reader<'a>,
    texts: Stream,
    guids: Stream,
}

impl Heaps<'_> {
    fn text(&self, at: u32) -> Option<String> {
        if at == 0 {
            return Some(String::new());
        }
        let left = self.texts.1.checked_sub(at).filter(|n| *n != 0)?;
        let start = self.texts.0.checked_add(at)?;
        let size = TEXT.min(left as usize);
        // The rest of the heap can be shorter in memory than it says.
        let bytes = (self.read)(start, size).or_else(|| (self.read)(start, size.min(64)))?;
        Some(text(&bytes))
    }
    fn guid(&self, n: u32) -> Option<String> {
        let at = n.checked_sub(1)?.checked_mul(16)?;
        if at.checked_add(16)? > self.guids.1 {
            return None;
        }
        let b = (self.read)(self.guids.0.checked_add(at)?, 16)?;
        let tail: String = b[8..].iter().map(|c| format!("{c:02x}")).collect();
        Some(format!(
            "{:08x}-{:04x}-{:04x}-{}-{}",
            dword(&b, 0)?,
            word(&b, 4)?,
            word(&b, 6)?,
            &tail[..4],
            &tail[4..]
        ))
    }
}

/// Reads fields of one row from left to right.
struct Row<'a> {
    widths: &'a Widths,
    bytes: Vec<u8>,
    at: usize,
}

impl Row<'_> {
    fn index(&mut self, part: Part) -> Option<u32> {
        let size = self.widths.part(part);
        let at = self.at;
        self.at += size;
        match size {
            2 => word(&self.bytes, at).map(u32::from),
            _ => dword(&self.bytes, at),
        }
    }
}

fn streams(root: &[u8], start: u32) -> Option<(String, [Option<Stream>; 3])> {
    let length = dword(root, 12)? as usize;
    let runtime = text(root.get(16..16usize.checked_add(length)?)?);
    let mut at = 16 + length;
    let count = word(root, at + 2)?;
    at += 4;
    let mut out = [None; 3];
    for _ in 0..count {
        let place = start.checked_add(dword(root, at)?)?;
        let size = dword(root, at + 4)?;
        let name = root.get(at + 8..)?;
        let end = name.iter().take(32).position(|c| *c == 0)?;
        let slot = match &name[..end] {
            b"#~" | b"#-" => Some(0),
            b"#Strings" => Some(1),
            b"#GUID" => Some(2),
            _ => None,
        };
        if let Some(n) = slot {
            out[n] = Some((place, size));
        }
        at += 8 + (end / 4 + 1) * 4;
    }
    Some((runtime, out))
}

fn tables(
    head: &[u8],
    stream: Stream,
    heaps: &Heaps,
) -> Option<(String, String, Option<Assembly>)> {
    let mut widths = Widths {
        rows: [0; 64],
        heaps: *head.get(6)?,
    };
    let valid = u64::from(dword(head, 8)?) | u64::from(dword(head, 12)?) << 32;
    let mut at = 24;
    for table in (0..64).filter(|n| valid >> n & 1 != 0) {
        widths.rows[table] = dword(head, at)?;
        at += 4;
    }
    if widths.heaps & 0x40 != 0 {
        at += 4;
    }
    let row = |table: usize| -> Option<Row> {
        let before: u64 = (0..table)
            .map(|t| u64::from(widths.rows[t]) * widths.row(t) as u64)
            .sum();
        let (at, size) = (at as u64 + before, widths.row(table));
        if widths.rows[table] == 0 || at + size as u64 > stream.1.into() {
            return None;
        }
        Some(Row {
            widths: &widths,
            bytes: (heaps.read)(stream.0.checked_add(at as u32)?, size)?,
            at: 0,
        })
    };
    let mut module = row(MODULE)?;
    module.at = 2;
    let name = heaps.text(module.index(S)?)?;
    let id = heaps.guid(module.index(G)?)?;
    if widths.rows[ASSEMBLY] == 0 {
        return Some((name, id, None));
    }
    let mut assembly = row(ASSEMBLY)?;
    let part = |n: usize| word(&assembly.bytes, 4 + 2 * n);
    let version = [part(0)?, part(1)?, part(2)?, part(3)?];
    assembly.at = 16;
    assembly.index(B)?;
    let assembly = Assembly {
        name: heaps.text(assembly.index(S)?)?,
        version,
        culture: heaps.text(assembly.index(S)?)?,
    };
    Some((name, id, Some(assembly)))
}

/// The .NET module of an image with the CLI header at `header`.
pub fn module(header: u32, read: &Reader) -> Result<Module, &'static str> {
    let cli = read(header, 72).ok_or("Its .NET header cannot be read")?;
    let field = |at| dword(&cli, at).unwrap_or(0);
    let (root, size) = (field(8), field(12));
    if field(0) < 72 || root == 0 {
        return Err("Its .NET header is damaged");
    }
    let native = (field(64) != 0).then(|| read(field(64), 4));
    let code = match native {
        Some(Some(sign)) if sign == b"RTR\0" => "ReadyToRun",
        Some(_) => "Native image",
        None if field(16) & 1 != 0 => "IL",
        None => "Mixed",
    };
    let start = read(root, 4).ok_or("Its .NET metadata cannot be read")?;
    if start != b"BSJB" {
        return Err("Its .NET metadata is damaged");
    }
    let bytes = read(root, ROOT.min(size as usize)).ok_or("Its .NET metadata cannot be read")?;
    let named = || {
        let (runtime, [tables_at, texts, guids]) = streams(&bytes, root)?;
        let (stream, heaps) = (
            tables_at?,
            Heaps {
                read,
                texts: texts?,
                guids: guids?,
            },
        );
        let head = read(stream.0, (24 + 64 * 4 + 4).min(stream.1 as usize))?;
        let (name, id, assembly) = tables(&head, stream, &heaps)?;
        Some(Module {
            name,
            id,
            runtime,
            code,
            assembly,
        })
    };
    named().ok_or("Its .NET metadata is damaged")
}

#[cfg(test)]
pub(crate) mod sample {
    /// A made-up module: CLI header at 0x2000, metadata after it.
    pub struct Made {
        pub name: &'static str,
        pub assembly: Option<&'static str>,
        /// Rows of the TypeRef table before the Assembly table.
        pub types: u32,
        pub heaps: u8,
        pub flags: u32,
        pub native: u32,
    }

    impl Default for Made {
        fn default() -> Self {
            Self {
                name: "Sample.dll",
                assembly: Some("Sample"),
                types: 3,
                heaps: 0,
                flags: 1,
                native: 0,
            }
        }
    }

    pub const HEADER: u32 = 0x2000;
    pub const ID: &str = "03020100-0504-0706-0809-0a0b0c0d0e0f";

    fn index(out: &mut Vec<u8>, wide: bool, value: u32) {
        let bytes = value.to_le_bytes();
        out.extend(&bytes[..if wide { 4 } else { 2 }]);
    }

    impl Made {
        /// Bytes from the CLI header on.
        pub fn bytes(&self) -> Vec<u8> {
            let mut texts = b"\0".to_vec();
            let mut add = |t: &str| {
                let at = texts.len() as u32;
                texts.extend(t.as_bytes());
                texts.push(0);
                at
            };
            let (name, assembly) = (add(self.name), add(self.assembly.unwrap_or("-")));
            let culture = add("pl");
            texts.resize(texts.len().next_multiple_of(4), 0);
            let [s, g, b] = [1, 2, 4].map(|bit| self.heaps & bit != 0);

            let mut t = vec![0, 0, 0, 0, 2, 0, self.heaps, 1];
            let has = u64::from(self.assembly.is_some());
            t.extend((1u64 | u64::from(self.types != 0) << 1 | has << 32).to_le_bytes());
            t.extend([0; 8]);
            t.extend(1u32.to_le_bytes());
            if self.types != 0 {
                t.extend(self.types.to_le_bytes());
            }
            if has != 0 {
                t.extend(1u32.to_le_bytes());
            }
            if self.heaps & 0x40 != 0 {
                t.extend([0xEE; 4]);
            }
            t.extend([0, 0]);
            index(&mut t, s, name);
            index(&mut t, g, 1);
            index(&mut t, g, 0);
            index(&mut t, g, 0);
            // The tables a TypeRef can point to include TypeRef itself.
            let size = if self.types > 0x3FFF { 4 } else { 2 } + if s { 8 } else { 4 };
            t.resize(t.len() + self.types as usize * size, 0xAA);
            if has != 0 {
                t.extend([4, 0x80, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 0, 0, 0, 0]);
                index(&mut t, b, 0);
                index(&mut t, s, assembly);
                index(&mut t, s, culture);
            }
            t.resize(t.len().next_multiple_of(4), 0);

            let guids: Vec<u8> = (0..16).collect();
            let mut root = b"BSJB\x01\0\x01\0\0\0\0\0\x0C\0\0\0v4.0.30319\0\0\0\0\x03\0".to_vec();
            let parts = [("#~", &t), ("#Strings", &texts), ("#GUID", &guids)];
            let mut at = root.len() + 12 + 20 + 16;
            for (name, bytes) in parts {
                root.extend((at as u32).to_le_bytes());
                root.extend((bytes.len() as u32).to_le_bytes());
                root.extend(name.as_bytes());
                root.resize(root.len() + 4 - name.len() % 4, 0);
                at += bytes.len();
            }
            for (_, bytes) in parts {
                root.extend(bytes);
            }

            let mut out = vec![0; 72];
            let mut put = |at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
            put(0, 72);
            put(8, HEADER + 72);
            put(12, root.len() as u32);
            put(16, self.flags);
            put(64, self.native);
            out.extend(root);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sample::*;
    use super::*;

    fn read(bytes: &[u8]) -> Result<Module, &'static str> {
        module(HEADER, &|at, size| {
            let at = at.checked_sub(HEADER)? as usize;
            Some(bytes.get(at..at.checked_add(size)?)?.to_vec())
        })
    }

    #[test]
    fn a_module_is_named() {
        let m = read(&Made::default().bytes()).unwrap();
        assert_eq!(
            (m.name.as_str(), m.id.as_str(), m.runtime.as_str(), m.code),
            ("Sample.dll", ID, "v4.0.30319", "IL")
        );
        let a = m.assembly.unwrap();
        assert_eq!((a.name.as_str(), a.culture.as_str()), ("Sample", "pl"));
        assert_eq!(a.version, [1, 2, 3, 4]);
    }

    #[test]
    fn wide_columns_move_the_later_tables() {
        for heaps in [0, 1, 2, 4, 7, 0x40, 0x47] {
            for types in [0, 0x3FFF, 0x4000, 0x1_0001] {
                let made = Made {
                    heaps,
                    types,
                    ..Made::default()
                };
                let m = read(&made.bytes()).unwrap();
                assert_eq!(m.assembly.unwrap().name, "Sample", "{heaps} {types}");
                assert_eq!(m.id, ID);
            }
        }
    }

    #[test]
    fn the_kind_of_code_is_told() {
        let code = |flags, native| {
            let made = Made {
                flags,
                native,
                ..Made::default()
            };
            read(&made.bytes()).unwrap().code
        };
        assert_eq!(code(1, 0), "IL");
        assert_eq!(code(0, 0), "Mixed");
        assert_eq!(code(1, HEADER), "Native image");
        let mut bytes = Made {
            native: HEADER + 4,
            ..Made::default()
        }
        .bytes();
        bytes[4..8].copy_from_slice(b"RTR\0");
        assert_eq!(read(&bytes).unwrap().code, "ReadyToRun");
    }

    #[test]
    fn a_module_without_an_assembly() {
        let made = Made {
            assembly: None,
            ..Made::default()
        };
        assert_eq!(read(&made.bytes()).unwrap().assembly, None);
    }

    #[test]
    fn damaged_bytes_are_refused_without_a_panic() {
        let good = Made::default().bytes();
        for size in 0..good.len() {
            // Only the padding at the end can be missing.
            let got = read(&good[..size]);
            assert!(got.is_err() || size + 1024 > good.len());
        }
        for at in 0..good.len() {
            for value in [0, 0x7F, 0xFF] {
                let mut bad = good.clone();
                bad[at] = value;
                let _ = read(&bad);
            }
        }
        let mut bad = good;
        bad[72] = b'X';
        assert_eq!(read(&bad), Err("Its .NET metadata is damaged"));
    }
}
