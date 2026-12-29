//! LZ77+Huffman decompression ("XPRESS Huffman", format 4 of the
//! Windows compression API), as used by compressed Prefetch files.
//!
//! Format source: Microsoft, [MS-XCA] Xpress Compression Algorithm,
//! sections 2.1.4.3 (final encoding phase) and 2.2.4 (decompression
//! processing), learn.microsoft.com, read 18 December 2026.
//! The code is written from the description, no code was copied.
//!
//! Every way the input can be wrong ends in [`XpressError`] with the
//! input offset; nothing is read or written out of bounds and the output
//! never grows past the expected size the caller gives.
use std::fmt;

/// Output of one block before the next Huffman table follows.
pub const BLOCK_OUTPUT: usize = 65536;
/// Bytes of the Huffman table at the start of every block.
pub const TABLE_BYTES: usize = 256;
const TABLE_BITS: u32 = 15;

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum XpressError {
    /// Fewer than 256 bytes left where a block's Huffman table starts.
    TableTruncated { block: u32, offset: usize },
    /// The code lengths do not form a complete prefix code.
    TableIncomplete { block: u32, offset: usize },
    /// The bit stream or a length byte ends before the output is complete.
    InputTruncated { offset: usize, written: usize },
    /// A 16-bit or 32-bit match length smaller than 15.
    LengthInvalid { offset: usize, value: u32 },
    /// A match reaches back before the first output byte.
    DistanceBeforeStart { written: usize, distance: usize },
    /// A match runs past the expected output size.
    MatchPastEnd {
        written: usize,
        length: usize,
        expected: usize,
    },
}

impl XpressError {
    /// Stable code for reports and scripts.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TableTruncated { .. } => "table_truncated",
            Self::TableIncomplete { .. } => "table_incomplete",
            Self::InputTruncated { .. } => "input_truncated",
            Self::LengthInvalid { .. } => "length_invalid",
            Self::DistanceBeforeStart { .. } => "distance_before_start",
            Self::MatchPastEnd { .. } => "match_past_end",
        }
    }
}

impl fmt::Display for XpressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableTruncated { block, offset } => write!(
                f,
                "block {block}: no complete Huffman table (256 B) from offset {offset}"
            ),
            Self::TableIncomplete { block, offset } => write!(
                f,
                "block {block}: code lengths from offset {offset} do not form a complete prefix code"
            ),
            Self::InputTruncated { offset, written } => write!(
                f,
                "compressed data ends at offset {offset}, after {written} B of output"
            ),
            Self::LengthInvalid { offset, value } => {
                write!(f, "match length {value} at offset {offset} is less than 15")
            }
            Self::DistanceBeforeStart { written, distance } => write!(
                f,
                "match reaches {distance} B back, but the output has only {written} B"
            ),
            Self::MatchPastEnd {
                written,
                length,
                expected,
            } => write!(
                f,
                "match of {length} B from {written} B exceeds the declared size of {expected} B"
            ),
        }
    }
}

/// Result of a complete decompression.
#[derive(Debug, PartialEq, Eq)]
pub struct Decoded {
    pub bytes: Vec<u8>,
    /// Huffman tables (blocks) read.
    pub blocks: u32,
    /// Input bytes read, tables, bit stream and length bytes together.
    pub consumed: usize,
    /// The same with the end-of-data symbol, when there is one.
    pub end: usize,
}

/// Decoding table: 2^15 entries, symbol in the low 9 bits, code length
/// above them.
struct Table(Vec<u16>);

impl Table {
    fn new() -> Self {
        Table(vec![0; 1 << TABLE_BITS])
    }

    /// Canonical codes: by length 1..15, then by symbol. The codes must
    /// fill the table exactly.
    fn build(&mut self, raw: &[u8]) -> bool {
        let mut lengths = [0u8; 512];
        for (i, b) in raw.iter().enumerate() {
            lengths[2 * i] = b & 0x0f;
            lengths[2 * i + 1] = b >> 4;
        }
        let mut pos = 0usize;
        for len in 1..=TABLE_BITS as u8 {
            let span = 1usize << (TABLE_BITS - u32::from(len));
            for (sym, l) in lengths.iter().enumerate() {
                if *l != len {
                    continue;
                }
                if pos + span > self.0.len() {
                    return false;
                }
                let entry = (u16::from(len) << 9) | sym as u16;
                self.0[pos..pos + span].fill(entry);
                pos += span;
            }
        }
        pos == self.0.len()
    }

    fn lookup(&self, bits: u32) -> (u16, u32) {
        let e = self.0[(bits >> (32 - TABLE_BITS)) as usize];
        (e & 0x1ff, u32::from(e >> 9))
    }
}

struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Input<'_> {
    fn take<const N: usize>(&mut self, written: usize) -> Result<[u8; N], XpressError> {
        let end = self.pos.checked_add(N).filter(|e| *e <= self.data.len());
        let Some(end) = end else {
            return Err(XpressError::InputTruncated {
                offset: self.pos,
                written,
            });
        };
        let mut out = [0u8; N];
        out.copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self, written: usize) -> Result<u32, XpressError> {
        Ok(u32::from(self.take::<1>(written)?[0]))
    }
    fn u16(&mut self, written: usize) -> Result<u32, XpressError> {
        Ok(u32::from(u16::from_le_bytes(self.take::<2>(written)?)))
    }
    fn u32(&mut self, written: usize) -> Result<u32, XpressError> {
        Ok(u32::from_le_bytes(self.take::<4>(written)?))
    }
}

/// Bit window: the next bits at the top of `bits`, `extra` of them
/// beyond the first 16 still valid.
struct Bits {
    bits: u32,
    extra: i32,
}

impl Bits {
    fn start(input: &mut Input, written: usize) -> Result<Self, XpressError> {
        let hi = input.u16(written)?;
        let lo = input.u16(written)?;
        Ok(Bits {
            bits: (hi << 16) | lo,
            extra: 16,
        })
    }

    fn skip(&mut self, n: u32, input: &mut Input, written: usize) -> Result<(), XpressError> {
        if n == 0 {
            return Ok(());
        }
        self.bits <<= n;
        self.extra -= n as i32;
        if self.extra < 0 {
            let w = input.u16(written)?;
            self.bits |= w << (-self.extra) as u32;
            self.extra += 16;
        }
        Ok(())
    }
}

/// Decompresses `input` into exactly `expected` bytes. The caller checks
/// `expected` against its own limit first; this function only allocates
/// what `expected` says.
pub fn decompress(input: &[u8], expected: usize) -> Result<Decoded, XpressError> {
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut inp = Input {
        data: input,
        pos: 0,
    };
    let mut table = Table::new();
    let mut blocks = 0u32;
    let (mut consumed, mut end) = (0, 0);
    while out.len() < expected {
        let at = inp.pos;
        if input.len().saturating_sub(at) < TABLE_BYTES {
            return Err(XpressError::TableTruncated {
                block: blocks,
                offset: at,
            });
        }
        if !table.build(&input[at..at + TABLE_BYTES]) {
            return Err(XpressError::TableIncomplete {
                block: blocks,
                offset: at,
            });
        }
        inp.pos += TABLE_BYTES;
        blocks += 1;
        let mut bits = Bits::start(&mut inp, out.len())?;
        let block_end = out.len().saturating_add(BLOCK_OUTPUT);
        while out.len() < expected && out.len() < block_end {
            let written = out.len();
            let (sym, len) = table.lookup(bits.bits);
            bits.skip(len, &mut inp, written)?;
            if sym < 256 {
                out.push(sym as u8);
                continue;
            }
            let sym = sym - 256;
            let mut length = u32::from(sym & 15);
            let dist_bits = u32::from(sym >> 4);
            if length == 15 {
                let at = inp.pos;
                let b = inp.u8(written)?;
                length = if b == 255 {
                    let w = inp.u16(written)?;
                    let total = if w == 0 { inp.u32(written)? } else { w };
                    if total < 15 {
                        return Err(XpressError::LengthInvalid {
                            offset: at,
                            value: total,
                        });
                    }
                    total
                } else {
                    b + 15
                };
            }
            let length = length as usize + 3;
            let distance = if dist_bits == 0 {
                1usize
            } else {
                ((bits.bits >> (32 - dist_bits)) as usize) + (1usize << dist_bits)
            };
            bits.skip(dist_bits, &mut inp, written)?;
            if distance > written {
                return Err(XpressError::DistanceBeforeStart { written, distance });
            }
            if written.checked_add(length).is_none_or(|e| e > expected) {
                return Err(XpressError::MatchPastEnd {
                    written,
                    length,
                    expected,
                });
            }
            // Byte by byte: the source may overlap what is being written.
            let from = written - distance;
            for i in 0..length {
                let b = out[from + i];
                out.push(b);
            }
        }
        consumed = inp.pos;
        let (sym, len) = table.lookup(bits.bits);
        end = match sym {
            256 if bits.skip(len, &mut inp, out.len()).is_ok() => inp.pos,
            _ => consumed,
        };
        inp.pos = consumed;
    }
    Ok(Decoded {
        bytes: out,
        blocks,
        consumed,
        end,
    })
}

/// Test-only encoder written from [MS-XCA] 2.1.4.3: every one of the 512
/// symbols gets a 9-bit code, so the table is complete and the code of a
/// symbol is the symbol itself. It produces valid input for the decoder,
/// including long lengths and several blocks.
#[cfg(test)]
pub mod encode {
    use super::{BLOCK_OUTPUT, TABLE_BYTES};

    #[derive(Clone, Copy, Debug)]
    pub enum Token {
        Literal(u8),
        Match { length: usize, distance: usize },
    }

    struct Writer {
        out: Vec<u8>,
        free: u32,
        next: u32,
        slot1: usize,
        slot2: usize,
    }

    impl Writer {
        fn word(&mut self, at: usize, w: u16) {
            self.out[at..at + 2].copy_from_slice(&w.to_le_bytes());
        }
        fn slot(&mut self) -> usize {
            self.out.extend_from_slice(&[0, 0]);
            self.out.len() - 2
        }
        fn start_block(&mut self) {
            self.out.extend(std::iter::repeat_n(0x99u8, TABLE_BYTES));
            self.slot1 = self.slot();
            self.slot2 = self.slot();
            self.free = 16;
            self.next = 0;
        }
        fn bits(&mut self, n: u32, v: u32) {
            if n == 0 {
                return;
            }
            if self.free >= n {
                self.next = (self.next << n) | v;
                self.free -= n;
            } else {
                let rest = n - self.free;
                let w = (self.next << self.free) | (v >> rest);
                let at = self.slot1;
                self.word(at, w as u16);
                self.slot1 = self.slot2;
                self.slot2 = self.slot();
                self.next = v & ((1 << rest) - 1);
                self.free = 16 - rest;
            }
        }
        fn flush(&mut self) {
            let (a, b) = (self.slot1, self.slot2);
            let w = (self.next << self.free) as u16;
            self.word(a, w);
            self.word(b, 0);
        }
    }

    /// Encodes tokens; returns the stream and the output size it decodes to.
    pub fn encode(tokens: &[Token]) -> (Vec<u8>, usize) {
        let mut w = Writer {
            out: Vec::new(),
            free: 16,
            next: 0,
            slot1: 0,
            slot2: 0,
        };
        w.start_block();
        let mut produced = 0usize;
        let mut block_end = BLOCK_OUTPUT;
        for t in tokens {
            if produced >= block_end {
                w.flush();
                w.start_block();
                block_end = produced + BLOCK_OUTPUT;
            }
            match *t {
                Token::Literal(b) => {
                    w.bits(9, u32::from(b));
                    produced += 1;
                }
                Token::Match { length, distance } => {
                    let l = length - 3;
                    let high = usize::BITS - 1 - distance.leading_zeros();
                    let code = l.min(15) as u32;
                    w.bits(9, 256 | (high << 4) | code);
                    if l >= 15 {
                        if l - 15 < 255 {
                            w.out.push((l - 15) as u8);
                        } else if l < 65536 {
                            w.out.push(255);
                            w.out.extend_from_slice(&(l as u16).to_le_bytes());
                        } else {
                            w.out.push(255);
                            w.out.extend_from_slice(&[0, 0]);
                            w.out.extend_from_slice(&(l as u32).to_le_bytes());
                        }
                    }
                    w.bits(high, (distance - (1 << high)) as u32);
                    produced += length;
                }
            }
        }
        // End-of-data symbol 256, then the last bits.
        w.bits(9, 256);
        w.flush();
        (w.out, produced)
    }

    /// Plain decoder of the token list, as the reference for tests.
    pub fn expand(tokens: &[Token]) -> Vec<u8> {
        let mut out = Vec::new();
        for t in tokens {
            match *t {
                Token::Literal(b) => out.push(b),
                Token::Match { length, distance } => {
                    let from = out.len() - distance;
                    for i in 0..length {
                        out.push(out[from + i]);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::encode::{Token, encode, expand};
    use super::*;

    fn table_with(lengths: &[(usize, u8)]) -> Vec<u8> {
        let mut t = vec![0u8; TABLE_BYTES];
        for (sym, len) in lengths {
            let b = &mut t[sym / 2];
            if sym % 2 == 0 {
                *b |= len;
            } else {
                *b |= len << 4;
            }
        }
        t
    }

    /// Hand-built stream, independent of the test encoder: four symbols
    /// of length 2 get canonical codes A=00, B=01, 256=10, 257=11.
    #[test]
    fn hand_built_canonical_codes() {
        let mut s = table_with(&[(65, 2), (66, 2), (256, 2), (257, 2)]);
        // "ABBA" = 00 01 01 00, then zero bits.
        s.extend_from_slice(&[0x00, 0x14, 0x00, 0x00]);
        let d = decompress(&s, 4).unwrap();
        assert_eq!(d.bytes, b"ABBA");
        assert_eq!(d.blocks, 1);
        assert_eq!(d.consumed, 260);
        // "A" then symbol 257: length 1+3, distance 1 = "AAAAA".
        let mut s = table_with(&[(65, 2), (66, 2), (256, 2), (257, 2)]);
        s.extend_from_slice(&[0x00, 0x30, 0x00, 0x00]);
        assert_eq!(decompress(&s, 5).unwrap().bytes, b"AAAAA");
        // Symbol 256 in the middle is a match (length 3, distance 1).
        let mut s = table_with(&[(65, 2), (66, 2), (256, 2), (257, 2)]);
        s.extend_from_slice(&[0x00, 0x18, 0x00, 0x00]); // 00 01 10 00
        assert_eq!(decompress(&s, 5).unwrap().bytes, b"ABBBB");
    }

    #[test]
    fn literals_and_all_short_lengths_and_distances() {
        let mut tokens: Vec<Token> = (0..=255u8).map(Token::Literal).collect();
        for length in 3..=17 {
            tokens.push(Token::Match {
                length,
                distance: 1,
            });
            tokens.push(Token::Match {
                length,
                distance: 200,
            });
        }
        for bits in 0..16u32 {
            // Distances 1, 2..3, 4..7, ... up to 32768..65535.
            let mut body: Vec<Token> = (0..70000u32)
                .map(|i| Token::Literal((i * 7 + i / 13) as u8))
                .collect();
            body.push(Token::Match {
                length: 3,
                distance: (1usize << bits) + ((1usize << bits) - 1) / 2,
            });
            let (s, n) = encode(&body);
            let d = decompress(&s, n).unwrap();
            assert_eq!(d.bytes, expand(&body), "distance bits {bits}");
        }
        let (s, n) = encode(&tokens);
        let d = decompress(&s, n).unwrap();
        assert_eq!(d.bytes, expand(&tokens));
        assert_eq!(d.blocks, 1);
    }

    #[test]
    fn long_lengths_byte_word_and_dword() {
        for length in [
            18, 19, 100, 272, 273, 274, 1000, 65537, 65538, 65539, 200_000,
        ] {
            let tokens = vec![
                Token::Literal(b'x'),
                Token::Literal(b'y'),
                Token::Match {
                    length,
                    distance: 2,
                },
                Token::Literal(b'z'),
            ];
            let (s, n) = encode(&tokens);
            let d = decompress(&s, n).unwrap();
            assert_eq!(d.bytes, expand(&tokens), "length {length}");
        }
    }

    #[test]
    fn several_blocks_and_matches_across_blocks() {
        let mut tokens = Vec::new();
        let mut x = 0x1234_5678u32;
        let mut produced = 0usize;
        while produced < 300_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            if produced > 70_000 && x.is_multiple_of(5) {
                let length = 3 + (x as usize >> 8) % 600;
                let distance = 1 + (x as usize >> 4) % 65_000;
                tokens.push(Token::Match { length, distance });
                produced += length;
            } else {
                tokens.push(Token::Literal(x as u8));
                produced += 1;
            }
        }
        let (s, n) = encode(&tokens);
        let d = decompress(&s, n).unwrap();
        assert_eq!(d.bytes, expand(&tokens));
        assert!(d.blocks >= 4, "blocks {}", d.blocks);
    }

    #[test]
    fn errors_are_controlled() {
        let tokens: Vec<Token> = b"SCCA prefetch sample".map(Token::Literal).to_vec();
        let (s, n) = encode(&tokens);
        // Table cut short.
        assert_eq!(
            decompress(&s[..200], n).unwrap_err(),
            XpressError::TableTruncated {
                block: 0,
                offset: 0
            }
        );
        // Bit stream cut short.
        let e = decompress(&s[..262], n).unwrap_err();
        assert_eq!(e.code(), "input_truncated");
        // More output promised than the data holds: the stream runs out
        // or a second table is missing.
        let e = decompress(&s, n + 70_000).unwrap_err();
        assert!(
            matches!(e.code(), "input_truncated" | "table_truncated"),
            "{e}"
        );
        // Incomplete code: no symbol, one symbol, and too many symbols.
        let mut bad = s.clone();
        bad[..TABLE_BYTES].fill(0);
        assert_eq!(decompress(&bad, n).unwrap_err().code(), "table_incomplete");
        let mut one = table_with(&[(65, 1)]);
        one.extend_from_slice(&[0; 8]);
        assert_eq!(decompress(&one, 1).unwrap_err().code(), "table_incomplete");
        let mut over = table_with(&[(65, 1), (66, 1), (67, 1)]);
        over.extend_from_slice(&[0; 8]);
        assert_eq!(decompress(&over, 1).unwrap_err().code(), "table_incomplete");
        // A match before the first byte.
        let (s, n) = encode(&[Token::Match {
            length: 3,
            distance: 1,
        }]);
        assert_eq!(
            decompress(&s, n).unwrap_err(),
            XpressError::DistanceBeforeStart {
                written: 0,
                distance: 1
            }
        );
        // A match past the promised size.
        let tokens = [
            Token::Literal(1),
            Token::Match {
                length: 10,
                distance: 1,
            },
        ];
        let (s, _) = encode(&tokens);
        assert_eq!(
            decompress(&s, 5).unwrap_err(),
            XpressError::MatchPastEnd {
                written: 1,
                length: 10,
                expected: 5
            }
        );
        // A 16-bit length below 15.
        let mut s = table_with(&[(65, 1), (256 + 15, 1)]);
        // "A" (0), then symbol 271 (1): length 15 + byte.
        s.extend_from_slice(&[0x00, 0x40, 0x00, 0x00, 255, 3, 0]);
        let e = decompress(&s, 40).unwrap_err();
        assert_eq!(
            e,
            XpressError::LengthInvalid {
                offset: 260,
                value: 3
            }
        );
        assert!(e.to_string().contains("less than 15"));
        // Nothing to decompress needs no input.
        assert_eq!(decompress(&[], 0).unwrap().bytes, Vec::<u8>::new());
    }
}
