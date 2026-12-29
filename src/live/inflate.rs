//! RFC 1950 and 1951: one stream, unpacked within a limit.

const LENGTHS: [(u16, u8); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct Bits<'a> {
    data: &'a [u8],
    held: u32,
    count: u32,
}

impl Bits<'_> {
    fn take(&mut self, n: u32) -> Option<usize> {
        while self.count < n {
            let (&byte, rest) = self.data.split_first()?;
            self.data = rest;
            self.held |= u32::from(byte) << self.count;
            self.count += 8;
        }
        let got = self.held & ((1 << n) - 1);
        self.held >>= n;
        self.count -= n;
        Some(got as usize)
    }

    fn symbol(&mut self, codes: &Codes) -> Option<usize> {
        let (mut code, mut first, mut index) = (0, 0, 0);
        for &count in &codes.counts[1..] {
            code |= self.take(1)?;
            let count = usize::from(count);
            if code < first + count {
                return codes.symbols.get(index + code - first).map(|&s| s.into());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

struct Codes {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Codes {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0; 16];
        for &n in lengths {
            counts[usize::from(n)] += 1;
        }
        counts[0] = 0;
        let mut left = 1i32;
        for &n in &counts[1..] {
            left = (left << 1) - i32::from(n);
            if left < 0 {
                return None;
            }
        }
        let mut symbols: Vec<u16> = (0..lengths.len() as u16)
            .filter(|&s| lengths[usize::from(s)] != 0)
            .collect();
        symbols.sort_by_key(|&s| lengths[usize::from(s)]);
        Some(Self { counts, symbols })
    }
}

fn tables(bits: &mut Bits) -> Option<(Codes, Codes)> {
    let (literals, distances) = (bits.take(5)? + 257, bits.take(5)? + 1);
    let mut short = [0; 19];
    for &at in &ORDER[..bits.take(4)? + 4] {
        short[at] = bits.take(3)? as u8;
    }
    let short = Codes::new(&short)?;
    let mut all: Vec<u8> = Vec::new();
    while all.len() < literals + distances {
        let (value, times) = match bits.symbol(&short)? {
            16 => (*all.last()?, bits.take(2)? + 3),
            17 => (0, bits.take(3)? + 3),
            18 => (0, bits.take(7)? + 11),
            n => (n as u8, 1),
        };
        all.resize(all.len() + times, value);
    }
    let (one, two) = all
        .get(..literals + distances)
        .filter(|a| a.len() == all.len())?
        .split_at(literals);
    Some((Codes::new(one)?, Codes::new(two)?))
}

fn fixed() -> Option<(Codes, Codes)> {
    let mut lengths = [8; 288];
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    Some((Codes::new(&lengths)?, Codes::new(&[5; 30])?))
}

/// The unpacked bytes, only when their number and their checksum are right.
pub fn zlib(data: &[u8], size: usize) -> Option<Vec<u8>> {
    unzlib(data, size).filter(|out| out.len() == size)
}

/// The unpacked bytes with the right checksum, at most `limit` of them.
pub fn unzlib(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let (&[method, flags], rest) = data.split_first_chunk()?;
    if method & 15 != 8
        || flags & 32 != 0
        || !u16::from_be_bytes([method, flags]).is_multiple_of(31)
    {
        return None;
    }
    let (out, taken) = inflate(rest, limit)?;
    let sum = u32::from_be_bytes(*rest.get(taken..)?.first_chunk()?);
    let (a, b) = out.iter().fold((1u32, 0u32), |(a, b), &c| {
        let a = (a + u32::from(c)) % 65521;
        (a, (b + a) % 65521)
    });
    (sum == b << 16 | a).then_some(out)
}

/// The unpacked bytes, at most `size`, and the length of the packed ones.
pub fn inflate(rest: &[u8], size: usize) -> Option<(Vec<u8>, usize)> {
    let mut bits = Bits {
        data: rest,
        held: 0,
        count: 0,
    };
    let mut out: Vec<u8> = Vec::with_capacity(size.min(1 << 16));
    loop {
        let last = bits.take(1)? == 1;
        let codes = match bits.take(2)? {
            0 => {
                (bits.held, bits.count) = (0, 0);
                let (head, rest) = bits.data.split_first_chunk::<4>()?;
                let len = u16::from_le_bytes([head[0], head[1]]);
                if len != !u16::from_le_bytes([head[2], head[3]]) {
                    return None;
                }
                out.extend_from_slice(rest.get(..len.into())?);
                bits.data = &rest[len.into()..];
                None
            }
            1 => Some(fixed()?),
            2 => Some(tables(&mut bits)?),
            _ => return None,
        };
        while let Some((literals, distances)) = &codes {
            match bits.symbol(literals)? {
                256 => break,
                byte @ 0..256 => out.push(byte as u8),
                code => {
                    let &(base, more) = LENGTHS.get(code - 257)?;
                    let len = usize::from(base) + bits.take(more.into())?;
                    let code = bits.symbol(distances)?;
                    let back = match code {
                        0..4 => code + 1,
                        4..30 => {
                            let more = code / 2 - 1;
                            ((2 + code % 2) << more) + 1 + bits.take(more as u32)?
                        }
                        _ => return None,
                    };
                    let from = out.len().checked_sub(back)?;
                    for i in from..from + len {
                        out.push(out[i]);
                    }
                }
            }
            if out.len() > size {
                return None;
            }
        }
        if out.len() > size {
            return None;
        }
        if last {
            break;
        }
    }
    let taken = rest.len() - bits.data.len();
    Some((out, taken))
}

#[cfg(test)]
mod tests {
    use super::{unzlib, zlib};

    /// `zlib.compress(b"".join(b"%x;" % (i * i * i) for i in range(40)), 9)`.
    #[test]
    fn every_kind_of_block_and_a_damaged_one() {
        let text: String = (0..40u32).map(|i| format!("{:x};", i * i * i)).collect();
        let packed =
            b"\x78\xda\x15\x8e\xc9\x11\x04\x31\x08\xc4\x52\x02\x63\x0c\x2e\x45\xe3\x63\x9c\x7f\
            \x08\xcb\xfe\xfa\x21\xa9\x5a\x50\x12\xdd\x74\x21\x2e\xb7\xb6\x07\x4d\x84\x76\x27\
            \xf6\x25\x6e\xc6\x38\x42\x4e\x67\xed\xe4\xb6\x87\x4a\x01\x6a\xa6\xe8\x38\xa5\xac\
            \xb3\xd1\x57\x89\xd6\xdb\xa5\xcd\x99\xb4\x97\x81\x8d\xe2\xec\xca\xa4\xf7\x95\xf4\
            \xf3\x19\xee\x15\xf3\xd7\x9d\x31\x23\x89\xee\x8f\xfc\xf7\xf2\x0c\xa5\xd4\x64\x45\
            \x6c\xf6\xa8\xde\xf1\x5b\xa7\x86\x27\x5f\xec\xe0\x07\x6b\xdc\x2a\xde";
        assert_eq!(zlib(packed, text.len()).unwrap(), text.as_bytes());
        assert_eq!(zlib(packed, text.len() - 1), None);
        for at in [0, 1, 40, packed.len() - 1] {
            let mut bad = packed.to_vec();
            bad[at] ^= 1;
            assert_eq!(zlib(&bad, text.len()), None, "{at}");
        }
        assert_eq!(zlib(&packed[..packed.len() / 2], text.len()), None);
        let fixed = b"\x78\x01\x4b\x4c\x84\x01\x00\x14\xe1\x03\xcb";
        assert_eq!(zlib(fixed, 10).unwrap(), b"aaaaaaaaaa");
        let stored = b"\x78\x01\x01\x03\x00\xfc\xff\x61\x62\x63\x02\x4d\x01\x27";
        assert_eq!(zlib(stored, 3).unwrap(), b"abc");
        assert_eq!(zlib(stored, 4), None);
        assert_eq!(unzlib(stored, 4).unwrap(), b"abc");
        assert_eq!(unzlib(stored, 2), None);
    }
}
