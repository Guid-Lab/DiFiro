//! Plain LZ77 decompression ("XPRESS" without Huffman coding), used by the
//! engine for long values and wide tagged columns.
//!
//! Format source: Microsoft, [MS-XCA] Xpress Compression Algorithm, section
//! 2.4.4 (plain LZ77 decompression processing), learn.microsoft.com. Written
//! from the description, no code was copied.
use super::{u16_at, u32_at};

/// Decompresses `d` into exactly `size` bytes; none when the input is damaged.
pub fn decompress(d: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let (mut i, mut flags, mut bits) = (0usize, 0u32, 0u32);
    let mut half: Option<usize> = None;
    while out.len() < size {
        if bits == 0 {
            d.get(i..i + 4)?;
            flags = u32_at(d, i);
            i += 4;
            bits = 32;
        }
        bits -= 1;
        if flags >> bits & 1 == 0 {
            out.push(*d.get(i)?);
            i += 1;
            continue;
        }
        d.get(i..i + 2)?;
        let pair = u16_at(d, i) as usize;
        i += 2;
        let distance = (pair >> 3) + 1;
        let mut length = pair & 7;
        if length == 7 {
            length = match half.take() {
                Some(at) => (d[at] >> 4) as usize,
                None => {
                    half = Some(i);
                    i += 1;
                    (*d.get(i - 1)? & 15) as usize
                }
            };
            if length == 15 {
                length = *d.get(i)? as usize;
                i += 1;
                if length == 255 {
                    d.get(i..i + 2)?;
                    length = u16_at(d, i) as usize;
                    i += 2;
                    if length == 0 {
                        d.get(i..i + 4)?;
                        length = u32_at(d, i) as usize;
                        i += 4;
                    }
                    length = length.checked_sub(15 + 7)?;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        let from = out.len().checked_sub(distance)?;
        if length > size - out.len() {
            return None;
        }
        for k in 0..length {
            out.push(out[from + k]);
        }
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod build {
    /// Literals only: a flag word of zeros before every 32 bytes.
    pub fn literals(d: &[u8]) -> Vec<u8> {
        d.chunks(32)
            .flat_map(|c| [&[0u8; 4][..], c].concat())
            .collect()
    }

    /// `n` equal bytes (26 to 279): one literal and one match.
    pub fn run(byte: u8, n: usize) -> Vec<u8> {
        let mut out = 0x7fff_ffffu32.to_le_bytes().to_vec();
        out.extend([byte, 7, 0, 0x0f, (n - 1 - 3 - 7 - 15) as u8]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_examples_of_the_specification() {
        let plain = b"abcdefghijklmnopqrstuvwxyz";
        let mut packed = 0x3fu32.to_le_bytes().to_vec();
        packed.extend(plain);
        assert_eq!(decompress(&packed, 26).unwrap(), plain);
        // 300 bytes "abcabc…": three literals and one long match.
        let packed = [
            0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
        ];
        let plain: Vec<u8> = b"abc".iter().copied().cycle().take(300).collect();
        assert_eq!(decompress(&packed, 300).unwrap(), plain);
    }

    #[test]
    fn two_lengths_share_one_byte() {
        // One literal and two matches of 3 + 7 + 2 and 3 + 7 + 5 bytes, distance 1.
        let flags = 0b0110_0000u32 << 24;
        let mut packed = flags.to_le_bytes().to_vec();
        packed.extend([b'a', 7, 0, 0x52, 7, 0]);
        assert_eq!(decompress(&packed, 28).unwrap(), vec![b'a'; 28]);
        assert_eq!(decompress(&build::run(b'z', 40), 40).unwrap(), [b'z'; 40]);
    }

    #[test]
    fn damaged_input_gives_nothing() {
        assert_eq!(decompress(&[], 1), None);
        assert_eq!(decompress(&[0, 0, 0, 0x80, 0, 0], 3), None);
        let packed = build::literals(b"abcdef");
        assert_eq!(decompress(&packed, 6).unwrap(), b"abcdef");
        assert_eq!(decompress(&packed, 7), None);
        assert_eq!(decompress(&packed[..8], 6), None);
    }
}
