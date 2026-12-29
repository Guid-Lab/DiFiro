//! RAW-10. One synthetic NTFS compression unit with one contiguous extent.
//! MS-XCA 10.0 §2.5. Each LZNT1 chunk has its own dictionary.
use super::{SIZE, dword, quad, word};
use crate::{Result, ensure, hash};
use serde::Serialize;
use std::ops::Range;

const CHUNK: usize = 4096;
const LIMIT: usize = 16 * SIZE;
const HEADER: &str = "RAW [compression] Compression unit layout does not match";
const LIMIT_ERROR: &str = "RAW [compression_limit] Decompression limit exceeded";
const LENGTH: &str = "RAW [compression_size] LZNT1 data length does not match";
const FORMAT: &str = "RAW [lznt1] Damaged LZNT1 block";

#[derive(Debug, Serialize)]
pub struct Compressed {
    pub attribute_offset_in_record: usize,
    pub attribute_bytes: usize,
    pub instance: u16,
    pub algorithm: &'static str,
    pub limit_bytes: usize,
    pub lcn: usize,
    pub offset_in_volume: usize,
    pub allocated_bytes: usize,
    pub allocated_sha256: String,
    pub encoded_bytes: usize,
    pub encoded_sha256: String,
    pub chunks: usize,
    pub value_bytes: usize,
    pub value_sha256: String,
}

/// Expands one chunk and gives the number of bytes it holds.
fn expand(mut input: &[u8], output: &mut [u8]) -> Result<usize> {
    let mut pos = 0usize;
    while let Some((&flags, rest)) = input.split_first() {
        input = rest;
        ensure(!input.is_empty(), FORMAT)?;
        for bit in 0..8 {
            if input.is_empty() {
                ensure(flags >> bit == 0, FORMAT)?;
                break;
            }
            if flags & (1 << bit) == 0 {
                ensure(pos < output.len(), LENGTH)?;
                output[pos] = input[0];
                pos += 1;
                input = &input[1..];
            } else {
                ensure(input.len() >= 2 && pos > 0, FORMAT)?;
                let token = usize::from(word(input, 0));
                input = &input[2..];
                // At exactly 16 produced bytes four bits still suffice
                // for a distance minus one. Switch widths at 17, 33, ...
                let mut shift = 12;
                while pos > (1 << (16 - shift)) {
                    shift -= 1;
                }
                let distance = 1 + (token >> shift);
                let length = 3 + (token & ((1 << shift) - 1));
                ensure(distance <= pos, FORMAT)?;
                ensure(length <= output.len() - pos, LENGTH)?;
                for _ in 0..length {
                    output[pos] = output[pos - distance];
                    pos += 1;
                }
            }
        }
    }
    Ok(pos)
}

/// One compression unit of a live volume. What the chunks leave out is zero.
pub(crate) fn unit(data: &[u8], output: &mut [u8]) -> Result<()> {
    let mut rest = data;
    for block in output.chunks_mut(CHUNK) {
        if rest.len() < 2 || word(rest, 0) == 0 {
            break;
        }
        let h = word(rest, 0);
        ensure(h & 0x7000 == 0x3000, FORMAT)?;
        let n = 1 + usize::from(h & 0xfff);
        ensure(n <= rest.len() - 2, LENGTH)?;
        let payload = &rest[2..2 + n];
        if h & 0x8000 == 0 {
            ensure(n <= block.len(), LENGTH)?;
            block[..n].copy_from_slice(payload);
        } else {
            expand(payload, block)?;
        }
        rest = &rest[2 + n..];
    }
    Ok(())
}

fn decode(data: &[u8], output: &mut [u8]) -> Result<usize> {
    ensure(!output.is_empty() && output.len() <= LIMIT, LIMIT_ERROR)?;
    let mut rest = data;
    for block in output.chunks_mut(CHUNK) {
        ensure(rest.len() >= 2, LENGTH)?;
        let h = word(rest, 0);
        ensure(h & 0x7000 == 0x3000, FORMAT)?;
        let n = 1 + usize::from(h & 0xfff);
        ensure(n <= rest.len() - 2, LENGTH)?;
        let payload = &rest[2..2 + n];
        if h & 0x8000 == 0 {
            ensure(n == block.len(), LENGTH)?;
            block.copy_from_slice(payload);
        } else {
            ensure(expand(payload, block)? == block.len(), LENGTH)?;
        }
        rest = &rest[2 + n..];
    }
    // Lab images use only zero padding to the next cluster boundary.
    ensure(rest.len() < SIZE && rest.iter().all(|&b| b == 0), LENGTH)?;
    Ok(data.len() - rest.len())
}

impl Compressed {
    pub(super) fn read(
        a: &[u8],
        offset: usize,
        volume: &[u8],
        table: Range<usize>,
    ) -> Result<Self> {
        ensure(
            a.len() == 80
                && dword(a, 0) == 128
                && dword(a, 4) == 80
                && a[8..14] == [1, 0, 0, 0, 1, 0]
                && quad(a, 16) == 0
                && quad(a, 24) == 15
                && word(a, 32) == 72
                && word(a, 34) == 4
                && quad(a, 40) == LIMIT as u64,
            HEADER,
        )?;
        let size = quad(a, 48);
        ensure(size <= LIMIT as u64, LIMIT_ERROR)?;
        ensure(size > 0 && quad(a, 56) == size, LENGTH)?;
        // One positive single-byte displacement, followed by the unallocated
        // remainder. The latter is not a request to append logical zeroes.
        let count = usize::from(a[73]);
        let lcn = usize::from(a[74]);
        ensure(
            a[72] == 17
                && (1..16).contains(&count)
                && (1..128).contains(&lcn)
                && a[75] == 1
                && usize::from(a[76]) == 16 - count
                && a[77..] == [0; 3]
                && quad(a, 64) == (count * SIZE) as u64,
            HEADER,
        )?;
        ensure(
            lcn + count <= volume.len() / SIZE && (lcn + count <= table.start || lcn >= table.end),
            HEADER,
        )?;
        let stored = &volume[lcn * SIZE..(lcn + count) * SIZE];
        let value = &mut [0u8; LIMIT][..size as usize];
        let used = decode(stored, value)?;
        Ok(Self {
            attribute_offset_in_record: offset,
            attribute_bytes: a.len(),
            instance: word(a, 14),
            algorithm: "LZNT1",
            limit_bytes: LIMIT,
            lcn,
            offset_in_volume: lcn * SIZE,
            allocated_bytes: stored.len(),
            allocated_sha256: hash(stored),
            encoded_bytes: used,
            encoded_sha256: hash(&stored[..used]),
            chunks: value.len().div_ceil(CHUNK),
            value_bytes: value.len(),
            value_sha256: hash(value),
        })
    }

    pub(super) fn text(&self) -> String {
        format!(
            "\r\nUnnamed $DATA no. {} · LZNT1 · limit {} B · blocks {}\r\nLCN {} · from {} B in the volume · allocation {} B · SHA-256 {}\r\nStored without padding {} B · SHA-256 {}\r\nDecompressed {} B · SHA-256 {}\r\nOne compression unit was checked. Directory indexes were not checked.",
            self.instance,
            self.limit_bytes,
            self.chunks,
            self.lcn,
            self.offset_in_volume,
            self.allocated_bytes,
            self.allocated_sha256,
            self.encoded_bytes,
            self.encoded_sha256,
            self.value_bytes,
            self.value_sha256
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::{FileReference, Geometry, Lookup, Mode, tests::fixture};
    use super::*;
    use crate::raw::Reference;

    const RECORD: usize = 20 * SIZE;
    const ATTR: usize = RECORD + 160;
    const START: usize = 22 * SIZE;

    fn image() -> Vec<u8> {
        let mut v = fixture("same");
        v[RECORD + 24..RECORD + 28].copy_from_slice(&248u32.to_le_bytes());
        let a = &mut v[ATTR..ATTR + 80];
        a.fill(0);
        a[0] = 128;
        a[4] = 80;
        a[8] = 1;
        a[12] = 1;
        a[14] = 1;
        a[24] = 15;
        a[32] = 72;
        a[34] = 4;
        for i in [40, 48, 56] {
            a[i + 1] = 64;
        }
        a[65] = 4;
        a[72..78].copy_from_slice(&[17, 1, 22, 1, 15, 0]);
        v[ATTR + 80..ATTR + 84].fill(255);
        for i in 0..4 {
            let at = START + 6 * i;
            v[at..at + 6].copy_from_slice(&[3, 0xb0, 2, 65 + i as u8, 0xfc, 15]);
        }
        v
    }

    fn lookup(v: &[u8], sequence: u16) -> Result<Lookup> {
        let g = Geometry::check(
            v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )?;
        Lookup::find(
            v,
            &g,
            "A/same",
            Mode::Runs(FileReference {
                record: 18,
                sequence,
            }),
        )
    }

    #[test]
    fn sizes_do_not_mistake_compression_for_logical_zeros() {
        let mut v = image();
        let inspect = |v: &[u8]| {
            let g = Geometry::check(
                v,
                0,
                Reference {
                    sector_bytes: 512,
                    cluster_bytes: 1024,
                },
            )?;
            Lookup::find(
                v,
                &g,
                "A/same",
                Mode::Sizes(FileReference {
                    record: 18,
                    sequence: 1,
                }),
            )
        };
        let hit = inspect(&v).unwrap();
        let info = hit.sizes.unwrap();
        assert_eq!(info.logical_bytes, LIMIT);
        assert_eq!(info.allocated_cluster_bytes, 1024);
        assert_eq!(info.stored_bytes, 24);
        assert_eq!(info.cluster_padding_bytes, 1000);
        assert_eq!(info.logical_zero_bytes, 0);
        v[START + 24] = 1;
        assert!(inspect(&v).is_err());
    }

    #[test]
    fn exact_limit_and_distinct_source_digests() {
        let v = image();
        let hit = lookup(&v, 1).unwrap();
        let c = hit.compressed.as_ref().unwrap();
        assert_eq!(
            c.value_sha256,
            hash(
                &[
                    vec![65; CHUNK],
                    vec![66; CHUNK],
                    vec![67; CHUNK],
                    vec![68; CHUNK]
                ]
                .concat()
            )
        );
        assert_eq!(c.allocated_sha256, hash(&v[START..START + SIZE]));
        assert_eq!(c.encoded_sha256, hash(&v[START..START + 24]));
        assert_eq!(c.chunks, 4);
        assert!(hit.stream.is_none() && hit.text().contains(&c.value_sha256));
        assert!(lookup(&v, 2).is_err());
    }

    #[test]
    fn malformed_extent_or_size_gives_no_result() {
        let v = image();
        for (index, b) in [
            (8, 0),
            (12, 0),
            (24, 16),
            (32, 64),
            (34, 3),
            (41, 32),
            (48, 1),
            (55, 255),
            (57, 63),
            (65, 8),
            (72, 1),
            (73, 16),
            (74, 21),
            (74, 24),
            (74, 255),
            (76, 16),
            (77, 1),
        ] {
            let mut bad = v.clone();
            bad[ATTR + index] = b;
            assert!(lookup(&bad, 1).is_err(), "field {index}");
        }
        for (index, b) in [
            (0, 255),
            (1, 0x80),
            (2, 1),
            (4, 253),
            (4, 251),
            (6, 2),
            (8, 3),
            (24, 1),
            (SIZE - 1, 1),
        ] {
            let mut bad = v.clone();
            bad[START + index] = b;
            assert!(lookup(&bad, 1).is_err(), "byte {index}");
        }
    }

    #[test]
    fn partial_final_chunk_and_truncations() {
        let data = [3, 0xb0, 2, 97, 0xfc, 15, 2, 0x30, 9, 8, 7];
        let mut out = [0; CHUNK + 3];
        for i in 0..data.len() {
            assert!(decode(&data[..i], &mut out).is_err());
        }
        assert_eq!(decode(&data, &mut out).unwrap(), data.len());
        assert_eq!(out[..CHUNK], [97; CHUNK]);
        assert_eq!(out[CHUNK..], [9, 8, 7]);
        assert!(decode(&data, &mut [0; LIMIT + 1]).is_err());
        assert!(decode(&data, &mut [0; CHUNK]).is_err());
        assert!(decode(&data, &mut [0; CHUNK + 2]).is_err());
    }

    #[test]
    fn variable_distance_and_overlapping_copy() {
        let mut data = *b"\x00abcdefgh\x00ijklmnop\x02q\x00\x80";
        let mut out = [0; 20];
        expand(&data, &mut out).unwrap();
        assert_eq!(&out, b"abcdefghijklmnopqabc");
        data[20] = 0x88;
        assert!(expand(&data, &mut out).is_err());
        let mut out = [0; 9];
        expand(&[4, 97, 98, 4, 16], &mut out).unwrap();
        assert_eq!(&out, b"ababababa");
        for bad in [
            &[0][..],
            &[2, 97, 0],
            &[1, 0, 0],
            &[0x80, 97],
            &[2, 97, 0, 16],
        ] {
            assert!(expand(bad, &mut [0; 1]).is_err());
        }
    }
}
