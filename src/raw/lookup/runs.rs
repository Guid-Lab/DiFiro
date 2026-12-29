//! RAW-06 and RAW-08. One fully initialized, unnamed, nonresident DATA attribute.
//! Microsoft Learn, ATTRIBUTE_RECORD_HEADER (NTFS 3), mapping pairs.
//! Lab layout only. Only explicit sparse runs contribute logical zeros.
use super::{SIZE, dword, quad, word};
use crate::{Error, Result, ensure, hash};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ops::Range;

const HEADER: &str = "RAW [runs] One supported non-resident data attribute is required";
const LENGTH: &str = "RAW [run_size] Inconsistent data size or cluster allocation";
const PAIR: &str = "RAW [mapping] Invalid cluster run encoding or missing end of list";
const RANGE: &str = "RAW [run_range] Run extends beyond the volume data area";
const OVERLAP: &str = "RAW [overlap] Run occupies clusters of the MFT or another run";

#[derive(Debug, Serialize)]
pub struct Run {
    pub vcn: usize,
    pub lcn: Option<usize>,
    pub clusters: usize,
    pub offset_in_volume: Option<usize>,
    pub value_bytes: usize,
    pub value_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Stream {
    pub attribute_offset_in_record: usize,
    pub attribute_bytes: usize,
    pub instance: u16,
    pub allocated_bytes: usize,
    pub value_bytes: usize,
    pub value_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hole_bytes: Option<usize>,
    pub fragmented: bool,
    pub runs: Vec<Run>,
}

fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

fn signed(bytes: &mut &[u8], width: usize) -> Result<i64> {
    ensure((1..=8).contains(&width) && width <= bytes.len(), PAIR)?;
    let (field, rest) = bytes.split_at(width);
    *bytes = rest;
    let mut extended = if field[width - 1] & 128 == 0 {
        [0; 8]
    } else {
        [255; 8]
    };
    extended[..width].copy_from_slice(field);
    Ok(i64::from_le_bytes(extended))
}

// Do not allocate a buffer sized by a mapping pair. Hash just the logical
// part of the hole, never the tail beyond EOF.
fn hash_hole(mut bytes: usize, whole: &mut Sha256) -> String {
    const ZERO: [u8; SIZE] = [0; SIZE];
    let mut part = Sha256::new();
    while bytes > 0 {
        let n = bytes.min(SIZE);
        part.update(&ZERO[..n]);
        whole.update(&ZERO[..n]);
        bytes -= n;
    }
    format!("{:x}", part.finalize())
}

impl Stream {
    // volume excludes the backup sector. The table check fixes cluster size
    // to SIZE. Reject any allocation in the partial cluster at the end.
    pub(super) fn read(
        a: &[u8],
        offset: usize,
        volume: &[u8],
        table: Range<usize>,
    ) -> Result<Self> {
        ensure(a.len() >= 72, HEADER)?;
        let sparse = word(a, 12) == 0x8000;
        let header = if sparse { 72 } else { 64 };
        ensure(
            a.len() >= header + 8
                && dword(a, 0) == 128
                && a[8] == 1
                && a[9] == 0
                && (sparse || word(a, 12) == 0)
                && quad(a, 16) == 0
                && usize::from(word(a, 32)) == header
                && word(a, 34) == 0,
            HEADER,
        )?;
        let alloc = quad(a, 40);
        let size = quad(a, 48);
        ensure(
            size > 0
                && size <= crate::raw::MAX_IMAGE as u64
                && quad(a, 56) == size
                && alloc == size.next_multiple_of(SIZE as u64)
                && (sparse || alloc <= volume.len() as u64)
                && quad(a, 24) == alloc / SIZE as u64 - 1,
            LENGTH,
        )?;
        let value_bytes = size as usize;
        let logical_clusters = alloc as usize / SIZE;
        let mut allocated_bytes = 0;
        let mut hole_bytes = 0;
        let mut pairs = &a[header..];
        let mut runs: Vec<Run> = Vec::new();
        let mut digest = Sha256::new();
        let mut lcn = 0i64;
        let mut vcn = 0usize;
        let mut fragmented = false;
        loop {
            let (&tag, rest) = pairs.split_first().ok_or_else(|| invalid(PAIR))?;
            pairs = rest;
            if tag == 0 {
                ensure(rest.len() < 8, PAIR)?;
                break;
            }
            let count = signed(&mut pairs, usize::from(tag & 15))?;
            let width = usize::from(tag >> 4);
            // Validate the entire encoded pair before interpreting its size.
            ensure(
                width <= 8 && width <= pairs.len() && (sparse || width != 0),
                PAIR,
            )?;
            ensure(
                count > 0 && count as u64 <= (logical_clusters - vcn) as u64,
                LENGTH,
            )?;
            let clusters = count as usize;
            let take = (clusters * SIZE).min(value_bytes - vcn * SIZE);
            if width == 0 {
                // No displacement field. Keep the last physical LCN for
                // the next pair. An explicit offset resolving to 0 is invalid.
                hole_bytes += take;
                runs.push(Run {
                    vcn,
                    lcn: None,
                    clusters,
                    offset_in_volume: None,
                    value_bytes: take,
                    value_sha256: hash_hole(take, &mut digest),
                });
                vcn += clusters;
                continue;
            }
            let delta = signed(&mut pairs, width)?;
            lcn = lcn.checked_add(delta).ok_or_else(|| invalid(RANGE))?;
            ensure(
                lcn > 0
                    && lcn as u64 <= (volume.len() / SIZE) as u64
                    && lcn as usize + clusters <= volume.len() / SIZE,
                RANGE,
            )?;
            let start = lcn as usize;
            let end = start + clusters;
            ensure(
                (end <= table.start || start >= table.end)
                    && runs
                        .iter()
                        .all(|r| r.lcn.is_none_or(|p| end <= p || start >= p + r.clusters)),
                OVERLAP,
            )?;
            fragmented |= runs
                .iter()
                .rev()
                .find_map(|r| r.lcn.map(|p| p + r.clusters))
                .is_some_and(|previous_end| previous_end != start);
            allocated_bytes += clusters * SIZE;
            let offset_in_volume = start * SIZE;
            let part = &volume[offset_in_volume..offset_in_volume + take];
            digest.update(part);
            runs.push(Run {
                vcn,
                lcn: Some(start),
                clusters,
                offset_in_volume: Some(offset_in_volume),
                value_bytes: take,
                value_sha256: hash(part),
            });
            vcn += clusters;
        }
        ensure(vcn == logical_clusters, LENGTH)?;
        if sparse {
            ensure(quad(a, 64) == allocated_bytes as u64, LENGTH)?;
        }
        Ok(Self {
            attribute_offset_in_record: offset,
            attribute_bytes: a.len(),
            instance: word(a, 14),
            allocated_bytes,
            value_bytes,
            value_sha256: format!("{:x}", digest.finalize()),
            hole_bytes: sparse.then_some(hole_bytes),
            fragmented,
            runs,
        })
    }

    pub(super) fn text(&self) -> String {
        let layout = if self.fragmented {
            "fragmented"
        } else {
            "contiguous"
        };
        let mut s = format!(
            "Unnamed $DATA no. {} · layout {} · allocation {} B · data {} B\r\nData SHA-256 {}",
            self.instance, layout, self.allocated_bytes, self.value_bytes, self.value_sha256
        );
        if let Some(n) = self.hole_bytes {
            s.push_str(&format!("\r\nSparse file · holes {n} B · the data checksum includes logical zeros. Layout refers to allocated clusters."));
        }
        for r in &self.runs {
            let (Some(lcn), Some(offset)) = (r.lcn, r.offset_in_volume) else {
                s.push_str(&format!(
                    "\r\nVCN {} → hole · clusters {} · logical zeros {} B · SHA-256 {}",
                    r.vcn, r.clusters, r.value_bytes, r.value_sha256
                ));
                continue;
            };
            s.push_str(&format!(
                "\r\nVCN {} → LCN {} · clusters {} · from {} B in the volume · data {} B · SHA-256 {}",
                r.vcn, lcn, r.clusters, offset, r.value_bytes, r.value_sha256
            ));
        }
        s.push_str("\r\nThe allocation bitmap and directory indexes were not checked.");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn attribute(pairs: &[u8], n: usize) -> Vec<u8> {
        let len = (64 + pairs.len()).next_multiple_of(8);
        let mut a = vec![0; len];
        a[0] = 128;
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[8] = 1;
        a[32] = 64;
        let alloc = n.next_multiple_of(SIZE);
        for (p, x) in [(24, alloc / SIZE - 1), (40, alloc), (48, n), (56, n)] {
            a[p..p + 8].copy_from_slice(&(x as u64).to_le_bytes());
        }
        a[64..64 + pairs.len()].copy_from_slice(pairs);
        a
    }
    fn check(a: &[u8]) -> Result<Stream> {
        Stream::read(a, 160, &vec![0; 300 * SIZE + 512], 2..22)
    }

    fn sparse(pairs: &[u8], n: usize, physical: usize) -> Vec<u8> {
        let mut a = attribute(pairs, n);
        a.splice(64..64, (physical as u64).to_le_bytes());
        a[4] = a.len() as u8;
        a[13] = 128;
        a[32] = 72;
        a
    }

    #[test]
    fn sizes_distinguish_partial_holes_from_physical_padding() {
        use super::super::Sizes;
        let volume = vec![0; 24 * SIZE];
        for (pairs, allocated, holes, padding) in [
            (&[1, 3, 0][..], 0, 2049, 0),
            (&[17, 2, 22, 1, 1, 0], 2048, 1, 0),
            (&[1, 1, 17, 2, 22, 0], 2048, 1024, 1023),
            (&[17, 1, 23, 1, 1, 17, 1, 255, 0], 2048, 1024, 1023),
        ] {
            let mut a = sparse(pairs, 2049, allocated);
            let info = Sizes::read(&a, 160, &volume, 2..22).unwrap();
            assert_eq!(info.logical_zero_bytes, holes);
            assert_eq!(info.logical_bytes, 2049);
            assert_eq!(info.stored_bytes, 2049 - holes);
            assert_eq!(info.allocated_cluster_bytes, allocated);
            assert_eq!(info.cluster_padding_bytes, padding);
            a[65] ^= 4;
            assert!(Sizes::read(&a, 160, &volume, 2..22).is_err());
        }
    }

    #[test]
    fn sizes_reject_overlaps_and_inconsistent_logical_lengths() {
        use super::super::Sizes;
        let volume = vec![0; 24 * SIZE];
        let good = attribute(&[17, 2, 22, 0], 1025);
        for at in [16, 24, 40, 48, 56, 65, 66] {
            let mut a = good.clone();
            a[at] ^= 1;
            assert!(Sizes::read(&a, 160, &volume, 2..22).is_err(), "{at}");
        }
        for pairs in [&[17, 1, 22, 17, 1, 0, 0][..], &[17, 2, 21, 0]] {
            assert!(Sizes::read(&attribute(pairs, 1025), 160, &volume, 2..22).is_err());
        }
    }

    #[test]
    fn sparse_hole_keeps_previous_lcn_and_does_not_read_cluster_zero() {
        let a = sparse(&[17, 1, 23, 1, 2, 17, 1, 255, 0], 3073, 2048);
        let mut volume = vec![37; 24 * SIZE];
        volume[22 * SIZE] = 99;
        let s = Stream::read(&a, 160, &volume, 2..22).unwrap();
        let mut expected = vec![37; SIZE];
        expected.resize(3 * SIZE, 0);
        expected.push(99);
        assert_eq!(s.value_sha256, hash(&expected));
        assert_eq!(s.hole_bytes, Some(2048));
        assert_eq!(s.allocated_bytes, 2048);
        assert_eq!(s.runs[1].value_sha256, hash(&[0; 2048]));
        assert_eq!(s.runs[1].lcn, None);
        assert_eq!(s.runs[1].offset_in_volume, None);
        assert_eq!(s.runs[2].lcn, Some(22));
        assert_eq!(s.runs[2].vcn, 3);
        assert!(s.fragmented);
        assert!(s.text().contains("hole"));
        assert!(Stream::read(&a, 160, &volume[..24 * SIZE - 1], 2..22).is_err());
    }

    #[test]
    fn sparse_zeros_and_physical_zeros_have_different_provenance() {
        let hole = check(&sparse(&[1, 2, 0], 1025, 0)).unwrap();
        let disk = check(&sparse(&[17, 2, 22, 0], 1025, 2048)).unwrap();
        let normal = check(&attribute(&[17, 2, 22, 0], 1025)).unwrap();
        assert_eq!(hole.value_sha256, hash(&[0; 1025]));
        assert_eq!(hole.value_sha256, disk.value_sha256);
        assert_eq!(hole.hole_bytes, Some(1025));
        assert_eq!(disk.hole_bytes, Some(0));
        assert_eq!(normal.hole_bytes, None);
        assert_eq!(disk.runs[0].offset_in_volume, Some(22 * SIZE));
        assert!(
            serde_json::to_value(&normal)
                .unwrap()
                .get("hole_bytes")
                .is_none()
        );
        let ends = check(&sparse(&[1, 1, 17, 1, 22, 1, 1, 0], 2049, 1024)).unwrap();
        assert_eq!(ends.hole_bytes, Some(1025));
        assert_eq!(ends.runs[2].value_sha256, hash(&[0]));
    }

    #[test]
    fn sparse_rejects_bad_allocation_missing_data_and_ambiguous_pairs() {
        for a in [
            sparse(&[1, 2, 0], 1025, 1024),
            sparse(&[1, 1, 0], 1025, 0),
            sparse(&[1, 0, 0], 1025, 0),
            sparse(&[17, 2, 0, 0], 1025, 0),
            sparse(&[17, 1, 22, 1, 1, 17, 1, 234, 0], 3072, 2048),
            sparse(&[17, 1, 22, 1, 1, 17, 1, 0, 0], 3072, 2048),
            sparse(&[17, 1, 22, 1, 1, 17, 1, 255, 0], 3072, 2048),
            sparse(&[18, 45, 1, 22, 0], 301 * SIZE, 301 * SIZE),
            sparse(&[3, 1, 0, 1, 0], crate::raw::MAX_IMAGE + 1, 0),
        ] {
            assert!(check(&a).is_err());
        }
        let good = sparse(&[1, 1, 0], 99, 0);
        for n in 0..good.len() {
            assert!(check(&good[..n]).is_err());
        }
        for i in [12, 13, 32, 34, 40, 56, 64, 71] {
            let mut a = good.clone();
            a[i] ^= 1;
            assert!(check(&a).is_err());
        }
    }

    #[test]
    fn signed_displacements_unsigned_bounds_and_logical_order() {
        let mut volume = vec![0; 300 * SIZE];
        let a = attribute(&[0x21, 2, 0x2a, 1, 0x21, 1, 0xec, 0xfe, 0], 2049);
        volume[298 * SIZE..].fill(42);
        volume[22 * SIZE..23 * SIZE].fill(71);
        let s = Stream::read(&a, 160, &volume, 2..22).unwrap();
        assert!(s.fragmented);
        assert_eq!(s.runs[1].lcn, Some(22));
        assert_eq!(s.runs[1].vcn, 2);
        assert_eq!(s.runs[1].value_bytes, 1);
        assert_eq!(s.runs[1].value_sha256, hash(&[71]));
        let mut expected = vec![42; 2048];
        expected.push(71);
        assert_eq!(s.value_sha256, hash(&expected));
    }

    #[test]
    fn adjacent_pairs_and_single_run_are_contiguous() {
        for p in [&[17, 1, 22, 17, 1, 1, 0][..], &[17, 2, 22, 0]] {
            let s = check(&attribute(p, 2048)).unwrap();
            assert!(!s.fragmented);
            assert_eq!(s.value_sha256, hash(&[0; 2048]));
        }
        let s = check(&attribute(&[18, 128, 0, 22, 0], 128 * SIZE)).unwrap();
        assert_eq!(s.runs[0].clusters, 128);
    }

    #[test]
    fn truncated_displacement_is_mapping_error_even_with_zero_count() {
        // RAW-06: last two bytes are a tag and count, no space for delta.
        let a = attribute(&[17, 1, 23, 17, 1, 255, 17, 0], 1307);
        assert!(check(&a).unwrap_err().to_string().contains("[mapping]"));
        let a = sparse(&[17, 1, 23, 17, 1, 255, 17, 0], 1307, 2048);
        assert!(check(&a).unwrap_err().to_string().contains("[mapping]"));
    }

    #[test]
    fn reject_invalid_pairs_truncation_overflow_and_overlap() {
        for p in [
            &[0][..],
            &[17, 0, 22, 0],
            &[17, 1, 22, 0],
            &[17, 3, 22, 0],
            &[17, 2, 0, 0],
            &[17, 2, 1, 0],
            &[17, 2, 21, 0],
            &[17, 2, 255, 0],
            &[33, 2, 43, 1, 0],
            &[17, 1, 22, 17, 1, 0, 0],
            &[17, 1, 22, 17, 1, 255, 0],
            &[17, 1, 22, 17, 1, 234, 0],
            &[1, 2, 0],
            &[16, 22, 0],
            &[25, 2, 22, 0],
            &[145, 2, 22, 0],
            &[17, 2, 22, 17, 1, 1, 0],
            &[81, 2, 22, 0, 0, 0, 0, 0x11],
            &[97, 2, 22, 0, 0, 0, 0, 0],
            &[17, 1, 22, 129, 1, 255, 255, 255, 255, 255, 255, 255, 127, 0],
            &[17, 2, 22, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(check(&attribute(p, 2048)).is_err(), "{p:?}");
        }
    }

    #[test]
    fn reject_incomplete_or_incompatible_headers() {
        let good = attribute(&[17, 2, 22, 0], 1025);
        for p in [0, 8, 9, 12, 13, 16, 24, 32, 34, 40, 48, 55, 56, 63] {
            let mut a = good.clone();
            a[p] ^= 1;
            assert!(check(&a).is_err(), "{p}");
        }
        for n in 0..good.len() {
            assert!(check(&good[..n]).is_err());
        }
    }
}
