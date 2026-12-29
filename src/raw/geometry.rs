//! RAW-02. Strict synthetic layout: the selected interval ends in one
//! identical backup sector, outside the count in the BPB at 0x28.
//! Field offsets: Microsoft Windows 2000 Resource Kit, table 1.13.
use crate::{Result, ensure, hash};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Reference {
    pub sector_bytes: u64,
    pub cluster_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Geometry {
    pub reference: Reference,
    pub sector_bytes: u64,
    pub sectors_per_cluster: u8,
    pub cluster_bytes: u64,
    pub declared_sectors: u64,
    pub full_clusters: u64,
    pub backup_offset_in_volume: u64,
    pub boot_sector_sha256: String,
}

impl Geometry {
    pub(super) fn check(v: &[u8], offset: u64, reference: Reference) -> Result<Self> {
        ensure(v.len() >= 512, "RAW [short_boot] Sector header missing")?;
        ensure(
            &v[3..11] == b"NTFS    " && v[510..512] == [0x55, 0xaa],
            "RAW [signature] Different OEM name or NTFS sector marker",
        )?;
        let sector_bytes = u64::from(u16::from_le_bytes([v[11], v[12]]));
        ensure(
            matches!(sector_bytes, 512 | 4096),
            "RAW [sector] Unsupported sector size",
        )?;
        let sectors_per_cluster = v[13];
        let cluster_bytes = sector_bytes * u64::from(sectors_per_cluster);
        ensure(
            sectors_per_cluster.is_power_of_two() && cluster_bytes <= 65536,
            "RAW [cluster] Unsupported cluster size",
        )?;
        ensure(
            sector_bytes == reference.sector_bytes,
            "RAW [sector_mismatch] Sector differs from the reference",
        )?;
        ensure(
            cluster_bytes == reference.cluster_bytes,
            "RAW [cluster_mismatch] Cluster differs from the reference",
        )?;
        let length = v.len() as u64;
        ensure(
            offset.is_multiple_of(sector_bytes) && length.is_multiple_of(sector_bytes),
            "RAW [alignment] Boundaries do not align with sector boundaries",
        )?;
        let declared_sectors = u64::from_le_bytes(v[40..48].try_into().unwrap());
        // Compare by division before using untrusted counts as offsets.
        ensure(
            declared_sectors >= u64::from(sectors_per_cluster)
                && declared_sectors == length / sector_bytes - 1,
            "RAW [sector_count] Sector count does not match the range with the copy, or there is no full cluster",
        )?;
        let backup = v.len() - sector_bytes as usize;
        let boot = &v[..sector_bytes as usize];
        ensure(
            boot == &v[backup..],
            "RAW [backup] Boot sector and its copy differ",
        )?;
        Ok(Self {
            reference,
            sector_bytes,
            sectors_per_cluster,
            cluster_bytes,
            declared_sectors,
            full_clusters: declared_sectors / u64::from(sectors_per_cluster),
            backup_offset_in_volume: backup as u64,
            boot_sector_sha256: hash(boot),
        })
    }

    pub(super) fn text(&self, with_analysis: bool) -> String {
        let mut text = format!(
            "Operator reference · sector {} B · cluster {} B\r\nNTFS read · sector {} B · sectors per cluster {} · cluster {} B\r\nSectors per header {} · full clusters {}\r\nMatching sector copy at offset {} B from the start of the range\r\nSector SHA-256 {}",
            self.reference.sector_bytes,
            self.reference.cluster_bytes,
            self.sector_bytes,
            self.sectors_per_cluster,
            self.cluster_bytes,
            self.declared_sectors,
            self.full_clusters,
            self.backup_offset_in_volume,
            self.boot_sector_sha256
        );
        if !with_analysis {
            text.push_str("\r\nOnly the geometry and the sector copy were checked. Other NTFS structures were not assessed.");
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(size: u16, count: u8) -> Vec<u8> {
        let n = usize::from(size);
        let mut v = vec![0; n * 129];
        v[3..11].copy_from_slice(b"NTFS    ");
        v[11..13].copy_from_slice(&size.to_le_bytes());
        v[13] = count;
        v[40] = 128;
        v[510..512].copy_from_slice(&[0x55, 0xaa]);
        v.copy_within(0..n, n * 128);
        v
    }

    fn reference() -> Reference {
        Reference {
            sector_bytes: 512,
            cluster_bytes: 4096,
        }
    }

    #[test]
    fn supported_cluster_encodings_only() {
        for size in [512u16, 4096] {
            for count in 0..=u8::MAX {
                let v = fixture(size, count);
                let bytes = u64::from(size) * u64::from(count);
                let g = Geometry::check(
                    &v,
                    0,
                    Reference {
                        sector_bytes: size.into(),
                        cluster_bytes: bytes,
                    },
                );
                assert_eq!(
                    g.is_ok(),
                    matches!(
                        bytes,
                        512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536
                    )
                );
                if let Ok(g) = g {
                    assert_eq!(g.full_clusters * bytes, 128 * u64::from(size));
                    assert_eq!(g.backup_offset_in_volume, 128 * u64::from(size));
                }
            }
        }
    }

    #[test]
    fn truncated_or_inconsistent_geometry_never_matches() {
        let mut v = fixture(512, 8);
        for n in 0..v.len() {
            assert!(Geometry::check(&v[..n], 0, reference()).is_err());
        }
        assert!(Geometry::check(&v, 1, reference()).is_err());
        for pos in [3, 10, 11, 12, 13, 40, 47, 510, 511, v.len() - 3] {
            v[pos] ^= 1;
            assert!(Geometry::check(&v, 0, reference()).is_err());
            v[pos] ^= 1;
        }
        v[40..48].fill(0xff);
        assert!(Geometry::check(&v, 0, reference()).is_err());
        let v = fixture(4096, 1);
        assert!(
            Geometry::check(
                &v[..512],
                0,
                Reference {
                    sector_bytes: 4096,
                    cluster_bytes: 4096
                }
            )
            .is_err()
        );
    }

    #[test]
    fn range_and_reference_are_bound_to_report() {
        use super::super::Manifest;
        let v = fixture(512, 8);
        let mut image = vec![0; 512];
        image.extend(&v);
        image.push(1);
        let parse = |r| Manifest::inspect("lab.img", "id".into(), &image, 512, v.len() as u64, r);
        let plain = parse(None).unwrap();
        let m = parse(Some(reference())).unwrap();
        assert_eq!(plain.volume_sha256, m.volume_sha256);
        assert_ne!(plain.page().unwrap().1, m.page().unwrap().1);
        let g = m.geometry.unwrap();
        assert_eq!(g.boot_sector_sha256, hash(&image[512..1024]));
        assert_eq!(g.full_clusters, 16);
        assert!(
            parse(Some(Reference {
                sector_bytes: 4096,
                ..reference()
            }))
            .is_err()
        );
        assert!(
            parse(Some(Reference {
                cluster_bytes: 512,
                ..reference()
            }))
            .is_err()
        );
    }
    #[test]
    fn mft_boot_exhausts_codes_and_keeps_raw_geometry_independent() {
        use super::super::Manifest;
        for (size, count, valid) in [
            (512, 8, &[(1, 4096), (244, 4096), (246, 1024)][..]),
            (
                512,
                1,
                &[(2, 1024), (8, 4096), (244, 4096), (246, 1024)][..],
            ),
            (4096, 1, &[(1, 4096), (244, 4096)][..]),
        ] {
            let v = fixture(size, count);
            let mut m = Manifest::inspect(
                "boot.img",
                "id".into(),
                &v,
                0,
                v.len() as u64,
                Some(Reference {
                    sector_bytes: size.into(),
                    cluster_bytes: u64::from(size) * u64::from(count),
                }),
            )
            .unwrap();
            assert!(m.record_size.is_none());
            assert!(!m.page().unwrap().0.contains("record_size"));
            assert!(m.decode_boot(&v[..64]).is_err());
            for code in 0..=u8::MAX {
                let mut field = [0; 65];
                field[64] = code;
                m.record_size = None;
                let decoded = m.decode_boot(&field);
                let expected = valid.iter().find(|(k, _)| *k == code).map(|(_, n)| *n);
                assert_eq!(decoded.is_ok(), expected.is_some(), "{size}/{count}/{code}");
                assert_eq!(m.record_size.as_ref().map(|r| r.record_bytes), expected);
            }
        }
    }

    #[test]
    fn mft_boot_binds_field_to_selected_boot_and_copy() {
        use super::super::Manifest;
        let mut image = vec![0; 512];
        image[64] = 1;
        image.extend(fixture(512, 8));
        let primary = 512 + 64;
        let backup = primary + 128 * 512;
        let parse = |img: &[u8]| {
            Manifest::inspect(
                "boot.img",
                "id".into(),
                img,
                512,
                129 * 512,
                Some(reference()),
            )
        };
        image[primary] = 246;
        assert!(parse(&image).is_err());
        let mut digests = Vec::new();
        for code in [246, 1, 244] {
            image[primary] = code;
            image[backup] = code;
            let mut m = parse(&image).unwrap();
            let original = m.page().unwrap().1;
            m.decode_boot(&image[512..]).unwrap();
            let size = m.record_size.as_ref().unwrap();
            assert_eq!(size.signed_code, code as i8);
            assert_eq!(size.sectors_per_record, if code == 246 { 2 } else { 8 });
            assert_eq!(m.image_sha256, hash(&image));
            let (page, digest) = m.page().unwrap();
            assert!(page.contains("MFT-01") && page.contains("difiro.mft-boot/1"));
            assert!(page.contains("Presence and content"));
            assert_ne!(digest, original);
            assert!(!digests.contains(&digest));
            digests.push(digest);
        }
    }

    #[test]
    fn mft_boot_tiny_interval_cannot_hold_declared_record() {
        use super::super::Manifest;
        let mut v = fixture(512, 1);
        v.truncate(1024);
        v[40] = 1;
        v[64] = 246;
        v.copy_within(0..512, 512);
        let mut m = Manifest::inspect(
            "boot.img",
            "id".into(),
            &v,
            0,
            1024,
            Some(Reference {
                sector_bytes: 512,
                cluster_bytes: 512,
            }),
        )
        .unwrap();
        assert!(
            m.decode_boot(&v)
                .unwrap_err()
                .to_string()
                .contains("[record_range]")
        );
        assert!(m.record_size.is_none());
    }
}
