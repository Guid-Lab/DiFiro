//! MFT-01. Decode only the signed byte at 0x40 in an already checked
//! synthetic boot sector. See Microsoft Windows Internals, NTFS partition
//! identification, field "Clusters Per MFT Record". No FILE validation.
use super::{Geometry, Manifest};
use crate::{Result, ensure};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct RecordSize {
    pub field_offset_in_volume: u64,
    pub raw_byte: u8,
    pub signed_code: i8,
    pub encoding: &'static str,
    pub record_bytes: u64,
    pub sectors_per_record: u64,
}

impl RecordSize {
    fn decode(raw_byte: u8, geometry: &Geometry) -> Result<Self> {
        let signed_code = raw_byte as i8;
        let (encoding, bytes) = if signed_code < 0 {
            (
                "power_of_two_bytes",
                1u64.checked_shl(signed_code.unsigned_abs().into()),
            )
        } else {
            (
                "clusters",
                geometry.cluster_bytes.checked_mul(raw_byte.into()),
            )
        };
        // Restricted lab profile. Reject before using the size as a stride.
        let record_bytes = bytes.filter(|n| matches!(n, 1024 | 4096)).ok_or_else(|| {
            crate::Error::Invalid(format!(
                "MFT [record_size] Code 0x{raw_byte:02X} outside the 1024 and 4096 B record profile"
            ))
        })?;
        ensure(
            record_bytes.is_multiple_of(geometry.sector_bytes),
            "MFT [record_alignment] Record does not cover whole sectors",
        )?;
        ensure(
            record_bytes <= geometry.backup_offset_in_volume,
            "MFT [record_range] Record is larger than the range before the sector copy",
        )?;
        Ok(Self {
            field_offset_in_volume: 0x40,
            raw_byte,
            signed_code,
            encoding,
            record_bytes,
            sectors_per_record: record_bytes / geometry.sector_bytes,
        })
    }

    pub(super) fn text(&self) -> String {
        let rule = if self.signed_code < 0 {
            format!("2^{} B", self.signed_code.unsigned_abs())
        } else {
            format!("{} × cluster size", self.signed_code)
        };
        format!(
            "\r\nBoot sector field 0x40 · 0x{:02X} ({}) · {}\r\nMFT record size {} B · sectors per record {}\r\nPresence and content of FILE records were not checked.",
            self.raw_byte, self.signed_code, rule, self.record_bytes, self.sectors_per_record
        )
    }
}

impl Manifest {
    pub(super) fn decode_boot(&mut self, volume: &[u8]) -> Result<()> {
        let geometry = self
            .geometry
            .as_ref()
            .ok_or_else(|| crate::Error::Invalid("MFT geometry missing".into()))?;
        let raw = volume
            .get(0x40)
            .ok_or_else(|| crate::Error::Invalid("MFT record size field missing".into()))?;
        self.record_size = Some(RecordSize::decode(*raw, geometry)?);
        self.schema = "difiro.mft-boot/1";
        Ok(())
    }
}
