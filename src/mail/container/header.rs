//! MAIL-06. Header clues only. MS-PST 2.2.2.6 and 5.3, MS-CFB 2.2.
//! PFF layouts and SO marker: J. Metz, libpff documentation ec1efa49.
use super::{MAGIC, Serialize};
use crate::jumplist::cfb::SIGNATURE;

pub(super) const PREFIX: usize = 564;

#[derive(Debug, Serialize)]
pub(super) struct Header {
    family: &'static str,
    version: Option<u16>,
    store_hint: Option<&'static str>,
    declared_bytes: Option<u64>,
    partial_crc_matches: Option<bool>,
    full_crc_matches: Option<bool>,
    issues: Vec<Problem>,
}

#[derive(Debug, Serialize)]
struct Problem {
    offset: usize,
    reason: &'static str,
}

pub(super) fn word(d: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([d[i], d[i + 1]])
}
pub(super) fn dword(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(d[i..i + 4].try_into().unwrap())
}

// Unlike the EVTX checksum, this variant starts and ends without inversion.
pub(in crate::mail) fn crc(d: &[u8]) -> u32 {
    let mut c = 0u32;
    for &byte in d {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = (c >> 1) ^ if c & 1 == 1 { 0xedb88320 } else { 0 };
        }
    }
    c
}

impl Header {
    pub(super) fn pff23(&self) -> bool {
        self.family == "PFF" && self.version == Some(23) && self.issues.is_empty()
    }

    pub(super) fn inspect(d: &[u8], bytes: usize, ext: &str) -> Option<Self> {
        let family = if d.starts_with(MAGIC) {
            "PFF"
        } else if d.starts_with(&SIGNATURE) {
            "CFB"
        } else {
            return None;
        };
        let mut h = Self {
            family,
            version: None,
            store_hint: None,
            declared_bytes: None,
            partial_crc_matches: None,
            full_crc_matches: None,
            issues: Vec::new(),
        };
        if family == "PFF" {
            h.pff(d, bytes, ext)
        } else {
            h.cfb(d, bytes, ext)
        }
        Some(h)
    }

    fn problem(&mut self, offset: usize, reason: &'static str) {
        self.issues.push(Problem { offset, reason });
    }

    fn pff(&mut self, d: &[u8], bytes: usize, ext: &str) {
        if d.len() < 10 {
            return self.problem(d.len(), "short_header");
        }
        self.store_hint = match &d[8..10] {
            b"SM" => Some("pst"),
            b"SO" => Some("ost"),
            _ => {
                self.problem(8, "unknown_client_marker");
                None
            }
        };
        if self.store_hint.is_some_and(|hint| hint != ext) {
            self.problem(8, "extension_conflict")
        }
        if d.len() < 12 {
            return self.problem(d.len(), "short_header");
        }
        let v = word(d, 10);
        self.version = Some(v);
        let (size, sentinel) = match v {
            14 | 15 => (512, 460),
            23 | 36 => (PREFIX, 512),
            _ => return self.problem(10, "unsupported_pff_version"),
        };
        if d.len() < size {
            return self.problem(d.len(), "short_header");
        }
        let (offset, declared) = if v < 23 {
            (168, u64::from(dword(d, 168)))
        } else {
            (184, u64::from_le_bytes(d[184..192].try_into().unwrap()))
        };
        self.declared_bytes = Some(declared);
        if declared != bytes as u64 {
            self.problem(offset, "size_mismatch")
        }
        if d[sentinel] != 0x80 {
            self.problem(sentinel, "sentinel_mismatch")
        }
        let partial = crc(&d[8..479]) == dword(d, 4);
        self.partial_crc_matches = Some(partial);
        if !partial {
            self.problem(4, "partial_crc_mismatch")
        }
        if v >= 23 {
            let full = crc(&d[8..524]) == dword(d, 524);
            self.full_crc_matches = Some(full);
            if !full {
                self.problem(524, "full_crc_mismatch")
            }
        }
    }

    fn cfb(&mut self, d: &[u8], bytes: usize, ext: &str) {
        if ext != "msg" {
            self.problem(0, "extension_conflict")
        }
        if d.len() < 512 {
            return self.problem(d.len(), "short_header");
        }
        let v = word(d, 26);
        self.version = Some(v);
        if word(d, 28) != 0xfffe {
            self.problem(28, "cfb_byte_order")
        }
        if word(d, 32) != 6 {
            self.problem(32, "cfb_mini_shift")
        }
        let shift = match v {
            3 => 9,
            4 => 12,
            _ => return self.problem(26, "unsupported_cfb_version"),
        };
        if word(d, 30) != shift {
            self.problem(30, "cfb_sector_shift")
        }
        let sector = 1usize << shift;
        if bytes < 3 * sector {
            self.problem(bytes, "missing_cfb_sectors")
        }
        if !bytes.is_multiple_of(sector) {
            self.problem(bytes, "partial_cfb_sector")
        }
    }

    pub(super) fn summary(&self) -> String {
        let version = self
            .version
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".into());
        let hint = match self.store_hint {
            Some("pst") => "SM · possible PST",
            Some("ost") => "SO · possible OST",
            _ if self.family == "CFB" => "CFB alone does not confirm MSG",
            _ => "storage type not determined",
        };
        let mut s = format!("Header {} · version {version} · {hint}", self.family);
        if let Some(size) = self.declared_bytes {
            let label = |b| match b {
                Some(true) => "matches",
                Some(false) => "does not match",
                None => "not applicable",
            };
            s.push_str(&format!(
                "\nDeclared size {size} B · partial CRC {} · full {}",
                label(self.partial_crc_matches),
                label(self.full_crc_matches)
            ));
        }
        for issue in &self.issues {
            s.push_str(&format!("\nByte {} · {}", issue.offset, issue.reason));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, hash, interface::mail_headers};
    use std::fs;

    // Fixed CRCs from zlib with complemented initial state and result.
    fn sample(v: u16) -> Vec<u8> {
        let mut d = vec![0u8; 1024];
        let (tag, partial, full): (&[u8; 2], u32, u32) = match v {
            14 => (b"SM", 1401716363, 0),
            15 => (b"SO", 4122514842, 0),
            23 => (b"SM", 4068305294, 905225292),
            36 => (b"SO", 819031461, 3429211603),
            _ => unreachable!(),
        };
        d[..4].copy_from_slice(MAGIC);
        d[4..8].copy_from_slice(&partial.to_le_bytes());
        d[8..10].copy_from_slice(tag);
        d[10..12].copy_from_slice(&v.to_le_bytes());
        d[if v < 23 { 169 } else { 185 }] = 4;
        d[if v < 23 { 460 } else { 512 }] = 128;
        d[524..528].copy_from_slice(&full.to_le_bytes());
        d
    }
    fn has(h: &Header, offset: usize, reason: &str) -> bool {
        h.issues
            .iter()
            .any(|i| i.offset == offset && i.reason == reason)
    }
    #[test]
    fn pff_versions_and_truncations() {
        for (v, ext) in [(14, "pst"), (15, "ost"), (23, "pst"), (36, "ost")] {
            let d = sample(v);
            let n = if v < 23 { 512 } else { PREFIX };
            let h = Header::inspect(&d[..n], d.len(), ext).unwrap();
            assert!(h.issues.is_empty(), "{h:?}");
            assert_eq!(h.version, Some(v));
            assert_eq!(h.store_hint, Some(ext));
            assert_eq!(h.declared_bytes, Some(1024));
            assert_eq!(h.partial_crc_matches, Some(true));
            assert_eq!(h.full_crc_matches, (v >= 23).then_some(true));
            for i in 0..n {
                let found = Header::inspect(&d[..i], i, ext);
                if i < 4 {
                    assert!(found.is_none())
                } else {
                    let h = found.unwrap();
                    assert!(has(&h, i, "short_header"));
                    assert_eq!(h.partial_crc_matches, None);
                }
            }
        }
    }

    #[test]
    fn crc_ranges_are_distinct() {
        for (at, partial, full) in [
            (4, false, true),
            (478, false, false),
            (479, true, false),
            (523, true, false),
            (524, true, false),
            (528, true, true),
        ] {
            let mut d = sample(23);
            d[at] ^= 1;
            let h = Header::inspect(&d, 1024, "pst").unwrap();
            assert_eq!(h.partial_crc_matches, Some(partial));
            assert_eq!(h.full_crc_matches, Some(full));
        }
    }

    #[test]
    fn contradictions_survive_together() {
        let mut d = sample(36);
        d[512] = 0;
        d[191] = 128;
        let h = Header::inspect(&d, 1024, "pst").unwrap();
        assert_eq!(h.declared_bytes, Some((1u64 << 63) + 1024));
        for (off, reason) in [
            (8, "extension_conflict"),
            (184, "size_mismatch"),
            (512, "sentinel_mismatch"),
            (4, "partial_crc_mismatch"),
            (524, "full_crc_mismatch"),
        ] {
            assert!(has(&h, off, reason));
        }
        d[8..10].copy_from_slice(b"AB");
        d[10] = 37;
        let h = Header::inspect(&d, 1024, "pst").unwrap();
        assert_eq!(h.store_hint, None);
        assert!(has(&h, 8, "unknown_client_marker") && has(&h, 10, "unsupported_pff_version"));
        assert_eq!(h.full_crc_matches, None);
    }

    #[test]
    fn compound_file_does_not_identify_a_message() {
        for (version, shift) in [(3, 9), (4, 12)] {
            let mut d = [0u8; 512];
            d[..8].copy_from_slice(&SIGNATURE);
            d[26] = version;
            d[28..30].copy_from_slice(&0xfffeu16.to_le_bytes());
            d[30] = shift;
            d[32] = 6;
            for n in 8..512 {
                assert!(has(
                    &Header::inspect(&d[..n], n, "msg").unwrap(),
                    n,
                    "short_header"
                ))
            }
            let h = Header::inspect(&d, 3 << shift, "msg").unwrap();
            assert_eq!(h.store_hint, None);
            assert!(h.issues.is_empty());
            d[30] = 255;
            d[32] = 0;
            d[29] = 0;
            let h = Header::inspect(&d, 513, "ost").unwrap();
            assert_eq!(h.issues.len(), 6);
            assert!(has(&h, 30, "cfb_sector_shift") && has(&h, 0, "extension_conflict"));
        }
    }

    #[test]
    fn replay_rejects_relabelled_header() {
        let root = dir("mail-06-header");
        let p = root.0.join("test.ost");
        let page = root.0.join("file.html");
        let mut d = sample(36);
        d[900..906].copy_from_slice(b"HIDDEN");
        fs::write(&p, &d).unwrap();
        let mut args = vec![
            "mail-headers".into(),
            p.display().to_string(),
            "--html".into(),
            page.display().to_string(),
        ];
        let r = mail_headers(&args);
        assert_eq!(r.code, 6);
        let raw = fs::read_to_string(&page).unwrap();
        assert!(
            raw.contains(&hash(&d)) && raw.contains("SO · possible OST") && !raw.contains("HIDDEN")
        );
        args[2] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(mail_headers(&args).code, 6);
        let forged = raw.replace("SO · possible OST", "SM · possible PST");
        fs::write(&page, &forged).unwrap();
        args[4] = hash(forged.as_bytes());
        assert_eq!(mail_headers(&args).code, 4);
    }
}
