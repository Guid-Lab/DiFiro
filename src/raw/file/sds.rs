//! MFT-09. Correlate IDs only, within a supplied first block of $Secure:$SDS.
//! https://flatcap.github.io/linux-ntfs/ntfs/files/secure.html
//! https://learn.microsoft.com/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d
use super::{dword, standard, word};
use crate::hash;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct Protection {
    pub stream_offset_in_image: u64,
    pub stream_bytes: usize,
    pub stream_sha256: String,
    pub id_offset_in_record: Option<usize>,
    pub security_id: Option<u32>,
    pub issue: Option<&'static str>,
    pub matched_entry: Option<SdsEntry>,
    pub permissions_assigned: bool,
}

#[derive(Debug, Serialize)]
pub struct SdsEntry {
    pub offset_in_stream: usize,
    pub length_bytes: usize,
    pub security_id: u32,
    pub ntfs_hash: u32,
    pub descriptor_sha256: String,
}

// Only check the outer descriptor envelope. No SID or access decisions.
fn descriptor(sd: &[u8]) -> Result<u32, &'static str> {
    if sd[0] != 1 || word(sd, 2) & 0x8000 == 0 {
        return Err("descriptor_form");
    }
    for p in [4, 8, 12, 16] {
        let start = dword(sd, p) as usize;
        if start != 0 && (!(20..=sd.len() - 8).contains(&start) || !start.is_multiple_of(4)) {
            return Err("descriptor_offset");
        }
    }
    // NTFS indexing checksum, separate from the evidence digest.
    Ok((0..sd.len())
        .step_by(4)
        .fold(0u32, |acc, p| acc.rotate_left(3).wrapping_add(dword(sd, p))))
}

fn lookup(stream: &[u8], wanted: u32) -> Result<SdsEntry, &'static str> {
    let mut ids = BTreeSet::new();
    let mut at = 0;
    let mut hit = None;
    while at < stream.len() {
        let rest = &stream[at..];
        if rest.len() < 40 {
            return Err("entry_short");
        }
        let length = dword(rest, 16) as usize;
        if !(40..=rest.len()).contains(&length) || !length.is_multiple_of(4) {
            return Err("entry_length");
        }
        let id = dword(rest, 4);
        if id < 256 {
            return Err("reserved_id");
        }
        if !ids.insert(id) {
            return Err("duplicate_id");
        }
        if rest[8..16] != (at as u64).to_le_bytes() {
            return Err("entry_offset");
        }
        let sd = &rest[20..length];
        let ntfs_hash = descriptor(sd)?;
        if ntfs_hash != dword(rest, 0) {
            return Err("descriptor_hash");
        }
        if id == wanted {
            hit = Some(SdsEntry {
                offset_in_stream: at,
                length_bytes: length,
                security_id: id,
                ntfs_hash,
                descriptor_sha256: hash(sd),
            });
        }
        let next = length.next_multiple_of(16);
        if length == rest.len() {
            break;
        }
        if next > rest.len() || rest[length..next].iter().any(|&b| b != 0) {
            return Err("entry_padding");
        }
        at += next;
    }
    hit.ok_or("id_not_found")
}

impl Protection {
    pub(super) fn new(offset: u64, stream: &[u8]) -> Self {
        Self {
            stream_offset_in_image: offset,
            stream_bytes: stream.len(),
            stream_sha256: hash(stream),
            id_offset_in_record: None,
            security_id: None,
            issue: Some("uncertain_record"),
            matched_entry: None,
            permissions_assigned: false,
        }
    }

    pub(super) fn compare(&mut self, record: &[u8], first: usize, stream: &[u8]) {
        match self.resolve(record, first, stream) {
            Ok(entry) => {
                self.matched_entry = Some(entry);
                self.issue = None;
            }
            Err(issue) => self.issue = Some(issue),
        }
    }

    fn resolve(
        &mut self,
        record: &[u8],
        first: usize,
        stream: &[u8],
    ) -> Result<SdsEntry, &'static str> {
        let si = standard::parse(record, first, true)?;
        if si.value_bytes != 72 {
            return Err("no_security_id");
        }
        let pos = si.value_offset_in_record + 52;
        let id = dword(record, pos);
        self.id_offset_in_record = Some(pos);
        self.security_id = Some(id);
        if word(record, 22) & 1 == 0 {
            return Err("inactive_record");
        }
        if id < 256 {
            return Err("reserved_id");
        }
        lookup(stream, id)
    }

    pub(super) fn text(&self) -> String {
        use std::fmt::Write;
        let mut s = format!(
            "\r\n$SDS from {} B in the image · {} B · SHA-256 {}",
            self.stream_offset_in_image, self.stream_bytes, self.stream_sha256
        );
        if let (Some(id), Some(pos)) = (self.security_id, self.id_offset_in_record) {
            write!(
                s,
                "\r\nSecurity identifier {id} · {pos} B from the start of the FILE record"
            )
            .unwrap();
        }
        if let Some(e) = &self.matched_entry {
            write!(
                s,
                "\r\nMatching identifier in the entry from {} B in $SDS · {} B · descriptor SHA-256 {}",
                e.offset_in_stream, e.length_bytes, e.descriptor_sha256
            )
            .unwrap();
        } else if let Some(reason) = self.issue {
            let why = match reason {
                "id_not_found" => "Identifier not found in the specified range",
                "duplicate_id" => "Repeated identifier",
                "inactive_record" => "Free record",
                "no_security_id" => "No identifier field",
                _ => "The link cannot be confirmed",
            };
            write!(s, "\r\n{why} ({reason}).").unwrap();
        }
        s.push_str("\r\nNo permissions were assigned. Whether both ranges come from the same volume and the content of the access lists were not checked.");
        s
    }
}
