//! PF-01 and PF-02. Tells the compressed container ("MAM", Windows 10
//! and 11) from a plain SCCA file and refuses anything else, whatever the
//! file is called. A compressed file is decompressed under a size limit;
//! every failure is a controlled refusal with a code.
use super::{MAX_DECOMPRESSED, xpress};
use crate::hive::header::Utf16Field;
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

pub const SCHEMA: &str = "difiro.pf-container/1";
/// Bytes of the SCCA header common to versions 17 to 31.
pub const SCCA_HEADER: usize = 84;

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Compression {
    /// Low nibble of byte 3; 4 is LZ77+Huffman.
    pub format: u8,
    pub format_name: &'static str,
    /// High bit of byte 3: a 32-bit checksum follows the size.
    pub checksum_present: bool,
    /// The stored checksum, hex; not checked (see `checksum_note`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_stored: Option<String>,
    pub checksum_note: &'static str,
    pub declared_size: u64,
    pub limit: u64,
    pub data_offset: u64,
    pub compressed_size: u64,
    pub blocks: u32,
    pub input_consumed: u64,
    /// Compressed bytes after the point where the output was complete.
    pub trailing_bytes: u64,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Scca {
    pub version: u32,
    pub version_name: &'static str,
    pub known_version: bool,
    /// Header field at offset 12: the size of the uncompressed file.
    pub header_file_size: u64,
    pub actual_size: u64,
    pub executable: Utf16Field,
    /// Path hash at offset 0x4C, hex.
    pub path_hash: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Finding {
    /// "anomaly" breaks the expected layout, "info" only notes.
    pub kind: &'static str,
    pub code: &'static str,
    pub text: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Container {
    pub schema: &'static str,
    pub source: String,
    /// SHA-256 of the file exactly as read.
    pub sha256: String,
    pub size: u64,
    /// "compressed_mam" or "plain_scca".
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<Compression>,
    /// SHA-256 of the SCCA bytes: after decompression, or the file itself.
    pub scca_sha256: String,
    pub scca: Scca,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

/// The SCCA bytes next to the description, for readers of later steps.
pub struct Opened {
    pub container: Container,
    pub scca: Vec<u8>,
}

fn refuse(code: &str, text: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("PF [{code}]: {text}"))
}

pub fn version_name(v: u32) -> &'static str {
    match v {
        17 => "Windows XP / Server 2003",
        23 => "Windows Vista / 7",
        26 => "Windows 8 / 8.1",
        30 => "Windows 10 / 11",
        31 => "Windows 11",
        _ => "unknown",
    }
}

/// Reads the file read-only and describes it.
pub fn read(path: &Path) -> Result<Container> {
    open(path).map(|o| o.container)
}

pub fn open(path: &Path) -> Result<Opened> {
    let loaded = super::load(path)?;
    parse(
        &loaded.bytes,
        path.display().to_string(),
        loaded.sha256,
        MAX_DECOMPRESSED,
    )
}

/// Classifies and, when needed, decompresses `bytes`. `limit` caps the
/// decompressed size the header may declare.
pub fn parse(bytes: &[u8], source: String, sha256: String, limit: u64) -> Result<Opened> {
    if bytes.len() < 8 {
        return Err(refuse(
            "too_small",
            format!("file is {} B, too small for a header", bytes.len()),
        ));
    }
    let mut findings = Vec::new();
    let (kind, compression, scca) = if &bytes[..3] == b"MAM" {
        let flags = bytes[3];
        let format = flags & 0x0f;
        let checksum_present = flags & 0x80 != 0;
        if format != 4 {
            return Err(refuse(
                "unsupported_format",
                format!(
                    "MAM container with compression format {format} (byte 0x{flags:02x}); only 4 (LZ77+Huffman) is supported"
                ),
            ));
        }
        if flags & 0x70 != 0 {
            findings.push(Finding {
                kind: "anomaly",
                code: "flag_bits",
                text: format!("undescribed bits in the format byte 0x{flags:02x}"),
            });
        }
        let declared = u64::from(u32_at(bytes, 4));
        if declared == 0 {
            return Err(refuse("size_zero", "declared decompressed size is 0 B"));
        }
        if declared > limit {
            return Err(refuse(
                "size_over_limit",
                format!("declared size {declared} B exceeds the {limit} B limit; not decompressed"),
            ));
        }
        let data_offset = if checksum_present { 12 } else { 8 };
        if bytes.len() < data_offset {
            return Err(refuse(
                "too_small",
                format!("file is {} B, no checksum field", bytes.len()),
            ));
        }
        let checksum_stored = checksum_present.then(|| format!("0x{:08x}", u32_at(bytes, 8)));
        let data = &bytes[data_offset..];
        let d = xpress::decompress(data, declared as usize).map_err(|e| {
            refuse(
                e.code(),
                format!("decompression failed (data from offset {data_offset}): {e}"),
            )
        })?;
        let trailing = (data.len() - d.consumed) as u64;
        if trailing > 0 {
            findings.push(Finding {
                kind: "info",
                code: "trailing_bytes",
                text: format!("{trailing} B of compressed data after the end of output (end marker, alignment)"),
            });
        }
        let c = Compression {
            format,
            format_name: "LZ77+Huffman (XPRESS Huffman)",
            checksum_present,
            checksum_stored,
            checksum_note: if checksum_present {
                "checksum stored, not verified: the sources used do not describe the algorithm"
            } else {
                "no checksum in the container"
            },
            declared_size: declared,
            limit,
            data_offset: data_offset as u64,
            compressed_size: data.len() as u64,
            blocks: d.blocks,
            input_consumed: d.consumed as u64,
            trailing_bytes: trailing,
        };
        if d.bytes.len() < 8 || &d.bytes[4..8] != b"SCCA" {
            return Err(refuse(
                "decompressed_not_scca",
                "decompressed data has no SCCA signature at offset 4",
            ));
        }
        ("compressed_mam", Some(c), d.bytes)
    } else if &bytes[4..8] == b"SCCA" {
        ("plain_scca", None, bytes.to_vec())
    } else {
        return Err(refuse(
            "no_signature",
            format!(
                "no signature: neither a MAM container at the start nor SCCA at offset 4 (bytes {:02x?})",
                &bytes[..8]
            ),
        ));
    };
    if scca.len() < SCCA_HEADER {
        return Err(refuse(
            "header_truncated",
            format!(
                "SCCA data is {} B, the header requires {SCCA_HEADER} B",
                scca.len()
            ),
        ));
    }
    let version = u32_at(&scca, 0);
    let known_version = matches!(version, 17 | 23 | 26 | 30 | 31);
    if !known_version {
        findings.push(Finding {
            kind: "anomaly",
            code: "unknown_version",
            text: format!("unknown format version {version}"),
        });
    }
    let header_file_size = u64::from(u32_at(&scca, 12));
    let actual_size = scca.len() as u64;
    if header_file_size != actual_size {
        findings.push(Finding {
            kind: "anomaly",
            code: "size_mismatch",
            text: format!("SCCA header states {header_file_size} B, data is {actual_size} B"),
        });
    }
    if kind == "compressed_mam" && version < 30 {
        findings.push(Finding {
            kind: "anomaly",
            code: "compressed_old_version",
            text: format!(
                "version {version} in a MAM container; Windows compresses from version 30"
            ),
        });
    }
    let executable = Utf16Field::decode(&scca[16..76]);
    if executable.error.is_some() {
        findings.push(Finding {
            kind: "anomaly",
            code: "name_invalid",
            text: "program name is not valid UTF-16".into(),
        });
    }
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else {
        "ok"
    };
    let container = Container {
        schema: SCHEMA,
        source,
        sha256,
        size: bytes.len() as u64,
        kind,
        compression,
        scca_sha256: format!("{:x}", Sha256::digest(&scca)),
        scca: Scca {
            version,
            version_name: version_name(version),
            known_version,
            header_file_size,
            actual_size,
            executable,
            path_hash: format!("0x{:08x}", u32_at(&scca, 0x4c)),
        },
        state,
        findings,
    };
    Ok(Opened { container, scca })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::prefetch::xpress::encode::{Token, encode};

    /// Synthetic SCCA file: header only, padded to `size` bytes.
    pub fn scca(version: u32, name: &str, hash: u32, size: usize) -> Vec<u8> {
        let mut b = vec![0u8; size.max(SCCA_HEADER)];
        b[0..4].copy_from_slice(&version.to_le_bytes());
        b[4..8].copy_from_slice(b"SCCA");
        b[8..12].copy_from_slice(&0x11u32.to_le_bytes());
        let size = b.len() as u32;
        b[12..16].copy_from_slice(&size.to_le_bytes());
        for (i, u) in name.encode_utf16().take(29).enumerate() {
            b[16 + 2 * i..18 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        b[0x4c..0x50].copy_from_slice(&hash.to_le_bytes());
        for (i, x) in b.iter_mut().enumerate().skip(SCCA_HEADER) {
            *x = (i % 251) as u8;
        }
        b
    }

    /// MAM container around `plain`, compressed with the test encoder.
    pub fn mam(plain: &[u8], checksum: Option<u32>) -> Vec<u8> {
        let tokens: Vec<Token> = plain.iter().map(|b| Token::Literal(*b)).collect();
        let (data, n) = encode(&tokens);
        let mut b = b"MAM".to_vec();
        b.push(if checksum.is_some() { 0x84 } else { 0x04 });
        b.extend_from_slice(&(n as u32).to_le_bytes());
        if let Some(c) = checksum {
            b.extend_from_slice(&c.to_le_bytes());
        }
        b.extend_from_slice(&data);
        b
    }

    fn p(bytes: &[u8]) -> Result<Opened> {
        parse(bytes, "x.pf".into(), "h".into(), MAX_DECOMPRESSED)
    }
    fn code(r: Result<Opened>) -> String {
        match r {
            Err(Error::Invalid(m)) => m[m.find('[').unwrap() + 1..m.find(']').unwrap()].to_string(),
            Err(e) => format!("other: {e}"),
            Ok(_) => "ok".into(),
        }
    }

    #[test]
    fn plain_and_compressed_are_told_apart() {
        let plain = scca(30, "NOTEPAD.EXE", 0xdead_beef, 3000);
        let o = p(&plain).unwrap();
        let c = &o.container;
        assert_eq!(c.kind, "plain_scca");
        assert_eq!(c.compression, None);
        assert_eq!(c.state, "ok");
        assert_eq!(c.scca.version, 30);
        assert_eq!(c.scca.executable.text.as_deref(), Some("NOTEPAD.EXE"));
        assert_eq!(c.scca.path_hash, "0xdeadbeef");
        assert_eq!(c.scca_sha256, format!("{:x}", Sha256::digest(&plain)));

        let m = mam(&plain, None);
        let o = p(&m).unwrap();
        let c = &o.container;
        assert_eq!(c.kind, "compressed_mam");
        assert_eq!(o.scca, plain);
        assert_eq!(c.scca_sha256, format!("{:x}", Sha256::digest(&plain)));
        let z = c.compression.as_ref().unwrap();
        assert_eq!((z.format, z.checksum_present, z.data_offset), (4, false, 8));
        assert_eq!(z.declared_size, 3000);
        assert_eq!(z.blocks, 1);
        assert!(z.trailing_bytes > 0);
        assert_eq!(c.state, "ok");
        assert!(c.findings.iter().any(|f| f.code == "trailing_bytes"));

        let m = mam(&plain, Some(0x0102_0304));
        let z = p(&m).unwrap().container.compression.unwrap();
        assert_eq!((z.checksum_present, z.data_offset), (true, 12));
        assert_eq!(z.checksum_stored.as_deref(), Some("0x01020304"));
    }

    #[test]
    fn wrong_signature_is_refused_whatever_the_name() {
        let mut b = scca(30, "A.EXE", 1, 200);
        b[4..8].copy_from_slice(b"SCCB");
        assert_eq!(code(p(&b)), "no_signature");
        assert_eq!(code(p(b"MAM")), "too_small");
        assert_eq!(code(p(&[0u8; 7])), "too_small");
        let mut m = mam(&scca(30, "A.EXE", 1, 200), None);
        m[3] = 0x03;
        assert_eq!(code(p(&m)), "unsupported_format");
        m[3] = 0x02;
        assert_eq!(code(p(&m)), "unsupported_format");
        // Decompresses fine but is not SCCA.
        let m = mam(&[0x41; 300], None);
        assert_eq!(code(p(&m)), "decompressed_not_scca");
        // Header shorter than 84 bytes.
        let mut short = scca(30, "A.EXE", 1, 84);
        short.truncate(60);
        assert_eq!(code(p(&short)), "header_truncated");
    }

    #[test]
    fn size_limit_and_broken_streams_are_controlled() {
        let plain = scca(31, "CMD.EXE", 7, 5000);
        let mut m = mam(&plain, None);
        // Declared size over the limit: refused before decompressing.
        let r = parse(&m, "x".into(), "h".into(), 4999);
        assert_eq!(code(r), "size_over_limit");
        m[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(code(p(&m)), "size_zero");
        m[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(code(p(&m)), "size_over_limit");
        // Declared size larger than the data: the stream runs out.
        m[4..8].copy_from_slice(&200_000u32.to_le_bytes());
        let c = code(p(&m));
        assert!(c == "input_truncated" || c == "table_truncated", "{c}");
        // Cut inside the table and inside the bit stream.
        let m = mam(&plain, None);
        assert_eq!(code(p(&m[..100])), "table_truncated");
        assert_eq!(code(p(&m[..m.len() / 2])), "input_truncated");
        // Broken table.
        let mut bad = m.clone();
        bad[8..8 + 256].fill(0x11);
        assert_eq!(code(p(&bad)), "table_incomplete");
        // Checksum flag without room for the checksum.
        assert_eq!(code(p(b"MAM\x84\x10\x00\x00\x00\x01")), "too_small");
        let e = p(&m[..100]).err().unwrap().to_string();
        assert!(e.contains("PF [table_truncated]"), "{e}");
    }

    #[test]
    fn anomalies_are_reported() {
        let mut b = scca(30, "A.EXE", 1, 400);
        b[12..16].copy_from_slice(&999u32.to_le_bytes());
        let c = p(&b).unwrap().container;
        assert_eq!(c.state, "anomalies");
        assert!(c.findings.iter().any(|f| f.code == "size_mismatch"));
        let b = scca(99, "A.EXE", 1, 400);
        let c = p(&b).unwrap().container;
        assert_eq!(
            (c.scca.known_version, c.scca.version_name),
            (false, "unknown")
        );
        assert!(c.findings.iter().any(|f| f.code == "unknown_version"));
        let m = mam(&scca(23, "A.EXE", 1, 400), None);
        let c = p(&m).unwrap().container;
        assert!(
            c.findings
                .iter()
                .any(|f| f.code == "compressed_old_version")
        );
        let mut b = scca(17, "", 1, 400);
        b[16..18].copy_from_slice(&0xd800u16.to_le_bytes());
        b[18..20].copy_from_slice(&0x0041u16.to_le_bytes());
        let c = p(&b).unwrap().container;
        assert!(c.findings.iter().any(|f| f.code == "name_invalid"));
        let mut m = mam(&scca(30, "A.EXE", 1, 400), None);
        m[3] = 0x14;
        let c = p(&m).unwrap().container;
        assert!(c.findings.iter().any(|f| f.code == "flag_bits"));
        for v in [17, 23, 26, 30, 31] {
            let c = p(&scca(v, "A.EXE", 1, 400)).unwrap().container;
            assert!(c.scca.known_version);
            assert_eq!(c.state, "ok", "version {v}");
        }
    }

    #[test]
    fn multi_block_container() {
        let plain = scca(30, "BIG.EXE", 5, 200_000);
        let o = p(&mam(&plain, None)).unwrap();
        assert_eq!(o.scca, plain);
        assert_eq!(o.container.compression.unwrap().blocks, 4);
    }
}
