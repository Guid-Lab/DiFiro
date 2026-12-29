//! JL-01. Tells an Automatic Destinations file from a Custom Destinations
//! file by its bytes alone. The file name extension is reported next to the
//! result and compared with it, but never changes it: a swapped or removed
//! extension does not change what the bytes are.
//!
//! - Automatic: a compound file ([MS-CFB]) whose root holds a `DestList`
//!   stream or streams named with hexadecimal numbers (libyal dtformats,
//!   "Jump lists format", section on automatic destinations). DestList may
//!   be empty or missing in a damaged file; the hexadecimal streams alone
//!   are enough.
//! - Custom: format version 2 in the first four bytes, then the number of
//!   categories; a file with categories ends with the footer 0xBABFFBAB, an
//!   empty one is 12 bytes long (same source, custom destinations).
//! - compound_other: a compound file without those streams (e.g. an Office
//!   document); compound_unreadable: a compound file whose header or
//!   directory cannot be read; unknown: anything else.
use super::cfb;
use crate::lnk::header::Finding;
use serde::Serialize;
use std::path::Path;

pub const SCHEMA: &str = "difiro.jl-kind/1";
pub const AUTOMATIC_EXT: &str = ".automaticdestinations-ms";
pub const CUSTOM_EXT: &str = ".customdestinations-ms";
const CUSTOM_FOOTER: [u8; 4] = [0xAB, 0xFB, 0xBF, 0xBA];

#[derive(Serialize, PartialEq, Debug)]
pub struct Kind {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    /// "automatic", "custom", "compound_other", "compound_unreadable" or
    /// "unknown", from the bytes only.
    pub kind: &'static str,
    /// What the extension claims: "automatic", "custom" or None.
    pub by_extension: Option<&'static str>,
    /// Sixteen hexadecimal digits before the extension, if present. The
    /// application name comes from the versioned map of JL-07 (`jl-app`).
    pub app_id: Option<String>,
    /// The facts the decision rests on.
    pub evidence: Vec<String>,
    /// For a compound file: "complete" or "incomplete" from JL-02.
    pub container_state: Option<&'static str>,
    pub findings: Vec<Finding>,
}

/// Is a stream name a hexadecimal entry number (no leading zero)?
pub fn is_entry_name(name: &str) -> bool {
    let mut c = name.chars();
    c.next().is_some_and(|f| f.is_ascii_hexdigit() && f != '0')
        && name.chars().all(|x| x.is_ascii_hexdigit())
        && name.len() <= 16
}

pub fn by_extension(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    if l.ends_with(AUTOMATIC_EXT) {
        Some("automatic")
    } else if l.ends_with(CUSTOM_EXT) {
        Some("custom")
    } else {
        None
    }
}

pub(crate) fn app_id(name: &str) -> Option<String> {
    let stem = name.split('.').next()?;
    (stem.len() == 16 && stem.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| stem.to_ascii_lowercase())
}

/// Classifies bytes; `name` is only the file name, for the comparison.
pub fn classify(data: &[u8], name: &str, source: String, sha256: String) -> Kind {
    let mut findings = Vec::new();
    let mut evidence = Vec::new();
    let mut container_state = None;
    let kind = if data.starts_with(&cfb::SIGNATURE) {
        evidence.push("compound file signature D0 CF 11 E0 A1 B1 1A E1 at the start".into());
        match cfb::parse(data, source.clone(), sha256.clone()) {
            Err(e) => {
                evidence.push(format!("unreadable container: {e}"));
                "compound_unreadable"
            }
            Ok(p) => {
                let c = p.container;
                container_state = Some(c.state);
                let top: Vec<&cfb::Entry> = c
                    .entries
                    .iter()
                    .filter(|e| {
                        e.object_type == "stream"
                            && e.path.as_deref().is_some_and(|p| !p.contains('/'))
                    })
                    .collect();
                let dest = top.iter().any(|e| e.name.eq_ignore_ascii_case("DestList"));
                let numbered = top.iter().filter(|e| is_entry_name(&e.name)).count();
                if dest {
                    evidence.push("DestList stream in the root folder".into());
                }
                if numbered > 0 {
                    evidence.push(format!(
                        "{numbered} streams with hexadecimal names (entries with shortcuts)"
                    ));
                }
                if dest || numbered > 0 {
                    if !dest {
                        findings.push(Finding {
                            kind: "anomaly",
                            code: "destlist_missing",
                            text: "DestList stream missing while entry streams are present".into(),
                        });
                    }
                    "automatic"
                } else {
                    evidence.push("no DestList and no entry streams".into());
                    "compound_other"
                }
            }
        }
    } else if custom(data, &mut evidence) {
        "custom"
    } else {
        if data.is_empty() {
            evidence.push("empty file".into());
        } else {
            evidence.push("neither a compound file nor a version 2 Custom header".into());
        }
        "unknown"
    };
    let ext = by_extension(name);
    match (ext, kind) {
        (Some(e), k) if e != k => findings.push(Finding {
            kind: "anomaly",
            code: "extension_mismatch",
            text: format!(
                "the extension indicates {e}, the bytes indicate {k}; detection from bytes applies"
            ),
        }),
        (None, "automatic" | "custom") => findings.push(Finding {
            kind: "info",
            code: "extension_other",
            text: format!("name without a Jump List extension, the bytes indicate {kind}"),
        }),
        _ => {}
    }
    Kind {
        schema: SCHEMA,
        source,
        sha256,
        size: data.len() as u64,
        kind,
        by_extension: ext,
        app_id: app_id(name),
        evidence,
        container_state,
        findings,
    }
}

fn custom(data: &[u8], evidence: &mut Vec<String>) -> bool {
    if data.len() < 12 || data[..4] != 2u32.to_le_bytes() {
        return false;
    }
    let categories = u32::from_le_bytes(data[4..8].try_into().expect("4 bytes"));
    if categories == 0 && data.len() == 12 {
        evidence.push("version 2 Custom header, zero categories, 12 B".into());
        return true;
    }
    if categories > 0 && data.ends_with(&CUSTOM_FOOTER) {
        evidence.push(format!(
            "version 2 Custom header, {categories} categories, footer 0xBABFFBAB at the end"
        ));
        return true;
    }
    false
}

/// Reads the copy and classifies it.
pub fn read(path: &Path) -> crate::Result<Kind> {
    let l = super::load(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(classify(
        &l.bytes,
        &name,
        path.display().to_string(),
        l.sha256,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::cfb::build::{Stream, file};
    use super::*;

    fn automatic() -> Vec<u8> {
        file(
            3,
            &[
                Stream {
                    name: "DestList",
                    data: vec![0; 32],
                },
                Stream {
                    name: "1",
                    data: vec![0x4C; 100],
                },
            ],
        )
    }

    fn custom_file() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(2u32.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(1u32.to_le_bytes()); // known category
        b.extend(2u32.to_le_bytes()); // KDC_RECENT
        b.extend(CUSTOM_FOOTER);
        b
    }

    fn k(b: &[u8], name: &str) -> Kind {
        classify(b, name, name.into(), "x".into())
    }

    #[test]
    fn swapped_extension_does_not_change_kind() {
        let a = automatic();
        let c = custom_file();
        let id = "5f7b5f1e01b83767";
        for (bytes, want) in [(&a, "automatic"), (&c, "custom")] {
            for name in [
                format!("{id}{AUTOMATIC_EXT}"),
                format!("{id}{CUSTOM_EXT}"),
                format!("{id}.txt"),
                "x".into(),
            ] {
                let r = k(bytes, &name);
                assert_eq!(r.kind, want, "{name}");
                let mismatch = r.findings.iter().any(|f| f.code == "extension_mismatch");
                assert_eq!(
                    mismatch,
                    r.by_extension.is_some_and(|e| e != want),
                    "{name}"
                );
            }
        }
        let r = k(&a, &format!("{}{CUSTOM_EXT}", id.to_uppercase()));
        assert_eq!(r.app_id.as_deref(), Some(id));
        assert_eq!(r.by_extension, Some("custom"));
    }

    #[test]
    fn other_kinds() {
        let doc = file(
            3,
            &[Stream {
                name: "WordDocument",
                data: vec![1; 10],
            }],
        );
        assert_eq!(k(&doc, "a.automaticDestinations-ms").kind, "compound_other");
        assert_eq!(k(&automatic()[..300], "a").kind, "compound_unreadable");
        assert_eq!(k(b"", "a").kind, "unknown");
        assert_eq!(k(b"MZ\x90\0", "a").kind, "unknown");
        let mut empty_custom = Vec::new();
        empty_custom.extend(2u32.to_le_bytes());
        empty_custom.extend([0; 8]);
        assert_eq!(k(&empty_custom, "a").kind, "custom");
        // Version 2 without the footer is not taken as Custom.
        let mut no_footer = custom_file();
        no_footer.truncate(no_footer.len() - 1);
        assert_eq!(k(&no_footer, "a").kind, "unknown");
        // Only numbered streams: still automatic, DestList missing noted.
        let only = file(
            3,
            &[Stream {
                name: "1a",
                data: vec![1; 10],
            }],
        );
        let r = k(&only, "a");
        assert_eq!(r.kind, "automatic");
        assert!(r.findings.iter().any(|f| f.code == "destlist_missing"));
        assert!(is_entry_name("ff") && !is_entry_name("0a") && !is_entry_name("DestList"));
    }
}
