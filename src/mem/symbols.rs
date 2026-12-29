//! VOL-01. Versioned local structure descriptions
//! (`difiro.vol-symbols/1`): the kernel program database (name, GUID and
//! age) they were made from, relative addresses of kernel symbols and
//! the layout of a process record. They are matched with the CodeView
//! records (`RSDS`) found in the bytes of the image, not with what the
//! manifest claims. A set for another kernel is reported as an explicit
//! mismatch and every command that needs it stops; it never gives an
//! empty process list. DiFiro downloads no symbols.
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::image::{Image, Source};
use super::layout::{self, Layout};
use super::profile::{Info, MAX_FILE};
use super::{MAX_IMAGE, PAGE, read_capped, refuse, text_ok};
use crate::{Result, hash};

pub const SCHEMA: &str = "difiro.vol-symbols/1";
pub const CHECK_SCHEMA: &str = "difiro.vol-symbols-check/1";
/// Symbol the process list starts from.
pub const LIST_HEAD: &str = "PsActiveProcessHead";
/// CodeView records kept from one image.
pub const MAX_IDENTITIES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSymbols {
    schema: String,
    name: String,
    version: u32,
    synthetic: bool,
    kernel: Pdb,
    symbols: BTreeMap<String, u64>,
    process: Layout,
}

/// Identity of a program database.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pdb {
    pub pdb: String,
    /// Upper case with dashes.
    pub guid: String,
    pub age: u32,
}

pub struct Symbols {
    pub info: Info,
    pub kernel: Pdb,
    pub symbols: BTreeMap<String, u64>,
    pub process: Layout,
}

fn guid_ok(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'A'..=b'F').contains(&b),
        })
}

impl Symbols {
    pub fn open(p: &Path) -> Result<Symbols> {
        let raw = read_capped(p, MAX_FILE, "vol_symbols_large")?;
        let m: RawSymbols = serde_json::from_slice(&raw)
            .map_err(|e| refuse("vol_symbols_schema", &e.to_string()))?;
        if m.schema != SCHEMA {
            return Err(refuse("vol_symbols_schema", "schema"));
        }
        if !m.synthetic {
            return Err(refuse("mem_profile_not_synthetic", &m.name));
        }
        if !layout::label_ok(&m.name, m.version) || !text_ok(&m.kernel.pdb) {
            return Err(refuse("mem_model_text", "name / version / kernel.pdb"));
        }
        if !guid_ok(&m.kernel.guid) {
            return Err(refuse("vol_symbols_guid", &m.kernel.guid));
        }
        if m.symbols
            .iter()
            .any(|(k, v)| !text_ok(k) || *v >= MAX_IMAGE)
            || !m.symbols.contains_key(LIST_HEAD)
        {
            return Err(refuse("vol_symbols_rva", LIST_HEAD));
        }
        m.process.check()?;
        Ok(Symbols {
            info: Info {
                file: p.to_string_lossy().into_owned(),
                sha256: hash(&raw),
                name: m.name,
                version: m.version,
            },
            kernel: m.kernel,
            symbols: m.symbols,
            process: m.process,
        })
    }
}

/// A CodeView record found in the image.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Identity {
    pub pa: u64,
    pub file_offset: u64,
    #[serde(flatten)]
    pub pdb: Pdb,
    /// "equal", "other_version" (same file name) or "other_file".
    pub result: &'static str,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SymbolCheck {
    pub schema: &'static str,
    pub source: Source,
    pub symbols: Info,
    pub wanted: Pdb,
    /// "ok" when the set may be used, else "rejected".
    pub state: &'static str,
    /// "match", "mismatch" or "no_identity".
    pub verdict: &'static str,
    pub found: Vec<Identity>,
    pub limited: bool,
    pub reason: &'static str,
}

fn guid(b: &[u8]) -> String {
    let h = |r: &[usize]| {
        r.iter()
            .map(|&i| format!("{:02X}", b[i]))
            .collect::<String>()
    };
    format!(
        "{}-{}-{}-{}-{}",
        h(&[3, 2, 1, 0]),
        h(&[5, 4]),
        h(&[7, 6]),
        h(&[8, 9]),
        h(&[10, 11, 12, 13, 14, 15])
    )
}

/// Every whole CodeView record in the present pages. One that is cut by
/// the end of its page is not an identity and is skipped.
fn identities(i: &Image, want: &Pdb) -> (Vec<Identity>, bool) {
    let mut out = Vec::new();
    for page in i.pages() {
        let Some(b) = i.read(page, PAGE) else {
            continue;
        };
        for at in (0..b.len() - 24).step_by(4) {
            if &b[at..at + 4] != b"RSDS" {
                continue;
            }
            let name = &b[at + 24..];
            let Some(n) = name.iter().take(261).position(|x| *x == 0) else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&name[..n]) else {
                continue;
            };
            if !text_ok(name) || !name.to_ascii_lowercase().ends_with(".pdb") {
                continue;
            }
            if out.len() == MAX_IDENTITIES {
                return (out, true);
            }
            let pdb = Pdb {
                pdb: name.into(),
                guid: guid(&b[at + 4..at + 20]),
                age: u32::from_le_bytes([b[at + 20], b[at + 21], b[at + 22], b[at + 23]]),
            };
            let pa = page + at as u64;
            out.push(Identity {
                pa,
                file_offset: i
                    .pieces(pa, 1)
                    .first()
                    .and_then(|s| s.offset)
                    .unwrap_or_default(),
                result: if !pdb.pdb.eq_ignore_ascii_case(&want.pdb) {
                    "other_file"
                } else if pdb.guid == want.guid && pdb.age == want.age {
                    "equal"
                } else {
                    "other_version"
                },
                pdb,
            });
        }
    }
    (out, false)
}

pub fn check_of(i: &Image, s: &Symbols) -> SymbolCheck {
    let (found, limited) = identities(i, &s.kernel);
    let has = |r: &str| found.iter().any(|f| f.result == r);
    let (verdict, reason) = if has("equal") && !has("other_version") {
        (
            "match",
            "The image contains a kernel exactly from the symbol database the set was made for.",
        )
    } else if has("equal") {
        (
            "mismatch",
            "The image contains several versions of the same kernel. It is not known which one was running, so DiFiro will not use the set.",
        )
    } else if has("other_version") {
        (
            "mismatch",
            "The image contains a different kernel version than the one the set was made for. The process list would be random, so DiFiro will not run it.",
        )
    } else {
        (
            "no_identity",
            "The present pages of the image have no kernel description, so the set cannot be confirmed. DiFiro will not run the process list.",
        )
    };
    SymbolCheck {
        schema: CHECK_SCHEMA,
        source: Source::of(i),
        symbols: s.info.clone(),
        wanted: s.kernel.clone(),
        state: if verdict == "match" { "ok" } else { "rejected" },
        verdict,
        found,
        limited,
        reason,
    }
}

pub fn check(image: &Path, symbols: &Path) -> Result<SymbolCheck> {
    Ok(check_of(&Image::open(image)?, &Symbols::open(symbols)?))
}

/// Stops unless the set fits the kernel found in the image.
pub fn require(i: &Image, s: &Symbols) -> Result<()> {
    let c = check_of(i, s);
    let text = |p: &Pdb| format!("{} {} age {}", p.pdb, p.guid, p.age);
    match c.verdict {
        "match" => Ok(()),
        "mismatch" => {
            let f: Vec<String> = c
                .found
                .iter()
                .filter(|f| f.result != "other_file")
                .take(4)
                .map(|f| text(&f.pdb))
                .collect();
            Err(refuse(
                "vol_symbols_mismatch",
                &format!("set {}, image {}", text(&c.wanted), f.join(", ")),
            ))
        }
        _ => Err(refuse("vol_symbols_no_identity", &text(&c.wanted))),
    }
}
