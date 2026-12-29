//! VOL-02, VOL-03. Virtual addresses of a physical image, translated
//! through the four-level x64 page tables (Intel SDM vol. 3A, 4.5) that
//! the image itself holds.
//!
//! Without a directory table base (DTB) there is nothing to translate
//! with. That is a lack of basis, not damage: the map, the view and the
//! record scan of the same image keep working. A DTB page that is present
//! but cannot be a top-level table is damage. A table or a target page
//! that the image does not have is reported as such; no byte is made up
//! and no other page is tried in its place.
use std::path::Path;

use serde::Serialize;

use super::image::{Image, Source};
use super::{PAGE, refuse};
use crate::Result;
use crate::evtx::Finding;

pub const DTB_SCHEMA: &str = "difiro.vol-dtb/1";
pub const SCHEMA: &str = "difiro.vol-translate/1";
/// Addresses translated in one call.
pub const MAX_ADDRESSES: usize = 256;
/// Self-map candidates kept.
pub const MAX_CANDIDATES: usize = 16;
/// Physical address bits 12..51 of an entry.
const FRAME: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1;
const LARGE: u64 = 1 << 7;
/// Windows software bits of an entry that is not present.
const PROTOTYPE: u64 = 1 << 10;
const TRANSITION: u64 = 1 << 11;

pub fn state_text(state: &str) -> &'static str {
    match state {
        "translated" => "address translated, page is in the image",
        "translated_gap" => "address translated, but the page is not in the image",
        "table_missing" => "page table not in the image, address unresolved",
        "not_present" => "empty entry, address was not mapped",
        "transition" => "page in transition state, DiFiro does not read it",
        "prototype" => "prototype entry, DiFiro does not expand it",
        "paged_out" => "page out of memory (page file), not in the image",
        "reserved" => "damaged table entry: reserved bits set",
        "not_canonical" => "non-canonical x64 address",
        "no_basis" => "no translation base (DTB)",
        _ => "undescribed state",
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Level {
    /// "PML4E", "PDPTE", "PDE" or "PTE".
    pub level: &'static str,
    pub index: u64,
    pub entry_pa: u64,
    pub file_offset: Option<u64>,
    /// None when the image does not have the entry.
    pub value: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Translation {
    pub va: u64,
    /// See `state_text`.
    pub state: &'static str,
    pub levels: Vec<Level>,
    pub page_size: Option<u64>,
    pub pa: Option<u64>,
    /// None when the byte is not in the image.
    pub file_offset: Option<u64>,
}

pub fn canonical(va: u64) -> bool {
    matches!(va >> 47, 0 | 0x1_ffff)
}

pub fn translate(i: &Image, dtb: u64, va: u64) -> Translation {
    let mut t = Translation {
        va,
        state: "not_canonical",
        levels: Vec::new(),
        page_size: None,
        pa: None,
        file_offset: None,
    };
    if !canonical(va) {
        return t;
    }
    let offset = |pa| i.pieces(pa, 1).first().and_then(|s| s.offset);
    let mut table = dtb & FRAME;
    for (level, shift) in [("PML4E", 39u32), ("PDPTE", 30), ("PDE", 21), ("PTE", 12)] {
        let index = va >> shift & 511;
        let entry_pa = table + index * 8;
        let value = i.read_u64(entry_pa);
        t.levels.push(Level {
            level,
            index,
            entry_pa,
            file_offset: offset(entry_pa),
            value,
        });
        let Some(e) = value else {
            t.state = "table_missing";
            return t;
        };
        if e & PRESENT == 0 {
            t.state = match e {
                0 => "not_present",
                e if e & PROTOTYPE != 0 => "prototype",
                e if e & TRANSITION != 0 => "transition",
                _ => "paged_out",
            };
            return t;
        }
        let size = 1u64 << shift;
        let large = e & LARGE != 0 && level != "PTE";
        if large && level == "PML4E" {
            t.state = "reserved";
            return t;
        }
        if large || level == "PTE" {
            // Bit 12 of a large entry is the PAT bit, the bits up to the
            // page size are reserved.
            if large && e & FRAME & (size - 1) & !PAGE != 0 {
                t.state = "reserved";
                return t;
            }
            let pa = (e & FRAME & !(size - 1)) | va & (size - 1);
            t.page_size = Some(size);
            t.pa = Some(pa);
            t.file_offset = offset(pa);
            t.state = if t.file_offset.is_some() {
                "translated"
            } else {
                "translated_gap"
            };
            return t;
        }
        table = e & FRAME;
    }
    t
}

/// The bytes of a virtual range, or the state that stopped the reading.
pub fn read(i: &Image, dtb: u64, va: u64, len: u64) -> std::result::Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut at = va;
    let end = va.checked_add(len).ok_or("not_canonical")?;
    while at < end {
        let n = (PAGE - at % PAGE).min(end - at);
        let t = translate(i, dtb, at);
        let pa = t.pa.ok_or(t.state)?;
        out.extend(i.read(pa, n).ok_or("translated_gap")?);
        at += n;
    }
    Ok(out)
}

/// A page with an entry that points back to itself in its upper half, as
/// the top-level table of a Windows process has. A hint for a person,
/// never used on its own.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Candidate {
    pub pa: u64,
    pub index: u64,
    pub is_dtb: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DtbReport {
    pub schema: &'static str,
    pub source: Source,
    /// "ok" when the image can be translated, else "partial".
    pub state: &'static str,
    /// "ok", "lack" (no basis) or "damaged".
    pub basis: &'static str,
    /// "ok", "not_given", "page_missing", "tables_missing", "empty" or
    /// "reserved".
    pub detail: &'static str,
    pub reason: &'static str,
    pub dtb: Option<u64>,
    pub entries_present: u64,
    pub tables_in_image: u64,
    /// Always true: the lack of a DTB does not disqualify the file.
    pub image_usable: bool,
    pub pages_present: u64,
    pub available: Vec<&'static str>,
    pub unavailable: Vec<&'static str>,
    pub candidates: Vec<Candidate>,
    pub candidates_more: bool,
    pub findings: Vec<Finding>,
}

/// Basis, detail, present entries, tables found in the image.
pub fn basis(i: &Image, dtb: Option<u64>) -> (&'static str, &'static str, u64, u64) {
    let Some(dtb) = dtb else {
        return ("lack", "not_given", 0, 0);
    };
    let Some(page) = i.read(dtb & FRAME, PAGE) else {
        return ("lack", "page_missing", 0, 0);
    };
    let entries: Vec<u64> = page
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| u64::from_le_bytes(*b))
        .filter(|e| e & PRESENT != 0)
        .collect();
    let present = entries.len() as u64;
    if entries.is_empty() {
        return ("damaged", "empty", 0, 0);
    }
    if entries.iter().any(|e| e & LARGE != 0) {
        return ("damaged", "reserved", present, 0);
    }
    let tables = entries
        .iter()
        .filter(|e| *e & FRAME != dtb & FRAME && i.read(*e & FRAME, PAGE).is_some())
        .count() as u64;
    if tables == 0 {
        return ("lack", "tables_missing", present, 0);
    }
    ("ok", "ok", present, tables)
}

fn detail_text(d: &str) -> &'static str {
    match d {
        "ok" => "The top-level table is in the image and points to present tables.",
        "not_given" => {
            "The image description gives no DTB. This is a missing translation base, not damage."
        }
        "page_missing" => {
            "The page pointed to by the DTB is not in the image. This is a missing translation base, not damage."
        }
        "tables_missing" => {
            "The DTB page is in the image, but none of the tables it points to is. This is a missing translation base, not damage."
        }
        "empty" => "The DTB page is in the image but has no present entry: damage.",
        _ => "The DTB page is in the image but has entries with a reserved bit set: damage.",
    }
}

pub fn dtb(image: &Path) -> Result<DtbReport> {
    Ok(dtb_of(&Image::open(image)?))
}

pub fn dtb_of(i: &Image) -> DtbReport {
    let (basis, detail, entries_present, tables_in_image) = basis(i, i.dtb);
    let pages = i.pages();
    let mut candidates = Vec::new();
    let mut more = false;
    'pages: for pa in &pages {
        let Some(b) = i.read(*pa, PAGE) else {
            continue;
        };
        for index in 256..512u64 {
            let at = index as usize * 8;
            let e = b[at..at + 8]
                .iter()
                .rev()
                .fold(0u64, |a, x| a << 8 | u64::from(*x));
            if e & PRESENT != 0 && e & LARGE == 0 && e & FRAME == *pa {
                if candidates.len() == MAX_CANDIDATES {
                    more = true;
                    break 'pages;
                }
                candidates.push(Candidate {
                    pa: *pa,
                    index,
                    is_dtb: i.dtb.is_some_and(|d| d & FRAME == *pa),
                });
                break;
            }
        }
    }
    let mut findings = Vec::new();
    if basis == "damaged" {
        findings.push(Finding::anomaly(
            "vol_dtb_damaged",
            detail_text(detail).into(),
        ));
    } else if basis == "lack" {
        findings.push(Finding::info("vol_dtb_lack", detail_text(detail).into()));
    }
    if basis != "ok" && !candidates.is_empty() {
        findings.push(Finding::info(
            "vol_dtb_candidates",
            format!(
                "pages resembling a top-level table: {}{}; this is a hint, DiFiro will not use them without a decision (--dtb option)",
                candidates.len(),
                if more { " or more" } else { "" }
            ),
        ));
    }
    let (physical, virtual_) = (
        vec![
            "mem-map",
            "mem-view",
            "mem-procs",
            "mem-times",
            "mem-export",
        ],
        vec!["vol-translate", "vol-procs", "vol-compare"],
    );
    let (available, unavailable) = if basis == "ok" {
        ([physical, virtual_].concat(), Vec::new())
    } else {
        (physical, virtual_)
    };
    DtbReport {
        schema: DTB_SCHEMA,
        source: Source::of(i),
        state: if basis == "ok" { "ok" } else { "partial" },
        basis,
        detail,
        reason: detail_text(detail),
        dtb: i.dtb,
        entries_present,
        tables_in_image,
        image_usable: true,
        pages_present: pages.len() as u64,
        available,
        unavailable,
        candidates,
        candidates_more: more,
        findings,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TranslateReport {
    pub schema: &'static str,
    pub source: Source,
    /// "ok" when every address was translated to a present page.
    pub state: &'static str,
    pub dtb: Option<u64>,
    /// "manifest" or "given".
    pub dtb_origin: &'static str,
    pub basis: &'static str,
    pub basis_reason: &'static str,
    pub translated: u64,
    pub unresolved: u64,
    pub addresses: Vec<Translation>,
}

pub fn addresses(image: &Path, vas: &[u64], dtb: Option<u64>) -> Result<TranslateReport> {
    if vas.is_empty() || vas.len() > MAX_ADDRESSES {
        return Err(refuse("vol_addresses", &vas.len().to_string()));
    }
    Ok(addresses_of(&Image::open(image)?, vas, dtb))
}

pub fn addresses_of(i: &Image, vas: &[u64], given: Option<u64>) -> TranslateReport {
    let dtb = given.or(i.dtb);
    let (basis, detail, ..) = basis(i, dtb);
    let addresses: Vec<Translation> = vas
        .iter()
        .map(|&va| match dtb {
            Some(d) if basis == "ok" || detail == "tables_missing" => translate(i, d, va),
            _ => Translation {
                va,
                state: "no_basis",
                levels: Vec::new(),
                page_size: None,
                pa: None,
                file_offset: None,
            },
        })
        .collect();
    let translated = addresses.iter().filter(|a| a.state == "translated").count() as u64;
    TranslateReport {
        schema: SCHEMA,
        source: Source::of(i),
        state: if translated == vas.len() as u64 {
            "ok"
        } else {
            "partial"
        },
        dtb,
        dtb_origin: if given.is_some() { "given" } else { "manifest" },
        basis,
        basis_reason: detail_text(detail),
        translated,
        unresolved: vas.len() as u64 - translated,
        addresses,
    }
}
