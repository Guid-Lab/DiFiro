//! Versioned description of a process record: where each field lies and
//! what type it has. The MEM profile (MEM-03) and the VOL symbol set
//! (VOL-01) are two separate files that both use it. The layouts shipped
//! for the tests describe generated records only; they are not offsets of
//! a real Windows kernel.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{PAGE, refuse, text_ok};
use crate::Result;

/// Fields every layout must give, in report order.
pub const FIELDS: [&str; 8] = [
    "tag", "pid", "ppid", "name", "created", "exited", "dtb", "links",
];

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub offset: u32,
    /// "tag", "u32", "u64", "filetime", "pa", "list" or "asciiN".
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    /// Four ASCII characters every record starts from.
    pub tag: String,
    pub alignment: u32,
    pub size: u32,
    pub fields: BTreeMap<String, Field>,
}

fn width(kind: &str) -> Option<u32> {
    Some(match kind {
        "tag" | "u32" => 4,
        "u64" | "filetime" | "pa" => 8,
        "list" => 16,
        k => {
            let n: u32 = k.strip_prefix("ascii")?.parse().ok()?;
            if !(1..=64).contains(&n) {
                return None;
            }
            n
        }
    })
}

impl Layout {
    pub fn check(&self) -> Result<()> {
        let bad = |what: &str| Err(refuse("mem_layout", what));
        if self.tag.len() != 4 || !self.tag.bytes().all(|b| b.is_ascii_graphic()) {
            return bad("tag");
        }
        if !self.alignment.is_power_of_two() || !(8..=4096).contains(&self.alignment) {
            return bad("alignment");
        }
        if self.size == 0 || u64::from(self.size) > PAGE {
            return bad("size");
        }
        let mut spans = Vec::new();
        for name in FIELDS {
            let Some(f) = self.fields.get(name) else {
                return bad(&format!("fields.{name}"));
            };
            let allowed: &[&str] = match name {
                "tag" => &["tag"],
                "pid" | "ppid" => &["u32", "u64"],
                "created" | "exited" => &["filetime"],
                "dtb" => &["pa"],
                "links" => &["list"],
                _ => &["ascii"],
            };
            let ok = if name == "name" {
                f.kind.starts_with("ascii")
            } else {
                allowed.contains(&f.kind.as_str())
            };
            let Some(w) = width(&f.kind).filter(|_| ok) else {
                return bad(&format!("fields.{name}.type"));
            };
            let Some(end) = f.offset.checked_add(w).filter(|e| *e <= self.size) else {
                return bad(&format!("fields.{name}.offset"));
            };
            spans.push((f.offset, end, name));
        }
        if self.fields.len() != FIELDS.len() {
            return bad("fields");
        }
        spans.sort_unstable();
        if let Some(w) = spans.windows(2).find(|w| w[0].1 > w[1].0) {
            return bad(&format!("fields.{} / {}", w[0].2, w[1].2));
        }
        Ok(())
    }

    pub fn offset(&self, name: &str) -> u64 {
        self.fields.get(name).map_or(0, |f| f.offset.into())
    }

    /// Reads one record. `at` gives the bytes at an offset in the record
    /// or None when the image does not have them; such a field stays
    /// empty and is named in `missing`.
    pub fn decode(&self, at: impl Fn(u64, u64) -> Option<Vec<u8>>) -> Record {
        let mut r = Record::default();
        for name in FIELDS {
            let Some(f) = self.fields.get(name) else {
                continue;
            };
            let w = u64::from(width(&f.kind).unwrap_or(0));
            let Some(b) = at(f.offset.into(), w) else {
                r.missing.push(name);
                continue;
            };
            let n = |s: usize, e: usize| {
                b[s..e]
                    .iter()
                    .rev()
                    .fold(0u64, |a, x| a << 8 | u64::from(*x))
            };
            match name {
                "tag" => r.tagged = b == self.tag.as_bytes(),
                "pid" => r.pid = Some(n(0, b.len())),
                "ppid" => r.ppid = Some(n(0, b.len())),
                "created" => r.created = Some(n(0, 8)),
                "exited" => r.exited = Some(n(0, 8)),
                "dtb" => r.dtb = Some(n(0, 8)),
                "links" => {
                    r.flink = Some(n(0, 8));
                    r.blink = Some(n(8, 16));
                }
                _ => {
                    let end = b.iter().position(|x| *x == 0).unwrap_or(b.len());
                    let t = &b[..end];
                    if !t.is_empty() && t.iter().all(|x| (0x20..0x7f).contains(x)) {
                        r.name = Some(String::from_utf8_lossy(t).into_owned());
                    } else {
                        r.faults.push("name");
                    }
                }
            }
        }
        if r.pid.is_some_and(|p| p == 0 || p > u64::from(u32::MAX)) {
            r.faults.push("pid");
        }
        if r.ppid.is_some_and(|p| p > u64::from(u32::MAX)) {
            r.faults.push("ppid");
        }
        r
    }
}

/// Fields of one record as the image has them. Nothing is filled in: a
/// field without bytes is None and listed in `missing`, a field whose
/// bytes cannot be such a field is listed in `faults`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Record {
    #[serde(skip)]
    pub tagged: bool,
    pub pid: Option<u64>,
    pub ppid: Option<u64>,
    pub name: Option<String>,
    pub created: Option<u64>,
    /// 0 when the record says that the process has not ended.
    pub exited: Option<u64>,
    pub dtb: Option<u64>,
    #[serde(skip)]
    pub flink: Option<u64>,
    #[serde(skip)]
    pub blink: Option<u64>,
    pub missing: Vec<&'static str>,
    pub faults: Vec<&'static str>,
}

/// Name and version of a description file, checked.
pub fn label_ok(name: &str, version: u32) -> bool {
    text_ok(name) && version > 0
}
