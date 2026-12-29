//! DLL-04. Interpret a synthetic Toolhelp observation on an x64 system.
//! Keep requested views distinct from API outcome and observed count.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "library-visibility-sample-v1";
const SIZE: usize = 48;
const MODULE: u32 = 8;
const MODULE32: u32 = 16;
const BOTH: u32 = MODULE | MODULE32;
pub(crate) struct Visibility;
impl Module for Visibility {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL visibility · Toolhelp limitations and errors",
            format: "DFLV0001",
            structure: "library_visibility_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.size == SIZE
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DFLV0001 frame with name and SHA-256 without REGF fields is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default())
            .map(Box::new)
            .map(Inspection::Visibility)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    pid: u32,
    creation_filetime: String,
    creation_utc: String,
    observation_filetime: String,
    observation_utc: String,
    reader_bits: u32,
    target_bits: u32,
    flags: u32,
    requested_32: bool,
    requested_64: bool,
    win32_error: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    observed_count: Option<u32>,
    outcome: String,
    summary: String,
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(b"DFLV0001"),
        "Invalid DFLV0001 frame",
    )?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let tick = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let (pid, created, observed) = (word(8), tick(12), tick(20));
    ensure(
        pid != 0 && created != 0 && created <= observed,
        "Invalid PID or DLL observation time",
    )?;
    let (reader_bits, target_bits, flags, win32_error, n) =
        (word(28), word(32), word(36), word(40), word(44));
    ensure(
        matches!(target_bits, 0 | 32 | 64)
            && matches!(
                (reader_bits, flags),
                (32, MODULE) | (64, MODULE | MODULE32 | BOTH)
            ),
        "Unsupported Toolhelp view on x64",
    )?;
    let cross = reader_bits == 32 && target_bits == 64;
    ensure(
        (win32_error == 0) == (n != u32::MAX) && !(cross && win32_error == 0),
        "Contradictory entry count, architecture, or snapshot result",
    )?;
    let requested_32 = reader_bits == 32 || flags & MODULE32 != 0;
    let requested_64 = reader_bits == 64 && flags & MODULE != 0;
    let (outcome, label) = match win32_error {
        5 => ("access_denied", "access denied"),
        299 if cross => ("cross_bitness", "x86 to x64 limitation"),
        299 => ("partial_copy", "partial read, cause not determined"),
        24 => ("bad_length", "snapshot length error"),
        0 if n == 0 => ("empty", "no entries observed"),
        0 => ("observed", "entries read"),
        _ => ("other_error", "other snapshot error"),
    };
    let observed_count = (win32_error == 0).then_some(n);
    let count = observed_count.map_or_else(|| "not determined".into(), |v| v.to_string());
    let target = if target_bits == 0 {
        "architecture not determined".into()
    } else {
        format!("{target_bits}-bit")
    };
    let view = match (requested_32, requested_64) {
        (false, _) => "Limitation · 32-bit modules are outside the read scope.",
        (_, false) => "Limitation · 64-bit modules are outside the read scope.",
        _ => "32-bit and 64-bit views were requested.",
    };
    let creation_utc = crate::clock::utc(created)?;
    let observation_utc = crate::clock::utc(observed)?;
    let mut summary = format!(
        "DLL visibility · {label}\nPID {pid} · creation {creation_utc} · observation {observation_utc}\nx64 system · reader {reader_bits}-bit · target · {target}\nToolhelp · flags 0x{flags:02X} · Win32 code {win32_error} · entry count {count}\n{view}"
    );
    if win32_error != 0 {
        summary.push_str("\nNo list. Visibility of 32-bit and 64-bit modules not determined.");
    } else if n == 0 {
        summary.push_str("\nLimitation · visibility of 32-bit modules remains not determined.");
    }
    summary.push_str(
        "\nSample without confirmed completeness. Missing entries do not rule out the presence of a DLL.",
    );
    Ok(Snapshot {
        schema: "difiro.library_visibility/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        pid,
        creation_filetime: created.to_string(),
        creation_utc,
        observation_filetime: observed.to_string(),
        observation_utc,
        reader_bits,
        target_bits,
        flags,
        requested_32,
        requested_64,
        win32_error,
        observed_count,
        outcome: outcome.into(),
        summary,
    })
}
impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        self.summary.clone()
    }
    pub(crate) fn html(&self) -> String {
        format!(
            "<pre style=\"white-space:pre-wrap\">{}</pre><p>DFLV0001 · source.bin · PID from 8, FILETIME times from 12 and 20, widths from 28 and 32, flags from 36, code from 40, count from 44.</p>",
            crate::report::escape(&self.summary)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_length_and_unknown_target() {
        let mut raw = b"DFLV0001".to_vec();
        for word in [88_u32, 1, 0, 2, 0, 32, 0, MODULE, 299, u32::MAX] {
            raw.extend(word.to_le_bytes());
        }
        for i in 0..SIZE {
            assert!(parse(&raw[..i]).is_err());
        }
        let x = parse(&raw).unwrap();
        assert_eq!(x.outcome, "partial_copy");
        assert_eq!(x.observed_count, None);
        assert!(x.summary.contains("architecture not determined"));
        raw.push(0);
        assert!(parse(&raw).is_err());
    }
}
