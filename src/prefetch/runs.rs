//! PF-06. The run counter of one Prefetch copy, read from the field of
//! the chosen pattern (PF-03). Three cases are kept apart and never
//! turned into one another:
//!
//! - `absent`: no pattern was chosen or the file information is cut, so
//!   the field was not read; there is no value, not a zero.
//! - `zero`: the field was read and holds 0. Windows writes the file
//!   after a run, so this is noted, but the value stays 0.
//! - `counted`: the field holds a non-zero value, shown exactly as the
//!   unsigned 32-bit number stored. A value with the top bit set is not
//!   clamped and not read as negative; it is marked `high_bit` (a reader
//!   that takes the field as a signed number would show it below zero)
//!   and is an anomaly, like the value with all bits set.
//!
//! For version 30 the variant is chosen by the metrics offset; when the
//! content rule points at the other variant (PF-03 `variant_cross_check`),
//! the number at the other variant's offset is given as `alternative`,
//! marked as not chosen. The counter says how many runs Windows counted,
//! not who ran the program nor when (PF-07 reads the times).
use super::container::Finding;
use super::info::{FieldValue, LayoutDef};
use serde::Serialize;

pub const ZERO: &str = "zero";
pub const ABSENT: &str = "absent";
pub const COUNTED: &str = "counted";
/// Smallest value whose top bit is set.
pub const HIGH_BIT: u64 = 1 << 31;
pub const ALL_ONES: u64 = u32::MAX as u64;

#[derive(Serialize, PartialEq, Debug)]
pub struct Alternative {
    pub layout: &'static str,
    pub file_offset: usize,
    pub value: u64,
    pub chosen: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct RunCount {
    /// "counted", "zero" or "absent".
    pub state: &'static str,
    /// The stored number; None only when the field was not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<&'static str>,
    /// Offset in the SCCA data (header included) and size of the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
    /// Bytes as stored, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// The top bit is set (value ≥ 2^31).
    pub high_bit: bool,
    /// All 32 bits set.
    pub all_ones: bool,
    /// Why the field was not read: "layout_unknown" or "info_truncated".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absent_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alternative: Option<Alternative>,
    pub text: String,
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

/// The counter of a copy. `field` is the run count read with the chosen
/// pattern; `absent_reason` explains a missing field; `other` names the
/// pattern the content rule would choose instead (version 30 only).
pub fn count(
    layout: Option<&'static LayoutDef>,
    field: Option<&FieldValue>,
    absent_reason: &'static str,
    scca: &[u8],
    other: Option<&'static LayoutDef>,
) -> (RunCount, Vec<Finding>) {
    let mut findings = Vec::new();
    let (Some(l), Some(f), Some(value)) = (layout, field, field.and_then(|f| f.value)) else {
        let text = match absent_reason {
            "info_truncated" => "none: file information truncated, counter field not read",
            _ => "none: no reference selected, counter field not read",
        };
        return (
            RunCount {
                state: ABSENT,
                value: None,
                layout: None,
                file_offset: None,
                size: None,
                hex: None,
                high_bit: false,
                all_ones: false,
                absent_reason: Some(absent_reason),
                alternative: None,
                text: text.into(),
            },
            findings,
        );
    };
    let high_bit = value >= HIGH_BIT;
    let all_ones = value == ALL_ONES;
    let state = if value == 0 { ZERO } else { COUNTED };
    let text = if value == 0 {
        format!(
            "0: field read ({} B from {}), value zero",
            f.size, f.file_offset
        )
    } else if all_ones {
        format!("{value}: all bits set (0xFFFFFFFF), value kept unchanged")
    } else if high_bit {
        format!(
            "{value}: highest bit set, reading it as a signed number would give a negative value; value kept unchanged"
        )
    } else {
        format!("{value}")
    };
    if value == 0 {
        findings.push(Finding {
            kind: "info",
            code: "run_count_zero",
            text: format!(
                "run counter is 0 (field {}+{}); Windows writes the file after a run, so this is unusual; the value is not treated as a missing field",
                f.file_offset, f.size
            ),
        });
    }
    if all_ones {
        findings.push(Finding {
            kind: "anomaly",
            code: "run_count_all_ones",
            text: format!(
                "run counter 0xFFFFFFFF (field {}+{}): possible filler or damage; value given unchanged",
                f.file_offset, f.size
            ),
        });
    } else if high_bit {
        findings.push(Finding {
            kind: "anomaly",
            code: "run_count_high_bit",
            text: format!(
                "run counter {value} has the highest bit set (field {}+{}); value given unchanged, not as a negative number",
                f.file_offset, f.size
            ),
        });
    }
    let alternative = other.filter(|o| o.id != l.id).and_then(|o| {
        let at = o.fields.iter().find(|x| x.name == "run_count")?;
        let file_offset = super::container::SCCA_HEADER + at.offset;
        let value = u64::from(u32_at(scca, file_offset)?);
        Some(Alternative {
            layout: o.id,
            file_offset,
            value,
            chosen: false,
        })
    });
    if let Some(a) = &alternative
        && a.value != value
    {
        findings.push(Finding {
                kind: "info",
                code: "run_count_alternative",
                text: format!(
                    "reference {} gives counter {value}; reference {} indicated by the content rule would give {} (field {}+4), not selected",
                    l.id, a.layout, a.value, a.file_offset
                ),
            });
    }
    (
        RunCount {
            state,
            value: Some(value),
            layout: Some(l.id),
            file_offset: Some(f.file_offset),
            size: Some(f.size),
            hex: Some(f.hex.clone()),
            high_bit,
            all_ones,
            absent_reason: None,
            alternative,
            text,
        },
        findings,
    )
}

#[cfg(test)]
mod tests {
    use crate::prefetch::MAX_DECOMPRESSED;
    use crate::prefetch::container::{self, SCCA_HEADER, tests::mam};
    use crate::prefetch::info::{Info, describe, tests::file};

    fn info(bytes: &[u8]) -> Info {
        describe(container::parse(bytes, "x.pf".into(), "h".into(), MAX_DECOMPRESSED).unwrap())
    }
    fn codes(i: &Info) -> Vec<&'static str> {
        i.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn zero_absent_and_large_stay_apart() {
        let zero = info(&file("v31", "A.EXE", 0));
        let one = info(&file("v31", "A.EXE", 1));
        let big = info(&file("v31", "A.EXE", 0x8000_0000));
        let ones = info(&file("v31", "A.EXE", u32::MAX));
        let mut cut = file("v31", "A.EXE", 0);
        cut.truncate(200);
        cut[12..16].copy_from_slice(&200u32.to_le_bytes());
        let cut = info(&cut);
        let mut unk = file("v30_v1", "A.EXE", 0);
        unk[84..88].copy_from_slice(&300u32.to_le_bytes());
        let unk = info(&unk);

        let r = |i: &Info| (i.run_count.state, i.run_count.value);
        assert_eq!(r(&zero), ("zero", Some(0)));
        assert_eq!(r(&one), ("counted", Some(1)));
        assert_eq!(r(&big), ("counted", Some(0x8000_0000)));
        assert_eq!(r(&ones), ("counted", Some(4_294_967_295)));
        assert_eq!(r(&cut), ("absent", None));
        assert_eq!(r(&unk), ("absent", None));
        // Six inputs, six distinct descriptions.
        let mut all: Vec<_> = [&zero, &one, &big, &ones, &cut, &unk]
            .iter()
            .map(|i| serde_json::to_string(&i.run_count).unwrap())
            .collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 6);

        assert_eq!(zero.state, "ok");
        assert_eq!(codes(&zero), ["run_count_zero"]);
        assert!(zero.run_count.text.starts_with("0: field read"));
        assert_eq!(one.state, "ok");
        assert!(codes(&one).is_empty());
        assert_eq!(big.state, "anomalies");
        assert_eq!(codes(&big), ["run_count_high_bit"]);
        assert!(big.run_count.high_bit && !big.run_count.all_ones);
        assert_eq!(codes(&ones), ["run_count_all_ones"]);
        assert!(ones.run_count.high_bit && ones.run_count.all_ones);
        assert_eq!(ones.run_count.hex.as_deref(), Some("ffffffff"));
        assert_eq!(cut.run_count.absent_reason, Some("info_truncated"));
        assert!(cut.run_count.text.starts_with("none"));
        assert!(!codes(&cut).contains(&"run_count_zero"));
        assert_eq!(unk.run_count.absent_reason, Some("layout_unknown"));
        let j = serde_json::to_value(&cut.run_count).unwrap();
        assert!(j.get("value").is_none(), "absent has no value: {j}");
    }

    #[test]
    fn field_position_follows_the_pattern() {
        for (id, at) in [
            ("v17", 84 + 60),
            ("v23", 84 + 68),
            ("v26", 84 + 124),
            ("v30_v1", 84 + 124),
            ("v30_v2", 84 + 116),
            ("v31", 84 + 116),
        ] {
            let i = info(&file(id, "B.EXE", 0x0102_0304));
            let c = &i.run_count;
            assert_eq!(c.layout, Some(id));
            assert_eq!((c.file_offset, c.size), (Some(at), Some(4)), "{id}");
            assert_eq!(c.value, Some(0x0102_0304));
            assert_eq!(c.hex.as_deref(), Some("04030201"));
            assert!(c.alternative.is_none(), "{id}");
        }
        // The compressed container gives the same counter as the plain one.
        let plain = file("v30_v2", "C.EXE", 42);
        let a = info(&plain);
        let b = info(&mam(&plain, None));
        assert_eq!(a.run_count, b.run_count);
    }

    #[test]
    fn other_variant_is_shown_not_chosen() {
        // Variant 1 by offset, but a non-zero value at 120: the content
        // rule would read the counter at 116 instead.
        let mut b = file("v30_v1", "D.EXE", 5);
        b[SCCA_HEADER + 116..SCCA_HEADER + 120].copy_from_slice(&9u32.to_le_bytes());
        b[SCCA_HEADER + 120..SCCA_HEADER + 124].copy_from_slice(&1u32.to_le_bytes());
        let i = info(&b);
        let c = &i.run_count;
        assert_eq!((c.layout, c.value), (Some("v30_v1"), Some(5)));
        let a = c.alternative.as_ref().unwrap();
        assert_eq!(
            (a.layout, a.file_offset, a.value, a.chosen),
            ("v30_v2", 200, 9, false)
        );
        assert_eq!(codes(&i), ["variant_cross_check", "run_count_alternative"]);
        // Same number at both places: the alternative is listed, no note.
        let mut b = file("v30_v1", "D.EXE", 5);
        b[SCCA_HEADER + 116..SCCA_HEADER + 120].copy_from_slice(&5u32.to_le_bytes());
        b[SCCA_HEADER + 120..SCCA_HEADER + 124].copy_from_slice(&1u32.to_le_bytes());
        let i = info(&b);
        assert_eq!(i.run_count.alternative.as_ref().unwrap().value, 5);
        assert_eq!(codes(&i), ["variant_cross_check"]);
    }
}
