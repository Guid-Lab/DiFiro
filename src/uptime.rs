//! SYS-07. Two uptime readings bracket two wall-clock samples from one boot.
use crate::modules::{Descriptor, Inspection, Module};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "uptime-sample-v1";
const MAGIC: &[u8; 8] = b"DFUP0001";
const SIZE: usize = 40;

// Decimal strings preserve every bit for readers limited to IEEE-754 numbers.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    lower_ms: String,
    upper_ms: String,
    span_ms: String,
    first_filetime: String,
    last_filetime: String,
    first_utc: String,
    last_utc: String,
    wall_order: Order,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Order {
    Backward,
    Equal,
    Forward,
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(MAGIC),
        "One 40 B DFUP0001 frame is required",
    )?;
    let word = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let (lower, first, last, upper) = (word(8), word(16), word(24), word(32));
    let span = upper.checked_sub(lower).ok_or_else(|| {
        Error::Invalid("Uptime counter decreased. Measurement bounds cannot be determined".into())
    })?;
    Ok(Snapshot {
        schema: "difiro.uptime/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        lower_ms: lower.to_string(),
        upper_ms: upper.to_string(),
        span_ms: span.to_string(),
        first_filetime: first.to_string(),
        last_filetime: last.to_string(),
        first_utc: crate::clock::utc(first)?,
        last_utc: crate::clock::utc(last)?,
        wall_order: match last.cmp(&first) {
            std::cmp::Ordering::Less => Order::Backward,
            std::cmp::Ordering::Equal => Order::Equal,
            std::cmp::Ordering::Greater => Order::Forward,
        },
    })
}

pub(crate) struct Uptime;
impl Module for Uptime {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · uptime from a sample",
            format: "DFUP0001",
            structure: "uptime_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name)
                && p.size == SIZE,
            "A 40 B uptime sample with name and SHA-256, without REGF fields, is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No uptime sample".into()))?)
            .map(Inspection::Uptime)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let order = match self.wall_order {
            Order::Backward => "clock moved back",
            Order::Equal => "identical readings",
            Order::Forward => "second reading later",
        };
        format!(
            "Uptime · {}–{} ms · Spread of readings · {} ms\nUTC clock · {} · {} → {}",
            self.lower_ms, self.upper_ms, self.span_ms, order, self.first_utc, self.last_utc
        )
    }

    pub(crate) fn html(&self) -> String {
        format!(
            "<strong>{}</strong><p>DFUP0001 · source.bin · Unconfirmed synthetic sample. Bounds are GetTickCount64 readings before and after the UTC reads (bytes 8 and 32). Typical resolution is 10–16 ms. Equal readings do not prove zero measurement time.</p><p>FILETIME in read order (bytes 16 and 24) · {} → {}. The UTC clock is not used to calculate uptime. A common boot is an assumption of the sample.</p>",
            crate::report::escape(&self.summary()).replace('\n', "<br>"),
            crate::report::escape(&self.first_filetime),
            crate::report::escape(&self.last_filetime)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_frame_with_full_width_counters() {
        let mut frame = [0; SIZE];
        frame[..8].copy_from_slice(MAGIC);
        frame[32..].copy_from_slice(&u64::MAX.to_le_bytes());
        for len in 0..SIZE {
            assert!(parse(&frame[..len]).is_err());
        }
        assert_eq!(parse(&frame).unwrap().span_ms, u64::MAX.to_string());
        assert!(parse(&frame.repeat(2)).is_err());
    }
}
