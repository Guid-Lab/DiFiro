//! NET-16. Bounded buffer negotiation and deterministic offline replay.
//! No OS calls. A successful transfer says nothing about table semantics.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure, hash};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "table-retry-sample-v1";
pub(crate) const LOCATION: &str = "DFRT0001 · source.bin · From byte 8 every 12 B: attempt code, size and time in µs. Response bytes are kept after success. No computer read and no evaluation of table content.";
pub(crate) const MAX_CALLS: usize = 4;
const MAX_BYTES: usize = 65536;
const MORE: u32 = 122;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    offset: usize,
    capacity: usize,
    code: u32,
    size: u32,
    duration_us: u32,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] Step);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stop {
    Received,
    CallLimit,
    ByteLimit,
    InvalidGrowth,
    ApiError,
}
// An externally tagged object such as {"received":null} is also valid
// to Serde for a unit variant. Our evidence format requires a string.
fn stop_string<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Stop, D::Error> {
    use serde::de::IntoDeserializer;
    Stop::deserialize(String::deserialize(d)?.into_deserializer())
}

impl Stop {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Received => "buffer received",
            Self::CallLimit => "attempt limit reached",
            Self::ByteLimit => "byte limit exceeded",
            Self::InvalidGrowth => "invalid size growth",
            Self::ApiError => "call failed",
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    attempts: usize,
    elapsed_us: u64,
    #[serde(deserialize_with = "stop_string")]
    outcome: Stop,
    records: Vec<Record>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    payload_sha256: Option<String>,
}

struct Response {
    code: u32,
    // Required bytes on 122, actual transfer length on success.
    // The adapter must supply the latter independently of the allocation.
    size: u32,
    duration_us: u32,
}

struct Transfer {
    steps: Vec<Record>,
    outcome: Stop,
    payload: Option<Vec<u8>>,
}

// Both the native reader and offline simulations use this stop policy.
pub(crate) fn decision(
    code: u32,
    bytes: usize,
    capacity: usize,
    calls: usize,
    limit: usize,
) -> Option<Stop> {
    match code {
        0 => Some(Stop::Received),
        MORE if bytes < 4 || bytes <= capacity => Some(Stop::InvalidGrowth),
        MORE if bytes > limit => Some(Stop::ByteLimit),
        MORE if calls == MAX_CALLS => Some(Stop::CallLimit),
        MORE => None,
        _ => Some(Stop::ApiError),
    }
}

// Empty slice represents the initial size probe. Discard all failed writes.
// Only ERROR_INSUFFICIENT_BUFFER with a strictly larger request may retry.
fn read_table(mut call: impl FnMut(&mut [u8]) -> Result<Response>) -> Result<Transfer> {
    let mut steps = Vec::with_capacity(MAX_CALLS);
    let mut capacity = 0;
    let mut payload = None;
    let outcome = loop {
        let mut buffer = vec![0; capacity];
        let Response {
            code,
            size,
            duration_us,
        } = call(&mut buffer)?;
        steps.push(Record(Step {
            offset: 8 + steps.len() * 12,
            capacity,
            code,
            size,
            duration_us,
        }));
        let bytes = size as usize;
        match decision(code, bytes, capacity, steps.len(), MAX_BYTES) {
            Some(Stop::Received) => {
                ensure(
                    (4..=capacity).contains(&bytes),
                    "Inconsistent response length",
                )?;
                buffer.truncate(bytes);
                payload = Some(buffer);
                break Stop::Received;
            }
            Some(reason) => break reason,
            None => capacity = bytes,
        }
    };
    Ok(Transfer {
        steps,
        outcome,
        payload,
    })
}

fn replay(raw: &[u8]) -> Result<Snapshot> {
    let mut data = raw
        .strip_prefix(b"DFRT0001")
        .ok_or_else(|| Error::Invalid("DFRT0001 missing".into()))?;
    let transfer = read_table(|buffer| {
        let Some((header, rest)) = data.split_at_checked(12) else {
            return Err(Error::Invalid("Incomplete attempt record".into()));
        };
        data = rest;
        let word = |i| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
        let reply = Response {
            code: word(0),
            size: word(4),
            duration_us: word(8),
        };
        if reply.code == 0 {
            ensure(
                data.len() == reply.size as usize && data.len() <= buffer.len(),
                "Incomplete or excess response data",
            )?;
            buffer[..data.len()].copy_from_slice(data);
            data = &[];
        }
        Ok(reply)
    })?;
    ensure(data.is_empty(), "Data after the end of the simulation")?;
    Ok(Snapshot {
        schema: "difiro.table_retry/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        attempts: transfer.steps.len(),
        elapsed_us: transfer
            .steps
            .iter()
            .map(|r| u64::from(r.0.duration_us))
            .sum(),
        outcome: transfer.outcome,
        records: transfer.steps,
        payload_sha256: transfer.payload.as_deref().map(hash),
    })
}

pub(crate) struct RetrySample;
impl Module for RetrySample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · table resize simulation",
            format: "DFRT0001",
            structure: "table_retry_v1",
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
                && (20..=8 + 12 * MAX_CALLS + MAX_BYTES).contains(&p.size),
            "DFRT0001 sample with name, size and SHA-256 and without REGF fields required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No attempt records".into()))?;
        ensure(raw.len() == p.size, "Invalid simulation length")?;
        replay(raw).map(Inspection::Retry)
    }
}
impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        format!(
            "Simulation · {} · attempts {}/{} · simulated time {} µs · code {}",
            self.outcome.label(),
            self.attempts,
            MAX_CALLS,
            self.elapsed_us,
            self.records.last().unwrap().0.code
        )
    }
    pub(crate) fn html(&self) -> String {
        let mut body = format!(
            "<strong>{}</strong><p>{LOCATION}</p><table><thead><tr><th>Attempt</th><th>Byte</th><th>Buffer (B)</th><th>Code</th><th>Size (B)</th><th>Time (µs)</th></tr></thead><tbody>",
            self.summary()
        );
        for (i, Record(r)) in self.records.iter().enumerate() {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                i + 1,
                r.offset,
                r.capacity,
                r.code,
                r.size,
                r.duration_us
            ));
        }
        body.push_str("</tbody></table>");
        if let Some(h) = &self.payload_sha256 {
            body.push_str(&format!(
                "<p>Response from byte {} · SHA-256 <code>{h}</code></p>",
                8 + 12 * self.attempts
            ));
        } else {
            body.push_str("<p>No response with data. Entry count not determined.</p>");
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn growth_discards_failed_bytes_and_shrink_discards_tail() {
        let mut replies = [(0, 122, 28), (28, 122, 52), (52, 0, 4)].into_iter();
        let start = std::time::Instant::now();
        let t = read_table(|buf| {
            let (n, code, size) = replies.next().unwrap();
            assert_eq!(buf, vec![0; n]);
            buf.fill(0xcc);
            if code == 0 {
                buf[..4].copy_from_slice(&[1, 2, 3, 4]);
            }
            Ok(Response {
                code,
                size,
                duration_us: 1,
            })
        })
        .unwrap();
        println!(
            "received calls={} elapsed_ns={}",
            t.steps.len(),
            start.elapsed().as_nanos()
        );
        assert_eq!(t.payload.unwrap(), [1, 2, 3, 4]);
        assert_eq!(t.outcome, Stop::Received);
        assert!(replies.next().is_none());
    }
    #[test]
    fn perpetual_growth_never_returns_partial_data() {
        let start = std::time::Instant::now();
        let t = read_table(|buf| {
            buf.fill(3);
            Ok(Response {
                code: 122,
                size: buf.len() as u32 + 28,
                duration_us: 1,
            })
        })
        .unwrap();
        println!(
            "call_limit calls={} elapsed_ns={}",
            t.steps.len(),
            start.elapsed().as_nanos()
        );
        assert_eq!(t.steps.len(), 4);
        assert_eq!(t.outcome, Stop::CallLimit);
        assert!(t.payload.is_none());
    }
    #[test]
    fn transfer_rejects_impossible_success() {
        for size in [0, 1, 2, 3, 29, u32::MAX] {
            assert!(
                read_table(|buf| Ok(if buf.is_empty() {
                    Response {
                        code: 122,
                        size: 28,
                        duration_us: 0,
                    }
                } else {
                    Response {
                        code: 0,
                        size,
                        duration_us: 0,
                    }
                }))
                .is_err()
            );
        }
    }
}
