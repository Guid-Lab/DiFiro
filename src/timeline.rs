//! CLK-07. UTC observations with supplied closed bounds, in source order.
use crate::modules::{Descriptor, Inspection, Module};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "timeline-sample-v1";
const MAGIC: &[u8; 8] = b"DFTL0001";
const SIZE: usize = 72;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    events: [Event; 2],
    relation: Relation,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Event {
    id: u32,
    offset: usize,
    observed: Stamp,
    bounds: Bounds,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Stamp {
    filetime: String,
    utc: String,
}

impl Stamp {
    fn new(t: u64) -> Result<Self> {
        Ok(Self {
            filetime: t.to_string(),
            utc: crate::clock::utc(t)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Bounds {
    Unknown {},
    Closed { earliest: Stamp, latest: Stamp },
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Relation {
    ABeforeB,
    BBeforeA,
    Overlap,
    Unknown,
}

type Limits = Option<(u64, u64)>;

fn compare(a: Limits, b: Limits) -> Relation {
    match (a, b) {
        (Some((_, end)), Some((start, _))) if end < start => Relation::ABeforeB,
        (Some((start, _)), Some((_, end))) if end < start => Relation::BBeforeA,
        (Some(_), Some(_)) => Relation::Overlap,
        _ => Relation::Unknown,
    }
}

fn event(raw: &[u8], offset: usize) -> Result<(Event, Limits)> {
    let row = &raw[offset..offset + 32];
    let ticks = |i: usize| u64::from_le_bytes(row[i..i + 8].try_into().unwrap());
    let (t, lo, hi) = (ticks(0), ticks(8), ticks(16));
    let id = u32::from_le_bytes(row[24..28].try_into().unwrap());
    let flag = u32::from_le_bytes(row[28..32].try_into().unwrap());
    ensure(id != 0, "No event identifier")?;
    let bounds = match flag {
        0 if lo == 0 && hi == 0 => Bounds::Unknown {},
        1 if lo <= t && t <= hi => Bounds::Closed {
            earliest: Stamp::new(lo)?,
            latest: Stamp::new(hi)?,
        },
        _ => {
            return Err(Error::Invalid(format!(
                "Inconsistent bounds or flag in event no. {id}"
            )));
        }
    };
    Ok((
        Event {
            id,
            offset,
            observed: Stamp::new(t)?,
            bounds,
        },
        (flag == 1).then_some((lo, hi)),
    ))
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(MAGIC),
        "A 72 B DFTL0001 frame is required",
    )?;
    let (a, left) = event(raw, 8)?;
    let (b, right) = event(raw, 40)?;
    ensure(a.id != b.id, "Repeated event identifier")?;
    Ok(Snapshot {
        schema: "difiro.timeline/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        relation: compare(left, right),
        events: [a, b],
    })
}
pub(crate) struct Timeline;
impl Module for Timeline {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · timeline with uncertainty bounds",
            format: "DFTL0001",
            structure: "timeline_v1",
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
            "A 72 B timeline sample with name and SHA-256, without REGF fields, is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No timeline sample".into()))?)
            .map(Inspection::Timeline)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let line = |label: &str, e: &Event| {
            let bounds = match &e.bounds {
                Bounds::Unknown {} => "bounds unknown".to_owned(),
                Bounds::Closed { earliest, latest } => {
                    format!("[{}, {}]", earliest.utc, latest.utc)
                }
            };
            format!(
                "{label} · event no. {} · {} · {bounds}",
                e.id, e.observed.utc
            )
        };
        let result = match self.relation {
            Relation::ABeforeB => "A before B",
            Relation::BBeforeA => "B before A",
            Relation::Overlap => "Order not determined · intervals overlap",
            Relation::Unknown => "Order not determined · no bounds",
        };
        format!(
            "UTC timeline · unconfirmed sample\n{}\n{}\n{result}",
            line("A", &self.events[0]),
            line("B", &self.events[1])
        )
    }
    pub(crate) fn html(&self) -> String {
        let mut html = format!(
            "<strong>{}</strong><p>DFTL0001 · source.bin · reading and bounds in FILETIME units. Closed intervals. A shared point does not prove simultaneity. Rows in recorded order.</p>",
            crate::report::escape(&self.summary()).replace('\n', "<br>")
        );
        for e in &self.events {
            let bounds = match &e.bounds {
                Bounds::Unknown {} => "no bounds".into(),
                Bounds::Closed { earliest, latest } => {
                    format!("from {} to {}", earliest.filetime, latest.filetime)
                }
            };
            let row = format!(
                "Byte {} · no. {} · {} · {bounds}",
                e.offset, e.id, e.observed.filetime
            );
            html.push_str(&format!("<p>{}</p>", crate::report::escape(&row)));
        }
        html
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_small_intervals_match_possible_instants() {
        for a in 0..8 {
            for b in a..8 {
                for c in 0..8 {
                    for d in c..8 {
                        let possible = (a..=b).flat_map(|x| (c..=d).map(move |y| x.cmp(&y)));
                        let expected = if possible.clone().all(|o| o.is_lt()) {
                            Relation::ABeforeB
                        } else if possible.clone().all(|o| o.is_gt()) {
                            Relation::BBeforeA
                        } else {
                            Relation::Overlap
                        };
                        assert_eq!(compare(Some((a, b)), Some((c, d))), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn only_a_complete_pair_is_accepted() {
        let mut raw = [0; SIZE];
        raw[..8].copy_from_slice(MAGIC);
        raw[32] = 1;
        raw[64] = 2;
        for i in 0..SIZE {
            assert!(parse(&raw[..i]).is_err());
        }
        assert!(parse(&raw.repeat(2)).is_err());
        let pair = parse(&raw).unwrap();
        assert_eq!(pair.relation, Relation::Unknown);
        let mut obj = serde_json::to_value(pair).unwrap();
        obj["events"][0]["bounds"]["earliest"] = "0".into();
        assert!(serde_json::from_value::<Snapshot>(obj).is_err());
    }
}
