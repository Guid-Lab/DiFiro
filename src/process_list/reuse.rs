//! PROC-06. Two separately validated lists from one synthetic host.
use super::{Entry, HEADER, ProcessSample, Record};
use crate::{
    Error, Plan, Result, ensure, hash,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const PROFILE: &str = "pid-reuse-sample-v1";
pub(crate) struct Reuse;

// Bound the compact manifest, including two lists with full UTF-16 names.
const MAX_TOTAL: usize = 20;
const SAMPLE: ProcessSample = ProcessSample::Creation;

fn valid_size(size: usize) -> bool {
    let width = SAMPLE.layout().1;
    (2 * HEADER + 2 * width..=2 * HEADER + MAX_TOTAL * width).contains(&size)
        && (size - 2 * HEADER).is_multiple_of(width)
}

impl Module for Reuse {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Processes · PID reuse across two samples",
            format: "DFPL0003_PAIR",
            structure: "pid_reuse_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            valid_size(p.size)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "Two DFPL0003 lists with name and SHA-256, without REGF fields, are required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "Process list pair size does not match")?;
        compare(raw).map(Box::new).map(Inspection::Reuse)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    first_sha256: String,
    second_sha256: String,
    second_offset: usize,
    #[serde(deserialize_with = "object")]
    first: super::Snapshot,
    #[serde(deserialize_with = "object")]
    second: super::Snapshot,
    comparisons: Vec<Row>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Row(#[serde(deserialize_with = "object")] Comparison);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    pid: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    first_offset: Option<usize>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    second_offset: Option<usize>,
    outcome: Outcome,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    PossibleReuse,
    EqualTime,
    MissingTime,
    FirstOnly,
    SecondOnly,
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Self::PossibleReuse => "Possible PID reuse · different creation times",
            Self::EqualTime => "Matching times · continuity unconfirmed",
            Self::MissingTime => "No time · result not determined",
            Self::FirstOnly => "Only in A",
            Self::SecondOnly => "Only in B",
        }
    }
}

fn compare(raw: &[u8]) -> Result<Snapshot> {
    ensure(valid_size(raw.len()), "Wrong size of the DFPL0003 pair")?;
    let count = u32::from_le_bytes(raw[8..HEADER].try_into().unwrap()) as usize;
    let (_, width, max, _) = SAMPLE.layout();
    ensure(
        (1..=max).contains(&count),
        "Invalid count in the first list",
    )?;
    let second_offset = HEADER + count * width;
    let (a, b) = raw
        .split_at_checked(second_offset)
        .ok_or_else(|| Error::Invalid("Incomplete first list".into()))?;
    let first = super::parse(a, SAMPLE)?;
    let mut second = super::parse(b, SAMPLE)?;
    for Record(p) in &mut second.records {
        p.offset += second_offset;
    }
    let mut comparisons = Vec::new();
    fn time(p: &Entry) -> Option<&str> {
        p.timing.as_ref()?.creation_filetime.as_deref()
    }
    for Record(p) in &first.records {
        let other = second.records.iter().find(|Record(q)| q.pid == p.pid);
        let outcome = match other {
            None => Outcome::FirstOnly,
            Some(Record(q)) => match time(p).zip(time(q)) {
                None => Outcome::MissingTime,
                Some((x, y)) if x == y => Outcome::EqualTime,
                Some(_) => Outcome::PossibleReuse,
            },
        };
        comparisons.push(Row(Comparison {
            pid: p.pid,
            first_offset: Some(p.offset),
            second_offset: other.map(|Record(q)| q.offset),
            outcome,
        }));
    }
    for Record(q) in &second.records {
        if !first.records.iter().any(|Record(p)| p.pid == q.pid) {
            comparisons.push(Row(Comparison {
                pid: q.pid,
                first_offset: None,
                second_offset: Some(q.offset),
                outcome: Outcome::SecondOnly,
            }));
        }
    }
    Ok(Snapshot {
        schema: "difiro.pid_reuse/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        first_sha256: hash(a),
        second_sha256: hash(b),
        second_offset,
        first,
        second,
        comparisons,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let mut s = format!(
            "PID observations · A {} · B {}\nThe sample assumes a shared host and clock. Order and identity of processes unconfirmed.",
            self.first.records.len(),
            self.second.records.len()
        );
        for Row(c) in &self.comparisons {
            write!(s, "\nPID {} · {}", c.pid, c.outcome.label()).unwrap();
            for (name, list) in [("A", &self.first), ("B", &self.second)] {
                if let Some(Record(p)) = list.records.iter().find(|Record(p)| p.pid == c.pid) {
                    write!(
                        s,
                        "\n  {name} · byte {} · {} · {}",
                        p.offset,
                        p.image,
                        p.timing.as_ref().unwrap().creation()
                    )
                    .unwrap();
                }
            }
        }
        s
    }
    pub(crate) fn html(&self) -> String {
        format!(
            "<pre>{}</pre><h4>A · from byte 0 · SHA-256 <code>{}</code></h4>{}<h4>B · from byte {} · SHA-256 <code>{}</code></h4>{}",
            crate::report::escape(&self.summary()),
            self.first_sha256,
            self.first.html(),
            self.second_offset,
            self.second_sha256,
            self.second.html()
        )
    }
}

#[test]
fn both_complete_lists_required() {
    let mut one = b"DFPL0003".to_vec();
    one.extend(1u32.to_le_bytes());
    one.extend(88u32.to_le_bytes());
    one.extend(0u32.to_le_bytes());
    one.push(b'X');
    one.extend([0; 143]);
    let mut pair = one.repeat(2);
    assert_eq!(
        compare(&pair).unwrap().comparisons[0].0.outcome,
        Outcome::EqualTime
    );
    for n in 0..pair.len() {
        assert!(compare(&pair[..n]).is_err());
    }
    pair.push(0);
    assert!(compare(&pair).is_err());
}
