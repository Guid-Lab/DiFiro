//! SVC-07. Resolve direct dependencies within one synthetic snapshot only.
use super::{Record, number, unicode_name};
use crate::{Error, Result, ensure, modules::object};
use serde::{Deserialize, Serialize};

pub(super) const MAX: usize = 8;
pub(super) const WIDTH: usize = 412;
const LIST: usize = 156;
const LIMIT: usize = 6;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Dependencies {
    error: u32,
    edges: Vec<Edge>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Edge(#[serde(deserialize_with = "object")] Link);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    offset: usize,
    name: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    target_offset: Option<usize>,
    status: Status,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Group,
    Missing,
    Service,
    Cycle,
}

impl Dependencies {
    fn parse(raw: &[u8], start: usize, records: &[Record]) -> Result<Self> {
        let error = number(&raw[start + 152..start + LIST]);
        let mut edges = Vec::new();
        let mut at = start + LIST;
        let mut rest = &raw[at..start + WIDTH];
        // Consume whole UTF-16 strings. One extra NUL is mandatory after the last.
        while !rest.starts_with(&[0, 0]) {
            let invalid = || Error::Invalid(format!("Invalid dependency list, byte {at}"));
            if error != 0 || edges.len() == LIMIT {
                return Err(invalid());
            }
            let end = rest
                .as_chunks::<2>()
                .0
                .iter()
                .position(|w| *w == [0, 0])
                .ok_or_else(invalid)?
                * 2
                + 2;
            let group = rest.starts_with(&[b'+', 0]);
            let skip = if group { 2 } else { 0 };
            if end - skip > 128 {
                return Err(invalid());
            }
            let mut name = unicode_name(&rest[skip..end], at + skip)?;
            let (status, target_offset) = if group {
                name.insert(0, '+');
                (Status::Group, None)
            } else {
                let key = name.to_uppercase();
                match records.iter().find(|r| r.0.name.to_uppercase() == key) {
                    Some(r) => (Status::Service, Some(r.0.offset)),
                    None => (Status::Missing, None),
                }
            };
            edges.push(Edge(Link {
                offset: at,
                name,
                target_offset,
                status,
            }));
            rest = &rest[end..];
            at += end;
        }
        if let Some(i) = rest.iter().position(|&b| b != 0) {
            return Err(Error::Invalid(format!(
                "Data after the end of dependencies, byte {}",
                at + i
            )));
        }
        Ok(Self { error, edges })
    }

    pub(super) fn label(&self) -> String {
        if self.error != 0 {
            return format!("read failed (code {})", self.error);
        }
        if self.edges.is_empty() {
            return "empty list".into();
        }
        self.edges
            .iter()
            .map(|Edge(e)| {
                let label = match e.status {
                    Status::Group => "group not expanded",
                    Status::Missing => "outside the sample",
                    Status::Service => "service",
                    Status::Cycle => "cycle",
                };
                let target = e
                    .target_offset
                    .map(|v| format!(" · record {v}"))
                    .unwrap_or_default();
                format!("{} · {label}{target} · byte {}", e.name, e.offset)
            })
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

pub(super) fn resolve(raw: &[u8], records: &mut [Record]) -> Result<()> {
    ensure(records.len() <= MAX, "Too many services in the graph")?;
    let offsets: Vec<_> = records.iter().map(|r| r.0.offset).collect();
    let mut lists = offsets
        .iter()
        .map(|&at| Dependencies::parse(raw, at, records))
        .collect::<Result<Vec<_>>>()?;
    // Transitive closure on at most eight nodes, no recursive presentation.
    let mut reach = [[false; MAX]; MAX];
    for (i, list) in lists.iter().enumerate() {
        for Edge(e) in &list.edges {
            if let Some(target) = e.target_offset {
                reach[i][offsets.binary_search(&target).expect("known record")] = true;
            }
        }
    }
    for k in 0..records.len() {
        for i in 0..records.len() {
            for j in 0..records.len() {
                reach[i][j] |= reach[i][k] && reach[k][j];
            }
        }
    }
    for (i, list) in lists.iter_mut().enumerate() {
        for Edge(e) in &mut list.edges {
            if let Some(target) = e.target_offset
                && reach[offsets.binary_search(&target).expect("known record")][i]
            {
                e.status = Status::Cycle;
            }
        }
    }
    for (r, list) in records.iter_mut().zip(lists) {
        r.0.dependencies = Some(list);
    }
    Ok(())
}

#[test]
fn all_prefixes_and_missing_final_terminator() {
    let mut raw = b"DFSL0007".to_vec();
    raw.extend(8u32.to_le_bytes());
    for i in 0..8u32 {
        let next = (i + 1) % 8;
        for n in [i, next, if next == 0 { 0 } else { 234 }, 1] {
            raw.extend(n.to_le_bytes());
        }
        let mut row = [0; WIDTH];
        row[0] = 16;
        row[4] = 1;
        row[24] = b'A' + i as u8;
        for j in (LIST..WIDTH - 4).step_by(2) {
            row[j] = b'A';
        }
        row[LIST + 126] = 0;
        raw.extend(row);
    }
    let parse = |s: &[u8]| super::parse(s, &super::ServiceSample::Graph);
    assert_eq!(parse(&raw).unwrap().records.len(), MAX);
    for end in 0..raw.len() {
        assert!(parse(&raw[..end]).is_err());
    }
    let length = raw.len();
    raw[length - 4] = b'A';
    assert!(parse(&raw).is_err());
}
