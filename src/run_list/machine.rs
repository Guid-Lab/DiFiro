//! DFRN0004. A fixed sequence of four HKLM queries, including unsuccessful opens.
//! DFRN0006. The same queries with full names and data. An interrupted query is a gap.
use super::*;

pub const MACHINE: &str = "run-machine-lab-v1";
pub const MACHINE_FULL: &str = "run-machine-lab-v2";
pub(super) const FULL_LOCATION: &str = "DFRN0006 · source.bin · FILETIME at 8 and 16. From 24, four HKLM SOFTWARE\\Microsoft\\Windows\\CurrentVersion queries of 20 B each. From 104, variable-length entries in query order.";
pub(super) const LOCATION: &str = "DFRN0004 · source.bin · FILETIME at 8 and 16. From 24, four HKLM SOFTWARE\\Microsoft\\Windows\\CurrentVersion queries of 20 B each. From 104, entries of 606 B each. Scope +0, type +4, length +8, UTF-16LE name +12, data +76, key +598, view +602.";
const START: usize = 104;
pub(crate) struct Machine<const FULL: bool>;
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    queries: [Query; 4],
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    gaps: Option<usize>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Query(#[serde(deserialize_with = "object")] Outcome);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    offset: usize,
    key: String,
    view_bits: u32,
    open_code: u32,
    end_code: u32,
    count: usize,
    status: String,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}
impl Survey {
    pub(super) fn gaps(&self) -> Option<usize> {
        self.gaps
    }
    pub(super) fn summary(&self) -> String {
        let mut out = self
            .gaps
            .map(|g| format!("\nHKLM · gaps {g}"))
            .unwrap_or_default();
        for Query(q) in &self.queries {
            out.push_str(&format!(
                "\nHKLM · {} · {} bit · {} · entries {} · open {} · end {} · byte {}",
                q.key, q.view_bits, q.status, q.count, q.open_code, q.end_code, q.offset
            ));
        }
        out
    }
}
fn valid_size(n: usize) -> bool {
    (START..=START + VIEWS_WIDTH * MAX_ROWS).contains(&n) && (n - START).is_multiple_of(VIEWS_WIDTH)
}
fn valid_full_size(n: usize) -> bool {
    (START..=wide::MAX_FRAME).contains(&n)
}
impl<const FULL: bool> Module for Machine<FULL> {
    fn descriptor(&self) -> &'static Descriptor {
        if FULL {
            return &Descriptor {
                id: MACHINE_FULL,
                name: "Windows Autostart · HKLM in the lab · full names and data",
                format: "DFRN0006",
                structure: "run_list_v6",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        &Descriptor {
            id: MACHINE,
            name: "Windows Autostart · HKLM in the lab",
            format: "DFRN0004",
            structure: "run_list_v4",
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
                && if FULL {
                    valid_full_size(p.size)
                } else {
                    valid_size(p.size)
                },
            "Invalid HKLM read plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("HKLM read missing".into()))?;
        ensure(raw.len() == p.size, "HKLM size does not match the plan")?;
        if FULL {
            parse_full(raw).map(Inspection::Run)
        } else {
            parse(raw).map(Inspection::Run)
        }
    }
}
fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()) && raw.starts_with(b"DFRN0004"),
        "Invalid HKLM frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let mut queries = Vec::new();
    let mut records = Vec::new();
    for (i, (id, key, view_bits)) in [
        (1, "Run", 32),
        (1, "Run", 64),
        (2, "RunOnce", 32),
        (2, "RunOnce", 64),
    ]
    .into_iter()
    .enumerate()
    {
        let offset = 24 + i * 20;
        ensure(
            word(offset) == id && word(offset + 4) == view_bits,
            "Different HKLM query scope or order",
        )?;
        let (open_code, end_code, count) = (
            word(offset + 8),
            word(offset + 12),
            word(offset + 16) as usize,
        );
        let status = match (open_code, end_code, count) {
            (2, 0, 0) => "Key missing",
            (5, 0, 0) => "Access denied",
            (0, 259, 0) => "Empty key",
            (0, 259, _) => "Values read",
            (0, 5, _) => "Access denied during the read",
            (0, 234, _) => "Buffer exceeded",
            _ => {
                return Err(Error::Invalid(
                    "Inconsistent or unsupported HKLM query result".into(),
                ));
            }
        };
        ensure(count <= MAX_ROWS - records.len(), "Too many HKLM values")?;
        for _ in 0..count {
            let at = START + records.len() * VIEWS_WIDTH;
            ensure(
                at + VIEWS_WIDTH <= raw.len()
                    && word(at) == 1
                    && word(at + WIDTH) == id
                    && word(at + KEYS_WIDTH) == view_bits
                    && word(at + 8) > 0,
                "Entry not from the HKLM read",
            )?;
            // The v3 validator accepts a strict ASCII subset. Preserve the original
            // wide buffer in source.bin and require a lossless narrowing, including padding.
            let mut row = raw[at..at + VIEWS_WIDTH].to_vec();
            row[12..76].fill(0);
            for (j, pair) in raw[at + 12..at + 76].as_chunks::<2>().0.iter().enumerate() {
                ensure(
                    pair[1] == 0 && (j < 31 || pair[0] == 0),
                    "Name outside the HKLM range",
                )?;
                row[12 + j] = pair[0];
            }
            records.push(row);
        }
        queries.push(Query(Outcome {
            offset,
            key: key.into(),
            view_bits,
            open_code,
            end_code,
            count,
            status: status.into(),
        }));
    }
    ensure(
        START + records.len() * VIEWS_WIDTH == raw.len(),
        "Extra HKLM records",
    )?;
    let mut rows = Vec::new();
    if !records.is_empty() {
        let mut views = b"DFRN0003".to_vec();
        views.extend((records.len() as u32).to_le_bytes());
        views.extend(records.into_iter().flatten());
        rows = RunSample::Views.parse(&views)?.records;
        for Record(e) in &mut rows {
            e.offset += START - HEADER;
        }
    }
    Ok(Snapshot {
        schema: "difiro.run_list/4".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: rows,
        machine: Some(Box::new(Survey {
            interval,
            queries: queries.try_into().expect("four fixed queries"),
            gaps: None,
        })),
        profiles: None,
        startup: None,
        tasks: None,
        services: None,
        shellex: None,
        publisher: None,
    })
}

const QUERIES: [(u32, &str, u32); 4] = [
    (1, "Run", 32),
    (1, "Run", 64),
    (2, "RunOnce", 32),
    (2, "RunOnce", 64),
];

fn parse_full(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_full_size(raw.len()) && raw.starts_with(b"DFRN0006"),
        "Invalid HKLM frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| wide::word(raw, i);
    let (mut queries, mut rows, mut gaps) = (Vec::new(), Vec::new(), 0);
    let mut at = START;
    for (i, (id, key, view_bits)) in QUERIES.into_iter().enumerate() {
        let offset = 24 + i * 20;
        ensure(
            word(offset) == id && word(offset + 4) == view_bits,
            "Different HKLM query scope or order",
        )?;
        let (open_code, end_code, count) = (
            word(offset + 8),
            word(offset + 12),
            word(offset + 16) as usize,
        );
        let (status, gap) = wide::query_status(open_code, end_code, count)?;
        gaps += usize::from(gap);
        ensure(count <= wide::MAX_ROWS - rows.len(), "Too many HKLM values")?;
        let mut names = Default::default();
        for _ in 0..count {
            let (e, next) = wide::record(raw, at, (1, id, view_bits), &mut names)?;
            rows.push(Record(e));
            at = next;
        }
        queries.push(Query(Outcome {
            offset,
            key: key.into(),
            view_bits,
            open_code,
            end_code,
            count,
            status,
        }));
    }
    ensure(at == raw.len(), "Extra HKLM data")?;
    Ok(Snapshot {
        schema: "difiro.run_list/6".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: rows,
        machine: Some(Box::new(Survey {
            interval,
            queries: queries.try_into().expect("four fixed queries"),
            gaps: Some(gaps),
        })),
        profiles: None,
        startup: None,
        tasks: None,
        services: None,
        shellex: None,
        publisher: None,
    })
}

/// RUN-11. The whole reading with full values, one scope for each key and view.
pub(super) fn readout(raw: &[u8]) -> Result<compare::State> {
    let s = parse_full(raw)?;
    let Some(m) = s.machine else {
        return Err(Error::Invalid("Run and RunOnce read missing".into()));
    };
    let mut rows = s.records.iter();
    Ok(compare::State {
        interval: Some(m.interval),
        view: None,
        list_gap: None,
        scopes: m
            .queries
            .into_iter()
            .map(|Query(q)| compare::Scope {
                label: format!("HKLM {} · {}-bit view", q.key, q.view_bits),
                place: None,
                gap: compare::gap(&q.status),
                rows: rows
                    .by_ref()
                    .take(q.count)
                    .map(|r| compare::registry_row(raw, &r.0))
                    .collect(),
            })
            .collect(),
    })
}
