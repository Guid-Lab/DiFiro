//! NET-22. Compare two bounded IP Helper frames. Never query the host.
use crate::{
    Error, Plan, Result, ensure, hash,
    ip_live::{self, SIZE, Table},
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const PROFILE: &str = "ip-pair-sample-v1";
pub(crate) const LOCATION: &str = "source.bin · frames A and B from bytes 0 and 4168. Absolute positions from zero. # marks an IPv6 scope.";
const NOTICE: &str = "The gap between samples remains unobserved. Entries were compared without confirming process identity, connection continuity, host, or clock.";
pub(crate) struct Pair;

impl Module for Pair {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "TCP or UDP · offline comparison of two samples",
            format: "IP_HELPER_FRAME_X2",
            structure: "ip_pair_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.size == 2 * SIZE
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "The pair requires a name, 8336 B, and SHA-256 without REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        compare(bytes.unwrap_or_default())
            .map(Box::new)
            .map(Inspection::Pair)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub offset: usize,
    pub endpoints: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub pid: Option<u32>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub state: Option<String>,
}

impl Entry {
    fn same_key(&self, other: &Self) -> bool {
        self.endpoints == other.endpoints && self.pid == other.pid
    }
    /// The scope follows `#` in the endpoint text.
    pub(crate) fn swap_scopes(&mut self) {
        let mut text = String::new();
        for (i, part) in self.endpoints.split('#').enumerate() {
            let digits = part.bytes().take_while(u8::is_ascii_digit).count();
            match part[..digits].parse::<u32>() {
                Ok(scope) if i > 0 => {
                    write!(text, "#{}{}", scope.swap_bytes(), &part[digits..]).unwrap();
                }
                _ if i > 0 => write!(text, "#{part}").unwrap(),
                _ => text.push_str(part),
            }
        }
        self.endpoints = text;
    }
    pub(crate) fn label(&self) -> String {
        format!(
            "{} · PID {} · {} · byte {}",
            self.endpoints,
            self.pid.map_or_else(|| "none".into(), |v| v.to_string()),
            self.state.as_deref().unwrap_or("UDP"),
            self.offset
        )
    }
}

#[test]
fn scopes_of_older_sessions_keep_their_written_form() {
    let entry = |text: &str| Entry {
        offset: 4,
        endpoints: text.into(),
        pid: None,
        state: None,
    };
    for (new, old) in [
        (
            "[fe80::1]:5#16909060 → [fe80::2]:6#9",
            "[fe80::1]:5#67305985 → [fe80::2]:6#150994944",
        ),
        ("[::]:5353#0", "[::]:5353#0"),
        ("192.0.2.1:80 → 192.0.2.2:81", "192.0.2.1:80 → 192.0.2.2:81"),
    ] {
        let mut e = entry(new);
        e.swap_scopes();
        assert_eq!(e.endpoints, old);
        e.swap_scopes();
        assert_eq!(e.endpoints, new);
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Row(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Frame {
    pub(crate) sha256: String,
    count: usize,
    #[serde(deserialize_with = "object")]
    pub(crate) interval: crate::clock::Interval,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    table: String,
    #[serde(deserialize_with = "object")]
    a: Frame,
    #[serde(deserialize_with = "object")]
    b: Frame,
    unchanged: usize,
    added: Vec<Row>,
    removed: Vec<Row>,
    changed: Vec<[Row; 2]>,
    ambiguous_a: Vec<Row>,
    ambiguous_b: Vec<Row>,
}

pub(crate) fn read(table: Table, raw: &[u8], base: usize) -> Result<(Frame, Vec<Entry>)> {
    let (data, _) = ip_live::decode(table, raw)?;
    let mut rows = if data.len() == 4 {
        Vec::new()
    } else {
        match table {
            Table::Tcp4 => crate::tcp4_list::entries(data)?,
            Table::Tcp6 => crate::tcp6_list::entries(data)?,
            Table::Udp4 => crate::udp4_list::entries(data)?,
            Table::Udp6 => crate::udp6_list::entries(data)?,
        }
    };
    for row in &mut rows {
        row.offset += base + ip_live::START;
    }
    Ok((
        Frame {
            sha256: hash(raw),
            count: rows.len(),
            interval: crate::clock::interval(&raw[SIZE - 16..], "synthetic_unconfirmed")?,
        },
        rows,
    ))
}

pub(crate) fn identify(first: &[u8]) -> Result<(Table, &'static str)> {
    [
        (Table::Tcp4, "TCP IPv4"),
        (Table::Tcp6, "TCP IPv6"),
        (Table::Udp4, "UDP IPv4"),
        (Table::Udp6, "UDP IPv6"),
    ]
    .into_iter()
    .find(|(t, _)| first.starts_with(ip_live::magic(*t)))
    .ok_or_else(|| Error::Invalid("Unknown type of the first frame".into()))
}
fn compare(raw: &[u8]) -> Result<Snapshot> {
    ensure(raw.len() == 2 * SIZE, "Incomplete or excess frame pair")?;
    let (first, last) = raw.split_at(SIZE);
    let (table, name) = identify(first)?;
    let (a, left) = read(table, first, 0)?;
    let (b, mut right) = read(table, last, SIZE)?;
    let ticks = |s: &[u8]| u64::from_le_bytes(s.try_into().unwrap());
    ensure(
        ticks(&first[SIZE - 8..]) < ticks(&last[SIZE - 16..SIZE - 8]),
        "Samples A and B are not in strict order",
    )?;
    let mut result = Snapshot {
        schema: "difiro.ip_pair/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        table: name.into(),
        a,
        b,
        unchanged: 0,
        added: vec![],
        removed: vec![],
        changed: vec![],
        ambiguous_a: vec![],
        ambiguous_b: vec![],
    };
    // At most 32 entries per side. Cancel exact occurrences first so a
    // reordered duplicate cannot consume a different state of the same key.
    let mut remaining = Vec::new();
    for x in left {
        if let Some(i) = right
            .iter()
            .position(|y| x.same_key(y) && x.state == y.state)
        {
            right.remove(i);
            result.unchanged += 1;
        } else {
            remaining.push(x);
        }
    }
    while !remaining.is_empty() {
        let x = remaining.remove(0);
        let Some(i) = right.iter().position(|y| x.same_key(y)) else {
            result.removed.push(Row(x));
            continue;
        };
        if x.pid.is_some()
            && !remaining.iter().any(|z| x.same_key(z))
            && !right[i + 1..].iter().any(|z| x.same_key(z))
        {
            result.changed.push([Row(x), Row(right.remove(i))]);
        } else {
            // Keep the entire unmatched group. Never pair by row position.
            for (group, target) in [
                (&mut remaining, &mut result.ambiguous_a),
                (&mut right, &mut result.ambiguous_b),
            ] {
                while let Some(j) = group.iter().position(|z| x.same_key(z)) {
                    target.push(Row(group.remove(j)));
                }
            }
            result.ambiguous_a.push(Row(x));
        }
    }
    result.ambiguous_a.sort_by_key(|r| r.0.offset);
    result.ambiguous_b.sort_by_key(|r| r.0.offset);
    result.added = right.into_iter().map(Row).collect();
    Ok(result)
}

impl Snapshot {
    pub(crate) fn swap_scopes(&mut self) {
        [
            &mut self.added,
            &mut self.removed,
            &mut self.ambiguous_a,
            &mut self.ambiguous_b,
        ]
        .into_iter()
        .flatten()
        .chain(self.changed.iter_mut().flatten())
        .for_each(|r| r.0.swap_scopes());
    }
    pub(crate) fn summary(&self) -> String {
        let mut s = format!(
            "{} · A {} · B {} · matching entries {}\n{NOTICE}",
            self.table, self.a.count, self.b.count, self.unchanged
        );
        for (label, rows) in [
            ("Added", &self.added),
            ("Removed", &self.removed),
            ("Ambiguous A", &self.ambiguous_a),
            ("Ambiguous B", &self.ambiguous_b),
        ] {
            write!(s, "\n{label} · {}", rows.len()).unwrap();
            for r in rows {
                write!(s, "\n  {}", r.0.label()).unwrap();
            }
        }
        write!(s, "\nState changes · {}", self.changed.len()).unwrap();
        for [x, y] in &self.changed {
            write!(
                s,
                "\n  {} → {} · byte {}",
                x.0.label(),
                y.0.state.as_deref().unwrap_or_default(),
                y.0.offset
            )
            .unwrap();
        }
        s
    }
    pub(crate) fn html(&self) -> String {
        use crate::report::escape;
        let mut s = format!("<p>{LOCATION}</p><pre>{}</pre>", escape(&self.summary()));
        for (id, frame) in [("A", &self.a), ("B", &self.b)] {
            write!(
                s,
                "<p>{id} · {}<br>SHA-256 <code>{}</code></p>",
                escape(&frame.interval.summary()),
                escape(&frame.sha256)
            )
            .unwrap();
        }
        s
    }
}

#[test]
fn rejects_every_truncation_and_trailing_byte() {
    let raw = [0; 2 * SIZE + 1];
    for n in 0..2 * SIZE {
        assert!(compare(&raw[..n]).is_err());
    }
    assert!(compare(&raw).is_err());
}
