//! DI-006n/o/t. Synthetic and local lab TCP/IPv4. No sockets or address lookups.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
pub(crate) mod live;
pub use live::LIVE;
pub(crate) use live::{LocalTable, ORIGIN};

pub const PROFILE: &str = "tcp4-list-sample-v1";
pub const MIB: &str = "tcp4-mib-x64-sample-v1";
const MIB_SCHEMA: &str = "difiro.tcp4_list/2";
const MIB_LOCATION: &str = "MIB_TCPTABLE_OWNER_PID x64 · source.bin · Positions from zero. Count at byte 0, records from 4 every 24 bytes. State +0, local IPv4 +4 and port +8, remote IPv4 +12 and port +16, PID +20. The two extra bytes of each port field are kept without interpretation.";

#[derive(Clone, Copy)]
struct Layout {
    header: usize,
    width: usize,
    remote: usize,
    schema: &'static str,
}

const DFT: Layout = Layout {
    header: 12,
    width: 20,
    remote: 10,
    schema: "difiro.tcp4_list/1",
};
const X64: Layout = Layout {
    header: 4,
    width: 24,
    remote: 12,
    schema: MIB_SCHEMA,
};
const MAX_ROWS: usize = 32;
pub(crate) const LOCATION: &str = "DFT40001 · source.bin · Positions from zero. State +0, local IPv4 +4 and port +8, remote IPv4 +10 and port +14, PID +16.";
pub(crate) const STATES: [&str; 12] = [
    "CLOSED",
    "LISTEN",
    "SYN_SENT",
    "SYN_RCVD",
    "ESTABLISHED",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "CLOSE_WAIT",
    "CLOSING",
    "LAST_ACK",
    "TIME_WAIT",
    "DELETE_TCB",
];

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    records: Vec<Record>,
    #[serde(
        default,
        deserialize_with = "live::read",
        skip_serializing_if = "Option::is_none"
    )]
    live: Option<Box<live::Details>>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    offset: usize,
    state_code: u32,
    state: String,
    local: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    remote: Option<String>,
    // Bind even meaningless LISTEN bytes to the inspected layout.
    remote_bytes: [u8; 6],
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pid: Option<u32>,
    // Only the low WORD of each port DWORD is decoded. Bind the other bytes too.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_high"
    )]
    port_high_bytes: Option<[u8; 4]>,
}

fn read_high<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<[u8; 4]>, D::Error> {
    <[u8; 4]>::deserialize(d).map(Some)
}

pub(crate) struct Tcp4Sample<const NATIVE: bool>;
impl<const NATIVE: bool> Tcp4Sample<NATIVE> {
    const LAYOUT: Layout = if NATIVE { X64 } else { DFT };
}
impl<const NATIVE: bool> Module for Tcp4Sample<NATIVE> {
    fn descriptor(&self) -> &'static Descriptor {
        if NATIVE {
            return &Descriptor {
                id: MIB,
                name: "Windows x64 · synthetic TCP IPv4 buffer",
                format: "MIB_TCPTABLE_OWNER_PID x64",
                structure: "tcp4_list_v2",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        &Descriptor {
            id: PROFILE,
            name: "Windows · synthetic TCP IPv4 table",
            format: "DFT40001",
            structure: "tcp4_list_v1",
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
                && crate::batch::portable(&p.source_name),
            "TCP IPv4 table requires a name and SHA-256 without REGF fields",
        )?;
        ensure(
            Self::LAYOUT.valid_size(p.size),
            "TCP IPv4 table size not allowed",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No TCP IPv4 table".into()))?;
        ensure(raw.len() == p.size, "TCP IPv4 table size does not match")?;
        Self::LAYOUT.parse(raw).map(Inspection::Tcp4)
    }
}

fn endpoint([a, b, c, d, hi, lo]: [u8; 6], allow_any: bool) -> Result<String> {
    let ip = Ipv4Addr::new(a, b, c, d);
    let port = u16::from_be_bytes([hi, lo]);
    ensure(port != 0, "Zero port is outside the TCP IPv4 profile")?;
    ensure(
        allow_any || !ip.is_unspecified(),
        "Unspecified address on a TCP IPv4 entry that is not listening",
    )?;
    Ok(format!("{ip}:{port}"))
}

impl Layout {
    fn valid_size(self, size: usize) -> bool {
        (self.header + self.width..=self.header + self.width * MAX_ROWS).contains(&size)
            && (size - self.header).is_multiple_of(self.width)
    }

    fn parse(self, raw: &[u8]) -> Result<Snapshot> {
        ensure(
            self.valid_size(raw.len())
                && (self.schema == MIB_SCHEMA || raw.starts_with(b"DFT40001")),
            "Invalid TCP IPv4 table format",
        )?;
        let number = |b: &[u8]| u32::from_le_bytes(b.try_into().expect("DWORD"));
        let rows = raw[self.header..].chunks_exact(self.width);
        ensure(
            number(&raw[self.header - 4..self.header]) as usize == rows.len(),
            "TCP IPv4 entry count does not match",
        )?;
        let mut records = Vec::with_capacity(rows.len());
        for (i, row) in rows.enumerate() {
            let state_code = number(&row[..4]);
            ensure((1..=12).contains(&state_code), "Unknown TCP IPv4 state")?;
            let listening = state_code == 2;
            let local = endpoint(row[4..10].try_into().unwrap(), listening)?;
            let remote_bytes = row[self.remote..self.remote + 6].try_into().unwrap();
            let remote = if listening {
                None
            } else {
                Some(endpoint(remote_bytes, false)?)
            };
            let pid = number(&row[self.width - 4..]);
            records.push(Record(Entry {
                offset: self.header + i * self.width,
                port_high_bytes: (self.schema == MIB_SCHEMA)
                    .then(|| [row[10], row[11], row[18], row[19]]),
                state_code,
                state: STATES[state_code as usize - 1].into(),
                local,
                remote,
                remote_bytes,
                pid: (pid != 0).then_some(pid),
            }));
        }
        Ok(Snapshot {
            schema: self.schema.into(),
            source_kind: "synthetic_unconfirmed".into(),
            records,
            live: None,
        })
    }
}

impl Entry {
    fn remote_label(&self) -> &str {
        self.remote.as_deref().unwrap_or("not applicable")
    }
    fn pid_label(&self) -> String {
        self.pid.map_or_else(|| "none".into(), |p| p.to_string())
    }
}

pub(crate) fn entries(data: &[u8]) -> Result<Vec<crate::ip_pair::Entry>> {
    Ok(X64
        .parse(data)?
        .records
        .into_iter()
        .map(|Record(e)| crate::ip_pair::Entry {
            offset: e.offset,
            endpoints: match e.remote {
                Some(peer) => format!("{} → {peer}", e.local),
                None => e.local,
            },
            pid: e.pid,
            state: Some(e.state),
        })
        .collect())
}

impl Snapshot {
    pub(crate) fn select(&mut self, f: &crate::batch::filter::Filter<'_>) -> (usize, usize) {
        let total = self.records.len();
        self.records
            .retain(|Record(e)| f.matches("4", "tcp", &e.local, e.remote.as_deref(), e.pid));
        (total, self.records.len())
    }
    // UI-15. Neutral rows for the shared view table.
    pub(crate) fn rows(&self) -> Vec<crate::view::Connection> {
        self.records
            .iter()
            .map(|Record(e)| crate::view::Connection {
                offset: e.offset,
                protocol: "TCP",
                state: Some(e.state.clone()),
                local: e.local.clone(),
                local_scope: 0,
                remote: e.remote.clone(),
                remote_scope: 0,
                pid: e.pid,
            })
            .collect()
    }
    pub(crate) fn location(&self) -> &'static str {
        if self.live.is_some() {
            live::LOCATION
        } else if self.schema == MIB_SCHEMA {
            MIB_LOCATION
        } else {
            LOCATION
        }
    }

    pub(crate) fn within(&self, start: u128, end: u128) -> bool {
        self.live
            .as_ref()
            .is_some_and(|v| v.read_interval.within(start, end))
    }
    fn heading(&self) -> String {
        if let Some(v) = &self.live {
            return format!(
                "TCP IPv4 · {} · local Windows x64 read · {} calls. {} Process identity and completeness unconfirmed. Entries may change between reads.",
                self.records.len(),
                v.calls.len(),
                v.read_interval.summary()
            );
        }
        format!(
            "TCP IPv4 · {}{}. Synthetic sample. Process identity and completeness unconfirmed.",
            self.records.len(),
            if self.schema == MIB_SCHEMA {
                " · MIB x64"
            } else {
                ""
            }
        )
    }
    pub(crate) fn summary(&self) -> String {
        let mut out = self.heading();
        out.push_str("\nState · local · remote · PID · position");
        for Record(e) in &self.records {
            out.push_str(&format!(
                "\n{} · {} · {} · PID {} · byte {}",
                e.state,
                e.local,
                e.remote_label(),
                e.pid_label(),
                e.offset
            ));
        }
        out
    }
    pub(crate) fn html(&self) -> String {
        use crate::report::escape;
        let mut out = format!(
            "<strong>{}</strong><p>{}</p><p>LISTEN means listening. Address 0.0.0.0 covers all interfaces. For a listening entry, the remote fields do not identify a peer. A PID may be reused. The state does not confirm that data was sent.</p><table><thead><tr><th>Byte</th><th>State</th><th>Local</th><th>Remote</th><th>PID</th></tr></thead><tbody>",
            self.heading(),
            self.location()
        );
        for Record(e) in &self.records {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{} ({})</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e.offset,
                escape(&e.state),
                e.state_code,
                escape(&e.local),
                escape(e.remote_label()),
                e.pid_label()
            ));
        }
        out.push_str("</tbody></table>");
        out
    }
}

#[test]
fn rejects_every_truncation_and_trailing_data() {
    for layout in [DFT, X64] {
        let mut raw = vec![0; layout.header + MAX_ROWS * layout.width];
        if layout.schema == DFT.schema {
            raw[..8].copy_from_slice(b"DFT40001");
        }
        raw[layout.header - 4] = MAX_ROWS as u8;
        for row in raw[layout.header..].chunks_exact_mut(layout.width) {
            row[0] = 2;
            row[9] = 80;
        }
        assert!(layout.parse(&raw).is_ok());
        for end in 0..raw.len() {
            assert!(layout.parse(&raw[..end]).is_err());
        }
        raw.push(0);
        assert!(layout.parse(&raw).is_err());
    }
}
