//! Synthetic and local Windows x64 TCP/IPv6 table. No network calls.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

use crate::ip_live::{self as live, API, SIZE};
pub const LIVE: &str = "win32-tcp6-v1";
pub(crate) const ORIGIN: &str =
    "win32://iphlpapi/GetExtendedTcpTable/AF_INET6/TCP_TABLE_OWNER_PID_ALL";
const LIVE_LOCATION: &str = "DFT6L001 · source.bin · GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL. From byte 8 every 12 B: capacity, code and pdwSize. Count at byte 56, records from 60 every 56 B. Addresses +0 and +24, scopes +16 and +40, ports +20 and +44, state +48, PID +52. FILETIME from 4152 and 4160.";
pub(crate) struct LocalTable;
impl Module for LocalTable {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Windows x64 · local TCP IPv6 table with PID",
            format: "DFT6L001",
            structure: "tcp6_list_v2",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "local_lab",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.control.is_none()
                && p.root.is_none()
                && p.sha256.is_none()
                && p.size == SIZE
                && p.source_name == API,
            "TCP IPv6 read requires GetExtendedTcpTable and 4168 B with no reference or REGF fields",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let (data, details) = live::decode(crate::ip_live::Table::Tcp6, bytes.unwrap_or_default())?;
        let mut records = if data.len() == HEADER {
            Vec::new()
        } else {
            parse(data)?.records
        };
        for r in &mut records {
            r.0.offset += live::START;
        }
        Ok(Inspection::Tcp6(Snapshot {
            schema: Schema::Live,
            source_kind: live::LOCAL.into(),
            records,
            live: Some(Box::new(details)),
        }))
    }
}

// Empty IPv4 and IPv6 records have identical shapes in the untagged
// inspection enum. Require an exact string discriminator before matching.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
enum Schema {
    #[serde(rename = "difiro.tcp6_list/1")]
    Fixture,
    #[serde(rename = "difiro.tcp6_list/2")]
    Live,
}
impl TryFrom<String> for Schema {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "difiro.tcp6_list/1" => Ok(Self::Fixture),
            "difiro.tcp6_list/2" => Ok(Self::Live),
            _ => Err("Invalid TCP IPv6 schema"),
        }
    }
}

pub const PROFILE: &str = "tcp6-mib-x64-sample-v1";
pub(crate) const LOCATION: &str = "MIB_TCP6TABLE_OWNER_PID x64 · source.bin · Count at byte 0, records from 4 every 56 bytes. Addresses +0 and +24, scopes +16 and +40, ports +20 and +44, state +48, PID +52. The two extra bytes of each port are kept without interpretation.";
const HEADER: usize = 4;
const WIDTH: usize = 56;
const MAX_ROWS: usize = 32;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: Schema,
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
    local: String,
    local_scope_id: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    remote: Option<String>,
    remote_scope_id: u32,
    // Preserve all remote bytes including unused LISTEN fields.
    remote_hex: String,
    port_high_bytes: [u8; 4],
    state_code: u32,
    state: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pid: Option<u32>,
}

pub(crate) struct Tcp6Sample;
impl Module for Tcp6Sample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows x64 · synthetic TCP IPv6 buffer",
            format: "MIB_TCP6TABLE_OWNER_PID x64",
            structure: "tcp6_list_v1",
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
            "TCP IPv6 table requires a name and SHA-256 without REGF fields",
        )?;
        ensure(valid_size(p.size), "TCP IPv6 table size not allowed")
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No TCP IPv6 table".into()))?;
        ensure(raw.len() == p.size, "TCP IPv6 table size does not match")?;
        parse(raw).map(Inspection::Tcp6)
    }
}

fn valid_size(size: usize) -> bool {
    (HEADER + WIDTH..=HEADER + WIDTH * MAX_ROWS).contains(&size)
        && (size - HEADER).is_multiple_of(WIDTH)
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(valid_size(raw.len()), "Invalid TCP IPv6 table format")?;
    let (header, data) = raw.split_at(HEADER);
    let count = u32::from_le_bytes(header.try_into().unwrap());
    let (rows, _) = data.as_chunks::<WIDTH>();
    ensure(
        count as usize == rows.len(),
        "TCP IPv6 entry count does not match",
    )?;
    let mut records = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let state_code = u32::from_le_bytes(row[48..52].try_into().unwrap());
        ensure((1..=12).contains(&state_code), "Unknown TCP IPv6 state")?;
        let listening = state_code == 2;
        let endpoint = |start: usize, allow_any: bool| -> Result<String> {
            let bytes: [u8; 16] = row[start..start + 16].try_into().unwrap();
            let addr = Ipv6Addr::from(bytes);
            let port = u16::from_be_bytes([row[start + 20], row[start + 21]]);
            ensure(port != 0, "Zero port is outside the TCP IPv6 profile")?;
            ensure(
                allow_any || !addr.is_unspecified(),
                "Unspecified address on a TCP IPv6 entry that is not listening",
            )?;
            Ok(format!("[{addr}]:{port}"))
        };
        let pid = u32::from_le_bytes(row[52..].try_into().unwrap());
        records.push(Record(Entry {
            offset: HEADER + WIDTH * i,
            local: endpoint(0, listening)?,
            local_scope_id: u32::from_le_bytes(row[16..20].try_into().unwrap()),
            remote: (!listening).then(|| endpoint(24, false)).transpose()?,
            remote_scope_id: u32::from_le_bytes(row[40..44].try_into().unwrap()),
            remote_hex: row[24..48].iter().map(|b| format!("{b:02x}")).collect(),
            port_high_bytes: [row[22], row[23], row[46], row[47]],
            state_code,
            state: crate::tcp4_list::STATES[state_code as usize - 1].into(),
            pid: (pid != 0).then_some(pid),
        }));
    }
    Ok(Snapshot {
        schema: Schema::Fixture,
        source_kind: "synthetic_unconfirmed".into(),
        records,
        live: None,
    })
}

impl Entry {
    fn pid_label(&self) -> String {
        self.pid.map_or_else(|| "none".into(), |p| p.to_string())
    }
}

pub(crate) fn entries(data: &[u8]) -> Result<Vec<crate::ip_pair::Entry>> {
    Ok(parse(data)?
        .records
        .into_iter()
        .map(|Record(e)| crate::ip_pair::Entry {
            offset: e.offset,
            endpoints: match e.remote {
                Some(peer) => format!(
                    "{}#{} → {peer}#{}",
                    e.local, e.local_scope_id, e.remote_scope_id
                ),
                None => format!("{}#{}", e.local, e.local_scope_id),
            },
            pid: e.pid,
            state: Some(e.state),
        })
        .collect())
}

impl Snapshot {
    pub(crate) fn swap_scopes(&mut self) {
        for Record(e) in &mut self.records {
            e.local_scope_id = e.local_scope_id.swap_bytes();
            e.remote_scope_id = e.remote_scope_id.swap_bytes();
        }
    }
    pub(crate) fn select(&mut self, f: &crate::batch::filter::Filter<'_>) -> (usize, usize) {
        let total = self.records.len();
        self.records
            .retain(|Record(e)| f.matches("6", "tcp", &e.local, e.remote.as_deref(), e.pid));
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
                local_scope: e.local_scope_id,
                remote: e.remote.clone(),
                remote_scope: e.remote_scope_id,
                pid: e.pid,
            })
            .collect()
    }
    pub(crate) fn location(&self) -> &'static str {
        if self.live.is_some() {
            LIVE_LOCATION
        } else {
            LOCATION
        }
    }
    pub(crate) fn within(&self, start: u128, end: u128) -> bool {
        self.live
            .as_ref()
            .is_some_and(|d| d.read_interval.within(start, end))
    }
    fn heading(&self) -> String {
        if let Some(d) = &self.live {
            let empty = if self.records.is_empty() {
                "Table was empty at read time. "
            } else {
                ""
            };
            return format!(
                "TCP IPv6 · {} · local Windows x64 read · {} calls. {} {empty}Process identity and completeness unconfirmed.",
                self.records.len(),
                d.calls.len(),
                d.read_interval.summary()
            );
        }
        format!(
            "TCP IPv6 · {} · MIB x64. Synthetic sample. Process identity and completeness unconfirmed.",
            self.records.len()
        )
    }
    pub(crate) fn summary(&self) -> String {
        let mut out = self.heading();
        for Record(e) in &self.records {
            let peer = e.remote.as_ref().map_or_else(
                || "not applicable".into(),
                |addr| format!("{addr} · scope ID {}", e.remote_scope_id),
            );
            out.push_str(&format!(
                "\n{} · {} · scope ID {} · {} · PID {} · byte {}",
                e.state,
                e.local,
                e.local_scope_id,
                peer,
                e.pid_label(),
                e.offset
            ));
        }
        out
    }

    pub(crate) fn html(&self) -> String {
        use crate::report::escape;
        let location = self.location();
        let source = if self.live.is_some() {
            "the Windows buffer"
        } else {
            "the sample"
        };
        let mut out = format!(
            "<strong>{}</strong><p>{location}</p><p>For a listening entry, address :: accepts any interface. Remote fields are kept in the manifest without identifying a peer. The scope ID comes from {source}. PID zero means no information. The state does not confirm data exchange.</p><table><thead><tr><th>Byte</th><th>State</th><th>Local</th><th>Local ID</th><th>Remote</th><th>Remote ID</th><th>PID</th></tr></thead><tbody>",
            self.heading()
        );
        for Record(e) in &self.records {
            let (peer, scope) = match &e.remote {
                Some(ip) => (ip.as_str(), e.remote_scope_id.to_string()),
                None => ("not applicable", "not applicable".into()),
            };
            out.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e.offset,escape(&e.state),escape(&e.local),e.local_scope_id,escape(peer),scope,e.pid_label()));
        }
        out.push_str("</tbody></table>");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_size_and_all_truncated_prefixes() {
        let mut raw = (MAX_ROWS as u32).to_le_bytes().to_vec();
        let mut row = [0; WIDTH];
        row[20] = 1;
        row[48] = 2;
        raw.extend(row.repeat(MAX_ROWS));
        assert_eq!(parse(&raw).unwrap().records.len(), MAX_ROWS);
        for n in 0..raw.len() {
            assert!(parse(&raw[..n]).is_err(), "prefix {n}");
        }
        raw.push(0);
        assert!(parse(&raw).is_err());
        raw.pop();
        raw.extend(row);
        raw[0] = 33;
        assert!(parse(&raw).is_err());
        assert!(!valid_size(usize::MAX));
    }
}
