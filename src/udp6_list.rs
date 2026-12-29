//! Synthetic and local Windows x64 UDP/IPv6 table. No network calls.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

use crate::ip_live::{self as live, SIZE, UDP_API as API};
pub const LIVE: &str = "win32-udp6-v1";
pub(crate) const ORIGIN: &str = "win32://iphlpapi/GetExtendedUdpTable/AF_INET6/UDP_TABLE_OWNER_PID";
const LIVE_LOCATION: &str = "DFU6L001 · source.bin · GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID. From byte 8 every 12 B: capacity, code and pdwSize. Count at byte 56, records from 60 every 28 B. Local IPv6 +0, scope identifier +16, port +20, uninterpreted +22 and +23, PID +24. FILETIME from 4152 and 4160.";
pub(crate) struct LocalTable;
impl Module for LocalTable {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Windows x64 · local UDP IPv6 table with PID",
            format: "DFU6L001",
            structure: "udp6_list_v2",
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
            "UDP IPv6 read requires GetExtendedUdpTable and 4168 B with no reference or REGF fields",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let (data, details) = live::decode(crate::ip_live::Table::Udp6, bytes.unwrap_or_default())?;
        let mut records = if data.len() == HEADER {
            Vec::new()
        } else {
            parse(data)?.records
        };
        for r in &mut records {
            r.0.offset += live::START;
        }
        Ok(Inspection::Udp6(Snapshot {
            schema: Schema::Live,
            source_kind: live::LOCAL.into(),
            records,
            live: Some(Box::new(details)),
        }))
    }
}

// Empty IPv6 and IPv6 records have identical shapes in the untagged
// inspection enum. Require an exact string discriminator before matching.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
enum Schema {
    #[serde(rename = "difiro.udp6_list/1")]
    Fixture,
    #[serde(rename = "difiro.udp6_list/2")]
    Live,
}
impl TryFrom<String> for Schema {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "difiro.udp6_list/1" => Ok(Self::Fixture),
            "difiro.udp6_list/2" => Ok(Self::Live),
            _ => Err("Invalid UDP IPv6 schema"),
        }
    }
}

pub const PROFILE: &str = "udp6-mib-x64-sample-v1";
pub(crate) const LOCATION: &str = "MIB_UDP6TABLE_OWNER_PID x64 · source.bin · Positions from zero. Count at byte 0, records from 4 every 28 bytes. Local IPv6 +0, scope identifier +16, port +20, PID +24. Bytes +22 and +23 are kept without interpretation.";
const HEADER: usize = 4;
const WIDTH: usize = 28;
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
    scope_id: u32,
    port_high_bytes: [u8; 2],
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pid: Option<u32>,
}

pub(crate) struct Udp6Sample;
impl Module for Udp6Sample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows x64 · synthetic UDP IPv6 buffer",
            format: "MIB_UDP6TABLE_OWNER_PID x64",
            structure: "udp6_list_v1",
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
            "UDP IPv6 table requires a name and SHA-256 without REGF fields",
        )?;
        ensure(valid_size(p.size), "UDP IPv6 table size not allowed")
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No UDP IPv6 table".into()))?;
        ensure(raw.len() == p.size, "UDP IPv6 table size does not match")?;
        parse(raw).map(Inspection::Udp6)
    }
}

fn valid_size(size: usize) -> bool {
    (HEADER + WIDTH..=HEADER + WIDTH * MAX_ROWS).contains(&size)
        && (size - HEADER).is_multiple_of(WIDTH)
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(valid_size(raw.len()), "Invalid UDP IPv6 table format")?;
    let (header, data) = raw.split_at(HEADER);
    let count = u32::from_le_bytes(header.try_into().unwrap());
    let (rows, _) = data.as_chunks::<WIDTH>();
    ensure(
        count as usize == rows.len(),
        "UDP IPv6 entry count does not match",
    )?;
    let mut records = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let octets: [u8; 16] = row[..16].try_into().unwrap();
        let ip = Ipv6Addr::from(octets);
        // Windows stores the scope in host order, unlike the port.
        let scope_id = u32::from_le_bytes(row[16..20].try_into().unwrap());
        let port = u16::from_be_bytes([row[20], row[21]]);
        ensure(port != 0, "Zero port is outside the UDP IPv6 profile")?;
        let pid = u32::from_le_bytes(row[24..].try_into().unwrap());
        records.push(Record(Entry {
            offset: HEADER + WIDTH * i,
            local: format!("[{ip}]:{port}"),
            scope_id,
            port_high_bytes: [row[22], row[23]],
            pid: (pid != 0).then_some(pid),
        }));
    }
    Ok(Snapshot {
        schema: Schema::Fixture,
        live: None,
        source_kind: "synthetic_unconfirmed".into(),
        records,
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
            endpoints: format!("{}#{}", e.local, e.scope_id),
            pid: e.pid,
            state: None,
        })
        .collect())
}

impl Snapshot {
    pub(crate) fn swap_scopes(&mut self) {
        for Record(e) in &mut self.records {
            e.scope_id = e.scope_id.swap_bytes();
        }
    }
    pub(crate) fn select(&mut self, f: &crate::batch::filter::Filter<'_>) -> (usize, usize) {
        let total = self.records.len();
        self.records
            .retain(|Record(e)| f.matches("6", "udp", &e.local, None, e.pid));
        (total, self.records.len())
    }
    // UI-15. Neutral rows for the shared view table.
    pub(crate) fn rows(&self) -> Vec<crate::view::Connection> {
        self.records
            .iter()
            .map(|Record(e)| crate::view::Connection {
                offset: e.offset,
                protocol: "UDP",
                state: None,
                local: e.local.clone(),
                local_scope: e.scope_id,
                remote: None,
                remote_scope: 0,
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
                "UDP IPv6 · {} · local Windows x64 read · {} calls. {} {empty}Process identity and completeness unconfirmed.",
                self.records.len(),
                d.calls.len(),
                d.read_interval.summary()
            );
        }
        format!(
            "UDP IPv6 · {} · MIB x64. Synthetic sample. Process identity and completeness unconfirmed.",
            self.records.len()
        )
    }
    pub(crate) fn summary(&self) -> String {
        let mut out = self.heading();
        out.push_str("\nLocal address and port · scope ID · PID · position");
        for Record(e) in &self.records {
            out.push_str(&format!(
                "\n{} · scope ID {} · PID {} · byte {}",
                e.local,
                e.scope_id,
                e.pid_label(),
                e.offset
            ));
        }
        out
    }
    pub(crate) fn html(&self) -> String {
        let location = self.location();
        let scope = if self.live.is_some() {
            "The scope ID comes from the Windows table."
        } else {
            "The scope ID comes from the sample."
        };
        let mut out = format!(
            "<strong>{}</strong><p>{location}</p><p>Address :: means any local IPv6 interface. {scope} Interface name not determined. The PID identifies the process that bound the local address and port. Zero means no PID. The table holds no peer address or TCP state. It does not confirm data exchange.</p><table><thead><tr><th>Byte</th><th>Local address and port</th><th>Scope ID</th><th>PID</th></tr></thead><tbody>",
            self.heading()
        );
        for Record(e) in &self.records {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e.offset,
                crate::report::escape(&e.local),
                e.scope_id,
                e.pid_label()
            ));
        }
        out.push_str("</tbody></table>");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_range_and_high_word() {
        let mut raw = [0; HEADER + WIDTH];
        raw[0] = 1;
        raw[19] = 1;
        raw[20..24].copy_from_slice(&[0x67, 0x45, 0x23, 0x01]);
        raw[26..28].copy_from_slice(&[255, 238]);
        assert!(parse(&raw).is_err());
        for port in 1..=u16::MAX {
            raw[24..26].copy_from_slice(&port.to_be_bytes());
            let table = parse(&raw).unwrap();
            let e = &table.records[0].0;
            assert_eq!(e.local, format!("[::1]:{port}"));
            assert_eq!(e.scope_id, 0x01234567);
            assert_eq!(e.port_high_bytes, [255, 238]);
            assert_eq!(e.pid, None);
        }
    }

    #[test]
    fn reject_all_truncations_and_trailing_bytes() {
        let mut raw = (MAX_ROWS as u32).to_le_bytes().to_vec();
        raw.extend([1u8; WIDTH * MAX_ROWS]);
        assert_eq!(parse(&raw).unwrap().records.len(), MAX_ROWS);
        for n in 0..raw.len() {
            assert!(parse(&raw[..n]).is_err());
        }
        raw.push(0);
        assert!(parse(&raw).is_err());
    }
}
