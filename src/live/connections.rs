//! UI-22. Live TCP and UDP endpoints with their owners, as in TCPView.
use super::{Field, NOTE, Raw as Process, refuse, u32_at, u64_at};
use crate::Result;
use crate::original::utc;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const SCHEMA: &str = "difiro.live-connections/1";
const SOURCE: &str = "GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL), GetExtendedUdpTable(UDP_TABLE_OWNER_MODULE), NtQuerySystemInformation(SystemProcessInformation)";
pub const PROTOCOLS: [&str; 4] = ["TCP", "TCPv6", "UDP", "UDPv6"];
const ROW: [usize; 4] = [160, 192, 160, 176];
const LISTEN: u32 = 2;
/// Longest clock tick, 15.625 ms. Socket times are rounded down to a tick,
/// process start times are exact.
const TICK: u64 = 156_250;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub state: Option<u32>,
    pub local: (String, u16, u32),
    pub remote: Option<(String, u16, u32)>,
    pub pid: u32,
    pub created: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Connection {
    /// "none" for connections no process owns any more, "failed" when the
    /// process ID does not lead to one certain process.
    pub process: Field<String>,
    pub process_started_filetime: Option<String>,
    pub pid: u32,
    pub protocol: &'static str,
    pub state: Field<&'static str>,
    pub local_address: String,
    pub local_port: u16,
    pub local_scope_id: Option<u32>,
    pub remote_address: Field<String>,
    pub remote_port: Field<u16>,
    pub remote_scope_id: Option<u32>,
    pub created_utc: Option<String>,
    pub created_filetime: String,
}

#[derive(Debug, Serialize)]
pub struct Table {
    pub protocol: &'static str,
    /// "ok", "failed" or "not installed" when Windows runs without IPv6.
    pub state: &'static str,
    pub count: usize,
    pub error: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub evidence: bool,
    pub source: &'static str,
    pub read_started_utc: String,
    pub read_finished_utc: String,
    pub state: &'static str,
    pub count: usize,
    /// Rows whose process ID has no certain name.
    pub uncertain_owners: usize,
    pub tables: Vec<Table>,
    pub connections: Vec<Connection>,
    pub note: &'static str,
}

/// Parse one table. `kind` is an index into `PROTOCOLS`.
pub fn parse(kind: usize, table: &[u8]) -> Result<Vec<Raw>> {
    let damaged = || refuse(&format!("truncated {} table", PROTOCOLS[kind]));
    let count = table
        .get(..4)
        .map(|b| u32_at(b, 0) as usize)
        .ok_or_else(damaged)?;
    if count == 0 {
        return Ok(Vec::new());
    }
    let rows = count
        .checked_mul(ROW[kind])
        .and_then(|n| table.get(8..n.checked_add(8)?))
        .ok_or_else(damaged)?;
    let v4 = |r: &[u8], at| Ipv4Addr::new(r[at], r[at + 1], r[at + 2], r[at + 3]).to_string();
    let v6 = |r: &[u8], at: usize| {
        let mut a = [0; 16];
        a.copy_from_slice(&r[at..at + 16]);
        Ipv6Addr::from(a).to_string()
    };
    // Ports are in network byte order in the low half of a DWORD.
    let port = |r: &[u8], at| u16::from_be_bytes([r[at], r[at + 1]]);
    Ok(rows
        .chunks_exact(ROW[kind])
        .map(|r| match kind {
            0 => Raw {
                state: Some(u32_at(r, 0)),
                local: (v4(r, 4), port(r, 8), 0),
                remote: Some((v4(r, 12), port(r, 16), 0)),
                pid: u32_at(r, 20),
                created: u64_at(r, 24),
            },
            1 => Raw {
                state: Some(u32_at(r, 48)),
                local: (v6(r, 0), port(r, 20), u32_at(r, 16)),
                remote: Some((v6(r, 24), port(r, 44), u32_at(r, 40))),
                pid: u32_at(r, 52),
                created: u64_at(r, 56),
            },
            2 => Raw {
                state: None,
                local: (v4(r, 0), port(r, 4), 0),
                remote: None,
                pid: u32_at(r, 8),
                created: u64_at(r, 16),
            },
            _ => Raw {
                state: None,
                local: (v6(r, 0), port(r, 20), u32_at(r, 16)),
                remote: None,
                pid: u32_at(r, 24),
                created: u64_at(r, 32),
            },
        })
        .collect())
}

/// Processes that existed both before and after the tables were read.
fn steady(before: &[Process], after: &[Process]) -> HashMap<u32, (u64, String)> {
    let later: HashMap<u32, u64> = after.iter().map(|p| (p.pid, p.created)).collect();
    before
        .iter()
        .filter(|p| later.get(&p.pid) == Some(&p.created))
        .map(|p| (p.pid, (p.created, p.name.clone())))
        .collect()
}

fn connection(kind: usize, r: Raw, owners: &HashMap<u32, (u64, String)>) -> Connection {
    // A socket older than the process belonged to an earlier owner of the PID.
    let owner = owners
        .get(&r.pid)
        .filter(|(started, _)| r.created == 0 || r.created.saturating_add(TICK) > *started);
    let process = match owner {
        _ if r.pid == 0 => Field::empty("none"),
        Some((_, name)) => Field::ok(name.clone()),
        None => Field::empty("failed"),
    };
    let listening = r.state == Some(LISTEN);
    let absent = match r.state {
        None => "not_applicable",
        Some(_) => "none",
    };
    let remote = r.remote.filter(|_| !listening);
    let scope = |v: u32| (kind % 2 == 1).then_some(v);
    Connection {
        process,
        process_started_filetime: owner.filter(|_| r.pid != 0).map(|(t, _)| t.to_string()),
        pid: r.pid,
        protocol: PROTOCOLS[kind],
        state: match r.state {
            None => Field::empty("not_applicable"),
            Some(s) => crate::tcp4_list::STATES
                .get((s as usize).wrapping_sub(1))
                .map_or_else(|| Field::empty("failed"), |t| Field::ok(*t)),
        },
        local_address: r.local.0,
        local_port: r.local.1,
        local_scope_id: scope(r.local.2),
        remote_scope_id: remote.as_ref().and_then(|p| scope(p.2)),
        remote_port: remote
            .as_ref()
            .map_or_else(|| Field::empty(absent), |p| Field::ok(p.1)),
        remote_address: remote.map_or_else(|| Field::empty(absent), |p| Field::ok(p.0)),
        created_utc: (r.created != 0).then(|| utc(r.created)),
        created_filetime: r.created.to_string(),
    }
}

/// Windows XP without IPv6 answers so for both IPv6 tables.
const NOT_SUPPORTED: u32 = 50;

/// Build the view. A table that could not be read never hides the others.
pub fn view(
    tables: [std::result::Result<Vec<Raw>, u32>; 4],
    before: &[Process],
    after: &[Process],
    started: u64,
    finished: u64,
) -> Report {
    let owners = steady(before, after);
    let (mut facts, mut connections) = (Vec::new(), Vec::new());
    for (kind, table) in tables.into_iter().enumerate() {
        let (count, error) = match &table {
            Ok(rows) => (rows.len(), None),
            Err(e) => (0, Some(*e)),
        };
        facts.push(Table {
            protocol: PROTOCOLS[kind],
            state: match error {
                None => "ok",
                Some(NOT_SUPPORTED) if kind % 2 == 1 => "not installed",
                Some(_) => "failed",
            },
            count,
            error,
        });
        connections.extend(
            table
                .unwrap_or_default()
                .into_iter()
                .map(|r| connection(kind, r, &owners)),
        );
    }
    let uncertain = connections
        .iter()
        .filter(|c| c.process.state == "failed")
        .count();
    let whole = uncertain == 0 && facts.iter().all(|t| t.state != "failed");
    Report {
        schema: SCHEMA,
        evidence: false,
        source: SOURCE,
        read_started_utc: utc(started),
        read_finished_utc: utc(finished),
        state: if whole { "ok" } else { "partial" },
        count: connections.len(),
        uncertain_owners: uncertain,
        tables: facts,
        connections,
        note: NOTE,
    }
}

#[cfg(windows)]
pub fn connections() -> Result<Report> {
    use difiro_disk_space::live_connections as api;
    let started = crate::cred::now();
    let before = super::table()?;
    let read = |kind| match api::table(kind >= 2, kind % 2 == 1) {
        Ok(t) => parse(kind, &t).map(Ok),
        Err(e) => Ok(Err(e)),
    };
    let tables = [read(0)?, read(1)?, read(2)?, read(3)?];
    let after = super::table()?;
    Ok(view(tables, &before, &after, started, crate::cred::now()))
}

#[cfg(not(windows))]
pub fn connections() -> Result<Report> {
    Err(refuse("available only on Windows"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 134_413_344_000_000_000;

    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }

    fn table(kind: usize, rows: &[Vec<(usize, Vec<u8>)>]) -> Vec<u8> {
        let mut out = vec![0u8; 8 + ROW[kind] * rows.len()];
        put(&mut out, 0, &(rows.len() as u32).to_le_bytes());
        for (i, fields) in rows.iter().enumerate() {
            for (at, v) in fields {
                put(&mut out, 8 + ROW[kind] * i + at, v);
            }
        }
        // The buffer is longer than the rows it holds.
        out.extend([0xAA; 40]);
        out
    }

    fn le(v: u32) -> Vec<u8> {
        v.to_le_bytes().to_vec()
    }

    fn process(pid: u32, created: u64, name: &str) -> Process {
        Process {
            pid,
            parent: 0,
            name: name.into(),
            created,
            cpu: 0,
            working_set: 0,
            virtual_size: 0,
            threads: 1,
            handles: 1,
            session: 0,
        }
    }

    fn link_local(last: u8) -> Vec<u8> {
        let mut a = vec![0u8; 16];
        (a[0], a[1], a[15]) = (0xFE, 0x80, last);
        a
    }

    fn tcp4(state: u32, pid: u32, created: u64) -> Vec<(usize, Vec<u8>)> {
        vec![
            (0, le(state)),
            (4, vec![192, 0, 2, 10]),
            (8, vec![0x01, 0xBB]),
            (12, vec![198, 51, 100, 7]),
            (16, vec![0xC0, 0x00]),
            (20, le(pid)),
            (24, created.to_le_bytes().to_vec()),
        ]
    }

    #[test]
    fn all_four_layouts_are_read() {
        let r = parse(0, &table(0, &[tcp4(5, 7, T)])).unwrap();
        assert_eq!(
            r,
            [Raw {
                state: Some(5),
                local: ("192.0.2.10".into(), 443, 0),
                remote: Some(("198.51.100.7".into(), 49152, 0)),
                pid: 7,
                created: T,
            }]
        );
        let row = vec![
            (0, link_local(1)),
            (16, le(4)),
            (20, vec![0, 53]),
            (24, link_local(2)),
            (40, le(9)),
            (44, vec![0, 80]),
            (48, le(11)),
            (52, le(8)),
            (56, T.to_le_bytes().to_vec()),
        ];
        let r = parse(1, &table(1, &[row])).unwrap();
        assert_eq!(r[0].local, ("fe80::1".into(), 53, 4));
        assert_eq!(r[0].remote, Some(("fe80::2".into(), 80, 9)));
        assert_eq!((r[0].state, r[0].pid, r[0].created), (Some(11), 8, T));
        let row = vec![
            (0, vec![127, 0, 0, 1]),
            (4, vec![0x14, 0xE9]),
            (8, le(9)),
            (16, T.to_le_bytes().to_vec()),
        ];
        let r = parse(2, &table(2, &[row])).unwrap();
        assert_eq!(r[0].local, ("127.0.0.1".into(), 5353, 0));
        assert_eq!((r[0].state, r[0].pid, r[0].created), (None, 9, T));
        let row = vec![
            (0, link_local(3)),
            (16, le(6)),
            (20, vec![0x02, 0x22]),
            (24, le(10)),
            (32, T.to_le_bytes().to_vec()),
        ];
        let r = parse(3, &table(3, &[row])).unwrap();
        assert_eq!(r[0].local, ("fe80::3".into(), 546, 6));
        assert_eq!((r[0].pid, r[0].created), (10, T));
    }

    #[test]
    fn large_and_damaged_tables() {
        let many: Vec<_> = (0..20_000).map(|i| tcp4(5, i, T)).collect();
        assert_eq!(parse(0, &table(0, &many)).unwrap().len(), 20_000);
        assert_eq!(parse(1, &[0; 4]).unwrap(), []);
        assert!(parse(0, &[1, 0]).is_err());
        assert!(parse(0, &table(0, &[tcp4(5, 1, T)])[..167]).is_err());
        assert!(parse(3, &[0xFF; 64]).is_err());
    }

    #[test]
    fn a_name_needs_one_certain_owner() {
        let rows = |list: &[(u32, u32, u64)]| {
            let rows: Vec<_> = list.iter().map(|(s, p, t)| tcp4(*s, *p, *t)).collect();
            parse(0, &table(0, &rows)).unwrap()
        };
        let before = [
            process(7, T, "a.exe"),
            process(8, T, "old.exe"),
            process(9, T, "gone.exe"),
        ];
        let after = [
            process(7, T, "a.exe"),
            process(8, T + 5, "new.exe"),
            process(10, T + 5, "late.exe"),
        ];
        let r = view(
            [
                Ok(rows(&[
                    (5, 7, T + 1),
                    (2, 7, 0),
                    (5, 7, T - TICK),
                    (5, 7, T - TICK + 1),
                    (5, 8, T + 1),
                    (5, 9, T + 1),
                    (5, 10, T + 6),
                    (11, 0, 0),
                    (77, 7, T + 1),
                ])),
                Err(50),
                Ok(vec![]),
                Ok(vec![]),
            ],
            &before,
            &after,
            T,
            T + 9,
        );
        let owners: Vec<_> = r.connections.iter().map(|c| c.process.state).collect();
        assert_eq!(
            owners,
            [
                "ok", "ok", "failed", "ok", "failed", "failed", "failed", "none", "ok"
            ]
        );
        assert_eq!((r.state, r.uncertain_owners, r.count), ("partial", 4, 9));
        assert_eq!(
            (r.tables[1].state, r.tables[1].error),
            ("not installed", Some(50))
        );
        let listen = &r.connections[1];
        assert_eq!(listen.state.value, Some("LISTEN"));
        assert_eq!(
            (listen.remote_address.state, listen.remote_port.state),
            ("none", "none")
        );
        assert_eq!(r.connections[7].state.value, Some("TIME_WAIT"));
        assert_eq!(r.connections[8].state.state, "failed");
        assert_eq!(r.connections[0].remote_port.value, Some(49152));
        assert_eq!(r.connections[0].local_scope_id, None);
    }
}
