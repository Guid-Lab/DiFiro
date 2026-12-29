//! Bounded IP Helper frame shared by TCP and UDP. The same enum selects
//! the native query, frame signature and row width for offline replay.
use crate::{
    Error, Result, clock, ensure,
    modules::object,
    table_retry::{MAX_CALLS, Stop, decision},
};
pub(crate) use difiro_disk_space::Table;
use serde::{Deserialize, Serialize};
pub(crate) fn magic(table: Table) -> &'static [u8; 8] {
    match table {
        Table::Tcp4 => b"DFT4L001",
        Table::Tcp6 => b"DFT6L001",
        Table::Udp6 => b"DFU6L001",
        Table::Udp4 => b"DFU4L001",
    }
}
pub(crate) const UDP_API: &str = "GetExtendedUdpTable";
fn api(table: Table) -> &'static str {
    if matches!(table, Table::Udp4 | Table::Udp6) {
        UDP_API
    } else {
        API
    }
}
pub(crate) const API: &str = "GetExtendedTcpTable";
pub(crate) const LOCAL: &str = "win32_local_unconfirmed";
const LIMIT: usize = 4096;
pub(crate) const START: usize = 8 + 12 * MAX_CALLS;
const END: usize = START + LIMIT;
pub(crate) const SIZE: usize = END + 16;
pub(crate) type Reader<'a> = dyn FnMut() -> Result<[u8; SIZE]> + 'a;

#[cfg(any(test, windows))]
pub(crate) fn acquire(
    table: Table,
    mut time: impl FnMut() -> [u8; 8],
    mut call: impl FnMut(&mut [u8]) -> (u32, u32),
) -> [u8; SIZE] {
    #[repr(align(4))]
    struct Aligned([u8; SIZE]);
    let mut frame = Aligned([0; SIZE]);
    let raw = &mut frame.0;
    raw[..8].copy_from_slice(magic(table));
    raw[END..END + 8].copy_from_slice(&time());
    let mut capacity = 0usize;
    for i in 0..MAX_CALLS {
        raw[START..END].fill(0);
        let (code, size) = call(&mut raw[START..START + capacity]);
        let pos = 8 + 12 * i;
        raw[pos..pos + 4].copy_from_slice(&(capacity as u32).to_le_bytes());
        raw[pos + 4..pos + 8].copy_from_slice(&code.to_le_bytes());
        raw[pos + 8..pos + 12].copy_from_slice(&size.to_le_bytes());
        if decision(code, size as usize, capacity, i + 1, LIMIT).is_some() {
            break;
        }
        capacity = size as usize;
    }
    raw[END + 8..].copy_from_slice(&time());
    frame.0
}

#[cfg(windows)]
pub(crate) fn sample(table: Table) -> Result<[u8; SIZE]> {
    Ok(acquire(
        table,
        difiro_disk_space::precise_filetime,
        |output| difiro_disk_space::ip_table(table, output),
    ))
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    pub(crate) static NEXT:std::cell::Cell<Option<[u8;SIZE]>>=const{std::cell::Cell::new(None)};
}

#[cfg(not(windows))]
pub(crate) fn sample(table: Table) -> Result<[u8; SIZE]> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(frame) = NEXT.take() {
        return Ok(frame);
    }
    Err(Error::Invalid(format!(
        "No {} read outside Windows x64",
        api(table)
    )))
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    capacity: usize,
    code: u32,
    pdw_size: u32,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Record(#[serde(deserialize_with = "object")] Call);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Details {
    pub(crate) calls: Vec<Record>,
    table_bytes: usize,
    table_sha256: String,
    #[serde(deserialize_with = "object")]
    pub(crate) read_interval: clock::Interval,
}
pub(crate) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Details>>, D::Error> {
    object(d).map(Some)
}
pub(crate) fn decode(table: Table, raw: &[u8]) -> Result<(&[u8], Details)> {
    let protocol = if matches!(table, Table::Udp4 | Table::Udp6) {
        "UDP"
    } else {
        "TCP"
    };
    ensure(
        raw.len() == SIZE && raw.starts_with(magic(table)),
        &format!("Incomplete or foreign {protocol} frame"),
    )?;
    let word = |i| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let mut calls = Vec::new();
    let mut capacity = 0;
    for i in 0..MAX_CALLS {
        let pos = 8 + i * 12;
        ensure(
            word(pos) as usize == capacity,
            &format!("Inconsistent {protocol} buffer capacity"),
        )?;
        let code = word(pos + 4);
        let pdw_size = word(pos + 8);
        calls.push(Record(Call {
            capacity,
            code,
            pdw_size,
        }));
        match decision(code, pdw_size as usize, capacity, i + 1, LIMIT) {
            None => capacity = pdw_size as usize,
            Some(Stop::Received) => {
                ensure(
                    capacity >= 4 && raw[pos + 12..START].iter().all(|&b| b == 0),
                    &format!("{protocol} buffer missing or too many attempts"),
                )?;
                break;
            }
            Some(reason) => {
                return Err(Error::Invalid(format!(
                    "{} · {} · code {code} · attempt {} · pdwSize {pdw_size}",
                    api(table),
                    match (table, code) {
                        (Table::Tcp6, 50) => "AF_INET6 query with OWNER_PID_ALL unsupported",
                        (Table::Udp6, 50) => "AF_INET6 query with UDP_TABLE_OWNER_PID unsupported",
                        (Table::Tcp6 | Table::Udp6, 10047) => "AF_INET6 family unsupported",
                        _ => reason.label(),
                    },
                    i + 1
                )));
            }
        }
    }
    // pdwSize estimates allocation. Only the count and checked x64 ABI define the table.
    let count = word(START) as usize;
    ensure(
        count <= 32,
        &format!("Limit of 32 {protocol} entries exceeded"),
    )?;
    let table_bytes = 4
        + (match table {
            Table::Tcp4 => 24,
            Table::Tcp6 => 56,
            Table::Udp4 => 12,
            Table::Udp6 => 28,
        }) * count;
    ensure(
        calls
            .last()
            .is_some_and(|r| (table_bytes..=capacity).contains(&(r.0.pdw_size as usize))),
        &format!("Inconsistent {protocol} pdwSize"),
    )?;
    ensure(
        table_bytes <= capacity,
        &format!("Record count exceeds the {protocol} buffer"),
    )?;
    ensure(
        raw[START + table_bytes..END].iter().all(|&b| b == 0),
        &format!("Unexplained bytes after the {protocol} table"),
    )?;
    let data = &raw[START..START + table_bytes];
    let live = Details {
        calls,
        table_bytes,
        table_sha256: crate::hash(data),
        read_interval: clock::interval(&raw[END..], LOCAL)?,
    };
    Ok((data, live))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv6_empty_is_a_success_only_with_a_valid_count() {
        let clock = || 116444736000000000u64.to_le_bytes();
        let raw = acquire(crate::ip_live::Table::Tcp6, clock, |b| {
            if b.is_empty() { (122, 4) } else { (0, 4) }
        });
        assert_eq!(decode(crate::ip_live::Table::Tcp6, &raw).unwrap().0, [0; 4]);
        assert!(decode(crate::ip_live::Table::Tcp4, &raw).is_err());
        for n in 0..SIZE {
            assert!(decode(crate::ip_live::Table::Tcp6, &raw[..n]).is_err());
        }
        for (code, reason) in [
            (50, "OWNER_PID_ALL unsupported"),
            (10047, "family unsupported"),
            (5, "call failed"),
            (87, "call failed"),
            (122, "growth"),
        ] {
            for immediate in [true, false] {
                let raw = acquire(crate::ip_live::Table::Tcp6, clock, |b| {
                    if b.is_empty() && !immediate {
                        (122, 60)
                    } else {
                        (code, 0)
                    }
                });
                let err = decode(crate::ip_live::Table::Tcp6, &raw)
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(reason) && err.contains(&format!("code {code}")));
            }
        }
        for (i, b) in [(56, 1), (57, 255), (60, 1), (28, 3), (28, 5), (32, 1)] {
            let mut bad = raw;
            bad[i] = b;
            assert!(decode(crate::ip_live::Table::Tcp6, &bad).is_err());
        }
    }
}

#[test]
fn udp4_rejects_bad_frames_and_cross_protocol_replay() {
    use Table::*;
    let time = || 116444736000000000u64.to_le_bytes();
    let raw = acquire(Udp4, time, |b| {
        if b.is_empty() {
            return (122, 4096);
        }
        b[0] = 2;
        b[9] = 80;
        b[21] = 80;
        (0, 28)
    });
    assert_eq!(decode(Udp4, &raw).unwrap().0.len(), 28);
    for n in 0..SIZE {
        assert!(decode(Udp4, &raw[..n]).is_err());
    }
    for table in [Tcp4, Tcp6] {
        assert!(decode(table, &raw).is_err());
        let mut bad = raw;
        bad[..8].copy_from_slice(magic(table));
        assert!(decode(Udp4, &bad).is_err());
    }
    for (pos, value) in [
        (56, 33),
        (56, 3),
        (84, 1),
        (28, 27),
        (32, 1),
        (24, 5),
        (20, 1),
        (28, 0),
    ] {
        let mut bad = raw;
        bad[pos] = value;
        assert!(decode(Udp4, &bad).is_err());
    }
    for code in [5, 50, 87, 122, 10047] {
        let raw = acquire(
            Udp4,
            time,
            |b| if b.is_empty() { (122, 4) } else { (code, 4) },
        );
        let error = decode(Udp4, &raw).unwrap_err().to_string();
        assert!(error.contains(UDP_API) && error.contains(&format!("code {code}")));
    }
}

#[test]
fn udp6_rejects_bad_frames_and_cross_protocol_replay() {
    use Table::*;
    let time = || 116444736000000000u64.to_le_bytes();
    let raw = acquire(Udp6, time, |b| {
        if b.is_empty() {
            return (122, 4096);
        }
        b[0] = 2;
        b[25] = 80;
        b[53] = 80;
        (0, 60)
    });
    assert_eq!(decode(Udp6, &raw).unwrap().0.len(), 60);
    for n in 0..SIZE {
        assert!(decode(Udp6, &raw[..n]).is_err());
    }
    for table in [Tcp4, Tcp6, Udp4] {
        assert!(decode(table, &raw).is_err());
        let mut bad = raw;
        bad[..8].copy_from_slice(magic(table));
        assert!(decode(Udp6, &bad).is_err());
    }
    for (pos, value) in [
        (56, 33),
        (56, 3),
        (116, 1),
        (28, 59),
        (32, 1),
        (24, 5),
        (20, 1),
        (28, 0),
    ] {
        let mut bad = raw;
        bad[pos] = value;
        assert!(decode(Udp6, &bad).is_err());
    }
    for code in [5, 50, 87, 122, 10047] {
        let raw = acquire(
            Udp6,
            time,
            |b| if b.is_empty() { (122, 4) } else { (code, 4) },
        );
        let error = decode(Udp6, &raw).unwrap_err().to_string();
        assert!(error.contains(UDP_API) && error.contains(&format!("code {code}")));
    }
}
