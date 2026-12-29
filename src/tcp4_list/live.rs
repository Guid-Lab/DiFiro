use super::{Snapshot, X64};
use crate::{
    Plan, Result, ensure,
    ip_live::{self, API, LOCAL, SIZE, START},
    modules::{Descriptor, Inspection, Module},
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use ip_live::NEXT;
pub(crate) use ip_live::{Details, read};
pub const LIVE: &str = "win32-tcp4-v1";
pub(crate) const ORIGIN: &str =
    "win32://iphlpapi/GetExtendedTcpTable/AF_INET/TCP_TABLE_OWNER_PID_ALL";
pub(super) const LOCATION: &str = "DFT4L001 · source.bin · GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL. From byte 8 every 12 B: capacity, code and pdwSize. Count at byte 56, records from 60 every 24 B. State +0, local IPv4 +4 and port +8, remote IPv4 +12 and port +16, PID +20. FILETIME from 4152 and 4160.";
pub(crate) struct LocalTable;
impl Module for LocalTable {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Windows x64 · local TCP IPv4 table with PID",
            format: "DFT4L001",
            structure: "tcp4_list_v3",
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
            "TCP IPv4 read requires GetExtendedTcpTable and 4168 B with no reference or REGF fields",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default()).map(Inspection::Tcp4)
    }
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    let (data, live) = ip_live::decode(crate::ip_live::Table::Tcp4, raw)?;
    let mut records = if data.len() == X64.header {
        Vec::new()
    } else {
        X64.parse(data)?.records
    };
    for r in &mut records {
        r.0.offset += START
    }
    Ok(Snapshot {
        schema: "difiro.tcp4_list/3".into(),
        source_kind: LOCAL.into(),
        records,
        live: Some(Box::new(live)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_live::acquire;
    const LIMIT: usize = 4096;
    const END: usize = START + LIMIT;
    const EPOCH: u64 = 116444736000000000;
    fn frame(count: u32) -> [u8; SIZE] {
        acquire(
            crate::ip_live::Table::Tcp4,
            || EPOCH.to_le_bytes(),
            |b| {
                assert!(b.as_ptr().cast::<u32>().is_aligned());
                assert!(b.iter().all(|&x| x == 0));
                match b.len() {
                    0 => (122, 28),
                    28 => {
                        b.fill(255);
                        (122, 4096)
                    }
                    LIMIT => {
                        b[..4].copy_from_slice(&count.to_le_bytes());
                        for row in b[4..]
                            .as_chunks_mut::<24>()
                            .0
                            .iter_mut()
                            .take(count as usize)
                        {
                            row[0] = 2;
                            row[9] = 80;
                            row[20] = 42;
                        }
                        (0, 4096)
                    }
                    _ => unreachable!(),
                }
            },
        )
    }
    #[test]
    fn growth_shrink_empty_and_full() {
        for n in 0..=32 {
            let raw = frame(n);
            let result = parse(&raw).unwrap();
            assert!(result.within(0, 0));
            assert_eq!(result.records.len(), n as usize);
            for (i, row) in result.records.iter().enumerate() {
                assert_eq!(row.0.offset, 60 + i * 24);
                assert_eq!(row.0.local, "0.0.0.0:80");
                assert_eq!(row.0.pid, Some(42));
            }
            assert_eq!(result.live.unwrap().calls.len(), 3);
        }
        for n in [33, u32::MAX] {
            assert!(parse(&frame(n)).is_err())
        }
    }

    #[test]
    fn denied_stalled_oversized_exhausted() {
        for (codes, expected) in [
            (vec![(5, 0)], "code 5"),
            (vec![(0, 0)], "buffer missing"),
            (vec![(122, 3)], "growth"),
            (vec![(122, 4097)], "byte limit"),
            (vec![(122, 28), (122, 28)], "growth"),
            (
                vec![(122, 4), (122, 28), (122, 52), (122, 76)],
                "attempt limit",
            ),
            (vec![(122, 28), (50, 0)], "code 50"),
        ] {
            let mut replies = codes.into_iter();
            let raw = acquire(
                crate::ip_live::Table::Tcp4,
                || EPOCH.to_le_bytes(),
                |_| replies.next().unwrap(),
            );
            assert!(replies.next().is_none());
            assert!(parse(&raw).unwrap_err().to_string().contains(expected));
        }
    }

    #[test]
    fn reject_cuts_overruns_and_inconsistent_headers() {
        let raw = frame(1);
        for n in 0..SIZE {
            assert!(parse(&raw[..n]).is_err())
        }
        let mut extra = raw.to_vec();
        extra.push(0);
        assert!(parse(&extra).is_err());
        for pos in [
            0,
            8,
            12,
            16,
            20,
            24,
            28,
            32,
            36,
            41,
            44,
            55,
            60,
            69,
            84,
            END - 1,
            END,
        ] {
            let mut bad = raw;
            bad[pos] ^= if pos == 60 {
                128
            } else if pos == 69 {
                80
            } else {
                1
            };
            assert!(parse(&bad).is_err(), "byte {pos}");
        }
        for size in [0u32, 27, 4097] {
            let mut bad = raw;
            bad[40..44].copy_from_slice(&size.to_le_bytes());
            assert!(parse(&bad).is_err());
        }
    }
}
