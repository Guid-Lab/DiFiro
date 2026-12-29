//! Test-only fixture. The Python parent can limit this single child process
//! between the pre-read stop check and the check before index creation.
use super::*;
use crate::{os_version, system_info, timezone};
use std::{cell::Cell, thread::LocalKey};

#[test]
fn synthetic_zone() {
    let mut raw = [0u8; 464];
    raw[..8].copy_from_slice(b"DFTZL001");
    raw[16..20].copy_from_slice(&(-345i32).to_le_bytes());
    raw[188..194].copy_from_slice(b"L\0A\0B\0");
    trial(
        "DIFIRO_TEST_ZONE_PIPE",
        "TZ",
        timezone::API,
        timezone::LIVE,
        raw,
        &timezone::NEXT,
        |s| s.timezone_unconfirmed,
    );
}

#[test]
fn synthetic_system() {
    let mut raw = [0u8; 48];
    raw[..8].copy_from_slice(b"DFSIL001");
    raw[8..10].copy_from_slice(&9u16.to_le_bytes());
    raw[12..16].copy_from_slice(&13u32.to_le_bytes());
    raw[16..20].copy_from_slice(&[0x64, 0x86, 0x64, 0x86]);
    raw[24..28].copy_from_slice(&1i32.to_le_bytes());
    trial(
        "DIFIRO_TEST_CPU_PIPE",
        "CPU",
        system_info::API,
        system_info::LIVE,
        raw,
        &system_info::NEXT,
        |s| s.system_info_unconfirmed,
    );
}

#[test]
fn synthetic_version() {
    let mut raw = [0u8; 320];
    raw[..8].copy_from_slice(b"DFOVL001");
    raw[8..12].copy_from_slice(&284u32.to_le_bytes());
    raw[12..16].copy_from_slice(&10u32.to_le_bytes());
    raw[20..24].copy_from_slice(&26100u32.to_le_bytes());
    raw[24..28].copy_from_slice(&2u32.to_le_bytes());
    raw[288..290].copy_from_slice(&256u16.to_le_bytes());
    raw[290] = 1;
    if std::env::var("DIFIRO_TEST_VERSION_PIPE").as_deref() == Ok("api-error") {
        raw[296..300].copy_from_slice(&0xc000000du32.to_le_bytes());
    }
    trial(
        "DIFIRO_TEST_VERSION_PIPE",
        "NT",
        os_version::API,
        os_version::LIVE,
        raw,
        &os_version::NEXT,
        |s| s.os_version_unconfirmed,
    );
}

fn trial<const N: usize>(
    variable: &str,
    id: &str,
    api: &str,
    profile: &str,
    mut raw: [u8; N],
    next: &'static LocalKey<Cell<Option<[u8; N]>>>,
    count: fn(&Session) -> usize,
) {
    let mode = std::env::var(variable).ok();
    let driven = mode.is_some();
    let stop = mode.as_deref() == Some("stop");
    let broken_log = mode.as_deref() == Some("truncated-log");
    let limit_log = broken_log || mode.as_deref() == Some("limit-log");
    let root = if driven {
        std::path::PathBuf::from("trial")
    } else {
        std::env::temp_dir().join(format!(
            "difiro-{id}-write-{}-{}",
            std::process::id(),
            now().unwrap()
        ))
    };
    storage::new_dir(&root).unwrap();
    let base = root.join("inputs");
    storage::new_dir(&base).unwrap();
    let plan = root.join("request.json");
    let out = root.join("session");
    let p = serde_json::json!({"schema":SCHEMA, "plans":[{
        "case_id":"SYNTHETIC","session":"write","operator":"test","host":"lab",
        "authority":"synthetic only","source_id":id,"source_name":api,
        "size":N,"profile":profile
    }]});
    storage::write_new(&plan, &serde_json::to_vec(&p).unwrap()).unwrap();
    let mut calls = 0;
    let result = collect_until(&base, &plan, &out, None, None, &mut || {
        calls += 1;
        if calls == 2 {
            let ticks = 116_444_736_000_000_000u64 + (now().unwrap() / 100) as u64;
            raw[N - 16..N - 8].copy_from_slice(&ticks.to_le_bytes());
            raw[N - 8..].copy_from_slice(&ticks.to_le_bytes());
            storage::write_new(&root.join("expected.bin"), &raw).unwrap();
            next.set(Some(raw));
            if stop {
                return Some(StopReason::WindowRequest);
            }
            if driven {
                RESTORE_BEFORE_LOG.set(!limit_log);
                checkpoint("limit");
            }
        } else if calls == 3 && limit_log {
            checkpoint("restore");
        }
        None
    });
    assert_eq!(calls, if stop { 2 } else { 3 });
    assert!(!RESTORE_BEFORE_LOG.get());
    // If stopped, the reader must not have consumed the synthetic reply.
    assert_eq!(next.take(), stop.then_some(raw));

    let item = out.join("item-0001");
    let saved = fs::read(item.join("source.bin")).unwrap();
    assert!(raw.starts_with(&saved));
    if broken_log {
        assert!(result.is_err());
        assert!(!item.join("manifest.json").exists());
        return;
    }
    let result = result.unwrap();
    assert_eq!(result.matched, 0);
    if mode.as_deref() == Some("manifest") {
        assert_eq!(saved, raw);
        assert!(item.join("manifest.json").is_file());
        assert_eq!(result.scope, "batch_incomplete");
        assert_eq!((result.failed, count(&result)), (1, 0));
        assert!(result.short_observations.is_empty());
        return;
    }
    assert_eq!(
        result.short_observations.len(),
        usize::from(driven && !stop)
    );
    if stop {
        assert!(saved.is_empty());
        assert_eq!(result.scope, "batch_stopped");
        assert_eq!(
            (result.failed, result.interrupted, count(&result)),
            (0, 1, 0)
        );
        assert_eq!(
            result.interrupted_prefix(),
            Some((0, N, hash(&[]).as_str()))
        );
        assert!(!item.join("manifest.json").exists());
    } else if driven {
        assert!(saved.len() < raw.len());
        assert_eq!(result.scope, "batch_incomplete");
        assert_eq!((result.failed, count(&result)), (1, 0));
        assert!(!item.join("manifest.json").exists());
    } else {
        assert_eq!(saved, raw);
        assert_eq!((result.failed, count(&result)), (0, 1));
        assert!(item.join("manifest.json").is_file());
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn synthetic_tcp4() {
    let mut raw = [0; 4168];
    raw[..8].copy_from_slice(b"DFT4L001");
    raw[12] = 122;
    raw[16] = 28;
    raw[20] = 28;
    raw[28] = 28;
    raw[56] = 1;
    raw[60] = 2;
    raw[69] = 80;
    raw[80] = 42;
    trial(
        "DIFIRO_TEST_TCP4_PIPE",
        "TCP4",
        "GetExtendedTcpTable",
        crate::tcp4_list::LIVE,
        raw,
        &crate::tcp4_list::live::NEXT,
        |s| s.tcp4_list_unconfirmed,
    );
}

#[test]
fn synthetic_tcp6() {
    let raw = crate::ip_live::acquire(
        crate::ip_live::Table::Tcp6,
        || [0; 8],
        |b| match b.len() {
            0 => (122, 60),
            60 => {
                b.fill(255);
                (122, 4096)
            }
            4096 => {
                assert!(b.iter().all(|&x| x == 0));
                b[0] = 32;
                for row in b[4..].as_chunks_mut::<56>().0.iter_mut().take(32) {
                    row[..48].fill(0xfe);
                    row[48] = 5;
                    row[52..].fill(255);
                }
                (0, 1796)
            }
            _ => unreachable!(),
        },
    );
    trial(
        "DIFIRO_TEST_TCP6_PIPE",
        "TCP6",
        crate::ip_live::API,
        crate::tcp6_list::LIVE,
        raw,
        &crate::ip_live::NEXT,
        |s| s.tcp6_list_unconfirmed,
    );
}

#[test]
fn tcp6_empty_or_failed_keeps_exact_frame_and_distinct_report() {
    check_table_result(
        crate::ip_live::Table::Tcp6,
        crate::ip_live::API,
        crate::tcp6_list::LIVE,
        |s| s.tcp6_list_unconfirmed,
        &[
            (0, "Table was empty"),
            (50, "OWNER_PID_ALL unsupported"),
            (10047, "AF_INET6 family unsupported"),
            (5, "call failed"),
        ],
    );
}

#[test]
fn udp4_empty_or_failed_keeps_exact_frame_and_distinct_report() {
    check_table_result(
        crate::ip_live::Table::Udp4,
        crate::ip_live::UDP_API,
        crate::udp4_list::LIVE,
        |s| s.udp4_list_unconfirmed,
        &[
            (0, "Table was empty"),
            (5, "call failed"),
            (50, "code 50"),
            (87, "code 87"),
            (122, "growth"),
        ],
    );
}

fn check_table_result(
    table: crate::ip_live::Table,
    api: &str,
    profile: &str,
    count: fn(&Session) -> usize,
    cases: &[(u32, &str)],
) {
    for &(code, expected) in cases {
        let root = std::env::temp_dir().join(format!(
            "difiro-{profile}-{}-{}-{code}",
            std::process::id(),
            now().unwrap()
        ));
        storage::new_dir(&root).unwrap();
        let base = root.join("inputs");
        storage::new_dir(&base).unwrap();
        let plan = root.join("request.json");
        let out = root.join("out");
        let request = serde_json::json!({"schema":SCHEMA,"plans":[{
            "case_id":"lab","session":"table","operator":"test","host":"lab","authority":"synthetic",
            "source_id":"A25","source_name":api,"size":4168,"profile":profile
        }]});
        storage::write_new(&plan, &serde_json::to_vec(&request).unwrap()).unwrap();
        let mut frame = None;
        let mut checkpoint = 0;
        let result = collect_until(&base, &plan, &out, None, None, &mut || {
            checkpoint += 1;
            if checkpoint == 2 {
                let raw = crate::ip_live::acquire(
                    table,
                    || (116_444_736_000_000_000u64 + (now().unwrap() / 100) as u64).to_le_bytes(),
                    |b| if b.is_empty() { (122, 4) } else { (code, 4) },
                );
                crate::ip_live::NEXT.set(Some(raw));
                frame = Some(raw);
            }
            None
        })
        .unwrap();
        let r = review(&out, &result.manifest_sha256).unwrap();
        let item = out.join("item-0001");
        assert_eq!(fs::read(item.join("source.bin")).unwrap(), frame.unwrap());
        assert_eq!(item.join("failure.json").exists(), code != 0);
        assert_eq!(item.join("manifest.json").exists(), code == 0);
        assert_eq!(r.matched, 0);
        assert_eq!(r.failed, usize::from(code != 0));
        assert_eq!(count(&r), usize::from(code == 0));
        let html = render(&r, &r.index.program_sha256, now().unwrap(), VERSION).unwrap();
        assert!(html.contains(expected), "{code}");
        assert_eq!(html.contains("Table was empty"), code == 0);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn synthetic_udp4() {
    let raw = crate::ip_live::acquire(
        crate::ip_live::Table::Udp4,
        || [0; 8],
        |b| match b.len() {
            0 => (122, 60),
            60 => {
                b.fill(255);
                (122, 4096)
            }
            4096 => {
                assert!(b.iter().all(|&x| x == 0));
                b[0] = 32;
                for row in b[4..].as_chunks_mut::<12>().0.iter_mut().take(32) {
                    row.fill(255);
                }
                (0, 388)
            }
            _ => unreachable!(),
        },
    );
    trial(
        "DIFIRO_TEST_UDP4_PIPE",
        "UDP4",
        crate::ip_live::UDP_API,
        crate::udp4_list::LIVE,
        raw,
        &crate::ip_live::NEXT,
        |s| s.udp4_list_unconfirmed,
    );
}

#[test]
fn udp6_empty_or_failed_keeps_exact_frame_and_distinct_report() {
    check_table_result(
        crate::ip_live::Table::Udp6,
        crate::ip_live::UDP_API,
        crate::udp6_list::LIVE,
        |s| s.udp6_list_unconfirmed,
        &[
            (0, "Table was empty"),
            (5, "call failed"),
            (50, "UDP_TABLE_OWNER_PID unsupported"),
            (10047, "family unsupported"),
            (87, "code 87"),
            (122, "growth"),
        ],
    );
}
#[test]
fn synthetic_udp6() {
    let raw = crate::ip_live::acquire(
        crate::ip_live::Table::Udp6,
        || [0; 8],
        |b| match b.len() {
            0 => (122, 60),
            60 => {
                b.fill(255);
                (122, 4096)
            }
            4096 => {
                assert!(b.iter().all(|&x| x == 0));
                b[0] = 32;
                for row in b[4..].as_chunks_mut::<28>().0.iter_mut().take(32) {
                    row.fill(255);
                }
                (0, 900)
            }
            _ => unreachable!(),
        },
    );
    trial(
        "DIFIRO_TEST_UDP6_PIPE",
        "UDP6",
        crate::ip_live::UDP_API,
        crate::udp6_list::LIVE,
        raw,
        &crate::ip_live::NEXT,
        |s| s.udp6_list_unconfirmed,
    );
}
