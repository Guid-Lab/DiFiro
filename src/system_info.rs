//! Synthetic and local SYSTEM_INFO projections. Never infer the producer's CPU from the verifier.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "system-info-sample-v1";
const SIZE: usize = 20;
pub(crate) const LOCATOR: &str = "DFSI0001 · source.bin from byte 0. SYSTEM_INFO 8–15, native machine 16–17, process build target 18–19.";
pub const LIVE: &str = "win32-system-info-v1";
pub(crate) const API: &str = "GetNativeSystemInfo-IsWow64Process2";
pub(crate) const ORIGIN: &str = "win32://kernel32/GetNativeSystemInfo-IsWow64Process2";
const LOCAL: &str = "win32_local_unconfirmed";
const LIVE_SIZE: usize = 48;
const MAGIC: &[u8; 8] = b"DFSIL001";
pub(crate) type Reader<'a> = dyn FnMut() -> Result<[u8; LIVE_SIZE]> + 'a;

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn sample() -> Result<[u8; LIVE_SIZE]> {
    use difiro_disk_space::{precise_filetime, system_info_fields};
    let mut record = [0; LIVE_SIZE];
    let first = precise_filetime();
    let fields = system_info_fields();
    let last = precise_filetime();
    record[..8].copy_from_slice(MAGIC);
    record[8..32].copy_from_slice(&fields);
    record[32..40].copy_from_slice(&first);
    record[40..].copy_from_slice(&last);
    Ok(record)
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    pub(crate) static NEXT: std::cell::Cell<Option<[u8; LIVE_SIZE]>> = const { std::cell::Cell::new(None) };
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub(crate) fn sample() -> Result<[u8; LIVE_SIZE]> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(frame) = NEXT.take() {
        return Ok(frame);
    }
    Err(crate::Error::Invalid(format!(
        "No {API} read outside Windows x64"
    )))
}

pub(crate) struct LiveSystem;

impl Module for LiveSystem {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Windows x64 system · live processor architecture and group",
            format: "DFSIL001",
            structure: "system_info_group_with_filetime",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "local_lab",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.is_none()
                && p.size == LIVE_SIZE
                && p.source_name == API,
            "System read requires GetNativeSystemInfo-IsWow64Process2 and 48 B with no reference or REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse_live(bytes.unwrap_or_default()).map(Inspection::System)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct LiveRead {
    process_machine: u16,
    return_code: i32,
    #[serde(deserialize_with = "crate::modules::object")]
    read_interval: crate::clock::Interval,
}

fn read_live<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<LiveRead>>, D::Error> {
    crate::modules::object(d).map(Some)
}

fn parse_live(data: &[u8]) -> Result<Snapshot> {
    ensure(
        data.len() == LIVE_SIZE && data.starts_with(MAGIC),
        "Expected a DFSIL001 system response",
    )?;
    let process_machine = u16::from_le_bytes([data[20], data[21]]);
    let stage = u16::from_le_bytes([data[22], data[23]]);
    let return_code = i32::from_le_bytes(data[24..28].try_into().unwrap());
    let error = u32::from_le_bytes(data[28..32].try_into().unwrap());
    if return_code == 0 {
        let call = match stage {
            0 => "IsWow64Process2",
            1 => "GetModuleHandleW",
            2 => "GetProcAddress (IsWow64Process2)",
            _ => {
                return Err(crate::Error::Invalid("Unknown system read stage".into()));
            }
        };
        return Err(crate::Error::Invalid(format!(
            "{call} · GetLastError {error}"
        )));
    }
    ensure(stage == 0 && error == 0, "Inconsistent system read status")?;
    let mut info = decode(data)?;
    ensure(
        info.native_machine == AMD64
            && info.process_target_machine == AMD64
            && process_machine == 0,
        "Profile requires a native x64 process on Windows x64 without WOW64",
    )?;
    info.schema = "difiro.system_info/2".into();
    info.source_kind = LOCAL.into();
    info.live = Some(Box::new(LiveRead {
        process_machine,
        return_code,
        read_interval: crate::clock::interval(&data[32..], LOCAL)?,
    }));
    Ok(info)
}

pub(crate) struct SystemSample;

impl Module for SystemSample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows system · processor architecture and group sample",
            format: "DFSI0001",
            structure: "system_info_group_subset",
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
                && p.size == SIZE
                && crate::batch::portable(&p.source_name),
            "SYSTEM_INFO sample requires a 20 B file, a portable name and SHA-256 without REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default()).map(Inspection::System)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    processor_architecture: u16,
    reserved: u16,
    number_of_processors: u32,
    native_machine: u16,
    process_target_machine: u16,
    native_architecture: String,
    process_target: String,
    count_scope: String,
    #[serde(
        default,
        deserialize_with = "read_live",
        skip_serializing_if = "Option::is_none"
    )]
    live: Option<Box<LiveRead>>,
}

impl Snapshot {
    pub(crate) fn within(&self, start: u128, end: u128) -> bool {
        self.live
            .as_ref()
            .is_some_and(|x| x.read_interval.within(start, end))
    }
    pub(crate) fn locator(&self) -> &'static str {
        if self.live.is_some() {
            "DFSIL001 · source.bin from byte 0. SYSTEM_INFO 8–15, native machine 16–17, build target 18–19, pProcessMachine 20–21, API stage and result 22–31, FILETIME bounds 32–39 and 40–47. No source reference."
        } else {
            LOCATOR
        }
    }
    pub(crate) fn summary(&self) -> String {
        let origin = match &self.live {
            Some(x) => format!("Local Windows read · {API} · {}", x.read_interval.summary()),
            None => "Synthetic sample".into(),
        };
        format!(
            "{origin} · system {} · process {} · logical processors in the current group {}. System total not determined. No independent confirmation.",
            self.native_architecture, self.process_target, self.number_of_processors
        )
    }
}

// SYSTEM_INFO and IMAGE_FILE_MACHINE use different number spaces.
// A target is explicitly declared, never inferred from a missing WOW64 value.
const I386: u16 = 0x014c;
const AMD64: u16 = 0x8664;
const ARM64: u16 = 0xaa64;

fn parse(data: &[u8]) -> Result<Snapshot> {
    ensure(
        data.len() == SIZE && data.starts_with(b"DFSI0001"),
        "Expected a DFSI0001 SYSTEM_INFO sample",
    )?;
    decode(data)
}

fn decode(data: &[u8]) -> Result<Snapshot> {
    let word = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]);
    let processor_architecture = word(8);
    let reserved = word(10);
    let number_of_processors = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    let native_machine = word(16);
    let process_target_machine = word(18);
    ensure(reserved == 0, "Nonzero reserved SYSTEM_INFO field")?;
    let (native, target, limit) = match (
        processor_architecture,
        native_machine,
        process_target_machine,
    ) {
        (0, I386, I386) => ("x86", "x86", 32),
        (9, AMD64, I386) => ("x64", "x86", 64),
        (9, AMD64, AMD64) => ("x64", "x64", 64),
        (12, ARM64, ARM64) => ("ARM64", "ARM64", 64),
        _ => {
            return Err(crate::Error::Invalid(format!(
                "Unknown, inconsistent or unsupported combination SYSTEM_INFO {processor_architecture}, system 0x{native_machine:04x}, process 0x{process_target_machine:04x}"
            )));
        }
    };
    ensure(
        (1..=limit).contains(&number_of_processors),
        "Logical processor count in the group is outside the profile range",
    )?;
    Ok(Snapshot {
        schema: "difiro.system_info/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        processor_architecture,
        reserved,
        number_of_processors,
        native_machine,
        process_target_machine,
        native_architecture: native.into(),
        process_target: target.into(),
        count_scope: "current_group_only".into(),
        live: None,
    })
}

#[test]
fn exact_record_only() {
    let record = b"DFSI0001\x09\0\0\0\x04\0\0\0\x64\x86\x4c\x01";
    for n in 0..SIZE {
        assert!(parse(&record[..n]).is_err());
    }
    assert!(parse(&[record.as_slice(), &[0]].concat()).is_err());
    let info = parse(record).unwrap();
    assert_eq!(info.native_architecture, "x64");
    assert_eq!(info.process_target, "x86");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    fn frame() -> [u8; LIVE_SIZE] {
        let mut b = [0; LIVE_SIZE];
        b[..8].copy_from_slice(MAGIC);
        b[8] = 9;
        b[12] = 64;
        b[16..18].copy_from_slice(&AMD64.to_le_bytes());
        b[18..20].copy_from_slice(&AMD64.to_le_bytes());
        b[24] = 1;
        b[32..40].copy_from_slice(&116_444_736_000_000_000u64.to_le_bytes());
        b[40..48].copy_from_slice(&116_444_736_000_000_001u64.to_le_bytes());
        b
    }

    #[test]
    fn replay_windows_11_cd_lab27() {
        // Transcribed from the two offline Windows lab sessions on c3ae634.
        // Same system fields, separate FILETIMEs, hashes and manifest bounds.
        let cases = [
            (
                b"\x59\x2a\x09\x1f\x12\x8d\xdd\x01\xbd\x2b\x09\x1f\x12\x8d\xdd\x01",
                "428d219b3a285e7f05df8c28c74b00373cea2d3d29b62f09d9ee1903f80a6e53",
                1797393686044496300,
                1797393686080350900,
                "2026-12-16T04:01:26.0605017Z",
                "2026-12-16T04:01:26.0605373Z",
            ),
            (
                b"\x7f\x15\xe6\x2d\x12\x8d\xdd\x01\x60\x16\xe6\x2d\x12\x8d\xdd\x01",
                "853474baff865351c6d445a84a9df9812a0e2b25ebd0c81ec0475cc0ec13fc53",
                1797393710986478100,
                1797393711019355700,
                "2026-12-16T04:01:50.9964159Z",
                "2026-12-16T04:01:50.9964384Z",
            ),
        ];
        let header = b"DFSIL001\x09\0\0\0\x04\0\0\0\x64\x86\x64\x86\0\0\0\0\x01\0\0\0\0\0\0\0";
        for (i, (times, digest, start, end, first, last)) in cases.into_iter().enumerate() {
            let raw = [header.as_slice(), times.as_slice()].concat();
            assert_eq!(crate::hash(&raw), digest);
            let info = parse_live(&raw).unwrap();
            assert_eq!(info.number_of_processors, 4);
            assert_eq!(info.count_scope, "current_group_only");
            assert_eq!(info.native_architecture, "x64");
            assert_eq!(info.process_target, "x64");
            assert_eq!(info.source_kind, "win32_local_unconfirmed");
            assert!(info.within(start, end));
            let other = cases[1 - i];
            assert!(!info.within(other.2, other.3));
            let live = info.live.unwrap();
            assert_eq!((live.process_machine, live.return_code), (0, 1));
            let pair = serde_json::to_value(live.read_interval).unwrap();
            assert_eq!(pair["first_utc"], first);
            assert_eq!(pair["last_utc"], last);
        }
    }

    #[test]
    fn strict_live_abi_and_interval() {
        let data = frame();
        for n in 0..LIVE_SIZE {
            assert!(parse_live(&data[..n]).is_err());
        }
        assert!(parse_live(&[data.as_slice(), &[0]].concat()).is_err());
        assert!(parse(&data[..SIZE]).is_err());
        let info = parse_live(&data).unwrap();
        assert!(info.within(0, 100));
        assert!(!info.within(1, 100));
        assert!(!info.within(0, 99));
        let mut equal = data;
        equal[40] = data[32];
        equal[24..28].copy_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(parse_live(&equal).unwrap().live.unwrap().return_code, -1);
        for (pos, value) in [
            (4, b'0'),
            (8, 12),
            (10, 1),
            (12, 0),
            (12, 65),
            (16, 0),
            (18, 0),
            (20, 1),
            (22, 1),
            (24, 0),
            (28, 1),
            (32, 2),
            (47, 255),
        ] {
            let mut bad = data;
            bad[pos] = value;
            assert!(parse_live(&bad).is_err(), "field {pos}");
        }
    }

    fn failure(
        reader: &mut Reader<'_>,
        stop: &mut crate::batch::CheckStop<'_>,
    ) -> (crate::Error, Vec<u8>) {
        let path = std::env::temp_dir().join(format!(
            "difiro-system-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let plan = serde_json::json!({"case_id":"lab","session":"s","operator":"test",
            "host":"lab","authority":"lab","source_id":"x","source_name":API,"size":LIVE_SIZE,"profile":LIVE});
        let err = crate::capture_input(
            crate::Source::System(reader),
            Path::new("batch.json"),
            &path,
            Some(serde_json::to_vec(&plan).unwrap()),
            stop,
        )
        .unwrap_err();
        assert!(!path.join("manifest.json").exists());
        let log: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("failure.json")).unwrap()).unwrap();
        let data = fs::read(path.join("source.bin")).unwrap();
        assert_eq!(log["source"], ORIGIN);
        assert_eq!(log["error"], err.to_string());
        assert_eq!(log["retained_bytes"], data.len());
        fs::remove_dir_all(path).unwrap();
        (err, data)
    }

    #[test]
    fn retains_raw_on_lookup_query_clock_or_architecture_failure() {
        for (stage, reason) in [
            (0, "IsWow64Process2"),
            (1, "GetModuleHandleW"),
            (2, "GetProcAddress"),
        ] {
            let mut b = frame();
            b[22] = stage;
            b[24] = 0;
            b[28] = 127;
            b[16] = 255;
            let (err, data) = failure(&mut || Ok(b), &mut || None);
            assert!(
                err.to_string().contains(reason) && err.to_string().contains("GetLastError 127")
            );
            assert_eq!(data, b);
        }
        let mut arm = frame();
        arm[8] = 12;
        arm[16..18].copy_from_slice(&ARM64.to_le_bytes());
        arm[18..20].copy_from_slice(&ARM64.to_le_bytes());
        for (b, msg) in [(frame(), "outside the acquisition interval"), (arm, "x64")] {
            let (err, data) = failure(&mut || Ok(b), &mut || None);
            assert!(err.to_string().contains(msg));
            assert_eq!(data, b);
        }
    }

    #[test]
    fn stop_before_query() {
        let (err, data) = failure(&mut || panic!("unexpected read"), &mut || {
            Some(crate::batch::StopReason::WindowRequest)
        });
        let crate::Error::Stopped(_, prefix) = err else {
            panic!("stop")
        };
        assert_eq!((prefix.bytes, prefix.expected_bytes), (0, LIVE_SIZE));
        assert_eq!(prefix.stream_sha256, crate::hash(&[]));
        assert!(data.is_empty());
    }
}
