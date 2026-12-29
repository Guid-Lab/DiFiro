//! Synthetic and local OSVERSIONINFOEXW. Replay never queries the verifier.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "os-version-sample-v1";
const MAGIC: &[u8; 8] = b"DFOV0001";
const STRUCT_SIZE: usize = 284;
const SIZE: usize = MAGIC.len() + STRUCT_SIZE;
pub(crate) const LOCATOR: &str = "DFOV0001 · source.bin from byte 0. OSVERSIONINFOEXW 8–291, version 12–19, build 20–23, platform 24–27, suite mask 288–289, product type 290.";
pub const LIVE: &str = "win32-os-version-v1";
pub(crate) const API: &str = "RtlGetVersion";
pub(crate) const ORIGIN: &str = "win32://ntdll/RtlGetVersion";
const LOCAL: &str = "win32_local_unconfirmed";
const LIVE_MAGIC: &[u8; 8] = b"DFOVL001";
const LIVE_SIZE: usize = 320;
pub(crate) type Reader<'a> = dyn FnMut() -> Result<[u8; LIVE_SIZE]> + 'a;

#[cfg(windows)]
pub(crate) fn sample() -> Result<[u8; LIVE_SIZE]> {
    use difiro_disk_space::{os_version_fields, precise_filetime};
    let mut raw = [0; LIVE_SIZE];
    let first = precise_filetime();
    let fields = os_version_fields();
    let last = precise_filetime();
    raw[..8].copy_from_slice(LIVE_MAGIC);
    raw[8..304].copy_from_slice(&fields);
    raw[304..312].copy_from_slice(&first);
    raw[312..].copy_from_slice(&last);
    Ok(raw)
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    pub(crate) static NEXT: std::cell::Cell<Option<[u8; LIVE_SIZE]>> = const { std::cell::Cell::new(None) };
}

#[cfg(not(windows))]
pub(crate) fn sample() -> Result<[u8; LIVE_SIZE]> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(frame) = NEXT.take() {
        return Ok(frame);
    }
    Err(crate::Error::Invalid(format!(
        "No {API} read outside Windows x64"
    )))
}

pub(crate) struct LiveVersion;

impl Module for LiveVersion {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Windows · live NT version and build number",
            format: "DFOVL001",
            structure: "rtl_osversioninfoexw_with_filetime",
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
            "Version read requires RtlGetVersion and 320 B with no reference or REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse_live(bytes.unwrap_or_default()).map(Inspection::Version)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct LiveRead {
    ntstatus: i32,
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
        data.len() == LIVE_SIZE && data.starts_with(LIVE_MAGIC),
        "Expected a DFOVL001 version response",
    )?;
    let stage = u32::from_le_bytes(data[292..296].try_into().unwrap());
    let ntstatus = i32::from_le_bytes(data[296..300].try_into().unwrap());
    let error = u32::from_le_bytes(data[300..304].try_into().unwrap());
    if stage != 0 {
        let call = match stage {
            1 => "GetModuleHandleW (ntdll)",
            2 => "GetProcAddress (RtlGetVersion)",
            _ => return Err(crate::Error::Invalid("Unknown version read stage".into())),
        };
        return Err(crate::Error::Invalid(format!(
            "{call} · GetLastError {error}"
        )));
    }
    ensure(error == 0, "Inconsistent version read status")?;
    if ntstatus != 0 {
        return Err(crate::Error::Invalid(format!(
            "{API} · NTSTATUS 0x{ntstatus:08X}"
        )));
    }
    let live = LiveRead {
        ntstatus,
        read_interval: crate::clock::interval(&data[304..], LOCAL)?,
    };
    decode(&data[8..SIZE], Some(Box::new(live)))
}

pub(crate) struct VersionSample;

impl Module for VersionSample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · system version and build number sample",
            format: "DFOV0001",
            structure: "osversioninfoexw_subset",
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
            "Version sample requires a 292 B file, a portable name and SHA-256 without REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default()).map(Inspection::Version)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    major: u32,
    minor: u32,
    build_number: u32,
    platform_id: u32,
    suite_mask: u16,
    product_type: u8,
    product_class: String,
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
            "DFOVL001 · source.bin from byte 0. RTL_OSVERSIONINFOEXW 8–291, version 12–19, build 20–23, product type 290, stage 292–295, NTSTATUS 296–299, lookup error 300–303, FILETIME bounds 304–311 and 312–319. No source reference."
        } else {
            LOCATOR
        }
    }
    pub(crate) fn summary(&self) -> String {
        let origin = match &self.live {
            Some(x) => format!(
                "Local Windows read · ntdll!{API} · NTSTATUS 0x{:08X} · {} · process view",
                x.ntstatus,
                x.read_interval.summary()
            ),
            None => "Synthetic sample".into(),
        };
        format!(
            "{origin} · Windows NT {}.{} · build {} · type {} ({}). Product name and update level not determined. No independent confirmation.",
            self.major, self.minor, self.build_number, self.product_type, self.product_class
        )
    }
}

fn parse(data: &[u8]) -> Result<Snapshot> {
    ensure(
        data.len() == SIZE && data.starts_with(MAGIC),
        "Expected a DFOV0001 version sample",
    )?;
    decode(&data[MAGIC.len()..], None)
}

fn decode(b: &[u8], live: Option<Box<LiveRead>>) -> Result<Snapshot> {
    let dword = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    ensure(
        dword(0) == STRUCT_SIZE as u32,
        "Invalid OSVERSIONINFOEXW size",
    )?;
    let (major, minor, build_number, platform_id) = (dword(4), dword(8), dword(12), dword(16));
    ensure(
        platform_id == 2,
        "Expected the VER_PLATFORM_WIN32_NT platform",
    )?;
    ensure(
        matches!((major, minor), (6, 0..=3) | (10, 0)),
        "Version outside the profile range",
    )?;
    ensure(
        !matches!(build_number, 0 | u32::MAX),
        "Build number outside the profile range",
    )?;
    // The supported subset requires the entire CSD buffer and both SP words to be zero.
    ensure(
        b[20..280].iter().all(|&v| v == 0),
        "Service Pack fields outside the profile range",
    )?;
    ensure(b[283] == 0, "Nonzero reserved field in OSVERSIONINFOEXW")?;
    let product_type = b[282];
    let product_class = match product_type {
        1 => "workstation",
        2 => "domain controller",
        3 => "server",
        _ => {
            return Err(crate::Error::Invalid("Unknown Windows product type".into()));
        }
    };
    let (schema, kind) = if live.is_some() {
        ("difiro.os_version/2", LOCAL)
    } else {
        ("difiro.os_version/1", "synthetic_unconfirmed")
    };
    Ok(Snapshot {
        schema: schema.into(),
        source_kind: kind.into(),
        live,
        major,
        minor,
        build_number,
        platform_id,
        suite_mask: u16::from_le_bytes([b[280], b[281]]),
        product_type,
        product_class: product_class.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> [u8; SIZE] {
        let mut b = [0; SIZE];
        b[..8].copy_from_slice(b"DFOV0001");
        b[8..10].copy_from_slice(&[28, 1]);
        b[12] = 10;
        b[20..24].copy_from_slice(&[1, 2, 3, 128]);
        b[24] = 2;
        b[290] = 1;
        b
    }

    #[test]
    fn exact_record_and_full_dword() {
        let b = record();
        assert_eq!(parse(&b).unwrap().build_number, 0x80030201);
        for n in 0..SIZE {
            assert!(parse(&b[..n]).is_err());
        }
        assert!(parse(&[b.as_slice(), &[0]].concat()).is_err());
    }

    #[test]
    fn every_byte_affects_validation_or_observation() {
        let original = record();
        let info = parse(&original).unwrap();
        for i in 0..SIZE {
            let mut changed = original;
            changed[i] ^= 1;
            if let Ok(other) = parse(&changed) {
                assert_ne!(other, info, "offset {i}");
            }
        }
    }

    fn local() -> [u8; LIVE_SIZE] {
        let mut raw = [0; LIVE_SIZE];
        raw[..SIZE].copy_from_slice(&record());
        raw[..8].copy_from_slice(LIVE_MAGIC);
        raw[304..312].copy_from_slice(&116_444_736_000_000_000u64.to_le_bytes());
        raw[312..].copy_from_slice(&116_444_736_000_000_001u64.to_le_bytes());
        raw
    }

    #[test]
    fn exact_local_frame_and_time_bounds() {
        let raw = local();
        for n in 0..LIVE_SIZE {
            assert!(parse_live(&raw[..n]).is_err());
        }
        assert!(parse_live(&[raw.as_slice(), &[0]].concat()).is_err());
        assert!(parse(&raw[..SIZE]).is_err());
        let info = parse_live(&raw).unwrap();
        assert!(info.within(0, 100));
        assert!(!info.within(1, 100));
        assert!(!info.within(0, 99));
        let mut equal = raw;
        equal[312] = raw[304];
        assert!(parse_live(&equal).unwrap().within(0, 0));
        for (pos, value) in [
            (4, b'0'),
            (8, 0),
            (24, 1),
            (290, 0),
            (292, 3),
            (296, 1),
            (300, 1),
            (304, 2),
            (319, 255),
        ] {
            let mut bad = raw;
            bad[pos] = value;
            assert!(parse_live(&bad).is_err(), "field {pos}");
        }
    }

    fn failure(
        reader: &mut Reader<'_>,
        stop: &mut crate::batch::CheckStop<'_>,
    ) -> (crate::Error, Vec<u8>) {
        use std::{fs, path::Path};
        let path = std::env::temp_dir().join(format!(
            "difiro-version-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let plan = serde_json::json!({"case_id":"lab","session":"s","operator":"test",
            "host":"lab","authority":"lab","source_id":"x","source_name":API,"size":LIVE_SIZE,"profile":LIVE});
        let err = crate::capture_input(
            crate::Source::Version(reader),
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
    fn failed_calls_preserve_raw_before_interpretation() {
        for (stage, status, error, reason) in [
            (
                1u32,
                0u32,
                126u32,
                "GetModuleHandleW (ntdll) · GetLastError 126",
            ),
            (
                2,
                0,
                127,
                "GetProcAddress (RtlGetVersion) · GetLastError 127",
            ),
            (0, 0xc000000d, 0, "NTSTATUS 0xC000000D"),
            (0, 1, 0, "NTSTATUS 0x00000001"),
            (0, 0, 0, "outside the acquisition interval"),
        ] {
            let mut raw = local();
            if stage != 0 || status != 0 {
                raw[12..292].fill(0xff);
            }
            raw[292..296].copy_from_slice(&stage.to_le_bytes());
            raw[296..300].copy_from_slice(&status.to_le_bytes());
            raw[300..304].copy_from_slice(&error.to_le_bytes());
            let (err, data) = failure(&mut || Ok(raw), &mut || None);
            assert!(err.to_string().contains(reason), "{err}");
            assert_eq!(data, raw);
        }
    }

    #[test]
    fn stop_before_version_call() {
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
