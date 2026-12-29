//! Local and synthetic time zone responses. Never consult the verifier's local time zone.
use crate::{
    Error, Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "timezone-sample-v1";
const SIZE: usize = 16 + 432;
pub const LIVE: &str = "win32-timezone-v1";
pub(crate) const API: &str = "GetDynamicTimeZoneInformation";
pub(crate) const ORIGIN: &str = "win32://kernel32/GetDynamicTimeZoneInformation";
const LOCAL: &str = "win32_local_unconfirmed";
const LIVE_SIZE: usize = SIZE + 16;
const LIVE_MAGIC: &[u8; 8] = b"DFTZL001";
pub(crate) type Reader<'a> = dyn FnMut() -> Result<[u8; LIVE_SIZE]> + 'a;

#[cfg(windows)]
pub(crate) fn sample() -> Result<[u8; LIVE_SIZE]> {
    use difiro_disk_space::{dynamic_timezone, precise_filetime};
    let mut bytes = [0; LIVE_SIZE];
    let first = precise_filetime();
    let (code, error, fields) = dynamic_timezone();
    let last = precise_filetime();
    bytes[..8].copy_from_slice(LIVE_MAGIC);
    bytes[8..12].copy_from_slice(&code.to_le_bytes());
    bytes[12..16].copy_from_slice(&error.to_le_bytes());
    bytes[16..SIZE].copy_from_slice(&fields);
    bytes[SIZE..SIZE + 8].copy_from_slice(&first);
    bytes[SIZE + 8..].copy_from_slice(&last);
    Ok(bytes)
}

// A single synthetic return value, only inside the Linux unit-test binary.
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
    Err(Error::Invalid(format!("No {API} read outside Windows")))
}

pub(crate) struct LiveZone;

impl Module for LiveZone {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Local Windows time zone · live read",
            format: "DFTZL001",
            structure: "dynamic_timezone_with_filetime",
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
            "Windows time zone requires GetDynamicTimeZoneInformation and 464 B with no reference or REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse_live(bytes.unwrap_or_default()).map(Inspection::Zone)
    }
}

fn parse_live(data: &[u8]) -> Result<Snapshot> {
    ensure(
        data.len() == LIVE_SIZE && data.starts_with(LIVE_MAGIC),
        "Expected a DFTZL001 time zone response",
    )?;
    let mut zone = decode(&data[..SIZE], LOCAL)?;
    zone.read_interval = Some(Box::new(crate::clock::interval(&data[SIZE..], LOCAL)?));
    Ok(zone)
}

fn read_interval<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<crate::clock::Interval>>, D::Error> {
    crate::modules::object(d).map(Some)
}

pub(crate) struct ZoneSample;

impl Module for ZoneSample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows time zone · synthetic sample",
            format: "DFTZ0001",
            structure: "dynamic_timezone_subset",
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
            "Time zone sample requires a 448 B file, a portable name and SHA-256 without REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default()).map(Inspection::Zone)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    #[serde(
        default,
        deserialize_with = "read_interval",
        skip_serializing_if = "Option::is_none"
    )]
    read_interval: Option<Box<crate::clock::Interval>>,
    return_code: u32,
    state: String,
    key_name: String,
    standard_name: String,
    daylight_name: String,
    dynamic_daylight_time_disabled: bool,
    bias_minutes: i32,
    standard_bias_minutes: i32,
    daylight_bias_minutes: i32,
    standard_date: [u16; 8],
    daylight_date: [u16; 8],
    local_minus_utc_minutes: i32,
}

impl Snapshot {
    pub(crate) fn within(&self, start: u128, end: u128) -> bool {
        self.read_interval
            .as_ref()
            .is_some_and(|pair| pair.within(start, end))
    }
    pub(crate) fn locator(&self) -> &'static str {
        if self.read_interval.is_some() {
            "DFTZL001 · result in bytes 8–15, fields in bytes 16–447, FILETIME bounds in bytes 448–455 and 456–463 of source.bin. No source reference."
        } else {
            "DFTZ0001 · result in bytes 8–15, structure in bytes 16–447 of source.bin."
        }
    }

    pub(crate) fn summary(&self) -> String {
        let state = match self.return_code {
            1 => "standard time",
            2 => "daylight saving time",
            _ => "no transition dates",
        };
        let key = if self.key_name.is_empty() {
            "no key name"
        } else {
            &self.key_name
        };
        let offset = self.local_minus_utc_minutes;
        let sign = if offset < 0 { '-' } else { '+' };
        let source = match &self.read_interval {
            Some(pair) => format!("Local Windows time zone · {API} · {}", pair.summary()),
            None => "Synthetic time zone".into(),
        };
        format!(
            "{source} · {key} · {state} · UTC{sign}{:02}:{:02}. No independent confirmation. Do not apply to historical events.",
            offset.abs() / 60,
            offset.abs() % 60
        )
    }
}

fn name(field: &[u8]) -> Result<String> {
    let (pairs, rest) = field.as_chunks::<2>();
    ensure(rest.is_empty(), "Incomplete UTF-16 unit")?;
    let words: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    let end = words
        .iter()
        .position(|&w| w == 0)
        .ok_or_else(|| Error::Invalid("Time zone name is not terminated".into()))?;
    ensure(
        words[end..].iter().all(|&w| w == 0),
        "Data after the end of the time zone name",
    )?;
    let text = String::from_utf16(&words[..end])
        .map_err(|_| Error::Invalid("Invalid UTF-16 in the time zone name".into()))?;
    ensure(
        !text.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        }),
        "Disallowed character in the time zone name",
    )?;
    Ok(text)
}

fn date(field: &[u8]) -> Result<[u16; 8]> {
    let parts = std::array::from_fn(|i| u16::from_le_bytes([field[2 * i], field[2 * i + 1]]));
    ensure(
        parts == [0; 8]
            || matches!(
                parts,
                [0, 1..=12, 0..=6, 1..=5, 0..=23, 0..=59, 0..=59, 0..=999]
            ),
        "Expected a zero or relative SYSTEMTIME transition date",
    )?;
    Ok(parts)
}

// Local policy for this fixture format, not a claim about all Win32 zones.
fn offset(base: i32, extra: i32) -> Result<i32> {
    let minutes = -(i64::from(base) + i64::from(extra));
    ensure(
        (-840..=840).contains(&minutes),
        "Time zone offset is outside the sample range",
    )?;
    Ok(minutes as i32)
}

fn parse(data: &[u8]) -> Result<Snapshot> {
    ensure(
        data.len() == SIZE && data.starts_with(b"DFTZ0001"),
        "Expected a DFTZ0001 time zone sample",
    )?;
    decode(data, "synthetic_unconfirmed")
}

fn decode(data: &[u8], source: &str) -> Result<Snapshot> {
    let word = |p| u32::from_le_bytes(data[p..p + 4].try_into().expect("fixed-width DWORD"));
    let code = word(8);
    let error = word(12);
    // The failed API has no usable output structure.
    if code == u32::MAX {
        let prefix = if source == LOCAL { "" } else { "Sample " };
        return Err(Error::Invalid(format!(
            "{prefix}{API} · TIME_ZONE_ID_INVALID · GetLastError {error}"
        )));
    }
    ensure(
        code <= 2 && error == 0,
        "Unknown or inconsistent time zone function result",
    )?;
    let body = &data[16..];
    ensure(
        body[428] <= 1 && body[429..] == [0; 3],
        "Invalid time zone flag or padding",
    )?;
    let standard = date(&body[68..84])?;
    let daylight = date(&body[152..168])?;
    let base = word(16) as i32;
    let standard_bias = word(16 + 84) as i32;
    let daylight_bias = word(16 + 168) as i32;
    let fixed = offset(base, 0)?;
    let (state, active) = if code == 0 {
        ensure(
            standard == [0; 8] && daylight == [0; 8],
            "UNKNOWN result with transition dates",
        )?;
        // Both biases are ignored when transition dates are absent.
        ("no_transitions", fixed)
    } else {
        ensure(
            standard[1] != 0 && daylight[1] != 0 && standard != daylight,
            "No pair of distinct transition dates",
        )?;
        let standard_offset = offset(base, standard_bias)?;
        let daylight_offset = offset(base, daylight_bias)?;
        if code == 1 {
            ("standard", standard_offset)
        } else {
            ("daylight", daylight_offset)
        }
    };
    Ok(Snapshot {
        schema: "difiro.timezone/1".into(),
        source_kind: source.into(),
        read_interval: None,
        return_code: code,
        state: state.into(),
        key_name: name(&body[172..428])?,
        standard_name: name(&body[4..68])?,
        daylight_name: name(&body[88..152])?,
        dynamic_daylight_time_disabled: body[428] == 1,
        bias_minutes: base,
        standard_bias_minutes: standard_bias,
        daylight_bias_minutes: daylight_bias,
        standard_date: standard,
        daylight_date: daylight,
        local_minus_utc_minutes: active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_size_and_magic() {
        let mut bytes = [0u8; SIZE + 1];
        bytes[..8].copy_from_slice(b"DFTZ0001");
        for len in 0..=SIZE + 1 {
            assert_eq!(parse(&bytes[..len]).is_ok(), len == SIZE);
        }
        bytes[7] = b'2';
        assert!(parse(&bytes[..SIZE]).is_err());
    }
    #[test]
    fn bias_never_wraps() {
        for base in [i32::MIN, i32::MAX, 0] {
            for extra in [i32::MIN, i32::MAX, 0] {
                let value = -(i64::from(base) + i64::from(extra));
                assert_eq!(
                    offset(base, extra).ok().map(i64::from),
                    (value.abs() <= 840).then_some(value)
                );
            }
        }
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use std::{fs, path::Path};

    fn frame(first: u64, last: u64) -> [u8; LIVE_SIZE] {
        let mut b = [0; LIVE_SIZE];
        b[..8].copy_from_slice(LIVE_MAGIC);
        b[SIZE..SIZE + 8].copy_from_slice(&first.to_le_bytes());
        b[SIZE + 8..].copy_from_slice(&last.to_le_bytes());
        b
    }

    #[test]
    fn framing_and_clock_order() {
        let epoch = 116_444_736_000_000_000;
        let mut data = frame(epoch, epoch + 1);
        for n in 0..LIVE_SIZE {
            assert!(parse_live(&data[..n]).is_err());
        }
        assert!(parse_live(&[0; LIVE_SIZE + 1]).is_err());
        assert!(parse(&data[..SIZE]).is_err());
        let zone = parse_live(&data).unwrap();
        assert!(zone.within(0, 100));
        assert!(!zone.within(1, 100));
        assert!(!zone.within(0, 99));
        assert!(
            parse_live(&frame(epoch, epoch))
                .unwrap()
                .summary()
                .contains("The reads are equal")
        );
        assert!(parse_live(&frame(epoch, epoch - 1)).is_err());
        assert!(parse_live(&frame(epoch, u64::MAX)).is_err());
        data[..8].copy_from_slice(b"DFTZ0001");
        assert!(parse_live(&data).is_err());
        assert!(parse(&data[..SIZE]).is_ok());
    }

    fn trial(
        reader: &mut Reader<'_>,
        stop: &mut crate::batch::CheckStop<'_>,
        check: impl FnOnce(&Path, Error),
    ) {
        let path = std::env::temp_dir().join(format!(
            "difiro-zone-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let plan = serde_json::json!({"case_id":"lab","session":"s","operator":"test",
            "host":"lab","authority":"lab","source_id":"x","source_name":API,"size":LIVE_SIZE,"profile":LIVE});
        let err = crate::capture_input(
            crate::Source::Zone(reader),
            Path::new("batch.json"),
            &path,
            Some(serde_json::to_vec_pretty(&plan).unwrap()),
            stop,
        )
        .unwrap_err();
        assert!(!path.join("manifest.json").exists());
        let log: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("failure.json")).unwrap()).unwrap();
        assert_eq!(log["source"], ORIGIN);
        assert_eq!(log["error"], err.to_string());
        assert_eq!(
            log["retained_bytes"],
            fs::metadata(path.join("source.bin")).unwrap().len()
        );
        check(&path, err);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn failures_keep_exact_response_without_a_manifest() {
        let mut invalid = frame(2, 1);
        invalid[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        invalid[12..16].copy_from_slice(&87u32.to_le_bytes());
        invalid[444] = 255; // Even unusable output must not mask GetLastError.
        for (data, msg) in [
            (invalid, "GetLastError 87"),
            (frame(2, 1), "set back"),
            (frame(1, 1), "outside the acquisition interval"),
        ] {
            trial(&mut || Ok(data), &mut || None, |dir, err| {
                assert!(err.to_string().contains(msg));
                assert_eq!(fs::read(dir.join("source.bin")).unwrap(), data);
            });
        }
    }

    #[test]
    fn stop_before_api_does_not_invent_a_reading() {
        trial(
            &mut || panic!("unexpected read"),
            &mut || Some(crate::batch::StopReason::WindowRequest),
            |dir, err| {
                let Error::Stopped(_, prefix) = err else {
                    panic!("expected stop")
                };
                assert_eq!((prefix.bytes, prefix.expected_bytes), (0, LIVE_SIZE));
                assert_eq!(prefix.stream_sha256, crate::hash(&[]));
                assert!(fs::read(dir.join("source.bin")).unwrap().is_empty());
            },
        );
    }
}
