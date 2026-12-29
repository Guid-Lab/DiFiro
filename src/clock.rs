//! Local and synthetic Windows FILETIME pairs, with distinct source formats.
//! The observation is unrelated to the local start/end times of the copy.
use crate::{
    Error, Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "filetime-pair-v1";
const TICKS_PER_SECOND: u64 = 10_000_000;
const MAGIC: &[u8; 8] = b"DFTIME01";
const SIZE: usize = MAGIC.len() + 2 * size_of::<u64>();

pub const LIVE: &str = "win32-clock-v1";
pub(crate) const API: &str = "GetSystemTimePreciseAsFileTime";
pub(crate) const ORIGIN: &str = "win32://kernel32/GetSystemTimePreciseAsFileTime";
const LOCAL: &str = "win32_local_unconfirmed";

pub(crate) type Reader<'a> = dyn FnMut() -> Result<[u8; 8]> + 'a;

pub(crate) fn sample() -> Result<[u8; 8]> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(bytes) = crate::batch::clock_write::NEXT.take() {
        return Ok(bytes);
    }
    #[cfg(windows)]
    {
        ensure(
            difiro_disk_space::precise_clock(),
            "This Windows has no GetSystemTimePreciseAsFileTime",
        )?;
        Ok(difiro_disk_space::precise_filetime())
    }
    #[cfg(not(windows))]
    {
        Err(Error::Invalid(
            "No GetSystemTimePreciseAsFileTime read outside Windows".into(),
        ))
    }
}

pub(crate) struct LiveClock;

impl Module for LiveClock {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: LIVE,
            name: "Windows local clock · two live reads",
            format: "FILETIME_LE_X2",
            structure: "ordered_filetime_pair",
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
                && p.size == 16
                && p.source_name == API,
            "The Windows clock requires GetSystemTimePreciseAsFileTime and 16 B without a reference or REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        interval(bytes.unwrap_or_default(), LOCAL).map(Inspection::Clock)
    }
}

pub(crate) struct ClockPair;

impl Module for ClockPair {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows time · synthetic FILETIME pair",
            format: "DFTIME01",
            structure: "ordered_filetime_pair",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.size == SIZE
                && crate::batch::portable(&p.source_name)
                && p.sha256.as_deref().is_some_and(crate::digest),
            "A FILETIME pair requires a 24 B file, a portable name and SHA-256, without REGF fields",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default()).map(Inspection::Clock)
    }
}

// Decimal strings preserve all bits even in JSON consumers using binary64.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    schema: String,
    first_filetime: String,
    last_filetime: String,
    first_utc: String,
    last_utc: String,
    difference_100ns: String,
    time_reference: String,
}

impl Interval {
    /// Station clock only. Says whether this reading ended before the other one began.
    pub(crate) fn order(&self, later: &Self) -> &'static str {
        // Values written by `interval` always parse back.
        let ticks = |s: &str| s.parse::<u64>().unwrap_or_default();
        if ticks(&self.last_filetime) < ticks(&later.first_filetime) {
            "before"
        } else if ticks(&later.last_filetime) < ticks(&self.first_filetime) {
            "reversed"
        } else {
            "overlap"
        }
    }
    pub(crate) fn range(&self) -> String {
        format!(
            "{} to {} by the computer clock",
            self.first_utc, self.last_utc
        )
    }
    pub(crate) fn within(&self, start: u128, end: u128) -> bool {
        // Only used on values recomputed from the two raw Windows readings.
        [&self.first_filetime, &self.last_filetime]
            .into_iter()
            .all(|value| {
                value
                    .parse::<u128>()
                    .ok()
                    .and_then(|ticks| ticks.checked_sub(116_444_736_000_000_000))
                    .and_then(|ticks| ticks.checked_mul(100))
                    .is_some_and(|ns| (start..=end).contains(&ns))
            })
    }

    pub(crate) fn locator(&self) -> &'static str {
        if self.time_reference == LOCAL {
            "UTC computed from bytes 0–7 and 8–15 of source.bin. No source reference."
        } else {
            "UTC computed from bytes 8–15 and 16–23 of source.bin."
        }
    }

    pub(crate) fn summary(&self) -> String {
        let note = if self.first_filetime == self.last_filetime {
            " The reads are equal. The duration cannot be determined."
        } else {
            ""
        };
        format!(
            "{} · UTC from {} to {}. FILETIME from {} to {}. Difference between the values in 100 ns units · {}.{} No independent confirmation of time. Clock offset unknown.",
            if self.time_reference == LOCAL {
                "Windows local clock · GetSystemTimePreciseAsFileTime"
            } else {
                "Synthetic sample"
            },
            self.first_utc,
            self.last_utc,
            self.first_filetime,
            self.last_filetime,
            self.difference_100ns,
            note
        )
    }
}

fn parse(data: &[u8]) -> Result<Interval> {
    ensure(
        data.len() == SIZE && data.starts_with(MAGIC),
        "Expected a FILETIME pair in DFTIME01 format",
    )?;
    interval(&data[8..], "synthetic_unconfirmed")
}

pub(crate) fn interval(data: &[u8], reference: &str) -> Result<Interval> {
    ensure(data.len() == 16, "No complete FILETIME pair")?;
    let read = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("fixed-width FILETIME"));
    let first = read(&data[..8]);
    let last = read(&data[8..]);
    let delta = last.checked_sub(first).ok_or_else(|| {
        Error::Invalid(
            "End before the start of the FILETIME observation. The clock may have been set back"
                .into(),
        )
    })?;
    Ok(Interval {
        schema: "difiro.filetime-pair/1".into(),
        first_filetime: first.to_string(),
        last_filetime: last.to_string(),
        first_utc: utc(first)?,
        last_utc: utc(last)?,
        difference_100ns: delta.to_string(),
        time_reference: reference.into(),
    })
}

pub(crate) fn utc(ticks: u64) -> Result<String> {
    let seconds = ticks / TICKS_PER_SECOND;
    let fraction = ticks % TICKS_PER_SECOND;
    let mut days = seconds / 86_400;
    // A Gregorian 400-year cycle contains 97 leap days.
    let mut year = 1601 + 400 * (days / 146_097);
    days %= 146_097;
    let february = loop {
        ensure(year <= 9999, "FILETIME outside the years 1601–9999")?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let length = 365 + u64::from(leap);
        if days < length {
            break 28 + u64::from(leap);
        }
        days -= length;
        year += 1;
    };
    let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1;
    for length in months {
        if days < length {
            break;
        }
        month += 1;
        days -= length;
    }
    let day = days + 1;
    let hour = seconds / 3600 % 24;
    let minute = seconds / 60 % 60;
    let second = seconds % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{fraction:07}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn epoch_and_last_tick() {
        assert_eq!(utc(0).unwrap(), "1601-01-01T00:00:00.0000000Z");
        assert_eq!(
            utc(116_444_736_000_000_000).unwrap(),
            "1970-01-01T00:00:00.0000000Z"
        );
        let boundary = 2_650_467_744_000_000_000;
        assert_eq!(utc(boundary - 1).unwrap(), "9999-12-31T23:59:59.9999999Z");
        for bad in [boundary, 1 << 63, u64::MAX] {
            assert!(utc(bad).is_err());
        }
    }

    #[test]
    fn exact_record_and_order() {
        let mut data = [0; SIZE + 1];
        data[..8].copy_from_slice(MAGIC);
        for n in 0..=data.len() {
            assert_eq!(parse(&data[..n]).is_ok(), n == SIZE);
        }
        data[8] = 1;
        assert!(parse(&data[..SIZE]).is_err());
        data[16] = 1;
        assert!(
            parse(&data[..SIZE])
                .unwrap()
                .summary()
                .contains("The reads are equal")
        );
        data[0] = 0;
        assert!(parse(&data[..SIZE]).is_err());
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;
    use std::{fs, path::Path};

    fn trial(
        reader: &mut Reader<'_>,
        stop: &mut crate::batch::CheckStop<'_>,
        check: impl FnOnce(&Path, Result<crate::Outcome>),
    ) {
        let path = std::env::temp_dir().join(format!(
            "difiro-time-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let plan = serde_json::json!({"case_id":"lab","session":"s","operator":"test",
            "host":"lab","authority":"lab","source_id":"x","source_name":API,"size":16,"profile":LIVE});
        let result = crate::capture_input(
            crate::Source::Clock(reader),
            Path::new("batch.json"),
            &path,
            Some(serde_json::to_vec_pretty(&plan).unwrap()),
            stop,
        );
        check(&path, result);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn unavailable_before_or_between_samples() {
        for available in 0..=1 {
            let mut replies = std::iter::repeat_n(123u64.to_le_bytes(), available);
            trial(
                &mut || {
                    replies
                        .next()
                        .ok_or_else(|| Error::Invalid("no read".into()))
                },
                &mut || None,
                |path, result| {
                    assert!(matches!(result,Err(Error::Invalid(ref msg)) if msg=="no read"));
                    let bytes = fs::read(path.join("source.bin")).unwrap();
                    assert_eq!(bytes, 123u64.to_le_bytes().repeat(available));
                    let log: serde_json::Value =
                        serde_json::from_slice(&fs::read(path.join("failure.json")).unwrap())
                            .unwrap();
                    assert_eq!(log["retained_bytes"], bytes.len());
                    assert_eq!(log["source"], ORIGIN);
                    assert!(!path.join("manifest.json").exists());
                },
            );
        }
    }

    #[test]
    fn stop_between_reads_protects_first_sample() {
        let mut calls = 0;
        let mut polls = 0;
        trial(
            &mut || {
                calls += 1;
                Ok(42u64.to_le_bytes())
            },
            &mut || {
                polls += 1;
                (polls == 2).then_some(crate::batch::StopReason::WindowRequest)
            },
            |path, result| {
                let Err(Error::Stopped(_, prefix)) = result else {
                    panic!("expected stop")
                };
                assert_eq!((prefix.bytes, prefix.expected_bytes), (8, 16));
                let data = fs::read(path.join("source.bin")).unwrap();
                assert_eq!(data, 42u64.to_le_bytes());
                assert_eq!(prefix.stream_sha256, crate::hash(&data));
            },
        );
        assert_eq!(calls, 1);
    }

    #[test]
    fn rollback_and_unsupported_epoch_keep_both_readings() {
        for (pair, reason) in [
            ([5u64, 4], "set back"),
            ([1, u64::MAX], "outside the years"),
            ([1, 1], "outside the acquisition interval"),
        ] {
            let mut samples = pair.into_iter();
            trial(
                &mut || Ok(samples.next().unwrap().to_le_bytes()),
                &mut || None,
                |path, result| {
                    assert!(matches!(result,Err(Error::Invalid(ref msg)) if msg.contains(reason)));
                    let data = fs::read(path.join("source.bin")).unwrap();
                    assert_eq!(data, pair.map(u64::to_le_bytes).concat());
                    assert!(path.join("failure.json").exists());
                    assert!(!path.join("manifest.json").exists());
                },
            );
        }
    }

    #[test]
    fn strict_live_format_and_time_bounds() {
        let epoch = 116_444_736_000_000_000u64;
        let bytes = [epoch, epoch + 1].map(u64::to_le_bytes).concat();
        for n in 0..16 {
            assert!(interval(&bytes[..n], LOCAL).is_err());
        }
        assert!(interval(&[0; 17], LOCAL).is_err());
        let pair = interval(&bytes, LOCAL).unwrap();
        assert!(pair.within(0, 100));
        assert!(!pair.within(1, 100));
        assert!(!pair.within(0, 99));
        assert!(pair.summary().contains(API));
        assert!(!pair.summary().contains("syntetyczna"));
    }
}
