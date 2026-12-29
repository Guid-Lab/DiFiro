//! No path for the observed cloud file. TIME-07 reads two separate offline copies.
//! WinNT.h and cfapi.h provenance and limits: testy/CLOUD-01/README.md.
use crate::{Error, Result, VERSION, ensure, hash};
use serde::Serialize;
use std::path::Path;

const REPARSE: u32 = 0x400;
const OFFLINE: u32 = 0x1000;
const OPEN: u32 = 0x40000; // Directory enumeration only. Other contexts can mean EA.
const PIN: u32 = 0x80000;
const UNPIN: u32 = 0x100000;
const DATA: u32 = 0x400000;
const CLOUD: u32 = 0x9000001a;
const FAMILY: u32 = 0xf000;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    pub(crate) state: &'static str,
    observations: Vec<Observation>,
    changed_fields: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<crate::mail::comparison::Comparison>,
    transfer: &'static str,
}

#[derive(Debug, Serialize)]
struct Observation {
    input: String,
    metadata_sha256: String,
    attributes: Option<u32>,
    tag: Option<u32>,
    kind: &'static str,
    recall: &'static str,
    availability: &'static str,
    logical_bytes: Option<u64>,
    local_bytes: Option<u64>,
    missing_bytes: Option<u64>,
    issues: Vec<&'static str>,
}

fn word(s: &str) -> Result<Option<u32>> {
    if s == "-" {
        return Ok(None);
    }
    ensure(
        s.len() == 8 && s.bytes().all(|c| c.is_ascii_hexdigit()),
        "8 hexadecimal digits or - required",
    )?;
    u32::from_str_radix(s, 16)
        .map(Some)
        .map_err(|_| Error::Invalid("Invalid DWORD".into()))
}

fn length(s: &str) -> Result<Option<u64>> {
    if s == "-" {
        return Ok(None);
    }
    ensure(
        s.bytes().all(|c| c.is_ascii_digit()),
        "Give the number of bytes or -",
    )?;
    s.parse::<u64>()
        .ok()
        .filter(|v| *v <= i64::MAX as u64)
        .map(Some)
        .ok_or_else(|| Error::Invalid("Size out of range".into()))
}

fn observe(input: &str) -> Result<Observation> {
    let mut fields = input.split(':');
    let mut field = || {
        fields
            .next()
            .ok_or_else(|| Error::Invalid("Four fields required".into()))
    };
    let attributes = word(field()?)?;
    let tag = word(field()?)?;
    let logical_bytes = length(field()?)?;
    let local_bytes = length(field()?)?;
    ensure(fields.next().is_none(), "Extra field")?;
    let mut issues = Vec::new();
    let mut kind = "unknown";
    let mut recall = "unknown";
    let mut availability = "unknown";
    if let Some(a) = attributes {
        ensure(
            a != 0 && a != u32::MAX && a & 0x10 == 0,
            "Expected file attributes from a folder listing",
        )?;
        ensure(a & 0x80 == 0 || a == 0x80, "NORMAL must appear alone")?;
        ensure(a & (PIN | UNPIN) != (PIN | UNPIN), "Conflicting pin flags")?;
        // Conservative subset. Unknown bits must not produce 'ordinary'.
        if a & !(0x27 | 0x80 | 0xff00 | 0x20000 | OPEN | PIN | UNPIN | DATA) != 0 {
            issues.push("unsupported_attributes");
        } else {
            kind = match (a & REPARSE != 0, tag) {
                (true, Some(t)) if t & !FAMILY == CLOUD => "placeholder",
                (true, Some(0) | None) => {
                    issues.push("missing_tag");
                    "unknown"
                }
                (true, _) => {
                    issues.push("other_reparse_point");
                    "unknown"
                }
                (false, Some(t)) if t != 0 => {
                    issues.push("unexpected_tag");
                    "unknown"
                }
                (false, _) if a & (OFFLINE | OPEN | DATA | PIN | UNPIN) != 0 => {
                    issues.push("no_cloud_tag");
                    "unknown"
                }
                (false, _) => "ordinary",
            };
        }
        recall = match (a & OPEN != 0, a & DATA != 0) {
            (true, true) => "open_and_data",
            (true, false) => "open",
            (false, true) => "data",
            _ if a & OFFLINE != 0 => "offline",
            _ if kind == "unknown" => "unknown",
            _ => "no_flag",
        };
        if a & OPEN != 0 {
            availability = "unavailable";
        } else if a & DATA != 0 {
            availability = "not_fully_local";
        }
    } else {
        issues.push("missing_attributes");
    }
    let missing_bytes = match (logical_bytes, local_bytes) {
        (Some(n), Some(k)) => {
            let gap = n
                .checked_sub(k)
                .ok_or_else(|| Error::Invalid("More local bytes than logical".into()))?;
            if (availability == "unavailable" && k > 0)
                || (availability == "not_fully_local" && gap == 0)
                || (kind == "ordinary" && gap > 0)
                || (recall == "offline" && gap == 0)
            {
                availability = "unknown";
                issues.push("conflicting_counts");
            } else {
                availability = match (n, k) {
                    (0, _) if availability == "unavailable" => "unavailable",
                    (0, _) => "empty_declared",
                    (_, 0) => "unavailable",
                    _ if gap > 0 => "partial",
                    _ => "full_declared",
                };
            }
            if gap > 0 {
                issues.push("missing_bytes");
            }
            Some(gap)
        }
        _ => {
            issues.push("missing_count");
            None
        }
    };
    if availability == "unavailable" {
        issues.push("unavailable");
    }
    Ok(Observation {
        input: input.into(),
        metadata_sha256: hash(input.as_bytes()),
        attributes,
        tag,
        kind,
        recall,
        availability,
        logical_bytes,
        local_bytes,
        missing_bytes,
        issues,
    })
}

pub(crate) fn inspect(input: &str) -> Result<Report> {
    ensure(input.len() <= 128, "Observation pair too long")?;
    let observations = input.split(',').map(observe).collect::<Result<Vec<_>>>()?;
    let changed_fields = match observations.as_slice() {
        [a, b] => {
            let mut changes = Vec::new();
            for (field, different) in [
                ("attributes", a.attributes != b.attributes),
                ("tag", a.tag != b.tag),
                ("kind", a.kind != b.kind),
                ("recall", a.recall != b.recall),
                ("logical_bytes", a.logical_bytes != b.logical_bytes),
                ("local_bytes", a.local_bytes != b.local_bytes),
                ("availability", a.availability != b.availability),
            ] {
                if different {
                    changes.push(field);
                }
            }
            Some(changes)
        }
        [_] => None,
        _ => return Err(Error::Invalid("Give one or two observations".into())),
    };
    let state = if observations.iter().any(|o| !o.issues.is_empty()) {
        "incomplete"
    } else {
        "ok"
    };
    Ok(Report {
        schema: "difiro.cloud-directory/1",
        version: VERSION,
        state,
        observations,
        changed_fields,
        transfer: "not_established",
        comparison: None,
    })
}

pub(crate) fn compare(input: &str, eml: &str, file: &str) -> Result<Report> {
    let mut result = inspect(input)?;
    let [observation] = result.observations.as_slice() else {
        return Err(Error::Invalid("Comparison requires one observation".into()));
    };
    let comparison = crate::mail::comparison::compare(
        Path::new(eml),
        (file != "-").then(|| Path::new(file)),
        observation.logical_bytes,
    )?;
    if comparison.incomplete() || observation.kind != "placeholder" {
        result.state = "incomplete";
    }
    result.schema = "difiro.cloud-mail/1";
    result.comparison = Some(comparison);
    Ok(result)
}

impl Report {
    pub fn summary(&self) -> String {
        let mut lines = vec![
            "Metadata from a folder listing. The described file is not opened and its content is not hashed."
                .to_string(),
        ];
        for (i, o) in self.observations.iter().enumerate() {
            let kind = match o.kind {
                "placeholder" => "placeholder",
                "ordinary" => "regular file",
                _ => "type not determined",
            };
            let risk = match o.recall {
                "open" => "possible download on open",
                "data" => "possible download on read",
                "open_and_data" => "possible download on open and read",
                "offline" => "offline flag, possible download",
                "no_flag" => "no download flag",
                _ => "download risk not determined",
            };
            let availability = match o.availability {
                "partial" => "part of the data local",
                "unavailable" => "not available locally",
                "not_fully_local" => "incomplete availability",
                "empty_declared" => "empty file declared",
                "full_declared" => "all bytes declared",
                _ => "availability not determined",
            };
            let count = |v: Option<u64>| v.map_or_else(|| "?".to_string(), |n| n.to_string());
            lines.push(format!("{}. {} · {kind} · {risk}\n{availability} · locally {} B of {} B · missing {} B\nMetadata SHA-256 · {}",i+1,o.input,count(o.local_bytes),count(o.logical_bytes),count(o.missing_bytes),o.metadata_sha256));
            if !o.issues.is_empty() {
                lines.push(format!("Limitations · {}", o.issues.join(", ")));
            }
        }
        if let Some(changes) = &self.changed_fields {
            lines.push(if changes.is_empty() {
                "The observation fields are the same.".into()
            } else {
                format!("Different fields · {}", changes.join(", "))
            });
            lines.push(
                "The order was given by the operator. File identity and time remain unconfirmed."
                    .into(),
            );
        }
        lines.push(
            "Metadata does not confirm that the file was sent or the transfer direction.".into(),
        );
        if let Some(c) = &self.comparison {
            lines.push(c.summary());
        }
        lines.join("\n")
    }

    pub(crate) fn report(&self, path: &Path, anchor: Option<&str>) -> Result<(String, String)> {
        crate::report::derived(
            self,
            "Sync traces",
            self.state,
            &self.summary(),
            path,
            anchor,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::cloud_state;

    #[test]
    fn tags_without_paths() {
        for n in 0..16 {
            let text = format!("00000420:9000{n:X}01A:8:8");
            let r = observe(&text).unwrap();
            assert_eq!(r.kind, "placeholder");
            assert_eq!(r.metadata_sha256, hash(text.as_bytes()));
        }
        assert_eq!(observe("00000080:00000000:0:0").unwrap().kind, "ordinary");
        for input in [
            "00000420:A000000C:1:1",
            "00000420:9001001A:1:1",
            "00000420:-:1:1",
            "00000020:9000001A:1:1",
            "00080020:-:1:1",
            "80000020:00000000:1:1",
            "-:-:-:-",
        ] {
            let r = inspect(input).unwrap();
            assert_eq!(r.observations[0].kind, "unknown");
            assert_eq!(r.state, "incomplete");
        }
        for bad in [
            r"C:\file",
            r"\\server\share",
            "FFFFFFFF:-:-:-",
            "00000010:-:-:-",
            "000000A0:-:-:-",
            "00180020:-:-:-",
            "00000420:+0000000:1:1",
            "00000420:9000001A:1:1:x",
        ] {
            assert!(inspect(bad).is_err());
        }
    }

    #[test]
    fn no_digest_for_unobserved_content() {
        for (input, recall, availability) in [
            ("00040420:9000001A:4:-", "open", "unavailable"),
            ("00400420:9000001A:4:-", "data", "not_fully_local"),
            ("00001420:9000001A:4:-", "offline", "unknown"),
            ("00080420:9000001A:4:-", "no_flag", "unknown"),
            ("-:-:-:-", "unknown", "unknown"),
        ] {
            let r = inspect(input).unwrap();
            let a = &r.observations[0];
            assert_eq!((a.recall, a.availability), (recall, availability));
            assert_eq!(r.state, "incomplete");
            assert_eq!(a.missing_bytes, None);
            assert!(!serde_json::to_string(&r).unwrap().contains(&hash(&[])));
        }
    }

    #[test]
    fn checked_counts() {
        let a = observe("00400420:9000001A:9223372036854775807:7").unwrap();
        assert_eq!(a.missing_bytes, Some(9223372036854775800));
        assert_eq!(a.availability, "partial");
        assert!(observe("00000420:9000001A:7:8").is_err());
        assert!(observe("00000420:9000001A:9223372036854775808:0").is_err());
        for text in [
            "00400420:9000001A:2:2",
            "00040420:9000001A:4:2",
            "00000020:-:4:2",
        ] {
            let a = observe(text).unwrap();
            assert!(a.issues.contains(&"conflicting_counts"));
            assert_eq!(a.availability, "unknown");
        }
    }

    #[test]
    fn pair_order_is_not_transmission() {
        let a = "00400420:9000001A:8:1";
        let b = "00000420:9000001A:8:8";
        for pair in [format!("{a},{b}"), format!("{b},{a}")] {
            let r = inspect(&pair).unwrap();
            assert_eq!(
                r.changed_fields.unwrap(),
                ["attributes", "recall", "local_bytes", "availability"]
            );
            assert_eq!(r.transfer, "not_established");
        }
        assert_eq!(
            inspect(&format!("{a},{a}")).unwrap().changed_fields,
            Some(vec![])
        );
        assert!(inspect(&format!("{a},{a},{b}")).is_err());
        assert!(inspect(&format!("{a},")).is_err());
        assert_eq!(
            cloud_state(&[
                "cloud-state".into(),
                a.into(),
                "--check".into(),
                "x.html".into(),
                "bad".into()
            ])
            .code,
            64
        );
    }

    #[test]
    fn report_binds_both_metadata_records_and_their_order() {
        let root = crate::evtx::sample::dir("cloud-pair");
        let page = root.0.join("pair.html");
        let a = "00400420:9000001A:8:1";
        let b = "00000420:9000001A:8:8";
        let mut args = vec![
            "cloud-state".into(),
            format!("{a},{b}"),
            "--html".into(),
            page.display().to_string(),
        ];
        let r = cloud_state(&args);
        assert_eq!(r.code, 6);
        assert_eq!(
            r.report_manifest_sha256.unwrap(),
            hash(&serde_json::to_vec(&r.result.unwrap()).unwrap())
        );
        assert_eq!(cloud_state(&args).code, 4);
        args[2] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(cloud_state(&args).code, 6);
        args[1] = format!("{b},{a}");
        assert_eq!(cloud_state(&args).status, "report_error");
        args[1] = format!("{a},{b}");
        let mut bytes = std::fs::read(&page).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&page, bytes).unwrap();
        assert_eq!(cloud_state(&args).status, "report_error");
    }
}
