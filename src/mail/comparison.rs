//! TIME-07: explicit offline copies. Never interpret a MIME name as a path.
use super::{
    Issue, MAX_FILE, Result, Serialize, Write, ensure, mime::attachment::Attachment, parse, storage,
};
use std::path::Path;

#[derive(Debug, Serialize)]
pub(crate) struct Comparison {
    eml: Source,
    mail_issues: Vec<Issue>,
    copy: Option<Source>,
    cloud_link: &'static str,
    attachments: Vec<Candidate>,
    matches: usize,
}

#[derive(Debug, Serialize)]
struct Source {
    path: String,
    bytes: usize,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct Candidate {
    part: usize,
    attachment: Attachment,
    comparison: &'static str,
}

fn local_copy(path: &Path) -> Result<storage::Input> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Reject offline, reparse and recall flags even for an operator-supplied copy.
        let flags = storage::metadata(path)?.file_attributes();
        ensure(
            flags & (0x1000 | 0x400 | 0x40000 | 0x400000) == 0,
            "Provide a separate local copy without download flags",
        )?;
    }
    storage::input(path, MAX_FILE)
}

pub(crate) fn compare(eml: &Path, file: Option<&Path>, logical: Option<u64>) -> Result<Comparison> {
    ensure(
        eml.extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("eml")),
        "An EML copy is required",
    )?;
    let message = local_copy(eml)?;
    let source = message.canonical_path()?.display().to_string();
    let copy = if let Some(path) = file {
        let input = local_copy(path)?;
        ensure(
            message.identity()? != input.identity()?,
            "Two different files are required",
        )?;
        let path = input.canonical_path()?.display().to_string();
        let (bytes, sha256) = input.fingerprint()?;
        Some(Source {
            path,
            bytes,
            sha256,
        })
    } else {
        None
    };
    let cloud_link = match (logical, &copy) {
        (_, None) => "no_copy",
        (None, _) => "unknown_size",
        (Some(n), Some(f)) if n == f.bytes as u64 => "size_only",
        _ => "size_mismatch",
    };
    let mail = parse(source, &message.read()?);
    let mut attachments = Vec::new();
    let mut matches = 0;
    for (part, attachment) in std::iter::once((0, mail.attachment))
        .chain(mail.parts.into_iter().map(|p| (p.id, p.attachment)))
    {
        let Some(attachment) = attachment else {
            continue;
        };
        let comparison = match (attachment.decoded_size(), &copy) {
            (None, _) => "undecoded",
            (_, None) => "no_copy",
            (Some(n), Some(f)) if n == f.bytes && attachment.decoded_sum() == Some(&f.sha256) => {
                matches += 1;
                "same_content"
            }
            _ => "different_content",
        };
        attachments.push(Candidate {
            part,
            attachment,
            comparison,
        });
    }
    Ok(Comparison {
        eml: Source {
            path: mail.source,
            bytes: mail.bytes,
            sha256: mail.sha256,
        },
        mail_issues: mail.issues,
        copy,
        cloud_link,
        attachments,
        matches,
    })
}

impl Comparison {
    pub(crate) fn incomplete(&self) -> bool {
        !self.mail_issues.is_empty()
            || self.attachments.is_empty()
            || self.cloud_link != "size_only"
            || self.attachments.iter().any(|a| a.comparison == "undecoded")
    }

    pub(crate) fn summary(&self) -> String {
        let mut out = String::new();
        let eml = &self.eml;
        let _ = writeln!(
            out,
            "EML · {} · {} B · SHA-256 {}",
            eml.path, eml.bytes, eml.sha256
        );
        for issue in &self.mail_issues {
            let _ = writeln!(out, "EML note · {} B · {}", issue.offset, issue.reason);
        }
        if let Some(f) = &self.copy {
            let _ = writeln!(
                out,
                "Separate copy · {} · {} B · SHA-256 {}",
                f.path, f.bytes, f.sha256
            );
        }
        out.push_str(match self.cloud_link {
            "size_only" => "Copy size matches the declaration. Object identity not confirmed.",
            "size_mismatch" => "Copy size differs from the declared object size.",
            "no_copy" => "No copy to compare.",
            _ => "Unknown object size.",
        });
        let _ = writeln!(
            out,
            "\nAttachments · {} · matching after decoding · {}",
            self.attachments.len(),
            self.matches
        );
        for item in &self.attachments {
            item.attachment.describe(item.part, &mut out);
            out.push_str(match item.comparison {
                "same_content" => "Size and SHA-256 match the separate copy.\n",
                "different_content" => "Content differs from the copy.\n",
                _ => "No content comparison.\n",
            });
        }
        out.push_str("Matching content does not confirm that the file was sent.");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash, interface::cloud_state};
    use std::fs;
    const PREFIX: &str = "From: lab@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\n";
    const PART: &str = "Content-Disposition: attachment; filename=sample.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n";
    const OBS: &str = "00400420:9000001A:1024:256";

    #[test]
    fn separate_ranges_and_no_transfer() {
        let root = crate::evtx::sample::dir("time07-parts");
        let mail = root.0.join("sample.eml");
        let copy = root.0.join("sample.bin");
        let raw = format!(
            "{PREFIX}Content-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n{PART}AAEC/w==\r\n--X\r\n{PART}AA\r\nEC/w==\r\n--X--\r\n"
        );
        fs::write(&mail, &raw).unwrap();
        fs::write(&copy, [0, 1, 2, 255]).unwrap();
        let r = compare(&mail, Some(&copy), Some(1024)).unwrap();
        assert_eq!(r.eml.sha256, hash(raw.as_bytes()));
        assert_eq!(r.matches, 2);
        assert!(r.incomplete());
        assert_eq!(r.cloud_link, "size_mismatch");
        assert_ne!(r.attachments[0].part, r.attachments[1].part);
        let v = serde_json::to_value(&r).unwrap();
        let a = &v["attachments"];
        assert_ne!(
            a[0]["attachment"]["raw_sha256"],
            a[1]["attachment"]["raw_sha256"]
        );
        assert_ne!(
            a[0]["attachment"]["body_start"],
            a[1]["attachment"]["body_start"]
        );
        fs::write(&copy, [0, 1, 2, 254]).unwrap();
        let r = compare(&mail, Some(&copy), Some(4)).unwrap();
        assert_eq!(r.matches, 0);
        assert_eq!(r.cloud_link, "size_only");
        assert!(
            r.attachments
                .iter()
                .all(|c| c.comparison == "different_content")
        );
    }

    #[test]
    fn absent_is_not_empty_and_bad_encoding_has_no_match() {
        let root = crate::evtx::sample::dir("time07-absent");
        let mail = root.0.join("sample.eml");
        let copy = root.0.join("sample.bin");
        fs::write(&mail, format!("{PREFIX}{PART}AAEC/w==")).unwrap();
        let r = compare(&mail, None, None).unwrap();
        assert!(r.incomplete() && r.copy.is_none() && r.matches == 0);
        assert_eq!(r.attachments[0].part, 0);
        assert_eq!(r.attachments[0].comparison, "no_copy");
        assert!(compare(&mail, Some(&mail), None).is_err());
        assert!(compare(&mail, Some(&copy), None).is_err());
        fs::write(&copy, []).unwrap();
        fs::write(&mail, format!("{PREFIX}{PART}AAEC/w=!!")).unwrap();
        let r = compare(&mail, Some(&copy), Some(0)).unwrap();
        assert!(r.incomplete() && r.matches == 0 && !r.mail_issues.is_empty());
        assert_eq!(r.attachments[0].comparison, "undecoded");
        assert_eq!(r.copy.unwrap().sha256, hash(&[]));
        fs::write(&mail, format!("{PREFIX}\r\nsample.bin")).unwrap();
        let r = compare(&mail, Some(&copy), Some(0)).unwrap();
        assert!(r.incomplete() && r.attachments.is_empty());
    }

    #[test]
    fn report_binds_mail_copy_and_observation() {
        let root = crate::evtx::sample::dir("time07-replay");
        let mail = root.0.join("sample.eml");
        let copy = root.0.join("sample.bin");
        let html = root.0.join("sample.html");
        let raw = format!("{PREFIX}{PART}AAEC/w==");
        fs::write(&mail, &raw).unwrap();
        fs::write(&copy, [0, 1, 2, 255]).unwrap();
        let mut a = vec![
            "cloud-state".into(),
            OBS.into(),
            "--compare".into(),
            mail.display().to_string(),
            copy.display().to_string(),
            "--html".into(),
            html.display().to_string(),
        ];
        let r = cloud_state(&a);
        assert_eq!(r.code, 6);
        let v = serde_json::to_value(r.result.unwrap()).unwrap();
        assert_eq!(v["comparison"]["matches"], 1);
        assert_eq!(v["transfer"], "not_established");
        assert_eq!(v["observations"][0]["missing_bytes"], 768);
        assert_eq!(cloud_state(&a).code, 4);
        a[5] = "--check".into();
        a.push(r.report_sha256.unwrap());
        assert_eq!(cloud_state(&a).code, 6);
        a[1] = format!("{OBS},{OBS}");
        assert_eq!(cloud_state(&a).code, 4);
        a[1] = "00400420:9000001A:1024:255".into();
        assert_eq!(cloud_state(&a).code, 4);
        a[1] = OBS.into();
        fs::write(&mail, raw.replace("lab", "xyz")).unwrap();
        assert_eq!(cloud_state(&a).code, 4);
        fs::write(&mail, raw).unwrap();
        fs::write(&copy, [0, 1, 2, 254]).unwrap();
        assert_eq!(cloud_state(&a).code, 4);
        fs::write(&copy, [0, 1, 2, 255]).unwrap();
        let mut bytes = fs::read(&html).unwrap();
        bytes[0] = b'!';
        fs::write(html, bytes).unwrap();
        assert_eq!(cloud_state(&a).code, 4);
    }
}
