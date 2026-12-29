//! MAIL-07, MAIL-09–10. Compare an explicit EML copy to a separate observation.
//! A matching file cannot authenticate the application or its profile.
use super::{Inspection, MAX_FILE, Report, parse};
use crate::{Error, Outcome, Result, VERSION, digest, ensure, hash, storage};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
enum Application {
    #[serde(rename = "Microsoft.OutlookForWindows")]
    NewOutlook,
    #[serde(rename = "microsoft.windowscommunicationsapps")]
    WindowsMail,
    #[serde(rename = "eM Client")]
    EmClient,
    Mailbird,
    #[serde(rename = "The Bat!")]
    TheBat,
    Spark,
}

impl Application {
    fn scoped_name(&self) -> Option<&'static str> {
        match self {
            Self::EmClient => Some("eM Client"),
            Self::Mailbird => Some("Mailbird"),
            Self::TheBat => Some("The Bat!"),
            Self::Spark => Some("Spark"),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    bytes: u64,
    message_id_sha256: String,
}

// Earlier schemas must reject this field even when explicitly null.
fn required_reference<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Reference>, D::Error> {
    Reference::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    #[serde(
        default,
        deserialize_with = "required_reference",
        skip_serializing_if = "Option::is_none"
    )]
    reference: Option<Reference>,
    schema: String,
    package_name: Application,
    package_version: String,
    profile_sha256: String,
    host_sha256: String,
    file_path_sha256: String,
    eml_sha256: String,
    // Decoded SHA-256 values in MIME traversal order. Preserve duplicates.
    attachments: Vec<String>,
}

fn observation(data: &[u8]) -> Result<Observation> {
    let v: Observation = serde_json::from_slice(data)
        .map_err(|_| Error::Invalid("Invalid EML export observation".into()))?;
    let empty = hash(b"");
    let components = v.package_version.split('.').count();
    let valid_variant = match (&v.package_name, &v.reference) {
        (Application::TheBat | Application::Spark, Some(r)) => {
            v.schema == "difiro.eml-reference/1"
                && (2..=4).contains(&components)
                && r.bytes > 0
                && digest(&r.message_id_sha256)
                && r.message_id_sha256 != empty
        }
        (Application::EmClient | Application::Mailbird, None) => {
            v.schema == "difiro.eml-export/2" && (2..=4).contains(&components)
        }
        (Application::NewOutlook | Application::WindowsMail, None) => {
            v.schema == "difiro.eml-export/1" && components == 4
        }
        _ => false,
    };
    ensure(
        valid_variant
            && v.package_version
                .split('.')
                .all(|c| c.parse::<u16>().is_ok_and(|n| n.to_string() == c))
            && [
                &v.host_sha256,
                &v.profile_sha256,
                &v.file_path_sha256,
                &v.eml_sha256,
            ]
            .iter()
            .all(|s| digest(s) && **s != empty)
            && v.attachments.len() <= 1025
            && v.attachments.iter().all(|s| digest(s)),
        "Invalid EML export observation fields",
    )?;
    Ok(v)
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    schema: &'static str,
    version: &'static str,
    pub(super) state: &'static str,
    manifest_sha256: String,
    plan_sha256: String,
    observation_source: String,
    observation_sha256: String,
    observation: Observation,
    host_matches: bool,
    path_matches: bool,
    eml_matches: bool,
    body: &'static str,
    attachments: &'static str,
    // Only populated for a full match within this limited comparison.
    matched_mime_ids: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scoped_message_sha256: Option<String>,
    result: &'static str,
    message: Report,
}

impl Comparison {
    pub(super) fn is_reference(&self) -> bool {
        self.observation.reference.is_some()
    }

    pub(super) fn summary(&self) -> String {
        let (client, label) = match self.observation.package_name {
            Application::NewOutlook => ("New Outlook", "package version"),
            Application::WindowsMail => ("Windows Mail", "package version"),
            Application::EmClient => ("eM Client", "version"),
            Application::Mailbird => ("Mailbird", "version"),
            Application::TheBat => ("The Bat!", "version"),
            Application::Spark => ("Spark", "version"),
        };
        let reference = self.observation.reference.as_ref().map_or_else(String::new, |r| format!(
            "EML comparison copy · {} B of declared {} B · expected Message-ID SHA-256 {}\nClient storage format not examined.\n",
            self.message.bytes, r.bytes, r.message_id_sha256
        ));
        let scope = if self.observation.package_name.scoped_name().is_some() {
            format!(
                "SHA-256 of message in profile · {}\n",
                self.scoped_message_sha256.as_deref().unwrap_or("no link")
            )
        } else {
            String::new()
        };
        format!(
            "{client} · declared {label} {}\nProfile SHA-256 · {}\n{reference}{scope}Observation SHA-256 · {}\nPackage manifest SHA-256 · {}\nMatch with the declaration · computer {} · path {} · EML {}\nLocal content · {} · attachments · {} · matching MIME parts {:?}\n{} · origin from the client and mailbox completeness not confirmed.\n{}",
            self.observation.package_version,
            self.observation.profile_sha256,
            self.observation_sha256,
            self.manifest_sha256,
            self.host_matches,
            self.path_matches,
            self.eml_matches,
            self.body,
            self.attachments,
            self.matched_mime_ids,
            self.result,
            self.message.summary()
        )
    }
}

pub(super) fn compare_attachments(r: &Report, expected: &[String]) -> (&'static str, Vec<usize>) {
    let parts = r.attachment.iter().map(|a| (0, a)).chain(
        r.parts
            .iter()
            .filter_map(|p| p.attachment.as_ref().map(|a| (p.id, a))),
    );
    let mut ids = Vec::new();
    let mut sums = Vec::new();
    for (id, part) in parts {
        let Some(sum) = part.decoded_sum() else {
            return ("unresolved", vec![]);
        };
        ids.push(id);
        sums.push(sum);
    }
    if r.state != "ok" {
        ("unresolved", vec![])
    } else if sums.is_empty() && !expected.is_empty() {
        ("expected_not_found", vec![])
    } else if sums != expected {
        ("conflict", vec![])
    } else if ids.is_empty() {
        ("none_declared_or_identified", vec![])
    } else {
        ("decoded_sequence_match", ids)
    }
}

// Group only this exact export in its declared context. The same Message-ID
// can occur in multiple profiles or in messages with different bytes.
fn message_id(message: &Report) -> Option<&str> {
    let mut fields = message.fields.iter().filter(|f| f.name == "Message-ID");
    let [id] = fields.next()?.identifiers.as_slice() else {
        return None;
    };
    if fields.next().is_some() {
        return None;
    }
    Some(&id.sha256)
}

fn scoped_key(client: &str, obs: &Observation, message: &Report) -> Option<String> {
    let id = message_id(message)?;
    let input = format!(
        "difiro.mail-scope/1|{client}|{}|{}|{}|{}",
        obs.host_sha256, obs.profile_sha256, id, message.sha256
    );
    Some(hash(input.as_bytes()))
}

pub(super) fn compare(
    dir: &Path,
    package: Outcome,
    record: &Path,
    sum: &str,
) -> Result<Inspection> {
    ensure(
        package.plan.bytes_only(),
        "A file-bytes-v1 package for EML is required",
    )?;
    let input = storage::input(record, 96 * 1024)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "EML export observation SHA-256 does not match",
    )?;
    let obs = observation(&data)?;
    let copy = storage::input(&dir.join("source.bin"), MAX_FILE)?;
    let source = copy.canonical_path()?.display().to_string();
    let data = copy.read()?;
    let m = package.manifest;
    ensure(
        data.len() == m.bytes && hash(&data) == m.readback_sha256,
        "EML copy changed after the package check",
    )?;
    let message = parse(source, &data);
    let path = m
        .source_path
        .strip_prefix(r"\\?\")
        .unwrap_or(&m.source_path);
    let path_matches = hash(path.as_bytes()) == obs.file_path_sha256;
    let host_matches = hash(package.plan.host.as_bytes()) == obs.host_sha256;
    let eml_matches = message.sha256 == obs.eml_sha256;
    let body = match message.body_start {
        None => "unresolved",
        Some(n) if n == message.bytes => "no_local_body_bytes",
        Some(_) => "local_bytes_only",
    };
    let (attachments, mut matched_mime_ids) = compare_attachments(&message, &obs.attachments);
    let client = obs.package_name.scoped_name();
    let mut scoped_message_sha256 = None;
    let result = if !host_matches || !path_matches {
        "source_conflict"
    } else if let Some(r) = &obs.reference
        && message.bytes as u64 != r.bytes
    {
        if (message.bytes as u64) < r.bytes && !eml_matches {
            "shorter_than_reference"
        } else {
            "size_conflict"
        }
    } else if !eml_matches {
        "source_conflict"
    } else if message.state != "ok" || body != "local_bytes_only" {
        "message_unresolved"
    } else if matches!(
        attachments,
        "conflict" | "expected_not_found" | "unresolved"
    ) {
        "attachment_discrepancy"
    } else if obs.reference.is_some() && message_id(&message).is_none() {
        "message_id_unresolved"
    } else if let Some(r) = &obs.reference
        && message_id(&message) != Some(&r.message_id_sha256)
    {
        "reference_id_conflict"
    } else if let Some(client) = client {
        scoped_message_sha256 = scoped_key(client, &obs, &message);
        if obs.reference.is_some() && scoped_message_sha256.is_some() {
            "declared_reference_match"
        } else if scoped_message_sha256.is_some() {
            "declared_export_match"
        } else {
            "message_id_unresolved"
        }
    } else {
        "declared_export_match"
    };
    if !matches!(result, "declared_export_match" | "declared_reference_match") {
        matched_mime_ids.clear();
    }
    Ok(Inspection::Export(Box::new(Comparison {
        schema: if obs.reference.is_some() {
            "difiro.mail-reference-comparison/1"
        } else if client.is_some() {
            "difiro.mail-export-comparison/2"
        } else {
            "difiro.mail-export-comparison/1"
        },
        scoped_message_sha256,
        version: VERSION,
        state: "incomplete",
        manifest_sha256: package.manifest_sha256,
        plan_sha256: m.plan_sha256,
        observation_source,
        observation_sha256: sum.into(),
        observation: obs,
        host_matches,
        path_matches,
        eml_matches,
        body,
        attachments,
        matched_mime_ids,
        result,
        message,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::json;
    use std::fs;

    const HEAD: &str = "From: lab@example.invalid\r\nTo: HIDDEN@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\n";
    const PART: &str = "--Z\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nAQI=\r\n";
    fn sample() -> String {
        format!("{HEAD}Content-Type: multipart/mixed; boundary=Z\r\n\r\n{PART}{PART}--Z--\r\n")
    }
    fn obs() -> serde_json::Value {
        json!({"schema":"difiro.eml-export/1","host_sha256":hash(b"lab"),
            "file_path_sha256":hash(b"path"),"profile_sha256":hash(b"profile-a"),
            "package_name":"Microsoft.OutlookForWindows","package_version":"1.0.0.1",
            "eml_sha256":hash(sample().as_bytes()),"attachments":[hash(&[1,2]),hash(&[1,2])]})
    }
    #[test]
    fn strict_export_observation() {
        let v = obs();
        let data = v.to_string();
        observation(data.as_bytes()).unwrap();
        for (field, bad) in [
            ("schema", "difiro.eml-export/2"),
            ("package_name", "Microsoft.OutlookForWindows.extra"),
            ("extra", "HIDDEN"),
            ("profile_sha256", &hash(b"")),
            ("host_sha256", "HIDDEN"),
            ("package_version", "0.1.0.65536"),
            ("package_version", "1.0.0"),
            ("package_version", "1.+1.0.0"),
            ("package_version", "1.02.0.4"),
            ("eml_sha256", &hash(b"a").to_uppercase()),
        ] {
            let mut item = v.clone();
            item[field] = bad.into();
            let e = observation(item.to_string().as_bytes()).unwrap_err();
            assert!(!e.to_string().contains("HIDDEN"));
        }
        let duplicate = data.replacen(
            '{',
            r#"{"package_name":"microsoft.windowscommunicationsapps","#,
            1,
        );
        assert!(observation(duplicate.as_bytes()).is_err());
    }
    #[test]
    fn attachments_keep_order_and_count() {
        let raw = sample().replacen("AQI=", "AQM=", 1);
        let r = parse(String::new(), raw.as_bytes());
        let mut sums = [hash(&[1, 3]), hash(&[1, 2])];
        assert_eq!(compare_attachments(&r, &sums).1, [1, 2]);
        sums.reverse();
        assert_eq!(compare_attachments(&r, &sums).0, "conflict");
        assert_eq!(compare_attachments(&r, &sums[..1]).0, "conflict");
        let bad = parse(String::new(), raw.replace("AQI=", "ZZ==").as_bytes());
        assert_eq!(compare_attachments(&bad, &sums).0, "unresolved");
        let no_parts = parse(String::new(), format!("{HEAD}\r\n").as_bytes());
        assert_eq!(
            compare_attachments(&no_parts, &sums).0,
            "expected_not_found"
        );
    }
    #[test]
    fn scoped_observations_require_their_own_schema() {
        let read = |v: &serde_json::Value| observation(v.to_string().as_bytes());
        for client in ["eM Client", "Mailbird"] {
            let mut v = obs();
            v["package_name"] = client.into();
            assert!(read(&v).is_err());
            v["schema"] = "difiro.eml-export/2".into();
            for version in ["1.0", "1.2.3", "1.2.3.4"] {
                v["package_version"] = version.into();
                assert!(read(&v).is_ok());
            }
            for bad in ["1", "1.2.3.4.5", "2.00", "1..2", "1.2-beta"] {
                v["package_version"] = bad.into();
                assert!(read(&v).is_err());
            }
        }
    }

    #[test]
    fn scoped_identifiers_exclude_references_and_duplicates() {
        let o = observation(obs().to_string().as_bytes()).unwrap();
        let key = |id: &str| {
            scoped_key(
                "Mailbird",
                &o,
                &parse(String::new(), format!("{HEAD}{id}\r\n\r\nbody").as_bytes()),
            )
        };
        assert!(key("References: <a@x>").is_none());
        assert!(key("Message-ID: <a@x>\r\nMessage-ID: <a@x>").is_none());
        assert!(key("Message-ID: broken").is_none());
        assert_ne!(key("Message-ID: <a@x>"), key("Message-ID: <b@x>"));
    }

    fn reference(client: &str, data: &[u8]) -> serde_json::Value {
        let mut v = obs();
        v["schema"] = "difiro.eml-reference/1".into();
        v["package_name"] = client.into();
        v["eml_sha256"] = hash(data).into();
        v["reference"] = json!({"bytes":data.len(),"message_id_sha256":hash(b"HIDDEN@x")});
        v
    }

    #[test]
    fn references_do_not_extend_legacy_observations() {
        let read = |v: &serde_json::Value| observation(v.to_string().as_bytes());
        let mut old = obs();
        old["reference"] = serde_json::Value::Null;
        assert!(read(&old).is_err());
        for client in ["The Bat!", "Spark"] {
            let v = reference(client, b"example");
            assert!(read(&v).is_ok());
            for bad in [
                json!(null),
                json!({"bytes":0,"message_id_sha256":hash(b"id")}),
                json!({"bytes":1,"message_id_sha256":hash(b"")}),
                json!({"bytes":1,"message_id_sha256":hash(b"id"),"extra":"HIDDEN"}),
            ] {
                let mut changed = v.clone();
                changed["reference"] = bad;
                assert!(read(&changed).is_err());
            }
            let mut changed = v.clone();
            changed["schema"] = "difiro.eml-export/2".into();
            assert!(read(&changed).is_err());
            changed.as_object_mut().unwrap().remove("reference");
            assert!(read(&changed).is_err());
        }
    }

    #[test]
    fn references_require_id_size_content_and_attachments() {
        let root = dir("mail10-reference");
        let src = root.0.join("mail.eml");
        let plan = root.0.join("plan.json");
        let pack = root.0.join("pack");
        let record = root.0.join("record.json");
        let data = format!("Message-ID: <HIDDEN@x>\r\n{}", sample());
        fs::write(&src, &data).unwrap();
        fs::write(
            &plan,
            json!({"case_id":"lab","session":"mail","operator":"lab",
            "authority":"synthetic","host":"lab","source_id":"reference","source_name":"mail.eml",
            "profile":"file-bytes-v1","size":data.len()})
            .to_string(),
        )
        .unwrap();
        let capture = crate::capture(&src, &plan, &pack).unwrap();
        let path = fs::canonicalize(&src).unwrap().display().to_string();
        let compare = |v: &serde_json::Value| {
            let raw = v.to_string();
            fs::write(&record, &raw).unwrap();
            let reply = mail_headers(&[
                "mail-headers".into(),
                pack.display().to_string(),
                "--profile".into(),
                capture.manifest_sha256.clone(),
                record.display().to_string(),
                hash(raw.as_bytes()),
            ]);
            assert_eq!(reply.code, 6, "{:?}", reply.error);
            let result = reply.result.unwrap();
            assert!(!result.summary().contains("HIDDEN"));
            serde_json::to_value(result).unwrap()
        };
        let mut keys = std::collections::BTreeSet::new();
        for client in ["The Bat!", "Spark"] {
            let mut v = reference(client, data.as_bytes());
            v["file_path_sha256"] = hash(path.trim_start_matches(r"\\?\").as_bytes()).into();
            let ok = compare(&v);
            assert_eq!(ok["result"], "declared_reference_match");
            assert_eq!(ok["matched_mime_ids"], json!([1, 2]));
            assert!(keys.insert(ok["scoped_message_sha256"].as_str().unwrap().to_owned()));
            for (field, bad, reason) in [
                ("/reference/bytes", json!(data.len() - 1), "size_conflict"),
                ("/reference/bytes", json!(data.len() + 1), "size_conflict"),
                (
                    "/reference/message_id_sha256",
                    json!(hash(b"other")),
                    "reference_id_conflict",
                ),
                ("/eml_sha256", json!(hash(b"other")), "source_conflict"),
                (
                    "/attachments/1",
                    json!(hash(b"other")),
                    "attachment_discrepancy",
                ),
            ] {
                let mut changed = v.clone();
                *changed.pointer_mut(field).unwrap() = bad;
                let result = compare(&changed);
                assert_eq!(result["result"], reason);
                assert_eq!(result["matched_mime_ids"], json!([]));
                assert!(result.get("scoped_message_sha256").is_none());
            }
            // Even a syntactically complete prefix cannot establish a match.
            v["reference"]["bytes"] = (data.len() + 2).into();
            v["eml_sha256"] = hash(format!("{data}\r\n").as_bytes()).into();
            let short = compare(&v);
            assert_eq!(short["result"], "shorter_than_reference");
            assert_eq!(short["matched_mime_ids"], json!([]));
        }
    }

    #[test]
    fn incomplete_exports_never_link_an_expected_attachment() {
        let root = dir("mail07-incomplete");
        let src = root.0.join("mail.EML");
        let plan = root.0.join("plan.json");
        let record = root.0.join("record.json");
        let damaged = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=Z\r\n\r\n{}--Z--\r\n",
            PART.replace("AQI=", "ZZ==")
        );
        for (case, data, body, attachments) in [
            (
                "empty",
                format!("{HEAD}\r\n"),
                "no_local_body_bytes",
                "expected_not_found",
            ),
            ("damaged", damaged, "local_bytes_only", "unresolved"),
        ] {
            let pack = root.0.join(case);
            fs::write(&src, &data).unwrap();
            fs::write(
                &plan,
                json!({"case_id":"MAIL-07","session":"test","operator":"labtest",
                "authority":"synthetic","host":"lab","source_id":"mail","source_name":"mail.EML",
                "profile":"file-bytes-v1","size":data.len()})
                .to_string(),
            )
            .unwrap();
            let capture = crate::capture(&src, &plan, &pack).unwrap();
            let path = fs::canonicalize(&src).unwrap().display().to_string();
            let mut v = obs();
            v["file_path_sha256"] = hash(path.trim_start_matches(r"\\?\").as_bytes()).into();
            v["eml_sha256"] = hash(data.as_bytes()).into();
            v["attachments"] = json!([hash(&[0, 1, 2, 255])]);
            for (client, version) in [
                ("Microsoft.OutlookForWindows", "1.0.0.1"),
                ("microsoft.windowscommunicationsapps", "2.0.0.2"),
            ] {
                v["package_name"] = client.into();
                v["package_version"] = version.into();
                let raw = v.to_string();
                fs::write(&record, &raw).unwrap();
                let reply = mail_headers(&[
                    "mail-headers".into(),
                    pack.display().to_string(),
                    "--profile".into(),
                    capture.manifest_sha256.clone(),
                    record.display().to_string(),
                    hash(raw.as_bytes()),
                ]);
                assert_eq!(reply.code, 6, "{case} {client} {:?}", reply.error);
                let result = serde_json::to_value(reply.result.unwrap()).unwrap();
                assert_eq!(result["result"], "message_unresolved");
                assert_eq!(result["body"], body);
                assert_eq!(result["attachments"], attachments);
                assert_eq!(result["matched_mime_ids"], json!([]));
            }
        }
    }

    #[test]
    fn both_export_clients_require_independent_anchors() {
        exercise_exports(false);
    }

    #[test]
    fn same_id_and_bytes_are_separate_across_clients_and_profiles() {
        exercise_exports(true);
    }

    fn exercise_exports(scoped: bool) {
        let root = dir(if scoped {
            "mail09-export"
        } else {
            "mail07-export"
        });
        let src = root.0.join("mail.EML");
        let plan = root.0.join("plan.json");
        let pack = root.0.join("pack");
        let record = root.0.join("record.json");
        let page = root.0.join("result.html");
        let mut data = sample();
        if scoped {
            data.insert_str(0, "Message-ID: <HIDDEN@x>\r\n");
        }
        fs::write(&src, &data).unwrap();
        fs::write(
            &plan,
            json!({"case_id":"lab","session":"mail","operator":"lab",
            "authority":"synthetic","host":"lab","source_id":"export","source_name":"mail.EML",
            "profile":"file-bytes-v1","size":data.len()})
            .to_string(),
        )
        .unwrap();
        let capture = crate::capture(&src, &plan, &pack).unwrap();
        let path = fs::canonicalize(&src).unwrap().display().to_string();
        fs::remove_file(src).unwrap();
        let mut v = obs();
        v["file_path_sha256"] = hash(path.trim_start_matches(r"\\?\").as_bytes()).into();
        let mut a = vec![
            "mail-headers".to_owned(),
            pack.display().to_string(),
            "--profile".into(),
            capture.manifest_sha256,
            record.display().to_string(),
            String::new(),
        ];
        let mut keys = std::collections::BTreeSet::new();
        let clients = if scoped {
            v["schema"] = "difiro.eml-export/2".into();
            v["eml_sha256"] = hash(data.as_bytes()).into();
            ["eM Client", "Mailbird"]
        } else {
            [
                "Microsoft.OutlookForWindows",
                "microsoft.windowscommunicationsapps",
            ]
        };
        for client in clients {
            v["package_name"] = client.into();
            let raw = v.to_string();
            fs::write(&record, &raw).unwrap();
            a[5] = hash(raw.as_bytes());
            let mut check = a.clone();
            check.extend(["--html".into(), page.display().to_string()]);
            let saved = mail_headers(&check);
            assert_eq!(saved.code, 6, "{:?}", saved.error);
            let result = saved.result.unwrap();
            assert!(!result.summary().contains("HIDDEN"));
            let value = serde_json::to_value(result).unwrap();
            assert_eq!(value["result"], "declared_export_match");
            assert_eq!(value["matched_mime_ids"], json!([1, 2]));
            assert_eq!(value["observation"]["package_name"], client);
            if scoped {
                let key = value["scoped_message_sha256"].as_str().unwrap();
                assert!(digest(key) && keys.insert(key.to_owned()));
                assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
            } else {
                assert!(value.get("scoped_message_sha256").is_none());
            }
            check[6] = "--check".into();
            check.push(saved.report_sha256.unwrap());
            assert_eq!(mail_headers(&check).code, 6);
            for field in [
                "host_sha256",
                "file_path_sha256",
                "eml_sha256",
                "profile_sha256",
            ] {
                let mut other = v.clone();
                other[field] = hash(b"other").into();
                let changed = other.to_string();
                fs::write(&record, &changed).unwrap();
                assert_eq!(mail_headers(&a).code, 4);
                check[5] = hash(changed.as_bytes());
                assert_eq!(mail_headers(&check).code, 4);
                let current = mail_headers(&check[..6]).result.unwrap();
                let j = serde_json::to_value(current).unwrap();
                if field == "profile_sha256" {
                    assert_eq!(j["observation"][field], other[field]);
                    if scoped {
                        assert!(
                            keys.insert(j["scoped_message_sha256"].as_str().unwrap().to_owned())
                        );
                    }
                } else {
                    assert!(j.get("scoped_message_sha256").is_none());
                    assert_eq!(j["result"], "source_conflict");
                    assert_eq!(j["matched_mime_ids"], json!([]));
                }
            }
            fs::remove_file(&page).unwrap();
        }
        fs::write(&record, v.to_string()).unwrap();
        fs::write(pack.join("source.bin"), b"other").unwrap();
        assert_eq!(mail_headers(&a).code, 4);
    }
}
