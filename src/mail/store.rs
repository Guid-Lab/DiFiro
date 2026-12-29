//! MAIL-08. Compare an ordered, external observation to an offline store.
//! Matching the observation cannot establish who wrote the copy.
use super::{Inspection, Report, container::mbox, ensure, export, hash, inspect, maildir, storage};
use crate::{Error, Result, digest};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: String,
    client: String,
    version: String,
    profile_sha256: String,
    variant: String,
    store_sha256: String,
    entries: Vec<Expected>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    eml_sha256: String,
    part_body_sha256: Vec<String>,
    attachment_sha256: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct Comparison {
    observation_source: String,
    observation_sha256: String,
    observation: Observation,
    result: &'static str,
}

impl Comparison {
    pub(super) fn summary(&self) -> String {
        let o = &self.observation;
        format!(
            "\nDeclaration · {} {} · {}\nProfile SHA-256 · {}\nObservation SHA-256 · {}\nComparison · {} · client origin and version unconfirmed.\n",
            o.client, o.version, o.variant, o.profile_sha256, self.observation_sha256, self.result
        )
    }
}

fn observation(data: &[u8]) -> Result<Observation> {
    let o: Observation = serde_json::from_slice(data)
        .map_err(|_| Error::Invalid("Invalid mail store observation".into()))?;
    let empty = hash(b"");
    ensure(
        o.schema == "difiro.mail-store-observation/1"
            && matches!(
                o.client.as_str(),
                "Thunderbird" | "Betterbird" | "SeaMonkey"
            )
            && (2..=4).contains(&o.version.split('.').count())
            && o.version
                .split('.')
                .all(|s| s.parse::<u16>().is_ok_and(|n| n.to_string() == s))
            && matches!(
                o.variant.as_str(),
                mbox::QUOTED | mbox::STORED | maildir::RAW | maildir::FRAMED
            )
            && digest(&o.store_sha256)
            && o.store_sha256 != empty
            && digest(&o.profile_sha256)
            && o.profile_sha256 != empty
            && (1..=256).contains(&o.entries.len())
            && o.entries.iter().all(|e| {
                digest(&e.eml_sha256)
                    && e.eml_sha256 != empty
                    && e.part_body_sha256.len() <= 1024
                    && e.attachment_sha256.len() <= 1025
                    && e.part_body_sha256
                        .iter()
                        .chain(&e.attachment_sha256)
                        .all(|s| digest(s))
            }),
        "Invalid fields in the mail store observation",
    )?;
    Ok(o)
}

fn compare_entries<'a>(
    obs: &Observation,
    variant: &str,
    store: &str,
    mut messages: impl Iterator<Item = &'a Report>,
) -> &'static str {
    if obs.variant != variant || obs.store_sha256 != store {
        return "store_conflict";
    }
    for expected in &obs.entries {
        let Some(m) = messages.next() else {
            return "entry_count_conflict";
        };
        if m.sha256 != expected.eml_sha256 {
            return "message_conflict";
        }
        if !m
            .parts
            .iter()
            .map(|p| &p.body_sha256)
            .eq(&expected.part_body_sha256)
        {
            return "part_conflict";
        }
        match export::compare_attachments(m, &expected.attachment_sha256).0 {
            "none_declared_or_identified" | "decoded_sequence_match" => (),
            "unresolved" => return "attachment_unresolved",
            _ => return "attachment_conflict",
        }
    }
    if messages.next().is_some() {
        "entry_count_conflict"
    } else {
        "declared_store_match"
    }
}

/// An observation bound to the store and to its own SHA-256, not yet compared.
pub(super) struct Declared {
    source: String,
    sum: String,
    observation: Observation,
}

impl Declared {
    pub(super) fn variant(&self) -> &str {
        &self.observation.variant
    }

    pub(super) fn compare<'a>(
        self,
        variant: &str,
        store: &str,
        messages: impl Iterator<Item = &'a Report>,
    ) -> Comparison {
        let result = compare_entries(&self.observation, variant, store, messages);
        Comparison {
            observation_source: self.source,
            observation_sha256: self.sum,
            observation: self.observation,
            result,
        }
    }
}

pub(super) fn declared(store: &str, anchor: &str, record: &Path, sum: &str) -> Result<Declared> {
    ensure(
        store == anchor,
        "SHA-256 of the MBOX or Maildir list does not match",
    )?;
    let input = storage::input(record, 2 * 1024 * 1024)?;
    let source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "SHA-256 of the store observation does not match",
    )?;
    Ok(Declared {
        source,
        sum: sum.into(),
        observation: observation(&data)?,
    })
}

pub(crate) fn compare(path: &Path, anchor: &str, record: &Path, sum: &str) -> Result<Inspection> {
    if path
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case("addon-rules.json"))
    {
        return super::addons::timeline::read(path, anchor, record, sum)
            .map(Box::new)
            .map(Inspection::Timeline);
    }
    if let Some(hint) = super::bat::hint(path) {
        return super::bat::read(path, anchor, record, sum, hint)
            .map(Box::new)
            .map(Inspection::Bat);
    }
    if path.file_name().is_some_and(|s| {
        s.eq_ignore_ascii_case("manifest.json")
            || s.eq_ignore_ascii_case("AppxManifest.xml")
            || s.eq_ignore_ascii_case("emclient.appinstaller")
    }) {
        return super::unified::read(path, anchor, record, sum)
            .map(Box::new)
            .map(Inspection::Unified);
    }
    if path
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case("extensions.json"))
    {
        return super::addons::read(path, anchor, record, sum)
            .map(Box::new)
            .map(Inspection::ProfileAddons);
    }
    if path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("software"))
    {
        return crate::hive::mailto::read(path, anchor, record, sum)
            .map(Box::new)
            .map(Inspection::Mailto);
    }
    if path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("ntuser"))
    {
        return crate::hive::outlook::read(path, anchor, record, sum)
            .map(Box::new)
            .map(Inspection::Addins);
    }
    ensure(
        path.extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("mbox") || s.eq_ignore_ascii_case("maildir")),
        "A copy is required: .mbox, .maildir, .ntuser, .software, .tbp, .bav, addon-rules.json, extensions.json, manifest.json, AppxManifest.xml or emclient.appinstaller",
    )?;
    let mut copy = inspect(path)?;
    match &mut copy {
        Inspection::Container(c) => c.bind(anchor, record, sum)?,
        Inspection::Maildir(d) => d.bind(anchor, record, sum)?,
        _ => return Err(Error::Invalid("No store index".into())),
    }
    Ok(copy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::{Value, json};
    use std::fs;

    const EML: &str = "From: lab@example.invalid\r\nTo: HIDDEN@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\nContent-Type: multipart/mixed; boundary=Z\r\n\r\n--Z\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nAQI=\r\n--Z--\r\n";
    fn sample() -> Value {
        json!({"schema":"difiro.mail-store-observation/1","client":"Thunderbird","version":"1.0",
            "profile_sha256": hash(b"profile"), "variant":"mboxrd-crlf-subset/1", "store_sha256":hash(b"copy"),
            "entries":[{"eml_sha256":hash(EML.as_bytes()), "part_body_sha256":[hash(b"AQI=")], "attachment_sha256":[hash(&[1,2])]}]})
    }

    #[test]
    fn strict_declarations() {
        let read = |v: &Value| observation(&serde_json::to_vec(v).unwrap());
        for client in ["Thunderbird", "SeaMonkey", "Betterbird"] {
            let mut v = sample();
            v["client"] = json!(client);
            assert!(read(&v).is_ok());
        }
        for (k, v) in [
            ("client", json!("Other")),
            ("version", json!("1..1")),
            ("extra", json!("HIDDEN")),
            ("profile_sha256", json!(hash(b""))),
            ("entries", json!([])),
            ("variant", json!("maildir")),
        ] {
            let mut bad = sample();
            bad[k] = v;
            assert!(read(&bad).is_err());
        }
        let mut bad = sample();
        bad["entries"][0]["part_body_sha256"] = json!(["short"]);
        assert!(read(&bad).is_err());
    }

    #[test]
    fn ordered_messages_parts_and_attachments() {
        let m = super::super::parse("test".into(), EML.as_bytes());
        let mut o = observation(sample().to_string().as_bytes()).unwrap();
        let check = |o: &Observation| {
            compare_entries(o, "mboxrd-crlf-subset/1", &hash(b"copy"), [&m].into_iter())
        };
        assert_eq!(check(&o), "declared_store_match");
        assert_eq!(
            compare_entries(&o, "maildir-cur/1", &hash(b"copy"), [&m].into_iter()),
            "store_conflict"
        );
        assert_eq!(
            compare_entries(&o, &o.variant, &o.store_sha256, [&m, &m].into_iter()),
            "entry_count_conflict"
        );
        o.entries[0].attachment_sha256.push(hash(&[1, 2]));
        assert_eq!(check(&o), "attachment_conflict");
        o.entries[0].part_body_sha256.clear();
        assert_eq!(check(&o), "part_conflict");
        o.entries[0].eml_sha256 = hash(b"other");
        assert_eq!(check(&o), "message_conflict");
    }

    #[test]
    fn replay_binds_both_inputs() {
        let d = dir("mail-store");
        let record = d.0.join("observation.json");
        let page = d.0.join("report.html");
        for folder in [true, false] {
            let mut v = sample();
            let path = d.0.join(if folder { "a.maildir" } else { "a.mbox" });
            let anchor = if folder {
                fs::create_dir_all(path.join("cur")).unwrap();
                fs::create_dir(path.join("tmp")).unwrap();
                fs::write(path.join("cur/a.eml"), EML).unwrap();
                v["variant"] = json!("maildir-cur/1");
                hash(format!("{}{}", hash(b"a.eml"), hash(EML.as_bytes())).as_bytes())
            } else {
                let data = format!("From - Mon Jan 01 00:01:00 2024\r\n{EML}\r\n");
                fs::write(&path, &data).unwrap();
                hash(data.as_bytes())
            };
            v["store_sha256"] = json!(anchor);
            let save = |v: &Value| {
                let bytes = serde_json::to_vec(v).unwrap();
                fs::write(&record, &bytes).unwrap();
                hash(&bytes)
            };
            let sum = save(&v);
            let run = |a: &str, s: &str| {
                mail_headers(&[
                    "mail-headers".into(),
                    path.display().to_string(),
                    "--store".into(),
                    a.into(),
                    record.display().to_string(),
                    s.into(),
                ])
            };
            assert_eq!(run(&hash(b"wrong"), &sum).code, 4);
            let r = run(&anchor, &sum);
            assert_eq!(r.code, 6);
            let copy = r.result.unwrap();
            assert!(copy.summary().contains("declared_store_match"));
            assert!(!copy.summary().contains("HIDDEN"));
            if folder {
                assert!(copy.report(&path.join("cur/bad.html"), None, None).is_err());
            }
            let (sha, _) = copy.report(&page, None, None).unwrap();
            v["profile_sha256"] = json!(hash(b"other"));
            let new_sum = save(&v);
            assert_eq!(run(&anchor, &sum).code, 4);
            assert!(
                run(&anchor, &new_sum)
                    .result
                    .unwrap()
                    .report(&page, Some(&sha), None)
                    .is_err()
            );
            fs::remove_file(&page).unwrap();
        }
    }
    #[test]
    fn the_declared_variant_selects_the_stored_reading() {
        let d = dir("mail-store-variant");
        let path = d.0.join("a.mbox");
        let record = d.0.join("observation.json");
        let head = EML.split_once("\r\n\r\n").unwrap().0;
        let kept = format!(
            "{}\r\n\r\n>From x\r\n",
            head.split_once("\r\nContent").unwrap().0
        );
        let data = format!("From - Mon Jan 01 00:01:00 2024\r\n{kept}\r\n");
        fs::write(&path, &data).unwrap();
        let anchor = hash(data.as_bytes());
        for (variant, eml, result) in [
            (mbox::STORED, kept.clone(), "declared_store_match"),
            (mbox::QUOTED, kept.clone(), "message_conflict"),
            (
                mbox::QUOTED,
                kept.replace(">From", "From"),
                "declared_store_match",
            ),
            (maildir::FRAMED, kept.clone(), "store_conflict"),
        ] {
            let mut v = sample();
            v["client"] = json!("SeaMonkey");
            v["variant"] = json!(variant);
            v["store_sha256"] = json!(anchor);
            v["entries"] = json!([{"eml_sha256": hash(eml.as_bytes()), "part_body_sha256": [], "attachment_sha256": []}]);
            let bytes = serde_json::to_vec(&v).unwrap();
            fs::write(&record, &bytes).unwrap();
            let copy = compare(&path, &anchor, &record, &hash(&bytes)).unwrap();
            assert!(copy.summary().contains(result), "{variant} {result}");
        }
    }
}
