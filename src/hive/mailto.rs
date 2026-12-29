//! MAIL-11/12. Follow Windows protocol claims only inside the supplied
//! SOFTWARE copy. The registered label is untrusted. Never resolve a command.
use super::{
    header, keys,
    named::{self, Read, checked_tree},
};
use crate::{Error, Result, VERSION, digest, ensure, hash, storage, web::packages::Object};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Context {
    schema: String,
    client: String,
    version: String,
    profile_sha256: String,
    hive_sha256: String,
    #[serde(
        default,
        deserialize_with = "present_digest",
        skip_serializing_if = "Option::is_none"
    )]
    baseline_sha256: Option<String>,
}

// Only omission means no baseline. An explicit null must fail closed.
fn present_digest<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Debug, Serialize)]
struct Location {
    key_offset: u32,
    key_last_write: header::Filetime,
    value_offset: u32,
    text_sha256: String,
}

#[derive(Debug, Serialize)]
struct Claim {
    result: &'static str,
    registration: Option<Location>,
    mailto: Option<Location>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Protocol {
    Mailbird(Claim),
    Spark(Spark),
}

#[derive(Debug, Serialize)]
pub struct Index {
    schema: &'static str,
    version: &'static str,
    pub(crate) state: &'static str,
    source: String,
    sha256: String,
    observation_source: String,
    observation_sha256: String,
    observation: Context,
    client_profile_sha256: String,
    claim: Protocol,
    installation_confirmed: bool,
    profile_binding_confirmed: bool,
    default_confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<Box<Comparison>>,
}

#[derive(Debug, Serialize)]
struct Comparison {
    baseline: Index,
    #[serde(flatten)]
    changes: Changes,
    access_confirmed: bool,
    use_confirmed: bool,
    chronology_confirmed: bool,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Changes {
    Mailbird {
        registration: &'static str,
        capabilities_path: &'static str,
        mailto_declaration: &'static str,
        prog_id: &'static str,
    },
    Spark {
        scheme_key: &'static str,
        protocol_marker: &'static str,
        command_key: &'static str,
        same_client_version: bool,
    },
}

fn presence<T>(a: &Option<T>, b: &Option<T>) -> &'static str {
    match (a, b) {
        (None, None) => "absent_both",
        (None, Some(_)) => "current_only",
        (Some(_), None) => "baseline_only",
        (Some(_), Some(_)) => "present_both",
    }
}

// Presence in the selected branch is distinct from the value's exact text.
// Offsets and last-write times describe each copy, never the identity of a claim.
fn delta(a: &Option<Location>, b: &Option<Location>) -> (&'static str, &'static str) {
    let text = match (a, b) {
        (Some(a), Some(b)) if a.text_sha256 == b.text_sha256 => "same",
        (Some(_), Some(_)) => "different",
        _ => "unavailable",
    };
    (presence(a, b), text)
}

impl Comparison {
    fn between(baseline: Index, current: &Index) -> Result<Self> {
        ensure(
            baseline.client_profile_sha256 == current.client_profile_sha256,
            "Different client or profile in the SOFTWARE comparison",
        )?;
        let changes = match (&baseline.claim, &current.claim) {
            (Protocol::Mailbird(a), Protocol::Mailbird(b)) => {
                let (registration, capabilities_path) = delta(&a.registration, &b.registration);
                let (mailto_declaration, prog_id) = delta(&a.mailto, &b.mailto);
                Changes::Mailbird {
                    registration,
                    capabilities_path,
                    mailto_declaration,
                    prog_id,
                }
            }
            (Protocol::Spark(a), Protocol::Spark(b)) => Changes::Spark {
                scheme_key: presence(&a.scheme_key, &b.scheme_key),
                protocol_marker: presence(&a.marker_offset, &b.marker_offset),
                command_key: presence(&a.command_key, &b.command_key),
                same_client_version: baseline.observation.version == current.observation.version,
            },
            _ => {
                return Err(Error::Invalid(
                    "Different client in the SOFTWARE comparison".into(),
                ));
            }
        };
        Ok(Self {
            baseline,
            changes,
            access_confirmed: false,
            use_confirmed: false,
            chronology_confirmed: false,
        })
    }

    fn summary(&self) -> String {
        let detail = match &self.changes {
            Changes::Mailbird {
                registration,
                capabilities_path,
                mailto_declaration,
                prog_id,
            } => format!(
                "Declaration comparison · registration {registration} · Capabilities path text {capabilities_path} · mailto in the selected hive {mailto_declaration} · ProgID text {prog_id}"
            ),
            Changes::Spark {
                scheme_key,
                protocol_marker,
                command_key,
                same_client_version,
            } => format!(
                "Presence of entries · readdle-spark {scheme_key} · URL Protocol {protocol_marker} · command key {command_key} · client versions {}\nCommand content was not checked.",
                if *same_client_version {
                    "match"
                } else {
                    "differ"
                }
            ),
        };
        format!(
            "\nReference copy\n{}\n{detail}\nA missing declaration applies only to the path checked in that copy. Order in time, mail access, and use were not determined.",
            self.baseline.summary()
        )
    }
}

impl Index {
    pub(crate) fn title(&self) -> &'static str {
        match self.claim {
            Protocol::Mailbird(_) => "Mailbird · mailto handler declarations in the SOFTWARE copy",
            Protocol::Spark(_) => "Spark · traces of the readdle-spark scheme in the SOFTWARE copy",
        }
    }

    pub(crate) fn summary(&self) -> String {
        let claim = match &self.claim {
            Protocol::Mailbird(c) => c,
            Protocol::Spark(c) => {
                let key = |k: &Option<KeyStamp>| match k {
                    Some(k) => format!(
                        "nk {} · key write {}",
                        k.key_offset,
                        k.key_last_write
                            .utc
                            .as_deref()
                            .unwrap_or("time not determined")
                    ),
                    None => "none in the examined scope".into(),
                };
                return format!(
                    "{}\nDeclared version {} · profile {}\nClient and profile SHA-256 {}\nSOFTWARE copy SHA-256 {} · observation {}\nClasses / readdle-spark · {}\nURL Protocol · {} · shell / open / command · {}\n{} · The entry may be a leftover. Installation, link to the profile, handler program, connection to the service, and use are unconfirmed.{}",
                    self.title(),
                    self.observation.version,
                    self.observation.profile_sha256,
                    self.client_profile_sha256,
                    self.sha256,
                    self.observation_sha256,
                    key(&c.scheme_key),
                    c.marker_offset
                        .map_or_else(|| "none".into(), |n| format!("vk {n}")),
                    key(&c.command_key),
                    c.result,
                    self.comparison
                        .as_deref()
                        .map(Comparison::summary)
                        .unwrap_or_default()
                );
            }
        };
        let detail = |r: &Option<Location>| match r {
            None => "none in the examined scope".to_string(),
            Some(v) => format!(
                "nk {} · vk {} · text SHA-256 {} · key write {}",
                v.key_offset,
                v.value_offset,
                v.text_sha256,
                v.key_last_write
                    .utc
                    .as_deref()
                    .unwrap_or("time not determined")
            ),
        };
        format!(
            "Mailbird · declared version {} · profile {}\nClient and profile SHA-256 {}\nSOFTWARE copy SHA-256 {} · observation {}\nRegisteredApplications · Mailbird · {}\nUrlAssociations · mailto · {}\n{} · The entry may be a leftover. Installation, link to the profile, default selection, and use are unconfirmed.{}",
            self.observation.version,
            self.observation.profile_sha256,
            self.client_profile_sha256,
            self.sha256,
            self.observation_sha256,
            detail(&claim.registration),
            detail(&claim.mailto),
            claim.result,
            self.comparison
                .as_deref()
                .map(Comparison::summary)
                .unwrap_or_default()
        )
    }
}

#[derive(Debug, Serialize)]
struct KeyStamp {
    key_offset: u32,
    key_last_write: header::Filetime,
}

#[derive(Debug, Serialize)]
struct Spark {
    scheme: &'static str,
    result: &'static str,
    scheme_key: Option<KeyStamp>,
    marker_offset: Option<u32>,
    command_key: Option<KeyStamp>,
}

// Only the marker payload is inspected. A command key may itself be empty.
fn spark(bytes: &[u8]) -> Read<Spark> {
    let (walk, nodes, root) = checked_tree(bytes)?;
    let mut out = Spark {
        scheme: "readdle-spark",
        result: "scheme_missing",
        scheme_key: None,
        marker_offset: None,
        command_key: None,
    };
    let stamp = |key| -> Read<KeyStamp> {
        let nk = keys::key_node(bytes, &walk, key).map_err(|_| "key")?;
        Ok(KeyStamp {
            key_offset: key,
            key_last_write: header::Filetime::new(u64::from_le_bytes(
                nk[4..12].try_into().unwrap(),
            )),
        })
    };
    let mut key = root;
    for name in ["Classes", out.scheme] {
        key = match named::child(&nodes, key, name) {
            Err("missing") => return Ok(out),
            other => other?,
        };
    }
    out.scheme_key = Some(stamp(key)?);
    let mut budget = 8192;
    match named::lookup(
        "URL Protocol",
        bytes,
        &walk,
        key,
        &mut budget,
        |_, _, _, _| Ok(()),
    ) {
        Err("missing") => (),
        other => {
            let (offset, vk) = other?;
            if named::word(vk, 12) != 1 || named::payload(bytes, &walk, vk)? != [0, 0] {
                return Err("unsupported_marker");
            }
            out.marker_offset = Some(offset);
        }
    }
    out.result = if out.marker_offset.is_some() {
        "marker_only"
    } else {
        "scheme_only"
    };
    for part in ["shell", "open", "command"] {
        key = match named::child(&nodes, key, part) {
            Err("missing") => return Ok(out),
            other => other?,
        };
    }
    out.command_key = Some(stamp(key)?);
    out.result = if out.marker_offset.is_some() {
        "marker_and_command_key"
    } else {
        "command_key_without_marker"
    };
    Ok(out)
}

fn scan(bytes: &[u8]) -> Read<Claim> {
    let (walk, nodes, root) = checked_tree(bytes)?;
    let mut budget = 8192;
    let mut value = |key, name: &str| -> Read<(Location, String)> {
        let (offset, vk) =
            named::lookup(name, bytes, &walk, key, &mut budget, |_, _, _, _| Ok(()))?;
        if named::word(vk, 12) != 1 {
            return Err("type");
        }
        let text = named::label(named::payload(bytes, &walk, vk)?)?;
        let nk = keys::key_node(bytes, &walk, key).map_err(|_| "key")?;
        let time = u64::from_le_bytes(nk[4..12].try_into().unwrap());
        Ok((
            Location {
                key_offset: key,
                key_last_write: header::Filetime::new(time),
                value_offset: offset,
                text_sha256: hash(text.as_bytes()),
            },
            text,
        ))
    };
    let mut claim = Claim {
        result: "label_not_found",
        registration: None,
        mailto: None,
    };
    let (entry, path) = match named::child(&nodes, root, "RegisteredApplications")
        .and_then(|k| value(k, "Mailbird"))
    {
        Err("missing") => return Ok(claim),
        other => other?,
    };
    claim.registration = Some(entry);
    let parts: Vec<_> = path.split('\\').collect();
    if !(3..=10).contains(&parts.len())
        || !parts[0].eq_ignore_ascii_case("Software")
        || !parts.last().unwrap().eq_ignore_ascii_case("Capabilities")
        || parts.iter().any(|p| {
            p.is_empty()
                || p.len() > 128
                || p.trim() != *p
                || matches!(*p, "." | "..")
                || !p
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" ._-!".contains(&c))
        })
    {
        return Err("unsupported_path");
    }
    let mut key = root;
    for part in parts[1..].iter().copied().chain(["UrlAssociations"]) {
        key = match named::child(&nodes, key, part) {
            Err("missing") => {
                claim.result = "target_missing";
                return Ok(claim);
            }
            other => other?,
        };
    }
    match value(key, "mailto") {
        Err("missing") => claim.result = "mailto_missing",
        other => {
            let (loc, id) = other?;
            if id.len() > 128
                || !id.starts_with(|c: char| c.is_ascii_alphabetic())
                || id.ends_with('.')
                || id.contains("..")
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            {
                return Err("unsupported_id");
            }
            claim.mailto = Some(loc);
            claim.result = "mailto_declared";
        }
    }
    Ok(claim)
}

pub(crate) fn read(path: &Path, anchor: &str, record: &Path, sum: &str) -> Result<Index> {
    let mut current = read_one(path, Some(anchor), record, sum)?;
    if let Some(expected) = &current.observation.baseline_sha256 {
        ensure(
            !path
                .file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case("baseline.software")),
            "The examined copy cannot be its own reference",
        )?;
        let baseline = read_one(
            &path.with_file_name("baseline.software"),
            None,
            &path.with_file_name("baseline-profile.json"),
            expected,
        )?;
        current.comparison = Some(Box::new(Comparison::between(baseline, &current)?));
    }
    Ok(current)
}

fn read_one(path: &Path, pinned: Option<&str>, record: &Path, sum: &str) -> Result<Index> {
    let input = storage::input(record, 8192)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "Profile observation checksum does not match",
    )?;
    let Object(o): Object<Context> = serde_json::from_slice(&data)
        .map_err(|_| Error::Invalid("Invalid mail profile observation".into()))?;
    let schema = match (
        o.schema.as_str(),
        o.client.as_str(),
        o.baseline_sha256.as_deref(),
    ) {
        ("difiro.mailbird-profile/2", "Mailbird", Some(h)) if pinned.is_some() && digest(h) => {
            "difiro.mailbird-mailto/2"
        }
        ("difiro.mailbird-profile/1", "Mailbird", None) => "difiro.mailbird-mailto/1",
        ("difiro.spark-profile/2", "Spark", Some(h)) if pinned.is_some() && digest(h) => {
            "difiro.spark-protocol/2"
        }
        ("difiro.spark-profile/1", "Spark", None) => "difiro.spark-protocol/1",
        _ => {
            return Err(Error::Invalid(
                "Different client or SOFTWARE observation schema".into(),
            ));
        }
    };
    ensure(
        digest(&o.hive_sha256)
            && pinned.is_none_or(|anchor| o.hive_sha256 == anchor)
            && digest(&o.profile_sha256)
            && o.profile_sha256 != hash(b"")
            && (2..=4).contains(&o.version.split('.').count())
            && o.version
                .split('.')
                .all(|v| v.parse::<u16>().is_ok_and(|n| n.to_string() == v)),
        "Different client, profile, or SOFTWARE copy",
    )?;
    let input = storage::input(path, 8 * 1024 * 1024)?;
    let source = input.canonical_path()?.display().to_string();
    let bytes = input.read()?;
    ensure(
        hash(&bytes) == o.hive_sha256,
        "SOFTWARE copy checksum does not match",
    )?;
    let claim = if o.client == "Spark" {
        spark(&bytes).map(Protocol::Spark)
    } else {
        scan(&bytes).map(Protocol::Mailbird)
    }
    .map_err(|_| {
        Error::Invalid("Damaged, ambiguous, or unsupported mail registration entry".into())
    })?;
    let client_profile_sha256 = hash(
        format!(
            "difiro.mail-client-profile/1\n{}\n{}",
            o.client, o.profile_sha256
        )
        .as_bytes(),
    );
    Ok(Index {
        schema,
        version: VERSION,
        state: "incomplete",
        source,
        sha256: o.hive_sha256.clone(),
        observation_source,
        observation_sha256: sum.into(),
        observation: o,
        client_profile_sha256,
        claim,
        installation_confirmed: false,
        profile_binding_confirmed: false,
        default_confirmed: false,
        comparison: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        hive::apps::tests::{K, build, k, sz},
        interface::mail_headers,
    };
    use serde_json::json;
    use std::fs;

    const PATH: &str = r"SOFTWARE\Lab\Capabilities";
    fn sample(path: &str, values: Vec<(&'static str, u32, Vec<u8>)>) -> Vec<u8> {
        let reg = K {
            name: "RegisteredApplications",
            kids: vec![],
            vals: vec![("MAILBIRD", 1, sz(path)), ("Other", 1, sz("HIDDEN"))],
        };
        let url = K {
            name: "UrlAssociations",
            kids: vec![],
            vals: values,
        };
        build(k(
            "Root",
            vec![reg, k("Lab", vec![k("capabilities", vec![url])])],
        ))
    }

    #[test]
    fn only_follow_the_registered_target() {
        let values = || vec![("MAILTO", 1, sz("Lab.HIDDEN")), ("webcal", 1, sz("Other"))];
        let r = scan(&sample(PATH, values())).unwrap();
        assert_eq!(r.result, "mailto_declared");
        assert_eq!(r.registration.unwrap().text_sha256, hash(PATH.as_bytes()));
        assert_eq!(r.mailto.unwrap().text_sha256, hash(b"Lab.HIDDEN"));
        assert_eq!(
            scan(&sample(r"Software\Elsewhere\Capabilities", values()))
                .unwrap()
                .result,
            "target_missing"
        );
        assert_eq!(
            scan(&sample(PATH, vec![("webcal", 1, sz("HIDDEN"))]))
                .unwrap()
                .result,
            "mailto_missing"
        );
        assert_eq!(
            scan(&build(k("Root", vec![]))).unwrap().result,
            "label_not_found"
        );
        for bad in [
            r"SOFTWARE\..\Capabilities",
            r"SYSTEM\Lab\Capabilities",
            r"Software\Lab",
            r"Software\\Capabilities",
        ] {
            assert!(scan(&sample(bad, values())).is_err());
        }
        for (ty, raw) in [
            (2, sz("Lab")),
            (1, sz("Lab\0X")),
            (1, vec![65, 0]),
            (1, sz("https://example.invalid")),
        ] {
            assert!(scan(&sample(PATH, vec![("mailto", ty, raw)])).is_err());
        }
        let mut dup = values();
        dup.push(("mailto", 1, sz("Lab.Other")));
        assert!(scan(&sample(PATH, dup)).is_err());
        let mut broken = sample(PATH, values());
        broken[4] ^= 1;
        assert!(scan(&broken).is_err());
    }

    #[test]
    fn scope_is_declared_and_not_a_user_choice() {
        let lab = dir("mail11-mailbird");
        let file = lab.0.join("copy.SOFTWARE");
        let record = lab.0.join("profile.json");
        let page = lab.0.join("report.html");
        let data = sample(PATH, vec![("mailto", 1, sz("Lab.HIDDEN"))]);
        fs::write(&file, &data).unwrap();
        let anchor = hash(&data);
        let mut ctx = json!({"schema":"difiro.mailbird-profile/1","client":"Mailbird","version":"3.1","profile_sha256":hash(b"A"),"hive_sha256":anchor});
        let run = |v: &serde_json::Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&record, &bytes).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(&bytes),
            ])
        };
        let r = run(&ctx);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let v = serde_json::to_value(&result).unwrap();
        assert_eq!(v["default_confirmed"], false);
        assert_eq!(v["profile_binding_confirmed"], false);
        assert_eq!(v["claim"]["result"], "mailto_declared");
        let (sha, _) = result.report(&page, None, None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        result.report(&page, Some(&sha), None).unwrap();
        ctx["profile_sha256"] = json!(hash(b"B"));
        let other = run(&ctx).result.unwrap();
        assert_ne!(
            serde_json::to_value(&other).unwrap()["client_profile_sha256"],
            v["client_profile_sha256"]
        );
        assert!(other.report(&page, Some(&sha), None).is_err());
        for (key, value) in [
            ("extra", json!(0)),
            ("version", json!("03.1")),
            ("client", json!("Other")),
            ("hive_sha256", json!(hash(b"X"))),
        ] {
            let mut bad = ctx.clone();
            bad[key] = value;
            assert_eq!(run(&bad).code, 4);
        }
        fs::write(&file, sample(PATH, vec![])).unwrap();
        assert_eq!(run(&ctx).code, 4);
    }

    #[test]
    fn mailbird_delta_compares_claims_not_cells() {
        let data = sample(PATH, vec![("mailto", 1, sz("Lab.One"))]);
        let a = scan(&data).unwrap();
        let mut b = scan(&data).unwrap();
        let loc = b.mailto.as_mut().unwrap();
        loc.key_offset += 8;
        loc.value_offset += 16;
        loc.key_last_write = header::Filetime::new(123);
        assert_eq!(delta(&a.mailto, &b.mailto), ("present_both", "same"));
        let changed = scan(&sample(PATH, vec![("mailto", 1, sz("Lab.Two"))])).unwrap();
        assert_eq!(
            delta(&a.registration, &changed.registration),
            ("present_both", "same")
        );
        assert_eq!(
            delta(&a.mailto, &changed.mailto),
            ("present_both", "different")
        );
        let absent = scan(&build(k("Root", vec![]))).unwrap();
        assert_eq!(
            delta(&a.registration, &absent.registration),
            ("baseline_only", "unavailable")
        );
        assert_eq!(
            delta(&absent.mailto, &a.mailto),
            ("current_only", "unavailable")
        );
        let missing = scan(&sample(PATH, vec![])).unwrap();
        assert_eq!(
            delta(&absent.mailto, &missing.mailto),
            ("absent_both", "unavailable")
        );
        let elsewhere = scan(&sample(r"Software\Elsewhere\Capabilities", vec![])).unwrap();
        assert_eq!(
            delta(&a.registration, &elsewhere.registration),
            ("present_both", "different")
        );
        assert_eq!(
            delta(&a.mailto, &elsewhere.mailto),
            ("baseline_only", "unavailable")
        );
    }

    #[test]
    fn mailbird_pair_pins_both_observations_and_hives() {
        let lab = dir("mail12-bird");
        let file = lab.0.join("copy.software");
        let baseline = lab.0.join("baseline.software");
        let record = lab.0.join("profile.json");
        let base_record = lab.0.join("baseline-profile.json");
        let page = lab.0.join("report.html");
        let first = sample(PATH, vec![("mailto", 1, sz("Lab.HIDDEN"))]);
        let second = sample(PATH, vec![("mailto", 1, sz("Lab.Second"))]);
        fs::write(&file, &second).unwrap();
        fs::write(&baseline, &first).unwrap();
        let base = json!({"schema":"difiro.mailbird-profile/1","client":"Mailbird","version":"3.1","profile_sha256":hash(b"A"),"hive_sha256":hash(&first)});
        let mut current = base.clone();
        current["schema"] = json!("difiro.mailbird-profile/2");
        current["version"] = json!("3.2");
        current["hive_sha256"] = json!(hash(&second));
        let save = |path: &Path, v: &serde_json::Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(path, &bytes).unwrap();
            hash(&bytes)
        };
        current["baseline_sha256"] = json!(save(&base_record, &base));
        let run = |v: &serde_json::Value| {
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                hash(&second),
                record.display().to_string(),
                save(&record, v),
            ])
        };
        let mut alias = current.clone();
        alias["hive_sha256"] = json!(hash(&first));
        assert!(read(&baseline, &hash(&first), &record, &save(&record, &alias)).is_err());
        let r = run(&current);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let v = serde_json::to_value(&result).unwrap();
        let pair = &v["comparison"];
        assert_eq!(pair["baseline"]["sha256"], hash(&first));
        assert_eq!(
            pair["baseline"]["observation_sha256"],
            current["baseline_sha256"]
        );
        assert_eq!(pair["prog_id"], "different");
        assert_eq!(pair["capabilities_path"], "same");
        assert_eq!(pair["access_confirmed"], false);
        assert!(result.summary().contains(&hash(&first)));
        let (sha, _) = result.report(&page, None, None).unwrap();
        result.report(&page, Some(&sha), None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        for (key, value) in [
            ("schema", base["schema"].clone()),
            ("baseline_sha256", json!(null)),
            ("baseline_sha256", json!(hash(b"bad"))),
            ("profile_sha256", json!(hash(b"B"))),
        ] {
            let mut bad = current.clone();
            bad[key] = value;
            assert_eq!(run(&bad).code, 4);
        }
        let mut bad = current.clone();
        bad.as_object_mut().unwrap().remove("baseline_sha256");
        assert_eq!(run(&bad).code, 4);
        for mut bad in [current.clone(), base.clone()] {
            if bad["schema"] == base["schema"] {
                bad["schema"] = json!("difiro.spark-profile/1");
                bad["client"] = json!("Spark");
            }
            let mut o = current.clone();
            o["baseline_sha256"] = json!(save(&base_record, &bad));
            assert_eq!(run(&o).code, 4);
        }
        let mut altered = base.clone();
        altered["version"] = json!("3.0");
        let mut other = current.clone();
        other["baseline_sha256"] = json!(save(&base_record, &altered));
        assert_eq!(run(&current).code, 4);
        assert!(
            run(&other)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        save(&base_record, &base);
        fs::write(&baseline, &second).unwrap();
        assert_eq!(run(&current).code, 4);
        fs::remove_file(&baseline).unwrap();
        assert_eq!(run(&current).code, 3);
    }

    fn spark_copy(marker: bool, command: bool) -> K {
        let mut scheme = k("READDLE-Spark", vec![]);
        scheme.vals.push(("Other", 1, sz("HIDDEN")));
        if marker {
            scheme.vals.push(("url PROTOCOL", 1, sz("")));
        }
        if command {
            let mut action = k("command", vec![]);
            action.vals.push(("", 1, sz("HIDDEN")));
            scheme.kids.push(k("Shell", vec![k("open", vec![action])]));
        }
        scheme
    }
    fn hive(scheme: K) -> Vec<u8> {
        let mut decoy = spark_copy(true, true);
        decoy.name = "readdle-spark.other";
        build(k(
            "Root",
            vec![k("Classes", vec![scheme, decoy]), spark_copy(true, true)],
        ))
    }

    #[test]
    fn spark_marker_and_command_are_independent() {
        for (marker, command, status) in [
            (true, true, "marker_and_command_key"),
            (true, false, "marker_only"),
            (false, true, "command_key_without_marker"),
            (false, false, "scheme_only"),
        ] {
            let r = spark(&hive(spark_copy(marker, command))).unwrap();
            assert_eq!(r.result, status);
            assert!(r.scheme_key.is_some());
            assert_eq!(r.marker_offset.is_some(), marker);
            assert_eq!(r.command_key.is_some(), command);
        }
        assert_eq!(
            spark(&hive(k("Spark", vec![]))).unwrap().result,
            "scheme_missing"
        );
        for (ty, raw) in [(2, sz("")), (1, sz("HIDDEN")), (1, vec![0]), (1, sz("\0"))] {
            let mut scheme = spark_copy(false, true);
            scheme.vals.push(("URL Protocol", ty, raw));
            assert!(spark(&hive(scheme)).is_err());
        }
        let mut dup = spark_copy(true, true);
        dup.vals.push(("URL Protocol", 1, sz("")));
        assert!(spark(&hive(dup)).is_err());
        let mut bad = hive(spark_copy(true, true));
        bad[4] ^= 1;
        assert!(spark(&bad).is_err());
    }

    #[test]
    fn spark_report_binds_client_profile_and_copy() {
        let lab = dir("mail11-spark");
        let file = lab.0.join("copy.software");
        let record = lab.0.join("profile.json");
        let page = lab.0.join("report.html");
        let data = hive(spark_copy(true, true));
        fs::write(&file, &data).unwrap();
        let anchor = hash(&data);
        let mut ctx = json!({"schema":"difiro.spark-profile/1","client":"Spark","version":"3.1","profile_sha256":hash(b"A"),"hive_sha256":anchor});
        let run = |v: &serde_json::Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&record, &bytes).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(&bytes),
            ])
        };
        let r = run(&ctx);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        assert!(result.summary().contains("marker_and_command_key"));
        assert!(!result.summary().contains("HIDDEN"));
        let (sha, _) = result.report(&page, None, None).unwrap();
        result.report(&page, Some(&sha), None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("readdle-spark")
                && !html.contains("Mailbird")
                && !html.contains("HIDDEN")
        );
        ctx["client"] = json!("Mailbird");
        assert_eq!(run(&ctx).code, 4);
        ctx["schema"] = json!("difiro.mailbird-profile/1");
        let other = run(&ctx).result.unwrap();
        assert!(other.summary().contains("label_not_found"));
        assert!(other.report(&page, Some(&sha), None).is_err());
        ctx["client"] = json!("Spark");
        assert_eq!(run(&ctx).code, 4);
        ctx["schema"] = json!("difiro.spark-profile/1");
        ctx["profile_sha256"] = json!(hash(b"B"));
        assert!(
            run(&ctx)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        fs::write(&file, hive(spark_copy(true, false))).unwrap();
        assert_eq!(run(&ctx).code, 4);
    }

    #[test]
    fn spark_pair_checks_presence_and_pins_both_copies() {
        let lab = dir("mail12-spark");
        let file = lab.0.join("copy.software");
        let baseline = lab.0.join("baseline.software");
        let record = lab.0.join("profile.json");
        let base_record = lab.0.join("baseline-profile.json");
        let page = lab.0.join("page.html");
        let first = hive(spark_copy(true, false));
        let second = hive(spark_copy(false, true));
        fs::write(&baseline, &first).unwrap();
        fs::write(&file, &second).unwrap();
        let base = json!({"schema":"difiro.spark-profile/1","client":"Spark","version":"3.1","profile_sha256":hash(b"A"),"hive_sha256":hash(&first)});
        let save = |path: &Path, v: &serde_json::Value| {
            let b = serde_json::to_vec(v).unwrap();
            fs::write(path, &b).unwrap();
            hash(&b)
        };
        let current = json!({"schema":"difiro.spark-profile/2","client":"Spark","version":"3.2","profile_sha256":hash(b"A"),"hive_sha256":hash(&second),"baseline_sha256":save(&base_record,&base)});
        let run = |v: &serde_json::Value| {
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                hash(&second),
                record.display().to_string(),
                save(&record, v),
            ])
        };
        let r = run(&current);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let v = serde_json::to_value(&result).unwrap();
        let c = &v["comparison"];
        assert_eq!(v["schema"], "difiro.spark-protocol/2");
        assert_eq!(c["baseline"]["sha256"], hash(&first));
        assert_eq!(c["protocol_marker"], "baseline_only");
        assert_eq!(c["command_key"], "current_only");
        assert_eq!(c["scheme_key"], "present_both");
        assert_eq!(c["same_client_version"], false);
        assert_eq!(c["access_confirmed"], false);
        assert!(c.get("prog_id").is_none());
        assert!(result.summary().contains("URL Protocol baseline_only"));
        let (sha, _) = result.report(&page, None, None).unwrap();
        result.report(&page, Some(&sha), None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        for (k, v) in [
            ("profile_sha256", json!(hash(b"B"))),
            ("baseline_sha256", json!(null)),
            ("schema", base["schema"].clone()),
        ] {
            let mut bad = current.clone();
            bad[k] = v;
            assert_eq!(run(&bad).code, 4);
        }
        let mut wrong = base.clone();
        wrong["client"] = json!("Mailbird");
        wrong["schema"] = json!("difiro.mailbird-profile/1");
        for bad in [wrong, current.clone()] {
            let mut doc = current.clone();
            doc["baseline_sha256"] = json!(save(&base_record, &bad));
            assert_eq!(run(&doc).code, 4);
        }
        let mut other = base.clone();
        other["version"] = json!("3.0");
        let mut updated = current.clone();
        updated["baseline_sha256"] = json!(save(&base_record, &other));
        assert_eq!(run(&current).code, 4);
        assert!(
            run(&updated)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        fs::write(&baseline, &second).unwrap();
        assert_eq!(run(&updated).code, 4);
        fs::remove_file(&baseline).unwrap();
        assert_eq!(run(&updated).code, 3);
    }
}
