//! THOR-03. Recompute the manifest exclusively from fixed members. A package
//! never selects its own paths or supplies the trusted reference digest.
use super::{
    BTreeSet, Checked, Deserialize, MAX_BYTES, Named, Result, Serialize, check, digest, ensure,
    hash, id_ok, plain, version_ok,
};
use crate::{VERSION, storage};
use std::path::Path;

const RULES: &str = "rules.json";
const EXCEPTIONS: &str = "exceptions.json";
const PAGE: &str = "report.html";
const INDEX: &str = "manifest.json";
const MEMBERS: [&str; 4] = [RULES, EXCEPTIONS, PAGE, INDEX];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exception {
    rule_id: String,
    copy_sha256: String,
    reason: String,
    from_unix: u64,
    until_unix: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exceptions {
    schema: String,
    id: String,
    version: String,
    license_source: String,
    rules_sha256: String,
    exceptions: Vec<Named<Exception>>,
}

fn validate(raw: &[u8], rules: &Checked<'_>) -> Result<Exceptions> {
    ensure(raw.len() <= MAX_BYTES, "Exceptions exceed 256 KiB")?;
    let Named(x): Named<Exceptions> = serde_json::from_slice(raw)
        .map_err(|_| crate::Error::Invalid("Invalid exceptions format".into()))?;
    ensure(
        x.schema == "difiro.indicator-exceptions/1"
            && id_ok(&x.id)
            && version_ok(&x.version)
            && plain(&x.license_source, 1024),
        "Invalid exceptions declaration",
    )?;
    ensure(
        x.rules_sha256 == rules.sha256(),
        "Exceptions apply to a different rule set version",
    )?;
    ensure(x.exceptions.len() <= 1024, "Too many exceptions")?;
    let ids: BTreeSet<_> = rules.rules().map(|r| &r.id).collect();
    let mut seen = BTreeSet::new();
    for Named(e) in &x.exceptions {
        ensure(ids.contains(&e.rule_id), "Unknown exception rule")?;
        ensure(
            digest(&e.copy_sha256) && plain(&e.reason, 512),
            "Invalid copy checksum or exception reason",
        )?;
        ensure(
            e.from_unix < e.until_unix && e.until_unix <= 253_402_300_800,
            "Invalid exception validity time",
        )?;
        ensure(
            seen.insert((&e.rule_id, &e.copy_sha256)),
            "Repeated exception",
        )?;
    }
    Ok(x)
}

#[derive(Debug, Serialize)]
struct Source {
    file: &'static str,
    id: String,
    version: String,
    bytes: usize,
    sha256: String,
    count: usize,
}

#[derive(Debug, Serialize)]
struct Settings {
    schema: &'static str,
    producer_version: String,
    threshold: u8,
    rules: Source,
    exceptions: Source,
}

impl Settings {
    fn summary(&self) -> String {
        let r = &self.rules;
        let x = &self.exceptions;
        format!(
            "Rules · {} v{} · {} items · {} B\nSHA-256 · {}\nThreshold · {}\nExceptions · {} v{} · {} items · {} B\nSHA-256 · {}\nDefinitions retained. Neither files nor the effect of exceptions were evaluated.",
            r.id,
            r.version,
            r.count,
            r.bytes,
            r.sha256,
            self.threshold,
            x.id,
            x.version,
            x.count,
            x.bytes,
            x.sha256
        )
    }
}

#[derive(Debug, Serialize)]
struct Manifest {
    schema: &'static str,
    settings: Settings,
    report_file: &'static str,
    report_bytes: usize,
    report_sha256: String,
    report_manifest_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Archive {
    manifest: Manifest,
    pub(super) manifest_sha256: String,
}

impl Archive {
    pub fn summary(&self) -> String {
        format!(
            "Manifest SHA-256 · {}\nReport SHA-256 · {}\n{}",
            self.manifest_sha256,
            self.manifest.report_sha256,
            self.manifest.settings.summary()
        )
    }
}

impl Exceptions {
    pub(super) fn suppresses(&self, id: &str, sha: &str, at: u64) -> bool {
        self.exceptions.iter().any(|Named(e)| {
            e.rule_id == id && e.copy_sha256 == sha && (e.from_unix..e.until_unix).contains(&at)
        })
    }
}

impl Archive {
    pub(super) fn exception_source(&self) -> (&str, &str, &str) {
        let e = &self.manifest.settings.exceptions;
        (&e.id, &e.version, &e.sha256)
    }
}

struct Package {
    exceptions: Exceptions,
    archive: Archive,
    page: String,
    index: Vec<u8>,
}

fn prepare(raw: &[u8], exceptions: &[u8], producer: &str, kept: Option<String>) -> Result<Package> {
    let rules = check(raw)?;
    let x = validate(exceptions, &rules)?;
    let settings = Settings {
        schema: "difiro.indicator-settings/1",
        producer_version: producer.into(),
        threshold: rules.threshold(),
        rules: Source {
            file: RULES,
            id: rules.id().into(),
            version: rules.version().into(),
            bytes: raw.len(),
            sha256: rules.sha256().into(),
            count: rules.rules().len(),
        },
        exceptions: Source {
            file: EXCEPTIONS,
            id: x.id.clone(),
            version: x.version.clone(),
            bytes: exceptions.len(),
            sha256: hash(exceptions),
            count: x.exceptions.len(),
        },
    };
    let (page, report_manifest_sha256) = match kept {
        Some(page) => (page, hash(&serde_json::to_vec(&settings)?)),
        None => crate::report::derived_page(
            &settings,
            "Retained rules and exceptions",
            "definition check",
            &settings.summary(),
            producer,
        )?,
    };
    let manifest = Manifest {
        schema: "difiro.indicator-archive/1",
        settings,
        report_file: PAGE,
        report_bytes: page.len(),
        report_sha256: hash(page.as_bytes()),
        report_manifest_sha256,
    };
    let index = serde_json::to_vec(&manifest)?;
    let archive = Archive {
        manifest,
        manifest_sha256: hash(&index),
    };
    Ok(Package {
        exceptions: x,
        archive,
        page,
        index,
    })
}

pub(crate) fn save(file: &Path, exceptions: &Path, dir: &Path) -> Result<Archive> {
    let raw = storage::read(file, MAX_BYTES)?;
    let exc = storage::read(exceptions, MAX_BYTES)?;
    let p = prepare(&raw, &exc, VERSION, None)?;
    storage::new_dir(dir)?;
    storage::write_new(&dir.join(RULES), &raw)?;
    storage::write_new(&dir.join(EXCEPTIONS), &exc)?;
    storage::write_new(&dir.join(PAGE), p.page.as_bytes())?;
    storage::write_new(&dir.join(INDEX), &p.index)?;
    storage::sync_dir(dir)?;
    restore(dir, &p.archive.manifest_sha256)
}

pub(crate) fn restore(dir: &Path, pin: &str) -> Result<Archive> {
    Ok(open(dir, pin)?.0)
}

// Return the same bytes whose digest was verified, never reopen a named file.
pub(super) fn open(dir: &Path, pin: &str) -> Result<(Archive, Vec<u8>)> {
    let (archive, raw, _) = open_with_exceptions(dir, pin)?;
    Ok((archive, raw))
}

pub(super) fn open_with_exceptions(
    dir: &Path,
    pin: &str,
) -> Result<(Archive, Vec<u8>, Exceptions)> {
    let mut expected = BTreeSet::from(MEMBERS);
    for entry in storage::entries(dir)? {
        ensure(
            entry?
                .file_name()
                .to_str()
                .is_some_and(|s| expected.remove(s)),
            "Unexpected file in the package",
        )?;
    }
    ensure(expected.is_empty(), "Incomplete package")?;
    let index = storage::read(&dir.join(INDEX), 8192)?;
    ensure(
        hash(&index).eq_ignore_ascii_case(pin),
        "Manifest checksum is different",
    )?;
    // Only the producer label is needed. Compare the entire canonical byte
    // stream below, including all counts, field names, schema and ordering.
    let json: serde_json::Value = serde_json::from_slice(&index)
        .map_err(|_| crate::Error::Invalid("Invalid definition manifest".into()))?;
    let producer = json["settings"]["producer_version"].as_str().unwrap_or("");
    ensure(
        crate::lab_revision(producer)? >= crate::lab_revision("0.1.0-lab.308")?,
        "Version without package support",
    )?;
    let raw = storage::read(&dir.join(RULES), MAX_BYTES)?;
    let exc = storage::read(&dir.join(EXCEPTIONS), MAX_BYTES)?;
    // The page of an older package is bound by its recorded SHA-256 only.
    let kept = (crate::lab_revision(producer)? < crate::CURRENT_PAGES)
        .then(|| -> Result<String> {
            String::from_utf8(storage::read(&dir.join(PAGE), 1024 * 1024)?)
                .map_err(|_| crate::Error::Invalid("The report page is not UTF-8".into()))
        })
        .transpose()?;
    let p = prepare(&raw, &exc, producer, kept)?;
    ensure(p.index == index, "Manifest does not match the definitions")?;
    ensure(
        storage::read(&dir.join(PAGE), p.page.len())? == p.page.as_bytes(),
        "Definition report does not match",
    )?;
    Ok((p.archive, raw, p.exceptions))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    const SAMPLE: &[u8] = include_bytes!("../../rules/indicators/sample.json");
    const EXC: &[u8] = include_bytes!("../../rules/indicators/exceptions.json");

    #[test]
    fn exceptions_bind_exact_rules_and_copy() {
        let c = check(SAMPLE).unwrap();
        let base: Value = serde_json::from_slice(EXC).unwrap();
        let valid = |v: &Value| validate(&serde_json::to_vec(v).unwrap(), &c).is_ok();
        assert!(valid(&base));
        let mut v = base.clone();
        let e = &base["exceptions"][0];
        v["exceptions"] = json!([]);
        assert!(valid(&v));
        v["exceptions"] = json!([e, e]);
        assert!(!valid(&v));
        v["exceptions"][1]["reason"] = json!("inny powód");
        assert!(!valid(&v));
        v["exceptions"][1]["rule_id"] = json!("lab-name");
        assert!(valid(&v));
        v["exceptions"][1]["rule_id"] = e["rule_id"].clone();
        v["exceptions"][1]["copy_sha256"] = json!(hash(b"xyz"));
        assert!(valid(&v));
        for (k, bad) in [
            ("rule_id", json!("unknown")),
            ("copy_sha256", json!("A".repeat(64))),
            ("reason", json!("  ")),
            ("reason", json!("x".repeat(513))),
            ("from_unix", e["until_unix"].clone()),
            ("until_unix", json!(0)),
            ("until_unix", json!(253402300801u64)),
            ("other", json!(false)),
        ] {
            let mut v = base.clone();
            v["exceptions"][0][k] = bad;
            assert!(!valid(&v), "{k}");
        }
        let mut changed = SAMPLE.to_vec();
        changed.push(b' ');
        assert!(validate(EXC, &check(&changed).unwrap()).is_err());
    }

    #[test]
    fn exceptions_reject_ambiguous_shape_or_size() {
        let c = check(SAMPLE).unwrap();
        let base: Value = serde_json::from_slice(EXC).unwrap();
        let s = std::str::from_utf8(EXC).unwrap();
        for bad in [
            s.replacen('{', r#"{"id":"other","#, 1),
            s.replace("1.0.0", "1.00.0"),
            s.replace("lab-exceptions", ""),
            s.replace("indicator-exceptions/1", "indicator-exceptions/2"),
            s.replace("license_source", "license"),
            s.replace("rule_id", "unknown"),
            " ".repeat(MAX_BYTES + 1),
        ] {
            assert!(validate(bad.as_bytes(), &c).is_err());
        }
        let mut v = base.clone();
        let e = &base["exceptions"][0];
        v["exceptions"] = json!([[
            e["rule_id"],
            e["copy_sha256"],
            e["reason"],
            e["from_unix"],
            e["until_unix"]
        ]]);
        assert!(validate(&serde_json::to_vec(&v).unwrap(), &c).is_err());
        let rows: Vec<_>=(0..=1024).map(|i|json!({"rule_id":"lab-name","copy_sha256":format!("{i:064x}"),"reason":"lab","from_unix":0,"until_unix":1})).collect();
        v["exceptions"] = json!(rows);
        let all = serde_json::to_vec(&v).unwrap();
        assert!(all.len() < MAX_BYTES && validate(&all, &c).is_err());
        v["exceptions"].as_array_mut().unwrap().pop();
        assert!(validate(&serde_json::to_vec(&v).unwrap(), &c).is_ok());
    }
}
