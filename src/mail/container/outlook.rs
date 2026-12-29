//! MAIL-06. Compare a supplied, pseudonymised Outlook Stores observation
//! with a separately anchored DiFiro byte package. Never open the original.
use super::{Serialize, inspect_as};
use crate::{Error, Result, digest, ensure, hash, mail::Inspection, storage};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: String,
    host_sha256: String,
    profile_name_sha256: String,
    file_path_sha256: String,
    application_version: String,
}

#[derive(Debug, Serialize)]
pub(super) struct Comparison {
    manifest_sha256: String,
    plan_sha256: String,
    observation_source: String,
    observation_sha256: String,
    observation: Observation,
    host_matches: bool,
    path_matches: bool,
    result: &'static str,
}

fn parse(data: &[u8]) -> Result<Observation> {
    // Do not echo arbitrary field names or values from a rejected observation.
    let item: Observation = serde_json::from_slice(data)
        .map_err(|_| Error::Invalid("Invalid Outlook observation format".into()))?;
    let version = &item.application_version;
    let empty = hash(b"");
    ensure(
        item.schema == "difiro.outlook-store/1"
            && [
                &item.host_sha256,
                &item.profile_name_sha256,
                &item.file_path_sha256,
            ]
            .iter()
            .all(|v| digest(v) && **v != empty)
            && (2..=4).contains(&version.split('.').count())
            && version
                .split('.')
                .all(|c| (1..=5).contains(&c.len()) && c.bytes().all(|n| n.is_ascii_digit())),
        "Invalid Outlook observation fields",
    )?;
    Ok(item)
}

impl Comparison {
    pub(super) fn summary(&self) -> String {
        format!(
            "\nClassic Outlook · {} · version stated in the observation {}\nProfile name SHA-256 · {}\nObservation SHA-256 · {}\nPackage manifest SHA-256 · {}\nComparison of computer and path declarations. Installation, use, and file identity at observation time not confirmed.",
            self.result,
            self.observation.application_version,
            self.observation.profile_name_sha256,
            self.observation_sha256,
            self.manifest_sha256
        )
    }
}

pub(crate) fn compare(
    dir: &Path,
    package: crate::Outcome,
    record: &Path,
    sum: &str,
) -> Result<Inspection> {
    let input = storage::input(record, 4096)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "Outlook observation SHA-256 does not match",
    )?;
    let observation = parse(&data)?;
    let plan = package.plan;
    let manifest = package.manifest;
    let original = Path::new(&plan.source_name);
    ensure(
        plan.bytes_only()
            && original
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("pst") || x.eq_ignore_ascii_case("ost")),
        "A file-bytes-v1 package for PST or OST is required",
    )?;
    let mut store = inspect_as(&dir.join("source.bin"), original)?;
    ensure(
        store.bytes == manifest.bytes && store.sha256 == manifest.readback_sha256,
        "Copy changed after the package check",
    )?;
    // Exact UTF-8 comparison. No basename fallback, path resolution or case folding.
    let path = manifest
        .source_path
        .strip_prefix(r"\\?\")
        .unwrap_or(&manifest.source_path);
    let path_matches = hash(path.as_bytes()) == observation.file_path_sha256;
    let host_matches = hash(plan.host.as_bytes()) == observation.host_sha256;
    let result = match (host_matches, path_matches, store.pff.is_some()) {
        (false, _, _) => "host_conflict",
        (_, false, _) => "path_conflict",
        (_, _, false) => "store_unresolved",
        _ => "declared_host_and_path_match",
    };
    store.schema = "difiro.mail-container/9";
    store.outlook = Some(Comparison {
        manifest_sha256: package.manifest_sha256,
        plan_sha256: manifest.plan_sha256,
        observation_source,
        observation_sha256: sum.into(),
        observation,
        host_matches,
        path_matches,
        result,
    });
    Ok(Inspection::Container(Box::new(store)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reject_unsafe_or_ambiguous_observation() {
        let v = json!({"schema":"difiro.outlook-store/1","host_sha256":hash(b"lab"),
            "file_path_sha256":hash(b"store"),"profile_name_sha256":hash(b"test"),
            "application_version":"16.0.0000.1"});
        let raw = v.to_string();
        assert_eq!(
            parse(raw.as_bytes()).unwrap().application_version,
            "16.0.0000.1"
        );
        for (key, value) in [
            ("schema", "difiro.outlook-store/2"),
            ("host_sha256", "lab"),
            ("extra", "HIDDEN"),
            ("application_version", "HIDDEN"),
            ("application_version", "16..1"),
            ("application_version", "16.123456"),
            ("file_path_sha256", &hash(b"")),
            ("profile_name_sha256", &hash(b"").to_uppercase()),
        ] {
            let mut item = v.clone();
            item[key] = value.into();
            let e = parse(item.to_string().as_bytes()).unwrap_err();
            assert!(!e.to_string().contains("HIDDEN"));
        }
        let duplicate = raw.replacen('{', r#"{"application_version":"16.0","#, 1);
        assert!(parse(duplicate.as_bytes()).is_err());
    }
}
