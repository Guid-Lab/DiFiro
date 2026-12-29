//! THOR-01. Validate the entire declaration before making any rule available.
//! No file access, external lookups, pattern engine or evaluation here.
pub(crate) mod archive;
pub(crate) mod compare;
pub(crate) mod score;
pub(crate) mod text;
use crate::rule_metadata::{id_ok, version_ok};
use crate::{Result, digest, ensure, hash, modules::object};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const SCHEMA: &str = "difiro.indicators/1";
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_RULES: usize = 256;

#[derive(Debug, Serialize, Deserialize, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Name,
    Sha256,
    Text,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub kind: Kind,
    pub value: String,
    pub weight: u8,
}

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct Named<T>(
    #[serde(
        deserialize_with = "object",
        bound(deserialize = "T: Deserialize<'de>")
    )]
    T,
);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    schema: String,
    id: String,
    version: String,
    license_source: String,
    threshold: u8,
    rules: Vec<Named<Rule>>,
}

/// Keep the exact input, including whitespace, alongside the typed rules.
pub struct Checked<'a> {
    definition: Definition,
    original: &'a [u8],
    sha256: String,
}

impl Checked<'_> {
    pub fn id(&self) -> &str {
        &self.definition.id
    }
    pub fn version(&self) -> &str {
        &self.definition.version
    }
    pub fn license_source(&self) -> &str {
        &self.definition.license_source
    }
    pub fn threshold(&self) -> u8 {
        self.definition.threshold
    }
    pub fn rules(&self) -> impl ExactSizeIterator<Item = &Rule> {
        self.definition.rules.iter().map(|record| &record.0)
    }
    pub fn original(&self) -> &[u8] {
        self.original
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// THOR-02. Change one value without changing the rule identity, type or weight.
/// Consume the source model, the caller validates the serialized candidate before writing.
pub(crate) fn revise(c: Checked<'_>, version: &str, rule_id: &str, value: &str) -> Result<Vec<u8>> {
    let mut d = c.definition;
    // Both sides use canonical decimal components of at most nine digits.
    fn components(v: &str) -> impl Iterator<Item = (usize, &str)> {
        v.split('.').map(|n| (n.len(), n))
    }
    ensure(
        version_ok(version) && components(version).cmp(components(&d.version)).is_gt(),
        "A newer X.Y.Z version is required",
    )?;
    let rule = d
        .rules
        .iter_mut()
        .find(|r| r.0.id == rule_id)
        .ok_or_else(|| crate::Error::Invalid("Specified rule not found".into()))?;
    ensure(rule.0.value != value, "Rule value unchanged")?;
    ensure(value.len() <= 1024, "Rule value too long")?;
    rule.0.value = value.into();
    d.version = version.into();
    let mut raw = serde_json::to_vec(&d)?;
    raw.push(b'\n');
    Ok(raw)
}

fn plain(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

pub fn check(raw: &[u8]) -> Result<Checked<'_>> {
    ensure(raw.len() <= MAX_BYTES, "Rule set exceeds 256 KiB")?;
    let Named(definition): Named<Definition> = serde_json::from_slice(raw).map_err(|e| {
        // User-supplied keys and values do not belong in diagnostics.
        crate::Error::Invalid(format!(
            "Invalid rule set format (row {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
    let d = &definition;
    ensure(d.schema == SCHEMA, "Unsupported indicator schema")?;
    ensure(id_ok(&d.id), "Invalid rule set identifier")?;
    ensure(version_ok(&d.version), "Rule set version X.Y.Z is required")?;
    ensure(
        plain(&d.license_source, 1024),
        "License source missing or invalid",
    )?;
    ensure(
        (1..=100).contains(&d.threshold),
        "Threshold out of range 1–100",
    )?;
    ensure(
        (1..=MAX_RULES).contains(&d.rules.len()),
        "The rule set requires 1 to 256 rules",
    )?;
    let mut ids = BTreeSet::new();
    let mut values = BTreeSet::new();
    for Named(rule) in &d.rules {
        ensure(
            id_ok(&rule.id) && ids.insert(&rule.id),
            "Invalid or repeated rule identifier",
        )?;
        ensure(
            (1..=100).contains(&rule.weight),
            "Weight out of range 1–100",
        )?;
        let s = &rule.value;
        let valid = match rule.kind {
            Kind::Sha256 => digest(s),
            Kind::Name => {
                plain(s, 255)
                    && !s.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
                    && !s.ends_with(['.', ' '])
            }
            Kind::Text => plain(s, 1024),
        };
        ensure(valid, "Invalid indicator value")?;
        ensure(values.insert((&rule.kind, s)), "Repeated indicator")?;
    }
    Ok(Checked {
        definition,
        original: raw,
        sha256: hash(raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    const SAMPLE: &str = include_str!("../rules/indicators/sample.json");

    #[test]
    fn exact_source_and_typed_rules() {
        let c = check(SAMPLE.as_bytes()).unwrap();
        assert_eq!(
            (c.id(), c.version(), c.threshold()),
            ("difiro-lab", "1.0.0", 60)
        );
        assert!(c.license_source().contains("DiFiro"));
        assert_eq!(c.rules().len(), 3);
        assert_eq!(c.rules().last().unwrap().value, hash(b"abc"));
        assert_eq!(c.original(), SAMPLE.as_bytes());
        assert_ne!(
            c.sha256(),
            check(SAMPLE.trim().as_bytes()).unwrap().sha256()
        );
    }

    fn reject(edit: impl FnOnce(&mut Value)) {
        let mut v: Value = serde_json::from_str(SAMPLE).unwrap();
        edit(&mut v);
        assert!(check(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn reject_missing_origin_ambiguous_shape_and_duplicates() {
        for key in [
            "schema",
            "id",
            "version",
            "license_source",
            "threshold",
            "rules",
        ] {
            reject(|v| {
                v.as_object_mut().unwrap().remove(key);
            });
        }
        reject(|v| v["license_source"] = json!(" \t"));
        reject(|v| v["version"] = json!("1.02.3"));
        reject(|v| v["schema"] = json!("difiro.indicators/2"));
        reject(|v| v["rules"][0] = json!(["a", "name", "a", 20]));
        reject(|v| v["rules"][1]["id"] = json!("lab-name"));
        reject(|v| v["rules"][1]["extra"] = json!(true));
        reject(|v| v["rules"][2]["kind"] = json!("unknown"));
        reject(|v| {
            v["rules"][1] = v["rules"][0].clone();
            v["rules"][1]["id"] = json!("other");
        });
        for key in ["threshold", "weight"] {
            let duplicate = SAMPLE.replacen(
                &format!("\"{key}\":"),
                &format!("\"{key}\":1,\"{key}\":"),
                1,
            );
            assert!(check(duplicate.as_bytes()).is_err());
        }
    }

    #[test]
    fn rule_count_and_diagnostics() {
        let mut v: Value = serde_json::from_str(SAMPLE).unwrap();
        v["rules"] = Value::Array(
            (0..=MAX_RULES)
                .map(|i| {
                    json!({
                        "id":format!("r{i}"),"kind":"text","value":format!("item{i}"),"weight":1
                    })
                })
                .collect(),
        );
        assert!(check(&serde_json::to_vec(&v).unwrap()).is_err());
        v["rules"].as_array_mut().unwrap().pop();
        assert_eq!(
            check(&serde_json::to_vec(&v).unwrap())
                .unwrap()
                .rules()
                .len(),
            MAX_RULES
        );
        v["rules"][0]["kind"] = json!("PRIVATE_TEST_MARKER");
        let raw = serde_json::to_vec(&v).unwrap();
        let Err(error) = check(&raw) else {
            panic!("unknown kind accepted")
        };
        assert!(!error.to_string().contains("PRIVATE_TEST_MARKER"));
    }

    #[test]
    fn reject_invalid_literals_and_limits() {
        for name in ["..", "dir\\a", "a:b", "a?", "file.", "foo/abc"] {
            reject(|v| v["rules"][0]["value"] = json!(name));
        }
        reject(|v| v["rules"][2]["value"] = json!("f".repeat(63)));
        reject(|v| v["rules"][1]["value"] = json!("abc\0"));
        reject(|v| v["rules"][1]["value"] = json!("x".repeat(1025)));
        reject(|v| v["threshold"] = json!(101));
        reject(|v| v["rules"][0]["weight"] = json!(0));
        reject(|v| v["rules"] = json!([]));
        let mut raw = SAMPLE.as_bytes().to_vec();
        raw.resize(MAX_BYTES, b' ');
        assert!(check(&raw).is_ok());
        raw.push(b' ');
        assert!(check(&raw).is_err());
    }
}
