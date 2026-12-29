//! THOR-04. Compare a local synthetic copy against two independent classes
//! of indicators. A matching name is never evidence of matching bytes.
use super::{Kind, archive, check};
use crate::{Result, ensure, storage};
use serde::Serialize;
use std::path::Path;

pub const MAX_COPY: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub schema: &'static str,
    pub manifest_sha256: String,
    pub rules_sha256: String,
    pub set_id: String,
    pub version: String,
    pub file_name: String,
    pub bytes: usize,
    pub copy_sha256: String,
    pub names_checked: usize,
    pub hashes_checked: usize,
    pub texts_out_of_scope: usize,
    pub name_match: Option<String>,
    pub hash_match: Option<String>,
}

impl Comparison {
    pub fn summary(&self) -> String {
        format!(
            "Copy · {} · {} B\nSHA-256 · {}\nRule set · {} v{} · SHA-256 {}\nManifest SHA-256 · {}\nName from the provided path (exact) · {} · checked {}\nWhole copy checksum · {} · checked {}\nNot evaluated: text rules ({}), threshold, and exceptions. The result does not determine whether the file is safe.",
            self.file_name,
            self.bytes,
            self.copy_sha256,
            self.set_id,
            self.version,
            self.rules_sha256,
            self.manifest_sha256,
            self.name_match.as_deref().unwrap_or("no match"),
            self.names_checked,
            self.hash_match.as_deref().unwrap_or("no match"),
            self.hashes_checked,
            self.texts_out_of_scope
        )
    }
}

pub(crate) fn compare(dir: &Path, pin: &str, path: &Path) -> Result<Comparison> {
    let (_, raw) = archive::open(dir, pin)?;
    let rules = check(&raw)?;
    ensure(
        rules.rules().any(|rule| rule.kind != Kind::Text),
        "No name or checksum rules",
    )?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| crate::Error::Invalid("No copy name".into()))?;
    storage::windows_component(name)?;
    let (bytes, copy_sha256) = storage::fingerprint(path, MAX_COPY)?;
    let mut r = Comparison {
        schema: "difiro.indicator-comparison/1",
        manifest_sha256: pin.to_ascii_lowercase(),
        rules_sha256: rules.sha256().into(),
        set_id: rules.id().into(),
        version: rules.version().into(),
        file_name: name.into(),
        bytes,
        copy_sha256,
        names_checked: 0,
        hashes_checked: 0,
        texts_out_of_scope: 0,
        name_match: None,
        hash_match: None,
    };
    for rule in rules.rules() {
        match rule.kind {
            Kind::Name => {
                r.names_checked += 1;
                if name == rule.value {
                    r.name_match = Some(rule.id.clone());
                }
            }
            Kind::Sha256 => {
                r.hashes_checked += 1;
                if r.copy_sha256 == rule.value {
                    r.hash_match = Some(rule.id.clone());
                }
            }
            Kind::Text => r.texts_out_of_scope += 1,
        }
    }
    Ok(r)
}
