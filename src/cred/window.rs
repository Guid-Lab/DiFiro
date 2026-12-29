//! CRED-04. Credential Manager entries written in the incident window,
//! marked by a versioned rule set. A hit is a hint, never a verdict.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

use super::live::{LiveReport, SCHEMA as LIVE_SCHEMA};
use super::{MODE, refuse};
use crate::Result;
use crate::evtx::hex;
use crate::evtx::window::{Bound, window};
use crate::hive::search::glob;
use crate::rule_metadata::{id_ok, version_ok};

pub const SCHEMA: &str = "difiro.cred-window/1";
pub const RULES_SCHEMA: &str = "difiro.cred-rules/1";
const RULES_LIMIT: usize = 1 << 20;
const RULES_MAX: usize = 1000;
const LIVE_LIMIT: usize = 16 << 20;
const NOTE: &str = "A hit is a clue to check, not an assessment or proof that the credential was used. An entry outside the time window gives no hit, even if it matches a rule. Window: start inclusive, end exclusive.";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub description: String,
    /// Glob over the target name, `*` and `?`, without case.
    pub target: String,
    /// CRED_TYPE_* numbers; empty means every type.
    #[serde(default)]
    pub kinds: Vec<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub schema: String,
    pub id: String,
    pub version: String,
    pub license_source: String,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesUsed {
    pub id: String,
    pub version: String,
    pub license_source: String,
    pub rules: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hint {
    /// Always "clue".
    pub meaning: &'static str,
    pub rule: String,
    pub description: String,
    pub rules_id: String,
    pub rules_version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub target: String,
    pub kind: u32,
    pub last_written_utc: String,
    pub last_written_filetime: String,
    pub in_window: bool,
    pub hints: Vec<Hint>,
}

#[derive(Debug, Serialize)]
pub struct WindowReport {
    pub schema: &'static str,
    pub mode: &'static str,
    /// live or file.
    pub input: &'static str,
    pub input_sha256: Option<String>,
    pub from: Bound,
    pub to: Bound,
    pub rules: RulesUsed,
    pub state: &'static str,
    pub entries: Vec<Candidate>,
    pub in_window: usize,
    pub hits: usize,
    pub note: &'static str,
}

/// The fields of an entry that the rules need.
#[derive(Debug, Clone, Deserialize)]
pub struct Input {
    pub target: String,
    pub kind: u32,
    pub last_written_utc: String,
    pub last_written_filetime: String,
}

impl From<&LiveReport> for Vec<Input> {
    fn from(r: &LiveReport) -> Self {
        r.entries
            .iter()
            .map(|e| Input {
                target: e.target.clone(),
                kind: e.kind,
                last_written_utc: e.last_written_utc.clone(),
                last_written_filetime: e.last_written_filetime.clone(),
            })
            .collect()
    }
}

pub fn parse_rules(bytes: &[u8]) -> Result<(RuleSet, String)> {
    let bad = |d: &str| refuse("cred_rules_format", d);
    let set: RuleSet = serde_json::from_slice(bytes).map_err(|e| bad(&e.to_string()))?;
    if set.schema != RULES_SCHEMA {
        return Err(bad("schema"));
    }
    if !id_ok(&set.id) {
        return Err(bad("id"));
    }
    if !version_ok(&set.version) {
        return Err(bad("version"));
    }
    if set.license_source.trim().is_empty() {
        return Err(bad("license_source"));
    }
    if set.rules.is_empty() || set.rules.len() > RULES_MAX {
        return Err(bad("rules"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for r in &set.rules {
        if !id_ok(&r.id) || !seen.insert(&r.id) {
            return Err(bad(&format!("rule id {}", r.id)));
        }
        if r.target.is_empty() || r.description.trim().is_empty() {
            return Err(bad(&format!("rule {}", r.id)));
        }
        if r.kinds.iter().any(|k| !(1..=6).contains(k)) {
            return Err(bad(&format!("type in rule {}", r.id)));
        }
    }
    Ok((set, hex(&Sha256::digest(bytes))))
}

/// Entries of a saved cred-live result, alone or inside the CLI reply.
pub fn parse_saved(bytes: &[u8]) -> Result<Vec<Input>> {
    let bad = |d: String| refuse("cred_input_schema", &d);
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| bad(e.to_string()))?;
    let r = v.get("result").unwrap_or(&v);
    if r.get("schema").and_then(|s| s.as_str()) != Some(LIVE_SCHEMA) {
        return Err(bad("schema".into()));
    }
    let entries = r.get("entries").cloned().unwrap_or_default();
    serde_json::from_value(entries).map_err(|e| bad(e.to_string()))
}

pub fn report_with(
    entries: &[Input],
    (from, to): (Bound, Bound),
    (set, sha256): (RuleSet, String),
    input: (&'static str, Option<String>),
) -> Result<WindowReport> {
    let mut out = Vec::new();
    for e in entries {
        let t: u64 = e
            .last_written_filetime
            .parse()
            .map_err(|_| refuse("cred_input_schema", "last_written_filetime"))?;
        let in_window = from.ticks <= t && t < to.ticks;
        let hints = set
            .rules
            .iter()
            .filter(|r| in_window && (r.kinds.is_empty() || r.kinds.contains(&e.kind)))
            .filter(|r| glob(&r.target, &e.target))
            .map(|r| Hint {
                meaning: "clue",
                rule: r.id.clone(),
                description: r.description.clone(),
                rules_id: set.id.clone(),
                rules_version: set.version.clone(),
            })
            .collect();
        out.push(Candidate {
            target: e.target.clone(),
            kind: e.kind,
            last_written_utc: e.last_written_utc.clone(),
            last_written_filetime: e.last_written_filetime.clone(),
            in_window,
            hints,
        });
    }
    Ok(WindowReport {
        schema: SCHEMA,
        mode: MODE,
        input: input.0,
        input_sha256: input.1,
        from,
        to,
        rules: RulesUsed {
            rules: set.rules.len(),
            id: set.id,
            version: set.version,
            license_source: set.license_source,
            sha256,
        },
        state: "ok",
        in_window: out.iter().filter(|e| e.in_window).count(),
        hits: out.iter().filter(|e| !e.hints.is_empty()).count(),
        entries: out,
        note: NOTE,
    })
}

/// CRED-04 on the running Windows or on a saved cred-live result.
pub fn report(from: &str, to: &str, rules: &Path, saved: Option<&Path>) -> Result<WindowReport> {
    let bounds = window(from, to)?;
    let set = parse_rules(&crate::storage::read(rules, RULES_LIMIT)?)?;
    let (entries, input) = match saved {
        Some(p) => {
            let b = crate::storage::read(p, LIVE_LIMIT)?;
            let sha = hex(&Sha256::digest(&b));
            (parse_saved(&b)?, ("file", Some(sha)))
        }
        None => ((&super::live::report()?).into(), ("live", None)),
    };
    report_with(&entries, bounds, set, input)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"{"schema":"difiro.cred-rules/1","id":"lab","version":"1.0.0",
        "license_source":"test","rules":[
        {"id":"rdp","description":"Pulpit zdalny","target":"termsrv/*","kinds":[1,2]},
        {"id":"all","description":"Wszystko","target":"*lab-a*"}]}"#;

    fn run(from: &str, to: &str) -> WindowReport {
        let live = super::super::live::report_with(super::super::live::sample(), 0);
        let saved = serde_json::to_vec(&live).unwrap();
        report_with(
            &parse_saved(&saved).unwrap(),
            window(from, to).unwrap(),
            parse_rules(RULES.as_bytes()).unwrap(),
            ("file", None),
        )
        .unwrap()
    }

    #[test]
    fn only_entries_in_the_window_get_a_hint_with_the_rule_version() {
        let r = run("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z");
        assert_eq!((r.entries.len(), r.in_window, r.hits), (2, 1, 1));
        let hit = r.entries.iter().find(|e| !e.hints.is_empty()).unwrap();
        assert_eq!(hit.target, "TERMSRV/lab-b");
        let h = &hit.hints[0];
        assert_eq!(
            (h.meaning, h.rule.as_str(), h.rules_version.as_str()),
            ("clue", "rdp", "1.0.0")
        );
        // The end is exclusive.
        let r = run("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z");
        assert_eq!((r.in_window, r.hits), (0, 0));
    }

    #[test]
    fn incomplete_rules_and_foreign_input_are_refused() {
        for (from, to) in [
            (r#""version":"1.0.0""#, r#""version":"1""#),
            (r#""license_source":"test""#, r#""license_source":" ""#),
            ("cred-rules/1", "cred-rules/2"),
            (r#""id":"all""#, r#""id":"rdp""#),
            ("[1,2]", "[9]"),
            (r#""id":"lab""#, r#""id":"lab","x":1"#),
        ] {
            let e = parse_rules(RULES.replacen(from, to, 1).as_bytes()).unwrap_err();
            assert!(e.to_string().contains("cred_rules_format"), "{to}: {e}");
        }
        let e = parse_saved(br#"{"schema":"inny","entries":[]}"#).unwrap_err();
        assert!(e.to_string().contains("cred_input_schema"));
        assert!(parse_saved(br#"{"schema":"difiro.cred-live/1"}"#).is_err());
    }
}
