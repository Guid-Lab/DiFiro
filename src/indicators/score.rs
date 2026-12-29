//! THOR-07. One pinned rule set, one local copy, one streaming pass.
use super::{
    Kind, archive, check,
    text::{First, Reason, guarded},
};
use crate::{Error, Result, storage};
use serde::Serialize;
use std::{io, path::Path};

struct Patterns<'a>(Vec<First<'a>>);
impl io::Write for Patterns<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        for search in &mut self.0 {
            search.write_all(data)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct Hit {
    pub id: String,
    pub kind: Kind,
    pub weight: u8,
    pub start: Option<usize>,
    pub end: Option<usize>,
}
#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    Checked {
        source_identity: String,
        bytes: usize,
        copy_sha256: String,
        hits: Vec<Hit>,
        score: u32,
        reached: bool,
    },
    NotChecked {
        reason: Reason,
        unchecked_bytes: Option<usize>,
    },
}

#[derive(Debug, Serialize)]
pub struct Filter {
    pub at_unix: u64,
    pub exceptions_sha256: String,
    pub id: String,
    pub version: String,
    pub kept: Vec<String>,
    pub suppressed: Vec<String>,
    pub score: u32,
    pub reached: bool,
}

#[derive(Debug, Serialize)]
pub struct Score {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_at_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<Filter>,
    pub schema: &'static str,
    pub manifest_sha256: String,
    pub rules_sha256: String,
    pub set_id: String,
    pub version: String,
    pub threshold: u8,
    pub rule_count: usize,
    pub source_path: String,
    pub file_name: String,
    pub buffer_limit: usize,
    pub buffer_required: usize,
    #[serde(flatten)]
    pub outcome: Outcome,
}

impl Score {
    pub fn status(&self) -> &'static str {
        match self.outcome {
            Outcome::Checked { .. } => "ok",
            Outcome::NotChecked { .. } => "not_checked",
        }
    }
    pub fn summary(&self) -> String {
        let mut body = format!(
            "Copy · {}\nRule set · {} v{} · {} rules · threshold {}\nRules SHA-256 · {}\nManifest SHA-256 · {}\nBuffers · required {} B, limit {} B\n",
            self.source_path,
            self.set_id,
            self.version,
            self.rule_count,
            self.threshold,
            self.rules_sha256,
            self.manifest_sha256,
            self.buffer_required,
            self.buffer_limit
        );
        match &self.outcome {
            Outcome::Checked {
                source_identity,
                bytes,
                copy_sha256,
                hits,
                score,
                reached,
            } => {
                let priority = if *reached {
                    "reached"
                } else {
                    "below threshold"
                };
                body.push_str(&format!("Object · {source_identity} · {bytes} B\nCopy SHA-256 · {copy_sha256}\nBefore exceptions · Score · {score} · review priority · {priority}\nHits · {} · bytes from zero, end exclusive\n",hits.len()));
                for hit in hits {
                    let location = match hit.kind {
                        Kind::Name => format!("name {}", self.file_name),
                        Kind::Sha256 => format!("SHA-256 [0, {bytes})"),
                        Kind::Text => {
                            format!("text [{}, {})", hit.start.unwrap(), hit.end.unwrap())
                        }
                    };
                    body.push_str(&format!("{} · {location} · +{}\n", hit.id, hit.weight));
                }
            }
            Outcome::NotChecked { reason, .. } => {
                let why = match reason {
                    Reason::BufferLimit => "buffer limit",
                    Reason::SizeLimit => "16 MiB exceeded",
                    Reason::ReadError => "read error",
                    Reason::RejectedInput => "source rejected",
                    Reason::ChangedInput => "consistency not confirmed",
                };
                body.push_str(&format!("Not checked · {why}. No score or priority.\n"));
            }
        }
        if let Some(f) = &self.filter {
            let priority = if f.reached {
                "reached"
            } else {
                "below threshold"
            };
            body.push_str(&format!("Exceptions · {} v{} · Unix UTC time {}\nExceptions SHA-256 · {}\nAfter exceptions · {} · review priority · {priority}\nRemaining ({}) · {}\nExcluded ({}) · {}\n",
            f.id,f.version,f.at_unix,f.exceptions_sha256,f.score,f.kept.len(),f.kept.join(", "),f.suppressed.len(),f.suppressed.join(", ")));
        } else if let Some(at) = self.requested_at_unix {
            body.push_str(&format!(
                "No exception evaluation for Unix UTC time {at}.\n"
            ));
        }
        body.push_str("The result does not determine whether the file is safe.");
        body
    }
}

pub(crate) fn score(
    dir: &Path,
    pin: &str,
    path: &Path,
    buffer_limit: usize,
    requested_at_unix: Option<u64>,
) -> Result<Score> {
    let (package, raw, exceptions) = archive::open_with_exceptions(dir, pin)?;
    let rules = check(&raw)?;
    evaluate(
        &package,
        &rules,
        &exceptions,
        path,
        buffer_limit,
        requested_at_unix,
        false,
    )
}

fn evaluate(
    package: &archive::Archive,
    rules: &super::Checked<'_>,
    exceptions: &archive::Exceptions,
    path: &Path,
    buffer_limit: usize,
    requested_at_unix: Option<u64>,
    in_list: bool,
) -> Result<Score> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Invalid("No copy name".into()))?;
    storage::windows_component(name)?;
    let mut source_path = path
        .to_str()
        .ok_or_else(|| Error::Invalid("Unreadable copy path".into()))?
        .to_owned();
    let texts = || rules.rules().filter(|r| r.kind == Kind::Text);
    let buffer_required = storage::STREAM_BUFFER
        + texts()
            .map(|r| r.value.len() * size_of::<usize>())
            .sum::<usize>();
    let outcome = guarded(
        path,
        buffer_required <= buffer_limit,
        |input| {
            source_path = input
                .bound_path()
                .to_str()
                .ok_or_else(|| Error::Invalid("Unreadable copy path".into()))?
                .to_owned();
            let source_identity = input.identity()?;
            let mut patterns = Patterns(texts().map(|r| First::new(r.value.as_bytes())).collect());
            let (bytes, copy_sha256) = input.fingerprint_into(&mut patterns)?;
            let mut offsets = patterns.0.into_iter().map(|p| p.offset);
            let mut hits = Vec::new();
            let mut score = 0u32;
            for rule in rules.rules() {
                let (start, end) = match rule.kind {
                    Kind::Name if name == rule.value => (None, None),
                    Kind::Sha256 if copy_sha256 == rule.value => (Some(0), Some(bytes)),
                    Kind::Text => {
                        let Some(pos) = offsets.next().expect("one search per text rule") else {
                            continue;
                        };
                        (Some(pos), Some(pos + rule.value.len()))
                    }
                    _ => continue,
                };
                score += u32::from(rule.weight);
                hits.push(Hit {
                    id: rule.id.clone(),
                    kind: rule.kind,
                    weight: rule.weight,
                    start,
                    end,
                });
            }
            Ok(Outcome::Checked {
                source_identity,
                bytes,
                copy_sha256,
                hits,
                score,
                reached: score >= u32::from(rules.threshold()),
            })
        },
        |reason, unchecked_bytes| Outcome::NotChecked {
            reason,
            unchecked_bytes,
        },
    );
    let outcome = match outcome {
        Err(Error::Invalid(_)) if in_list => Outcome::NotChecked {
            reason: Reason::RejectedInput,
            unchecked_bytes: None,
        },
        other => other?,
    };
    // Only the derived view is filtered. Preserve every original contribution.
    let filter = match (&outcome, requested_at_unix) {
        (
            Outcome::Checked {
                hits, copy_sha256, ..
            },
            Some(at_unix),
        ) => {
            let (id, version, sha) = package.exception_source();
            let mut kept = Vec::new();
            let mut suppressed = Vec::new();
            let mut score = 0u32;
            for hit in hits {
                if exceptions.suppresses(&hit.id, copy_sha256, at_unix) {
                    suppressed.push(hit.id.clone());
                } else {
                    kept.push(hit.id.clone());
                    score += u32::from(hit.weight);
                }
            }
            Some(Filter {
                at_unix,
                exceptions_sha256: sha.into(),
                id: id.into(),
                version: version.into(),
                kept,
                suppressed,
                score,
                reached: score >= u32::from(rules.threshold()),
            })
        }
        _ => None,
    };
    Ok(Score {
        requested_at_unix,
        filter,
        schema: if requested_at_unix.is_some() {
            "difiro.indicator-score/2"
        } else {
            "difiro.indicator-score/1"
        },
        manifest_sha256: package.manifest_sha256.clone(),
        rules_sha256: rules.sha256().into(),
        set_id: rules.id().into(),
        version: rules.version().into(),
        threshold: rules.threshold(),
        rule_count: rules.rules().len(),
        source_path,
        file_name: name.into(),
        buffer_limit,
        buffer_required,
        outcome,
    })
}

// THOR-09. A list is untrusted. Resolve only single names next to the list,
// never expand globs, follow paths supplied by the list, or walk a directory.
#[derive(Debug, Serialize)]
pub struct Accounting {
    pub schema: &'static str,
    pub list_path: String,
    pub list_sha256: String,
    pub list_json: String,
    pub checked: usize,
    pub skipped: usize,
    pub hits: usize,
    pub visible: usize,
    pub priority: usize,
    pub rows: Vec<Score>,
}

impl Accounting {
    pub fn status(&self) -> &'static str {
        if self.skipped == 0 {
            "ok"
        } else {
            "incomplete"
        }
    }
    pub fn summary(&self) -> String {
        let mut body = format!(
            "Items · {} · evaluated {} · skipped {}\nHits · {} · after exceptions {} · copies at or above threshold {}\nList · {}\nList SHA-256 · {}\nNo hits does not confirm safety. Each item reflects the moment it was read.\n",
            self.rows.len(),
            self.checked,
            self.skipped,
            self.hits,
            self.visible,
            self.priority,
            self.list_path,
            self.list_sha256
        );
        for (i, row) in self.rows.iter().enumerate() {
            body.push_str(&format!("\n{}. {}\n", i + 1, row.summary()));
        }
        body
    }
}

pub(crate) fn account(
    dir: &Path,
    pin: &str,
    list: &Path,
    limit: usize,
    at: u64,
) -> Result<Accounting> {
    let input = storage::input(list, 16 * 1024)?;
    let path = input.bound_path().to_owned();
    let raw = input.read()?;
    let names: Vec<String> = serde_json::from_slice(&raw)?;
    crate::ensure(
        (1..=16).contains(&names.len()),
        "The list requires 1 to 16 names",
    )?;
    let mut seen = std::collections::BTreeSet::new();
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        seen.insert(name.to_uppercase());
    }
    for name in &names {
        storage::windows_component(name)?;
        crate::ensure(
            !name.contains(['/', '\\']) && seen.insert(name.to_uppercase()),
            "The list contains a path, its own name, or a duplicate",
        )?;
    }
    let (package, bytes, exceptions) = archive::open_with_exceptions(dir, pin)?;
    let rules = check(&bytes)?;
    let mut result = Accounting {
        schema: "difiro.indicator-account/1",
        list_path: path
            .to_str()
            .ok_or_else(|| Error::Invalid("Unreadable list path".into()))?
            .into(),
        list_sha256: crate::hash(&raw),
        list_json: String::from_utf8(raw)
            .map_err(|_| Error::Invalid("The list requires UTF-8".into()))?,
        checked: 0,
        skipped: 0,
        hits: 0,
        visible: 0,
        priority: 0,
        rows: Vec::with_capacity(names.len()),
    };
    for name in names {
        let copy = path.with_file_name(name);
        let row = evaluate(&package, &rules, &exceptions, &copy, limit, Some(at), true)?;
        match (&row.outcome, &row.filter) {
            (Outcome::Checked { hits, .. }, Some(filter)) => {
                result.checked += 1;
                result.hits += hits.len();
                result.visible += filter.kept.len();
                result.priority += usize::from(filter.reached);
            }
            (Outcome::NotChecked { .. }, None) => result.skipped += 1,
            _ => return Err(Error::Invalid("Inconsistent exception evaluation".into())),
        }
        result.rows.push(row);
    }
    Ok(result)
}
