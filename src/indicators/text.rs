//! THOR-05. One literal UTF-8 byte sequence in one bound copy.
use super::{Kind, archive, check, compare::MAX_COPY};
use crate::{Error, Result, storage};
use serde::Serialize;
use std::{io, path::Path};

/// KMP. Retain the length of the matching prefix between reads, even if a
/// block ends inside a UTF-8 character. No copy content is retained.
pub(super) struct First<'a> {
    pattern: &'a [u8],
    fallback: Vec<usize>,
    prefix: usize,
    seen: usize,
    pub(super) offset: Option<usize>,
}

impl<'a> First<'a> {
    pub(super) fn new(pattern: &'a [u8]) -> Self {
        debug_assert!(!pattern.is_empty()); // validated text rule
        let mut fallback = vec![0; pattern.len()];
        for i in 1..pattern.len() {
            let mut j = fallback[i - 1];
            while j > 0 && pattern[i] != pattern[j] {
                j = fallback[j - 1];
            }
            fallback[i] = j + usize::from(pattern[i] == pattern[j]);
        }
        Self {
            pattern,
            fallback,
            prefix: 0,
            seen: 0,
            offset: None,
        }
    }
}
impl io::Write for First<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.offset.is_none() {
            for &byte in data {
                self.seen += 1;
                while self.prefix > 0 && byte != self.pattern[self.prefix] {
                    self.prefix = self.fallback[self.prefix - 1];
                }
                if byte == self.pattern[self.prefix] {
                    self.prefix += 1;
                    if self.prefix == self.pattern.len() {
                        self.offset = Some(self.seen - self.prefix);
                        break;
                    }
                }
            }
        }
        // Keep hashing and validating the remainder, including after a hit.
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct TextComparison {
    pub schema: &'static str,
    pub manifest_sha256: String,
    pub rules_sha256: String,
    pub set_id: String,
    pub version: String,
    pub rule_id: String,
    pub pattern_bytes: usize,
    pub file_name: String,
    pub buffer_limit: usize,
    pub buffer_required: usize,
    #[serde(flatten)]
    pub outcome: Outcome,
}

pub const MAX_BUFFER: usize = storage::STREAM_BUFFER + 1024 * size_of::<usize>();

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    Checked {
        bytes: usize,
        copy_sha256: String,
        first_offset: Option<usize>,
    },
    NotChecked {
        reason: Reason,
        unchecked_bytes: Option<usize>,
    },
}
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    BufferLimit,
    ReadError,
    SizeLimit,
    ChangedInput,
    RejectedInput,
}

impl TextComparison {
    pub fn status(&self) -> &'static str {
        match self.outcome {
            Outcome::Checked { .. } => "ok",
            Outcome::NotChecked { .. } => "not_checked",
        }
    }
    pub fn summary(&self) -> String {
        let decision = match &self.outcome {
            Outcome::Checked {
                bytes,
                copy_sha256,
                first_offset,
            } => {
                let found = first_offset.map_or_else(
                    || "no match".into(),
                    |n| format!("first byte {n} (from zero)"),
                );
                format!("{found}\nSize · {bytes} B\nSHA-256 · {copy_sha256}")
            }
            Outcome::NotChecked {
                reason,
                unchecked_bytes,
            } => {
                let why = match reason {
                    Reason::BufferLimit => "buffer limit",
                    Reason::ReadError => "read error",
                    Reason::SizeLimit => "16 MiB exceeded",
                    Reason::RejectedInput => "source rejected",
                    Reason::ChangedInput => "consistency not confirmed",
                };
                let size =
                    unchecked_bytes.map_or_else(|| "unknown size".into(), |n| format!("{n} B"));
                format!("Not checked · {why}. No evaluation of the whole copy ({size}).")
            }
        };
        format!(
            "UTF-8 text · {} · {} B · {decision}\nCopy · {}\nRead and rule buffers · required {} B, limit {} B\nRule set · {} v{} · SHA-256 {}\nManifest SHA-256 · {}\nOne rule, exact bytes. No threshold or exceptions. The result does not determine whether the file is safe.",
            self.rule_id,
            self.pattern_bytes,
            self.file_name,
            self.buffer_required,
            self.buffer_limit,
            self.set_id,
            self.version,
            self.rules_sha256,
            self.manifest_sha256
        )
    }
}

// THOR-06/07. Reject before allocating the read block and KMP tables.
// Only publish provisional matches after the final identity and size checks.
pub(super) fn guarded<T>(
    path: &Path,
    enough: bool,
    read: impl FnOnce(storage::Input) -> Result<T>,
    skipped: impl Fn(Reason, Option<usize>) -> T,
) -> Result<T> {
    let input = match storage::input(path, usize::MAX) {
        Ok(input) => input,
        Err(Error::Io(_)) => return Ok(skipped(Reason::ReadError, None)),
        Err(e) => return Err(e),
    };
    let bytes = input.input_size();
    if bytes > MAX_COPY {
        return Ok(skipped(Reason::SizeLimit, Some(bytes)));
    }
    if !enough {
        return Ok(skipped(Reason::BufferLimit, Some(bytes)));
    }
    match read(input) {
        Err(Error::Io(_)) => Ok(skipped(Reason::ReadError, Some(bytes))),
        Err(Error::Invalid(_)) => Ok(skipped(Reason::ChangedInput, Some(bytes))),
        other => other,
    }
}

fn evaluate(path: &Path, pattern: &[u8], enough: bool) -> Result<Outcome> {
    guarded(
        path,
        enough,
        |input| {
            let mut search = First::new(pattern);
            let (bytes, copy_sha256) = input.fingerprint_into(&mut search)?;
            Ok(Outcome::Checked {
                bytes,
                copy_sha256,
                first_offset: search.offset,
            })
        },
        |reason, unchecked_bytes| Outcome::NotChecked {
            reason,
            unchecked_bytes,
        },
    )
}

pub(crate) fn compare(
    dir: &Path,
    pin: &str,
    path: &Path,
    id: &str,
    buffer_limit: usize,
) -> Result<TextComparison> {
    let (_, raw) = archive::open(dir, pin)?;
    let rules = check(&raw)?;
    let rule = rules
        .rules()
        .find(|r| r.kind == Kind::Text && r.id == id)
        .ok_or_else(|| Error::Invalid("Specified text rule not found".into()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Invalid("No copy name".into()))?;
    storage::windows_component(name)?;
    let buffer_required = storage::STREAM_BUFFER + rule.value.len() * size_of::<usize>();
    let outcome = evaluate(path, rule.value.as_bytes(), buffer_limit >= buffer_required)?;
    Ok(TextComparison {
        schema: "difiro.indicator-text/2",
        manifest_sha256: pin.to_ascii_lowercase(),
        rules_sha256: rules.sha256().into(),
        set_id: rules.id().into(),
        version: rules.version().into(),
        rule_id: id.into(),
        pattern_bytes: rule.value.len(),
        file_name: name.into(),
        buffer_limit,
        buffer_required,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn exact_first_match_across_every_split() {
        for needle in ["a", "abc", "aaaaab", "ababaca", "żółć", "🧪"] {
            let bytes = needle.as_bytes();
            for data in [
                "",
                "A",
                "aaaaaaaabc",
                "abababacababaca",
                "ażółćżółć🧪",
                "🧪🧪",
            ] {
                let input = [&[0xff, 0][..], data.as_bytes()].concat();
                let expected = input.windows(bytes.len()).position(|w| w == bytes);
                for size in 1..=input.len() {
                    let mut search = First::new(bytes);
                    for block in input.chunks(size) {
                        search.write_all(block).unwrap();
                    }
                    assert_eq!(search.offset, expected);
                }
            }
        }
    }
}
