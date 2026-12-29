//! CHAIN-06. Compare declarations, not the workstation clock, to pinned intervals.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    start_unix_s: u64,
    end_unix_s: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    schema: String,
    issue_sha256: String,
    response_sha256: Option<String>,
    issue: Option<Window>,
    decision: Option<Window>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Absent,
    Missing,
    Inside,
    Outside,
}

impl Verdict {
    fn compare(seconds: Option<u64>, window: Option<Window>) -> Result<Self> {
        match (seconds, window) {
            (None, None) => Ok(Self::Absent),
            (None, Some(_)) => Err(Error::Invalid("Interval for a nonexistent decision".into())),
            (Some(_), None) => Ok(Self::Missing),
            (Some(t), Some(w)) => {
                ensure(w.start_unix_s <= w.end_unix_s, "Reversed time interval")?;
                Ok(if (w.start_unix_s..=w.end_unix_s).contains(&t) {
                    Self::Inside
                } else {
                    Self::Outside
                })
            }
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Absent => "no entry",
            Self::Missing => "no reference",
            Self::Inside => "within the interval",
            Self::Outside => "outside the interval",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Comparison {
    issue: Verdict,
    decision: Verdict,
    reference_sha256: Option<String>,
    reference_utf8: Option<String>,
}

impl Comparison {
    pub(super) fn unreferenced(has_response: bool) -> Self {
        Self {
            issue: Verdict::Missing,
            decision: if has_response {
                Verdict::Missing
            } else {
                Verdict::Absent
            },
            reference_sha256: None,
            reference_utf8: None,
        }
    }

    pub(super) fn detail(&self) -> String {
        let mut detail = format!(
            "\nHandover time · {} · decision time · {}",
            self.issue.label(),
            self.decision.label()
        );
        if let Some(sha) = &self.reference_sha256 {
            detail.push_str(&format!("\nTime reference SHA-256 {sha}"));
        }
        detail
    }
}

impl History {
    pub(crate) fn check_time(&mut self, path: &Path, expected: &str) -> Result<()> {
        self.time = self.compare_time(storage::read(path, crate::JSON_LIMIT)?, expected)?;
        Ok(())
    }

    fn compare_time(&self, bytes: Vec<u8>, expected: &str) -> Result<Comparison> {
        ensure(
            digest(expected) && hash(&bytes) == expected,
            "Time reference SHA-256 does not match",
        )?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::Invalid("The time reference must be UTF-8".into()))?;
        let r: Reference = serde_json::from_str(&text)?;
        ensure(
            r.schema == "difiro.lab-time/1"
                && r.issue_sha256 == self.record_sha256
                && r.response_sha256 == self.response_sha256,
            "The time reference does not match the handover history",
        )?;
        Ok(Comparison {
            issue: Verdict::compare(Some(self.record.event.occurred_unix_s), r.issue)?,
            decision: Verdict::compare(self.response.as_ref().map(|d| d.seconds()), r.decision)?,
            reference_sha256: Some(expected.into()),
            reference_utf8: Some(text),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chain06_closed_bounds_and_missing() {
        use Verdict::*;
        for (t, want) in [
            (0, Outside),
            (1, Inside),
            (2, Inside),
            (3, Inside),
            (4, Outside),
            (u64::MAX, Outside),
        ] {
            let window = Window {
                start_unix_s: 1,
                end_unix_s: 3,
            };
            assert_eq!(Verdict::compare(Some(t), Some(window)).unwrap(), want);
        }
        assert_eq!(Verdict::compare(None, None).unwrap(), Absent);
        assert_eq!(Verdict::compare(Some(0), None).unwrap(), Missing);
    }

    #[test]
    fn chain06_pending_pinned_bytes_and_invalid_inputs() {
        let (index, origin, sha) = super::super::tests::sample();
        let record = origin.bind(index, &sha, "lab").unwrap();
        let issue = hash(&serde_json::to_vec(&record).unwrap());
        let mut h = History::pending(record, issue, "batch_limited");
        assert!(
            h.summary()
                .contains("no reference · decision time · no entry")
        );
        let doc = json!({"schema":"difiro.lab-time/1","issue_sha256":h.record_sha256,
            "issue":{"start_unix_s":2,"end_unix_s":2}});
        let text = format!(" {doc}\r\n");
        let sha = hash(text.as_bytes());
        assert!(h.compare_time(doc.to_string().into_bytes(), &sha).is_err());
        h.time = h.compare_time(text.as_bytes().to_vec(), &sha).unwrap();
        assert_eq!(h.time.reference_utf8.as_ref(), Some(&text));
        assert!(h.summary().contains(&sha));
        assert_eq!(h.time.issue, Verdict::Inside);
        assert_eq!(h.time.decision, Verdict::Absent);
        for (field, value) in [
            ("schema", json!("difiro.lab-time/2")),
            ("issue_sha256", json!(sha)),
            ("response_sha256", json!(sha)),
            ("decision", doc["issue"].clone()),
            ("extra", json!(false)),
            ("issue", json!({"start_unix_s":3,"end_unix_s":2})),
            ("issue", json!({"start_unix_s":-1,"end_unix_s":2})),
            ("issue", json!({"start_unix_s":1.5,"end_unix_s":2})),
            ("issue", json!({"start_unix_s":2})),
        ] {
            let mut bad = doc.clone();
            bad[field] = value;
            let bytes = serde_json::to_vec(&bad).unwrap();
            let pin = hash(&bytes);
            assert!(h.compare_time(bytes, &pin).is_err(), "{field}");
        }
    }
}
