//! One final declaration per issue in this ledger directory. No trust
//! in a state, holder or parsed event read from disk.
use super::*;

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Choice {
    Accept,
    Refuse,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    issue_sha256: String,
    recipient: String,
    decision: Choice,
    reason: String,
    occurred_unix_s: u64,
}

#[derive(Serialize)]
pub(super) struct Decision {
    schema: &'static str,
    origin: Origin,
    declaration_sha256: String,
    event: Event,
}

impl Decision {
    fn bind(origin: Origin, issue: &Record, sha: &str) -> Result<Self> {
        ensure(
            crate::lab_revision(&origin.version)? >= 241
                && digest(&origin.program_sha256)
                && origin.declaration_utf8.len() <= crate::JSON_LIMIT,
            "Invalid response origin",
        )?;
        let event: Event = serde_json::from_str(&origin.declaration_utf8)?;
        ensure(
            event.issue_sha256 == sha && event.recipient == issue.event.to,
            "The response does not refer to this handover or recipient",
        )?;
        ensure(
            crate::label(&event.reason) && event.reason.trim() == event.reason,
            "Decision description required",
        )?;
        ensure(
            origin.recorded_unix_ns >= issue.origin.recorded_unix_ns
                && (u128::from(issue.event.occurred_unix_s)
                    ..=origin.recorded_unix_ns / 1_000_000_000)
                    .contains(&u128::from(event.occurred_unix_s)),
            "Response time outside the range of the handover and the record",
        )?;
        Ok(Self {
            schema: "difiro.handover-decision/1",
            declaration_sha256: hash(origin.declaration_utf8.as_bytes()),
            origin,
            event,
        })
    }

    fn restore_checked(bytes: &[u8], expected: &str, issue: &Record, sha: &str) -> Result<Self> {
        let origin = restore(bytes, expected)?;
        let rebuilt = Self::bind(origin, issue, sha)?;
        ensure(
            serde_json::to_vec(&rebuilt)? == bytes,
            "Response content does not match",
        )?;
        Ok(rebuilt)
    }

    pub(super) fn seconds(&self) -> u64 {
        self.event.occurred_unix_s
    }

    pub(super) fn detail(&self) -> String {
        format!(
            "Response · {} · declared time (Unix seconds) {}\n{}",
            self.event.recipient, self.event.occurred_unix_s, self.event.reason
        )
    }
}

fn present(path: &Path) -> Result<bool> {
    match storage::metadata(path) {
        Ok(_) => Ok(true),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

impl History {
    fn apply(&mut self, answer: Decision, sha: String) {
        match answer.event.decision {
            Choice::Accept => {
                self.state = "accepted";
                self.holder.clone_from(&self.record.event.to);
            }
            Choice::Refuse => self.state = "refused",
        }
        self.entries = 2;
        self.time = timing::Comparison::unreferenced(true);
        self.response_sha256 = Some(sha);
        self.response = Some(answer);
    }

    pub(super) fn resolve(&mut self, path: &Path, action: Action<'_>) -> Result<()> {
        // The name is independent of the declaration filename and choice.
        let slot = path.with_file_name(format!("{}.decision.json", self.record_sha256));
        let exists = present(&slot)?;
        let issue = &self.record;
        let sha = &self.record_sha256;
        let answer = match action {
            Action::Respond(_, input) => {
                let proposed = Decision::bind(Origin::read(input)?, issue, sha)?;
                if exists {
                    let bytes = storage::read(&slot, LIMIT)?;
                    let saved = Decision::restore_checked(&bytes, &hash(&bytes), issue, sha)?;
                    ensure(
                        saved.origin.declaration_utf8 == proposed.origin.declaration_utf8,
                        "Another decision already exists. The entry was not changed",
                    )?;
                    self.retry = true;
                    saved
                } else {
                    let bytes = serde_json::to_vec(&proposed)?;
                    ensure(bytes.len() <= LIMIT, "Response entry too large")?;
                    storage::write_new(&slot, &bytes)?;
                    storage::sync_dir(provenance::parent(path))?;
                    proposed
                }
            }
            Action::Audit(_, Some(expected)) => {
                ensure(exists, "Expected response missing")?;
                Decision::restore_checked(&storage::read(&slot, LIMIT)?, expected, issue, sha)?
            }
            _ => {
                ensure(
                    !exists,
                    "A response exists. Provide its independent SHA-256 for the check too",
                )?;
                return Ok(());
            }
        };
        let raw = serde_json::to_vec(&answer)?;
        ensure(storage::read(&slot, LIMIT)? == raw, "Response changed")?;
        self.apply(answer, hash(&raw));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (History, Origin) {
        let (index, source, sha) = super::super::tests::sample();
        let record = source.bind(index, &sha, "lab").unwrap();
        let expected = hash(&serde_json::to_vec(&record).unwrap());
        let declaration = json!({"issue_sha256":expected,"recipient":"B","decision":"accept",
            "occurred_unix_s":3,"reason":"test <lab>"});
        (
            History::pending(record, expected, "batch_limited"),
            Origin {
                declaration_utf8: format!(" {declaration}\r\n"),
                program_sha256: hash(b"p"),
                recorded_unix_ns: 4_000_000_000,
                version: VERSION.into(),
            },
        )
    }

    #[test]
    fn chain04_states_and_reconstruction() {
        for (choice, state, holder) in [("accept", "accepted", "B"), ("refuse", "refused", "lab")] {
            let (mut h, mut origin) = fixture();
            assert_eq!(
                (h.state, h.entries, h.holder.as_str()),
                ("pending", 1, "lab")
            );
            origin.declaration_utf8 = origin.declaration_utf8.replace("accept", choice);
            let original = origin.declaration_utf8.clone();
            let d = Decision::bind(origin, &h.record, &h.record_sha256).unwrap();
            assert_eq!(d.declaration_sha256, hash(original.as_bytes()));
            let bytes = serde_json::to_vec(&d).unwrap();
            let check =
                |b: &[u8], s: &str| Decision::restore_checked(b, s, &h.record, &h.record_sha256);
            assert!(check(&bytes, &hash(b"x")).is_err());
            let mut changed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            changed["event"]["recipient"] = json!("C");
            let fake = serde_json::to_vec(&changed).unwrap();
            assert!(check(&fake, &hash(&fake)).is_err());
            let saved = check(&bytes, &hash(&bytes)).unwrap();
            h.apply(saved, hash(&bytes));
            assert_eq!((h.state, h.entries, h.holder.as_str()), (state, 2, holder));
            assert!(h.summary().contains(&hash(&bytes)));
            assert!(
                h.summary()
                    .contains("no reference · decision time · no reference")
            );
        }
    }

    #[test]
    fn chain04_invalid_declarations() {
        for (field, wrong) in [
            ("issue_sha256", json!(hash(b"other"))),
            ("recipient", json!("b")),
            ("decision", json!("pending")),
            ("occurred_unix_s", json!(1)),
            ("occurred_unix_s", json!(5)),
            ("reason", json!("\n")),
            ("holder", json!("B")),
        ] {
            let (h, mut origin) = fixture();
            let mut value: serde_json::Value =
                serde_json::from_str(&origin.declaration_utf8).unwrap();
            value[field] = wrong;
            origin.declaration_utf8 = value.to_string();
            assert!(
                Decision::bind(origin, &h.record, &h.record_sha256).is_err(),
                "{field}"
            );
        }
        let (h, mut origin) = fixture();
        origin.recorded_unix_ns = 2_999_999_999;
        assert!(Decision::bind(origin, &h.record, &h.record_sha256).is_err());
    }
}
