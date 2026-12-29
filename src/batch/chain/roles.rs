//! CHAIN-05. Compare declarations to an independently pinned lab assignment.
//! No authentication or assertion of real-world identity.
use super::*;
use std::collections::BTreeSet;

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Role {
    Issuer,
    Recipient,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Principal {
    id: String,
    name: String,
    role: Role,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    schema: String,
    issue_sha256: String,
    issuer_id: String,
    recipient_id: String,
    principals: Vec<Principal>,
}

#[derive(Serialize)]
pub(super) struct Comparison {
    status: &'static str,
    issuer_id: String,
    recipient_id: String,
    reference_sha256: String,
    reference_utf8: String,
}

impl Comparison {
    pub(super) fn detail(&self) -> String {
        format!(
            "\nRoles match the lab list · releasing {} · recipient {}\nRole list SHA-256 {}",
            self.issuer_id, self.recipient_id, self.reference_sha256
        )
    }
}

impl History {
    pub(crate) fn check_roles(&mut self, path: &Path, expected: &str) -> Result<()> {
        let bytes = storage::read(path, crate::JSON_LIMIT)?;
        self.roles = Some(self.compare_roles(bytes, expected)?);
        Ok(())
    }

    fn compare_roles(&self, bytes: Vec<u8>, expected: &str) -> Result<Comparison> {
        ensure(
            digest(expected) && hash(&bytes) == expected,
            "Role list SHA-256 does not match",
        )?;
        let reference_utf8 = String::from_utf8(bytes)
            .map_err(|_| Error::Invalid("The role list must be UTF-8".into()))?;
        let r: Reference = serde_json::from_str(&reference_utf8)?;
        ensure(
            r.schema == "difiro.lab-roles/1" && r.issue_sha256 == self.record_sha256,
            "A role list is required for this handover",
        )?;
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for p in &r.principals {
            ensure(
                (1..=64).contains(&p.id.len())
                    && p.id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
                    && crate::label(&p.name)
                    && p.name == p.name.trim()
                    && ids.insert(p.id.to_lowercase())
                    && names.insert(p.name.to_lowercase()),
                "Invalid or ambiguous role list entry",
            )?;
        }
        let matches = |id: &str, name: &str, role: Role| {
            r.principals
                .iter()
                .any(|p| p.id == id && p.name == name && p.role == role)
        };
        // Decision::bind has already required the same recipient and issue.
        let e = &self.record.event;
        ensure(
            r.issuer_id != r.recipient_id
                && matches(&r.issuer_id, &e.from, Role::Issuer)
                && matches(&r.recipient_id, &e.to, Role::Recipient),
            "Identifiers, names or roles of the parties do not match the handover",
        )?;
        Ok(Comparison {
            status: if self.response.is_some() {
                "match"
            } else {
                "pending"
            },
            issuer_id: r.issuer_id,
            recipient_id: r.recipient_id,
            reference_sha256: expected.into(),
            reference_utf8,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> (History, serde_json::Value) {
        let (index, origin, sha) = super::super::tests::sample();
        let record = origin.bind(index, &sha, "lab").unwrap();
        let issue = hash(&serde_json::to_vec(&record).unwrap());
        let roles = json!({"schema":"difiro.lab-roles/1","issue_sha256":issue,
            "issuer_id":"a","recipient_id":"b","principals":[
                {"id":"a","name":"lab","role":"issuer"},
                {"id":"b","name":"B","role":"recipient"}]});
        (History::pending(record, issue, "batch_limited"), roles)
    }

    #[test]
    fn chain05_pinned_input_preserved_pending() {
        let (mut h, r) = sample();
        assert!(serde_json::to_value(&h).unwrap().get("roles").is_none());
        let text = format!(" {r}\r\n");
        let sha = hash(text.as_bytes());
        assert!(h.compare_roles(r.to_string().into_bytes(), &sha).is_err());
        let comparison = h.compare_roles(text.as_bytes().to_vec(), &sha).unwrap();
        assert_eq!(comparison.status, "pending");
        assert_eq!(comparison.reference_utf8, text);
        h.roles = Some(comparison);
        assert!(h.summary().contains(&sha) && h.summary().contains("No response"));
    }

    #[test]
    fn chain05_reject_bad_assignments_even_with_new_digest() {
        let (h, r) = sample();
        for (path, value) in [
            ("/schema", "difiro.lab-roles/2"),
            ("/issue_sha256", &hash(b"foreign")),
            ("/issuer_id", "b"),
            ("/recipient_id", "x"),
            ("/recipient_id", "a"),
            ("/principals/0/id", "B"),
            ("/principals/1/name", "LAB"),
            ("/principals/0/name", "Lab"),
            ("/principals/1/role", "issuer"),
            ("/principals/0/role", "other"),
        ] {
            let mut bad = r.clone();
            *bad.pointer_mut(path).unwrap() = json!(value);
            let bytes = serde_json::to_vec(&bad).unwrap();
            let sha = hash(&bytes);
            assert!(h.compare_roles(bytes, &sha).is_err(), "{path}");
        }
        for extra in [
            json!({"id":"c","name":"lab","role":"recipient"}),
            json!({"id":"b","name":"C","role":"issuer"}),
            json!({"id":"x y","name":"C","role":"issuer"}),
        ] {
            let mut bad = r.clone();
            bad["principals"].as_array_mut().unwrap().push(extra);
            let bytes = serde_json::to_vec(&bad).unwrap();
            let sha = hash(&bytes);
            assert!(h.compare_roles(bytes, &sha).is_err());
        }
    }
}
