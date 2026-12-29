//! UI-17. Fills the control table of a saved session. The verdict is the one
//! of `review`, called once and unchanged. The first row is classified by a
//! separate read of the index, so a refused session still says which check
//! stopped it. That read never opens a session on its own.
use super::{LIMIT, Session, review};
use crate::control::{
    COLUMNS, COMPLETE, Check, Control, FILES, INCOMPLETE, INDEX, LIMITED, MATCH, MISMATCH, SCHEMA,
    SCOPE, STOPPED, UNCHECKED, UNREAD,
};
use crate::{Error, Result, digest, hash, storage};
use std::path::Path;

const DETAIL: usize = 160;

// The computed sum of a foreign index is never shown: copied into the field
// it would pass as a reference, and the reference must come from the protocol.
fn index(dir: &Path, reference: &str) -> (&'static str, String) {
    if reference.is_empty() {
        return (
            UNCHECKED,
            "No index SHA-256 checksum given. Copy it from the collection record.".into(),
        );
    }
    if !digest(reference) {
        return (
            UNCHECKED,
            "A SHA-256 checksum must be 64 characters: digits and lowercase letters a to f.".into(),
        );
    }
    match storage::read(&dir.join("index.json"), LIMIT) {
        Ok(raw) if hash(&raw) == reference => (
            MATCH,
            "The index.json checksum matches the given value. Its origin is confirmed by the collection record, not by the program.".into(),
        ),
        Ok(_) => (
            MISMATCH,
            "The index.json checksum differs from the given one. This is another session or a changed index.".into(),
        ),
        Err(Error::Io(e)) => (UNREAD, format!("Read failed: index.json. {e}")),
        Err(e) => (MISMATCH, sentence(&e.to_string())),
    }
}

fn sentence(text: &str) -> String {
    if text.ends_with('.') {
        text.into()
    } else {
        format!("{text}.")
    }
}

// Texts written by the collected system are data, shown escaped and cut.
fn quoted(text: &str) -> String {
    let head: String = text.chars().take(DETAIL).collect();
    if head.len() < text.len() {
        format!("{head:?} … [truncated]")
    } else {
        format!("{head:?}")
    }
}

fn scope(s: &Session) -> (&'static str, String) {
    let items = s.index.items.len();
    if s.scope == "batch_stopped" {
        (
            STOPPED,
            format!(
                "Collection was stopped before the end. Items in the plan: {items}, interrupted: {}, not started: {}, errors: {}.",
                s.interrupted, s.skipped, s.failed
            ),
        )
    } else if s.failed > 0 {
        (
            INCOMPLETE,
            format!(
                "Not collected: {} of {items} items. Reasons are in the details.",
                s.failed
            ),
        )
    } else if s.limited() {
        (
            LIMITED,
            format!(
                "All plan items collected: {items}. Bytes match the index; the content check of some items is limited."
            ),
        )
    } else {
        (
            COMPLETE,
            format!(
                "All plan items collected: {items}. Content matches the reference within the scope of the plan."
            ),
        )
    }
}

pub(super) fn details(s: &Session) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(warning) = s.rights_warning() {
        out.push(format!("Rights during collection. {warning}"));
    }
    out.extend(s.originals_summary());
    out.extend(
        s.item_errors()
            .map(|(folder, message)| format!("{folder}: {}", quoted(message))),
    );
    out
}

pub(crate) fn run(dir: &Path, reference: &str) -> (Control, Result<Session>) {
    let reviewed = review(dir, reference);
    let check = |name, (result, finding): (&'static str, String)| Check {
        name,
        result,
        finding,
    };
    let waits = |what: &str| (UNCHECKED, format!("Requires {what}."));
    let (checks, details) = match &reviewed {
        Ok(s) => {
            let files: usize = s.index.items.iter().map(|row| row.files.len()).sum();
            (
                vec![
                    check(
                        INDEX,
                        (
                            MATCH,
                            "The index.json checksum matches the given value. Its origin is confirmed by the collection record, not by the program.".into(),
                        ),
                    ),
                    check(
                        FILES,
                        (
                            MATCH,
                            format!(
                                "Saved files, plan and session folder match the index. Items: {}, files: {files}.",
                                s.index.items.len()
                            ),
                        ),
                    ),
                    check(SCOPE, scope(s)),
                ],
                details(s),
            )
        }
        Err(e) => {
            let first = index(dir, reference);
            let second = if first.0 != MATCH {
                waits("a matching index checksum")
            } else if let Error::Io(e) = e {
                (UNREAD, sentence(&e.to_string()))
            } else {
                (MISMATCH, sentence(&e.to_string()))
            };
            (
                vec![
                    check(INDEX, first),
                    check(FILES, second),
                    check(SCOPE, waits("matching checksums")),
                ],
                vec![sentence(&e.to_string())],
            )
        }
    };
    let control = Control {
        schema: SCHEMA,
        session: reviewed.as_ref().ok().map(Session::origin),
        columns: COLUMNS,
        checks,
        open: reviewed.is_ok(),
        details,
    };
    (control, reviewed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_is_escaped_and_cut() {
        assert_eq!(quoted("a\r\nb"), "\"a\\r\\nb\"");
        let long = "ż".repeat(DETAIL + 1);
        let shown = quoted(&long);
        assert!(shown.ends_with("\" … [truncated]"));
        assert_eq!(shown.chars().filter(|&c| c == 'ż').count(), DETAIL);
        assert_eq!(quoted(&"ż".repeat(DETAIL)).chars().count(), DETAIL + 2);
        assert_eq!(
            (sentence("Change"), sentence("Change.")),
            ("Change.".into(), "Change.".into())
        );
    }

    #[test]
    fn a_reference_is_required_before_any_read() {
        let missing = Path::new("brak-takiego-katalogu-difiro");
        let (control, result) = run(missing, "");
        assert!(matches!(result, Err(Error::MissingAnchor)));
        assert!(!control.open && control.session.is_none());
        assert_eq!(
            control.cells().map(|c| (c[0], c[1])).collect::<Vec<_>>(),
            [(INDEX, UNCHECKED), (FILES, UNCHECKED), (SCOPE, UNCHECKED)]
        );
        // Upper case is not the form written in the protocol by DiFiro.
        let (control, result) = run(missing, &"A".repeat(64));
        assert!(matches!(result, Err(Error::Invalid(_))));
        assert_eq!(control.checks[0].result, UNCHECKED);
        assert!(control.checks[0].finding.contains("lowercase letters"));
        let (control, result) = run(missing, &"a".repeat(64));
        assert!(matches!(result, Err(Error::Io(_))));
        assert_eq!(
            control.cells().map(|c| c[1]).collect::<Vec<_>>(),
            [UNREAD, UNCHECKED, UNCHECKED]
        );
    }

    // UI-17: the sum of the index on disk must not appear anywhere in the
    // answer, or a user could copy it into the field and open a foreign session.
    #[test]
    fn a_foreign_index_sum_is_never_shown() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!(
            "difiro-obcy-indeks-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let raw = br#"{"schema":"obcy"}"#;
        fs::write(dir.join("index.json"), raw).unwrap();
        let actual = hash(raw);
        for reference in ["0".repeat(64), "f".repeat(64)] {
            let (control, result) = run(&dir, &reference);
            assert!(result.is_err() && !control.open && control.session.is_none());
            assert_eq!(
                control.cells().map(|c| c[1]).collect::<Vec<_>>(),
                [MISMATCH, UNCHECKED, UNCHECKED]
            );
            let json = serde_json::to_string(&control).unwrap();
            for shown in [control.text(), control.caption(), json] {
                assert!(!shown.contains(&actual), "{shown}");
                assert!(!shown.contains(&actual.to_uppercase()), "{shown}");
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
