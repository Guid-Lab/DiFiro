//! Screen text of the CRED results: the same metadata as in the JSON result,
//! one fact per line. No field of a secret exists in the results, so none
//! can be shown here.
use std::fmt::Write;

use super::files::FilesReport;
use super::live::{LiveReport, kind_name};
use super::refusal::Refusal;
use super::window::WindowReport;
use crate::evtx::Finding;

fn findings(out: &mut String, list: &[Finding]) {
    if !list.is_empty() {
        out.push_str("\nNotes\n");
        for f in list {
            let _ = writeln!(out, "- {}", f.text);
        }
    }
}

fn store_state(s: &str) -> &'static str {
    match s {
        "present" => "present",
        "absent" => "none",
        _ => "not read",
    }
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

pub fn files(r: &FilesReport) -> String {
    let mut o = format!(
        "Profile · {}\nFiles · {}\n\nStores\n",
        r.profile,
        r.files.len()
    );
    for s in &r.stores {
        let _ = writeln!(
            o,
            "- {} · {} · files {} · {}",
            s.id,
            store_state(s.state),
            s.files,
            s.path
        );
    }
    for f in &r.files {
        let _ = write!(
            o,
            "\n{}\n- size: {} B\n- SHA-256: {}\n- created: {}\n- written: {}\n- changed: {}\n- accessed: {}\n",
            f.path, f.size, f.sha256, f.created_utc, f.written_utc, f.changed_utc, f.accessed_utc
        );
        match &f.dpapi {
            Some(h) => {
                let _ = write!(
                    o,
                    "- DPAPI header: version {}, master key {}\n- description: {}\n- cipher: {} ({} bit), hash: {} ({} bit)\n- encrypted content: {} B, not shown\n",
                    h.version,
                    h.master_key_guid,
                    h.description.as_deref().unwrap_or("none"),
                    h.encryption.name.unwrap_or(&h.encryption.id),
                    h.encryption.bits,
                    h.hash.name.unwrap_or(&h.hash.id),
                    h.hash.bits,
                    h.encrypted_bytes
                );
            }
            None if f.dpapi_state == "not_expected" => {
                o.push_str("- DPAPI header: not applicable to this file\n");
            }
            None => {
                let _ = writeln!(o, "- DPAPI header: {}", super::code_text(f.dpapi_state));
            }
        }
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}", r.note);
    o
}

pub fn live(r: &LiveReport) -> String {
    let mut o = format!(
        "Read · {}\nEntries of the current user · {}\n",
        r.observed_utc,
        r.entries.len()
    );
    for e in &r.entries {
        let _ = write!(
            o,
            "\n{}\n- type: {} ({})\n- persistence: {} ({})\n- written: {}\n- password: {} B, zeroed before writing: {}\n- user name: {}, comment: {} (presence only)\n",
            e.target,
            e.kind_name,
            e.kind,
            e.persist_name,
            e.persist,
            e.last_written_utc,
            e.secret_length,
            yes(e.secret_zeroed),
            yes(e.user_name_present),
            yes(e.comment_present)
        );
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}", r.note);
    o
}

pub fn window(r: &WindowReport) -> String {
    let mut o = format!(
        "Window · {} to {}\nRules · {} {} ({} rules)\nRules SHA-256 · {}\nEntries · {}, in window {}, with a clue {}\n",
        r.from.utc,
        r.to.utc,
        r.rules.id,
        r.rules.version,
        r.rules.rules,
        r.rules.sha256,
        r.entries.len(),
        r.in_window,
        r.hits
    );
    for e in &r.entries {
        let _ = write!(
            o,
            "\n{}\n- type: {} ({})\n- written: {}, in window: {}\n",
            e.target,
            kind_name(e.kind),
            e.kind,
            e.last_written_utc,
            yes(e.in_window)
        );
        for h in &e.hints {
            let _ = writeln!(
                o,
                "- {}: {} · {} · {} {}",
                h.meaning, h.rule, h.description, h.rules_id, h.rules_version
            );
        }
    }
    let _ = write!(o, "\n{}", r.note);
    o
}

pub fn refusal(r: &Refusal) -> String {
    let mut o = format!(
        "Refusal · {}\nReason · {}\nObject · {} (not opened)\nTime · {}\n",
        r.record.reason_code, r.record.reason, r.record.requested, r.record.time_utc
    );
    match (&r.journal_file, &r.journal_sha256) {
        (Some(p), Some(h)) => {
            let _ = write!(
                o,
                "Log entry {} · {}\nEntry SHA-256 · {h}",
                r.record.number,
                p.display()
            );
        }
        _ => o.push_str("No entry, no log given"),
    }
    o
}

#[cfg(test)]
mod tests {
    use super::super::{live as l, refusal as x};

    #[test]
    fn entries_and_refusals_are_shown_as_metadata() {
        let entry = l::Entry {
            target: "DiFiro:źdźbło".into(),
            kind: 1,
            persist: 2,
            flags: 0,
            last_written: 134_000_000_000_000_000,
            blob_size: 24,
            blob_zeroed: false,
            attribute_count: 0,
            has_user_name: true,
            has_comment: false,
        };
        let t = super::live(&l::report_with(vec![entry], 134_000_000_000_000_000));
        for part in [
            "DiFiro:źdźbło\n- type: generic (1)\n- persistence: local machine (2)",
            "password: 24 B, zeroed before writing: no",
            "user name: yes, comment: no",
            "\nNotes\n- DiFiro:źdźbło",
        ] {
            assert!(t.contains(part), "{part}: {t}");
        }
        let r = x::refuse_action(x::Action::Decrypt, "C:\\x", "gui", None).unwrap();
        let t = super::refusal(&r);
        assert!(t.starts_with("Refusal · cred_decrypt_refused\n"), "{t}");
        assert!(t.ends_with("No entry, no log given"), "{t}");
    }
}
