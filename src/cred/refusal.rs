//! CRED-05. Decryption and content export are refused, in GUI and CLI alike.
//!
//! The requested object is not opened. With a journal directory every
//! refusal becomes one new file that names the SHA-256 of the previous one.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use super::{code_text, refuse};
use crate::Result;
use crate::evtx::hex;
use crate::storage;

pub const SCHEMA: &str = "difiro.cred-refusal/1";
const RECORD_LIMIT: usize = 1 << 20;
const RECORDS_MAX: u32 = 9999;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Decrypt,
    Export,
}

impl Action {
    pub fn id(self) -> &'static str {
        match self {
            Action::Decrypt => "decrypt",
            Action::Export => "export_content",
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Action::Decrypt => "cred_decrypt_refused",
            Action::Export => "cred_export_refused",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub schema: &'static str,
    pub number: u32,
    pub time_utc: String,
    pub program_version: &'static str,
    /// cli or gui.
    pub channel: &'static str,
    pub action: &'static str,
    /// The object as given; it was not opened.
    pub requested: String,
    pub outcome: &'static str,
    pub reason_code: &'static str,
    pub reason: &'static str,
    pub previous_sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Refusal {
    pub schema: &'static str,
    /// Always "rejected".
    pub state: &'static str,
    pub record: Record,
    /// None when no journal directory was given.
    pub journal_file: Option<PathBuf>,
    pub journal_sha256: Option<String>,
}

fn name(n: u32) -> String {
    format!("odmowa-{n:04}.json")
}

/// Number and digest of the last record of the journal.
fn last(dir: &Path) -> Result<(u32, Option<String>)> {
    let mut n = 0;
    for e in std::fs::read_dir(dir)? {
        let f = e?.file_name().to_string_lossy().into_owned();
        let digits = f
            .strip_prefix("odmowa-")
            .and_then(|x| x.strip_suffix(".json"));
        if let Some(k) = digits.and_then(|d| d.parse::<u32>().ok())
            && f == name(k)
        {
            n = n.max(k);
        }
    }
    if n == 0 {
        return Ok((0, None));
    }
    let b = storage::read(&dir.join(name(n)), RECORD_LIMIT)?;
    Ok((n, Some(hex(&Sha256::digest(&b)))))
}

/// Refuses the action. An error means that the refusal could not be
/// recorded; the action is not done in that case either.
pub fn refuse_action(
    action: Action,
    requested: &str,
    channel: &'static str,
    journal: Option<&Path>,
) -> Result<Refusal> {
    let (n, previous_sha256) = match journal {
        Some(d) => {
            storage::directory(d)?;
            last(d)?
        }
        None => (0, None),
    };
    if n >= RECORDS_MAX {
        return Err(refuse(action.code(), "log full (9999 entries)"));
    }
    let record = Record {
        schema: SCHEMA,
        number: n + 1,
        time_utc: crate::original::utc(super::now()),
        program_version: env!("CARGO_PKG_VERSION"),
        channel,
        action: action.id(),
        requested: requested.into(),
        outcome: "refused",
        reason_code: action.code(),
        reason: code_text(action.code()),
        previous_sha256,
    };
    let (journal_file, journal_sha256) = match journal {
        Some(d) => {
            let p = d.join(name(record.number));
            let mut b = serde_json::to_vec_pretty(&record)?;
            b.push(b'\n');
            storage::write_new(&p, &b)?;
            (Some(p), Some(hex(&Sha256::digest(&b))))
        }
        None => (None, None),
    };
    Ok(Refusal {
        schema: SCHEMA,
        state: "rejected",
        record,
        journal_file,
        journal_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_is_a_new_file_chained_to_the_previous_one() {
        let d = std::env::temp_dir().join(format!("difiro-cred-refusal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        // The object does not exist: nothing tries to open it.
        let a = refuse_action(Action::Decrypt, "brak/pliku", "cli", Some(&d)).unwrap();
        let b = refuse_action(Action::Export, "x", "gui", Some(&d)).unwrap();
        assert_eq!((a.state, b.state), ("rejected", "rejected"));
        assert_eq!((a.record.number, b.record.number), (1, 2));
        assert_eq!(a.record.previous_sha256, None);
        assert_eq!(b.record.previous_sha256, a.journal_sha256);
        let text = std::fs::read_to_string(d.join("odmowa-0002.json")).unwrap();
        for part in [
            "\"gui\"",
            "\"export_content\"",
            "\"refused\"",
            "cred_export_refused",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        std::fs::remove_dir_all(&d).unwrap();
        assert!(refuse_action(Action::Decrypt, "x", "cli", Some(&d)).is_err());
        let c = refuse_action(Action::Decrypt, "x", "cli", None).unwrap();
        assert_eq!((c.state, c.journal_file), ("rejected", None));
    }
}
