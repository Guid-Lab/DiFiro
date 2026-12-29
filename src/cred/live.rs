//! CRED-03. Entries of the Credential Manager of the current user, read
//! through CredEnumerateW without a filter, read only.
//!
//! The secret (CredentialBlob) is zeroed in the memory returned by Windows
//! before any other field is copied and only its length is kept. The user
//! name and the comment are kept as presence only.
use serde::Serialize;
use std::collections::BTreeMap;

use super::{MODE, anomaly, state};
use crate::Result;
use crate::evtx::Finding;
use crate::original::utc;

pub const SCHEMA: &str = "difiro.cred-live/1";
pub const SOURCE: &str = "CredEnumerateW (no filter, current user)";
const NOTE: &str = "Entries of the current user only, and metadata only. The password is zeroed in memory before writing; its length remains. User name and comment are only noted as present. The write time comes from Credential Manager and does not prove the entry was used.";

/// One entry as read from Windows, already without the secret.
#[derive(Debug, Clone)]
pub struct Entry {
    pub target: String,
    pub kind: u32,
    pub persist: u32,
    pub flags: u32,
    pub last_written: u64,
    pub blob_size: u32,
    pub blob_zeroed: bool,
    pub attribute_count: u32,
    pub has_user_name: bool,
    pub has_comment: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryView {
    pub target: String,
    pub kind: u32,
    pub kind_name: &'static str,
    pub persist: u32,
    pub persist_name: &'static str,
    pub flags: u32,
    pub last_written_utc: String,
    /// FILETIME as decimal text: JSON readers keep all 64 bits.
    pub last_written_filetime: String,
    pub secret_length: u32,
    /// The secret was zeroed and read back as zeros before the copy.
    pub secret_zeroed: bool,
    pub attribute_count: u32,
    pub user_name_present: bool,
    pub comment_present: bool,
}

#[derive(Debug, Serialize)]
pub struct LiveReport {
    pub schema: &'static str,
    pub mode: &'static str,
    pub source: &'static str,
    pub observed_utc: String,
    pub state: &'static str,
    pub entries: Vec<EntryView>,
    pub counts: BTreeMap<&'static str, usize>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

/// CRED_TYPE_* of wincred.h.
pub fn kind_name(k: u32) -> &'static str {
    match k {
        1 => "generic",
        2 => "domain password",
        3 => "domain certificate",
        4 => "domain visible password",
        5 => "generic certificate",
        6 => "domain extended",
        _ => "unknown type",
    }
}

/// CRED_PERSIST_* of wincred.h.
pub fn persist_name(p: u32) -> &'static str {
    match p {
        1 => "logon session",
        2 => "local machine",
        3 => "enterprise (network profile)",
        _ => "unknown persistence",
    }
}

/// Builds the report from entries read at `observed` (FILETIME).
pub fn report_with(mut entries: Vec<Entry>, observed: u64) -> LiveReport {
    entries.sort_by(|a, b| (&a.target, a.kind).cmp(&(&b.target, b.kind)));
    let findings: Vec<Finding> = entries
        .iter()
        .filter(|e| !e.blob_zeroed)
        .map(|e| anomaly("cred_not_zeroed", &e.target))
        .collect();
    let count = |k: u32| entries.iter().filter(|e| e.kind == k).count();
    let counts = BTreeMap::from([
        ("entries", entries.len()),
        ("generic", count(1)),
        ("domain_password", count(2)),
        (
            "with_secret",
            entries.iter().filter(|e| e.blob_size > 0).count(),
        ),
    ]);
    LiveReport {
        schema: SCHEMA,
        mode: MODE,
        source: SOURCE,
        observed_utc: utc(observed),
        state: state(&findings),
        entries: entries
            .into_iter()
            .map(|e| EntryView {
                kind_name: kind_name(e.kind),
                persist_name: persist_name(e.persist),
                target: e.target,
                kind: e.kind,
                persist: e.persist,
                flags: e.flags,
                last_written_utc: utc(e.last_written),
                last_written_filetime: e.last_written.to_string(),
                secret_length: e.blob_size,
                secret_zeroed: e.blob_zeroed,
                attribute_count: e.attribute_count,
                user_name_present: e.has_user_name,
                comment_present: e.has_comment,
            })
            .collect(),
        counts,
        findings,
        note: NOTE,
    }
}

#[cfg(windows)]
pub fn report() -> Result<LiveReport> {
    let list = difiro_disk_space::credentials()
        .map_err(|e| super::refuse("cred_api_failed", &e.to_string()))?;
    let entries = list
        .into_iter()
        .map(|c| Entry {
            target: c.target,
            kind: c.kind,
            persist: c.persist,
            flags: c.flags,
            last_written: c.last_written,
            blob_size: c.blob_size,
            blob_zeroed: c.blob_zeroed,
            attribute_count: c.attribute_count,
            has_user_name: c.has_user_name,
            has_comment: c.has_comment,
        })
        .collect();
    Ok(report_with(entries, super::now()))
}

#[cfg(not(windows))]
pub fn report() -> Result<LiveReport> {
    Err(super::refuse("cred_windows_only", "cred-live"))
}

#[cfg(test)]
pub(crate) fn sample() -> Vec<Entry> {
    let e = |target: &str, kind, persist, last_written| Entry {
        target: target.into(),
        kind,
        persist,
        flags: 0,
        last_written,
        blob_size: 24,
        blob_zeroed: true,
        attribute_count: 0,
        has_user_name: true,
        has_comment: false,
    };
    // 2026-12-01 and 2026-12-10, 00:00 UTC.
    vec![
        e("TERMSRV/lab-b", 2, 3, 134_405_568_000_000_000),
        e("LegacyGeneric:target=lab-a", 1, 2, 134_413_344_000_000_000),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_sorted_named_and_without_secret_fields() {
        let r = report_with(sample(), 134_413_344_000_000_000);
        assert_eq!((r.state, r.entries.len()), ("ok", 2));
        let e = &r.entries[1];
        assert_eq!(
            (e.target.as_str(), e.kind_name, e.persist_name),
            (
                "TERMSRV/lab-b",
                "domain password",
                "enterprise (network profile)"
            )
        );
        assert!(
            e.last_written_utc.starts_with("2026-12-01"),
            "{}",
            e.last_written_utc
        );
        assert_eq!(e.last_written_filetime, "134405568000000000");
        assert_eq!(r.counts["with_secret"], 2);
    }

    #[test]
    fn unconfirmed_zeroing_is_an_anomaly() {
        let mut s = sample();
        s[0].blob_zeroed = false;
        let r = report_with(s, 0);
        assert_eq!(
            (r.state, r.findings[0].code),
            ("anomalies", "cred_not_zeroed")
        );
    }
}
