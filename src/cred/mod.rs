//! CRED-01 … CRED-05. Windows Credential Manager and Vault, metadata only
//! (user decision of 2026-12-18).
//!
//! - [`files`]: the Credentials and Vault files of a profile (path, size,
//!   times, SHA-256) with the plain DPAPI header (CRED-01, CRED-02);
//! - [`live`]: entries of the current user through CredEnumerateW, the
//!   secret zeroed before anything is copied (CRED-03);
//! - [`window`]: entries written in the incident window marked by a
//!   versioned rule set (CRED-04);
//! - [`refusal`]: decryption and content export are always refused and the
//!   refusal is recorded (CRED-05).
//!
//! No value, key, salt or signature reaches a result. Decryption is not
//! implemented and would need a separate decision of the user.
use crate::Error;
use crate::evtx::Finding;

pub mod dpapi;
pub mod files;
pub mod live;
pub mod refusal;
pub mod text;
pub mod window;

pub const MODE: &str = "metadata_only";

fn refuse(code: &str, detail: &str) -> Error {
    Error::Invalid(format!("CRED [{code}]: {detail}: {}", code_text(code)))
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "cred_windows_only" => "reading works only on Windows",
        "cred_profile_missing" => "this is not a user profile folder (no AppData)",
        "cred_file_unreadable" => "file not read",
        "cred_reparse" => "reparse point, skipped without entering",
        "cred_unexpected_dir" => "subfolder deeper than the store layout, skipped",
        "cred_file_too_large" => "file larger than the read limit",
        "cred_api_failed" => "Credential Manager did not return a list",
        "cred_not_zeroed" => "zeroing of the password field not confirmed",
        "cred_rules_format" => "invalid rule set",
        "cred_input_schema" => "the file is not cred-live output (difiro.cred-live/1)",
        "cred_decrypt_refused" => {
            "DiFiro collects only credential metadata and does not decrypt their content"
        }
        "cred_export_refused" => {
            "DiFiro collects only credential metadata and does not export their content"
        }
        c if c.starts_with("dpapi_") => dpapi::problem_text(c),
        _ => "unknown code",
    }
}

/// Current time as FILETIME.
pub(crate) fn now() -> u64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    116_444_736_000_000_000 + u64::try_from(d.as_nanos() / 100).unwrap_or(0)
}

fn state(findings: &[Finding]) -> &'static str {
    if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else {
        "ok"
    }
}

fn anomaly(code: &'static str, detail: &str) -> Finding {
    Finding::anomaly(code, format!("{detail}: {}", code_text(code)))
}
