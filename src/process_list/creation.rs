//! PROC-05. Only an explicit fixture event can establish exit before a read.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

pub(super) const LOCATION: &str = "DFPL0003 · source.bin · zero-based record byte, result +136, Win32 +140, FILETIME +144 (100 ns). Synthetic time, unconfirmed.";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Read {
    state: State,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    win32: Option<u32>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Available,
    ExitedBeforeRead,
    AccessDenied,
    Interrupted,
    Failed,
    NotAttempted,
}

impl Read {
    pub(super) fn decode(bytes: &[u8]) -> Result<(Option<u64>, Self)> {
        let tag = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let code = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let ticks = u64::from_le_bytes(bytes[8..].try_into().unwrap());
        let state = match (tag, code, ticks) {
            (0, 0, _) => State::Available,
            (1, 0, 0) => State::ExitedBeforeRead,
            (2, 5, 0) => State::AccessDenied,
            (2, 995, 0) => State::Interrupted,
            (2, 1.., 0) => State::Failed,
            (3, 0, 0) => State::NotAttempted,
            _ => {
                return Err(Error::Invalid(
                    "Inconsistent process time read result".into(),
                ));
            }
        };
        Ok((
            (state == State::Available).then_some(ticks),
            Self {
                state,
                win32: (code != 0).then_some(code),
            },
        ))
    }

    pub(super) fn missing_label(&self) -> String {
        let reason = match self.state {
            State::ExitedBeforeRead => "Process exited before the read",
            State::AccessDenied => "Access denied",
            State::Interrupted => "Read interrupted",
            State::Failed => "Read error",
            State::NotAttempted => "Not attempted",
            State::Available => "Inconsistent data",
        };
        match self.win32 {
            Some(code) => format!("No time · {reason} · Win32 {code}"),
            None => format!("No time · {reason}"),
        }
    }
}

#[test]
fn rejects_partial_creation_and_other_versions() {
    use super::{ProcessSample, parse};
    let mut raw = b"DFPL0003".to_vec();
    raw.extend(4u32.to_le_bytes());
    for (pid, tag, code, ticks) in [
        (88u32, 1u32, 0u32, 0u64),
        (4, 2, 5, 0),
        (90, 0, 0, 116444736000000001),
        (91, 2, 87, 0),
    ] {
        raw.extend(pid.to_le_bytes());
        raw.extend(0u32.to_le_bytes());
        raw.push(b'X');
        raw.extend([0; 127]);
        raw.extend(tag.to_le_bytes());
        raw.extend(code.to_le_bytes());
        raw.extend(ticks.to_le_bytes());
    }
    let summary = parse(&raw, ProcessSample::Creation).unwrap().summary();
    for label in [
        "Process exited before the read",
        "Access denied · Win32 5",
        "1970-01-01T00:00:00.0000001Z",
        "Read error · Win32 87",
    ] {
        assert!(summary.contains(label));
    }
    for end in 0..raw.len() {
        assert!(parse(&raw[..end], ProcessSample::Creation).is_err());
    }
    for other in [ProcessSample::Basic, ProcessSample::Timed] {
        assert!(parse(&raw, other).is_err());
    }
}
