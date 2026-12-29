//! SVC-05. Two independent query results, never inferred from service state.
use super::number;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Startup {
    start_error: u32,
    start: u32,
    delay_error: u32,
    delay: u32,
    mode: Mode,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Manual,
    Automatic,
    Delayed,
    Disabled,
    AutoUnspecified,
    Unknown,
}

impl Startup {
    pub(super) fn parse(row: &[u8], offset: usize) -> Result<Self> {
        let word = |i: usize| number(&row[i..i + 4]);
        Self::from_words([word(152), word(156), word(160), word(164)], offset + 152)
    }

    /// Four words of any service format. `at` is the position of the first one in source.bin.
    pub(super) fn from_words(
        [start_error, start, delay_error, delay]: [u32; 4],
        at: usize,
    ) -> Result<Self> {
        // A failed read has a zero placeholder. Driver start types are out of scope.
        if !(matches!((start_error, start), (0, 2..=4)) || (start_error != 0 && start == 0)) {
            return Err(Error::Invalid(format!(
                "Invalid service startup type, byte {}",
                at + 4
            )));
        }
        if delay > 1 || (delay_error != 0 && delay != 0) {
            return Err(Error::Invalid(format!(
                "Invalid service delay flag, byte {}",
                at + 12
            )));
        }
        let mode = match start {
            2 if delay_error != 0 => Mode::AutoUnspecified,
            2 if delay == 1 => Mode::Delayed,
            2 => Mode::Automatic,
            3 => Mode::Manual,
            4 => Mode::Disabled,
            _ => Mode::Unknown,
        };
        Ok(Self {
            start_error,
            start,
            delay_error,
            delay,
            mode,
        })
    }

    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }
    /// Whether the configuration was read at all.
    pub(crate) fn read(&self) -> bool {
        self.start_error == 0
    }

    /// At least one of the two queries failed.
    pub(crate) fn gap(&self) -> bool {
        self.start_error != 0 || self.delay_error != 0
    }

    pub(crate) fn label(&self) -> String {
        let mode = match self.mode {
            Mode::Manual => "manual (on demand)",
            Mode::Automatic => "automatic",
            Mode::Delayed => "automatic delayed",
            Mode::Disabled => "disabled",
            Mode::AutoUnspecified => "automatic, delay unknown",
            Mode::Unknown => "not determined",
        };
        let mut out = mode.to_owned();
        if self.start_error != 0 {
            out.push_str(&format!(" · type error {}", self.start_error));
        }
        if self.delay_error != 0 {
            out.push_str(&format!(" · flag error {}", self.delay_error));
        } else if self.delay == 1 && matches!(self.start, 3 | 4) {
            out.push_str(" · delay flag has no effect");
        }
        out
    }
}
