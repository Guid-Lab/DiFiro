//! Elevation of the running DiFiro process, recorded with every new session.
//! It says nothing about the process that made an imported file.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rights {
    Administrator,
    Standard,
    Unknown,
}

// Only unit tests may substitute a single reading on the current thread.
#[cfg(test)]
thread_local! {
    pub(crate) static NEXT: std::cell::Cell<Option<Rights>> = const { std::cell::Cell::new(None) };
}

impl Rights {
    /// A failed query is recorded as unknown, never as either level.
    pub fn current() -> Self {
        #[cfg(test)]
        if let Some(reading) = NEXT.take() {
            return reading;
        }
        #[cfg(windows)]
        if let Ok(elevated) = difiro_disk_space::elevated() {
            return if elevated {
                Self::Administrator
            } else {
                Self::Standard
            };
        }
        Self::Unknown
    }

    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::Administrator => "Administrator",
            Self::Standard => "No administrator rights",
            Self::Unknown => "Not determined",
        }
    }

    /// Wording shared by the window, the command line and the HTML report.
    pub fn warning(self) -> Option<&'static str> {
        match self {
            Self::Administrator => None,
            Self::Standard => Some(
                "Without administrator rights, Windows may hide some data without any message, so results may be incomplete. This mode is not recommended.",
            ),
            Self::Unknown => Some(
                "It was not determined whether DiFiro has administrator rights. Results may be incomplete.",
            ),
        }
    }
}
