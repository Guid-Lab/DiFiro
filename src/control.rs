//! UI-17. The control table shown before a saved session opens. The console
//! and the window take every word from here. The table is filled by
//! `batch::control`, which runs the same review as `review` and `view`.
use crate::view::Origin;
use serde::Serialize;

pub const SCHEMA: &str = "difiro.control/1";
pub const COLUMNS: [&str; 3] = ["Check", "Result", "Finding"];

pub const INDEX: &str = "Index and checksum from the record";
pub const FILES: &str = "Files and index";
pub const SCOPE: &str = "Collection scope";

pub const MATCH: &str = "Matches";
pub const MISMATCH: &str = "Does not match";
pub const UNCHECKED: &str = "Not checked";
pub const UNREAD: &str = "Read failed";
pub const COMPLETE: &str = "Full";
pub const LIMITED: &str = "Limited check";
pub const INCOMPLETE: &str = "Incomplete";
pub const STOPPED: &str = "Stopped";

pub const DETAILS: &str = "Details";
pub const CLOSED: &str =
    "Session not opened. Session data is shown only after a matching checksum check.";

#[derive(Debug, PartialEq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub result: &'static str,
    pub finding: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Control {
    pub schema: &'static str,
    /// Present only when the whole review passed.
    pub session: Option<Origin>,
    pub columns: [&'static str; 3],
    /// Always the three rows `INDEX`, `FILES`, `SCOPE`, in this order.
    pub checks: Vec<Check>,
    /// The session may be opened read-only.
    pub open: bool,
    /// One finding per entry. Texts from the session are escaped.
    pub details: Vec<String>,
}

impl Control {
    /// Fixed header: the session, never the viewing computer.
    pub fn caption(&self) -> String {
        self.session
            .as_ref()
            .map_or_else(|| CLOSED.into(), Origin::caption)
    }

    pub fn cells(&self) -> impl Iterator<Item = [&str; 3]> {
        self.checks
            .iter()
            .map(|c| [c.name, c.result, c.finding.as_str()])
    }

    /// The whole control as text to read and copy: no finding is cut to the
    /// width of a column. Lines end with CR LF.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for [name, result, finding] in self.cells() {
            out.push_str(&format!("{name}: {result}\r\n{finding}\r\n\r\n"));
        }
        if !self.details.is_empty() {
            out.push_str(DETAILS);
            for line in &self.details {
                out.push_str("\r\n");
                out.push_str(line);
            }
        }
        out.truncate(out.trim_end().len());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_keeps_every_finding_whole() {
        let check = |name, finding: &str| Check {
            name,
            result: MATCH,
            finding: finding.into(),
        };
        let mut control = Control {
            schema: SCHEMA,
            session: None,
            columns: COLUMNS,
            checks: vec![check(INDEX, "a."), check(FILES, "b.")],
            open: false,
            details: Vec::new(),
        };
        let rows = "Index and checksum from the record: Matches\r\na.\r\n\r\nFiles and index: Matches\r\nb.";
        assert_eq!(control.text(), rows);
        control.details = vec!["x".into(), "y".into()];
        assert_eq!(control.text(), format!("{rows}\r\n\r\nDetails\r\nx\r\ny"));
        assert_eq!(control.caption(), CLOSED);
    }
}
