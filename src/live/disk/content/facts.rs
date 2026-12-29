//! Named facts of one file.
use serde_json::{Value, json};

const MAX: usize = 5_000;
const LONGEST: usize = 2_000;

#[derive(Default)]
pub struct Facts {
    pub rows: Vec<Value>,
    /// What could not be read, with the reason.
    pub failed: Vec<(&'static str, String)>,
    pub left: usize,
}

/// One line without control characters, cut when it is very long.
pub fn line(text: &str) -> String {
    let mut out = String::new();
    for (i, c) in text
        .trim_matches(['\0', ' ', '\r', '\n', '\t'])
        .chars()
        .enumerate()
    {
        if i == LONGEST {
            out.push('…');
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

impl Facts {
    pub fn add(&mut self, group: &str, name: &str, value: impl AsRef<str>) {
        let value = moment(line(value.as_ref()));
        if value.is_empty() {
            return;
        }
        if self.rows.len() == MAX {
            self.left += 1;
            return;
        }
        let number = self.rows.len();
        self.rows
            .push(json!({"number": number, "group": group, "name": name, "value": value}));
    }

    pub fn some(&mut self, group: &str, name: &str, value: Option<impl AsRef<str>>) {
        if let Some(value) = value {
            self.add(group, name, value);
        }
    }

    pub fn fail(&mut self, group: &'static str, why: impl ToString) {
        self.failed.push((group, why.to_string()));
    }

    /// The first value under a name, in any group.
    pub fn get(&self, names: &[&str]) -> Option<&str> {
        names.iter().find_map(|name| {
            let row = self.rows.iter().find(|r| r["name"] == *name)?;
            row["value"].as_str()
        })
    }
}

/// "1 file", "2 files".
pub fn many(n: u64, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// "2026-01-02T03:04:05Z" as "2026-01-02 03:04:05 UTC", any other text as it is.
fn moment(text: String) -> String {
    let shape = |(at, c): (usize, u8)| match at {
        4 | 7 => c == b'-',
        10 => c == b'T',
        13 | 16 => c == b':',
        19 => c == b'.',
        _ => c.is_ascii_digit(),
    };
    match text.strip_suffix('Z') {
        Some(t) if t.len() == 19 || t.len() > 20 => {
            if t.bytes().enumerate().all(shape) {
                format!("{} {} UTC", &t[..10], &t[11..])
            } else {
                text
            }
        }
        _ => text,
    }
}

/// "1,234,567 bytes".
pub fn bytes(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out + if n == 1 { " byte" } else { " bytes" }
}

/// Seconds since 1970 as UTC, or None for a time that cannot be shown.
pub fn unix(seconds: i64) -> Option<String> {
    let since = seconds.checked_add(11_644_473_600)?;
    let filetime = u64::try_from(since).ok()?.checked_mul(10_000_000)?;
    (filetime < 0x7fff_0000_0000_0000).then(|| {
        let text = crate::original::utc(filetime);
        text.split_once('.')
            .map_or(text.clone(), |(s, _)| format!("{s}Z"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_one_clean_line() {
        let mut f = Facts::default();
        f.add("A", "Empty", "\0 ");
        f.add("A", "Name", "a\r\nb\0");
        f.some("A", "None", None::<&str>);
        assert_eq!(f.rows.len(), 1);
        assert_eq!(f.get(&["x", "Name"]), Some("a  b"));
        assert_eq!(line(&"x".repeat(3000)).chars().count(), 2001);
        for (written, shown) in [
            ("2026-01-02T03:04:05Z", "2026-01-02 03:04:05 UTC"),
            ("2026-01-02T03:04:05.25Z", "2026-01-02 03:04:05.25 UTC"),
            ("2026-01-02T03:04:05.Z", "2026-01-02T03:04:05.Z"),
            ("2026-01-02T03:04:05+01:00", "2026-01-02T03:04:05+01:00"),
        ] {
            assert_eq!(moment(written.into()), shown);
        }
        assert_eq!(
            (many(1, "file"), many(0, "rule")),
            ("1 file".into(), "0 rules".into())
        );
        assert_eq!(bytes(1), "1 byte");
        assert_eq!(bytes(1_234_567), "1,234,567 bytes");
        assert_eq!(unix(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(unix(i64::MAX), None);
    }
}
