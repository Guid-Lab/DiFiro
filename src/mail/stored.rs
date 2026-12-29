//! MAIL-08. Lines that Mozilla clients put in front of a stored message copy.
//! Observed in Windows with Thunderbird, Betterbird and SeaMonkey (testy/MAIL-08/probki).
use super::{Serialize, hash};

/// Three consecutive lines in the exact order written by the clients. The values
/// of the key words stay out of the report, only their presence is recorded.
#[derive(Debug, Serialize)]
pub(super) struct ClientFields {
    start: usize,
    pub(super) end: usize,
    sha256: String,
    status: String,
    status2: String,
    keywords_present: bool,
}

fn hex(value: &[u8], len: usize) -> Option<String> {
    (value.len() == len && value.iter().all(u8::is_ascii_hexdigit))
        .then(|| String::from_utf8_lossy(value).into_owned())
}

/// `base` is the position of `data` in the file named by the report.
pub(super) fn client_fields(data: &[u8], base: usize) -> Option<ClientFields> {
    let mut lines = data.split_inclusive(|&c| c == b'\n').take(3);
    let mut end = 0;
    let mut next = |name: &[u8]| {
        let line = lines.next()?;
        end += line.len();
        let value = line.strip_suffix(b"\r\n")?.strip_prefix(name)?;
        (line.len() <= 1024 && value.iter().all(|c| (b' '..=b'~').contains(c))).then_some(value)
    };
    let status = hex(next(b"X-Mozilla-Status: ")?, 4)?;
    let status2 = hex(next(b"X-Mozilla-Status2: ")?, 8)?;
    let keywords_present = next(b"X-Mozilla-Keys: ")?.iter().any(|&c| c != b' ');
    Some(ClientFields {
        start: base,
        end: base + end,
        sha256: hash(&data[..end]),
        status,
        status2,
        keywords_present,
    })
}

impl ClientFields {
    pub(super) fn summary(&self) -> String {
        format!(
            "Fields added by the client [{}..{}) · SHA-256 {} · X-Mozilla-Status {} · Status2 {} · keywords {}. They are not part of the EML derivative.\n",
            self.start,
            self.end,
            self.sha256,
            self.status,
            self.status2,
            if self.keywords_present {
                "present"
            } else {
                "none"
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIELDS: &str = "X-Mozilla-Status: 0001\r\nX-Mozilla-Status2: 00000000\r\nX-Mozilla-Keys:                 \r\n";

    #[test]
    fn only_the_exact_client_prefix_is_separated() {
        let data = format!("{FIELDS}From: a\r\n");
        let f = client_fields(data.as_bytes(), 34).unwrap();
        assert_eq!((f.start, f.end), (34, 34 + FIELDS.len()));
        assert_eq!(f.sha256, hash(FIELDS.as_bytes()));
        assert_eq!(
            (f.status.as_str(), f.status2.as_str()),
            ("0001", "00000000")
        );
        assert!(!f.keywords_present);
        let tagged = FIELDS.replace("Keys:  ", "Keys: HIDDEN");
        let f = client_fields(tagged.as_bytes(), 0).unwrap();
        assert!(f.keywords_present && !f.summary().contains("HIDDEN"));
        assert!(!serde_json::to_string(&f).unwrap().contains("HIDDEN"));
        for bad in [
            FIELDS.replace("0001", "001"),
            FIELDS.replace("0001", "000g"),
            FIELDS.replace("00000000", "0000000"),
            FIELDS.replace("\r\n", "\n"),
            FIELDS.replace("X-Mozilla-Status2", "X-Mozilla-Status3"),
            FIELDS.replace("X-Mozilla-Status", "x-mozilla-status"),
            FIELDS.replace("Keys:  ", "Keys: \t"),
            FIELDS[24..].to_string(),
            format!("From: a\r\n{FIELDS}"),
        ] {
            assert!(client_fields(bad.as_bytes(), 0).is_none(), "{bad:?}");
        }
        for n in 0..FIELDS.len() {
            assert!(client_fields(&FIELDS.as_bytes()[..n], 0).is_none());
        }
    }
}
