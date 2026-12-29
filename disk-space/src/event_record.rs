//! EVENTLOGRECORD (winnt.h) of the Event Logging API, the only event log of
//! Windows before Vista. Parsing only: no Windows call, every offset is checked.

const SIGNATURE: u32 = 0x654c_664c;
const HEADER: usize = 56;
const CLASSIC: u64 = 1 << 55;
const AUDIT_SUCCESS: u64 = 1 << 53;
const AUDIT_FAILURE: u64 = 1 << 52;
const UNIX_EPOCH: u64 = 116_444_736_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub number: u32,
    /// Seconds since 1970, UTC.
    pub generated: u32,
    pub id: u16,
    pub qualifiers: u16,
    pub kind: u16,
    pub category: u16,
    pub source: String,
    pub computer: String,
    pub user: Option<String>,
    pub strings: Vec<String>,
    pub binary: Vec<u8>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The text at `at` and the offset behind its terminator.
fn text(b: &[u8], at: usize) -> Option<(String, usize)> {
    let units: Vec<u16> = b
        .get(at..)?
        .as_chunks()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|u| *u != 0)
        .collect();
    let end = at + units.len() * 2 + 2;
    (end <= b.len()).then(|| (String::from_utf16_lossy(&units), end))
}

pub(crate) fn sid(b: &[u8]) -> Option<String> {
    let count = usize::from(*b.get(1)?);
    let authority = b
        .get(2..8)?
        .iter()
        .fold(0u64, |n, b| n << 8 | u64::from(*b));
    let mut out = format!("S-{}-{authority}", b[0]);
    for part in b.get(8..8 + count * 4)?.as_chunks().0 {
        out.push_str(&format!("-{}", u32::from_le_bytes(*part)));
    }
    Some(out)
}

impl Record {
    /// The record at the start of `bytes` and its length.
    pub fn parse(bytes: &[u8]) -> Option<(Self, usize)> {
        let len = u32_at(bytes, 0)? as usize;
        if len < HEADER + 4 || u32_at(bytes, 4)? != SIGNATURE {
            return None;
        }
        // The length is repeated at the end.
        let b = bytes.get(..len)?;
        if u32_at(b, len - 4)? as usize != len {
            return None;
        }
        let b = &b[..len - 4];
        let event = u32_at(b, 20)?;
        let (source, next) = text(b, HEADER)?;
        let (computer, _) = text(b, next)?;
        let mut strings = Vec::new();
        let mut at = u32_at(b, 36)? as usize;
        for _ in 0..u16_at(b, 26)? {
            let (s, next) = text(b, at)?;
            strings.push(s);
            at = next;
        }
        let part = |size: usize, offset: usize| -> Option<&[u8]> {
            let (size, at) = (u32_at(b, size)? as usize, u32_at(b, offset)? as usize);
            if size == 0 {
                return Some(&[]);
            }
            b.get(at..at.checked_add(size)?)
        };
        let user = part(40, 44)?;
        let record = Self {
            number: u32_at(b, 8)?,
            generated: u32_at(b, 12)?,
            id: event as u16,
            qualifiers: (event >> 16) as u16,
            kind: u16_at(b, 24)?,
            category: u16_at(b, 28)?,
            source,
            computer,
            user: if user.is_empty() {
                None
            } else {
                Some(sid(user)?)
            },
            strings,
            binary: part(48, 52)?.to_vec(),
        };
        Some((record, len))
    }

    /// The level that newer Windows shows for the same event type.
    pub fn level(&self) -> u32 {
        match self.kind {
            1 => 2,
            2 => 3,
            8 | 16 => 0,
            _ => 4,
        }
    }

    pub fn keywords(&self) -> u64 {
        CLASSIC
            | match self.kind {
                8 => AUDIT_SUCCESS,
                16 => AUDIT_FAILURE,
                _ => 0,
            }
    }

    pub fn filetime(&self) -> u64 {
        UNIX_EPOCH + u64::from(self.generated) * 10_000_000
    }

    /// The schema of newer Windows. The API gives whole seconds, no process
    /// and no thread, so those fields stay out.
    pub fn xml(&self, channel: &str) -> String {
        let mut out = format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='{}'/><EventID Qualifiers='{}'>{}</EventID><Level>{}</Level>\
             <Task>{}</Task><Keywords>{:#x}</Keywords><TimeCreated SystemTime='{}'/>\
             <EventRecordID>{}</EventRecordID><Channel>{}</Channel><Computer>{}</Computer>",
            escape(&self.source),
            self.qualifiers,
            self.id,
            self.level(),
            self.category,
            self.keywords(),
            iso(self.generated),
            self.number,
            escape(channel),
            escape(&self.computer),
        );
        match &self.user {
            Some(sid) => out.push_str(&format!("<Security UserID='{sid}'/>")),
            None => out.push_str("<Security/>"),
        }
        out.push_str("</System><EventData>");
        for s in &self.strings {
            out.push_str(&format!("<Data>{}</Data>", escape(s)));
        }
        if !self.binary.is_empty() {
            out.push_str("<Binary>");
            for b in &self.binary {
                out.push_str(&format!("{b:02X}"));
            }
            out.push_str("</Binary>");
        }
        out.push_str("</EventData></Event>");
        out
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            // Not allowed in XML 1.0.
            c if c < ' ' || matches!(c, '\u{fffe}' | '\u{ffff}') => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// Seconds since 1970 in the form of SystemTime.
fn iso(seconds: u32) -> String {
    let (days, rest) = (i64::from(seconds / 86_400), seconds % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.0000000Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// The XPath filters that DiFiro itself writes. Everything else is refused.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Filter {
    ids: Vec<u32>,
    record: Option<u64>,
    /// From, inclusive, and to, exclusive.
    window: Option<(String, String)>,
}

impl Filter {
    pub fn parse(query: &str) -> Option<Self> {
        let mut filter = Self::default();
        if query == "*" {
            return Some(filter);
        }
        let inner = query.strip_prefix("*[System[")?.strip_suffix("]]")?;
        if let Some(window) = inner.strip_prefix("TimeCreated[@SystemTime>='") {
            let (from, to) = window
                .strip_suffix("']")?
                .split_once("' and @SystemTime<'")?;
            filter.window = Some((bound(from)?, bound(to)?));
            return Some(filter);
        }
        let list = inner.strip_prefix('(')?.strip_suffix(')')?;
        if let Some(n) = list.strip_prefix("EventRecordID=") {
            filter.record = Some(n.parse().ok()?);
            return Some(filter);
        }
        for one in list.split(" or ") {
            filter.ids.push(one.strip_prefix("EventID=")?.parse().ok()?);
        }
        Some(filter)
    }

    pub fn matches(&self, r: &Record) -> bool {
        if !self.ids.is_empty() && !self.ids.contains(&u32::from(r.id)) {
            return false;
        }
        if self.record.is_some_and(|n| n != u64::from(r.number)) {
            return false;
        }
        self.window.as_ref().is_none_or(|(from, to)| {
            let time = iso(r.generated);
            *from <= time && time < *to
        })
    }
}

/// A UTC time with its fraction filled to seven digits, so that text order is
/// time order.
fn bound(text: &str) -> Option<String> {
    let body = text.strip_suffix('Z')?;
    let (whole, fraction) = body.split_once('.').unwrap_or((body, ""));
    let shape = whole.len() == 19
        && whole.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            _ => b.is_ascii_digit(),
        });
    let digits = fraction.len() <= 7 && fraction.bytes().all(|b| b.is_ascii_digit());
    (shape && digits).then(|| format!("{whole}.{fraction:0<7}Z"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn sample(kind: u16, strings: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; HEADER];
        b.extend(wide("Service Control Manager"));
        b.extend(wide("LAB"));
        let user = b.len() as u32;
        b.extend([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        let first = b.len() as u32;
        for s in strings {
            b.extend(wide(s));
        }
        let data = b.len() as u32;
        b.extend([0xde, 0xad]);
        b.resize(b.len().next_multiple_of(4) + 4, 0);
        let len = b.len() as u32;
        let end = b.len() - 4;
        b[end..].copy_from_slice(&len.to_le_bytes());
        for (at, n) in [
            (0, len),
            (4, SIGNATURE),
            (8, 77),
            (12, 1_766_707_200),
            (20, 0x4000_1b7c),
            (36, first),
            (40, 12),
            (44, user),
            (48, 2),
            (52, data),
        ] {
            b[at..at + 4].copy_from_slice(&n.to_le_bytes());
        }
        for (at, n) in [(24, kind), (26, strings.len() as u16), (28, 3)] {
            b[at..at + 2].copy_from_slice(&n.to_le_bytes());
        }
        b
    }

    #[test]
    fn a_record_is_read_and_written_as_event_xml() {
        let bytes = sample(4, &["Fast <User> & 'x'", "", "stopped\u{1}"]);
        let (r, len) = Record::parse(&bytes).unwrap();
        assert_eq!(len, bytes.len());
        assert_eq!((r.number, r.id, r.qualifiers), (77, 7036, 0x4000));
        assert_eq!(r.user.as_deref(), Some("S-1-5-18"));
        assert_eq!(r.computer, "LAB");
        assert_eq!(r.binary, [0xde, 0xad]);
        assert_eq!(r.level(), 4);
        assert_eq!(r.filetime(), 134_111_808_000_000_000);
        let xml = r.xml("System");
        for part in [
            "<EventID Qualifiers='16384'>7036</EventID>",
            "SystemTime='2025-12-26T00:00:00.0000000Z'",
            "<Data>Fast &lt;User&gt; &amp; &apos;x&apos;</Data><Data></Data><Data>stopped\u{fffd}</Data>",
            "<Binary>DEAD</Binary>",
            "<Security UserID='S-1-5-18'/>",
            "<Keywords>0x80000000000000</Keywords>",
        ] {
            assert!(xml.contains(part), "{part} in {xml}");
        }
    }

    #[test]
    fn event_types_map_to_levels_and_audit_keywords() {
        let of = |kind| Record::parse(&sample(kind, &[])).unwrap().0;
        assert_eq!([1, 2, 4, 0, 8].map(|k| of(k).level()), [2, 3, 4, 4, 0]);
        assert_eq!(of(8).keywords(), CLASSIC | AUDIT_SUCCESS);
        assert_eq!(of(16).keywords(), CLASSIC | AUDIT_FAILURE);
    }

    #[test]
    fn damaged_records_are_refused_without_a_panic() {
        let good = sample(1, &["one", "two"]);
        for cut in 0..good.len() {
            assert!(Record::parse(&good[..cut]).is_none(), "{cut}");
        }
        for (at, value) in [
            (0, 8),
            (0, u32::MAX),
            (4, 0),
            (26, 0xffff),
            (36, u32::MAX),
            (40, u32::MAX),
            (44, u32::MAX),
            (48, u32::MAX),
            (52, u32::MAX),
        ] {
            let mut bad = good.clone();
            bad[at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
            assert!(Record::parse(&bad).is_none(), "{at}");
        }
        for at in 0..good.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                let _ = Record::parse(&bad);
            }
        }
    }

    #[test]
    fn only_known_filters_are_accepted() {
        let (r, _) = Record::parse(&sample(4, &[])).unwrap();
        let hit = |q: &str| Filter::parse(q).map(|f| f.matches(&r));
        let window = |a: &str, b: &str| {
            hit(&format!(
                "*[System[TimeCreated[@SystemTime>='{a}' and @SystemTime<'{b}']]]"
            ))
        };
        assert_eq!(hit("*"), Some(true));
        assert_eq!(hit("*[System[(EventID=7036)]]"), Some(true));
        assert_eq!(hit("*[System[(EventID=1 or EventID=7036)]]"), Some(true));
        assert_eq!(hit("*[System[(EventID=1 or EventID=2)]]"), Some(false));
        assert_eq!(hit("*[System[(EventRecordID=77)]]"), Some(true));
        assert_eq!(hit("*[System[(EventRecordID=78)]]"), Some(false));
        let at = "2025-12-26T00:00:00.000Z";
        assert_eq!(window(at, "2025-12-26T00:00:00.0000001Z"), Some(true));
        assert_eq!(window("2025-12-25T00:00:00Z", at), Some(false));
        assert_eq!(
            window("2025-12-26T00:00:00.0000001Z", "2026-01-01T00:00:00.000Z"),
            Some(false)
        );
        for bad in [
            "",
            "*[System[]]",
            "*[System[()]]",
            "*[System[(Level=2)]]",
            "*[System[(EventID=7036 and Level=2)]]",
            "*[EventData[Data='x']]",
        ] {
            assert_eq!(hit(bad), None, "{bad}");
        }
        assert_eq!(window("2025-12-26", at), None);
        assert_eq!(window(at, "2025-12-26T00:00:00+01:00"), None);
    }

    #[test]
    fn dates_follow_the_calendar() {
        for (n, day) in [
            (0, "1970-01-01T00:00:00"),
            (951_782_400, "2000-02-29T00:00:00"),
            (1_078_099_199, "2004-02-29T23:59:59"),
            (u32::MAX, "2106-02-07T06:28:15"),
        ] {
            assert_eq!(iso(n), format!("{day}.0000000Z"));
        }
    }
}
