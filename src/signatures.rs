//! DEL-11. Signatures of file types: how a file begins and ends. A set is a
//! JSON file that an examiner can change, with a version of its own.
use crate::hash;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

pub mod structure;

pub const SCHEMA: &str = "difiro.signatures/1";
/// The set that comes with the program.
pub const BUILTIN: &str = include_str!("../rules/signatures/difiro-common.json");

const LARGEST_SET: usize = 4 << 20;
const MOST: usize = 1000;
/// The longest header and the last place where it can begin.
const LONGEST: usize = 256;
const LAST_OFFSET: usize = 4096;
/// Bytes from the start of a file that a header can need.
pub const REACH: usize = LONGEST + LAST_OFFSET;
const LARGEST_FILE: u64 = 1 << 40;

type Told<T> = std::result::Result<T, String>;

/// Bytes where None fits every byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    bytes: Vec<Option<u8>>,
    any_case: bool,
}

impl Pattern {
    fn hex(text: &str, any_case: bool) -> Told<Self> {
        let mut bytes = Vec::new();
        for part in text.split_ascii_whitespace() {
            bytes.push(match part {
                "??" => None,
                _ if part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    u8::from_str_radix(part, 16).ok()
                }
                _ => return Err(format!("{part:?} is not a byte such as FF or ??")),
            });
        }
        Self::new(bytes, any_case)
    }

    fn new(bytes: Vec<Option<u8>>, any_case: bool) -> Told<Self> {
        if bytes.len() > LONGEST {
            return Err(format!("longer than {LONGEST} bytes"));
        }
        if bytes.iter().flatten().count() < 2 {
            return Err("fewer than 2 bytes with a value".into());
        }
        Ok(Self { bytes, any_case })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Whether the pattern fits the start of the data.
    pub fn fits(&self, data: &[u8]) -> bool {
        data.len() >= self.bytes.len()
            && self.bytes.iter().zip(data).all(|(want, is)| match want {
                None => true,
                Some(want) if self.any_case => want.eq_ignore_ascii_case(is),
                Some(want) => want == is,
            })
    }

    fn find(&self, data: &[u8]) -> Option<usize> {
        (0..(data.len() + 1).saturating_sub(self.len())).find(|at| self.fits(&data[*at..]))
    }
    fn find_last(&self, data: &[u8]) -> Option<usize> {
        let all = 0..(data.len() + 1).saturating_sub(self.len());
        all.rev().find(|at| self.fits(&data[*at..]))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Which {
    #[default]
    First,
    Last,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    id: String,
    title: String,
    extension: String,
    header: Option<String>,
    header_text: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    ignore_case: bool,
    footer: Option<String>,
    footer_text: Option<String>,
    #[serde(default)]
    footer_match: Which,
    #[serde(default)]
    min_size: u64,
    max_size: u64,
    structure: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Signature {
    pub id: String,
    pub title: String,
    pub extension: String,
    pub header: Pattern,
    /// Where the header lies in the file.
    pub offset: usize,
    pub footer: Option<Pattern>,
    pub which: Which,
    pub min: u64,
    pub max: u64,
    /// A format that the program knows, checked beyond the header.
    pub structure: Option<String>,
}

fn word(text: &str, longest: usize) -> bool {
    (1..=longest).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn pattern(
    what: &str,
    hex: Option<&str>,
    text: Option<&str>,
    any_case: bool,
) -> Told<Option<Pattern>> {
    let made = match (hex, text) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => Err("written both as bytes and as text".into()),
        (Some(hex), None) => Pattern::hex(hex, any_case),
        (None, Some(text)) => Pattern::new(text.bytes().map(Some).collect(), any_case),
    };
    made.map(Some).map_err(|why| format!("{what}: {why}"))
}

impl Signature {
    fn read(raw: Value) -> Told<Self> {
        let raw: Raw = serde_json::from_value(raw).map_err(|e| e.to_string())?;
        let (case, none) = (raw.ignore_case, || "there is no header".to_string());
        let header = pattern(
            "header",
            raw.header.as_deref(),
            raw.header_text.as_deref(),
            case,
        )?;
        let footer = pattern(
            "footer",
            raw.footer.as_deref(),
            raw.footer_text.as_deref(),
            case,
        )?;
        if !word(&raw.id, 64) {
            return Err("the id is 1 to 64 letters, digits, hyphens and underscores".into());
        }
        if !word(&raw.extension, 16) {
            return Err("the extension is 1 to 16 letters and digits, without a dot".into());
        }
        if raw.title.trim().is_empty() || raw.title.len() > 200 {
            return Err("the title is 1 to 200 characters".into());
        }
        if raw.offset > LAST_OFFSET {
            return Err(format!("the header begins after byte {LAST_OFFSET}"));
        }
        if raw.max_size == 0 || raw.max_size > LARGEST_FILE || raw.min_size > raw.max_size {
            return Err("the sizes are not min_size <= max_size <= 1 TB".into());
        }
        if let Some(name) = &raw.structure
            && !structure::NAMES.contains(&name.as_str())
        {
            let known = structure::NAMES.join(", ");
            return Err(format!(
                "the structure {name:?} is not known, only {known} are"
            ));
        }
        Ok(Self {
            header: header.ok_or_else(none)?,
            id: raw.id,
            title: raw.title,
            extension: raw.extension.to_lowercase(),
            offset: raw.offset,
            footer,
            which: raw.footer_match,
            min: raw.min_size,
            max: raw.max_size,
            structure: raw.structure,
        })
    }

    /// Whether a file of this type can begin where the data begins.
    pub fn begins(&self, data: &[u8]) -> bool {
        data.get(self.offset..).is_some_and(|d| self.header.fits(d))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSet {
    schema: String,
    id: String,
    title: String,
    version: String,
    #[serde(default)]
    date: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    license: String,
    signatures: Vec<Value>,
}

/// One file with signatures, as it was used.
#[derive(Debug, Clone)]
pub struct Set {
    pub id: String,
    pub title: String,
    pub version: String,
    pub date: String,
    pub source: String,
    pub license: String,
    pub sha256: String,
    pub text: String,
    pub signatures: Vec<Signature>,
    /// Signatures that are refused, each with its reason.
    pub refused: Vec<(String, String)>,
}

/// Whether a file says that it is a signature set.
pub fn is(data: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Only {
        schema: String,
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    serde_json::from_slice(data).is_ok_and(|o: Only| o.schema.starts_with("difiro.signatures/"))
}

/// Reads a set. A wrong signature is refused with a reason and the others
/// are used.
pub fn read(data: &[u8]) -> Told<Set> {
    if data.len() > LARGEST_SET {
        return Err(format!("larger than {} MB", LARGEST_SET >> 20));
    }
    let text = std::str::from_utf8(data).map_err(|_| "not UTF-8 text")?;
    let plain = text.strip_prefix('\u{feff}').unwrap_or(text);
    let raw: RawSet = serde_json::from_str(plain).map_err(|e| e.to_string())?;
    if raw.schema != SCHEMA {
        return Err(format!("the schema is {:?}, not {SCHEMA:?}", raw.schema));
    }
    if !word(&raw.id, 64) {
        return Err("the id is 1 to 64 letters, digits, hyphens and underscores".into());
    }
    if raw.version.trim().is_empty() {
        return Err("there is no version".into());
    }
    if raw.signatures.len() > MOST {
        return Err(format!("more than {MOST} signatures"));
    }
    let (mut signatures, mut refused) = (Vec::<Signature>::new(), Vec::new());
    let mut ids = HashSet::new();
    for (n, value) in raw.signatures.into_iter().enumerate() {
        let id = value.get("id").and_then(Value::as_str);
        let label = id.map_or_else(|| format!("Signature {}", n + 1), str::to_owned);
        match Signature::read(value) {
            Ok(s) if !ids.insert(s.id.to_lowercase()) => {
                refused.push((label, "the id is there twice".into()));
            }
            Ok(s) => signatures.push(s),
            Err(why) => refused.push((label, why)),
        }
    }
    Ok(Set {
        id: raw.id,
        title: raw.title,
        version: raw.version,
        date: raw.date,
        source: raw.source,
        license: raw.license,
        sha256: hash(data),
        text: text.to_owned(),
        signatures,
        refused,
    })
}

/// The number of signatures in a file of a set, and what is wrong with it.
pub fn state(data: &[u8]) -> (usize, Option<String>) {
    match read(data) {
        Err(why) => (0, Some(why)),
        Ok(set) => {
            let why = set.refused.first().map(|(id, why)| {
                let more = match set.refused.len() {
                    1 => String::new(),
                    n => format!(" and {} more", n - 1),
                };
                format!(
                    "{id} is refused{more}: {why}. The other {} are used",
                    set.signatures.len()
                )
            });
            (set.signatures.len(), why)
        }
    }
}

/// How the end of a file was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Header,
    Structure,
    Footer,
    /// The size is only the limit of the signature or of the medium.
    Unknown,
}

impl End {
    pub fn text(self) -> &'static str {
        match self {
            Self::Header => "Size in the header",
            Self::Structure => "End of the structure",
            Self::Footer => "Footer",
            Self::Unknown => "Not found",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    pub size: u64,
    pub end: End,
    /// None when the program has no check for the format.
    pub structure: Option<std::result::Result<(), String>>,
    /// A better extension than the one of the signature.
    pub extension: Option<&'static str>,
}

const PIECE: usize = 256 << 10;

/// Files begin at sectors, so the next header at one is another file.
const SECTOR: u64 = 512;

/// The end of the footer inside of the size limits, or the place where the
/// file has to end at the latest.
fn footer(s: &Signature, b: &mut dyn structure::Bytes, limit: u64) -> (u64, End) {
    let Some(f) = &s.footer else {
        return (limit, End::Unknown);
    };
    let (mut found, mut limit) = (None, limit);
    let first = (s.offset + s.header.len()) as u64;
    let mut at = first.max(s.min.saturating_sub(f.len() as u64));
    let mut sector = SECTOR;
    while at < limit {
        let room = (limit - at).min((PIECE + REACH) as u64) as usize;
        let data = b.at(at, room);
        if data.len() < room {
            limit = at + data.len() as u64;
        }
        sector = sector.max(at.next_multiple_of(SECTOR));
        while sector < limit.min(at + PIECE as u64) {
            if s.begins(&data[(sector - at) as usize..]) {
                limit = sector;
            }
            sector += SECTOR;
        }
        let end = (limit - at).min((PIECE + f.len() - 1) as u64) as usize;
        let place = match s.which {
            Which::First => f.find(&data[..end]),
            Which::Last => f.find_last(&data[..end]),
        };
        if let Some(place) = place {
            found = Some(at + (place + f.len()) as u64);
            if s.which == Which::First {
                break;
            }
        }
        at += PIECE as u64;
    }
    match found {
        Some(end) => (end, End::Footer),
        None => (limit, End::Unknown),
    }
}

/// Finds the end of a file and checks what is known of its format. `room` is
/// the number of bytes up to the end of the medium.
pub fn measure(s: &Signature, b: &mut dyn structure::Bytes, room: u64) -> Measured {
    let limit = s.max.min(room);
    let Some(name) = &s.structure else {
        let (size, end) = footer(s, b, limit);
        return Measured {
            size,
            end,
            structure: None,
            extension: None,
        };
    };
    if name == "pdf" {
        let (size, end) = footer(s, b, limit);
        let (size, state) = match end {
            End::Footer => structure::pdf(b, size, limit),
            _ => (size, Err("the end of the file is missing".into())),
        };
        return Measured {
            size,
            end,
            structure: Some(state),
            extension: None,
        };
    }
    match structure::check(name, b, limit) {
        Ok(f) if f.size > limit => Measured {
            size: limit,
            end: End::Unknown,
            structure: Some(Err(format!(
                "its size is {} bytes, more than the limit or the medium allows",
                f.size
            ))),
            extension: f.extension,
        },
        Ok(f) => Measured {
            size: f.size,
            end: f.end,
            structure: Some(match f.problem {
                Some(why) => Err(why),
                None => Ok(()),
            }),
            extension: f.extension,
        },
        Err(why) => {
            let (size, end) = footer(s, b, limit);
            Measured {
                size,
                end,
                structure: Some(Err(why)),
                extension: None,
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;

    pub fn set(signatures: Value) -> String {
        json!({"schema": SCHEMA, "id": "mine", "title": "My set", "version": "3", "signatures": signatures})
            .to_string()
    }
    fn one(more: Value) -> Value {
        let mut all = json!({"id": "a", "title": "A", "extension": "aaa", "header_text": "BEGIN", "max_size": 5000});
        for (name, value) in more.as_object().unwrap() {
            all[name] = value.clone();
        }
        json!([all])
    }
    fn found(more: Value, data: &[u8]) -> (u64, End) {
        let set = read(set(one(more)).as_bytes()).unwrap();
        assert_eq!(set.refused, []);
        assert!(set.signatures[0].begins(data));
        let m = measure(&set.signatures[0], &mut &data[..], data.len() as u64);
        assert_eq!(m.structure, None);
        (m.size, m.end)
    }

    #[test]
    fn a_wrong_signature_is_refused_with_its_reason() {
        for (more, why) in [
            (json!({"id": "a b"}), "the id is"),
            (json!({"extension": "a.b"}), "the extension is"),
            (json!({"title": " "}), "the title is"),
            (json!({"offset": 5000}), "after byte 4096"),
            (json!({"max_size": 0}), "the sizes are not"),
            (json!({"min_size": 6000}), "the sizes are not"),
            (json!({"structure": "doc"}), "\"doc\" is not known, only 7z"),
            (json!({"header": "41 42"}), "header: written both"),
            (json!({"header_text": null}), "there is no header"),
            (json!({"header_text": "A"}), "header: fewer than 2"),
            (json!({"footer": "41 ?? ??"}), "footer: fewer than 2"),
            (json!({"footer": "41 4"}), "footer: \"4\" is not a byte"),
            (json!({"footer": "+1 42"}), "\"+1\" is not a byte"),
            (json!({"footer_text": "x".repeat(300)}), "longer than 256"),
            (json!({"foter": "41 42"}), "unknown field"),
        ] {
            let read = read(set(one(more.clone())).as_bytes()).unwrap();
            assert_eq!(read.signatures.len(), 0, "{more}");
            assert!(read.refused[0].1.contains(why), "{why}: {:?}", read.refused);
        }
        let twice = json!([one(json!({}))[0], one(json!({"id": "A"}))[0], 5]);
        let text = set(twice);
        let read = read(text.as_bytes()).unwrap();
        assert_eq!(read.signatures.len(), 1);
        assert_eq!(
            read.refused[0],
            ("A".into(), "the id is there twice".into())
        );
        assert_eq!(read.refused[1].0, "Signature 3");
        let (count, why) = state(text.as_bytes());
        let why = why.unwrap();
        assert!(
            count == 1
                && why.starts_with("A is refused and 1 more: ")
                && why.ends_with("The other 1 are used"),
            "{why}"
        );
    }

    #[test]
    fn a_set_that_cannot_be_used_is_refused() {
        let good = set(json!([]));
        assert!(is(good.as_bytes()) && is(format!("\u{feff}{good}").as_bytes()));
        assert_eq!(read(good.as_bytes()).unwrap().sha256, hash(good.as_bytes()));
        for (from, to, why) in [
            ("signatures/1", "signatures/2", "the schema is"),
            ("\"3\"", "\"\"", "there is no version"),
            ("mine", "", "the id is"),
            ("\"title\"", "\"titel\"", "unknown field"),
        ] {
            let bad = good.replace(from, to);
            assert!(is(bad.as_bytes()));
            let told = read(bad.as_bytes()).unwrap_err();
            assert!(told.contains(why), "{told}");
            assert_eq!(state(bad.as_bytes()), (0, Some(told)));
        }
        assert!(!is(b"{\"schema\":\"other\"}") && !is(b"rule a { condition: true }"));
    }

    #[test]
    fn a_footer_ends_a_file() {
        let data = b"BEGIN one END two end three";
        let text = |more: Value| {
            let mut all = json!({"footer_text": "END"});
            for (name, value) in more.as_object().unwrap() {
                all[name] = value.clone();
            }
            found(all, data)
        };
        assert_eq!(text(json!({})), (13, End::Footer));
        assert_eq!(
            text(json!({"footer_match": "last", "ignore_case": true})),
            (21, End::Footer)
        );
        assert_eq!(
            text(json!({"min_size": 14, "ignore_case": true})),
            (21, End::Footer)
        );
        assert_eq!(text(json!({"min_size": 14})), (27, End::Unknown));
        assert_eq!(text(json!({"max_size": 12})), (12, End::Unknown));
        assert_eq!(
            found(json!({"footer": "45 ?? 44 20 74"}), data),
            (15, End::Footer)
        );
        assert_eq!(found(json!({}), data), (27, End::Unknown));
    }

    #[test]
    fn a_footer_is_found_in_every_part_of_a_large_file() {
        let more =
            |which| json!({"footer_text": "THE-END", "max_size": 5_000_000, "footer_match": which});
        for at in [PIECE - 3, PIECE, PIECE + 5, 3 * PIECE + 1] {
            let mut data = vec![b'.'; 4 * PIECE];
            data[..5].copy_from_slice(b"BEGIN");
            data[at + 5..at + 12].copy_from_slice(b"THE-END");
            for which in ["first", "last"] {
                assert_eq!(found(more(which), &data), (at as u64 + 12, End::Footer));
            }
            // The next file begins before the end of the first one.
            let next = (at / 512) * 512;
            data[next..next + 5].copy_from_slice(b"BEGIN");
            assert_eq!(found(more("last"), &data), (next as u64, End::Unknown));
        }
    }
}
