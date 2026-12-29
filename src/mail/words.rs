//! MAIL-14. Declared subject, sender and attachment name as inert text.
//! RFC 2047 encoded words and RFC 2231 parameters. Never a message body, never a path.
use super::{Field, mime};
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write};

const MAX_CHARS: usize = 1024;
const MAX_SECTIONS: usize = 64;
type Check<T> = Result<T, &'static str>;

/// Declared by the sender or stored by the client. Neither proves identity.
#[derive(Debug, Serialize, PartialEq)]
pub(in crate::mail) struct Text {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::mail) text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::mail) issue: Option<&'static str>,
}

impl Text {
    fn new(value: Check<String>) -> Self {
        match value {
            Ok(value) => {
                let (text, cut) = inert(value.trim());
                Self {
                    text: Some(text),
                    issue: cut.then_some("text_truncated"),
                }
            }
            Err(issue) => Self::failed(issue),
        }
    }

    pub(in crate::mail) fn failed(issue: &'static str) -> Self {
        Self {
            text: None,
            issue: Some(issue),
        }
    }

    pub(in crate::mail) fn describe(&self, label: &str, out: &mut String) {
        let text = match self.text.as_deref() {
            Some("") => "(empty)",
            Some(text) => text,
            None => "Read failed",
        };
        let _ = write!(out, "{label}: {text}");
        if let Some(issue) = self.issue {
            let _ = write!(out, " ({issue})");
        }
        out.push('\n');
    }
}

// Characters that can hide or reorder text are shown by their code point.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}')
}

fn inert(value: &str) -> (String, bool) {
    let mut out = String::new();
    let mut chars = value.chars();
    for c in chars.by_ref().take(MAX_CHARS) {
        if c == '\t' {
            out.push(' ');
        } else if hidden(c) {
            let _ = write!(out, "<U+{:04X}>", u32::from(c));
        } else {
            out.push(c);
        }
    }
    (out, chars.next().is_some())
}

// Upper half of the single-byte sets. U+FFFD marks an undefined byte.
const LATIN2: &str = "\u{a0}Ą˘Ł¤ĽŚ§¨ŠŞŤŹ\u{ad}ŽŻ°ą˛ł´ľśˇ¸šşťź˝žżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙";
const CP1250: &str = "€\u{fffd}‚\u{fffd}„…†‡\u{fffd}‰Š‹ŚŤŽŹ\u{fffd}‘’“”•–—\u{fffd}™š›śťžź\u{a0}ˇ˘Ł¤Ą¦§¨©Ş«¬\u{ad}®Ż°±˛ł´µ¶·¸ąş»Ľ˝ľżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙";
const CP1252: &str = "€\u{fffd}‚ƒ„…†‡ˆ‰Š‹Œ\u{fffd}Ž\u{fffd}\u{fffd}‘’“”•–—˜™š›œ\u{fffd}žŸ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ";

fn table(bytes: &[u8], low: u8, high: &str) -> Check<String> {
    let high: Vec<char> = high.chars().collect();
    bytes
        .iter()
        .map(|&b| {
            let c = if b < low {
                char::from(b)
            } else {
                high[usize::from(b - low)]
            };
            (c != '\u{fffd}').then_some(c)
        })
        .collect::<Option<String>>()
        .ok_or("invalid_text")
}

fn charset(name: &[u8], bytes: &[u8]) -> Check<String> {
    match name.to_ascii_lowercase().as_slice() {
        b"utf-8" | b"utf8" => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "invalid_text"),
        b"us-ascii" | b"ascii" => {
            if !bytes.is_ascii() {
                return Err("invalid_text");
            }
            Ok(bytes.iter().copied().map(char::from).collect())
        }
        b"iso-8859-1" | b"latin1" => Ok(bytes.iter().copied().map(char::from).collect()),
        b"iso-8859-2" | b"latin2" => table(bytes, 0xa0, LATIN2),
        b"windows-1250" | b"cp1250" => table(bytes, 0x80, CP1250),
        b"windows-1252" | b"cp1252" => table(bytes, 0x80, CP1252),
        _ => Err("unsupported_charset"),
    }
}

fn hex(c: u8) -> Option<u8> {
    char::from(c).to_digit(16).map(|n| n as u8)
}

fn escaped(input: &[u8], mark: u8, underscore: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = input;
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        if c == mark {
            let [hi, lo, next @ ..] = rest else {
                return None;
            };
            out.push(hex(*hi)? << 4 | hex(*lo)?);
            rest = next;
        } else {
            out.push(if underscore && c == b'_' { b' ' } else { c });
        }
    }
    Some(out)
}

struct Word<'a> {
    charset: &'a [u8],
    bytes: Vec<u8>,
    rest: &'a [u8],
}

// A malformed word stays literal, exactly as it was written.
fn word(input: &[u8]) -> Option<Word<'_>> {
    let body = input.strip_prefix(b"=?")?;
    let (charset, body) = body.split_at(body.iter().position(|&b| b == b'?')?);
    let [_, kind, b'?', body @ ..] = body else {
        return None;
    };
    let (text, rest) = body.split_at(body.iter().position(|&b| b == b'?')?);
    let rest = rest.strip_prefix(b"?=")?;
    if charset.is_empty() || !charset.iter().chain(text).all(u8::is_ascii_graphic) {
        return None;
    }
    let bytes = match kind.to_ascii_lowercase() {
        b'b' => mime::attachment::base64(text, usize::MAX)?,
        b'q' => escaped(text, b'=', true)?,
        _ => return None,
    };
    // RFC 2231 §5 permits a language after the charset.
    let charset = charset.split(|&b| b == b'*').next()?;
    Some(Word {
        charset,
        bytes,
        rest,
    })
}

fn phrase(input: &[u8]) -> Check<String> {
    fn flush(out: &mut String, pending: &mut Option<(Vec<u8>, Vec<u8>)>) -> Check<()> {
        if let Some((name, bytes)) = pending.take() {
            out.push_str(&charset(&name, &bytes)?);
        }
        Ok(())
    }
    let mut out = String::new();
    // Neighbours in one charset are joined first. Some writers split a character.
    let mut pending: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut rest = input;
    while !rest.is_empty() {
        let gap = rest.len() - rest.trim_ascii_start().len();
        let at = if pending.is_some() { gap } else { 0 };
        if let Some(w) = word(&rest[at..]) {
            match &mut pending {
                Some((name, bytes)) if name.eq_ignore_ascii_case(w.charset) => {
                    bytes.extend_from_slice(&w.bytes);
                }
                _ => {
                    flush(&mut out, &mut pending)?;
                    pending = Some((w.charset.to_vec(), w.bytes));
                }
            }
            rest = w.rest;
            continue;
        }
        flush(&mut out, &mut pending)?;
        out.push(char::from(rest[0]));
        rest = &rest[1..];
    }
    flush(&mut out, &mut pending)?;
    Ok(out)
}

/// Header text. `headers()` has already limited the input to printable ASCII.
pub(in crate::mail) fn header(unfolded: &[u8]) -> Text {
    Text::new(phrase(unfolded))
}

/// UTF-16LE text of a message property.
pub(in crate::mail) fn wide(bytes: &[u8]) -> Text {
    let (pairs, rest) = bytes.as_chunks::<2>();
    let units = pairs.iter().copied().map(u16::from_le_bytes);
    let text: Result<String, _> = char::decode_utf16(units).collect();
    Text::new(match text {
        Ok(text) if rest.is_empty() => Ok(text.trim_end_matches('\0').to_owned()),
        _ => Err("invalid_text"),
    })
}

fn parameters(mut input: &[u8], media: bool) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    mime::token(&mut input)?;
    if media {
        input = input.strip_prefix(b"/")?;
        mime::token(&mut input)?;
    }
    let mut out = Vec::new();
    while !input.is_empty() {
        input = input.strip_prefix(b";")?;
        if input.trim_ascii().is_empty() {
            break;
        }
        let key = mime::token(&mut input)?.to_ascii_lowercase();
        input = input.strip_prefix(b"=")?;
        out.push((key, mime::value(&mut input)?));
    }
    Some(out)
}

// RFC 2231 §§3-4. An extended name wins over a plain fallback, as RFC 6266 §4.3 asks.
fn parameter(list: &[(Vec<u8>, Vec<u8>)], name: &str) -> Option<Check<String>> {
    let mut plain = None;
    let mut sections = BTreeMap::new();
    for (key, value) in list {
        let Some(tail) = key.strip_prefix(name.as_bytes()) else {
            continue;
        };
        if tail.is_empty() {
            if plain.replace(value).is_some() {
                return Some(Err("duplicate_name"));
            }
            continue;
        }
        let Some(tail) = tail.strip_prefix(b"*") else {
            continue;
        };
        let (index, extended) = match tail.strip_suffix(b"*") {
            Some(index) => (index, true),
            None => (tail, tail.is_empty()),
        };
        let index = if tail.is_empty() {
            0
        } else {
            match std::str::from_utf8(index).ok().and_then(|s| {
                let n: usize = s.parse().ok()?;
                (n.to_string() == s && n < MAX_SECTIONS).then_some(n)
            }) {
                Some(n) => n,
                None => return Some(Err("invalid_name_section")),
            }
        };
        if sections.insert(index, (extended, value)).is_some() {
            return Some(Err("duplicate_name"));
        }
    }
    if sections.is_empty() {
        return plain.map(|value| phrase(value));
    }
    if sections.keys().copied().ne(0..sections.len()) {
        return Some(Err("missing_name_section"));
    }
    let mut set: &[u8] = b"us-ascii";
    let mut bytes = Vec::new();
    for (i, (extended, value)) in sections.into_values().enumerate() {
        let mut value = value.as_slice();
        if extended && i == 0 {
            let mut fields = value.splitn(3, |&b| b == b'\'');
            let (Some(name), Some(_), Some(rest)) = (fields.next(), fields.next(), fields.next())
            else {
                return Some(Err("invalid_name_encoding"));
            };
            if !name.is_empty() {
                set = name;
            }
            value = rest;
        }
        if extended {
            match escaped(value, b'%', false) {
                Some(part) => bytes.extend(part),
                None => return Some(Err("invalid_name_encoding")),
            }
        } else {
            bytes.extend_from_slice(value);
        }
    }
    Some(charset(set, &bytes))
}

/// `filename` of Content-Disposition, otherwise `name` of Content-Type.
pub(in crate::mail) fn file_name(fields: &[Field], data: &[u8]) -> Option<Text> {
    [
        ("Content-Disposition", false, "filename"),
        ("Content-Type", true, "name"),
    ]
    .into_iter()
    .find_map(|(header, media, name)| {
        let field = fields.iter().find(|f| f.name == header)?;
        parameter(&parameters(&field.unfolded(data), media)?, name).map(Text::new)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(raw: &str) -> String {
        header(raw.as_bytes()).text.unwrap()
    }
    fn named(raw: &str) -> Option<Check<String>> {
        parameter(&parameters(raw.as_bytes(), false).unwrap(), "filename")
    }

    #[test]
    fn single_byte_tables_cover_every_position() {
        for (set, low, text) in [
            (LATIN2, 0xa0, "Ą"),
            (CP1250, 0x80, "€"),
            (CP1252, 0x80, "€"),
        ] {
            assert_eq!(set.chars().count(), 256 - low);
            assert!(set.contains(text));
        }
        let word = "Zażółć gęślą jaźń";
        for (name, bytes) in [
            (
                "iso-8859-2",
                b"Za\xbf\xf3\xb3\xe6 g\xea\xb6l\xb1 ja\xbc\xf1".as_slice(),
            ),
            (
                "Windows-1250",
                b"Za\xbf\xf3\xb3\xe6 g\xea\x9cl\xb9 ja\x9f\xf1",
            ),
        ] {
            assert_eq!(charset(name.as_bytes(), bytes).unwrap(), word);
        }
        assert_eq!(charset(b"cp1252", b"\x80\xfc\x9f").unwrap(), "€üŸ");
        for (name, bytes) in [
            ("windows-1250", b"\x81".as_slice()),
            ("windows-1252", b"\x9d"),
            ("us-ascii", b"\x80"),
            ("utf-8", b"\xc5"),
        ] {
            assert_eq!(charset(name.as_bytes(), bytes), Err("invalid_text"));
        }
        assert_eq!(charset(b"koi8-r", b"a"), Err("unsupported_charset"));
    }

    #[test]
    fn encoded_words_join_and_malformed_stay_literal() {
        for (raw, text) in [
            (" Report 7", "Report 7"),
            (" =?utf-8?B?xYHDs2TFug==?=", "Łódź"),
            (" =?UTF-8?q?=C5=81=C3=B3d=C5=BA_1?= <a@b>", "Łódź 1 <a@b>"),
            (" =?utf-8?Q?a?= \t=?utf-8?Q?b?= c", "ab c"),
            // One character split between two words.
            (" =?utf-8?Q?=C5?= =?UTF-8?Q?=81?=", "Ł"),
            (" =?iso-8859-2*pl?Q?=A3?= =?utf-8?B?xYE=?=", "ŁŁ"),
            (" =?utf-8?X?a?=", "=?utf-8?X?a?="),
            (" =?utf-8?B?a?= x", "=?utf-8?B?a?= x"),
            (" =?utf-8?Q?=G0?=", "=?utf-8?Q?=G0?="),
            (" =?utf-8?Q?open", "=?utf-8?Q?open"),
            (" ", ""),
        ] {
            assert_eq!(shown(raw), text, "{raw}");
        }
        assert_eq!(
            header(b"=?koi8-r?Q?a?="),
            Text::failed("unsupported_charset")
        );
        assert_eq!(header(b"=?utf-8?Q?=C5?="), Text::failed("invalid_text"));
    }

    #[test]
    fn hidden_characters_are_visible_and_length_is_bounded() {
        assert_eq!(
            shown("=?utf-8?Q?a=E2=80=AEfdp.exe=0D=0A=00?="),
            "a<U+202E>fdp.exe<U+000D><U+000A><U+0000>"
        );
        let t = header(&vec![b'x'; MAX_CHARS + 1]);
        assert_eq!(t.text.unwrap().len(), MAX_CHARS);
        assert_eq!(t.issue, Some("text_truncated"));
    }

    #[test]
    fn extended_parameters_follow_sections() {
        for (raw, text) in [
            ("attachment; filename=a.txt", "a.txt"),
            ("attachment; filename=\"a \\\"b\\\".txt\";", "a \"b\".txt"),
            ("attachment; filename=\"=?utf-8?B?xYE=?=.txt\"", "Ł.txt"),
            (
                "attachment; filename=x; filename*=UTF-8'pl'%c5%81.txt",
                "Ł.txt",
            ),
            (
                "attachment; filename*1=\"b c.txt\"; filename*0*=utf-8''%C5%81",
                "Łb c.txt",
            ),
            ("attachment; filename*0=a; filename*1=b", "ab"),
        ] {
            assert_eq!(named(raw).unwrap().unwrap(), text, "{raw}");
        }
        for (raw, issue) in [
            ("attachment; filename=a; filename=b", "duplicate_name"),
            ("attachment; filename*0=a; filename*0*=b", "duplicate_name"),
            (
                "attachment; filename*0=a; filename*2=b",
                "missing_name_section",
            ),
            ("attachment; filename*01=a", "invalid_name_section"),
            ("attachment; filename*=plain", "invalid_name_encoding"),
            ("attachment; filename*=utf-8''%C", "invalid_name_encoding"),
            ("attachment; filename*=utf-8''%C5", "invalid_text"),
            ("attachment; filename*=big5''a", "unsupported_charset"),
        ] {
            assert_eq!(named(raw), Some(Err(issue)), "{raw}");
        }
        assert_eq!(named("attachment"), None);
        assert_eq!(named("attachment; filenames=a"), None);
    }

    #[test]
    fn wide_text_requires_whole_units() {
        assert_eq!(wide(b"A\0B\x01\0\0").text.unwrap(), "A\u{142}");
        assert_eq!(wide(b"A\0B"), Text::failed("invalid_text"));
        assert_eq!(wide(b"\0\xd8"), Text::failed("invalid_text"));
    }
}
