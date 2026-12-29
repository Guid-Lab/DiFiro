//! REG-06. Names of key nodes and key values. A name is either compressed
//! (flag KEY_COMP_NAME 0x0020 in a key node, VALUE_COMP_NAME 0x0001 in a
//! key value) or UTF-16LE. A compressed name is "extended ASCII": every
//! byte is a UTF-16 unit below 256 with its high byte removed, so it maps
//! one to one onto U+0000..U+00FF (Latin-1). A name that cannot be decoded
//! keeps its raw bytes and an error code; nothing is repaired or guessed.
//!
//! Format source: as in `hive` (M. Suhanov, regf, commit 88e878d), sections
//! "Key node" (offsets 72, 74 and 76, flag KEY_COMP_NAME), "Key value"
//! (flag VALUE_COMP_NAME) and the definition of an extended ASCII string.
use serde::Serialize;

/// Error codes of a name, in the order they are checked.
pub const NAME_LENGTH: &str = "name_length";
pub const NAME_ODD: &str = "name_odd";
pub const NAME_SURROGATE: &str = "name_surrogate";

/// One decoded name.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Name {
    /// The name as text; none when it cannot be decoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// latin1 (compressed) or utf16.
    pub encoding: &'static str,
    /// Length written in the record, in bytes.
    pub length: u16,
    /// Raw bytes of the name as read (at most `length`), in lowercase hex.
    /// Kept when the name has an error or a character a path cannot show
    /// as it is (NUL, backslash, other control characters).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
    /// name_length, name_odd or name_surrogate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
}

impl Name {
    /// Decodes a name whose record states `length` bytes; `avail` holds the
    /// bytes present in the cell after the fixed part (may be shorter).
    pub fn decode(avail: &[u8], length: u16, compressed: bool) -> Name {
        let want = usize::from(length);
        let raw = &avail[..want.min(avail.len())];
        let encoding = if compressed { "latin1" } else { "utf16" };
        let error = if raw.len() < want {
            Some(NAME_LENGTH)
        } else if !compressed && raw.len() % 2 == 1 {
            Some(NAME_ODD)
        } else {
            None
        };
        let text = match error {
            Some(_) => None,
            None if compressed => Some(raw.iter().map(|b| char::from(*b)).collect::<String>()),
            None => {
                let units: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                String::from_utf16(&units).ok()
            }
        };
        let error = match (error, &text) {
            (None, None) => Some(NAME_SURROGATE),
            (e, _) => e,
        };
        let keep = error.is_some()
            || text
                .as_deref()
                .is_some_and(|t| t.chars().any(|c| c == '\\' || c.is_control()));
        Name {
            text,
            encoding,
            length,
            raw_hex: keep.then(|| hex(raw)),
            error,
        }
    }

    /// Bytes of the name as read, in hex, also when not kept in `raw_hex`.
    pub fn line(&self, offset: u32, avail: &[u8]) -> String {
        let raw = &avail[..usize::from(self.length).min(avail.len())];
        format!(
            "{offset}\t{}\t{}\t{}\n",
            self.encoding,
            hex(raw),
            self.error.unwrap_or("-")
        )
    }

    pub fn has_nul(&self) -> bool {
        self.text.as_deref().is_some_and(|t| t.contains('\0'))
    }
    pub fn has_separator(&self) -> bool {
        self.text.as_deref().is_some_and(|t| t.contains('\\'))
    }
    /// The name for a message: text with control characters escaped, or the
    /// raw bytes when it has no text.
    pub fn shown(&self) -> String {
        match &self.text {
            Some(t) => t.escape_debug().to_string(),
            None => format!("<{}>", self.raw_hex.as_deref().unwrap_or("")),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn compressed_is_latin1_byte_for_byte() {
        let n = Name::decode(b"Software", 8, true);
        assert_eq!(n.text.as_deref(), Some("Software"));
        assert_eq!(
            (n.encoding, n.error, n.raw_hex.as_deref()),
            ("latin1", None, None)
        );
        // Bytes 0x80..0xff are U+0080..U+00FF, not a code page.
        let n = Name::decode(&[b'K', 0xe9, 0x80, 0xff], 4, true);
        assert_eq!(n.text.as_deref(), Some("K\u{e9}\u{80}\u{ff}"));
        assert_eq!(n.error, None);
        assert_eq!(
            n.raw_hex.as_deref(),
            Some("4be980ff"),
            "U+0080 is a control"
        );
    }

    #[test]
    fn utf16_names_decode_with_pairs() {
        let b = utf16("Zażółć 🦊");
        let n = Name::decode(&b, b.len() as u16, false);
        assert_eq!(n.text.as_deref(), Some("Zażółć 🦊"));
        assert_eq!((n.encoding, n.error), ("utf16", None));
        assert!(n.raw_hex.is_none());
        // The same bytes as a compressed name are other text, no error.
        let n = Name::decode(&b, b.len() as u16, true);
        assert_eq!(n.text.unwrap().chars().count(), b.len());
    }

    #[test]
    fn bad_names_keep_raw_bytes() {
        // Odd UTF-16 length.
        let n = Name::decode(b"abc", 3, false);
        assert_eq!((n.text.as_deref(), n.error), (None, Some(NAME_ODD)));
        assert_eq!(n.raw_hex.as_deref(), Some("616263"));
        // Unpaired high and low surrogates.
        for raw in [[0x00, 0xd8, b'a', 0], [b'a', 0, 0x00, 0xdc]] {
            let n = Name::decode(&raw, 4, false);
            assert_eq!(n.error, Some(NAME_SURROGATE));
            assert!(n.text.is_none());
            assert_eq!(n.raw_hex.as_deref(), Some(hex(&raw).as_str()));
        }
        // Longer than the cell: the bytes present are kept.
        let n = Name::decode(b"Soft", 9, true);
        assert_eq!((n.error, n.length), (Some(NAME_LENGTH), 9));
        assert_eq!(n.raw_hex.as_deref(), Some("536f6674"));
        assert_eq!(n.line(40, b"Soft"), "40\tlatin1\t536f6674\tname_length\n");
        assert_eq!(n.shown(), "<536f6674>");
    }

    #[test]
    fn special_characters_are_kept_and_shown() {
        let n = Name::decode(b"Run\0x", 5, true);
        assert!(n.has_nul() && !n.has_separator());
        assert_eq!(n.error, None);
        assert_eq!(n.raw_hex.as_deref(), Some("52756e0078"));
        assert_eq!(n.shown(), "Run\\0x");
        let n = Name::decode(b"a\\b", 3, true);
        assert!(n.has_separator());
        assert_eq!(n.raw_hex.as_deref(), Some("615c62"));
        // Empty name: no error at this level.
        let n = Name::decode(b"", 0, false);
        assert_eq!((n.text.as_deref(), n.error), (Some(""), None));
        assert_eq!(n.line(8, b""), "8\tutf16\t\t-\n");
    }
}
