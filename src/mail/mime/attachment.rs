//! MAIL-04. Explicit attachment disposition only. Never materialize a named file.
use super::{Field, Issue, Serialize, Write, hash, token, value};
use crate::mail::words::{self, Text};

#[derive(Debug, Serialize)]
pub(in crate::mail) struct Attachment {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::mail) name: Option<Text>,
    body_start: usize,
    end: usize,
    raw_sha256: String,
    decoded: Option<Decoded>,
}

#[derive(Debug, Serialize)]
struct Decoded {
    encoding: &'static str,
    bytes: usize,
    sha256: String,
}

impl Attachment {
    pub(in crate::mail) fn decoded_size(&self) -> Option<usize> {
        self.decoded.as_ref().map(|d| d.bytes)
    }

    pub(in crate::mail) fn decoded_sum(&self) -> Option<&str> {
        self.decoded.as_ref().map(|d| d.sha256.as_str())
    }

    pub(in crate::mail) fn describe(&self, id: usize, s: &mut String) {
        let _ = writeln!(
            s,
            "MIME attachment #{id} · [{}..{}) · SHA-256 before decoding {}",
            self.body_start, self.end, self.raw_sha256
        );
        if let Some(name) = &self.name {
            name.describe("Attachment", s);
        }
        if let Some(d) = &self.decoded {
            let _ = writeln!(
                s,
                "After decoding ({}) · {} B · SHA-256 {}",
                d.encoding, d.bytes, d.sha256
            );
        } else {
            s.push_str("No checksum after decoding.\n");
        }
    }
}

fn disposition(mut input: &[u8]) -> Option<bool> {
    let kind = token(&mut input)?;
    while !input.is_empty() {
        input = input.strip_prefix(b";")?;
        token(&mut input)?;
        input = input.strip_prefix(b"=")?;
        value(&mut input)?;
    }
    match kind.to_ascii_lowercase().as_slice() {
        b"attachment" => Some(true),
        b"inline" => Some(false),
        _ => None,
    }
}

pub(super) fn read(
    fields: &[Field],
    data: &[u8],
    base: usize,
    body: usize,
    multipart: bool,
    issues: &mut Vec<Issue>,
) -> Option<Attachment> {
    let mut list = fields.iter().filter(|f| f.name == "Content-Disposition");
    let field = list.next()?;
    if let Some(extra) = list.next() {
        issues.push(Issue {
            offset: base + extra.start,
            reason: "duplicate_disposition",
        });
        return None;
    }
    match disposition(&field.unfolded(data)) {
        Some(true) => (),
        Some(false) => return None,
        None => {
            issues.push(Issue {
                offset: base + field.start,
                reason: "unsupported_disposition",
            });
            return None;
        }
    }
    // boundary() has already rejected duplicate transfer encodings.
    let enc = fields
        .iter()
        .find(|f| f.name == "Content-Transfer-Encoding");
    let name = enc.map(|f| f.unfolded(data).to_ascii_lowercase());
    let raw = &data[body..];
    let result = if multipart {
        Err("multipart_attachment")
    } else {
        decode(raw, name.as_deref().map(<[u8]>::trim_ascii))
    };
    let decoded = match result {
        Ok(d) => Some(d),
        Err(reason) => {
            issues.push(Issue {
                offset: base + body,
                reason,
            });
            None
        }
    };
    Some(Attachment {
        name: words::file_name(fields, data),
        body_start: base + body,
        end: base + data.len(),
        raw_sha256: hash(raw),
        decoded,
    })
}

// Only emit a digest after the entire transfer has been checked.
// Any extra buffer is bounded by the size of one leaf of the capped input.
fn decode(raw: &[u8], encoding: Option<&[u8]>) -> Result<Decoded, &'static str> {
    let out;
    let (encoding, bytes) = match encoding {
        Some(b"base64") => {
            out = base64(raw, 76).ok_or("invalid_base64")?;
            ("base64", out.as_slice())
        }
        Some(b"quoted-printable") => {
            out = quoted(raw).ok_or("invalid_quoted_printable")?;
            ("quoted-printable", out.as_slice())
        }
        Some(b"binary") => ("binary", raw),
        None | Some(b"7bit" | b"8bit") => {
            if encoding != Some(b"8bit") && !raw.is_ascii() {
                return Err("invalid_7bit");
            }
            for line in raw.split_inclusive(|&b| b == b'\n') {
                let v = line.strip_suffix(b"\r\n").unwrap_or(line);
                if v.len() > 998 || v.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
                    return Err("invalid_identity_body");
                }
            }
            (
                match encoding {
                    None => "7bit-default",
                    Some(b"8bit") => "8bit",
                    _ => "7bit",
                },
                raw,
            )
        }
        _ => return Err("unsupported_transfer_encoding"),
    };
    Ok(Decoded {
        encoding,
        bytes: bytes.len(),
        sha256: hash(bytes),
    })
}

fn sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(in crate::mail) fn base64(raw: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut block = [0; 4];
    let mut used = 0;
    let mut padded = false;
    for line in raw.split_inclusive(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\r\n").unwrap_or(line);
        if line.len() > width {
            return None;
        }
        for &c in line {
            if padded {
                return None;
            }
            block[used] = c;
            used += 1;
            if used != 4 {
                continue;
            }
            used = 0;
            let [a, b, c, d] = block;
            let (a, b) = (sextet(a)?, sextet(b)?);
            out.push(a << 2 | b >> 4);
            if c == b'=' {
                if d != b'=' || b & 15 != 0 {
                    return None;
                }
                padded = true;
                continue;
            }
            let c = sextet(c)?;
            out.push(b << 4 | c >> 2);
            if d == b'=' {
                if c & 3 != 0 {
                    return None;
                }
                padded = true;
            } else {
                out.push(c << 6 | sextet(d)?);
            }
        }
    }
    (used == 0).then_some(out)
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn quoted(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut soft = false;
    for line in raw.split_inclusive(|&c| c == b'\n') {
        let terminated = line.ends_with(b"\r\n");
        let mut v = line.strip_suffix(b"\r\n").unwrap_or(line);
        if v.len() > 76 || matches!(v.last(), Some(b' ' | b'\t')) {
            return None;
        }
        soft = terminated && v.ends_with(b"=");
        if soft {
            v = &v[..v.len() - 1];
        }
        while let Some((&c, tail)) = v.split_first() {
            v = tail;
            match c {
                b'=' => {
                    let [hi, lo, rest @ ..] = v else {
                        return None;
                    };
                    out.push(hex(*hi)? << 4 | hex(*lo)?);
                    v = rest;
                }
                b'\t' | 32..=126 => out.push(c),
                _ => return None,
            }
        }
        if terminated && !soft {
            out.extend_from_slice(b"\r\n");
        }
    }
    (!soft).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::parse;

    const HEAD: &str = "From: lab@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\n";
    const DISP: &str = "Content-Disposition: AtTachMent;\r\n filename=\"../Report;test\"\r\n";
    const ENC: &str = "Content-Transfer-Encoding: Base64\r\n";

    #[test]
    fn raw_and_decoded_bind_to_different_ranges() {
        let raw = "AAE\r\nC/w==";
        let input = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n{DISP}{ENC}\r\n{raw}\r\n--z\r\nContent-Disposition: inline; filename=HIDDEN\r\n\r\nHIDDEN\r\n--z--"
        );
        let r = parse(String::new(), input.as_bytes());
        assert_eq!(r.state, "ok");
        assert!(r.attachment.is_none());
        assert!(r.parts[1].attachment.is_none());
        let p = &r.parts[0];
        let a = p.attachment.as_ref().unwrap();
        assert_eq!(&input[a.body_start..a.end], raw);
        assert_eq!(a.raw_sha256, hash(raw.as_bytes()));
        assert_eq!(a.raw_sha256, p.body_sha256);
        let d = a.decoded.as_ref().unwrap();
        assert_eq!(d.encoding, "base64");
        assert_eq!(d.bytes, 4);
        assert_eq!(d.sha256, hash(&[0, 1, 2, 255]));
        for view in [r.summary(), serde_json::to_string(&r).unwrap()] {
            assert!(view.contains(&d.sha256) && view.contains(&a.raw_sha256));
            assert!(view.contains("../Report;test"));
            assert!(!view.contains("HIDDEN") && !view.contains("/w=="));
        }
    }

    #[test]
    fn strict_transfer_and_padding() {
        for (text, bytes) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9v\r\nYmFy\r\n", "foobar"),
        ] {
            assert_eq!(base64(text.as_bytes(), 76).unwrap(), bytes.as_bytes());
        }
        assert_eq!(base64(b"+///", 76).unwrap(), [251, 255, 255]);
        for bad in [
            "=",
            "A",
            "Zg",
            "Zg=",
            "=AAA",
            "A=AA",
            "Zg=A",
            "Zm=v",
            "Zh==",
            "Zm9=",
            "Zg==AAAA",
            "Zg==\r\nZg==",
            "Zm 9v",
            "Zm\n9v",
            "Zm9v!",
            "----",
        ] {
            assert!(base64(bad.as_bytes(), 76).is_none(), "{bad}");
        }
        assert!(base64(&[b'A'; 76], 76).is_some());
        assert!(base64(&[b'A'; 80], 76).is_none());
        assert_eq!(
            quoted(b"=00=\r\n=FF=3D=20\r\nend").unwrap(),
            b"\0\xff= \r\nend"
        );
        for bad in [
            "=", "=2", "=a0", "=XY", "==\r\nx", "x=\r\n", "x\n", "x\r", "x \r\n", "x\t", "\0",
        ] {
            assert!(quoted(bad.as_bytes()).is_none(), "{bad}");
        }
        assert!(quoted(&[b'A'; 76]).is_some());
        assert!(quoted(&[b'A'; 77]).is_none());
    }

    #[test]
    fn ambiguous_or_damaged_no_partial_digest() {
        for (header, reason) in [
            (format!("{DISP}{DISP}"), "duplicate_disposition"),
            (format!("{DISP}{ENC}{ENC}"), "duplicate_mime_field"),
            (
                "Content-Disposition: attachment; filename=\"bad\r\n".into(),
                "unsupported_disposition",
            ),
        ] {
            let r = parse(String::new(), format!("{HEAD}{header}\r\nZg==").as_bytes());
            assert_eq!(r.state, "incomplete");
            assert_eq!(r.issues[0].reason, reason);
            assert!(r.attachment.is_none());
        }
        for (enc, body, reason) in [
            ("base64", "Zg==!", "invalid_base64"),
            ("quoted-printable", "abc=", "invalid_quoted_printable"),
            ("x-private", "abc", "unsupported_transfer_encoding"),
            ("8bit", "x\n", "invalid_identity_body"),
        ] {
            let input = format!("{HEAD}{DISP}Content-Transfer-Encoding: {enc}\r\n\r\n{body}");
            let r = parse(String::new(), input.as_bytes());
            assert_eq!(r.state, "incomplete");
            assert_eq!(r.issues[0].reason, reason);
            let a = r.attachment.unwrap();
            assert!(a.decoded.is_none());
            assert_eq!(a.raw_sha256, hash(body.as_bytes()));
            assert_eq!(r.issues[0].offset, a.body_start);
        }
    }

    #[test]
    fn single_part_and_identity() {
        let input =
            format!("{HEAD}{DISP}Content-Transfer-Encoding: quoted-printable\r\n\r\nA=00=\r\nB=FF");
        let r = parse(String::new(), input.as_bytes());
        assert_eq!(r.state, "ok");
        assert!(r.parts.is_empty());
        let a = r.attachment.unwrap();
        assert_eq!(a.end, input.len());
        assert_eq!(a.decoded.unwrap().sha256, hash(b"A\0B\xff"));
        assert!(decode(b"\xff", None).is_err());
        assert!(decode(&[b'a'; 999], Some(b"8bit")).is_err());
        assert!(decode(&[b'a'; 998], None).is_ok());
        for (enc, body) in [
            ("binary", b"\0\xff".as_slice()),
            ("8bit", b"\xff"),
            ("7bit", b"a\r\nb"),
        ] {
            assert_eq!(
                decode(body, Some(enc.as_bytes())).unwrap().sha256,
                hash(body)
            );
        }
        let input = format!(
            "{HEAD}{DISP}Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n{DISP}\r\nok\r\n--x--"
        );
        let r = parse(String::new(), input.as_bytes());
        assert_eq!(r.issues[0].reason, "multipart_attachment");
        assert!(r.attachment.unwrap().decoded.is_none());
        assert!(r.parts[0].attachment.as_ref().unwrap().decoded.is_some());
    }
}
