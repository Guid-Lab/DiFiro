//! MAIL-06 · selected top-level MSG streams, MS-OXMSG §§2.1–2.4.
//! Show the declared subject, sender and attachment name. Never resolve a reference,
//! open a payload or emit names from the directory.
mod version;
use crate::{
    jumplist::cfb::{self, Entry, Parsed},
    mail::words::{self, Text},
};
use serde::Serialize;
use std::fmt::Write;

pub(super) const LIMIT: usize = 4 * 1024 * 1024;
const PROPS: &str = "__properties_version1.0";
const TEXT_LIMIT: u64 = 64 * 1024;
const ATTACH: &str = "__attach_version1.0_#";
const HEADERS: u32 = 0x007d001f;
const METHOD: u32 = 0x37050003;
const BINARY: u32 = 0x37010102;
const SUBJECT: &[u32] = &[0x0037001f];
const SENDER: &[u32] = &[0x0c1a001f];
// SMTP address, then the address in its own type.
const ADDRESS: &[u32] = &[0x5d01001f, 0x0c1f001f];
// Long file name, 8.3 name, display name.
const FILE: &[u32] = &[0x3707001f, 0x3704001f, 0x3001001f];
type Check<T> = Result<T, &'static str>;

#[derive(Debug, Serialize)]
pub(in crate::mail) struct Index {
    properties_id: u32,
    item_version_hint: Option<version::Hint>,
    item_version_issue: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_name: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_address: Option<Declared>,
    transport_headers: Option<Value>,
    header_issue: Option<&'static str>,
    declared_attachments: u32,
    attachments: Vec<Attachment>,
}

#[derive(Debug, Serialize)]
struct Attachment {
    number: u32,
    storage_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<Declared>,
    binary: Option<Value>,
    issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct Value {
    properties_id: u32,
    property_offset: usize,
    tag: u32,
    stream_id: u32,
    directory_offset: u64,
    first_offset: Option<u64>,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct Declared {
    tag: u32,
    stream_id: Option<u32>,
    #[serde(flatten)]
    text: Text,
}

struct Reader<'a> {
    file: &'a [u8],
    parsed: Parsed,
}

struct Properties {
    id: u32,
    data: Vec<u8>,
    start: usize,
}

fn number(bytes: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap())
}

impl Properties {
    // Match by property ID first. A second type with the same ID is ambiguous.
    fn get(&self, tag: u32) -> Check<(usize, u32)> {
        let mut found = None;
        for (i, row) in self.data[self.start..]
            .as_chunks::<16>()
            .0
            .iter()
            .enumerate()
        {
            let actual = number(row, 0);
            if actual >> 16 != tag >> 16 {
                continue;
            }
            if found.is_some() {
                return Err("duplicate_property");
            }
            if actual != tag {
                return Err("unsupported_property_type");
            }
            if number(row, 4) & 2 == 0 {
                return Err("property_not_readable");
            }
            found = Some((self.start + 16 * i, number(row, 8)));
        }
        found.ok_or("missing_property")
    }
}

impl Reader<'_> {
    fn stream(&self, path: &str) -> Check<&Entry> {
        self.parsed
            .container
            .entries
            .iter()
            .find(|e| e.path.as_deref() == Some(path) && e.object_type == "stream")
            .ok_or("missing_stream")
    }

    fn properties(&self, prefix: &str) -> Check<Properties> {
        let id = self.stream(&format!("{prefix}{PROPS}"))?.id;
        let data = self
            .parsed
            .stream(self.file, id)
            .ok_or("broken_properties")?;
        let start = if prefix.is_empty() { 32 } else { 8 };
        if data.len() < start || !(data.len() - start).is_multiple_of(16) {
            return Err("invalid_property_table");
        }
        Ok(Properties { id, data, start })
    }

    fn value(&self, prefix: &str, props: &Properties, tag: u32) -> Check<Value> {
        let (property_offset, declared) = props.get(tag)?;
        let e = self.stream(&format!("{prefix}__substg1.0_{tag:08X}"))?;
        let extra = if tag & 0xffff == 0x001f { 2 } else { 0 };
        if e.size + extra != u64::from(declared) {
            return Err("stream_size_mismatch");
        }
        if tag == HEADERS {
            let data = self
                .parsed
                .stream(self.file, e.id)
                .ok_or("broken_headers")?;
            if !super::unicode_headers(&data) {
                return Err("invalid_unicode_headers");
            }
        }
        let chain = e.chain.as_ref().ok_or("missing_chain")?;
        Ok(Value {
            properties_id: props.id,
            property_offset,
            tag,
            stream_id: e.id,
            directory_offset: e.offset,
            first_offset: chain.first_offset,
            bytes: e.size,
            sha256: chain.sha256.clone().ok_or("missing_digest")?,
        })
    }

    // The first property that exists decides. A damaged one is reported, not skipped.
    fn declared(&self, prefix: &str, props: &Properties, tags: &[u32]) -> Option<Declared> {
        tags.iter().find_map(|&tag| {
            let (stream_id, text) = match self.value(prefix, props, tag) {
                Err("missing_property") => return None,
                Err(issue) => (None, Text::failed(issue)),
                Ok(v) if v.bytes > TEXT_LIMIT => (Some(v.stream_id), Text::failed("text_limit")),
                Ok(v) => (
                    Some(v.stream_id),
                    match self.parsed.stream(self.file, v.stream_id) {
                        Some(data) => words::wide(&data),
                        None => Text::failed("broken_stream"),
                    },
                ),
            };
            Some(Declared {
                tag,
                stream_id,
                text,
            })
        })
    }

    fn binary(&self, prefix: &str) -> Check<Value> {
        let props = self.properties(prefix)?;
        if props.get(METHOD)?.1 != 1 {
            return Err("not_by_value");
        }
        self.value(prefix, &props, BINARY)
    }
}

/// When the program of the sender sent the message, as a FILETIME.
pub(in crate::mail) fn submitted(data: &[u8]) -> Option<u64> {
    let parsed = cfb::parse_bounded(data, String::new(), String::new(), 512).ok()?;
    let props = Reader { file: data, parsed }.properties("").ok()?;
    let (at, _) = props.get(0x0039_0040).ok()?;
    let raw = props.data.get(at + 8..at + 16)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

pub(in crate::mail) fn inspect(data: &[u8], source: &str, sha256: &str) -> Check<Index> {
    // At 4 MiB the 109 header DIFAT slots suffice. Never expand an external table.
    if data.len() < 512 || number(data, 72) != 0 || number(data, 68) != 0xffff_fffe {
        return Err("msg_header_or_external_difat");
    }
    let parsed = cfb::parse_bounded(data, source.into(), sha256.into(), 512)
        .map_err(|_| "msg_invalid_or_unsupported_cfb")?;
    if parsed.container.state != "complete" || !parsed.container.findings.is_empty() {
        return Err("msg_cfb_findings");
    }
    let reader = Reader { file: data, parsed };
    let props = reader
        .properties("")
        .map_err(|_| "msg_missing_or_invalid_properties")?;
    let declared_attachments = number(&props.data, 20);
    let entries = &reader.parsed.container.entries;
    let actual = entries
        .iter()
        .filter(|e| {
            e.path
                .as_deref()
                .is_some_and(|s| !s.contains('/') && s.starts_with(ATTACH))
        })
        .count();
    if declared_attachments as usize != actual {
        return Err("msg_attachment_count");
    }
    let mut attachments = Vec::new();
    for number in 0..declared_attachments {
        let name = format!("{ATTACH}{number:08X}");
        let storage = entries
            .iter()
            .find(|e| e.path.as_deref() == Some(&name) && e.object_type == "storage")
            .ok_or("msg_attachment_directory")?;
        let prefix = format!("{name}/");
        let result = reader.binary(&prefix);
        attachments.push(Attachment {
            number,
            storage_id: storage.id,
            name: reader
                .properties(&prefix)
                .ok()
                .and_then(|p| reader.declared(&prefix, &p, FILE)),
            issue: result.as_ref().err().copied(),
            binary: result.ok(),
        });
    }
    let headers = reader.value("", &props, HEADERS);
    let hint = reader.item_version(&props);
    Ok(Index {
        properties_id: props.id,
        item_version_issue: hint.as_ref().err().copied(),
        item_version_hint: hint.ok(),
        subject: reader.declared("", &props, SUBJECT),
        sender_name: reader.declared("", &props, SENDER),
        sender_address: reader.declared("", &props, ADDRESS),
        header_issue: headers.as_ref().err().copied(),
        transport_headers: headers.ok(),
        declared_attachments,
        attachments,
    })
}

impl Index {
    pub(super) fn summary(&self) -> String {
        fn describe(value: &Option<Value>, issue: Option<&str>) -> String {
            match value {
                Some(v) => format!(
                    "stream {} · {} B · SHA-256 {}",
                    v.stream_id, v.bytes, v.sha256
                ),
                None => format!("no result · {}", issue.unwrap_or("unknown")),
            }
        }
        let mut out = format!(
            "Selected MSG layout fields · client not confirmed\nTransport headers · {}\nDeclared attachments · {}",
            describe(&self.transport_headers, self.header_issue),
            self.declared_attachments
        );
        for (label, value) in [
            ("\nSubject", &self.subject),
            ("\nSender", &self.sender_name),
            ("\nSender address", &self.sender_address),
        ] {
            if let Some(v) = value {
                v.text.describe(label, &mut out);
                out.pop();
            }
        }
        let hint = self
            .item_version_hint
            .as_ref()
            .map(|h| h.numeric.as_str())
            .unwrap_or_else(|| self.item_version_issue.unwrap_or("unknown"));
        let _ = write!(
            out,
            "\nPidLidCurrentVersionName · {hint} · message field, local Outlook version not determined"
        );
        for a in &self.attachments {
            let _ = write!(
                out,
                "\nAttachment #{} · {}",
                a.number,
                describe(&a.binary, a.issue)
            );
            if let Some(name) = &a.name {
                name.text.describe("\nAttachment", &mut out);
                out.pop();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        hash,
        interface::mail_headers,
        jumplist::cfb::build::{Stream, file},
    };
    use std::fs;

    fn put(d: &mut [u8], at: usize, n: u32) {
        d[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    fn property(d: &mut [u8], at: usize, tag: u32, value: u32) {
        put(d, at, tag);
        put(d, at + 4, 2);
        put(d, at + 8, value);
    }
    fn headers() -> Vec<u8> {
        "From: HIDDEN@example.invalid\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    fn fixture(major: u16, payload: &[u8]) -> Vec<u8> {
        let mut top = vec![0; 48];
        put(&mut top, 12, 1);
        put(&mut top, 20, 1);
        property(&mut top, 32, HEADERS, headers().len() as u32 + 2);
        let mut child = vec![0; 40];
        property(&mut child, 8, METHOD, 1);
        property(&mut child, 24, BINARY, payload.len() as u32);
        let mut data = file(
            major,
            &[
                Stream {
                    name: PROPS,
                    data: top,
                },
                Stream {
                    name: "__substg1.0_007D001F",
                    data: headers(),
                },
                Stream {
                    name: "__attach_version1.0_#00000000",
                    data: vec![],
                },
                Stream {
                    name: PROPS,
                    data: child,
                },
                Stream {
                    name: "__substg1.0_37010102",
                    data: payload.to_vec(),
                },
            ],
        );
        let storage =
            (1 + number(&data, 48) as usize) * (if major == 3 { 512 } else { 4096 }) + 3 * 128;
        data[storage + 66] = 1;
        put(&mut data, storage + 72, u32::MAX);
        put(&mut data, storage + 76, 4);
        put(&mut data, storage + 116, 0);
        data
    }
    fn read(data: &[u8]) -> Check<Index> {
        inspect(data, "test", &hash(data))
    }

    #[test]
    fn header_and_payload_keep_separate_origins() {
        for major in [3, 4] {
            for n in [0, 1, 63, 64, 65, 4095, 4096, 4097] {
                let payload = vec![42; n];
                let data = fixture(major, &payload);
                let r = read(&data).unwrap();
                let h = r.transport_headers.unwrap();
                assert_eq!(
                    (h.properties_id, h.property_offset, h.stream_id),
                    (1, 32, 2)
                );
                assert_eq!(h.sha256, hash(&headers()));
                let b = r.attachments[0].binary.as_ref().unwrap();
                assert_eq!(
                    (b.properties_id, b.property_offset, b.stream_id),
                    (4, 24, 5)
                );
                assert_eq!(b.sha256, hash(&payload));
                assert_eq!(b.bytes, n as u64);
                if n > 0 {
                    assert_eq!(data[b.first_offset.unwrap() as usize], 42);
                }
            }
        }
    }

    #[test]
    fn declared_text_and_its_failures() {
        let wide = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let texts = [
            (SUBJECT[0], "__substg1.0_0037001F", wide("Zażółć")),
            (ADDRESS[1], "__substg1.0_0C1F001F", b"odd".to_vec()),
        ];
        let mut top = vec![0; 80];
        for (i, (tag, _, data)) in texts.iter().enumerate() {
            property(&mut top, 32 + 16 * i, *tag, data.len() as u32 + 2);
        }
        property(&mut top, 64, SENDER[0], 8);
        let mut streams = vec![Stream {
            name: PROPS,
            data: top,
        }];
        streams.extend(
            texts
                .into_iter()
                .map(|(_, name, data)| Stream { name, data }),
        );
        let data = file(3, &streams);
        let r = read(&data).unwrap();
        let subject = r.subject.as_ref().unwrap();
        assert_eq!(subject.text.text.as_deref(), Some("Zażółć"));
        assert_eq!((subject.tag, subject.stream_id), (SUBJECT[0], Some(2)));
        let sender = r.sender_name.as_ref().unwrap();
        assert_eq!(sender.text, Text::failed("missing_stream"));
        let address = r.sender_address.as_ref().unwrap();
        assert_eq!((address.tag, address.stream_id), (ADDRESS[1], Some(3)));
        assert_eq!(address.text, Text::failed("invalid_text"));
        assert!(r.summary().contains(
            "\nSubject: Zażółć\nSender: Read failed (missing_stream)\nSender address: Read failed (invalid_text)\n"
        ));

        let mut top = vec![0; 32];
        put(&mut top, 12, 1);
        put(&mut top, 20, 1);
        let mut child = vec![0; 24];
        property(&mut child, 8, FILE[1], 12);
        let mut data = file(
            3,
            &[
                Stream {
                    name: PROPS,
                    data: top,
                },
                Stream {
                    name: "__attach_version1.0_#00000000",
                    data: vec![],
                },
                Stream {
                    name: PROPS,
                    data: child,
                },
                Stream {
                    name: "__substg1.0_3704001F",
                    data: wide("a.txt"),
                },
            ],
        );
        let storage = (1 + number(&data, 48) as usize) * 512 + 2 * 128;
        data[storage + 66] = 1;
        put(&mut data, storage + 72, u32::MAX);
        put(&mut data, storage + 76, 3);
        put(&mut data, storage + 116, 0);
        let r = read(&data).unwrap();
        let name = r.attachments[0].name.as_ref().unwrap();
        assert_eq!(
            (name.tag, name.text.text.as_deref()),
            (FILE[1], Some("a.txt"))
        );
        assert!(r.summary().ends_with("\nAttachment: a.txt"));
    }

    #[test]
    fn no_digest_for_reference_or_ambiguous_value() {
        for (at, value, error) in [
            (16, 2, "not_by_value"),
            (16, 5, "not_by_value"),
            (16, 7, "not_by_value"),
            (28, 0, "property_not_readable"),
            (32, 99, "stream_size_mismatch"),
            (24, METHOD, "duplicate_property"),
            (24, 0x3701000d, "unsupported_property_type"),
        ] {
            let mut d = fixture(3, b"HIDDEN");
            put(&mut d, 512 + 128 + at, value);
            let r = read(&d).unwrap();
            assert!(r.transport_headers.is_some());
            assert_eq!(r.attachments[0].issue, Some(error));
            assert!(r.attachments[0].binary.is_none());
            assert!(
                !serde_json::to_string(&r)
                    .unwrap()
                    .contains(&hash(b"HIDDEN"))
            );
        }
    }

    #[test]
    fn broken_header_does_not_hide_attachment() {
        for (at, value, error) in [
            (40, 0, "stream_size_mismatch"),
            (64, 0xd800, "invalid_unicode_headers"),
            (32, 0, "missing_property"),
        ] {
            let mut d = fixture(3, b"data");
            put(&mut d, 512 + at, value);
            let r = read(&d).unwrap();
            assert!(r.transport_headers.is_none());
            assert_eq!(r.header_issue, Some(error));
            assert_eq!(
                r.attachments[0].binary.as_ref().unwrap().sha256,
                hash(b"data")
            );
        }
    }

    #[test]
    fn wrong_count_or_chain_never_identifies_message() {
        let d = fixture(3, b"HIDDEN");
        for end in (0..d.len()).step_by(512) {
            assert!(read(&d[..end]).is_err());
        }
        for (at, value) in [
            (512 + 20, u32::MAX),
            (72, 1),
            (1024 + 12, 3),
            (1536 + 128 + 120, 47),
            (1536 + 128 + 120, u32::MAX),
        ] {
            let mut bad = d.clone();
            put(&mut bad, at, value);
            assert!(read(&bad).is_err(), "{at}");
        }
        let many: Vec<_> = (0..512)
            .map(|_| Stream {
                name: "x",
                data: vec![],
            })
            .collect();
        assert_eq!(
            read(&file(3, &many)).unwrap_err(),
            "msg_invalid_or_unsupported_cfb"
        );
        assert_eq!(
            read(&file(3, &[])).unwrap_err(),
            "msg_missing_or_invalid_properties"
        );
    }

    #[test]
    fn copy_and_report_bind_stream_digests() {
        let root = dir("mail-06-msg");
        let p = root.0.join("copy.MSG");
        let page = root.0.join("page.html");
        let mut d = fixture(3, b"HIDDEN");
        fs::write(&p, &d).unwrap();
        let mut args = vec![
            "mail-headers".into(),
            p.display().to_string(),
            "--html".into(),
            page.display().to_string(),
        ];
        let saved = mail_headers(&args);
        assert_eq!(saved.code, 6);
        let raw = fs::read_to_string(&page).unwrap();
        assert!(!raw.contains("HIDDEN") && raw.contains(&hash(&headers())));
        let forged = raw.replace(&hash(b"HIDDEN"), &hash(b"forged"));
        assert_ne!(raw, forged);
        args[2] = "--check".into();
        args.push(saved.report_sha256.unwrap());
        assert_eq!(mail_headers(&args).code, 6);
        fs::write(&page, &forged).unwrap();
        let mut alt = args.clone();
        alt[4] = hash(forged.as_bytes());
        assert_eq!(mail_headers(&alt).code, 4);
        fs::write(&page, raw).unwrap();
        d[512 + 192] ^= 1;
        fs::write(&p, &d).unwrap();
        assert_eq!(mail_headers(&args).code, 4);
        d.resize(LIMIT + 1, 0);
        fs::write(&p, &d).unwrap();
        let large = super::super::inspect(&p).unwrap();
        assert_eq!(large.limitation, "msg_size_limit");
        assert_eq!(large.sha256, hash(&d));
        assert!(large.msg.is_none());
    }
}
