//! Declaration only. Never resolve a path from the registry or XML.
//! Microsoft Learn, Registry entries for VSTO Add-ins and Deployment
//! manifests for Office solutions. See testy/MAIL-12 for source hashes.
use super::{Row, cells, named};
use crate::{Error, Result, digest, ensure, hash, storage};
use quick_xml::{NsReader, events::Event, name::ResolveResult};
use serde::{Deserialize, Serialize};
use std::{fmt::Write, path::Path};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    id_sha256: String,
    location_sha256: String,
    copy_sha256: String,
}

pub(super) fn request<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Request>, D::Error> {
    Request::deserialize(d).map(Some)
}

#[derive(Debug, Serialize)]
pub(super) struct Comparison {
    source: String,
    sha256: String,
    key_offset: u32,
    manifest_offset: u32,
    location_sha256: String,
    identity_offset: u64,
    name_sha256: String,
    version: String,
    file_name_matches: bool,
    origin_confirmed: bool,
    access_confirmed: bool,
    use_confirmed: bool,
}

impl Comparison {
    pub(super) fn describe(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "VSTO copy · SHA-256 {}\nnk {} · Manifest vk {} · location SHA-256 {}\nassemblyIdentity at position {} · name SHA-256 {} · declared version {} · file name match {}\nCopy source, signature, mail access, and use are unconfirmed.",
            self.sha256,
            self.key_offset,
            self.manifest_offset,
            self.location_sha256,
            self.identity_offset,
            self.name_sha256,
            self.version,
            self.file_name_matches
        );
    }
}

// Strict ASCII subset. No decoding, case folding, variable expansion or I/O.
fn local_name(value: &str) -> Option<&str> {
    let path = value.strip_prefix("file:///")?.strip_suffix("|vstolocal")?;
    let (drive, rest) = path.split_once(":/")?;
    if drive.len() != 1
        || !drive.as_bytes()[0].is_ascii_alphabetic()
        || rest.split('/').any(|s| {
            s.is_empty()
                || s.ends_with(['.', ' '])
                || s.starts_with(' ')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
        })
    {
        return None;
    }
    let leaf = rest.rsplit('/').next()?;
    (leaf.len() > 5 && leaf.ends_with(".vsto")).then_some(leaf)
}

impl Request {
    pub(super) fn compare(&self, path: &Path, bytes: &[u8], rows: &[Row]) -> Result<Comparison> {
        let invalid = || Error::Invalid("No matching VSTO Manifest registration".into());
        ensure(
            [&self.id_sha256, &self.location_sha256, &self.copy_sha256]
                .into_iter()
                .all(|s| digest(s)),
            "Invalid VSTO checksums",
        )?;
        let row = rows
            .iter()
            .find(|r| r.id_sha256 == self.id_sha256)
            .ok_or_else(invalid)?;
        let walk = cells::walk(bytes);
        let (offset, vk) = named::lookup(
            "Manifest",
            bytes,
            &walk,
            row.key_offset,
            &mut 8192,
            |_, _, _, _| Ok(()),
        )
        .map_err(|_| invalid())?;
        ensure(
            row.manifest_offset == Some(offset),
            "Manifest descriptor does not match",
        )?;
        let value = named::payload(bytes, &walk, vk)
            .and_then(named::label)
            .map_err(|_| invalid())?;
        let leaf = local_name(&value).ok_or_else(invalid)?;
        let location_sha256 = hash(value.as_bytes());
        ensure(
            location_sha256 == self.location_sha256,
            "VSTO location declaration does not match",
        )?;
        let input = storage::input(&path.with_file_name("deployment.vsto"), 1024 * 1024)?;
        let source = input.canonical_path()?.display().to_string();
        let data = input.read()?;
        let sha256 = hash(&data);
        ensure(
            sha256 == self.copy_sha256,
            "VSTO copy checksum does not match",
        )?;
        let (identity_offset, name, version) = identity(&data)
            .ok_or_else(|| Error::Invalid("Unsupported or ambiguous VSTO declaration".into()))?;
        Ok(Comparison {
            source,
            sha256,
            key_offset: row.key_offset,
            manifest_offset: offset,
            location_sha256,
            identity_offset,
            name_sha256: hash(name.as_bytes()),
            version,
            file_name_matches: name == leaf,
            origin_confirmed: false,
            access_confirmed: false,
            use_confirmed: false,
        })
    }
}

// Only the direct asm.v1 child identifies the deployment. Dependencies and
// signatures may contain other identities. No DTDs or entity expansion.
fn identity(data: &[u8]) -> Option<(u64, String, String)> {
    const NS: &[u8] = b"urn:schemas-microsoft-com:asm.v1";
    let xml = std::str::from_utf8(data).ok()?;
    if xml
        .chars()
        .any(|c| c < ' ' && !matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    let body = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut reader = NsReader::from_str(body);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut depth = 0usize;
    let mut root = false;
    let mut inside = false;
    let mut found = None;
    for _ in 0..65536 {
        let offset = reader.buffer_position();
        let (ns, event) = reader.read_resolved_event().ok()?;
        match event {
            Event::Decl(d) if offset == 0 && d.version().ok()?.as_ref() == b"1.0" => {
                if let Some(enc) = d.encoding()
                    && !enc.ok()?.eq_ignore_ascii_case(b"utf-8")
                {
                    return None;
                }
            }
            Event::Start(tag) if depth < 64 && !inside => {
                let ResolveResult::Bound(uri) = ns else {
                    return None;
                };
                let mut name = None;
                let mut version = None;
                let mut manifest = None;
                for (i, a) in tag.attributes().enumerate() {
                    let a = a.ok()?;
                    if i >= 64 || a.value.contains(&b'<') || a.value.contains(&b'&') {
                        return None;
                    }
                    let value = || std::str::from_utf8(&a.value).ok().map(str::to_owned);
                    match a.key.as_ref() {
                        b"name" => name = value(),
                        b"version" => version = value(),
                        b"manifestVersion" => manifest = value(),
                        _ => (),
                    }
                }
                if depth == 0 {
                    if root
                        || uri.0 != NS
                        || tag.local_name().as_ref() != b"assembly"
                        || manifest.as_deref() != Some("1.0")
                    {
                        return None;
                    }
                    root = true;
                } else if depth == 1 && tag.local_name().as_ref() == b"assemblyIdentity" {
                    let (name, version) = (name?, version?);
                    if uri.0 != NS
                        || found.is_some()
                        || !(6..=255).contains(&name.len())
                        || !name.ends_with(".vsto")
                        || name.chars().any(char::is_control)
                        || version.split('.').count() != 4
                        || !version
                            .split('.')
                            .all(|v| v.parse::<u16>().is_ok_and(|n| n.to_string() == v))
                    {
                        return None;
                    }
                    found = Some((offset + (xml.len() - body.len()) as u64, name, version));
                    inside = true;
                }
                depth += 1;
            }
            Event::End(_) => {
                depth = depth.checked_sub(1)?;
                inside = false;
            }
            Event::Text(t) if (depth > 0 && !inside) || t.iter().all(u8::is_ascii_whitespace) => (),
            Event::Comment(_) => (),
            Event::Eof if depth == 0 => return found,
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    const TAG: &str = r#"<assemblyIdentity name="Lab.vsto" version="1.2.3.4"/>"#;

    #[test]
    fn only_direct_identity_in_correct_namespace() {
        let xml = format!(
            "\u{feff}<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n{TAG}<dependency>{TAG}</dependency></assembly>"
        );
        let (offset, name, v) = identity(xml.as_bytes()).unwrap();
        assert_eq!(offset as usize, xml.find(TAG).unwrap());
        assert_eq!((name.as_str(), v.as_str()), ("Lab.vsto", "1.2.3.4"));
        for bad in [
            xml.replacen(TAG, "", 1),
            xml.replacen(TAG, &format!("{TAG}{TAG}"), 1),
            xml.replacen("name=", "xmlns=\"other\" name=", 1),
            xml.replace("1.2.3.4", "1.2.3"),
            xml.replace("Lab.vsto", "Lab&amp;.vsto"),
            xml.replace("name=", "name=\"X\" name="),
            xml.replace("<assembly ", "<!DOCTYPE assembly><assembly "),
            xml.replace("</assembly>", ""),
            xml.replace("/>", " ><child/></assemblyIdentity>"),
            xml.replace("1.0", "2.0"),
        ] {
            assert!(identity(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn limited_location_syntax() {
        assert_eq!(
            local_name("file:///C:/Test Lab/A.vsto|vstolocal"),
            Some("A.vsto")
        );
        for path in [
            "https://example.invalid/A.vsto|vstolocal",
            "file://host/A.vsto|vstolocal",
            "file:///C:/A.vsto",
            "file:///C:/a/../A.vsto|vstolocal",
            "file:///C:/%20A.vsto|vstolocal",
            "file:///C:/A.vsto?x|vstolocal",
            "file:///C:/A.vsto:more.vsto|vstolocal",
        ] {
            assert!(local_name(path).is_none());
        }
    }
}
