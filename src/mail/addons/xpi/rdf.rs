//! SeaMonkey 2.53 XPIInstall.jsm, 790b242e. A deliberately narrow XML
//! grammar, not an RDF interpreter. No external resources or extension code.
use super::*;
use quick_xml::{Reader, events::Event};

#[derive(Debug, Serialize)]
pub(in crate::mail::addons) struct Legacy {
    index: usize,
    source: String,
    sha256: String,
    manifest_offset: usize,
    manifest_bytes: usize,
    manifest_sha256: String,
    id_sha256: String,
    name_sha256: String,
    version: String,
    bootstrap: Option<bool>,
    target_id_sha256: Option<String>,
    recorded_location: &'static str,
    location_matches: bool,
    id_matches: bool,
    version_matches: bool,
    installation_confirmed: bool,
    mail_access: &'static str,
    usage_evidence: &'static str,
}

impl Legacy {
    pub(in crate::mail::addons) fn describe(&self, s: &mut String) {
        let _ = writeln!(
            s,
            "addon.xpi copy · SHA-256 {} · addons[{}] ({})\ninstall.rdf from byte {} · SHA-256 {} · version {} · ID SHA-256 {}\nLocation matches the declaration {} · ID match {} · version match {}\nCopy origin and installation not confirmed. No findings on mail access or use.",
            self.sha256,
            self.index,
            self.recorded_location,
            self.manifest_offset,
            self.manifest_sha256,
            self.version,
            self.id_sha256,
            self.location_matches,
            self.id_matches,
            self.version_matches
        );
    }
}

impl Request {
    pub(in crate::mail::addons) fn legacy(&self, path: &Path, rows: &[Row]) -> Result<Legacy> {
        let row = rows
            .get(self.index)
            .filter(|r| matches!(r.kind, Kind::Extension))
            .ok_or_else(|| Error::Invalid("A SeaMonkey extension entry is required".into()))?;
        let Some(place @ ("app-global" | "app-profile")) = self.declared_location.as_deref() else {
            return Err(Error::Invalid(
                "A SeaMonkey copy location declaration is required".into(),
            ));
        };
        let (source, sha256, bytes) = self.load(path)?;
        let (manifest_offset, data) = stored_manifest(&bytes, b"install.rdf")
            .ok_or_else(|| Error::Invalid("Unsupported XPI with install.rdf".into()))?;
        let info = parse_rdf(data)
            .ok_or_else(|| Error::Invalid("Ambiguous or unsupported install.rdf".into()))?;
        let id_sha256 = hash(info.id.as_bytes());
        Ok(Legacy {
            index: self.index,
            source,
            sha256,
            manifest_offset,
            manifest_bytes: data.len(),
            manifest_sha256: hash(data),
            id_matches: id_sha256 == row.id_sha256,
            version_matches: info.version == row.version,
            recorded_location: row.location,
            location_matches: place == row.location,
            id_sha256,
            name_sha256: hash(info.name.as_bytes()),
            version: info.version,
            bootstrap: info.bootstrap,
            target_id_sha256: info.target,
            installation_confirmed: false,
            mail_access: "undetermined",
            usage_evidence: "not_supplied",
        })
    }
}

struct Fields {
    id: String,
    name: String,
    version: String,
    bootstrap: Option<bool>,
    target: Option<String>,
}

fn identifier(s: &str) -> bool {
    (1..=256).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
}

// Only default RDF namespace and a fixed em binding. No redeclarations,
// property attributes, nested descriptions outside the single target or aliases.
fn next<'a>(reader: &mut Reader<&'a [u8]>) -> Option<Event<'a>> {
    loop {
        let e = reader.read_event().ok()?;
        if !matches!(&e,Event::Text(t) if t.iter().all(u8::is_ascii_whitespace)) {
            return Some(e);
        }
    }
}

fn start(reader: &mut Reader<&[u8]>, tag: &[u8], expected: &[(&[u8], &[u8])]) -> Option<()> {
    let Event::Start(e) = next(reader)? else {
        return None;
    };
    if e.name().as_ref() != tag {
        return None;
    }
    let mut count = 0;
    for attr in e.attributes() {
        let a = attr.ok()?;
        if !expected.contains(&(a.key.as_ref(), a.value.as_ref())) {
            return None;
        }
        count += 1;
    }
    (count == expected.len()).then_some(())
}

// Reader checks matching closing names. A property has just one literal text node.
fn properties(
    reader: &mut Reader<&[u8]>,
    allowed: &[&str],
    mut nested: Option<&mut String>,
) -> Option<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    loop {
        let e = match next(reader)? {
            Event::End(_) => return Some(fields),
            Event::Start(e) if e.attributes_raw().iter().all(u8::is_ascii_whitespace) => e,
            _ => return None,
        };
        let key = std::str::from_utf8(e.name().into_inner()).ok()?;
        if key == "em:targetApplication" {
            let slot = nested.take()?;
            start(reader, b"Description", &[])?;
            let mut app = properties(reader, &["em:id", "em:minVersion", "em:maxVersion"], None)?;
            if app.len() != 3 {
                return None;
            }
            let id = app.remove("em:id")?;
            if !identifier(&id) {
                return None;
            }
            *slot = hash(id.as_bytes());
        } else {
            if !allowed.contains(&key) || fields.contains_key(key) {
                return None;
            }
            let Event::Text(t) = reader.read_event().ok()? else {
                return None;
            };
            let text = std::str::from_utf8(&t).ok()?;
            if text.len() > 1024
                || text.trim() != text
                || text.chars().any(char::is_control)
                || text.contains("]]>")
            {
                return None;
            }
            fields.insert(key.into(), text.into());
        }
        if !matches!(next(reader)?, Event::End(_)) {
            return None;
        }
    }
}

fn parse_rdf(data: &[u8]) -> Option<Fields> {
    let xml = std::str::from_utf8(data).ok()?;
    if xml.chars().any(|c| {
        matches!(c, '\u{fffe}' | '\u{ffff}') || (c < ' ' && !matches!(c, '\t' | '\n' | '\r'))
    }) {
        return None;
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut reader = Reader::from_str(xml);
    if xml.starts_with("<?xml") {
        let Event::Decl(d) = reader.read_event().ok()? else {
            return None;
        };
        if d.version().ok()?.as_ref() != b"1.0" {
            return None;
        }
        if let Some(enc) = d.encoding()
            && !enc.ok()?.eq_ignore_ascii_case(b"utf-8")
        {
            return None;
        }
    }
    start(
        &mut reader,
        b"RDF",
        &[
            (b"xmlns", b"http://www.w3.org/1999/02/22-rdf-syntax-ns#"),
            (b"xmlns:em", b"http://www.mozilla.org/2004/em-rdf#"),
        ],
    )?;
    start(
        &mut reader,
        b"Description",
        &[(b"about", b"urn:mozilla:install-manifest")],
    )?;
    let mut target = String::new();
    let mut fields = properties(
        &mut reader,
        &["em:id", "em:version", "em:type", "em:name", "em:bootstrap"],
        Some(&mut target),
    )?;
    if !matches!(next(&mut reader)?, Event::End(_)) || !matches!(next(&mut reader)?, Event::Eof) {
        return None;
    }
    let id = fields.remove("em:id")?;
    let version = fields.remove("em:version")?;
    let name = fields.remove("em:name")?;
    if !identifier(&id)
        || !numeric_version(&version, 1)
        || name.is_empty()
        || fields.remove("em:type")? != "2"
    {
        return None;
    }
    let bootstrap = fields
        .remove("em:bootstrap")
        .map(|v| v.parse())
        .transpose()
        .ok()?;
    Some(Fields {
        id,
        name,
        version,
        bootstrap,
        target: (!target.is_empty()).then_some(target),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const RDF: &str = r##"<RDF xmlns="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:em="http://www.mozilla.org/2004/em-rdf#"><Description about="urn:mozilla:install-manifest">
    <em:id>HIDDEN@lab.invalid</em:id><em:type>2</em:type><em:version>2.3</em:version><em:name>HIDDEN</em:name>
    <em:targetApplication><Description><em:id>target</em:id><em:minVersion>2.0</em:minVersion><em:maxVersion>2.*</em:maxVersion></Description></em:targetApplication>
    </Description></RDF>"##;
    #[test]
    fn rdf_scope_and_ambiguity() {
        let info = parse_rdf(RDF.as_bytes()).unwrap();
        assert_eq!(info.id, "HIDDEN@lab.invalid");
        assert_eq!(info.target, Some(hash(b"target")));
        assert_eq!(info.bootstrap, None);
        for bad in [
            format!("<!DOCTYPE RDF>{RDF}"),
            format!("{RDF}{RDF}"),
            RDF.replace("urn:mozilla", "urn:other"),
            RDF.replace("2004/em", "2005/em"),
            RDF.replace("<em:id>HIDDEN", "<em:id>x</em:id><em:id>HIDDEN"),
            RDF.replace("<em:type>2", "<em:type>4"),
            RDF.replace("<em:name>", "<em:name xmlns:em='other'>"),
            RDF.replace("HIDDEN", "&amp;"),
            RDF.replace("<em:maxVersion>2.*</em:maxVersion>", ""),
            RDF.replace("<em:name>", "<em:bootstrap>yes</em:bootstrap><em:name>"),
            RDF.replace("HIDDEN@lab.invalid", ""),
            RDF.replace("2.3", "02.3"),
            RDF.replace("</em:id>", "</em:name>"),
        ] {
            assert!(parse_rdf(bad.as_bytes()).is_none());
        }
    }
}
