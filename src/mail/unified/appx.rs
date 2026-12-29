//! Selected fields only. No package activation, URI resolution or DTD processing.
use super::{Error, Index, Integration, Result, Serialize, ensure, hash, numeric_version};
mod capabilities;
use capabilities::Capability;
pub(super) use capabilities::Comparison;
use quick_xml::{NsReader, events::Event, name::ResolveResult};
use std::collections::{HashMap, HashSet};

pub(super) const PACKAGE: &str = "microsoft.windowscommunicationsapps";
pub(super) const EM: &str = "eMClient.20054CA46072C";
const PUBLISHER: &str = "CN=eM Client s.r.o., O=eM Client s.r.o., L=Praha 8, C=CZ";
const INSTALLER: &[u8] = b"http://schemas.microsoft.com/appx/appinstaller/2017";
const FOUNDATION: &[u8] = b"http://schemas.microsoft.com/appx/manifest/foundation/windows10";
const UAP: &[u8] = b"http://schemas.microsoft.com/appx/manifest/uap/windows10";
const UAP3: &[u8] = b"http://schemas.microsoft.com/appx/manifest/uap/windows10/3";
const RESTRICTED: &[u8] =
    b"http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities";

#[derive(Debug, Serialize)]
pub(super) struct Protocol {
    pub(super) package_version: String,
    pub(super) application_id_sha256: String,
    pub(super) protocol_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<Metadata>,
    scheme: &'static str,
    default_handler_confirmed: bool,
}

#[derive(Debug, Serialize)]
struct Metadata {
    publisher_sha256: String,
    capabilities: Vec<Capability>,
}

#[derive(Clone, Copy)]
enum Parent {
    Package,
    Applications,
    Application,
    Extensions,
    ProtocolExtension,
    Protocol3Extension,
    Capabilities,
    Permission,
    Other,
}

// Release lines seen in the vendor's packages: 11.0.N.0 and 11.1.N.0.
fn em_version(version: &str) -> bool {
    numeric_version(version, 4)
        && (version.starts_with("11.0.") || version.starts_with("11.1."))
        && version.ends_with(".0")
}

// Only the five entities predefined by XML 1.0. No character references or DTD entities.
fn predefined_entities(value: &[u8]) -> bool {
    value.split(|&b| b == b'&').skip(1).all(|part| {
        [&b"quot;"[..], b"amp;", b"apos;", b"lt;", b"gt;"]
            .iter()
            .any(|entity| part.starts_with(entity))
    })
}

pub(super) fn scan(bytes: &[u8], version: &str, package: &str, paired: bool) -> Result<Protocol> {
    parse(bytes, version, package, paired).ok_or_else(|| {
        Error::Invalid("Ambiguous or unsupported package declaration in AppxManifest.xml".into())
    })
}

fn reader(bytes: &[u8]) -> Option<(NsReader<&[u8]>, u64)> {
    let xml = std::str::from_utf8(bytes).ok()?;
    if xml
        .chars()
        .any(|c| c < ' ' && !matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    let body = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let bom = (xml.len() - body.len()) as u64;
    let mut reader = NsReader::from_str(body);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    Some((reader, bom))
}

fn parse(bytes: &[u8], version: &str, package: &str, paired: bool) -> Option<Protocol> {
    use Parent::*;
    let (mut reader, bom) = reader(bytes)?;
    let mut stack = Vec::new();
    let mut apps = HashSet::new();
    let mut schemes = HashSet::new();
    let mut app = None;
    let mut result: Option<Protocol> = None;
    let mut publisher = None;
    let mut caps: Option<Vec<Capability>> = None;
    let mut identity = false;
    let mut root = false;
    let mut group = false;
    let mut extensions = false;
    let mut protocol = false;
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
            Event::Comment(_) => (),
            Event::Text(t)
                if matches!(stack.last(), Some(Capabilities | Permission))
                    && !t.iter().all(u8::is_ascii_whitespace) =>
            {
                return None;
            }
            Event::Text(t) if !stack.is_empty() || t.iter().all(u8::is_ascii_whitespace) => (),
            Event::End(_) => match stack.pop()? {
                Application => app = None,
                ProtocolExtension | Protocol3Extension if !protocol => return None,
                _ => (),
            },
            Event::Eof if stack.is_empty() && identity => {
                let mut out = result?;
                if paired {
                    out.metadata = Some(Metadata {
                        publisher_sha256: publisher?,
                        capabilities: caps?,
                    });
                }
                return Some(out);
            }
            Event::Start(tag) if stack.len() < 64 => {
                let ResolveResult::Bound(uri) = ns else {
                    return None;
                };
                let mut attrs = HashMap::new();
                for a in tag.attributes() {
                    let a = a.ok()?;
                    let entity = a.value.contains(&b'&');
                    if attrs.len() >= 64
                        || a.value.contains(&b'<')
                        || (entity
                            && (a.key.as_ref().starts_with(b"xmlns")
                                || !predefined_entities(&a.value)))
                    {
                        return None;
                    }
                    attrs.insert(a.key.as_ref().to_vec(), a.value);
                }
                // An interpreted value never contains an entity, so it needs no decoding.
                let attr = |name: &str| {
                    std::str::from_utf8(attrs.get(name.as_bytes())?)
                        .ok()
                        .filter(|value| !value.contains('&'))
                };
                let parent = stack.last().copied();
                let next = match (parent, uri.0, tag.local_name().as_ref()) {
                    (None, FOUNDATION, b"Package") if !root => {
                        root = true;
                        Package
                    }
                    (None, _, _) => return None,
                    (Some(Package), FOUNDATION, b"Identity") if !identity => {
                        if attr("Name")? != package
                            || (package == EM
                                && (!em_version(version) || attr("Publisher")? != PUBLISHER))
                            || attr("Version")? != version
                            || !numeric_version(version, 4)
                            || attr("Publisher")?.trim().is_empty()
                        {
                            return None;
                        }
                        if paired {
                            let name = attr("Publisher")?;
                            if name.chars().any(char::is_control) {
                                return None;
                            }
                            publisher = Some(hash(name.as_bytes()));
                        }
                        identity = true;
                        Other
                    }
                    (Some(Package), FOUNDATION, b"Capabilities")
                        if paired && caps.is_none() && attrs.is_empty() =>
                    {
                        caps = Some(Vec::new());
                        Capabilities
                    }
                    (Some(Capabilities), _, b"Capability") if attrs.len() == 1 => {
                        let entry = Capability::new(uri.0, attr("Name")?, offset + bom)?;
                        let list = caps.as_mut()?;
                        if list.iter().any(|c| c.name == entry.name) {
                            return None;
                        }
                        list.push(entry);
                        Permission
                    }
                    (Some(Capabilities | Permission), _, _) => return None,
                    (
                        _,
                        _,
                        b"Capability" | b"Capabilities" | b"DeviceCapability" | b"CustomCapability",
                    ) if paired => return None,
                    (Some(Package), FOUNDATION, b"Applications") if !group => {
                        group = true;
                        Applications
                    }
                    (Some(Applications), FOUNDATION, b"Application") => {
                        let id = attr("Id")?;
                        if !(1..=64).contains(&id.len())
                            || !id.as_bytes()[0].is_ascii_alphabetic()
                            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
                            || id.ends_with('.')
                            || id.contains("..")
                            || !apps.insert(id.to_ascii_lowercase())
                        {
                            return None;
                        }
                        app = Some(hash(id.as_bytes()));
                        extensions = false;
                        Application
                    }
                    (Some(Application), FOUNDATION, b"Extensions") if !extensions => {
                        extensions = true;
                        Extensions
                    }
                    (Some(Application), FOUNDATION, b"Extensions") => return None,
                    (Some(Extensions), UAP, b"Extension")
                        if attr("Category")? == "windows.protocol" =>
                    {
                        protocol = false;
                        ProtocolExtension
                    }
                    (Some(Extensions), UAP3, b"Extension")
                        if attr("Category")? == "windows.protocol" =>
                    {
                        protocol = false;
                        Protocol3Extension
                    }
                    (Some(ProtocolExtension), UAP | UAP3, b"Protocol")
                    | (Some(Protocol3Extension), UAP3, b"Protocol")
                        if !protocol =>
                    {
                        let scheme = attr("Name")?;
                        if !(2..=2048).contains(&scheme.len())
                            || !scheme.as_bytes()[0].is_ascii_lowercase()
                            || !scheme.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || matches!(b, b'+' | b'-' | b'.')
                            })
                            || !schemes.insert(scheme.to_owned())
                        {
                            return None;
                        }
                        protocol = true;
                        if scheme == "mailto" {
                            result = Some(Protocol {
                                package_version: version.into(),
                                application_id_sha256: app.clone()?,
                                protocol_offset: offset + bom,
                                metadata: None,
                                scheme: "mailto",
                                default_handler_confirmed: false,
                            });
                        }
                        Other
                    }
                    (
                        _,
                        _,
                        b"Protocol" | b"Identity" | b"Package" | b"Applications" | b"Application",
                    ) => return None,
                    _ => Other,
                };
                stack.push(next);
            }
            _ => return None,
        }
    }
    None
}

#[derive(Debug, Serialize)]
pub(super) struct Bundle {
    pub(super) bundle_offset: u64,
    package_version: String,
    integration_confirmed: bool,
}

// Only the vendor's 2017 layout, optionally with UpdateSettings/OnLaunch.
// Uri is checked for presence only. Never resolve or retain it.
pub(super) fn installer(bytes: &[u8], version: &str) -> Result<Bundle> {
    parse_bundle(bytes, version)
        .ok_or_else(|| Error::Invalid("Unsupported eM Client 11 installer description".into()))
}

fn parse_bundle(bytes: &[u8], version: &str) -> Option<Bundle> {
    if !em_version(version) {
        return None;
    }
    let (mut reader, bom) = reader(bytes)?;
    enum Step {
        Root,
        Main,
        CloseMain,
        UpdatesOrEnd,
        Launch,
        CloseLaunch,
        CloseUpdates,
        CloseRoot,
        Done,
    }
    use Step::*;
    let mut step = Root;
    let mut at = None;
    for _ in 0..1024 {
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
            Event::Comment(_) => (),
            Event::Text(t) if t.iter().all(u8::is_ascii_whitespace) => (),
            Event::Start(tag) => {
                let ResolveResult::Bound(uri) = ns else {
                    return None;
                };
                if uri.0 != INSTALLER {
                    return None;
                }
                let mut attrs = HashMap::new();
                for a in tag.attributes() {
                    let a = a.ok()?;
                    if a.key.as_ref() == b"xmlns" {
                        continue;
                    }
                    if a.value.contains(&b'<') || a.value.contains(&b'&') || attrs.len() >= 4 {
                        return None;
                    }
                    attrs.insert(a.key.as_ref().to_vec(), a.value);
                }
                let attr = |name: &str| std::str::from_utf8(attrs.get(name.as_bytes())?).ok();
                let reference = || {
                    attr("Version") == Some(version)
                        && attr("Uri").is_some_and(|v| !v.trim().is_empty())
                };
                step = match (step, tag.local_name().as_ref()) {
                    (Root, b"AppInstaller") if attrs.len() == 2 && reference() => Main,
                    (Main, b"MainBundle")
                        if attrs.len() == 4
                            && reference()
                            && attr("Name")? == EM
                            && attr("Publisher")? == PUBLISHER =>
                    {
                        at = Some(offset + bom);
                        CloseMain
                    }
                    (UpdatesOrEnd, b"UpdateSettings") if attrs.is_empty() => Launch,
                    (Launch, b"OnLaunch") if attrs.is_empty() => CloseLaunch,
                    _ => return None,
                };
            }
            // NsReader checks matching end names, including expanded empty elements.
            Event::End(_) => {
                step = match step {
                    CloseMain => UpdatesOrEnd,
                    CloseLaunch => CloseUpdates,
                    CloseUpdates => CloseRoot,
                    UpdatesOrEnd | CloseRoot => Done,
                    _ => return None,
                }
            }
            Event::Eof if matches!(step, Done) => {
                return Some(Bundle {
                    bundle_offset: at?,
                    package_version: version.into(),
                    integration_confirmed: false,
                });
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::json;
    use std::fs;

    const XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:u="http://schemas.microsoft.com/appx/manifest/uap/windows10">
<Identity Name="microsoft.windowscommunicationsapps" Version="2.0.0.2" Publisher="CN=HIDDEN"/>
<Applications><Application Id="Calendar"><Extensions><u:Extension Category="windows.protocol"><u:Protocol Name="webcal"/></u:Extension></Extensions></Application>
<Application Id="HiddenMail"><Extensions><!-- ą --><u:Extension Category="windows.protocol"><u:Protocol Name="mailto"/></u:Extension></Extensions></Application></Applications></Package>"#;

    #[test]
    fn mailto_requires_exact_package_and_path() {
        let read = |s: &str| scan(s.as_bytes(), "2.0.0.2", PACKAGE, false);
        let p = read(XML).unwrap();
        assert_eq!(p.application_id_sha256, hash(b"HiddenMail"));
        assert_eq!(
            p.protocol_offset as usize,
            XML.rfind("<u:Protocol").unwrap()
        );
        assert_eq!(
            read(&format!("\u{feff}{XML}")).unwrap().protocol_offset,
            p.protocol_offset + 3
        );
        let tag = r#"<u:Protocol Name="mailto"/>"#;
        for data in [
            XML.replace("communicationsapps", "other"),
            XML.replace("2.0.0.2", "2.0.0.3"),
            XML.replace("uap/windows10", "uap/other"),
            XML.replace("windows.protocol", "windows.shareTarget"),
            XML.replace("webcal", "mailto"),
            XML.replace("Calendar", "hiddenmail"),
            XML.replace(tag, &tag.repeat(2)),
            XML.replace(tag, &format!("<Other>{tag}</Other>")),
            XML.replace(tag, &format!("<!-- {tag} -->")),
            XML.replace("mailto", "MAILTO"),
            XML.replace("mailto", r#"mailto" Name="mailto"#),
            XML.replace("<Package ", "<!DOCTYPE Package><Package "),
            XML.replace("utf-8", "utf-16"),
            XML.replace("</Package>", ""),
            XML.replace("</Package>", "</Package><Package/>"),
            XML.replace(
                tag,
                &format!("{}{}{}", "<a>".repeat(65), tag, "</a>".repeat(65)),
            ),
        ] {
            assert!(read(&data).is_err());
        }
    }

    // Layout of the packages published by the vendor for 11.0 and 11.1, synthetic content.
    const REAL: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" xmlns:uap3="http://schemas.microsoft.com/appx/manifest/uap/windows10/3" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap uap3 rescap">
<Identity Name="eMClient.20054CA46072C" Version="11.1.1234.0" Publisher="CN=eM Client s.r.o., O=eM Client s.r.o., L=Praha 8, C=CZ" ProcessorArchitecture="x64"/>
<Applications><Application Id="Main" Executable="x.exe"><Extensions>
<uap:Extension Category="windows.protocol"><uap3:Protocol Name="mailto" Parameters="/mailurl &quot;%1&quot;"><uap:DisplayName>HIDDEN</uap:DisplayName></uap3:Protocol></uap:Extension>
<uap3:Extension Category="windows.protocol"><uap3:Protocol Name="webcal"/></uap3:Extension></Extensions></Application>
<Application Id="Second"/></Applications>
<Capabilities><Capability Name="internetClient"/><rescap:Capability Name="runFullTrust"/><rescap:Capability Name="unvirtualizedResources"/></Capabilities></Package>"#;

    #[test]
    fn em_reads_published_layout() {
        let read = |s: &str| scan(s.as_bytes(), "11.1.1234.0", EM, true);
        let p = read(REAL).unwrap();
        assert_eq!(p.application_id_sha256, hash(b"Main"));
        assert_eq!(
            p.protocol_offset as usize,
            REAL.find("<uap3:Protocol").unwrap()
        );
        let text = serde_json::to_value(p).unwrap();
        let caps = text["metadata"]["capabilities"].as_array().unwrap();
        assert_eq!(caps.len(), 3);
        assert_eq!(caps[1]["namespace"], "restricted");
        assert_eq!(caps[1]["name"], "runFullTrust");
        assert!(!text.to_string().contains("HIDDEN") && !text.to_string().contains("mailurl"));
        let moved = REAL.replace("webcal", "MOVE").replace("mailto", "webcal");
        assert!(read(&moved.replace("MOVE", "mailto")).is_ok());
        for (old, new) in [
            ("&quot;%1", "&other;%1"),
            ("&quot;%1", "&#34;%1"),
            ("&quot;%1", "&quot%1"),
            ("&quot;%1", "&%1"),
            (r#"Name="mailto""#, r#"Name="mail&amp;to""#),
            (r#"Id="Main""#, r#"Id="Ma&amp;in""#),
            ("O=eM Client", "O=eM&amp;Client"),
            ("windows10/3", "windows10/4"),
            ("windows10/3", "windows10/&amp;3"),
            (
                "<uap3:Protocol Name=\"webcal\"/>",
                "<uap:Protocol Name=\"webcal\"/>",
            ),
            ("webcal", "mailto"),
            ("runFullTrust", "HIDDEN"),
            ("runFullTrust", "internetClient"),
            ("<rescap:Capability Name=\"run", "<Capability Name=\"run"),
            ("restrictedcapabilities", "other"),
        ] {
            assert!(REAL.contains(old), "{old}");
            assert!(read(&REAL.replace(old, new)).is_err(), "{old} -> {new}");
        }
        for other in ["11.2.1234.0", "11.10.1234.0", "11.1.1234.1", "12.1.1234.0"] {
            let data = REAL.replace("11.1.1234.0", other);
            assert!(scan(data.as_bytes(), other, EM, true).is_err());
        }
    }

    #[test]
    fn mailto_is_not_a_default_handler_claim() {
        let dir = dir("mail-appx");
        let path = dir.0.join("AppxManifest.xml");
        let profile = dir.0.join("profile.json");
        let page = dir.0.join("report.html");
        fs::write(&path, XML).unwrap();
        let sum = hash(XML.as_bytes());
        let run = |client: &str, version: &str, label: &str| {
            let data = json!({"schema":"difiro.windows-mail-profile/1","client":client,
                "version":version,"manifest_sha256":sum,"profile_sha256":hash(label.as_bytes())})
            .to_string();
            fs::write(&profile, &data).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                path.display().to_string(),
                "--store".into(),
                sum.clone(),
                profile.display().to_string(),
                hash(data.as_bytes()),
            ])
        };
        let r = run(PACKAGE, "2.0.0.2", "A");
        assert_eq!(r.code, 6);
        let copy = r.result.unwrap();
        let (sha, _) = copy.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("mailto") && !html.contains("HiddenMail") && !html.contains("HIDDEN")
        );
        copy.report(&page, Some(&sha), None).unwrap();
        assert!(
            run(PACKAGE, "2.0.0.2", "B")
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        assert_eq!(run(PACKAGE, "2.0.0.3", "A").code, 4);
        assert_eq!(run("Microsoft.OutlookForWindows", "2.0.0.2", "A").code, 4);
        fs::write(&path, format!("{XML} ")).unwrap();
        assert_eq!(run(PACKAGE, "2.0.0.2", "A").code, 4);
    }

    const INSTALL: &str = r#"<AppInstaller xmlns="http://schemas.microsoft.com/appx/appinstaller/2017" Version="11.0.1234.0" Uri="https://invalid.example/HIDDEN">
<!-- ł --><MainBundle Name="eMClient.20054CA46072C" Version="11.0.1234.0" Publisher="CN=eM Client s.r.o., O=eM Client s.r.o., L=Praha 8, C=CZ" Uri="file://HIDDEN/ignored"/>
<UpdateSettings><OnLaunch/></UpdateSettings></AppInstaller>"#;

    fn em_xml() -> String {
        XML.replace(PACKAGE, EM)
            .replace("2.0.0.2", "11.0.1234.0")
            .replace("CN=HIDDEN", PUBLISHER)
    }

    const NET: &str = r#"<Capability Name="internetClient"/>"#;
    const CONTACTS: &str = r#"<u:Capability Name="contacts"/>"#;

    fn with_caps(xml: &str, list: &str) -> String {
        xml.replace(
            "</Package>",
            &format!("<Capabilities>{list}</Capabilities></Package>"),
        )
    }

    #[test]
    fn capabilities_require_explicit_supported_list() {
        let parse = |s: &str| scan(s.as_bytes(), "2.0.0.2", PACKAGE, true);
        assert!(parse(XML).is_err());
        assert!(parse(&with_caps(XML, "")).is_ok());
        let valid = format!("\u{feff}{}", with_caps(XML, CONTACTS));
        let m = parse(&valid).unwrap().metadata.unwrap();
        assert_eq!(m.publisher_sha256, hash(b"CN=HIDDEN"));
        assert_eq!(
            serde_json::to_value(m).unwrap()["capabilities"][0]["offset"],
            valid.find(CONTACTS).unwrap()
        );
        for body in [
            CONTACTS.repeat(2),
            CONTACTS.replace("u:", ""),
            NET.replace("Capability", "u:Capability"),
            NET.replace("internetClient", "HIDDEN"),
            NET.replace("/>", " Extra='x'/>"),
            format!("<Other>{NET}</Other>"),
            format!("<Capability Name='internetClient'>{CONTACTS}</Capability>"),
            "<DeviceCapability Name='x'/>".into(),
            "data".into(),
            "</Capabilities><Capabilities>".into(),
        ] {
            assert!(parse(&with_caps(XML, &body)).is_err(), "{body}");
        }
        assert!(
            parse(&valid.replace("<Capabilities>", "<Capabilities xmlns='urn:unknown'>")).is_err()
        );
    }

    #[test]
    fn windows_mail_capability_pair() {
        pair(
            XML,
            PACKAGE,
            "difiro.windows-mail-profile/2",
            "2.0.0.2",
            "2.0.0.1",
        );
    }
    #[test]
    fn em_capability_pair() {
        pair(
            &em_xml(),
            EM,
            "difiro.emclient-profile/2",
            "11.0.1234.0",
            "11.0.1233.0",
        );
    }
    fn pair(xml: &str, client: &str, schema: &str, version: &str, older: &str) {
        let dir = dir(if client == EM {
            "mail-em-pair"
        } else {
            "mail-wm-pair"
        });
        let file = dir.0.join("AppxManifest.xml");
        let profile = dir.0.join("profile.json");
        let base = dir.0.join("baseline-AppxManifest.xml");
        let record = dir.0.join("baseline-profile.json");
        let page = dir.0.join("pair.html");
        let current = with_caps(xml, &format!("{NET}{CONTACTS}"));
        let previous = xml.replace(version, older);
        let before = with_caps(
            &previous,
            &format!("{}{NET}", CONTACTS.replace("contacts", "appointments")),
        );
        fs::write(&file, &current).unwrap();
        let anchor = hash(current.as_bytes());
        let request = json!({"schema":schema,"profile_sha256":hash(b"A"),"client":client,"manifest_sha256":anchor,"version":version});
        let run = |v: &serde_json::Value| {
            let raw = v.to_string();
            fs::write(&profile, &raw).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                profile.display().to_string(),
                hash(raw.as_bytes()),
            ])
        };
        let pin = |data: &str, label: &str| {
            fs::write(&base, data).unwrap();
            let raw=json!({"schema":schema,"profile_sha256":hash(label.as_bytes()),"client":client,"manifest_sha256":hash(data.as_bytes()),"version":older}).to_string();
            fs::write(&record, &raw).unwrap();
            let mut v = request.clone();
            v["baseline_sha256"] = json!(hash(raw.as_bytes()));
            v
        };
        assert_eq!(run(&request).code, 4);
        let v = pin(&before, "A");
        let reply = run(&v);
        assert_eq!(reply.code, 6);
        let r = reply.result.unwrap();
        let result = serde_json::to_value(&r).unwrap();
        let cmp = &result["package_comparison"];
        assert_eq!(cmp["baseline"]["sha256"], hash(before.as_bytes()));
        assert_eq!(cmp["added"][0]["name"], "contacts");
        assert_eq!(cmp["removed"][0]["name"], "appointments");
        assert_eq!(cmp["added"].as_array().unwrap().len(), 1);
        assert_eq!(cmp["removed"].as_array().unwrap().len(), 1);
        assert_eq!(cmp["access_confirmed"], false);
        assert!(!result.to_string().contains("HiddenMail"));
        let (sha, _) = r.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("contacts") && !html.contains("HIDDEN") && !html.contains(PUBLISHER));
        assert!(html.contains("added 1 · removed 1 · unchanged 1"));
        assert!(html.contains("= foundation · internetClient · byte position"));
        fs::write(&base, format!("{before} ")).unwrap();
        assert_eq!(run(&v).code, 4);
        fs::remove_file(&base).unwrap();
        assert_eq!(run(&v).code, 3);
        assert_eq!(run(&pin(&before, "B")).code, 4);
        assert_eq!(
            run(&pin(&before.replace("HiddenMail", "Other"), "A")).code,
            4
        );
        let publisher = if client == EM { PUBLISHER } else { "CN=HIDDEN" };
        assert_eq!(
            run(&pin(&before.replace(publisher, "CN=Other"), "A")).code,
            4
        );
        let reordered = run(&pin(
            &with_caps(&previous, &format!("{CONTACTS}{NET}")),
            "A",
        ))
        .result
        .unwrap();
        assert!(reordered.report(&page, Some(&sha), None).is_err());
        let text = reordered.summary();
        assert!(text.contains("added 0 · removed 0 · unchanged 2"));
        for name in ["= uap · contacts", "= foundation · internetClient"] {
            assert!(text.contains(name));
        }
        let val = serde_json::to_value(reordered).unwrap();
        for field in ["added", "removed"] {
            assert_eq!(val["package_comparison"][field], json!([]));
        }
        assert_eq!(run(&v).code, 4);
    }

    #[test]
    fn em_requires_identity_and_separates_installer() {
        let v = "11.0.1234.0";
        let app = em_xml();
        assert!(scan(app.as_bytes(), v, EM, false).is_ok());
        assert!(scan(app.as_bytes(), v, PACKAGE, false).is_err());
        assert!(scan(INSTALL.as_bytes(), v, EM, false).is_err());
        let parse = |s: &str| installer(s.as_bytes(), v);
        assert!(parse(&app).is_err());
        let b = parse(INSTALL).unwrap();
        assert_eq!(
            b.bundle_offset as usize,
            INSTALL.find("<MainBundle").unwrap()
        );
        assert!(!b.integration_confirmed);
        assert!(
            parse(&INSTALL.replace("<UpdateSettings><OnLaunch/></UpdateSettings>", "")).is_ok()
        );
        for other in ["10.0.1234.0", "11.0.01234.0", "11.0.1234.1", "11.0.65536.0"] {
            assert!(scan(app.replace(v, other).as_bytes(), other, EM, false).is_err());
            assert!(installer(INSTALL.replace(v, other).as_bytes(), other).is_err());
        }
        for (old, new) in [(EM, "unrelated"), (PUBLISHER, "CN=Other")] {
            assert!(scan(app.replace(old, new).as_bytes(), v, EM, false).is_err());
            assert!(parse(&INSTALL.replace(old, new)).is_err());
        }
        for bad in [
            INSTALL.replace("2017", "2018"),
            INSTALL.replace("MainBundle", "MainPackage"),
            INSTALL.replace("file://HIDDEN/ignored", " "),
            INSTALL.replace("Uri=", r#"Uri="X" Uri="#),
            INSTALL.replace("<OnLaunch/>", "<MainBundle/>"),
            INSTALL.replacen(v, "11.0.1235.0", 1),
            INSTALL.replace("</AppInstaller>", ""),
            format!("<!DOCTYPE x>{INSTALL}"),
            INSTALL.repeat(2),
            INSTALL.replace("<MainBundle", "<MainBundle/><MainBundle"),
        ] {
            assert!(parse(&bad).is_err());
        }
    }

    #[test]
    fn em_report_binds_source_kind_and_profile() {
        let dir = dir("emclient11");
        let profile = dir.0.join("profile.json");
        let page = dir.0.join("report.html");
        let run = |name: &str, text: &str, label: &str, schema: &str| {
            let path = dir.0.join(name);
            fs::write(&path, text).unwrap();
            let sum = hash(text.as_bytes());
            let data = json!({"schema":schema,"client":EM,"version":"11.0.1234.0",
                "manifest_sha256":sum,"profile_sha256":hash(label.as_bytes())})
            .to_string();
            fs::write(&profile, &data).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                path.display().to_string(),
                "--store".into(),
                sum,
                profile.display().to_string(),
                hash(data.as_bytes()),
            ])
        };
        let schema = "difiro.emclient-profile/1";
        let name = "emclient.appinstaller";
        let r = run(name, INSTALL, "A", schema);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let (sha, _) = result.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("MainBundle") && !html.contains("HIDDEN") && !html.contains("mailto")
        );
        result.report(&page, Some(&sha), None).unwrap();
        assert!(
            run(name, INSTALL, "B", schema)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        let app = run("AppxManifest.xml", &em_xml(), "A", schema);
        assert_eq!(app.code, 6);
        assert!(app.result.unwrap().report(&page, Some(&sha), None).is_err());
        assert_eq!(
            run(name, INSTALL, "A", "difiro.windows-mail-profile/1").code,
            4
        );
        assert_eq!(run("AppxManifest.xml", INSTALL, "A", schema).code, 4);
        assert_eq!(run(name, &em_xml(), "A", schema).code, 4);
    }
}
