//! Windows Sandbox. Read a pinned copy, never resolve folder names or retain commands.
use super::*;
use quick_xml::{Reader, events::Event};
use std::collections::{BTreeMap, BTreeSet};

pub(super) mod launch;

pub(super) const SCOPE: &str = "difiro.virt-sandbox-scope/1";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    input_path: String,
    input_sha256: String,
    networking: String,
    folders_in_scope: bool,
    folders: Vec<Folder>,
    command_omitted: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    other_settings: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
struct Folder {
    index: usize,
    host_sha256: String,
    sandbox_sha256: Option<String>,
    read_only: Option<bool>,
}

fn next<'a>(reader: &mut Reader<&'a [u8]>) -> Option<Event<'a>> {
    loop {
        match reader.read_event().ok()? {
            Event::Comment(_) => {}
            Event::Text(t) if t.iter().all(u8::is_ascii_whitespace) => {}
            event => return Some(event),
        }
    }
}

// Only exact, attribute-free tags from the allowed subset. The reader checks paired ends.
fn child(reader: &mut Reader<&[u8]>) -> Option<Option<String>> {
    match next(reader)? {
        Event::End(_) => Some(None),
        Event::Start(s) if s.attributes_raw().is_empty() => {
            Some(Some(std::str::from_utf8(s.name().as_ref()).ok()?.into()))
        }
        _ => None,
    }
}

fn allowed(c: char) -> bool {
    !matches!(c, '\u{fffe}' | '\u{ffff}') && (c >= ' ' || matches!(c, '\t' | '\n' | '\r'))
}

// One nonempty text value. Only predefined and character references are resolved.
fn field(reader: &mut Reader<&[u8]>) -> Option<String> {
    let mut value = String::new();
    loop {
        match reader.read_event().ok()? {
            Event::Text(text) => {
                let raw = text.into_inner();
                let part = std::str::from_utf8(&raw).ok()?;
                if part.contains("]]>") {
                    return None;
                }
                value.push_str(part);
            }
            Event::GeneralRef(entity) => {
                if entity.is_char_ref() {
                    value.push(entity.resolve_char_ref().ok()?.filter(|c| allowed(*c))?);
                } else {
                    let name = std::str::from_utf8(&entity).ok()?;
                    value.push_str(quick_xml::escape::resolve_xml_entity(name)?);
                }
            }
            Event::End(_) if !value.is_empty() => return Some(value),
            _ => return None,
        }
    }
}

fn folder(reader: &mut Reader<&[u8]>, index: usize) -> Option<Folder> {
    let mut host = None;
    let mut destination = None;
    let mut read_only = None;
    while let Some(key) = child(reader)? {
        let v = field(reader)?;
        if v.len() > 1024 || v.trim() != v || v.chars().any(char::is_control) {
            return None;
        }
        match key.as_str() {
            "HostFolder" if host.is_none() => host = Some(hash(v.as_bytes())),
            "SandboxFolder" if destination.is_none() => destination = Some(hash(v.as_bytes())),
            "ReadOnly" if read_only.is_none() => read_only = Some(v.parse::<bool>().ok()?),
            _ => return None,
        }
    }
    Some(Folder {
        index,
        host_sha256: host?,
        sandbox_sha256: destination,
        read_only,
    })
}

#[derive(Default)]
struct Settings {
    network: Option<String>,
    folders: Vec<Folder>,
    command: bool,
    other: BTreeMap<String, String>,
}

fn parse(text: &str) -> Option<Settings> {
    let xml = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !xml.chars().all(allowed) {
        return None;
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_comments = true;
    if xml.starts_with("<?xml") && !matches!(reader.read_event().ok()?, Event::Decl(_)) {
        return None;
    }
    if child(&mut reader)?.as_deref() != Some("Configuration") {
        return None;
    }
    let mut settings = Settings::default();
    let mut seen = BTreeSet::new();
    while let Some(key) = child(&mut reader)? {
        if !seen.insert(key.clone()) {
            return None;
        }
        match key.as_str() {
            "Networking" => {
                let value = field(&mut reader)?;
                if !matches!(value.as_str(), "Enable" | "Disable" | "Default") {
                    return None;
                }
                settings.network = Some(value);
            }
            "MappedFolders" => {
                while let Some(entry) = child(&mut reader)? {
                    if entry != "MappedFolder" || settings.folders.len() >= 64 {
                        return None;
                    }
                    settings
                        .folders
                        .push(folder(&mut reader, settings.folders.len() + 1)?);
                }
                if settings.folders.is_empty() {
                    return None;
                }
            }
            "LogonCommand" => {
                if child(&mut reader)?.as_deref() != Some("Command")
                    || field(&mut reader)?.trim().is_empty()
                    || child(&mut reader)?.is_some()
                {
                    return None;
                }
                settings.command = true;
            }
            "AudioInput"
            | "ClipboardRedirection"
            | "MemoryInMB"
            | "PrinterRedirection"
            | "ProtectedClient"
            | "VGpu"
            | "VideoInput" => {
                let value = field(&mut reader)?;
                let known = if key == "MemoryInMB" {
                    value.bytes().all(|b| b.is_ascii_digit())
                        && value.parse::<u32>().is_ok_and(|n| n > 0)
                } else {
                    matches!(value.as_str(), "Enable" | "Disable" | "Default")
                };
                if !known {
                    return None;
                }
                settings.other.insert(key, value);
            }
            _ => return None,
        }
    }
    if seen.is_empty() || !matches!(next(&mut reader)?, Event::Eof) {
        return None;
    }
    Some(settings)
}

pub(super) fn inspect(input: Source, scope: Source) -> Result<Report> {
    let mut lines = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mut selected = BTreeSet::new();
    ensure(
        scope_version > 0
            && lines.all(|s| matches!(s, "networking" | "folders") && selected.insert(s))
            && !selected.is_empty(),
        "Invalid Windows Sandbox scope",
    )?;
    let settings = parse(&input.tsv).ok_or_else(|| {
        Error::Invalid(
            "Invalid XML or configuration outside the supported Windows Sandbox range".into(),
        )
    })?;
    let folders_in_scope = selected.contains("folders");
    let networking = if selected.contains("networking") {
        settings.network.unwrap_or_else(|| "unspecified".into())
    } else {
        "outside_scope".into()
    };
    Ok(Report {
        schema: "difiro.virt-sandbox/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        input_path: input.path,
        input_sha256: input.sha256,
        networking,
        folders_in_scope,
        folders: if folders_in_scope {
            settings.folders
        } else {
            Vec::new()
        },
        command_omitted: settings.command,
        other_settings: settings.other,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "Windows Sandbox · scope v{} · network {}",
                self.scope_version, self.networking
            ),
            "The configuration does not confirm a start or folder access.".into(),
            format!("Copy · {} · SHA-256 {}", self.input_path, self.input_sha256),
            format!(
                "Scope · {} · SHA-256 {}",
                self.scope.path, self.scope.sha256
            ),
            format!(
                "Command · {}",
                if self.command_omitted {
                    "content omitted"
                } else {
                    "no entry"
                }
            ),
            if self.folders_in_scope {
                format!("Folders · {}", self.folders.len())
            } else {
                "Folders out of scope".into()
            },
        ];
        if !self.other_settings.is_empty() {
            let values = self
                .other_settings
                .iter()
                .map(|(name, value)| format!("{name} {value}"))
                .collect::<Vec<_>>();
            lines.push(format!("Other settings · {}", values.join(" · ")));
        }
        for f in &self.folders {
            lines.push(format!(
                "Folder {} · ReadOnly {} · SHA-256 host {} · target {}",
                f.index,
                match f.read_only {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "unspecified",
                },
                f.host_sha256,
                f.sandbox_sha256.as_deref().unwrap_or("-")
            ));
        }
        lines.join("\n")
    }
}

#[derive(Debug, Serialize)]
pub struct Pair {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    left: Report,
    right: Report,
    network_equal: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    other_settings_equal: Option<bool>,
    groups: Option<Vec<Group>>,
}

#[derive(Debug, Serialize)]
struct Group {
    host_sha256: String,
    left: Vec<usize>,
    right: Vec<usize>,
    status: &'static str,
    target_equal: Option<bool>,
    read_only_equal: Option<bool>,
}

// At most 64 mappings per side. Preserve first occurrence order and all indices.
fn groups(left: &[Folder], right: &[Folder]) -> Vec<Group> {
    let mut seen = BTreeSet::new();
    left.iter()
        .chain(right)
        .filter(|f| seen.insert(&f.host_sha256))
        .map(|host| {
            let matches = |f: &&Folder| f.host_sha256 == host.host_sha256;
            let a = left.iter().filter(matches).collect::<Vec<_>>();
            let b = right.iter().filter(matches).collect::<Vec<_>>();
            // None means no unique pair. Within a pair, two absent declarations match.
            let (status, target_equal, read_only_equal) = match (a.as_slice(), b.as_slice()) {
                ([x], [y]) => {
                    let target = x.sandbox_sha256 == y.sandbox_sha256;
                    let flag = x.read_only == y.read_only;
                    (
                        if target && flag { "same" } else { "different" },
                        Some(target),
                        Some(flag),
                    )
                }
                ([_], []) => ("left_only", None, None),
                ([], [_]) => ("right_only", None, None),
                _ => ("ambiguous", None, None),
            };
            Group {
                host_sha256: host.host_sha256.clone(),
                left: a.iter().map(|f| f.index).collect(),
                right: b.iter().map(|f| f.index).collect(),
                status,
                target_equal,
                read_only_equal,
            }
        })
        .collect()
}

pub(super) fn compare(a: Source, b: Source, scope: Source) -> Result<Pair> {
    let left = inspect(a, scope.clone())?;
    let right = inspect(b, scope)?;
    Ok(Pair {
        schema: "difiro.virt-sandbox-pair/2",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        network_equal: (left.networking != "outside_scope")
            .then_some(left.networking == right.networking),
        other_settings_equal: (!left.other_settings.is_empty() || !right.other_settings.is_empty())
            .then_some(left.other_settings == right.other_settings),
        groups: left
            .folders_in_scope
            .then(|| groups(&left.folders, &right.folders)),
        left,
        right,
    })
}

impl Pair {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            "Windows Sandbox · comparison of declarations, no time order determined".into(),
            format!(
                "Network · {}",
                match self.network_equal {
                    Some(true) => "matching entries",
                    Some(false) => "differing entries",
                    None => "out of range",
                }
            ),
        ];
        if let Some(equal) = self.other_settings_equal {
            lines.push(format!(
                "Other settings · {}",
                if equal {
                    "matching entries"
                } else {
                    "differing entries"
                }
            ));
        }
        if let Some(groups) = &self.groups {
            lines.push(format!("Folder groups · {}", groups.len()));
            let comparison = |value| match value {
                Some(true) => "matching entry",
                Some(false) => "differing entry",
                None => "no comparison",
            };
            for g in groups {
                let status = match g.status {
                    "same" => "match",
                    "different" => "differ",
                    "left_only" => "left only",
                    "right_only" => "right only",
                    _ => "ambiguous",
                };
                lines.push(format!(
                    "Mapping · {} · left {:?} · right {:?} · target {} · ReadOnly {} · SHA-256 {}",
                    status,
                    g.left,
                    g.right,
                    comparison(g.target_equal),
                    comparison(g.read_only_equal),
                    g.host_sha256
                ));
            }
        } else {
            lines.push("Folder comparison out of scope".into());
        }
        lines.push(format!(
            "Left copy\n{}\nRight copy\n{}",
            self.left.summary(),
            self.right.summary()
        ));
        lines.join("\n")
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULES: &str = include_str!("../../rules/virt/sandbox.tsv");
    pub(in crate::virt) const XML: &str = r#"<Configuration>
<Networking>Disable</Networking>
<MappedFolders>
<MappedFolder><HostFolder>C:\LabA</HostFolder><SandboxFolder>C:\Target</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
<MappedFolder><HostFolder>D:\LabB</HostFolder></MappedFolder>
</MappedFolders>
<LogonCommand><Command>OMIT_SENTINEL</Command></LogonCommand>
</Configuration>"#;
    fn run(x: &str, s: &str) -> Result<Report> {
        let src = |t: &str| Source {
            tsv: t.into(),
            path: "lab.wsb".into(),
            sha256: hash(t.as_bytes()),
        };
        inspect(src(x), src(s))
    }
    // Full HTML pins from New-SandboxRunReference, including the CRLF XML bytes.
    #[test]
    fn sandbox_batch_pages() {
        use crate::virt::hyperv::tests::{STORAGE_VERSION, storage_page};
        let source = |path: String, text: &str| Source {
            path,
            tsv: text.into(),
            sha256: hash(text.as_bytes()),
        };
        let input = |stem: &str, xml: &str| {
            source(
                format!(r"C:\Users\labtest\lab-virt-24-42\replay\{stem}.wsb"),
                &xml.replace('\n', "\r\n"),
            )
        };
        let rules = source(r"D:\virt-sandbox.tsv".into(), RULES);
        let a = r#"<Configuration>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder><HostFolder>C:\LabA</HostFolder><SandboxFolder>C:\Target</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>D:\LabB</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\LabC</HostFolder></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>OMIT_SENTINEL</Command></LogonCommand>
</Configuration>"#;
        let b = r#"<Configuration>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder><HostFolder>D:\LabB</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\LabA</HostFolder><SandboxFolder>C:\NewTarget</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\LabD</HostFolder></MappedFolder>
    <MappedFolder><HostFolder>C:\LabD</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\LabE</HostFolder></MappedFolder>
  </MappedFolders>
</Configuration>"#;
        let empty = "<Configuration><Networking>Disable</Networking></Configuration>";
        let mut single = inspect(input("sample", a), rules.clone()).unwrap();
        single.version = STORAGE_VERSION;
        assert_eq!(
            storage_page(&single, &single.summary()),
            "0f5a6d18eb475caaa7e514e3fd7f641ccfedb919b00f4b6ced76df30861a4a45"
        );
        let target = r"<SandboxFolder>C:\Target</SandboxFolder>";
        let cases = [
            (a, b.to_owned()),
            (a, a.to_owned()),
            (a, a.replace(target, "")),
            (a, a.replace(r"C:\Target", r"C:\NewTarget")),
            (a, a.replace("true", "false")),
            (a, a.replace("<ReadOnly>false</ReadOnly>", "")),
            (a, empty.to_owned()),
            (b, a.to_owned()),
            (b, b.to_owned()),
            (empty, empty.to_owned()),
        ];
        let pins = [
            "2b5f372e663ec3961db258d9a12abb3235284493222771ae5c8652726ae50cd0",
            "33700b69dda522e7afc717093b69a45009f420910c59ed92334cd843564e5ea1",
            "7733cdecc3cad5f00dd5b9b4ba4a469a712bac98c12761a7a311de65fe0fc41b",
            "205a96fc48b4077724cfba1981ab85d32dbeb75df28aa0a525ab7a5eef6442ec",
            "040ecca4669e2768f48275ac99836c2faa2b3e14cb96511a80645bc78a9443c2",
            "0b8ee645100b722bf8da66abb9e4be101abc906ffc9641cec280d761aa7c4cb9",
            "e7e3bfe725c1c5bd72a6aeb5ee00f2a89a07739030552d5849bbde703aa391b1",
            "eb7d7380170d1c17f9320cf21ff463297dbcefd1e5fec520ed012a2b3d474552",
            "06b2a8b5d74f7e70935ff20a9e0ae6f450340c88838dddab5123ab71ccb2ccc9",
            "3671272790ad7b42bb484b9844a49de484ab3bd96ccf756604bdaf5e515dd304",
        ];
        assert_eq!(cases.len(), pins.len());
        for (i, ((left, right), pin)) in cases.into_iter().zip(pins).enumerate() {
            let (l, r) = if i == 0 {
                ("sample".into(), "right".into())
            } else {
                (format!("left-{i}"), format!("right-{i}"))
            };
            let mut pair = compare(input(&l, left), input(&r, &right), rules.clone()).unwrap();
            pair.version = STORAGE_VERSION;
            pair.left.version = STORAGE_VERSION;
            pair.right.version = STORAGE_VERSION;
            assert_eq!(storage_page(&pair, &pair.summary()), pin, "case {i}");
        }
    }

    #[test]
    fn sandbox_metadata() {
        let m = run(XML, RULES).unwrap();
        assert_eq!(m.folders.len(), 2);
        assert_eq!(m.folders[0].host_sha256, hash(br"C:\LabA"));
        assert_eq!(m.folders[0].sandbox_sha256, Some(hash(br"C:\Target")));
        assert_eq!(m.folders[0].read_only, Some(true));
        assert_eq!(m.folders[1].read_only, None);
        assert_eq!(m.folders[1].sandbox_sha256, None);
        assert_eq!(m.networking, "Disable");
        assert!(m.command_omitted);
        assert_eq!(m.vm_execution, "not_established");
        for text in [
            m.summary(),
            serde_json::to_string(&m).unwrap(),
            format!("{m:?}"),
        ] {
            for word in ["OMIT_SENTINEL", "LabA", "LabB", "Target"] {
                assert!(!text.contains(word));
            }
        }
        let m = run(
            &XML.replace("true", "false")
                .replace("<Networking>Disable</Networking>", ""),
            RULES,
        )
        .unwrap();
        assert_eq!(m.networking, "unspecified");
        assert_eq!(m.folders[0].read_only, Some(false));
        for mode in ["Default", "Enable"] {
            let x =
                format!("\u{feff}<Configuration><Networking>{mode}</Networking></Configuration>");
            let m = run(&x, RULES).unwrap();
            assert_eq!(m.networking, mode);
            assert!(!m.command_omitted);
        }
    }

    // Settings documented by Microsoft, written the way Windows users write them.
    #[test]
    fn sandbox_documented_settings() {
        const FULL: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- HIDDEN_NOTE -->
<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <!-- HIDDEN_NOTE -->
    <MappedFolder><HostFolder>C:\A &amp; B&#x21;</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>cmd /c echo OMIT_SENTINEL &gt; &quot;x&quot;</Command></LogonCommand>
  <AudioInput>Enable</AudioInput>
  <VideoInput>Default</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Default</ClipboardRedirection>
  <MemoryInMB>2048</MemoryInMB>
</Configuration>
"#;
        let m = run(FULL, RULES).unwrap();
        assert_eq!(m.networking, "Disable");
        assert_eq!(m.folders[0].host_sha256, hash(br"C:\A & B!"));
        assert!(m.command_omitted);
        assert_eq!(m.other_settings.len(), 7);
        assert_eq!(m.other_settings["MemoryInMB"], "2048");
        let line = "Other settings · AudioInput Enable · ClipboardRedirection Default · MemoryInMB 2048 · PrinterRedirection Disable · ProtectedClient Enable · VGpu Disable · VideoInput Default";
        assert!(m.summary().contains(line));
        for text in [m.summary(), serde_json::to_string(&m).unwrap()] {
            for word in ["OMIT_SENTINEL", "HIDDEN_NOTE", "A & B"] {
                assert!(!text.contains(word));
            }
        }
        // Reports without these settings keep their earlier form.
        let plain = run(XML, RULES).unwrap();
        assert!(
            !serde_json::to_string(&plain)
                .unwrap()
                .contains("other_settings")
        );
        assert!(!plain.summary().contains("Other settings"));
        let src = |t: &str| Source {
            tsv: t.into(),
            path: "lab.wsb".into(),
            sha256: hash(t.as_bytes()),
        };
        let other = FULL.replace("2048", "4096");
        for (right, equal) in [(FULL, true), (other.as_str(), false), (XML, false)] {
            let pair = compare(src(FULL), src(right), src(RULES)).unwrap();
            assert_eq!(pair.other_settings_equal, Some(equal));
        }
        let pair = compare(src(XML), src(XML), src(RULES)).unwrap();
        assert_eq!(pair.other_settings_equal, None);
        for (from, to) in [
            ("2048", "0"),
            ("2048", "+2048"),
            ("2048", "99999999999"),
            ("2048", "2 GB"),
            ("<VGpu>Disable", "<VGpu>true"),
            ("<VGpu>Disable</VGpu>", "<VGpu/>"),
            ("<VGpu>Disable</VGpu>", "<VGpu><!-- x -->Disable</VGpu>"),
            ("<VideoInput>Default</VideoInput>", "<VGpu>Disable</VGpu>"),
            ("AudioInput>", "OtherInput>"),
            ("&gt;", "&#0;"),
            ("&gt;", "&#xFFFF;"),
            ("&gt;", "&nbsp;"),
            ("&#x21;", "&#10;"),
            ("<!-- HIDDEN_NOTE -->", "<!-- a -- b -->"),
            ("<!-- HIDDEN_NOTE -->", "<?note x?>"),
            ("<!-- HIDDEN_NOTE -->", "<!DOCTYPE Configuration>"),
            ("OMIT_SENTINEL", "<![CDATA[OMIT_SENTINEL]]>"),
        ] {
            let bad = FULL.replace(from, to);
            assert_ne!(bad, FULL);
            assert!(run(&bad, RULES).is_err(), "{from} {to}");
        }
        assert!(run(&format!(" {FULL}"), RULES).is_err());
    }

    #[test]
    fn sandbox_closed_xml() {
        for bad in [
            XML.replace("Disable", "yes"),
            XML.replace("<Networking>", "<Networking x='y'>"),
            XML.replace(
                "<Networking>",
                "<Networking>Enable</Networking><Networking>",
            ),
            XML.replace("true", "1"),
            XML.replace("HostFolder", "Unknown"),
            XML.replace("OMIT_SENTINEL", "<Command>nested</Command>"),
            XML.replace("OMIT_SENTINEL", "&outside;"),
            XML.replace("OMIT_SENTINEL", "]]>"),
            XML.replace("</Configuration>", ""),
            XML.replace("</MappedFolder>", "</MappedFolders>"),
            XML.replace("</HostFolder>", "</HostFolder><HostFolder>Z</HostFolder>"),
            XML.replace("LabA", "A\0B"),
            format!("<!DOCTYPE Configuration>{XML}"),
            format!("{XML}{XML}"),
            format!(
                "<Configuration><MappedFolders>{}</MappedFolders></Configuration>",
                "<MappedFolder><HostFolder>X</HostFolder></MappedFolder>".repeat(65)
            ),
        ] {
            let err = run(&bad, RULES).unwrap_err();
            assert!(!err.to_string().contains("OMIT_SENTINEL"));
        }
    }

    #[test]
    fn sandbox_scopes() {
        let m = run(XML, &RULES.replace("folders\n", "")).unwrap();
        assert!(!m.folders_in_scope && m.folders.is_empty());
        assert_eq!(m.networking, "Disable");
        let m = run(XML, &RULES.replace("networking\n", "")).unwrap();
        assert_eq!(m.networking, "outside_scope");
        assert_eq!(m.folders.len(), 2);
        for bad in [
            RULES.replace("\t1", "\t0"),
            format!("{RULES}folders\n"),
            format!("{RULES}command\n"),
        ] {
            assert!(run(XML, &bad).is_err());
        }
    }
    #[test]
    fn sandbox_report_integrity() {
        let root = dir("virt-sandbox");
        let [a, b] = [("copy.wsb", XML), ("scope.tsv", RULES)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            a.clone(),
            hash(XML.as_bytes()),
            b.clone(),
            hash(RULES.as_bytes()),
            "--html".into(),
            root.0.join("report.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("difiro.virt-sandbox/1") && html.contains("Disable"));
        assert!(!html.contains("OMIT_SENTINEL") && !html.contains("LabA"));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for (path, before, after, i) in [
            (a, XML, XML.replace("OMIT_SENTINEL", "DIFFERENT"), 2),
            (b, RULES, RULES.replace("folders\n", ""), 4),
        ] {
            std::fs::write(&path, &after).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut alt = args.clone();
            alt[i] = hash(after.as_bytes());
            assert!(virt_inventory(&alt).report_error.is_some());
            std::fs::write(path, before).unwrap();
        }
        let fake = html.replace("Disable", "Enable");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }

    fn pair(a: &str, b: &str, rules: &str) -> Result<Pair> {
        let source = |name: &str, t: &str| Source {
            tsv: t.into(),
            path: name.into(),
            sha256: hash(t.as_bytes()),
        };
        compare(
            source("left.wsb", a),
            source("right.wsb", b),
            source("scope.tsv", rules),
        )
    }

    const OTHER: &str = r#"<Configuration><Networking>Enable</Networking><MappedFolders>
<MappedFolder><HostFolder>D:\LabB</HostFolder></MappedFolder>
<MappedFolder><HostFolder>C:\LabA</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
<MappedFolder><HostFolder>D:\Dup</HostFolder></MappedFolder>
<MappedFolder><HostFolder>D:\Dup</HostFolder></MappedFolder>
<MappedFolder><HostFolder>D:\Extra</HostFolder></MappedFolder>
</MappedFolders></Configuration>"#;
    #[test]
    fn sandbox_pair_groups() {
        let a = XML.replace(
            "</MappedFolders>",
            r#"<MappedFolder><HostFolder>d:\Extra</HostFolder></MappedFolder></MappedFolders>"#,
        );
        let m = pair(&a, OTHER, RULES).unwrap();
        assert_eq!(m.network_equal, Some(false));
        let g = m.groups.unwrap();
        assert_eq!(
            g.iter().map(|g| g.status).collect::<Vec<_>>(),
            ["different", "same", "left_only", "ambiguous", "right_only"]
        );
        assert_eq!(g[0].left, [1]);
        assert_eq!(g[0].right, [2]);
        assert_eq!(g[3].right, [3, 4]);
        let rev = pair(OTHER, &a, RULES).unwrap().groups.unwrap();
        assert_eq!(rev[2].status, "ambiguous");
        assert_eq!(rev[2].left, [3, 4]);
        let dup = pair(OTHER, OTHER, RULES).unwrap().groups.unwrap();
        assert_eq!(dup[2].status, "ambiguous");
        for changed in [
            XML.replace("Target", "Other"),
            XML.replace("true", "false"),
            XML.replace(
                "LabB</HostFolder>",
                "LabB</HostFolder><ReadOnly>false</ReadOnly>",
            ),
        ] {
            let m = pair(XML, &changed, RULES).unwrap();
            assert_eq!(m.network_equal, Some(true));
            assert_eq!(
                m.groups
                    .unwrap()
                    .iter()
                    .filter(|g| g.status == "different")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn sandbox_pair_fields() {
        let target = r"<SandboxFolder>C:\Target</SandboxFolder>";
        let flag = "<ReadOnly>true</ReadOnly>";
        for (change, expected_target, expected_flag) in [
            (XML.to_string(), true, true),
            (XML.replace(target, ""), false, true),
            (XML.replace("Target", "NewTarget"), false, true),
            (XML.replace(flag, ""), true, false),
            (XML.replace("true", "false"), true, false),
            (
                XML.replace(target, "").replace("true", "false"),
                false,
                false,
            ),
        ] {
            for (a, b) in [(XML, change.as_str()), (change.as_str(), XML)] {
                let report = pair(a, b, RULES).unwrap();
                let g = report.groups.unwrap();
                assert_eq!(g[0].target_equal, Some(expected_target));
                assert_eq!(g[0].read_only_equal, Some(expected_flag));
                assert_eq!(g[0].status == "same", expected_target && expected_flag);
                assert_eq!(
                    (g[1].target_equal, g[1].read_only_equal),
                    (Some(true), Some(true))
                );
            }
        }
        let explicit = XML.replace(
            "LabB</HostFolder>",
            "LabB</HostFolder><ReadOnly>false</ReadOnly>",
        );
        let g = pair(XML, &explicit, RULES).unwrap().groups.unwrap();
        assert_eq!(
            (g[1].target_equal, g[1].read_only_equal),
            (Some(true), Some(false))
        );
    }

    #[test]
    fn sandbox_pair_unmatched_fields() {
        let empty = "<Configuration><Networking>Disable</Networking></Configuration>";
        let repeated = OTHER.replace("Extra", "LabB");
        for (a, b) in [
            (XML, empty),
            (empty, XML),
            (OTHER, OTHER),
            (XML, &repeated),
            (&repeated, XML),
        ] {
            let model = pair(a, b, RULES).unwrap();
            assert!(
                model
                    .summary()
                    .contains("target no comparison · ReadOnly no comparison")
            );
            let groups = model.groups.unwrap();
            for g in groups {
                let unique = g.left.len() == 1 && g.right.len() == 1;
                assert_eq!(g.target_equal.is_some(), unique);
                assert_eq!(g.read_only_equal.is_some(), unique);
            }
        }
    }

    #[test]
    fn sandbox_pair_scope() {
        let empty = "<Configuration><Networking>Disable</Networking></Configuration>";
        assert!(
            pair(empty, empty, RULES)
                .unwrap()
                .groups
                .unwrap()
                .is_empty()
        );
        assert!(
            pair(XML, empty, RULES)
                .unwrap()
                .groups
                .unwrap()
                .iter()
                .all(|g| g.status == "left_only")
        );
        let net = RULES.replace("folders\n", "");
        let m = pair(XML, OTHER, &net).unwrap();
        assert!(m.groups.is_none() && m.left.folders.is_empty() && m.right.folders.is_empty());
        assert!(!m.summary().contains(&hash(br"C:\LabA")));
        let folders = RULES.replace("networking\n", "");
        let m = pair(XML, OTHER, &folders).unwrap();
        assert_eq!(m.network_equal, None);
        assert!(!m.summary().contains("Enable"));
        assert!(pair(XML, &OTHER.replace("Enable", "bad"), &folders).is_err());
        assert!(pair(&XML.replace("true", "1"), OTHER, &net).is_err());
    }

    #[test]
    fn sandbox_pair_integrity() {
        let root = dir("virt-sandbox-pair");
        let [a, b, s] = [("a.wsb", XML), ("b.wsb", OTHER), ("scope.tsv", RULES)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            format!("{a}|{b}"),
            format!("{}|{}", hash(XML.as_bytes()), hash(OTHER.as_bytes())),
            s.clone(),
            hash(RULES.as_bytes()),
            "--html".into(),
            root.0.join("pair.html").display().to_string(),
        ];
        let response = virt_inventory(&args);
        assert_eq!(response.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("difiro.virt-sandbox-pair/2") && html.contains("ambiguous"));
        for sentinel in [
            "OMIT_SENTINEL",
            "LabA",
            "LabB",
            "Target",
            r"D:\Dup",
            r"D:\Extra",
        ] {
            assert!(!html.contains(sentinel));
        }
        args[5] = "--check".into();
        args.push(response.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        let mut swapped = args.clone();
        swapped[1] = format!("{b}|{a}");
        swapped[2] = format!("{}|{}", hash(OTHER.as_bytes()), hash(XML.as_bytes()));
        assert_eq!(virt_inventory(&swapped).status, "report_error");
        for (i, j) in [(1, 2), (3, 4)] {
            let mut extra = args.clone();
            for k in [i, j] {
                extra[k] = format!("{}|{}", args[k], args[k].split('|').next().unwrap());
            }
            assert_eq!(virt_inventory(&extra).status, "rejected");
        }
        for (path, old, new, i) in [
            (a, XML, XML.replace("OMIT_SENTINEL", "OTHER"), 2),
            (b, OTHER, OTHER.replace("Enable", "Disable"), 2),
            (s, RULES, RULES.replace("\t1", "\t2"), 4),
        ] {
            std::fs::write(&path, &new).unwrap();
            assert_eq!(virt_inventory(&args).status, "rejected");
            let mut alt = args.clone();
            alt[i] = args[i].replace(&hash(old.as_bytes()), &hash(new.as_bytes()));
            assert_eq!(virt_inventory(&alt).status, "report_error");
            std::fs::write(path, old).unwrap();
        }
        for (old, new) in [
            ("ambiguous", "same"),
            ("target differing entry", "target matching entry"),
            ("ReadOnly matching entry", "ReadOnly differing entry"),
            ("target_equal&quot;:false", "target_equal&quot;:true"),
            ("read_only_equal&quot;:true", "read_only_equal&quot;:false"),
            ("target_equal&quot;:null", "target_equal&quot;:false"),
            ("read_only_equal&quot;:null", "read_only_equal&quot;:true"),
        ] {
            let fake = html.replacen(old, new, 1);
            assert_ne!(html, fake, "{old}");
            std::fs::write(&args[6], &fake).unwrap();
            args[7] = hash(fake.as_bytes());
            assert_eq!(virt_inventory(&args).status, "report_error");
        }
    }
}
