//! JL-07. Versioned map of Jump List AppIDs to application names.
//!
//! The AppID is the 16 hexadecimal digits before the extension of an
//! `*.automaticDestinations-ms` or `*.customDestinations-ms` file. The map
//! (`rules/jl/difiro-jl-appids.json`, schema `difiro.jl-appids/1`) is
//! editable; an examiner may name another file. Every result records the
//! map used: name, version, origin, path and SHA-256 of its bytes.
//!
//! The built-in names come from Eric Zimmerman's JumpList library,
//! JumpList/Resources/AppIDs.txt at revision fde58dd6 (MIT; the notice is
//! kept in the map and in `difiro.exe notices`). Only the data was taken,
//! no code. `dev/jl_appids.py` rebuilds the map from that file.
//!
//! An AppID outside the map stays visible without an application name; an
//! AppID with several names in the map shows all of them.

use crate::ese::tables::SourceRef;
use crate::{Error, Result, steady::Steady};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;

pub const MAP_SCHEMA: &str = "difiro.jl-appids/1";
pub const APP_SCHEMA: &str = "difiro.jl-app/1";
const BUILTIN: &str = include_str!("../../rules/jl/difiro-jl-appids.json");
/// Largest map file read.
pub const MAP_BYTES_MAX: u64 = 1 << 20;
const ENTRIES_MAX: usize = 16384;
const NAME_CHARS_MAX: usize = 256;

pub const LIMITATIONS: &[&str] = &[
    "The AppID comes from the copy's file name; a renamed file gives a different result or no AppID.",
    "Names in the built-in map come from a community list, not from DiFiro tests; a name indicates which application usually uses that AppID and does not prove which program wrote the file.",
    "The same application run from a different path or with its own AppUserModelID can have a different AppID unknown to the map.",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    appid: String,
    name: String,
    source: String,
    #[serde(default)]
    original: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MapFile {
    schema: String,
    name: String,
    version: String,
    #[serde(default)]
    description: String,
    sources: Vec<SourceRef>,
    #[serde(default)]
    notice: String,
    entries: Vec<EntryFile>,
}

/// The map used, recorded with every result.
#[derive(Serialize, Debug, Clone)]
pub struct MapInfo {
    pub schema: &'static str,
    pub name: String,
    pub version: String,
    pub description: String,
    /// "builtin" or "file".
    pub origin: &'static str,
    pub path: String,
    pub sha256: String,
    pub entries: usize,
    pub app_ids: usize,
    /// AppIDs with more than one name.
    pub ambiguous_app_ids: usize,
    pub sources: Vec<SourceRef>,
    pub notice: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Name {
    pub name: String,
    pub source: String,
    /// The AppID as the source wrote it, when it differs in more than case.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub original: String,
}

pub struct Map {
    pub info: MapInfo,
    names: BTreeMap<String, Vec<Name>>,
}

fn invalid(text: String) -> Error {
    Error::Invalid(format!("JL [appid_map_invalid]: {text}"))
}

fn is_app_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Map {
    /// Reads and checks a map. Anything unclear refuses the whole map.
    pub fn parse(bytes: &[u8], origin: &'static str, path: &str) -> Result<Map> {
        let f: MapFile = serde_json::from_slice(bytes)
            .map_err(|e| invalid(format!("this is not a valid JSON map: {e}")))?;
        if f.schema != MAP_SCHEMA {
            return Err(invalid(format!(
                "schema {} instead of {MAP_SCHEMA}",
                f.schema
            )));
        }
        if f.name.trim().is_empty() || f.version.trim().is_empty() {
            return Err(invalid("map name or version missing".into()));
        }
        if f.entries.is_empty() || f.entries.len() > ENTRIES_MAX {
            return Err(invalid(format!(
                "the map has {} entries, allowed 1..{ENTRIES_MAX}",
                f.entries.len()
            )));
        }
        let source_ids: HashSet<&str> = f.sources.iter().map(|s| s.id.as_str()).collect();
        if f.sources.is_empty()
            || source_ids.len() != f.sources.len()
            || source_ids.iter().any(|s| s.trim().is_empty())
        {
            return Err(invalid(
                "sources missing, or a source identifier is empty or repeated".into(),
            ));
        }
        let mut names: BTreeMap<String, Vec<Name>> = BTreeMap::new();
        let mut pairs = HashSet::new();
        for (i, e) in f.entries.into_iter().enumerate() {
            let at = format!("entry {}", i + 1);
            if !is_app_id(&e.appid) {
                return Err(invalid(format!(
                    "{at}: AppID “{}” does not have 16 lowercase hexadecimal digits",
                    e.appid
                )));
            }
            let name = e.name.trim();
            if name.is_empty()
                || name.chars().count() > NAME_CHARS_MAX
                || name.chars().any(char::is_control)
            {
                return Err(invalid(format!(
                    "{at} ({}): name empty, longer than {NAME_CHARS_MAX} characters, or with a control character",
                    e.appid
                )));
            }
            if !source_ids.contains(e.source.as_str()) {
                return Err(invalid(format!(
                    "{at} ({}): unknown source “{}”",
                    e.appid, e.source
                )));
            }
            if !e.original.is_empty()
                && (e.original.len() > 16
                    || !e.original.bytes().all(|b| b.is_ascii_hexdigit())
                    || format!("{:0>16}", e.original.to_ascii_lowercase()) != e.appid)
            {
                return Err(invalid(format!(
                    "{at} ({}): original field “{}” does not match the AppID",
                    e.appid, e.original
                )));
            }
            if !pairs.insert((e.appid.clone(), name.to_string())) {
                return Err(invalid(format!("{at}: pair {} “{name}” repeated", e.appid)));
            }
            names.entry(e.appid).or_default().push(Name {
                name: name.to_string(),
                source: e.source,
                original: e.original,
            });
        }
        let info = MapInfo {
            schema: MAP_SCHEMA,
            name: f.name,
            version: f.version,
            description: f.description,
            origin,
            path: path.to_string(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
            entries: pairs.len(),
            app_ids: names.len(),
            ambiguous_app_ids: names.values().filter(|v| v.len() > 1).count(),
            sources: f.sources,
            notice: f.notice,
        };
        Ok(Map { info, names })
    }

    pub fn builtin() -> Result<Map> {
        Map::parse(BUILTIN.as_bytes(), "builtin", "")
    }

    /// The built-in map, or the file the examiner named. A folder, a file
    /// over the limit and a file that changed size while read are refused.
    pub fn load(path: Option<&Path>) -> Result<Map> {
        let Some(path) = path else {
            return Map::builtin();
        };
        let shown = path.display().to_string();
        if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
            return Err(invalid(format!("{shown} is not a regular file")));
        }
        let mut f = Steady::open(path)?;
        let size = f.metadata()?.len();
        if size > MAP_BYTES_MAX {
            return Err(invalid(format!(
                "the file is {size} B, more than {MAP_BYTES_MAX} B"
            )));
        }
        let mut bytes = Vec::with_capacity(size as usize);
        f.by_ref().take(MAP_BYTES_MAX + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size {
            return Err(invalid("size changed during the read".into()));
        }
        f.confirm("AppID map", size, &crate::hash(&bytes))?;
        Map::parse(&bytes, "file", &shown)
    }

    /// Names for an AppID in any letter case; empty when the map has none.
    pub fn lookup(&self, app_id: &str) -> &[Name] {
        self.names
            .get(&app_id.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }
}

/// `difiro.exe jl-app`: the application of one Jump List copy.
#[derive(Serialize, Debug)]
pub struct App {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub file_name: String,
    /// Lower case; None when the file name holds no AppID.
    pub app_id: Option<String>,
    /// "known", "ambiguous", "unknown" or "no_appid".
    pub state: &'static str,
    pub names: Vec<Name>,
    pub map: MapInfo,
    pub limitations: &'static [&'static str],
}

/// Looks the AppID of a copy up in a map. The copy is read whole, only to
/// record its SHA-256 next to the answer; the AppID comes from the name.
pub fn identify(path: &Path, map: &Map) -> Result<App> {
    let loaded = super::load(path)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let app_id = super::kind::app_id(&file_name);
    let names = app_id
        .as_deref()
        .map(|id| map.lookup(id).to_vec())
        .unwrap_or_default();
    let state = match (&app_id, names.len()) {
        (None, _) => "no_appid",
        (Some(_), 0) => "unknown",
        (Some(_), 1) => "known",
        _ => "ambiguous",
    };
    Ok(App {
        schema: APP_SCHEMA,
        source: path.display().to_string(),
        sha256: loaded.sha256,
        size: loaded.bytes.len() as u64,
        file_name,
        app_id,
        state,
        names,
        map: map.info.clone(),
        limitations: LIMITATIONS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_json(entries: &str) -> String {
        format!(
            r#"{{"schema":"difiro.jl-appids/1","name":"t","version":"1",
            "sources":[{{"id":"s","title":"t","url":"u","license":"MIT","read":"2026-12-19"}}],
            "entries":[{entries}]}}"#
        )
    }

    fn parse(entries: &str) -> Result<Map> {
        Map::parse(map_json(entries).as_bytes(), "file", "t.json")
    }

    fn refused(text: &str) -> String {
        match Map::parse(text.as_bytes(), "file", "t.json") {
            Err(Error::Invalid(m)) => {
                assert!(m.starts_with("JL [appid_map_invalid]: "), "{m}");
                m
            }
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("mapa przyjęta: {text}"),
        }
    }

    #[test]
    fn builtin_map_loads_with_provenance() {
        let m = Map::builtin().unwrap();
        let i = &m.info;
        assert_eq!(
            (i.schema, i.origin, i.name.as_str()),
            (MAP_SCHEMA, "builtin", "difiro-jl-appids")
        );
        assert_eq!(i.version, "2026.12.23-1");
        assert_eq!(
            i.sha256,
            format!("{:x}", Sha256::digest(BUILTIN.as_bytes()))
        );
        assert_eq!((i.entries, i.app_ids, i.ambiguous_app_ids), (719, 714, 5));
        let s = &i.sources[0];
        assert_eq!(s.license, "MIT");
        assert_eq!(s.revision, "fde58dd6b1f6082539d7e38f286241c1048ac31c");
        assert!(i.notice.contains("Copyright (c) 2016 Eric"));
        assert!(i.notice.contains("shall be included in all"));
        // A padded ID keeps the form of the source.
        let n = m.lookup("0046E77B87767B92");
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].original, "46E77B87767B92");
        assert_eq!(m.lookup("6f39a16f693777f6").len(), 2);
        assert!(m.lookup("ffffffffffffff00").is_empty());
    }

    #[test]
    fn map_refusals() {
        let ok = r#"{"appid":"0123456789abcdef","name":"A","source":"s"}"#;
        assert_eq!(parse(ok).unwrap().info.entries, 1);
        for bad in [
            r#"{"appid":"0123456789ABCDEF","name":"A","source":"s"}"#,
            r#"{"appid":"123456789abcdef","name":"A","source":"s"}"#,
            r#"{"appid":"0123456789abcdeg","name":"A","source":"s"}"#,
            r#"{"appid":"0123456789abcdef","name":" ","source":"s"}"#,
            r#"{"appid":"0123456789abcdef","name":"A\u0007","source":"s"}"#,
            r#"{"appid":"0123456789abcdef","name":"A","source":"x"}"#,
            r#"{"appid":"0123456789abcdef","name":"A","source":"s","extra":1}"#,
            r#"{"appid":"0023456789abcdef","name":"A","source":"s","original":"13456789ABCDEF"}"#,
        ] {
            refused(&map_json(bad));
        }
        let m = refused(&map_json(&format!("{ok},{ok}")));
        assert!(m.contains("repeated"), "{m}");
        // Same ID with another name is allowed and becomes ambiguous.
        let two = parse(&format!(
            r#"{ok},{{"appid":"0123456789abcdef","name":"B","source":"s"}}"#
        ))
        .unwrap();
        assert_eq!((two.info.app_ids, two.info.ambiguous_app_ids), (1, 1));
        refused(&map_json(""));
        refused(&map_json(ok).replace("difiro.jl-appids/1", "difiro.jl-appids/2"));
        refused(&map_json(ok).replace("\"version\":\"1\"", "\"version\":\" \""));
        refused(&map_json(ok).replace("\"name\":\"t\"", "\"name\":\"t\",\"more\":1"));
        refused(&map_json(ok).replace(
            r#"[{"id":"s","title":"t","url":"u","license":"MIT","read":"2026-12-19"}]"#,
            "[]",
        ));
        refused("{");
    }

    #[test]
    fn identify_states_and_file_maps() {
        let dir = std::env::temp_dir().join(format!("difiro-jl-appid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let map = parse(
            r#"{"appid":"0123456789abcdef","name":"A","source":"s"},
            {"appid":"1111111111111111","name":"B1","source":"s"},
            {"appid":"1111111111111111","name":"B2","source":"s"}"#,
        )
        .unwrap();
        let state = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, b"x").unwrap();
            let a = identify(&p, &map).unwrap();
            (a.state, a.app_id, a.names.len())
        };
        assert_eq!(
            state("0123456789ABCDEF.automaticDestinations-ms"),
            ("known", Some("0123456789abcdef".into()), 1)
        );
        assert_eq!(
            state("1111111111111111.customDestinations-ms"),
            ("ambiguous", Some("1111111111111111".into()), 2)
        );
        assert_eq!(
            state("fedcba9876543210.automaticDestinations-ms"),
            ("unknown", Some("fedcba9876543210".into()), 0)
        );
        assert_eq!(
            state("kopia.automaticDestinations-ms"),
            ("no_appid", None, 0)
        );
        assert!(matches!(
            identify(&dir.join("brak.automaticDestinations-ms"), &map),
            Err(Error::Io(_))
        ));

        // A map from a file is recorded with its path and digest.
        let file = dir.join("mapa.json");
        let text = map_json(r#"{"appid":"0123456789abcdef","name":"A","source":"s"}"#);
        std::fs::write(&file, &text).unwrap();
        let m = Map::load(Some(&file)).unwrap();
        assert_eq!(
            (m.info.origin, m.info.path.as_str()),
            ("file", file.to_str().unwrap())
        );
        assert_eq!(
            m.info.sha256,
            format!("{:x}", Sha256::digest(text.as_bytes()))
        );
        assert!(Map::load(Some(&dir)).is_err());
        assert!(matches!(
            Map::load(Some(&dir.join("nie.json"))),
            Err(Error::Io(_))
        ));
        let big = dir.join("duza.json");
        std::fs::write(&big, vec![b' '; MAP_BYTES_MAX as usize + 1]).unwrap();
        let Err(Error::Invalid(e)) = Map::load(Some(&big)) else {
            panic!("oversized map accepted")
        };
        assert!(e.contains("more than"), "{e}");
        assert_eq!(Map::load(None).unwrap().info.origin, "builtin");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
