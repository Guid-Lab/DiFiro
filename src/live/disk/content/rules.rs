//! YARA rules and indicator sets on the files of a folder.
use super::kind::{self, Format};
use super::search::{AFTER, BEFORE, Hit, around};
use super::source::{PART, Source, secret};
use super::{facts, failures, name, offset, pairs, sets, walk};
use crate::grid::spec::{self, Field, Spec};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading};
use crate::yara::{PER_STRING, RuleFile, Rules, named};
use crate::{Error, Result};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A file has to fit in the memory of the program as a whole.
const LARGEST: u64 = if cfg!(target_pointer_width = "64") {
    256 << 20
} else {
    128 << 20
};

pub const SCAN: &[Tab] = &[
    tab(Spec {
        id: "yarafiles",
        title: "Files",
        rows: "/tables/yarafiles",
        key: &["/path", "/rulepath", "/rule"],
        fields: &[
            spec::text("Rule", 220, "/rule"),
            spec::text("Name", 200, "/name"),
            spec::number("Matches", 70, "/matches"),
            spec::text("Offset", 110, "/offset"),
            spec::text("Description", 300, "/description"),
            spec::text("Text", 260, "/text"),
            spec::text("Author", 140, "/author"),
            spec::text("Tags", 120, "/tags"),
            spec::text("Reference", 220, "/reference").hidden(),
            spec::text("Rule file", 160, "/rulefile"),
            spec::size("Size", 90, "/size"),
            spec::utc("Modified", "/modified"),
            spec::text("Path", 420, "/path"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "yaramatches",
        title: "Matches",
        rows: "/tables/yaramatches",
        key: &[
            "/path",
            "/rulepath",
            "/rule",
            "/string",
            "/offset",
            "/length",
        ],
        fields: &[
            spec::text("Rule", 220, "/rule"),
            spec::text("Name", 200, "/name"),
            spec::text("String", 100, "/string"),
            spec::text("Offset", 110, "/offset"),
            spec::number("Length", 70, "/length"),
            spec::text("Text", 420, "/text"),
            spec::text("Hex", 300, "/hex").hidden(),
            spec::text("Path", 420, "/path"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "yararules",
        title: "Rules Used",
        rows: "/tables/yararules",
        key: &["/path"],
        fields: USED,
        sort: None,
    }),
];

/// The columns of the rule files that a scan used.
pub const USED: &[Field] = &[
    spec::text("Name", 220, "/name"),
    spec::text("Rule set", 220, "/set"),
    spec::number("Rules", 70, "/rules"),
    spec::text("State", 360, "/state"),
    spec::text("SHA-256", 460, "/sha256"),
    spec::size("Size", 90, "/size"),
    spec::text("Rule set manifest SHA-256", 460, "/set_sha256").hidden(),
    spec::text("Path", 420, "/path"),
];

struct Limits {
    rows: usize,
    file: u64,
    bytes: u64,
    time: Duration,
}

const LIMITS: Limits = Limits {
    rows: MAX_ROWS,
    file: LARGEST,
    bytes: 16 << 30,
    time: Duration::from_secs(900),
};

/// "RULES|FOLDER", each of them a file or a folder. Without the rules, those
/// of the program are used.
fn request(scope: &str) -> std::result::Result<(&Path, &Path), String> {
    let (rules, folder) = scope.split_once('|').unwrap_or(("", scope));
    if folder.trim().is_empty() {
        return Err(
            "a scan is written as \"FOLDER\" or \"RULES|FOLDER\", each a file or a folder".into(),
        );
    }
    Ok((or_shipped(rules), Path::new(folder.trim())))
}

/// The rules of a request. Nothing typed stands for the rules of the program.
pub(crate) fn or_shipped(rules: &str) -> &Path {
    Path::new(match rules.trim() {
        "" => sets::SHIPPED,
        rules => rules,
    })
}

/// The same, with rules that are there.
pub(crate) fn at_hand(rules: &str) -> std::result::Result<&Path, String> {
    let rules = or_shipped(rules);
    let there = match sets::asked(rules) {
        Some(id) => sets::has(&sets::store(), &id),
        None => rules.exists(),
    };
    if there {
        Ok(rules)
    } else {
        Err(format!("{} was not found.", rules.display()))
    }
}

/// The scope of a scan that the examiner asked for.
pub fn task(rules: &str, folder: &str) -> std::result::Result<String, String> {
    if folder.is_empty() {
        return Err("Type a folder or a file to scan.".into());
    }
    let scope = format!("{}|{folder}", at_hand(rules)?.display());
    request(&scope)?;
    Ok(scope)
}

/// Rules that can be used, and the set and manifest that each file is from.
pub struct Kept {
    pub rules: Rules,
    /// Set and manifest SHA-256 of a file.
    pub from: HashMap<PathBuf, (String, String)>,
}

impl Kept {
    /// The rules below a path. Fails when none of them can be used.
    pub fn open(top: &Path) -> std::result::Result<Self, String> {
        let kept = Self::load(top);
        if kept.rules.count() > 0 {
            return Ok(kept);
        }
        let why = kept.rules.files.iter().find_map(|f| {
            let why = f.problem.as_ref()?;
            Some(format!("{}: {why}", f.path.display()))
        });
        let why = why.unwrap_or(if kept.rules.signatures() > 0 {
            "The set has only signatures of file types, use it to search for deleted files.".into()
        } else {
            "there is no file with the extension yar, yara or json".into()
        });
        Err(format!("No rule can be used. {why}"))
    }

    pub fn load(top: &Path) -> Self {
        let mut from = HashMap::new();
        if let Some(held) = sets::open(top) {
            let mut sources = Vec::new();
            for set in held {
                for (path, data) in set.files {
                    if named(&path) {
                        let own = (set.label.clone(), set.manifest_sha256.clone());
                        from.insert(path.clone(), own);
                        sources.push((path, data));
                    }
                }
            }
            let rules = Rules::new(sources);
            return Self { rules, from };
        }
        let mut failed = Vec::new();
        let mut sources = Vec::new();
        let one = top.is_file();
        walk(top, &mut failed, &mut |path, _| {
            if one || named(path) {
                let data = Source::open(path).and_then(|mut s| s.whole());
                sources.push((path.to_owned(), data));
            }
            true
        });
        sources.extend(
            failed
                .into_iter()
                .map(|(path, why)| (PathBuf::from(path), Err(why))),
        );
        let rules = Rules::new(sources);
        Self { rules, from }
    }

    /// One row for every rule file, with its full text for the report. Files
    /// with an error are told for `table`. An error in the text of a shipped
    /// rule is a note, the examiner did not choose it and cannot correct it.
    pub fn used(self, r: &mut Reading, table: &'static str) -> Vec<Value> {
        let row = |f: RuleFile| {
            let state = f.problem.clone().unwrap_or("Used".into());
            if let Some(why) = f.problem {
                let place = f.path.to_string_lossy();
                if f.path.starts_with(sets::SHIPPED) && !f.sha256.is_empty() {
                    r.note(table, format!("{place} has an error, {why}."));
                } else {
                    r.unread(table, place, why);
                }
            }
            let (set, sum) = self.from.get(&f.path).cloned().unwrap_or_default();
            json!({
                "path": f.path.to_string_lossy(), "name": name(&f.path), "rules": f.count,
                "set": set, "set_sha256": sum,
                "state": state, "sha256": f.sha256, "size": f.text.len(), "text": f.text,
            })
        };
        self.rules.files.into_iter().map(row).collect()
    }
}

/// The kind of a file in the short words that public rule sets use.
fn short(data: &[u8]) -> &'static str {
    match kind::of(&data[..data.len().min(4096)]).format {
        Format::Pe => "EXE",
        Format::Ole => "OLE",
        Format::Zip => "ZIP",
        Format::Pdf => "PDF",
        Format::Jpeg => "JPEG",
        Format::Png => "PNG",
        Format::Tiff => "TIFF",
        Format::Webp => "WEBP",
        Format::Mp4 => "MP4",
        Format::Other => "",
    }
}

fn whole(
    source: &mut Source,
    limit: u64,
    go: &mut dyn FnMut(usize) -> bool,
) -> std::result::Result<Option<Vec<u8>>, String> {
    if source.size > limit {
        return Err(format!("larger than {}, not scanned", facts::bytes(limit)));
    }
    let mut data = Vec::new();
    data.try_reserve_exact(source.size as usize)
        .map_err(|_| "not enough memory for the file")?;
    while (data.len() as u64) < source.size {
        let part = source.at(data.len() as u64, PART)?;
        if part.is_empty() {
            break;
        }
        if !go(part.len()) {
            return Ok(None);
        }
        data.extend(part);
    }
    Ok(Some(data))
}

fn shown(data: &[u8], at: usize, len: usize) -> (String, String) {
    let end = at.saturating_add(len).min(data.len());
    let own = &data[at.min(end)..end];
    let wide = own.len() > 3 && own.iter().skip(1).step_by(2).all(|b| *b == 0);
    let stop = at.saturating_add(len.clamp(AFTER, 256)).min(data.len());
    let hit = Hit {
        at: at as u64,
        form: if wide { "UTF-16LE" } else { "" },
        before: data[at.saturating_sub(BEFORE).min(end)..at.min(end)].to_vec(),
        rest: data[at.min(stop)..stop].to_vec(),
    };
    (around(&hit), pairs(&hit.rest))
}

pub fn scan(scope: &str) -> Result<Value> {
    run(scope, &LIMITS)
}

fn run(scope: &str, limits: &Limits) -> Result<Value> {
    let (files, matches, used) = ("yarafiles", "yaramatches", "yararules");
    let mut r = Reading::new("yara");
    if scope.is_empty() {
        for table in [files, matches, used] {
            r.note(
                table,
                "Choose Scan, \"Scan files with YARA rules\u{2026}\" to check a folder. The rules come with the program.",
            );
            r.table(table, Vec::new());
        }
        return r.finish();
    }
    let (rules, top) = request(scope).map_err(Error::Invalid)?;
    let mut kept = Kept::open(rules).map_err(Error::Invalid)?;
    let rules = &mut kept.rules;
    let started = Instant::now();
    let (mut rows, mut places) = (Vec::new(), Vec::new());
    let (mut failed, mut unread) = (Vec::new(), Vec::new());
    let (mut count, mut withheld, mut done, mut cut) = (0u64, 0u64, 0u64, false);
    let mut stop: Option<String> = None;
    super::scan_files(top, &mut failed, &mut |path, m| {
        crate::live::scan::update(count as usize, rows.len());
        if secret(path) {
            withheld += 1;
            return true;
        }
        let place = path.to_string_lossy().into_owned();
        let mut go = |n: usize| {
            done += n as u64;
            if crate::live::scan::stopped() {
                stop = Some("Stopped by the operator".into());
            } else if started.elapsed() > limits.time {
                stop = Some(format!("Stopped after {} seconds", limits.time.as_secs()));
            } else if done > limits.bytes {
                stop = Some(format!("Stopped after {}", facts::bytes(limits.bytes)));
            }
            stop.is_none()
        };
        let data = Source::open(path).and_then(|mut s| whole(&mut s, limits.file, &mut go));
        let data = match data {
            Ok(Some(data)) => data,
            Ok(None) => return false,
            Err(why) => {
                unread.push((place, why));
                return true;
            }
        };
        let (found, problem) = rules.scan(path, short(&data), &data);
        unread.extend(problem.map(|why| (place.clone(), why)));
        let facts = file::facts(m);
        for f in found {
            let from = &rules.files[f.file].path;
            let first = f.places.first();
            rows.push(json!({
                "path": place, "name": name(path), "rule": f.rule,
                "rulefile": name(from), "rulepath": from.to_string_lossy(),
                "matches": f.places.len(), "offset": first.map(|p| offset(p.at as u64)),
                "text": first.map(|p| shown(&data, p.at, p.len).0),
                "description": f.description, "author": f.author, "tags": f.tags,
                "reference": f.reference, "size": facts["size"], "modified": facts["modified"],
            }));
            for p in &f.places {
                if places.len() == limits.rows {
                    cut = true;
                    break;
                }
                let (text, hex) = shown(&data, p.at, p.len);
                places.push(json!({
                    "path": place, "name": name(path), "rule": f.rule,
                    "rulepath": from.to_string_lossy(), "string": p.string,
                    "offset": offset(p.at as u64), "length": p.len, "text": text, "hex": hex,
                }));
            }
        }
        count += 1;
        if rows.len() >= limits.rows {
            rows.truncate(limits.rows);
            stop = Some(format!("Stopped after {} results", limits.rows));
        } else if started.elapsed() > limits.time {
            stop = Some(format!("Stopped after {} seconds", limits.time.as_secs()));
        }
        stop.is_none()
    });
    if let Some(why) = stop {
        r.row_limit(
            files,
            format!("{why}. Choose a smaller folder for the rest."),
        );
    }
    if cut {
        r.row_limit(
            matches,
            format!("The first {} matches are shown.", limits.rows),
        );
    }
    r.note(
        files,
        format!(
            "{} on {} below {}, {}.",
            facts::many(rules.count() as u64, "rule"),
            facts::many(count, "file"),
            top.display(),
            facts::bytes(done)
        ),
    );
    r.note(
        files,
        "Compressed content is scanned as it is stored. Links and online-only files are left out.",
    );
    if withheld > 0 {
        r.note(
            files,
            format!(
                "{} with credentials not scanned.",
                facts::many(withheld, "file")
            ),
        );
    }
    r.note(
        matches,
        format!("At most {PER_STRING} matches of one string in one file. A rule without strings has no row here."),
    );
    r.note(
        used,
        "The report of the scan keeps the full text of every rule file.",
    );
    failed.append(&mut unread);
    failures(&mut r, files, failed);
    let list = kept.used(&mut r, files);
    r.table(files, rows);
    r.table(matches, places);
    r.table(used, list);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lab(PathBuf);
    impl Lab {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("difiro-{name}-{}", std::process::id()));
            std::fs::create_dir_all(folder.join("rules")).unwrap();
            std::fs::create_dir_all(folder.join("work")).unwrap();
            Self(folder)
        }
        fn put(&self, name: &str, data: &[u8]) {
            std::fs::write(self.0.join(name), data).unwrap();
        }
        fn scope(&self) -> String {
            let at = |n| self.0.join(n).to_string_lossy().into_owned();
            task(&at("rules"), &at("work")).unwrap()
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const RULE: &str = r#"rule Lab { meta: description = "Synthetic" strings: $a = "lab-marker" ascii wide condition: $a }"#;

    #[test]
    fn a_scan_lists_files_matches_and_the_rules_used() {
        let lab = Lab::new("scan");
        lab.put("rules/a.yar", RULE.as_bytes());
        lab.put("rules/b.yara", b"rule Broken { condition: unknown }");
        lab.put("rules/readme.txt", b"not rules");
        let mut wide = vec![0u8; 100];
        wide.extend("lab-marker".encode_utf16().flat_map(u16::to_le_bytes));
        lab.put("work/a.bin", &wide);
        lab.put("work/b.txt", b"a lab-marker and a lab-marker");
        lab.put("work/c.txt", b"nothing");
        lab.put("work/Login Data", b"lab-marker");
        let report = scan(&lab.scope()).unwrap();
        let table = |name: &str| report["tables"][name].as_array().unwrap().clone();
        let rows = table("yarafiles");
        assert_eq!(rows.len(), 2, "{report:#}");
        assert_eq!(
            (&rows[0]["name"], &rows[0]["offset"]),
            (&json!("a.bin"), &json!("0x00000064"))
        );
        assert!(rows[0]["text"].as_str().unwrap().ends_with("lab-marker"));
        assert_eq!(
            (&rows[1]["matches"], &rows[1]["description"]),
            (&json!(2), &json!("Synthetic"))
        );
        let places = table("yaramatches");
        assert_eq!(places.len(), 3);
        assert_eq!(
            (&places[2]["offset"], &places[2]["string"]),
            (&json!("0x00000013"), &json!("$a"))
        );
        let used = table("yararules");
        assert_eq!(used.len(), 2);
        assert_eq!(
            (&used[0]["text"], &used[0]["state"]),
            (&json!(RULE), &json!("Used"))
        );
        assert_eq!(used[1]["rules"], 0);
        assert_eq!(report["state"], "partial");
        // The table of the hits says that a rule file was left out.
        assert_eq!(report["unread"][0]["table"], "yarafiles");
        assert!(report["notes"].to_string().contains("1 rule on 3 files"));
        assert!(
            report["notes"]
                .to_string()
                .contains("1 file with credentials not scanned.")
        );
    }

    #[test]
    fn an_error_in_a_shipped_rule_is_a_note() {
        let used = |path: &Path, data: Told| {
            let from = HashMap::new();
            let rules = Rules::new(vec![(path.into(), data)]);
            let mut r = Reading::new("yara");
            let rows = Kept { rules, from }.used(&mut r, "yarafiles");
            r.table("yarafiles", rows);
            r.finish().unwrap()
        };
        type Told = std::result::Result<Vec<u8>, String>;
        let shipped = Path::new(sets::SHIPPED).join("a").join("b.yar");
        let broken = || Ok(b"rule A { condition: true } rule B { condition: _ms }".to_vec());
        let report = used(&shipped, broken());
        assert_eq!(report["state"], "ok");
        let said = report["notes"][0]["text"].as_str().unwrap();
        assert!(said.contains("b.yar has an error, line 1"), "{said}");
        assert!(said.ends_with("The rule before it is used."), "{said}");
        assert_eq!(report["tables"]["yarafiles"][0]["rules"], 1);
        assert_eq!(used(&shipped, Err("gone".into()))["state"], "partial");
        assert_eq!(used(Path::new("b.yar"), broken())["state"], "partial");
    }

    #[test]
    fn limits_are_named() {
        let lab = Lab::new("scan-limits");
        lab.put("rules/a.yar", RULE.as_bytes());
        for n in 0..3 {
            lab.put(&format!("work/{n}.txt"), b"lab-marker lab-marker");
        }
        let said = |limits: &Limits| run(&lab.scope(), limits).unwrap()["unread"].to_string();
        assert_eq!(said(&LIMITS), "[]");
        let rows = said(&Limits { rows: 1, ..LIMITS });
        assert!(
            rows.contains("Stopped after 1 results") && rows.contains("first 1 matches"),
            "{rows}"
        );
        let file = said(&Limits { file: 5, ..LIMITS });
        assert!(file.contains("larger than 5 bytes, not scanned"), "{file}");
        assert!(
            said(&Limits {
                bytes: 25,
                ..LIMITS
            })
            .contains("Stopped after 25 bytes")
        );
        let time = Duration::ZERO;
        assert!(said(&Limits { time, ..LIMITS }).contains("Stopped after 0 seconds"));
    }

    #[test]
    fn a_wrong_request_is_refused() {
        for wrong in [" ", "|", "a.yar|", "a.yar| "] {
            assert!(scan(wrong).is_err(), "{wrong}");
        }
        for shipped in ["C:\\", "|C:\\", "difiro rules|C:\\"] {
            let (rules, folder) = request(shipped).unwrap();
            assert_eq!(sets::asked(rules).as_deref(), Some(""));
            assert_eq!(folder, Path::new("C:\\"));
        }
        assert_eq!(task("", "x").unwrap(), "DiFiro rules|x");
        assert!(task("DiFiro rules/none", "x").is_err() && task("/no/such.yar", "x").is_err());
        assert!(task(&std::env::temp_dir().to_string_lossy(), "").is_err());
        let lab = Lab::new("scan-none");
        assert!(
            scan(&lab.scope())
                .unwrap_err()
                .to_string()
                .contains("no file with the extension")
        );
        lab.put("rules/a.yar", b"rule {");
        assert!(
            scan(&lab.scope())
                .unwrap_err()
                .to_string()
                .contains("a.yar: line 1")
        );
        assert_eq!(scan("").unwrap()["state"], "ok");
    }
}
