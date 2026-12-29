//! YARA rules and indicator sets, matched against the bytes of files.
use crate::indicators::{self, Kind};
use crate::signatures;
use boreal::compiler::CompilerParams;
use boreal::memory::FragmentedMemory;
use boreal::scanner::{ScanError, ScanResult};
use boreal::{Compiler, Metadata, MetadataValue, Scanner};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// All rule files together. They are kept with the result of a scan.
pub const LONGEST: usize = 32 << 20;
const LONGEST_FILE: Duration = Duration::from_secs(30);
/// Matches of one string in one file.
pub const PER_STRING: u32 = 100;
/// Values that public rule sets expect from the scanner, besides the content.
const GIVEN: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];

pub struct RuleFile {
    pub path: PathBuf,
    /// Rules that are in use.
    pub count: usize,
    /// Signatures of file types, in a file that has no rules.
    pub signatures: usize,
    pub sha256: String,
    pub text: String,
    /// Why the file is used in part or not at all.
    pub problem: Option<String>,
}

pub struct Rules {
    scanner: Scanner,
    pub files: Vec<RuleFile>,
}

#[derive(Debug, PartialEq)]
pub struct Place {
    pub string: String,
    pub at: usize,
    pub len: usize,
}

#[derive(Debug, PartialEq)]
pub struct Found {
    pub rule: String,
    /// The number of the rule file.
    pub file: usize,
    pub tags: String,
    pub description: String,
    pub author: String,
    pub reference: String,
    pub places: Vec<Place>,
}

/// Whether a file holds rules, by its name.
pub fn named(path: &Path) -> bool {
    let end = path.extension().unwrap_or_default().to_string_lossy();
    ["yar", "yara", "json"].contains(&end.to_lowercase().as_str())
}

impl Rules {
    /// Each file has names of its own. A file with an error does not stop the
    /// others.
    pub fn new(sources: Vec<(PathBuf, Result<Vec<u8>, String>)>) -> Self {
        let mut compiler = Compiler::new();
        compiler.set_params(CompilerParams::default().disable_includes(true));
        for name in GIVEN {
            compiler.define_symbol(name, "");
        }
        let (mut files, mut total) = (Vec::new(), 0);
        for (path, data) in sources {
            let mut file = RuleFile {
                path,
                count: 0,
                signatures: 0,
                sha256: String::new(),
                text: String::new(),
                problem: None,
            };
            let added = data.and_then(|data| {
                total += data.len();
                if total > LONGEST {
                    return Err(format!(
                        "not used, the rules are larger than {} MB together",
                        LONGEST >> 20
                    ));
                }
                file.sha256 = format!("{:x}", Sha256::digest(&data));
                let name = file.path.to_string_lossy().to_lowercase();
                if name.ends_with(".json") && signatures::is(&data) {
                    let (count, problem) = signatures::state(&data);
                    file.signatures = count;
                    file.text = String::from_utf8(data).map_err(|_| "not UTF-8 text")?;
                    return problem.map_or(Ok(()), Err);
                }
                let rules = if name.ends_with(".json") {
                    let set = indicators::check(&data).map_err(|e| e.to_string())?;
                    Some(translate(&set))
                } else {
                    None
                };
                file.text = String::from_utf8(data).map_err(|_| "not UTF-8 text")?;
                let text = rules.as_deref().unwrap_or(&file.text);
                let text = text.strip_prefix('\u{feff}').unwrap_or(text);
                let space = files.len().to_string();
                match compiler.add_rules_str_in_namespace(text, space) {
                    Ok(_) => Ok(()),
                    Err(e) => Err(e.to_string().replace("mem:", "line ")),
                }
            });
            file.problem = added.err();
            files.push(file);
        }
        let mut scanner = compiler.finalize();
        let params = scanner.scan_params().clone();
        scanner.set_scan_params(
            params
                .compute_full_matches(true)
                .string_max_nb_matches(PER_STRING)
                .timeout_duration(Some(LONGEST_FILE)),
        );
        let mut counts: HashMap<usize, usize> = HashMap::new();
        for rule in scanner.rules() {
            if let Ok(file) = rule.namespace.parse() {
                *counts.entry(file).or_default() += 1;
            }
        }
        for (n, file) in files.iter_mut().enumerate() {
            file.count = counts.get(&n).copied().unwrap_or(0);
            if let Some(why) = file.problem.as_mut().filter(|_| file.count > 0) {
                let before = match file.count {
                    1 => "rule before it is".into(),
                    n => format!("{n} rules before it are"),
                };
                *why = format!("{why}. The {before} used");
            }
        }
        Self { scanner, files }
    }

    pub fn count(&self) -> usize {
        self.files.iter().map(|f| f.count).sum()
    }

    /// Signatures of file types, which are not used to scan contents.
    pub fn signatures(&self) -> usize {
        self.files.iter().map(|f| f.signatures).sum()
    }

    /// Rules that match one file, and why the answer may be incomplete.
    pub fn scan(&mut self, path: &Path, kind: &str, data: &[u8]) -> (Vec<Found>, Option<String>) {
        self.describe(path, kind);
        self.found(self.scanner.scan_mem(data))
    }

    /// Rules that match the memory of the program at `path`. The place of a
    /// match is its address.
    pub fn scan_memory(
        &mut self,
        path: &Path,
        time: Duration,
        memory: impl FragmentedMemory,
    ) -> (Vec<Found>, Option<String>) {
        self.describe(path, "");
        let params = self.scanner.scan_params().clone();
        self.scanner
            .set_scan_params(params.process_memory(true).timeout_duration(Some(time)));
        self.found(self.scanner.scan_fragmented(memory))
    }

    fn describe(&mut self, path: &Path, kind: &str) {
        let text =
            |s: Option<&std::ffi::OsStr>| s.unwrap_or_default().to_string_lossy().into_owned();
        let end = match text(path.extension()) {
            end if end.is_empty() => String::new(),
            end => format!(".{}", end.to_lowercase()),
        };
        let folder = path.parent().unwrap_or(Path::new("")).to_string_lossy();
        let values = [&text(path.file_name()), &*folder, &end, kind, ""];
        for (name, value) in GIVEN.into_iter().zip(values) {
            // Fails only for a name that no rule can use.
            let _ = self.scanner.define_symbol(name, value);
        }
    }

    fn found(
        &self,
        result: Result<ScanResult, (ScanError, ScanResult)>,
    ) -> (Vec<Found>, Option<String>) {
        let (result, problem) = match result {
            Ok(result) => (result, None),
            Err((why, result)) => (result, Some(format!("not all rules were tried: {why}"))),
        };
        let found = result.rules.iter().map(|rule| {
            let meta = |name: &str| self.meta(rule.metadatas, name);
            let tags: Vec<_> = rule
                .tags
                .iter()
                .map(|t| self.scanner.get_string_symbol(*t))
                .collect();
            let mut places: Vec<_> = rule
                .matches
                .iter()
                .flat_map(|s| {
                    s.matches.iter().map(|m| Place {
                        string: format!("${}", s.name),
                        at: m.base + m.offset,
                        len: m.length,
                    })
                })
                .collect();
            places.sort_by_key(|p| p.at);
            let id = meta("indicator");
            Found {
                rule: if id.is_empty() { rule.name.into() } else { id },
                file: rule.namespace.parse().unwrap_or(0),
                tags: tags.join(", "),
                description: meta("description"),
                author: meta("author"),
                reference: meta("reference"),
                places,
            }
        });
        (found.collect(), problem)
    }

    fn meta(&self, all: &[Metadata], name: &str) -> String {
        let one = all.iter().find(|m| {
            self.scanner
                .get_string_symbol(m.name)
                .eq_ignore_ascii_case(name)
        });
        one.map_or(String::new(), |m| match m.value {
            MetadataValue::Bytes(b) => {
                String::from_utf8_lossy(self.scanner.get_bytes_symbol(b)).into_owned()
            }
            MetadataValue::Integer(n) => n.to_string(),
            MetadataValue::Boolean(b) => b.to_string(),
        })
    }
}

fn quoted(s: &str) -> String {
    s.bytes().fold(String::new(), |out, b| match b {
        b' ' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => out + &char::from(b).to_string(),
        _ => out + &format!("\\x{b:02x}"),
    })
}

/// One rule for every indicator.
fn translate(set: &indicators::Checked) -> String {
    let mut out = String::from("import \"hash\"\n");
    for (n, rule) in set.rules().enumerate() {
        let value = quoted(&rule.value);
        let (strings, condition) = match rule.kind {
            Kind::Name => (String::new(), format!("filename iequals \"{value}\"")),
            Kind::Sha256 => (
                String::new(),
                format!(
                    "hash.sha256(0, filesize) == \"{}\"",
                    rule.value.to_lowercase()
                ),
            ),
            Kind::Text => {
                let wide: String = rule
                    .value
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .map(|b| format!("{b:02x} "))
                    .collect();
                let one = if rule.value.is_ascii() {
                    format!("$text = \"{value}\" ascii wide nocase")
                } else {
                    format!("$text = \"{value}\" nocase $wide = {{ {wide}}}")
                };
                (format!("strings: {one} "), "any of them".into())
            }
        };
        out += &format!(
            "rule indicator_{n} {{ meta: indicator = \"{}\" description = \"{} {}, weight {}\" {strings}condition: {condition} }}\n",
            quoted(&rule.id),
            quoted(set.id()),
            quoted(set.version()),
            rule.weight,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(texts: &[(&str, &str)]) -> Rules {
        let one = |(name, text): &(&str, &str)| (PathBuf::from(name), Ok(text.as_bytes().to_vec()));
        Rules::new(texts.iter().map(one).collect())
    }

    #[test]
    fn rules_give_their_strings_places_and_descriptions() {
        let mut r = rules(&[(
            "a.yar",
            r#"import "pe"
            rule Lab_Marker : test lab {
                meta: description = "Synthetic marker" author = "Lab" score = 60
                strings: $a = "lab-marker" ascii wide nocase $b = { 4D 5A ?? 01 }
                condition: any of them and not pe.is_pe
            }
            rule Other { condition: filesize > 1MB }"#,
        )]);
        assert_eq!((r.count(), r.files[0].problem.as_deref()), (2, None));
        let mut data = b"xMZ\x99\x01 LAB-marker ".to_vec();
        data.extend("lab-marker".encode_utf16().flat_map(u16::to_le_bytes));
        let (found, problem) = r.scan(Path::new("x.bin"), "", &data);
        assert_eq!((found.len(), problem), (1, None));
        let f = &found[0];
        assert_eq!(f.rule, "Lab_Marker");
        assert_eq!(f.tags, "test, lab");
        assert_eq!((&*f.description, &*f.author), ("Synthetic marker", "Lab"));
        let places: Vec<_> = f.places.iter().map(|p| (&*p.string, p.at, p.len)).collect();
        assert_eq!(places, [("$b", 1, 4), ("$a", 6, 10), ("$a", 17, 20)]);
    }

    #[test]
    fn a_wrong_file_is_named_and_the_others_are_used() {
        let mut r = Rules::new(vec![
            (
                "bad.yar".into(),
                Ok(b"rule A { condition: true }\nrule B { condition: nothing }".to_vec()),
            ),
            ("include.yar".into(), Ok(b"include \"a.yar\"".to_vec())),
            ("binary.yar".into(), Ok(vec![0xff, 0xfe])),
            ("gone.yar".into(), Err("not found".into())),
            (
                "good.yar".into(),
                Ok("\u{feff}rule A { condition: true }".into()),
            ),
        ]);
        let problem = |n: usize| r.files[n].problem.clone().unwrap_or_default();
        assert!(problem(0).starts_with("line 2:"), "{}", problem(0));
        assert!(problem(0).ends_with("The rule before it is used"));
        assert!(
            problem(1).contains("includes are not allowed"),
            "{}",
            problem(1)
        );
        assert_eq!(
            (problem(2), problem(3)),
            ("not UTF-8 text".into(), "not found".into())
        );
        assert_eq!(problem(4), "");
        let found = r.scan(Path::new("x"), "", b"").0;
        let files: Vec<_> = found.iter().map(|f| f.file).collect();
        assert_eq!(files, [0, 4]);
    }

    #[test]
    fn rules_know_the_name_and_the_folder() {
        let text = r#"rule Name {
            condition: filename == "Run.EXE" and extension == ".exe" and filetype == "EXE"
                and filepath icontains "work" and owner == ""
        }"#;
        let mut r = rules(&[("a.yar", text)]);
        assert_eq!(r.scan(Path::new("/Work/Run.EXE"), "EXE", b"MZ").0.len(), 1);
        assert_eq!(r.scan(Path::new("/Work/run.exe"), "EXE", b"MZ").0.len(), 0);
    }

    #[test]
    fn indicators_become_rules() {
        let hash = format!("{:x}", Sha256::digest(b"exact"));
        let set = format!(
            r#"{{"schema":"difiro.indicators/1","id":"lab-set","version":"1.0.0","license_source":"Synthetic","threshold":50,"rules":[
            {{"id":"LAB-NAME","kind":"name","value":"tool (1).exe","weight":60}},
            {{"id":"LAB-HASH","kind":"sha256","value":"{hash}","weight":60}},
            {{"id":"LAB-TEXT","kind":"text","value":"żółw \\x","weight":60}}]}}"#
        );
        let mut r = rules(&[("set.json", &set)]);
        assert_eq!((r.count(), r.files[0].problem.as_deref()), (3, None));
        let mut hits = |name: &str, data: &[u8]| -> Vec<String> {
            let found = r.scan(Path::new(name), "", data).0;
            found.into_iter().map(|f| f.rule).collect()
        };
        assert_eq!(hits("/a/TOOL (1).exe", b""), ["LAB-NAME"]);
        assert_eq!(hits("a", b"exact"), ["LAB-HASH"]);
        assert_eq!(hits("a", "x żółw \\X".as_bytes()), ["LAB-TEXT"]);
        let wide: Vec<u8> = "żółw \\x"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(hits("a", &wide), ["LAB-TEXT"]);
        assert!(hits("tool (1)", b"other").is_empty());
    }
}
