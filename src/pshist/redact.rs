//! PS-05. Redaction of PowerShell command text in what DiFiro shows: the
//! JSON reply, the text view and so every log made from them.
//!
//! An editable, versioned rule set (`rules/pshist/difiro-ps-redakcja.json`,
//! schema `difiro.ps-redact-set/1`) lists words; matching ignores letter
//! case, like the sensitive-history pattern of PSReadLine. The unit is a
//! history command (its lines joined by PSReadLine's rule) or a logical
//! line of a 4104 script block (lines joined where a line ends with a
//! backtick). A unit holding a word is replaced by a marker naming the
//! rule; its SHA-256 is withheld as well, since a digest of a short secret
//! in a known command can be guessed. The evidence copy is never changed:
//! the file SHA-256 and the line and byte ranges point to the place.
//!
//! Matching runs on the full text after the core has read it, so PS-04
//! compares the real texts; only the presentation is redacted.

use super::history::HistoryReport;
use super::link::{self, LinkReport};
use crate::ese::tables::SourceRef;
use crate::evtx::scriptblock::{self, ScriptBlocksReport};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

pub const SET_SCHEMA: &str = "difiro.ps-redact-set/1";
const BUILTIN: &str = include_str!("../../rules/pshist/difiro-ps-redakcja.json");
/// Largest rule set file read.
pub const SET_BYTES_MAX: u64 = 64 * 1024;
const RULES_MAX: usize = 64;
const WORDS_MAX: usize = 64;
const WORD_CHARS: std::ops::RangeInclusive<usize> = 3..=64;
/// Put in place of a withheld digest.
pub const WITHHELD: &str = "[redacted]";

pub const LIMITATIONS: &[&str] = &[
    "Redaction works on words from the rule set; a secret without such a word in the same command or logical line (for example, a value assigned earlier to a variable with another name) remains visible.",
    "A word split in PowerShell notation (a backtick inside, string concatenation, Base64 encoding) is not recognized.",
    "Parts of a 4104 block are withheld entirely when the assembled block text or the joined available parts contain a word from the rule set.",
    "Redaction applies to presentation; the source file and its copies contain the full text.",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    id: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    description: String,
    words: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFile {
    schema: String,
    name: String,
    version: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    sources: Vec<SourceRef>,
    rules: Vec<RuleFile>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub source: String,
    pub description: String,
    /// Lower case.
    pub words: Vec<String>,
}

/// The rule set used, recorded with every result.
#[derive(Serialize, Debug, Clone)]
pub struct RedactSet {
    pub name: String,
    pub version: String,
    pub description: String,
    /// "builtin" or "file".
    pub origin: &'static str,
    pub path: String,
    pub sha256: String,
    pub sources: Vec<SourceRef>,
    pub rules: Vec<Rule>,
}

fn invalid(text: String) -> Error {
    Error::Invalid(format!("PS [redaction_invalid]: {text}"))
}

/// Reads and checks a rule set.
pub fn load_set(bytes: &[u8], origin: &'static str, path: &str) -> Result<RedactSet> {
    let f: SetFile = serde_json::from_slice(bytes)
        .map_err(|e| invalid(format!("this is not a valid JSON rule set: {e}")))?;
    if f.schema != SET_SCHEMA {
        return Err(invalid(format!(
            "schema {} instead of {SET_SCHEMA}",
            f.schema
        )));
    }
    if f.name.trim().is_empty() || f.version.trim().is_empty() {
        return Err(invalid("rule set name or version missing".into()));
    }
    if f.rules.is_empty() || f.rules.len() > RULES_MAX {
        return Err(invalid(format!(
            "the rule set has {} rules, allowed 1..{RULES_MAX}",
            f.rules.len()
        )));
    }
    let source_ids: HashSet<&str> = f.sources.iter().map(|s| s.id.as_str()).collect();
    if source_ids.len() != f.sources.len() || source_ids.iter().any(|s| s.trim().is_empty()) {
        return Err(invalid("empty or repeated source identifier".into()));
    }
    let mut ids = HashSet::new();
    let mut words_seen = HashSet::new();
    let mut rules = Vec::with_capacity(f.rules.len());
    for r in f.rules {
        if r.id.trim().is_empty() || !ids.insert(r.id.clone()) {
            return Err(invalid(format!("empty or repeated rule “{}”", r.id)));
        }
        if !r.source.is_empty() && !source_ids.contains(r.source.as_str()) {
            return Err(invalid(format!(
                "rule {}: unknown source “{}”",
                r.id, r.source
            )));
        }
        if r.words.is_empty() || r.words.len() > WORDS_MAX {
            return Err(invalid(format!(
                "rule {} has {} words, allowed 1..{WORDS_MAX}",
                r.id,
                r.words.len()
            )));
        }
        let mut words = Vec::with_capacity(r.words.len());
        for w in r.words {
            let lw = w.to_lowercase();
            if !WORD_CHARS.contains(&lw.chars().count())
                || lw.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(invalid(format!(
                    "rule {}: word “{w}” must have 3–64 characters with no whitespace",
                    r.id
                )));
            }
            if !words_seen.insert(lw.clone()) {
                return Err(invalid(format!(
                    "rule {}: word “{w}” repeated in the rule set",
                    r.id
                )));
            }
            words.push(lw);
        }
        rules.push(Rule {
            id: r.id,
            source: r.source,
            description: r.description,
            words,
        });
    }
    Ok(RedactSet {
        name: f.name,
        version: f.version,
        description: f.description,
        origin,
        path: path.to_string(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
        sources: f.sources,
        rules,
    })
}

/// The built-in set, or the set in `path`.
pub fn load(path: Option<&Path>) -> Result<RedactSet> {
    let Some(p) = path else {
        return load_set(
            BUILTIN.as_bytes(),
            "builtin",
            "rules/pshist/difiro-ps-redakcja.json",
        );
    };
    let meta = std::fs::metadata(p)?;
    if !meta.is_file() {
        return Err(invalid(format!("{} is not a file", p.display())));
    }
    if meta.len() > SET_BYTES_MAX {
        return Err(invalid(format!(
            "the rule set file has {} B, allowed up to {SET_BYTES_MAX} B",
            meta.len()
        )));
    }
    load_set(&std::fs::read(p)?, "file", &p.to_string_lossy())
}

impl RedactSet {
    /// The id of the first rule with a word in `text`.
    pub fn hit(&self, text: &str) -> Option<&str> {
        let lc = text.to_lowercase();
        self.rules
            .iter()
            .find(|r| r.words.iter().any(|w| lc.contains(w.as_str())))
            .map(|r| r.id.as_str())
    }
}

pub fn marker(rule: &str) -> String {
    format!("[redacted: {rule}]")
}

#[derive(Serialize, Debug)]
pub struct Summary {
    pub set: RedactSet,
    /// "command" (history) or "logical_line" (script blocks).
    pub unit: &'static str,
    /// Units withheld.
    pub withheld: usize,
    /// Script block parts whose text was withheld.
    pub withheld_parts: usize,
    /// Units withheld per rule id.
    pub by_rule: BTreeMap<String, usize>,
    pub limitations: &'static [&'static str],
}

impl Summary {
    fn new(set: &RedactSet, unit: &'static str) -> Summary {
        Summary {
            set: set.clone(),
            unit,
            withheld: 0,
            withheld_parts: 0,
            by_rule: BTreeMap::new(),
            limitations: LIMITATIONS,
        }
    }
    fn count(&mut self, rule: &str) {
        self.withheld += 1;
        *self.by_rule.entry(rule.to_string()).or_default() += 1;
    }
}

/// A report as shown, with the redaction applied to it.
#[derive(Serialize, Debug)]
pub struct Presented<T> {
    #[serde(flatten)]
    pub report: T,
    pub redaction: Summary,
}

/// Withholds history commands with a word of the set, and their lines.
pub fn history(h: &mut HistoryReport, set: &RedactSet) -> Summary {
    let mut s = Summary::new(set, "command");
    let mut hidden: Vec<(usize, usize, String)> = Vec::new();
    for c in &mut h.commands {
        if let Some(rule) = set.hit(&c.text) {
            let m = marker(rule);
            s.count(rule);
            c.text = m.clone();
            c.sha256 = WITHHELD.into();
            hidden.push((c.first_line, c.last_line, m));
        }
    }
    for l in &mut h.lines {
        if let Some((_, _, m)) = hidden
            .iter()
            .find(|(a, z, _)| (*a..=*z).contains(&l.number))
        {
            l.text = m.clone();
            l.raw_hex = None;
        }
    }
    s
}

/// `text` with every logical line holding a word of the set replaced by a
/// marker, and the rules hit. A line ending with a backtick (before an
/// optional CR) continues on the next line.
pub fn logical_lines(text: &str, set: &RedactSet) -> (String, Vec<String>) {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut hits = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let mut j = i;
        while j + 1 < lines.len() && lines[j].trim_end_matches('\r').ends_with('`') {
            j += 1;
        }
        let unit = lines[i..=j].join("\n");
        match set.hit(&unit) {
            Some(rule) => {
                out.push(if j > i {
                    format!("[redacted: {rule}, lines {}]", j - i + 1)
                } else {
                    marker(rule)
                });
                hits.push(rule.to_string());
            }
            None => out.extend(lines[i..=j].iter().map(|l| l.to_string())),
        }
        i = j + 1;
    }
    (out.join("\n"), hits)
}

fn block(b: &mut scriptblock::Block, set: &RedactSet, s: &mut Summary) {
    let mut any = false;
    if let Some(t) = &b.text {
        let (red, hits) = logical_lines(t, set);
        if !hits.is_empty() {
            for h in &hits {
                s.count(h);
            }
            b.text = Some(red);
            b.text_sha256 = Some(WITHHELD.into());
            any = true;
        }
    }
    if !any {
        let mut parts: Vec<&scriptblock::Part> = b.parts.iter().collect();
        parts.sort_by_key(|p| p.number);
        let joined: String = parts.iter().filter_map(|p| p.text.as_deref()).collect();
        if let Some(rule) = set.hit(&joined) {
            s.count(rule);
            any = true;
        }
    }
    if any {
        for p in &mut b.parts {
            if p.text.is_some() {
                p.text = Some(WITHHELD.into());
                s.withheld_parts += 1;
            }
            p.sha256 = WITHHELD.into();
        }
    }
}

/// Withholds logical lines of script blocks with a word of the set.
pub fn blocks(r: &mut ScriptBlocksReport, set: &RedactSet) -> Summary {
    let mut s = Summary::new(set, "logical_line");
    for b in &mut r.blocks {
        block(b, set, &mut s);
    }
    s
}

/// PS-04 with the presentation redacted: the comparison runs on the full
/// texts, then digests of commands and groups whose text holds a word of
/// the set are withheld.
pub fn link(history_path: &Path, evtx: &[&Path], set: &RedactSet) -> Result<Presented<LinkReport>> {
    let h = super::history::history(history_path, false)?;
    let mut channels = Vec::new();
    for p in evtx {
        channels.push(scriptblock::scriptblocks(p, false)?);
    }
    let mut r = link::link_reports(&h, &channels);
    if channels.iter().any(|c| c.state == "rejected") {
        r.state = "anomalies";
    }
    let mut s = Summary::new(set, "command");
    let mut hidden = BTreeSet::new();
    for c in &h.commands {
        if let Some(rule) = set.hit(&c.text) {
            s.count(rule);
            hidden.insert(c.index);
        }
    }
    for c in &mut r.commands {
        if hidden.contains(&c.index) {
            c.sha256 = WITHHELD.into();
        }
    }
    for g in &mut r.groups {
        if g.history_commands.iter().any(|i| hidden.contains(i)) {
            g.text_sha256 = WITHHELD.into();
            for b in &mut g.blocks {
                b.text_sha256 = Some(WITHHELD.into());
            }
        }
    }
    Ok(Presented {
        report: r,
        redaction: s,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample;
    use crate::evtx::scriptblock::build::{P, ps_records};

    const CANARY: &str = "DFR-KANAREK-7Q4M2X9P";

    fn builtin() -> RedactSet {
        load(None).unwrap()
    }

    #[test]
    fn builtin_set_loads_with_psreadline_words() {
        let s = builtin();
        assert_eq!(s.origin, "builtin");
        assert_eq!(s.sha256.len(), 64);
        let words: Vec<&str> = s.rules[0].words.iter().map(String::as_str).collect();
        assert_eq!(
            words,
            ["password", "asplaintext", "token", "apikey", "secret"]
        );
        assert_eq!(s.hit("Get-Date"), None);
        assert_eq!(s.hit("x -PassWord y"), Some("psreadline-wrazliwe"));
        assert_eq!(s.hit("$API_KEY = 1"), Some("difiro-dodatkowe"));
    }

    #[test]
    fn bad_sets_are_rejected() {
        let base = |rules: &str| {
            format!(r#"{{"schema":"{SET_SCHEMA}","name":"t","version":"1","rules":{rules}}}"#)
        };
        for bad in [
            base("[]"),
            base(r#"[{"id":"a","words":[]}]"#),
            base(r#"[{"id":"a","words":["ab"]}]"#),
            base(r#"[{"id":"a","words":["a b c"]}]"#),
            base(r#"[{"id":"a","words":["Token","token"]}]"#),
            base(r#"[{"id":"a","words":["abc"]},{"id":"a","words":["xyz"]}]"#),
            base(r#"[{"id":"a","source":"nie-ma","words":["abc"]}]"#),
            base(r#"[{"id":"a","words":["abc"],"regex":".*"}]"#),
            r#"{"schema":"inny/1","name":"t","version":"1","rules":[{"id":"a","words":["abc"]}]}"#
                .to_string(),
            r#"{"schema":"difiro.ps-redact-set/1","name":" ","version":"1","rules":[{"id":"a","words":["abc"]}]}"#
                .to_string(),
        ] {
            let e = load_set(bad.as_bytes(), "file", "x").unwrap_err();
            assert!(e.to_string().contains("redaction_invalid"), "{bad}: {e}");
        }
        let ok = load_set(
            base(r#"[{"id":"a","words":["ABC"]}]"#).as_bytes(),
            "file",
            "x",
        )
        .unwrap();
        assert_eq!(ok.rules[0].words, ["abc"]);
    }

    #[test]
    fn history_commands_and_lines_are_withheld() {
        let d = sample::dir("ps-redact-hist");
        let text = format!(
            "Get-Date\r\n$token = '{CANARY}'\r\nNew-LocalUser -Name x `\r\n  -Password (ConvertTo-SecureString '{CANARY}' -AsPlainText -Force)\r\nGet-Item a\r\n"
        );
        let p = sample::write(&d, "ConsoleHost_history.txt", text.as_bytes());
        let mut h = crate::pshist::history::history(&p, true).unwrap();
        let s = history(&mut h, &builtin());
        assert_eq!(s.withheld, 2);
        assert_eq!(s.by_rule["psreadline-wrazliwe"], 2);
        let json = serde_json::to_string(&Presented {
            report: h,
            redaction: s,
        })
        .unwrap();
        assert!(!json.contains(CANARY), "{json}");
        assert!(json.contains("Get-Date") && json.contains("Get-Item a"));
        assert!(json.contains("[redacted: psreadline-wrazliwe]"));
        assert!(json.contains("\"sha256\":\"[redacted]\""));
        assert!(json.contains("\"redaction\":{"));
    }

    #[test]
    fn logical_lines_follow_backtick_continuation() {
        let set = builtin();
        let (t, hits) = logical_lines(
            &format!("Get-Date\r\nConnect-X -Token `\r\n  '{CANARY}'\r\nGet-Item a"),
            &set,
        );
        assert_eq!(hits, ["psreadline-wrazliwe"]);
        assert!(!t.contains(CANARY), "{t}");
        assert_eq!(
            t,
            "Get-Date\r\n[redacted: psreadline-wrazliwe, lines 2]\nGet-Item a"
        );
        let (t, hits) = logical_lines("a\nb", &set);
        assert!(hits.is_empty());
        assert_eq!(t, "a\nb");
    }

    fn p<'a>(record: u64, id: &'a str, number: i32, total: i32, text: &'a str) -> P<'a> {
        P {
            record,
            computer: "LAB-01",
            id,
            number,
            total,
            text,
            path: "",
        }
    }

    #[test]
    fn script_blocks_and_parts_are_withheld() {
        let d = sample::dir("ps-redact-blocks");
        let a = "6f1c4bb2-1f0e-4f43-9b2a-3c0d8a5e7b11";
        let b = "0a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        let c = "11111111-2222-4333-8444-555555555555";
        let secret = format!("$x = 1\n$apikey = '{CANARY}'\n$y = 2");
        let parts = [
            p(1, a, 1, 2, &secret[..12]),
            p(2, a, 2, 2, &secret[12..]),
            p(3, b, 1, 1, "Get-Date"),
            // Incomplete: part 2 of 3 missing; the word is split across parts.
            p(4, c, 1, 3, "$pass"),
            p(5, c, 3, 3, "word"),
        ];
        let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
        f.extend(sample::chunk_of(&ps_records(&parts)));
        let path = sample::write(&d, "ps.evtx", &f);
        let mut r = scriptblock::scriptblocks(&path, true).unwrap();
        let s = blocks(&mut r, &builtin());
        // Block c: available parts are joined across the gap, so "$pass" and
        // "word" give "password"; more is withheld rather than less.
        assert_eq!(s.withheld, 2);
        let ba = r.blocks.iter().find(|x| x.script_block_id == a).unwrap();
        assert_eq!(
            ba.text.as_deref(),
            Some("$x = 1\n[redacted: psreadline-wrazliwe]\n$y = 2")
        );
        assert_eq!(ba.text_sha256.as_deref(), Some(WITHHELD));
        assert!(
            ba.parts
                .iter()
                .all(|x| x.sha256 == WITHHELD && x.text.is_none())
        );
        let bc = r.blocks.iter().find(|x| x.script_block_id == c).unwrap();
        assert!(bc.parts.iter().all(|x| x.text.as_deref() == Some(WITHHELD)));
        let bb = r.blocks.iter().find(|x| x.script_block_id == b).unwrap();
        assert_eq!(bb.text.as_deref(), Some("Get-Date"));
        assert_ne!(bb.text_sha256.as_deref(), Some(WITHHELD));
        let json = serde_json::to_string(&Presented {
            report: r,
            redaction: s,
        })
        .unwrap();
        assert!(!json.contains(CANARY), "{json}");
    }

    #[test]
    fn incomplete_block_parts_are_checked_joined() {
        let d = sample::dir("ps-redact-parts");
        let c = "11111111-2222-4333-8444-555555555555";
        let second = format!("et = '{CANARY}'");
        let parts = [p(1, c, 1, 3, "$secr"), p(2, c, 2, 3, &second)];
        let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
        f.extend(sample::chunk_of(&ps_records(&parts)));
        let path = sample::write(&d, "ps.evtx", &f);
        let mut r = scriptblock::scriptblocks(&path, true).unwrap();
        assert_eq!(r.blocks[0].state, "incomplete");
        let s = blocks(&mut r, &builtin());
        assert_eq!((s.withheld, s.withheld_parts), (1, 2));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(CANARY), "{json}");
    }

    #[test]
    fn link_digests_are_withheld_but_pairs_remain() {
        let d = sample::dir("ps-redact-link");
        let a = "6f1c4bb2-1f0e-4f43-9b2a-3c0d8a5e7b11";
        let b = "0a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        let cmd = format!("$token = '{CANARY}'");
        let hist = sample::write(
            &d,
            "ConsoleHost_history.txt",
            format!("{cmd}\r\nGet-Date\r\n").as_bytes(),
        );
        let parts = [p(1, a, 1, 1, &cmd), p(2, b, 1, 1, "Get-Date")];
        let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
        f.extend(sample::chunk_of(&ps_records(&parts)));
        let ev = sample::write(&d, "ps.evtx", &f);
        let r = link(&hist, &[ev.as_path()], &builtin()).unwrap();
        assert_eq!(r.report.single, 2, "the comparison uses the full texts");
        assert_eq!(r.redaction.withheld, 1);
        assert_eq!(r.report.groups[0].text_sha256, WITHHELD);
        assert_ne!(r.report.groups[1].text_sha256, WITHHELD);
        assert_eq!(r.report.commands[0].sha256, WITHHELD);
        let plain = format!("{:x}", Sha256::digest(cmd.as_bytes()));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(CANARY) && !json.contains(&plain), "{json}");
    }

    #[test]
    fn set_file_errors() {
        let d = sample::dir("ps-redact-file");
        assert!(matches!(
            load(Some(&d.0.join("brak.json"))),
            Err(Error::Io(_))
        ));
        assert!(load(Some(&d.0)).is_err());
        let big = sample::write(&d, "big.json", &vec![b' '; SET_BYTES_MAX as usize + 1]);
        assert!(load(Some(&big)).is_err());
        let own = sample::write(
            &d,
            "own.json",
            format!(
                r#"{{"schema":"{SET_SCHEMA}","name":"własny","version":"2","rules":[{{"id":"k","words":["{}"]}}]}}"#,
                CANARY.to_lowercase()
            )
            .as_bytes(),
        );
        let s = load(Some(&own)).unwrap();
        assert_eq!((s.origin, s.name.as_str()), ("file", "własny"));
        assert_eq!(s.hit(&format!("echo {CANARY}")), Some("k"));
    }
}
