//! EV-08, EV-09: versioned detection rules applied to an event log copy.
//!
//! A rule set is one editable JSON file (`difiro.ev-rules/1`) with a name
//! and a version; every rule keeps the SHA-256 of its exact content
//! (canonical JSON: keys sorted, no spaces) and the file keeps the SHA-256
//! of its bytes, so a result always names the rules that produced it.
//!
//! The detection part follows the Sigma rules specification
//! (SigmaHQ/sigma-specification, specification/sigma-rules-specification.md,
//! commit ba9251aa834b11a70dbf80836b453dba99c5159e, public domain), used as
//! a description only: a map of fields is AND, a list of values is OR, a
//! list of maps is OR; values are case-insensitive strings with `*` and `?`
//! wildcards and `\` as escape; `null` means the field is absent or empty;
//! condition operators by binding: or, and, not, `1 of`/`all of`, brackets;
//! `them` leaves out identifiers starting with `_`.
//!
//! What this reader cannot evaluate is never guessed: a rule with an
//! unsupported modifier, keyword list, aggregation, time frame or log
//! category is "skipped" with its reason, a malformed rule is "invalid",
//! and both stay in the result beside the loaded ones. A hit marks an event
//! that meets a rule's conditions; it is a lead for an analyst, not a
//! finding of an attack.
use super::binxml::{self, Element};
use super::report::decode_record;
use super::scriptblock::event_data;
use super::system::SystemFields;
use super::{Finding, Keep, hex, scan_with};
use crate::{Error, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

pub const RULES_SCHEMA: &str = "difiro.ev-rules/1";
pub const LOAD_SCHEMA: &str = "difiro.ev-rules-load/1";
pub const MATCH_SCHEMA: &str = "difiro.ev-match/1";
/// A rule file larger than this is refused rather than half read.
pub const MAX_RULES_FILE: u64 = 16 * 1024 * 1024;
pub const HITS_SHOWN: usize = 1000;
/// Bracket depth of a condition; deeper ones are invalid.
const MAX_DEPTH: usize = 32;

/// Sigma value modifiers this reader evaluates.
const MODIFIERS: [&str; 4] = ["contains", "startswith", "endswith", "all"];

/// Sigma `service` of product windows and the channel it names.
const SERVICES: [(&str, &str); 6] = [
    ("security", "Security"),
    ("system", "System"),
    ("application", "Application"),
    ("powershell", "Microsoft-Windows-PowerShell/Operational"),
    ("powershell-classic", "Windows PowerShell"),
    ("sysmon", "Microsoft-Windows-Sysmon/Operational"),
];

pub fn note_text(code: &str) -> &'static str {
    match code {
        "rule_id_missing" => "rule without an identifier",
        "rule_id_duplicate" => "identifier already used by an earlier rule",
        "rule_not_object" => "rule is not a JSON object",
        "rule_detection_missing" => "detection or condition section is missing",
        "rule_selection_invalid" => "selection has a form that is not allowed",
        "rule_value_invalid" => "field value is not text, a number, true/false, or null",
        "rule_null_in_list" => "null cannot appear in a list of values",
        "rule_condition_invalid" => "condition has invalid syntax",
        "rule_condition_identifier_unknown" => "condition uses an unknown selection",
        "rule_logsource_invalid" => "logsource has a form that is not allowed",
        "rule_modifier_unsupported" => "unsupported field modifier, rule skipped",
        "rule_keywords_unsupported" => "keyword list without a field is unsupported, rule skipped",
        "rule_aggregation_unsupported" => {
            "aggregation in condition (|, near) is unsupported, rule skipped"
        }
        "rule_timeframe_unsupported" => "time window is unsupported, rule skipped",
        "rule_quantifier_unsupported" => "only “1 of” and “all of” are supported, rule skipped",
        "rule_category_unsupported" => "logsource.category requires field mapping, rule skipped",
        "rule_product_unsupported" => "logsource for another system, rule skipped",
        "rule_service_unsupported" => "unknown logsource service, rule skipped",
        "match_records_undecoded" => "records without a read event were not evaluated",
        "match_inventory_mismatch" => {
            "number of records read differs from the number ranges in the chunk headers"
        }
        "match_inventory_unknown" => {
            "chunk header has an invalid checksum, reconciliation from headers is incomplete"
        }
        _ => "other note",
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct RuleInfo {
    pub id: String,
    /// Position in the file, from 0.
    pub index: usize,
    pub title: Option<String>,
    pub level: Option<String>,
    /// SHA-256 of the rule as canonical JSON (sorted keys, compact).
    pub sha256: String,
    /// "loaded", "skipped" (cannot be evaluated here) or "invalid".
    pub state: &'static str,
    pub code: Option<&'static str>,
    pub text: Option<String>,
    pub channel: Option<String>,
    pub provider: Option<String>,
    /// ATT&CK identifiers named by the rule: a trace, not a detection.
    pub attack: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct RuleSetReport {
    pub schema: &'static str,
    pub source: String,
    /// SHA-256 of the rule file exactly as read.
    pub sha256: String,
    pub size: u64,
    pub name: String,
    pub version: String,
    pub rules_total: usize,
    pub loaded: usize,
    pub skipped: usize,
    pub invalid: usize,
    pub rules: Vec<RuleInfo>,
    /// "ok" every rule loaded, "partial" some skipped, "anomalies" some
    /// invalid.
    pub state: &'static str,
}

// ---------- compiled form ----------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Any,
    One,
    Lit(char),
}

#[derive(Debug, Clone)]
enum Matcher {
    Null,
    Glob(Vec<Tok>),
}

#[derive(Debug, Clone)]
struct FieldTest {
    field: String,
    all: bool,
    values: Vec<Matcher>,
}

/// OR of maps; each map is an AND of field tests.
#[derive(Debug, Clone)]
struct Selection(Vec<Vec<FieldTest>>);

#[derive(Debug, Clone, PartialEq)]
enum Cond {
    Id(usize),
    Not(Box<Cond>),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    AnyOf(Vec<usize>),
    AllOf(Vec<usize>),
}

#[derive(Debug, Clone)]
struct Rule {
    info: usize,
    selections: Vec<Selection>,
    cond: Cond,
}

pub struct RuleSet {
    pub report: RuleSetReport,
    compiled: Vec<Rule>,
}

type Fail = (&'static str, &'static str, String);
fn skip(code: &'static str, text: String) -> Fail {
    ("skipped", code, text)
}
fn bad(code: &'static str, text: String) -> Fail {
    ("invalid", code, text)
}

/// Sigma value with `*`, `?` and `\` escapes, folded to lower case.
fn glob(s: &str, modifier: Option<&str>) -> Vec<Tok> {
    let mut v = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '*' => v.push(Tok::Any),
            '?' => v.push(Tok::One),
            '\\' => match it.peek() {
                Some(&n @ ('*' | '?' | '\\')) => {
                    it.next();
                    v.push(Tok::Lit(n));
                }
                _ => v.push(Tok::Lit('\\')),
            },
            c => v.extend(c.to_lowercase().map(Tok::Lit)),
        }
    }
    match modifier {
        Some("contains") => {
            v.insert(0, Tok::Any);
            v.push(Tok::Any);
        }
        Some("startswith") => v.push(Tok::Any),
        Some("endswith") => v.insert(0, Tok::Any),
        _ => {}
    }
    v
}

/// Wildcard match with backtracking to the last `*`.
fn glob_match(p: &[Tok], t: &[char]) -> bool {
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        match p.get(i) {
            Some(Tok::Any) => {
                star = Some((i, j));
                i += 1;
            }
            Some(Tok::One) => {
                i += 1;
                j += 1;
            }
            Some(Tok::Lit(c)) if *c == t[j] => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some((si, sj)) => {
                    i = si + 1;
                    j = sj + 1;
                    star = Some((si, sj + 1));
                }
                None => return false,
            },
        }
    }
    p[i..].iter().all(|x| *x == Tok::Any)
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn field_test(key: &str, v: &Value) -> std::result::Result<FieldTest, Fail> {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or_default().to_string();
    if field.is_empty() {
        return Err(bad(
            "rule_selection_invalid",
            format!("empty field in “{key}”"),
        ));
    }
    let (mut all, mut modifier) = (false, None);
    for m in parts {
        if !MODIFIERS.contains(&m) {
            return Err(skip(
                "rule_modifier_unsupported",
                format!("“{m}” in “{key}”"),
            ));
        }
        if m == "all" {
            all = true;
        } else if modifier.replace(m).is_some() {
            return Err(skip(
                "rule_modifier_unsupported",
                format!("two matching modifiers in “{key}”"),
            ));
        }
    }
    let one = |x: &Value| -> std::result::Result<Matcher, Fail> {
        match x {
            Value::Null => Ok(Matcher::Null),
            x => scalar(x)
                .map(|s| Matcher::Glob(glob(&s, modifier)))
                .ok_or_else(|| bad("rule_value_invalid", format!("field “{key}”"))),
        }
    };
    let values = match v {
        Value::Array(a) if a.is_empty() => {
            return Err(bad("rule_selection_invalid", format!("empty list “{key}”")));
        }
        Value::Array(a) => {
            if a.iter().any(Value::is_null) {
                return Err(bad("rule_null_in_list", format!("field “{key}”")));
            }
            a.iter().map(one).collect::<std::result::Result<_, _>>()?
        }
        x => vec![one(x)?],
    };
    if all && values.iter().any(|m| matches!(m, Matcher::Null)) {
        return Err(bad("rule_null_in_list", format!("field “{key}”")));
    }
    Ok(FieldTest { field, all, values })
}

fn map_tests(m: &Map<String, Value>, name: &str) -> std::result::Result<Vec<FieldTest>, Fail> {
    if m.is_empty() {
        return Err(bad(
            "rule_selection_invalid",
            format!("empty selection “{name}”"),
        ));
    }
    m.iter().map(|(k, v)| field_test(k, v)).collect()
}

fn selection(name: &str, v: &Value) -> std::result::Result<Selection, Fail> {
    match v {
        Value::Object(m) => Ok(Selection(vec![map_tests(m, name)?])),
        Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_object) => Ok(Selection(
            a.iter()
                .map(|x| map_tests(x.as_object().unwrap(), name))
                .collect::<std::result::Result<_, _>>()?,
        )),
        Value::Array(a) if !a.is_empty() && a.iter().all(|x| scalar(x).is_some()) => Err(skip(
            "rule_keywords_unsupported",
            format!("selection “{name}”"),
        )),
        _ => Err(bad("rule_selection_invalid", format!("selection “{name}”"))),
    }
}

/// Condition tokens: words and brackets.
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c == '(' || c == ')' || c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            if !c.is_whitespace() {
                out.push(c.to_string());
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct Parser<'a> {
    t: Vec<String>,
    i: usize,
    names: &'a [String],
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<String> {
        self.t.get(self.i).map(|s| s.to_ascii_lowercase())
    }
    fn or(&mut self) -> std::result::Result<Cond, Fail> {
        let mut v = vec![self.and()?];
        while self.peek().as_deref() == Some("or") {
            self.i += 1;
            v.push(self.and()?);
        }
        Ok(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            Cond::Or(v)
        })
    }
    fn and(&mut self) -> std::result::Result<Cond, Fail> {
        let mut v = vec![self.not()?];
        while self.peek().as_deref() == Some("and") {
            self.i += 1;
            v.push(self.not()?);
        }
        Ok(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            Cond::And(v)
        })
    }
    fn not(&mut self) -> std::result::Result<Cond, Fail> {
        if self.peek().as_deref() == Some("not") {
            self.i += 1;
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err(bad(
                    "rule_condition_invalid",
                    "condition is nested too deeply".into(),
                ));
            }
            let c = self.not()?;
            self.depth -= 1;
            return Ok(Cond::Not(Box::new(c)));
        }
        self.atom()
    }
    fn atom(&mut self) -> std::result::Result<Cond, Fail> {
        let Some(w) = self.t.get(self.i).cloned() else {
            return Err(bad(
                "rule_condition_invalid",
                "condition ends unexpectedly".into(),
            ));
        };
        self.i += 1;
        let lw = w.to_ascii_lowercase();
        match lw.as_str() {
            "(" => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(bad(
                        "rule_condition_invalid",
                        "condition is nested too deeply".into(),
                    ));
                }
                let c = self.or()?;
                if self.peek().as_deref() != Some(")") {
                    return Err(bad(
                        "rule_condition_invalid",
                        "missing closing parenthesis “)”".into(),
                    ));
                }
                self.i += 1;
                self.depth -= 1;
                Ok(c)
            }
            ")" | "and" | "or" | "of" | "them" => {
                Err(bad("rule_condition_invalid", format!("unexpected “{w}”")))
            }
            "|" | "near" => Err(skip("rule_aggregation_unsupported", format!("“{w}”"))),
            _ if self.peek().as_deref() == Some("of") => {
                self.i += 1;
                let all = match lw.as_str() {
                    "1" => false,
                    "all" => true,
                    _ => return Err(skip("rule_quantifier_unsupported", format!("“{w} of”"))),
                };
                let Some(p) = self.t.get(self.i).cloned() else {
                    return Err(bad(
                        "rule_condition_invalid",
                        format!("“{w} of” without a target"),
                    ));
                };
                self.i += 1;
                let ids: Vec<usize> = if p.eq_ignore_ascii_case("them") {
                    (0..self.names.len())
                        .filter(|&k| !self.names[k].starts_with('_'))
                        .collect()
                } else {
                    let pat = glob(&p, None);
                    (0..self.names.len())
                        .filter(|&k| {
                            let n: Vec<char> = self.names[k].to_lowercase().chars().collect();
                            glob_match(&pat, &n)
                        })
                        .collect()
                };
                if ids.is_empty() {
                    return Err(bad(
                        "rule_condition_identifier_unknown",
                        format!("“{p}” does not match any selection"),
                    ));
                }
                Ok(if all {
                    Cond::AllOf(ids)
                } else {
                    Cond::AnyOf(ids)
                })
            }
            _ => {
                if w.contains('|') {
                    return Err(skip("rule_aggregation_unsupported", format!("“{w}”")));
                }
                self.names
                    .iter()
                    .position(|n| *n == w)
                    .map(Cond::Id)
                    .ok_or_else(|| bad("rule_condition_identifier_unknown", format!("“{w}”")))
            }
        }
    }
}

fn condition(s: &str, names: &[String]) -> std::result::Result<Cond, Fail> {
    let t = tokens(s);
    if t.is_empty() {
        return Err(bad("rule_condition_invalid", "empty condition".into()));
    }
    if t.iter().any(|x| x == "|" || x.eq_ignore_ascii_case("near")) {
        return Err(skip("rule_aggregation_unsupported", format!("“{s}”")));
    }
    let mut p = Parser {
        t,
        i: 0,
        names,
        depth: 0,
    };
    let c = p.or()?;
    if p.i != p.t.len() {
        return Err(bad(
            "rule_condition_invalid",
            format!("extra “{}”", p.t[p.i]),
        ));
    }
    Ok(c)
}

fn text_field(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Channel and provider a rule applies to; None for "any".
fn logsource(
    r: &Map<String, Value>,
) -> std::result::Result<(Option<String>, Option<String>), Fail> {
    let Some(ls) = r.get("logsource") else {
        return Ok((None, None));
    };
    let Some(ls) = ls.as_object() else {
        return Err(bad("rule_logsource_invalid", "logsource".into()));
    };
    if let Some(p) = text_field(ls, "product")
        && !p.eq_ignore_ascii_case("windows")
    {
        return Err(skip("rule_product_unsupported", format!("“{p}”")));
    }
    if let Some(c) = text_field(ls, "category") {
        return Err(skip("rule_category_unsupported", format!("“{c}”")));
    }
    let mut channel = text_field(ls, "channel");
    if let Some(s) = text_field(ls, "service") {
        match SERVICES.iter().find(|(k, _)| k.eq_ignore_ascii_case(&s)) {
            Some((_, c)) => {
                if channel
                    .as_deref()
                    .is_some_and(|x| !x.eq_ignore_ascii_case(c))
                {
                    return Err(bad(
                        "rule_logsource_invalid",
                        format!(
                            "service “{s}” and channel “{}” exclude each other",
                            channel.unwrap()
                        ),
                    ));
                }
                channel = Some(c.to_string());
            }
            None => return Err(skip("rule_service_unsupported", format!("“{s}”"))),
        }
    }
    Ok((channel, text_field(ls, "provider")))
}

fn compile(r: &Map<String, Value>) -> std::result::Result<(Vec<Selection>, Cond), Fail> {
    let Some(d) = r.get("detection").and_then(Value::as_object) else {
        return Err(bad("rule_detection_missing", "detection".into()));
    };
    let Some(cv) = d.get("condition") else {
        return Err(bad("rule_detection_missing", "condition".into()));
    };
    if d.contains_key("timeframe") || r.contains_key("timeframe") {
        return Err(skip("rule_timeframe_unsupported", "timeframe".into()));
    }
    let mut names = Vec::new();
    let mut sels = Vec::new();
    // Sorted by name, so a fault is reported the same way every time.
    for (k, v) in d {
        if k == "condition" {
            continue;
        }
        sels.push(selection(k, v)?);
        names.push(k.clone());
    }
    let cond = match cv {
        Value::String(s) => condition(s, &names)?,
        Value::Array(a) if !a.is_empty() => Cond::Or(
            a.iter()
                .map(|x| match x.as_str() {
                    Some(s) => condition(s, &names),
                    None => Err(bad(
                        "rule_condition_invalid",
                        "condition is not text".into(),
                    )),
                })
                .collect::<std::result::Result<_, _>>()?,
        ),
        _ => {
            return Err(bad(
                "rule_condition_invalid",
                "condition is not text".into(),
            ));
        }
    };
    Ok((sels, cond))
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// Parses rule file bytes. The file itself must name its schema, set name
/// and version; one faulty rule never stops the others.
pub fn parse(source: &str, bytes: &[u8]) -> Result<RuleSet> {
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|e| Error::Invalid(format!("EV [rules_not_json]: {e}")))?;
    let Some(top) = v.as_object() else {
        return Err(Error::Invalid(
            "EV [rules_not_object]: the rule file is not an object".into(),
        ));
    };
    if top.get("schema").and_then(Value::as_str) != Some(RULES_SCHEMA) {
        return Err(Error::Invalid(format!(
            "EV [rules_schema]: expected schema = {RULES_SCHEMA}"
        )));
    }
    let (Some(name), Some(version)) = (text_field(top, "name"), text_field(top, "version")) else {
        return Err(Error::Invalid(
            "EV [rules_unversioned]: the rule set must have name and version".into(),
        ));
    };
    let Some(list) = top.get("rules").and_then(Value::as_array) else {
        return Err(Error::Invalid(
            "EV [rules_missing]: the rules list is missing".into(),
        ));
    };
    let mut rules = Vec::new();
    let mut compiled = Vec::new();
    let mut seen = HashSet::new();
    for (index, r) in list.iter().enumerate() {
        let sha256 = sha_hex(&serde_json::to_vec(r).unwrap_or_default());
        let mut info = RuleInfo {
            id: String::new(),
            index,
            title: None,
            level: None,
            sha256,
            state: "loaded",
            code: None,
            text: None,
            channel: None,
            provider: None,
            attack: Vec::new(),
        };
        let res = (|| -> std::result::Result<(Vec<Selection>, Cond), Fail> {
            let Some(m) = r.as_object() else {
                return Err(bad("rule_not_object", format!("item {index}")));
            };
            info.title = text_field(m, "title");
            info.level = text_field(m, "level");
            info.attack = m
                .get("attack")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let Some(id) = text_field(m, "id") else {
                return Err(bad("rule_id_missing", format!("item {index}")));
            };
            info.id = id.clone();
            if !seen.insert(id.clone()) {
                return Err(bad("rule_id_duplicate", format!("“{id}”")));
            }
            let (c, p) = logsource(m)?;
            info.channel = c;
            info.provider = p;
            compile(m)
        })();
        match res {
            Ok((selections, cond)) => compiled.push(Rule {
                info: rules.len(),
                selections,
                cond,
            }),
            Err((state, code, text)) => {
                info.state = state;
                info.code = Some(code);
                info.text = Some(format!("{}: {text}", note_text(code)));
            }
        }
        if info.id.is_empty() {
            info.id = format!("#{index}");
        }
        rules.push(info);
    }
    let count = |s: &str| rules.iter().filter(|r| r.state == s).count();
    let (loaded, skipped, invalid) = (count("loaded"), count("skipped"), count("invalid"));
    let state = if invalid > 0 {
        "anomalies"
    } else if skipped > 0 {
        "partial"
    } else {
        "ok"
    };
    Ok(RuleSet {
        report: RuleSetReport {
            schema: LOAD_SCHEMA,
            source: source.to_string(),
            sha256: sha_hex(bytes),
            size: bytes.len() as u64,
            name,
            version,
            rules_total: rules.len(),
            loaded,
            skipped,
            invalid,
            rules,
            state,
        },
        compiled,
    })
}

/// EV-08: reads and checks a rule file without any event log.
pub fn load(path: &Path) -> Result<RuleSet> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Invalid(
            "EV [not_file]: this is not a regular file".into(),
        ));
    }
    if meta.len() > MAX_RULES_FILE {
        return Err(Error::Invalid(format!(
            "EV [rules_over_limit]: the rule file has {} B, more than {MAX_RULES_FILE} B",
            meta.len()
        )));
    }
    let bytes = std::fs::read(path)?;
    parse(&path.display().to_string(), &bytes)
}

// ---------- evaluation ----------

/// Fields of one event: System names as in Hayabusa and Sigma for
/// Windows (EventID, Channel, Provider_Name...), then EventData by name.
pub fn event_fields(f: &SystemFields, root: &Element) -> HashMap<String, String> {
    let mut m = event_data(root);
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            m.insert(k.to_string(), v);
        }
    };
    put(
        "EventID",
        f.event_id
            .map(|x| x.to_string())
            .or(f.event_id_text.clone()),
    );
    put("Provider_Name", f.provider.clone());
    put("Provider_Guid", f.provider_guid.clone());
    put("Channel", f.channel.clone());
    put("Computer", f.computer.clone());
    put("Level", f.level.clone());
    put("Task", f.task.clone());
    put("Opcode", f.opcode.clone());
    put("Keywords", f.keywords.clone());
    put("Version", f.version.clone());
    put("Qualifiers", f.qualifiers.map(|x| x.to_string()));
    put("EventRecordID", f.record_id.map(|x| x.to_string()));
    put("ProcessID", f.process_id.map(|x| x.to_string()));
    put("ThreadID", f.thread_id.map(|x| x.to_string()));
    put("UserID", f.user_sid.clone());
    m
}

fn test(t: &FieldTest, ev: &HashMap<String, String>) -> bool {
    let v = ev.get(&t.field).filter(|s| !s.is_empty());
    let low: Option<Vec<char>> = v.map(|s| s.to_lowercase().chars().collect());
    let one = |m: &Matcher| match (m, &low) {
        (Matcher::Null, l) => l.is_none(),
        (Matcher::Glob(_), None) => false,
        (Matcher::Glob(p), Some(l)) => glob_match(p, l),
    };
    if t.all {
        t.values.iter().all(one)
    } else {
        t.values.iter().any(one)
    }
}

fn sel_match(s: &Selection, ev: &HashMap<String, String>) -> bool {
    s.0.iter().any(|m| m.iter().all(|t| test(t, ev)))
}

fn eval(c: &Cond, sel: &mut dyn FnMut(usize) -> bool) -> bool {
    match c {
        Cond::Id(i) => sel(*i),
        Cond::Not(x) => !eval(x, sel),
        Cond::And(v) => v.iter().all(|x| eval(x, sel)),
        Cond::Or(v) => v.iter().any(|x| eval(x, sel)),
        Cond::AnyOf(v) => v.iter().any(|&i| sel(i)),
        Cond::AllOf(v) => v.iter().all(|&i| sel(i)),
    }
}

fn in_scope(info: &RuleInfo, ev: &HashMap<String, String>) -> bool {
    let eq = |want: &Option<String>, k: &str| match want {
        None => true,
        Some(w) => ev.get(k).is_some_and(|v| v.eq_ignore_ascii_case(w)),
    };
    eq(&info.channel, "Channel") && eq(&info.provider, "Provider_Name")
}

impl RuleSet {
    /// Ids of the loaded rules that the event meets, in file order.
    pub fn matching(&self, ev: &HashMap<String, String>) -> (Vec<usize>, Vec<usize>) {
        let (mut scoped, mut hits) = (Vec::new(), Vec::new());
        for r in &self.compiled {
            let info = &self.report.rules[r.info];
            if !in_scope(info, ev) {
                continue;
            }
            scoped.push(r.info);
            let mut cache: Vec<Option<bool>> = vec![None; r.selections.len()];
            let mut sel =
                |i: usize| *cache[i].get_or_insert_with(|| sel_match(&r.selections[i], ev));
            if eval(&r.cond, &mut sel) {
                hits.push(r.info);
            }
        }
        (scoped, hits)
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule_id: String,
    pub rule_sha256: String,
    pub level: Option<String>,
    pub record_id: u64,
    /// EventRecordID from the System element, the number Event Viewer shows;
    /// `wevtutil epl` renumbers record headers but keeps this one.
    pub event_record_id: Option<u64>,
    pub chunk: u64,
    pub offset: u64,
    pub time_created: Option<String>,
    pub event_id: Option<u16>,
    pub provider: Option<String>,
    pub channel: Option<String>,
    pub computer: Option<String>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct RuleCount {
    pub rule_id: String,
    /// Events within the rule's channel and provider.
    pub in_scope: usize,
    pub hits: usize,
}

/// EV-11: what happened to the events of one channel.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct ChannelCount {
    /// Events within the scope of at least one loaded rule ("badane").
    pub checked: usize,
    /// Events outside the scope of every loaded rule ("skipped").
    pub skipped: usize,
    /// Checked events that met at least one rule.
    pub events_hit: usize,
    pub hits: usize,
}

/// EV-11: every record lands in exactly one bin; the bins are compared
/// with the records walked and with the control inventory taken from the
/// record number ranges in the chunk headers.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Inventory {
    pub records_walked: usize,
    /// Sum of (last − first + 1) over non-empty chunks; None when a chunk
    /// header failed its checksum and its range cannot be trusted.
    pub records_declared: Option<u64>,
    pub checked: usize,
    /// Records without a readable event ("odrzucone").
    pub rejected: usize,
    pub skipped: usize,
    /// checked + rejected + skipped = walked (= declared when known).
    pub sum_matches: bool,
}

#[derive(Serialize, Debug)]
pub struct MatchReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    pub record_count: usize,
    pub undecoded_records: usize,
    pub events_examined: usize,
    /// The rule set used, with every rule and its hash.
    pub rule_set: RuleSetReport,
    pub per_rule: Vec<RuleCount>,
    /// EV-11: per channel ("(no channel)" when the event names none).
    pub per_channel: BTreeMap<String, ChannelCount>,
    pub inventory: Inventory,
    pub hits_total: usize,
    pub hits: Vec<Hit>,
    pub findings: Vec<Finding>,
    /// "rejected", "anomalies" (unread records, invalid rules or counts
    /// that do not add up to the control inventory),
    /// "partial" (skipped rules) or "ok".
    pub state: &'static str,
}

/// EV-09: applies the loaded rules to every event of the copy.
pub fn match_file(path: &Path, rules_path: &Path, all: bool) -> Result<MatchReport> {
    let set = load(rules_path)?;
    let (mut total, mut undecoded, mut examined) = (0usize, 0usize, 0usize);
    let mut counts: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut hits: Vec<Hit> = Vec::new();
    let mut hits_total = 0usize;
    let mut per_channel: BTreeMap<String, ChannelCount> = BTreeMap::new();
    let s = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            total += 1;
            let d = decode_record(c, chunk, r);
            let Some(root) = d.nodes.as_deref().and_then(binxml::root_element) else {
                undecoded += 1;
                continue;
            };
            let Some((f, _)) = SystemFields::read(root) else {
                undecoded += 1;
                continue;
            };
            examined += 1;
            let ev = event_fields(&f, root);
            let (scoped, matched) = set.matching(&ev);
            let ch = per_channel
                .entry(f.channel.clone().unwrap_or_else(|| NO_CHANNEL.into()))
                .or_default();
            if scoped.is_empty() {
                ch.skipped += 1;
            } else {
                ch.checked += 1;
            }
            if !matched.is_empty() {
                ch.events_hit += 1;
                ch.hits += matched.len();
            }
            for i in scoped {
                counts.entry(i).or_default().0 += 1;
            }
            for i in matched {
                counts.entry(i).or_default().1 += 1;
                hits_total += 1;
                if all || hits.len() < HITS_SHOWN {
                    let info = &set.report.rules[i];
                    hits.push(Hit {
                        rule_id: info.id.clone(),
                        rule_sha256: info.sha256.clone(),
                        level: info.level.clone(),
                        record_id: r.id,
                        event_record_id: f.record_id,
                        chunk: r.chunk,
                        offset: r.offset,
                        time_created: f.time_created.clone(),
                        event_id: f.event_id,
                        provider: f.provider.clone(),
                        channel: f.channel.clone(),
                        computer: f.computer.clone(),
                    });
                }
            }
        }
    })?;
    let per_rule = set
        .report
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.state == "loaded")
        .map(|(i, r)| {
            let (in_scope, hits) = counts.get(&i).copied().unwrap_or_default();
            RuleCount {
                rule_id: r.id.clone(),
                in_scope,
                hits,
            }
        })
        .collect();
    let mut findings = Vec::new();
    if undecoded > 0 {
        findings.push(Finding::anomaly(
            "match_records_undecoded",
            format!(
                "{undecoded} of {total}: {}",
                note_text("match_records_undecoded")
            ),
        ));
    }
    for r in &set.report.rules {
        if let (Some(code), Some(text)) = (r.code, &r.text) {
            let f = format!("rule {}: {text}", r.id);
            findings.push(if r.state == "invalid" {
                Finding::anomaly(code, f)
            } else {
                Finding::info(code, f)
            });
        }
    }
    let inventory = inventory(&s.chunks, total, undecoded, &per_channel);
    match inventory.records_declared {
        None if s.chunks_read => findings.push(Finding::info(
            "match_inventory_unknown",
            note_text("match_inventory_unknown").into(),
        )),
        Some(d) if d != total as u64 => findings.push(Finding::anomaly(
            "match_inventory_mismatch",
            format!(
                "read {total}, chunk headers declare {d}: {}",
                note_text("match_inventory_mismatch")
            ),
        )),
        _ => {}
    }
    let record_state = s.record_state();
    let state = if record_state == "rejected" {
        "rejected"
    } else if record_state == "anomalies"
        || undecoded > 0
        || set.report.invalid > 0
        || !inventory.sum_matches
    {
        "anomalies"
    } else if set.report.skipped > 0 {
        "partial"
    } else {
        "ok"
    };
    Ok(MatchReport {
        schema: MATCH_SCHEMA,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        header_state: s.header.state,
        chunks_read: s.chunks_read,
        record_count: total,
        undecoded_records: undecoded,
        events_examined: examined,
        rule_set: set.report,
        per_rule,
        per_channel,
        inventory,
        hits_total,
        hits,
        findings,
        state,
    })
}

/// Channel key for events whose System part names no channel.
pub const NO_CHANNEL: &str = "(no channel)";

fn inventory(
    chunks: &[super::chunks::Chunk],
    walked: usize,
    rejected: usize,
    per_channel: &BTreeMap<String, ChannelCount>,
) -> Inventory {
    let mut declared = Some(0u64);
    for c in chunks.iter().filter(|c| c.state != "empty") {
        declared = match declared {
            Some(n) if c.header_checksum_ok && c.last_record_id >= c.first_record_id => {
                Some(n + (c.last_record_id - c.first_record_id + 1))
            }
            _ => None,
        };
    }
    let checked = per_channel.values().map(|c| c.checked).sum();
    let skipped = per_channel.values().map(|c| c.skipped).sum();
    let sum = checked + rejected + skipped;
    Inventory {
        records_walked: walked,
        records_declared: declared,
        checked,
        rejected,
        skipped,
        sum_matches: sum == walked && declared.is_none_or(|d| d == walked as u64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::accounts::build::{A, a, acc_records};
    use crate::evtx::sample;

    fn set(rules: &str) -> RuleSet {
        let text = format!(
            r#"{{"schema":"difiro.ev-rules/1","name":"próba","version":"1","rules":[{rules}]}}"#
        );
        parse("próba.json", text.as_bytes()).unwrap()
    }

    fn ev(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn hit(s: &RuleSet, e: &HashMap<String, String>) -> Vec<String> {
        s.matching(e)
            .1
            .into_iter()
            .map(|i| s.report.rules[i].id.clone())
            .collect()
    }

    #[test]
    fn glob_cases_and_escapes() {
        let m = |p: &str, t: &str| {
            let t: Vec<char> = t.to_lowercase().chars().collect();
            glob_match(&glob(p, None), &t)
        };
        assert!(m("abc", "ABC"));
        assert!(m("a*c", "abbbc"));
        assert!(m("a?c", "abc"));
        assert!(!m("a?c", "ac"));
        assert!(m("*", ""));
        assert!(!m("a", ""));
        assert!(m(r"a\*c", "a*c"));
        assert!(!m(r"a\*c", "abc"));
        // Sigma: `\*` is a literal asterisk, `\\*` a backslash and a wildcard.
        assert!(!m(r"c:\windows\*", r"C:\Windows\x.exe"));
        assert!(m(r"c:\windows\\*", r"C:\Windows\x.exe"));
        assert!(m(r"a\\b", r"a\b"));
        assert!(m("*ż*", "ŻÓŁW"), "wielkość liter poza ASCII");
        let c = glob("Mimi", Some("contains"));
        assert!(glob_match(&c, &"xmimikatz".chars().collect::<Vec<_>>()));
        let s = glob("pow", Some("startswith"));
        assert!(!glob_match(&s, &"xpow".chars().collect::<Vec<_>>()));
        let e = glob("$", Some("endswith"));
        assert!(glob_match(&e, &"lab01$".chars().collect::<Vec<_>>()));
    }

    #[test]
    fn versioned_file_required_and_hashes_kept() {
        for (bad, code) in [
            ("[]", "rules_not_object"),
            ("{", "rules_not_json"),
            (
                r#"{"schema":"x","name":"a","version":"1","rules":[]}"#,
                "rules_schema",
            ),
            (
                r#"{"schema":"difiro.ev-rules/1","name":"a","rules":[]}"#,
                "rules_unversioned",
            ),
            (
                r#"{"schema":"difiro.ev-rules/1","name":"a","version":" ","rules":[]}"#,
                "rules_unversioned",
            ),
            (
                r#"{"schema":"difiro.ev-rules/1","name":"a","version":"1"}"#,
                "rules_missing",
            ),
        ] {
            let e = parse("x", bad.as_bytes()).err().unwrap().to_string();
            assert!(e.contains(code), "{bad}: {e}");
        }
        let r1 = r#"{"id":"R1","detection":{"s":{"EventID":4720},"condition":"s"}}"#;
        // Same rule, other key order and spacing: same canonical hash.
        let r1b = r#"{ "detection" : {"condition":"s", "s":{"EventID":4720}}, "id":"R1" }"#;
        let a = set(r1);
        let b = set(r1b);
        assert_eq!(a.report.rules[0].sha256, b.report.rules[0].sha256);
        assert_ne!(a.report.sha256, b.report.sha256, "plik inny co do bajtu");
        let c = set(r#"{"id":"R1","detection":{"s":{"EventID":4722},"condition":"s"}}"#);
        assert_ne!(a.report.rules[0].sha256, c.report.rules[0].sha256);
        assert_eq!(
            a.report.rules[0].sha256,
            sha_hex(br#"{"detection":{"condition":"s","s":{"EventID":4720}},"id":"R1"}"#)
        );
        assert_eq!(
            (a.report.name.as_str(), a.report.version.as_str()),
            ("próba", "1")
        );
        assert_eq!(a.report.state, "ok");
    }

    #[test]
    fn unsupported_is_skipped_invalid_is_marked_others_load() {
        let s = set(concat!(
            r#"{"id":"OK","detection":{"s":{"EventID":1},"condition":"s"}},"#,
            r#"{"id":"RE","detection":{"s":{"CommandLine|re":"a.*b"},"condition":"s"}},"#,
            r#"{"id":"KW","detection":{"k":["mimikatz"],"condition":"k"}},"#,
            r#"{"id":"AG","detection":{"s":{"EventID":4625},"condition":"s | count() by IpAddress > 5"}},"#,
            r#"{"id":"TF","detection":{"s":{"EventID":4625},"timeframe":"5m","condition":"s"}},"#,
            r#"{"id":"N2","detection":{"s1":{"EventID":1},"s2":{"EventID":2},"condition":"2 of s*"}},"#,
            r#"{"id":"CAT","logsource":{"product":"windows","category":"process_creation"},"detection":{"s":{"Image":"x"},"condition":"s"}},"#,
            r#"{"id":"LNX","logsource":{"product":"linux"},"detection":{"s":{"a":"x"},"condition":"s"}},"#,
            r#"{"id":"UNK","detection":{"s":{"EventID":1},"condition":"s and t"}},"#,
            r#"{"id":"SYN","detection":{"s":{"EventID":1},"condition":"(s"}},"#,
            r#"{"id":"NUL","detection":{"s":{"a":["x",null]},"condition":"s"}},"#,
            r#"{"detection":{"s":{"EventID":1},"condition":"s"}},"#,
            r#"{"id":"OK","detection":{"s":{"EventID":1},"condition":"s"}},"#,
            r#"7"#
        ));
        let st: Vec<(&str, &str, Option<&str>)> = s
            .report
            .rules
            .iter()
            .map(|r| (r.id.as_str(), r.state, r.code))
            .collect();
        assert_eq!(
            st,
            vec![
                ("OK", "loaded", None),
                ("RE", "skipped", Some("rule_modifier_unsupported")),
                ("KW", "skipped", Some("rule_keywords_unsupported")),
                ("AG", "skipped", Some("rule_aggregation_unsupported")),
                ("TF", "skipped", Some("rule_timeframe_unsupported")),
                ("N2", "skipped", Some("rule_quantifier_unsupported")),
                ("CAT", "skipped", Some("rule_category_unsupported")),
                ("LNX", "skipped", Some("rule_product_unsupported")),
                ("UNK", "invalid", Some("rule_condition_identifier_unknown")),
                ("SYN", "invalid", Some("rule_condition_invalid")),
                ("NUL", "invalid", Some("rule_null_in_list")),
                ("#11", "invalid", Some("rule_id_missing")),
                ("OK", "invalid", Some("rule_id_duplicate")),
                ("#13", "invalid", Some("rule_not_object")),
            ]
        );
        assert_eq!(
            (s.report.loaded, s.report.skipped, s.report.invalid),
            (1, 7, 6)
        );
        assert_eq!(s.report.state, "anomalies");
        assert!(s.report.rules[1].text.as_deref().unwrap().contains("“re”"));
        // Only the loaded rule is evaluated, and every rule keeps its hash.
        assert_eq!(hit(&s, &ev(&[("EventID", "1")])), vec!["OK"]);
        assert!(s.report.rules.iter().all(|r| r.sha256.len() == 64));
        let p = set(r#"{"id":"RE","detection":{"s":{"a|re":"x"},"condition":"s"}}"#);
        assert_eq!(p.report.state, "partial");
    }

    /// Hand-written truth table of three selections a, b and _f (filter).
    #[test]
    fn conditions_follow_manual_truth_table() {
        let s = set(concat!(
            r#"{"id":"AND_NOT","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"_f":{"F":"1"},"condition":"sel_a and sel_b and not _f"}},"#,
            r#"{"id":"OR_NOT","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"_f":{"F":"1"},"condition":"(sel_a or sel_b) and not _f"}},"#,
            r#"{"id":"ONE_OF","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"_f":{"F":"1"},"condition":"1 of sel_*"}},"#,
            r#"{"id":"ALL_OF","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"_f":{"F":"1"},"condition":"all of sel_*"}},"#,
            r#"{"id":"THEM","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"_f":{"F":"1"},"condition":"all of them"}},"#,
            r#"{"id":"PREC","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"_f":{"F":"1"},"condition":"sel_a or sel_b and not _f"}},"#,
            r#"{"id":"NOTNOT","detection":{"sel_a":{"A":"1"},"condition":"not not sel_a"}},"#,
            r#"{"id":"LIST","detection":{"sel_a":{"A":"1"},"sel_b":{"B":"1"},"condition":["sel_a","sel_b"]}}"#
        ));
        assert_eq!(s.report.state, "ok", "{:?}", s.report.rules);
        // a b f -> expected rules, written out by hand.
        let table: [(u8, u8, u8, &[&str]); 8] = [
            (0, 0, 0, &[]),
            (0, 0, 1, &[]),
            (0, 1, 0, &["OR_NOT", "ONE_OF", "PREC", "LIST"]),
            (0, 1, 1, &["ONE_OF", "LIST"]),
            (1, 0, 0, &["OR_NOT", "ONE_OF", "PREC", "NOTNOT", "LIST"]),
            (1, 0, 1, &["ONE_OF", "PREC", "NOTNOT", "LIST"]),
            (
                1,
                1,
                0,
                &[
                    "AND_NOT", "OR_NOT", "ONE_OF", "ALL_OF", "THEM", "PREC", "NOTNOT", "LIST",
                ],
            ),
            (
                1,
                1,
                1,
                &["ONE_OF", "ALL_OF", "THEM", "PREC", "NOTNOT", "LIST"],
            ),
        ];
        for (a, b, f, want) in table {
            let mut pairs = vec![];
            let (sa, sb, sf) = (a.to_string(), b.to_string(), f.to_string());
            pairs.push(("A", sa.as_str()));
            pairs.push(("B", sb.as_str()));
            pairs.push(("F", sf.as_str()));
            assert_eq!(hit(&s, &ev(&pairs)), want, "a={a} b={b} f={f}");
        }
    }

    #[test]
    fn values_lists_maps_null_and_all() {
        let s = set(concat!(
            r#"{"id":"LISTOR","detection":{"s":{"EventID":[4720,4726]},"condition":"s"}},"#,
            r#"{"id":"MAPS","detection":{"s":[{"A":"x"},{"B":"y"}],"condition":"s"}},"#,
            r#"{"id":"NULL","detection":{"s":{"EventID":1,"Gone":null},"condition":"s"}},"#,
            r#"{"id":"ALL","detection":{"s":{"Cmd|contains|all":["-enc","hidden"]},"condition":"s"}},"#,
            r#"{"id":"ENDS","detection":{"s":{"TargetUserName|endswith":"$"},"condition":"s"}},"#,
            r#"{"id":"BOOL","detection":{"s":{"Flag":true},"condition":"s"}}"#
        ));
        assert_eq!(s.report.state, "ok");
        assert_eq!(hit(&s, &ev(&[("EventID", "4726")])), vec!["LISTOR"]);
        assert_eq!(hit(&s, &ev(&[("EventID", "4722")])), Vec::<String>::new());
        assert_eq!(hit(&s, &ev(&[("B", "Y")])), vec!["MAPS"]);
        assert_eq!(hit(&s, &ev(&[("EventID", "1")])), vec!["NULL"]);
        assert_eq!(
            hit(&s, &ev(&[("EventID", "1"), ("Gone", "")])),
            vec!["NULL"]
        );
        assert!(hit(&s, &ev(&[("EventID", "1"), ("Gone", "v")])).is_empty());
        assert_eq!(
            hit(&s, &ev(&[("Cmd", "powershell -W Hidden -Enc AAA")])),
            vec!["ALL"]
        );
        assert!(hit(&s, &ev(&[("Cmd", "powershell -enc AAA")])).is_empty());
        assert_eq!(hit(&s, &ev(&[("TargetUserName", "LAB-01$")])), vec!["ENDS"]);
        assert_eq!(hit(&s, &ev(&[("Flag", "True")])), vec!["BOOL"]);
    }

    #[test]
    fn logsource_scopes_by_channel_and_provider() {
        let s = set(concat!(
            r#"{"id":"SEC","logsource":{"product":"windows","service":"security"},"detection":{"s":{"EventID":1102},"condition":"s"}},"#,
            r#"{"id":"SYS","logsource":{"channel":"System","provider":"Microsoft-Windows-Eventlog"},"detection":{"s":{"EventID":1102},"condition":"s"}},"#,
            r#"{"id":"CLASH","logsource":{"service":"security","channel":"System"},"detection":{"s":{"EventID":1},"condition":"s"}}"#
        ));
        assert_eq!(s.report.rules[2].code, Some("rule_logsource_invalid"));
        let e = ev(&[("EventID", "1102"), ("Channel", "security")]);
        assert_eq!(s.matching(&e), (vec![0], vec![0]));
        let e = ev(&[
            ("EventID", "1102"),
            ("Channel", "System"),
            ("Provider_Name", "Microsoft-Windows-Eventlog"),
        ]);
        assert_eq!(hit(&s, &e), vec!["SYS"]);
        let e = ev(&[
            ("EventID", "1102"),
            ("Channel", "System"),
            ("Provider_Name", "Inny"),
        ]);
        assert!(s.matching(&e).0.is_empty());
    }

    fn evtx(chunks: &[Vec<A>]) -> Vec<u8> {
        let last = chunks.iter().flatten().map(|x| x.record).max().unwrap();
        let mut f = sample::file_header(chunks.len() as u16, last + 1, 0);
        for c in chunks {
            f.extend(sample::chunk_of(&acc_records(c)));
        }
        f
    }

    const RULES: &str = r#"{"schema":"difiro.ev-rules/1","name":"lab","version":"2026.12.18-1","rules":[
        {"id":"ACC-NEW","level":"medium","attack":["T1136.001"],
         "logsource":{"product":"windows","service":"security"},
         "detection":{"sel":{"EventID":4720},"_machine":{"TargetUserName|endswith":"$"},
                      "condition":"sel and not _machine"}},
        {"id":"ADMINS","level":"high","attack":["T1098"],
         "logsource":{"channel":"Security","provider":"Microsoft-Windows-Security-Auditing"},
         "detection":{"sel":{"EventID":4732,"TargetSid":"S-1-5-32-544"},"condition":"sel"}},
        {"id":"RE","detection":{"s":{"TargetUserName|re":"^x"},"condition":"s"}}
    ]}"#;

    #[test]
    fn match_file_on_synthetic_security_log() {
        let d = sample::dir("rules-match");
        let new = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        let evs = vec![
            a(
                1,
                4720,
                0,
                &[("TargetSid", new), ("TargetUserName", "lab-konto")],
            ),
            a(
                2,
                4720,
                1,
                &[("TargetSid", new), ("TargetUserName", "LAB-02$")],
            ),
            a(
                3,
                4732,
                2,
                &[("MemberSid", new), ("TargetSid", "S-1-5-32-544")],
            ),
            a(
                4,
                4732,
                3,
                &[("MemberSid", new), ("TargetSid", "S-1-5-32-545")],
            ),
        ];
        let mut other = a(5, 4720, 4, &[("TargetUserName", "inny")]);
        other.channel = "System";
        let log = sample::write(&d, "Security.evtx", &evtx(&[evs, vec![other]]));
        let rules = sample::write(&d, "reguly.json", RULES.as_bytes());
        let r = match_file(&log, &rules, false).unwrap();
        assert_eq!(r.schema, MATCH_SCHEMA);
        assert_eq!(
            (r.record_count, r.events_examined, r.undecoded_records),
            (5, 5, 0)
        );
        let got: Vec<(&str, u64)> = r
            .hits
            .iter()
            .map(|h| (h.rule_id.as_str(), h.record_id))
            .collect();
        assert_eq!(got, vec![("ACC-NEW", 1), ("ADMINS", 3)]);
        assert_eq!(
            r.hits[0].time_created.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        assert_eq!(r.hits[1].channel.as_deref(), Some("Security"));
        assert_eq!(r.hits_total, 2);
        let per: Vec<(&str, usize, usize)> = r
            .per_rule
            .iter()
            .map(|c| (c.rule_id.as_str(), c.in_scope, c.hits))
            .collect();
        assert_eq!(per, vec![("ACC-NEW", 4, 1), ("ADMINS", 4, 1)]);
        assert_eq!(r.rule_set.version, "2026.12.18-1");
        assert_eq!(r.rule_set.sha256, sha_hex(RULES.as_bytes()));
        assert_eq!(r.hits[0].rule_sha256, r.rule_set.rules[0].sha256);
        // EV-11: per channel and the control inventory.
        let sec = &r.per_channel["Security"];
        assert_eq!(
            (sec.checked, sec.skipped, sec.events_hit, sec.hits),
            (4, 0, 2, 2)
        );
        let sys = &r.per_channel["System"];
        assert_eq!((sys.checked, sys.skipped, sys.events_hit), (0, 1, 0));
        assert_eq!(
            r.inventory,
            Inventory {
                records_walked: 5,
                records_declared: Some(5),
                checked: 4,
                rejected: 0,
                skipped: 1,
                sum_matches: true,
            }
        );
        assert_eq!(r.state, "partial", "reguła RE pominięta jawnie");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "rule_modifier_unsupported")
        );
        // A damaged rule file never yields a silent empty result.
        let broken = sample::write(&d, "zle.json", b"{\"schema\":\"difiro.ev-rules/1\"}");
        assert!(match_file(&log, &broken, false).is_err());
        assert!(load(&d.0.join("brak.json")).is_err());
    }

    const ONE_RULE: &str = r#"{"schema":"difiro.ev-rules/1","name":"lab","version":"1","rules":[
        {"id":"ACC-NEW","logsource":{"product":"windows","service":"security"},
         "detection":{"sel":{"EventID":4720},"condition":"sel"}}]}"#;

    /// One Security event, one System event and one unreadable record.
    fn mixed_chunk() -> Vec<u8> {
        let mut sys = a(2, 4720, 1, &[("TargetUserName", "y")]);
        sys.channel = "System";
        let mut recs = acc_records(&[a(1, 4720, 0, &[("TargetUserName", "x")]), sys]);
        recs.push((3, sample::record(3, 40)));
        sample::chunk_of(&recs)
    }

    #[test]
    fn inventory_bins_add_up_and_header_ranges_are_checked() {
        let d = sample::dir("rules-inventory");
        let rules = sample::write(&d, "r.json", ONE_RULE.as_bytes());
        let mut f = sample::file_header(1, 4, 0);
        f.extend(mixed_chunk());
        let log = sample::write(&d, "a.evtx", &f);
        let r = match_file(&log, &rules, false).unwrap();
        assert_eq!(
            (
                r.inventory.checked,
                r.inventory.rejected,
                r.inventory.skipped,
                r.inventory.records_declared
            ),
            (1, 1, 1, Some(3))
        );
        assert!(r.inventory.sum_matches);
        assert_eq!(r.state, "anomalies", "record not read");
        assert!(
            !r.findings
                .iter()
                .any(|x| x.code.starts_with("match_inventory"))
        );
        // A chunk header claiming more records than were walked.
        let mut c = mixed_chunk();
        c[16..24].copy_from_slice(&5u64.to_le_bytes());
        c[32..40].copy_from_slice(&5u64.to_le_bytes());
        sample::seal_chunk_header(&mut c);
        let mut f = sample::file_header(1, 6, 0);
        f.extend(c);
        let log = sample::write(&d, "b.evtx", &f);
        let r = match_file(&log, &rules, false).unwrap();
        assert_eq!(r.inventory.records_declared, Some(5));
        assert!(!r.inventory.sum_matches);
        assert_eq!(r.state, "anomalies");
        assert!(
            r.findings
                .iter()
                .any(|x| x.code == "match_inventory_mismatch" && x.kind == "anomaly")
        );
        // A chunk header with a bad sum leaves the inventory unknown.
        let mut c = mixed_chunk();
        c[124] ^= 0xff;
        let mut f = sample::file_header(1, 4, 0);
        f.extend(c);
        let log = sample::write(&d, "c.evtx", &f);
        let r = match_file(&log, &rules, false).unwrap();
        assert_eq!(r.inventory.records_declared, None);
        assert!(
            r.findings
                .iter()
                .any(|x| x.code == "match_inventory_unknown")
        );
    }
}
