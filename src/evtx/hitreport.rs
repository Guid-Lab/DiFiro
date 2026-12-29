//! EV-11: a reproducible HTML report of rule hits with channel metrics.
//!
//! The page is built only from the match result: no clock, no host name,
//! no absolute path, so the same copy, the same rule file and the same
//! DiFiro version give the same bytes and the same SHA-256. It is written
//! as a new file and never overwrites one. Every record of the copy lands
//! in one bin (checked, rejected, skipped) and the page shows whether the
//! bins add up to the records walked and to the record number ranges in
//! the chunk headers. A hit is a lead for an analyst, not a detection.
use super::rules::{self, MatchReport};
use crate::report::escape;
use crate::{Error, Result, VERSION, hash, storage};
use serde::Serialize;
use std::path::Path;

pub const REPORT_SCHEMA: &str = "difiro.ev-report/1";

#[derive(Serialize, Debug)]
pub struct HitReport {
    pub schema: &'static str,
    pub report: String,
    pub report_sha256: String,
    pub report_size: usize,
    /// The match result the page was made from, with every hit.
    #[serde(rename = "match")]
    pub matched: MatchReport,
    pub state: &'static str,
}

/// Matches `log` against `rules_path` and writes the page to `out`.
pub fn write(log: &Path, rules_path: &Path, out: &Path) -> Result<HitReport> {
    if !out
        .extension()
        .is_some_and(|x| x.eq_ignore_ascii_case("html"))
    {
        return Err(Error::Invalid(
            "EV [report_not_html]: the report must be a new .html file".into(),
        ));
    }
    if out.exists() {
        return Err(Error::Invalid(
            "EV [report_exists]: the report file already exists and is not overwritten".into(),
        ));
    }
    let m = rules::match_file(log, rules_path, true)?;
    if m.state == "rejected" {
        return Err(Error::Invalid(
            "EV [report_source_rejected]: the copy is not a readable EVTX file, report not saved"
                .into(),
        ));
    }
    let html = page(&m);
    storage::write_new(out, html.as_bytes())?;
    Ok(HitReport {
        schema: REPORT_SCHEMA,
        report: out.display().to_string(),
        report_sha256: hash(html.as_bytes()),
        report_size: html.len(),
        state: m.state,
        matched: m,
    })
}

pub(crate) fn file_name(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_owned())
}

pub(crate) fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "–".into())
}

pub(crate) fn row(cells: &[String]) -> String {
    let mut s = String::from("<tr>");
    for c in cells {
        s.push_str("<td>");
        s.push_str(&escape(c));
        s.push_str("</td>");
    }
    s.push_str("</tr>");
    s
}

pub(crate) fn table(head: &[&str], rows: &[String]) -> String {
    let mut s = String::from("<table><thead><tr>");
    for h in head {
        s.push_str(&format!("<th>{}</th>", escape(h)));
    }
    s.push_str("</tr></thead><tbody>");
    for r in rows {
        s.push_str(r);
    }
    s.push_str("</tbody></table>");
    s
}

fn state_text(state: &str) -> &'static str {
    match state {
        "ok" => "All records read, all rules loaded",
        "partial" => "Some rules explicitly skipped, see notes",
        _ => "Anomalies, see notes",
    }
}

/// The whole page; the same result always gives the same text.
pub fn page(m: &MatchReport) -> String {
    let inv = &m.inventory;
    let set = &m.rule_set;
    let mut body = format!(
        "<h1>Rule hits in the event log</h1><p class=warning>A hit means that an event meets the conditions of a rule. It is a lead to check, not a detection of an attack. The origin of the copy requires separate confirmation.</p><dl><dt>File</dt><dd>{}</dd><dt>File SHA-256</dt><dd>{}</dd><dt>Size</dt><dd>{} B</dd><dt>Rule set</dt><dd>{} {}</dd><dt>Rule set SHA-256</dt><dd>{}</dd><dt>State</dt><dd>{}</dd></dl>",
        escape(&file_name(&m.source)),
        m.sha256,
        m.size,
        escape(&set.name),
        escape(&set.version),
        set.sha256,
        state_text(m.state),
    );
    body.push_str("<h2>Record reconciliation</h2>");
    body.push_str(&table(
        &["Item", "Count"],
        &[
            row(&[
                "Examined (in scope of at least one rule)".into(),
                inv.checked.to_string(),
            ]),
            row(&["Rejected (no event read)".into(), inv.rejected.to_string()]),
            row(&[
                "Skipped (out of scope of all rules)".into(),
                inv.skipped.to_string(),
            ]),
            row(&[
                "Total".into(),
                (inv.checked + inv.rejected + inv.skipped).to_string(),
            ]),
            row(&["Records read".into(), inv.records_walked.to_string()]),
            row(&[
                "Records according to chunk headers".into(),
                opt(&inv.records_declared),
            ]),
        ],
    ));
    body.push_str(&format!(
        "<p{}>Total matches the reconciliation: <b>{}</b></p>",
        if inv.sum_matches { "" } else { " role=alert" },
        if inv.sum_matches { "yes" } else { "NO" }
    ));
    body.push_str("<h2>Channels</h2>");
    let rows: Vec<String> = m
        .per_channel
        .iter()
        .map(|(k, c)| {
            row(&[
                k.clone(),
                c.checked.to_string(),
                c.skipped.to_string(),
                c.events_hit.to_string(),
                c.hits.to_string(),
            ])
        })
        .collect();
    body.push_str(&table(
        &[
            "Channel",
            "Examined",
            "Skipped",
            "Events with a hit",
            "Hits",
        ],
        &rows,
    ));
    body.push_str("<h2>Rules</h2>");
    let rows: Vec<String> = set
        .rules
        .iter()
        .map(|r| {
            let c = m.per_rule.iter().find(|c| c.rule_id == r.id);
            row(&[
                r.id.clone(),
                r.state.to_string(),
                opt(&r.level),
                c.map(|c| c.in_scope.to_string())
                    .unwrap_or_else(|| "–".into()),
                c.map(|c| c.hits.to_string()).unwrap_or_else(|| "–".into()),
                r.sha256.clone(),
            ])
        })
        .collect();
    body.push_str(&table(
        &["Id", "State", "Level", "In scope", "Hits", "Rule SHA-256"],
        &rows,
    ));
    body.push_str(&format!("<h2>Hits ({})</h2>", m.hits_total));
    let rows: Vec<String> = m
        .hits
        .iter()
        .map(|h| {
            row(&[
                opt(&h.time_created),
                h.record_id.to_string(),
                h.chunk.to_string(),
                h.offset.to_string(),
                opt(&h.event_id),
                opt(&h.channel),
                opt(&h.provider),
                opt(&h.computer),
                h.rule_id.clone(),
                opt(&h.level),
            ])
        })
        .collect();
    body.push_str(&table(
        &[
            "Created (UTC)",
            "Record",
            "Fragment",
            "Offset",
            "EventID",
            "Channel",
            "Provider",
            "Computer",
            "Rule",
            "Level",
        ],
        &rows,
    ));
    if !m.findings.is_empty() {
        body.push_str("<h2>Notes</h2><ul>");
        for f in &m.findings {
            body.push_str(&format!(
                "<li>{} · {} · {}</li>",
                if f.kind == "anomaly" {
                    "anomaly"
                } else {
                    "information"
                },
                escape(f.code),
                escape(&f.text)
            ));
        }
        body.push_str("</ul>");
    }
    body.push_str(&format!(
        "<footer>DiFiro {VERSION} · {REPORT_SCHEMA} · no generation time, so that the same file and the same rules produce the same report</footer>"
    ));
    let template = include_str!("../report.html")
        .replace("Package check", "Rule hits")
        .replace(
            "</style>",
            "table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid #dfebef;padding:6px;text-align:left}</style>",
        );
    let (head, end) = template.split_once("<!--body-->").expect("static template");
    format!("{head}{body}{end}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::accounts::build::{a, acc_records};
    use crate::evtx::sample;

    const RULES: &str = r#"{"schema":"difiro.ev-rules/1","name":"lab <b>","version":"1","rules":[
        {"id":"ACC-NEW","level":"medium","logsource":{"product":"windows","service":"security"},
         "detection":{"sel":{"EventID":4720},"condition":"sel"}}]}"#;

    fn log(d: &sample::Dir) -> std::path::PathBuf {
        let mut sys = a(3, 4720, 2, &[("TargetUserName", "z")]);
        sys.channel = "System";
        let recs = acc_records(&[
            a(1, 4720, 0, &[("TargetUserName", "<script>")]),
            a(2, 4732, 1, &[("TargetUserName", "y")]),
            sys,
        ]);
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&recs));
        sample::write(d, "Security.evtx", &f)
    }

    #[test]
    fn same_input_gives_same_bytes_and_counts_add_up() {
        let d = sample::dir("hitreport");
        let l = log(&d);
        let r = sample::write(&d, "reguly.json", RULES.as_bytes());
        let one = write(&l, &r, &d.0.join("raport-1.html")).unwrap();
        let two = write(&l, &r, &d.0.join("raport-2.html")).unwrap();
        assert_eq!(one.schema, REPORT_SCHEMA);
        assert_eq!(one.report_sha256, two.report_sha256);
        let b1 = std::fs::read(d.0.join("raport-1.html")).unwrap();
        assert_eq!(b1, std::fs::read(d.0.join("raport-2.html")).unwrap());
        assert_eq!(hash(&b1), one.report_sha256);
        assert_eq!(b1.len(), one.report_size);
        assert_eq!(one.state, "ok");
        let inv = &one.matched.inventory;
        assert_eq!((inv.checked, inv.rejected, inv.skipped), (2, 0, 1));
        assert!(inv.sum_matches);
        let html = String::from_utf8(b1).unwrap();
        assert!(html.contains("Total matches the reconciliation: <b>yes</b>"));
        assert!(html.contains("<td>Security</td><td>2</td><td>0</td><td>1</td><td>1</td>"));
        assert!(html.contains("<td>System</td><td>0</td><td>1</td><td>0</td><td>0</td>"));
        assert!(html.contains("lab &lt;b&gt;"), "nazwa zestawu zakodowana");
        assert!(!html.contains("<script>"));
        assert!(!html.contains(&d.0.display().to_string()), "no path");
    }

    #[test]
    fn refuses_overwrite_other_names_and_unreadable_copies() {
        let d = sample::dir("hitreport-refuse");
        let l = log(&d);
        let r = sample::write(&d, "reguly.json", RULES.as_bytes());
        let taken = sample::write(&d, "jest.html", b"x");
        assert!(write(&l, &r, &taken).is_err());
        assert_eq!(std::fs::read(&taken).unwrap(), b"x");
        assert!(write(&l, &r, &d.0.join("raport.txt")).is_err());
        let junk = sample::write(&d, "zly.evtx", &[0u8; 8192]);
        let out = d.0.join("odrzucony.html");
        assert!(write(&junk, &r, &out).is_err());
        assert!(!out.exists());
        let bad_rules = sample::write(&d, "zle.json", b"{}");
        let out = d.0.join("bez-regul.html");
        assert!(write(&l, &bad_rules, &out).is_err());
        assert!(!out.exists());
    }
}
