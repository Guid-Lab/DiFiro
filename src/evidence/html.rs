//! UI-28. The readable report of a collection. The JSON files hold every row.
use super::originals::{self, Original, Sum};
use super::{Item, Start, State};
use crate::category;
use crate::grid::Grid;
use crate::report::escape;
use std::fmt::Write;

/// Rows of one table in the report.
const ROWS: usize = 500;

const STYLE: &str = "body{font:14px/1.45 'Segoe UI',sans-serif;color:#241930;margin:0;background:#fff}\
header{background:#1d142a;color:#fff;padding:20px 28px;border-bottom:4px solid #ff762e}\
header h1{margin:0;font-size:22px;font-weight:600}header p{margin:4px 0 0;color:#e6dfe8}\
main{padding:16px 28px 40px}h2{font-size:18px;margin:32px 0 4px}h3{font-size:15px;margin:18px 0 6px}\
p{margin:4px 0}.about{color:#685a70}.wide{overflow-x:auto}\
table{border-collapse:collapse;font-size:13px}th,td{border:1px solid #d6c9ca;padding:3px 8px;text-align:left;vertical-align:top;max-width:520px;overflow-wrap:anywhere}\
th{background:#fff8ef;font-weight:600;white-space:nowrap}.partial{background:#fff2ca}.failed{background:#fce7e7}.none{background:#f3f3f3}.line{white-space:nowrap}";

pub struct Page {
    start: Start,
    body: String,
}

fn facts(out: &mut String, rows: &[(&str, &str)]) {
    out.push_str("<table>");
    for (name, value) in rows {
        let _ = write!(
            out,
            "<tr><th scope=row>{}</th><td>{}</td></tr>",
            escape(name),
            escape(value)
        );
    }
    out.push_str("</table>");
}

fn title(id: &str) -> &str {
    category::find(id).map_or(id, |c| c.title)
}

fn class(state: State) -> &'static str {
    match state {
        State::Collected => "",
        State::Partial => "partial",
        State::Failed => "failed",
        State::NotCollected => "none",
    }
}

fn copies(out: &mut String, all: &[Original]) {
    let _ = write!(
        out,
        "<h2 id=originals>Original files</h2><p class=partial>{}</p>",
        escape(originals::WARNING)
    );
    if all.is_empty() {
        out.push_str("<p>No entries</p>");
        return;
    }
    out.push_str("<table><tr><th>Category<th>Copies<th>Bytes<th>Not copied</tr>");
    for (id, sum) in originals::sums(all) {
        let Sum {
            copies,
            bytes,
            missing,
        } = sum;
        let class = if missing > 0 { "partial" } else { "" };
        let _ = write!(
            out,
            "<tr class=\"{class}\"><td>{}<td>{copies}<td>{bytes}<td>{missing}</tr>",
            escape(title(id)),
        );
    }
    out.push_str(
        "</table><h3>Files</h3><div class=wide><table><tr><th>Source<th>Result<th>Details<th>Saved as<th>Bytes<th>Modified<th>Method<th>Table read from the copy<th>SHA-256</tr>",
    );
    // A file that is missing or has a note matters more than a plain copy.
    let mut ordered: Vec<_> = all.iter().collect();
    ordered.sort_by_key(|o| (o.file.is_some(), o.detail.is_empty()));
    for o in ordered.into_iter().take(ROWS) {
        let (name, bytes, sha256) = o
            .file
            .as_ref()
            .map_or(("None", "None".into(), "None"), |f| {
                (&*f.name, f.bytes.to_string(), &*f.sha256)
            });
        let detail = match &*o.detail {
            "" => "None",
            detail => detail,
        };
        let _ = write!(
            out,
            "<tr class=\"{}\"><td>{}<td class=line>{}<td>{}<td>{}<td class=line>{bytes}<td class=line>{}<td class=line>{}<td>{}<td>{}</tr>",
            class(o.state),
            escape(&o.source),
            o.state.title(),
            escape(detail),
            escape(name),
            escape(o.modified_utc.as_deref().unwrap_or("None")),
            o.method.map_or("None", originals::Method::title),
            if o.table { "Yes" } else { "No" },
            escape(sha256),
        );
    }
    out.push_str("</table></div>");
    if all.len() > ROWS {
        let _ = write!(
            out,
            "<p class=about>The first {ROWS} of {} files. All of them are in index.json.</p>",
            all.len()
        );
    }
}

impl Page {
    pub fn new(start: &Start) -> Self {
        Self {
            start: start.clone(),
            body: String::new(),
        }
    }

    pub fn category(&mut self, id: &str, grids: &[Grid]) {
        let out = &mut self.body;
        let about = category::find(id).map_or("", |c| c.about);
        let _ = write!(
            out,
            "<h2 id=\"{0}\">{1}</h2><p class=about>{2}</p>",
            escape(id),
            escape(title(id)),
            escape(about)
        );
        if let Some(scope) = self.start.scopes.get(id) {
            let _ = write!(out, "<p>Read only: {}</p>", escape(scope));
        }
        for grid in grids {
            if grids.len() > 1 {
                let _ = write!(out, "<h3>{}</h3>", escape(grid.title));
            }
            for line in grid.unread.iter().chain(&grid.notes) {
                let _ = write!(out, "<p class=partial>{}</p>", escape(line));
            }
            let total = grid.rows.len();
            if total == 0 {
                out.push_str("<p>No entries</p>");
                continue;
            }
            out.push_str("<div class=wide><table><tr>");
            for column in &grid.columns {
                let _ = write!(out, "<th scope=col>{}</th>", escape(column.name));
            }
            out.push_str("</tr>");
            for row in grid.rows.iter().take(ROWS) {
                if row.heading {
                    let (wide, name) = (row.cells.len(), escape(&row.cells[0].text));
                    let _ = write!(out, "<tr><th colspan={wide}>{name}</th></tr>");
                    continue;
                }
                out.push_str("<tr>");
                for cell in &row.cells {
                    let _ = write!(out, "<td>{}</td>", escape(&cell.explained()));
                }
                out.push_str("</tr>");
            }
            out.push_str("</table></div>");
            if total > ROWS {
                let _ = write!(
                    out,
                    "<p class=about>The first {ROWS} of {total} rows. All retained rows are in reports/{}.json.</p>",
                    escape(id)
                );
            }
        }
    }

    pub fn finish(
        self,
        items: &[Item],
        originals: &[Original],
        finished_utc: &str,
        stopped: bool,
    ) -> String {
        let s = &self.start;
        let case = escape(&s.case_id);
        let mut out = format!(
            "<!doctype html><html lang=en><head><meta charset=utf-8>\
             <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
             <title>DiFiro report {case}</title><style>{STYLE}</style></head><body>\
             <header><h1>DiFiro collection report</h1><p>Case {case} \u{b7} {}</p></header><main>",
            escape(&s.session)
        );
        if !s.planned.is_empty() {
            let _ = write!(
                out,
                "<p class=partial>Planned, not collected: {}</p>",
                escape(&s.planned.join(", "))
            );
        }
        if stopped {
            out.push_str(
                "<p class=partial>The operator stopped the collection. The report is incomplete.</p>",
            );
        }
        facts(
            &mut out,
            &[
                ("Case", &s.case_id),
                ("Operator", &s.operator),
                ("Computer", &s.computer),
                ("Rights", &s.rights),
                ("Profile", &super::profile_title(&s.profile)),
                (
                    "Original files",
                    if s.originals { "Saved" } else { "Not saved" },
                ),
                ("Started", &s.started_utc),
                ("Finished", finished_utc),
                ("Program", &format!("DiFiro {}", s.program_version)),
                ("Program SHA-256", &s.program_sha256),
                ("Profile rules file", super::PROFILE_FILE),
                ("Profile revision", &s.profile_revision.to_string()),
                ("Profile rules SHA-256", &s.profile_sha256),
            ],
        );
        out.push_str(
            "<h2>Result</h2><div class=wide><table><tr><th>Category<th>Result<th>Details<th>Read<th>Bytes<th>SHA-256</tr>",
        );
        for i in items {
            let class = class(i.state);
            let (bytes, sha256) = i.file.as_ref().map_or(("None".into(), "None"), |f| {
                (f.bytes.to_string(), &*f.sha256)
            });
            let detail = match &*i.detail {
                "" => "None",
                detail => detail,
            };
            let _ = write!(
                out,
                "<tr class=\"{class}\"><td>{}<td>{}<td>{}<td>{}<td>{bytes}<td>{sha256}</tr>",
                escape(title(&i.category)),
                i.state.title(),
                escape(detail),
                escape(i.finished_utc.as_deref().unwrap_or("Not collected")),
            );
        }
        out.push_str("</table></div>");
        if s.originals {
            copies(&mut out, originals);
        }
        out.push_str(&self.body);
        out.push_str("</main></body></html>");
        out
    }
}
