//! Anchored offline packages, with optional comparison.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, WM_CLOSE, WM_COMMAND, WM_INITDIALOG,
    Window,
};
use difiro::interface::chronology;
use std::ptr::null_mut;

const FILE: u16 = 501;
const ANCHOR: u16 = 506;
const OTHER_SHA: u16 = 508;
const SECOND: u16 = 507;
const SESSION: u16 = 509;
const INDEX: u16 = 510;
const ISSUE: u16 = 511;
const ISSUE_SHA: u16 = 512;
const RESPONSE: u16 = 513;
const FILTER: u16 = 514;
const HTML: u16 = 502;
const SHA: u16 = 503;
const STATUS: u16 = 504;
const DETAILS: u16 = 505;
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 360];
const PROMPT: &str = "Specify a package and its manifest checksum. A second package from the same case and computer is optional.";
const CHANGED: &str = "Data changed. Repeat the read or check.";

fn controls(add: kit::Add) {
    add(LABEL, 30, PLAIN, [8, 7, 504, 10], PROMPT);
    for (i, (id, name)) in [
        (FILE, "Package &1"),
        (ANCHOR, "Package 1 SHA-256"),
        (SECOND, "Package &2"),
        (OTHER_SHA, "Package 2 SHA-256"),
        (SESSION, "Session (optional)"),
        (INDEX, "Index SHA-256"),
        (ISSUE, "Handover entry"),
        (ISSUE_SHA, "Entry SHA-256"),
        (RESPONSE, "Decision SHA-256"),
        (FILTER, "&Filter (optional)"),
        (HTML, "&HTML report"),
        (SHA, "Report SHA-2&56"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 22 + i as u16 * 18;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 79, 10], name);
        add(EDIT, id, FIELD, [90, y, 422, 13], "");
    }
    add(BUTTON, READ, TAB | 1, [8, 242, 98, 16], "&Read");
    add(BUTTON, SAVE, TAB, [110, 242, 106, 16], "&Save new report");
    add(BUTTON, CHECK, TAB, [220, 242, 116, 16], "&Check report");
    add(BUTTON, BACK, TAB, [450, 242, 62, 16], "&Back");
    add(
        LABEL,
        34,
        PLAIN,
        [8, 265, 504, 10],
        "Filter e.g. stream=System,role=event. Available roles · event, written, observed, logging_gap.",
    );
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 280, 504, 10],
        "Reading does not save a report.",
    );
    add(EDIT, DETAILS, PANE, [8, 295, 504, 57], "");
}

fn evaluate(
    action: u16,
    [
        input,
        anchor,
        second,
        other,
        session,
        index,
        issue,
        pin,
        decision,
        filter,
        html,
        sha,
    ]: [String; 12],
) -> (String, String) {
    let mut args = vec!["timeline".into(), input, anchor];
    if !second.is_empty() || !other.is_empty() {
        args.extend(["--with".into(), second, other]);
    }
    if [&session, &index, &issue, &pin, &decision]
        .into_iter()
        .any(|s| !s.is_empty())
    {
        args.extend(["--chain".into(), session, index, issue, pin]);
        if !decision.is_empty() {
            args.extend(["--response".into(), decision]);
        }
    }
    if !filter.is_empty() {
        args.extend(["--filter".into(), filter]);
    }
    match action {
        READ if !sha.is_empty() => {
            return (
                "A checksum is entered. Select Check report.".into(),
                String::new(),
            );
        }
        READ => (),
        SAVE if !sha.is_empty() => {
            return (
                "Remove the checksum before saving a new report.".into(),
                String::new(),
            );
        }
        SAVE | CHECK if html.trim().is_empty() => {
            return ("Give the HTML report path.".into(), String::new());
        }
        SAVE => args.extend(["--html".into(), html]),
        CHECK if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) => {
            args.extend(["--check".into(), html, sha])
        }
        _ => {
            return (
                "The check requires 64 hexadecimal SHA-256 characters.".into(),
                String::new(),
            );
        }
    }
    let r = chronology(&args);
    let status = match (r.code, action) {
        (0, CHECK) => "The report matches the input data.",
        (6, CHECK) => "The report matches the input data. Gaps or anomalies remain.",
        (0, SAVE) => "New report saved.",
        (6, SAVE) => "Report saved with gaps or anomalies.",
        (0, _) => "Fields read without saving a report.",
        (6, _) => "Read incomplete. Nothing saved.",
        (_, _) if r.report_error.is_some() => "Report write or check failed.",
        _ => "Check the filter, packages and manifest checksums.",
    };
    let mut lines = Vec::new();
    if let Some(error) = r.report_error.or(r.error) {
        lines.push(error);
    }
    if let (Some(page), Some(manifest)) = (r.report_sha256, r.report_manifest_sha256) {
        lines.push(format!(
            "Report SHA-256 · {page}\nManifest SHA-256 · {manifest}"
        ));
    }
    if let Some(result) = r.result {
        lines.push(result.summary());
    }
    (
        format!("{status}   ·   code {}", r.code),
        lines.join("\n\n").replace('\n', "\r\n"),
    )
}

fn end(window: Window, code: isize) {
    // SAFETY: only called from the modal callback on its own UI thread.
    unsafe {
        EndDialog(window, code);
    }
}

fn handle(window: Window, message: u32, w: usize) -> isize {
    let form = Form(window);
    let (status, details) = match message {
        WM_INITDIALOG => {
            if !kit::screen_fits(window, controls) {
                end(window, 3);
                return 1;
            }
            kit::select_all_shortcut(
                window,
                &[
                    FILE, ANCHOR, SECOND, OTHER_SHA, SESSION, INDEX, ISSUE, ISSUE_SHA, RESPONSE,
                    FILTER, HTML, SHA, DETAILS,
                ],
            );
            return 1;
        }
        WM_CLOSE => {
            end(window, 1);
            return 1;
        }
        WM_COMMAND => match (w as u16, (w >> 16) as u16) {
            (BACK, 0) => {
                end(window, 1);
                return 1;
            }
            (
                FILE | ANCHOR | SECOND | OTHER_SHA | SESSION | INDEX | ISSUE | ISSUE_SHA | RESPONSE
                | FILTER | HTML | SHA,
                EN_CHANGE,
            ) => (CHANGED.into(), String::new()),
            (action @ (READ | SAVE | CHECK), 0) => {
                let [
                    Some(d),
                    Some(e),
                    Some(c),
                    Some(o),
                    Some(a),
                    Some(b),
                    Some(i),
                    Some(j),
                    Some(k),
                    Some(f),
                    Some(h),
                    Some(s),
                ] = [
                    FILE, ANCHOR, SECOND, OTHER_SHA, SESSION, INDEX, ISSUE, ISSUE_SHA, RESPONSE,
                    FILTER, HTML, SHA,
                ]
                .map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [d, e, c, o, a, b, i, j, k, f, h, s])
            }
            _ => return 0,
        },
        _ => return 0,
    };
    if !form.put(DETAILS, &details) || !form.put(STATUS, &status) {
        end(window, 3);
    }
    1
}

unsafe extern "system" fn procedure(window: Window, message: u32, w: usize, _l: isize) -> isize {
    std::panic::catch_unwind(|| handle(window, message, w)).unwrap_or_else(|_| {
        end(window, 3);
        1
    })
}

pub(super) fn ask() -> bool {
    let title = format!("DiFiro   |   Combined timeline   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: the aligned template outlives the modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), procedure, 0) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_missing_anchor() {
        assert_eq!(kit::probe::layout(SIZE, controls), 32);
        let (status, _) = evaluate(
            READ,
            [
                "test".into(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                "ignored.html".into(),
                String::new(),
            ],
        );
        assert!(status.ends_with("code 64"));
    }
}
