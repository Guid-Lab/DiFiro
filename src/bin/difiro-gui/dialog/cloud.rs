//! Offline cloud observations. Optional comparison uses separate local copies.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, WM_CLOSE, WM_COMMAND, WM_INITDIALOG,
    Window,
};
use difiro::interface::cloud_state;
use std::ptr::null_mut;

const FILE: u16 = 501;
const EML: u16 = 506;
const COPY: u16 = 507;
const HTML: u16 = 502;
const SHA: u16 = 503;
const STATUS: u16 = 504;
const DETAILS: u16 = 505;
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 342];
const PROMPT: &str = "Give the attributes and tag (8 hex digits each), size and local bytes (decimal). Mark a missing value with -.";
const CHANGED: &str = "Data changed. Repeat the read or check.";

fn controls(add: kit::Add) {
    add(LABEL, 30, PLAIN, [8, 7, 504, 10], PROMPT);
    for (i, (id, name)) in [
        (FILE, "&Metadata"),
        (EML, "&EML copy"),
        (COPY, "&File copy"),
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
    add(BUTTON, READ, TAB | 1, [8, 116, 98, 16], "&Read");
    add(BUTTON, SAVE, TAB, [110, 116, 106, 16], "&Save new report");
    add(BUTTON, CHECK, TAB, [220, 116, 116, 16], "&Check report");
    add(BUTTON, BACK, TAB, [450, 116, 62, 16], "&Back");
    add(
        LABEL,
        34,
        PLAIN,
        [8, 139, 504, 10],
        "00400420:9000001A:1024:256   Optionally give separate local copies of the EML and the file (or - if there is no file).",
    );
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 154, 504, 10],
        "Reading does not save a report.",
    );
    add(EDIT, DETAILS, PANE, [8, 169, 504, 165], "");
}

fn evaluate(action: u16, [input, eml, copy, html, sha]: [String; 5]) -> (String, String) {
    let mut args = vec!["cloud-state".into(), input];
    if !eml.is_empty() || !copy.is_empty() {
        if eml.trim().is_empty() || copy.trim().is_empty() {
            return (
                "Specify the EML and the local file copy or -.".into(),
                String::new(),
            );
        }
        args.extend(["--compare".into(), eml, copy]);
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
    let r = cloud_state(&args);
    let status = match (r.code, action) {
        (0, CHECK) => "The report matches the input data.",
        (6, CHECK) => "The report matches the input data. Gaps or anomalies remain.",
        (0, SAVE) => "New report saved.",
        (6, SAVE) => "Report saved with gaps or anomalies.",
        (0, _) => "Fields read without saving a report.",
        (6, _) => "Read incomplete. Nothing saved.",
        (_, _) if r.report_error.is_some() => "Report write or check failed.",
        _ => "Check the metadata and copy paths.",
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
            kit::select_all_shortcut(window, &[FILE, EML, COPY, HTML, SHA, DETAILS]);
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
            (FILE | EML | COPY | HTML | SHA, EN_CHANGE) => (CHANGED.into(), String::new()),
            (action @ (READ | SAVE | CHECK), 0) => {
                let [Some(d), Some(e), Some(c), Some(h), Some(s)] =
                    [FILE, EML, COPY, HTML, SHA].map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [d, e, c, h, s])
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
    let title = format!("DiFiro   |   Sync traces   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: the aligned template outlives the modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), procedure, 0) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_no_write_on_read() {
        assert_eq!(kit::probe::layout(SIZE, controls), 18);
        let (status, details) = evaluate(
            READ,
            [
                "00400420:9000001A:1024:256".into(),
                String::new(),
                String::new(),
                "ignored.html".into(),
                String::new(),
            ],
        );
        assert!(status.ends_with("code 6") && details.contains("768 B"));
        assert!(
            evaluate(
                CHECK,
                [
                    "-:-:-:-".into(),
                    String::new(),
                    String::new(),
                    "a.html".into(),
                    "bad".into()
                ]
            )
            .0
            .contains("64")
        );
    }
}
