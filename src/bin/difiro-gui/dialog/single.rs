//! REP-02. Create or replay a single offline report.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, WM_CLOSE, WM_COMMAND, WM_INITDIALOG,
    Window,
};
use difiro::interface::copy_report;
use std::ptr::null_mut;

const FILE: u16 = 501;
const ANCHOR: u16 = 506;
const HTML: u16 = 502;
const SHA: u16 = 503;
const STATUS: u16 = 504;
const DETAILS: u16 = 505;

const SAVE: u16 = 11;
const CHECK: u16 = 12;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [492, 248];

fn controls(add: kit::Add) {
    add(
        LABEL,
        30,
        PLAIN,
        [8, 7, 476, 10],
        "Specify a package and its manifest checksum. The report and report record (.html.json) will be created next to the package.",
    );
    for (i, (id, name)) in [
        (FILE, "&Package"),
        (ANCHOR, "Manifest SHA-256"),
        (HTML, "&HTML report"),
        (SHA, "Report record SHA-256"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 22 + i as u16 * 18;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 82, 10], name);
        add(EDIT, id, FIELD, [94, y, 390, 13], "");
    }
    add(BUTTON, SAVE, TAB, [8, 98, 106, 16], "&Save new report");
    add(BUTTON, CHECK, TAB, [118, 98, 116, 16], "&Check report");
    add(BUTTON, BACK, TAB, [422, 98, 62, 16], "&Back");
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 121, 476, 10],
        "To check, enter the report record checksum kept separately.",
    );
    add(EDIT, DETAILS, PANE, [8, 136, 476, 104], "");
}

fn evaluate(action: u16, [dir, anchor, page, pin]: [String; 4]) -> (String, String) {
    let mut args = vec!["copy-report".into(), dir, anchor];
    match action {
        SAVE if pin.is_empty() => args.extend(["--html".into(), page]),
        CHECK => args.extend(["--check".into(), page, pin]),
        _ => {
            return (
                "Remove the report record checksum before saving a new report.".into(),
                String::new(),
            );
        }
    }
    let r = copy_report(&args);
    let note = r.report_note.map_or(String::new(), |n| format!("\r\n{n}"));
    let status = match (r.code, action) {
        (6, SAVE) => "Report saved. Keep the report record checksum separately.",
        (6, CHECK) => "A matching report was reproduced. Origin of the original unconfirmed.",
        (64, _) => "Check the paths and required SHA-256 checksums.",
        _ => "The operation failed.",
    };
    let details = match (r.result, r.report_manifest_sha256) {
        (Some(m), Some(pin)) => format!(
            "Report record SHA-256 · {pin}\r\nHTML SHA-256 · {}\r\nSource · {} · {} B · {}\r\nCollector · {} · {}\r\nGenerator · {} · {}\r\nCheck time (ns since Unix epoch) · {}\r\nScope · {}. Original unconfirmed.{note}",
            m.html_sha256,
            m.source_id,
            m.bytes,
            m.source_sha256,
            m.collector_version,
            m.collector_sha256,
            m.generator_version,
            m.generator_sha256,
            m.checked_unix_ns,
            m.scope
        ),
        _ => r.error.unwrap_or_default(),
    };
    (format!("{status}   ·   code {}", r.code), details)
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
            kit::select_all_shortcut(window, &[FILE, ANCHOR, HTML, SHA, DETAILS]);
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
            (FILE | ANCHOR | HTML | SHA, EN_CHANGE) => {
                ("Data changed. Repeat the check.".into(), String::new())
            }
            (action @ (SAVE | CHECK), 0) => {
                let [Some(d), Some(a), Some(p), Some(h)] =
                    [FILE, ANCHOR, HTML, SHA].map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [d, a, p, h])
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
    let title = format!("DiFiro   |   Copy report   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: the aligned template outlives the modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), procedure, 0) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_missing_pin() {
        assert_eq!(kit::probe::layout(SIZE, controls), 14);
        assert!(
            evaluate(
                CHECK,
                ["x".into(), "a".repeat(64), "r.html".into(), String::new()]
            )
            .0
            .ends_with("code 64")
        );
        assert!(
            evaluate(
                SAVE,
                ["x".into(), "a".repeat(64), "r.html".into(), "b".repeat(64)]
            )
            .0
            .contains("Remove")
        );
    }
}
