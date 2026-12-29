//! Native scope preview, report and binding to a new session plan.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, WM_CLOSE, WM_COMMAND, WM_INITDIALOG,
    Window,
};
use std::ptr::null_mut;
const FIELDS: [u16; 8] = [501, 506, 502, 503, 507, 508, 509, 510];
const STATUS: u16 = 504;
const DETAILS: u16 = 505;
const SIZE: [u16; 2] = [520, 344];
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const BIND: u16 = 13;
fn controls(add: kit::Add) {
    add(
        LABEL,
        30,
        PLAIN,
        [8, 7, 504, 10],
        "Select quick, incident (default) or full. The preview does not start collection.",
    );
    for (i, (id, name)) in FIELDS
        .into_iter()
        .zip([
            "&Definition JSON",
            "&Profile",
            "&HTML report",
            "Report SHA-256",
            "Definition SHA-256",
            "&Execution plan",
            "Plan SHA-256",
            "&New plan",
        ])
        .enumerate()
    {
        let y = 22 + i as u16 * 18;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 86, 10], name);
        add(EDIT, id, FIELD, [98, y, 414, 13], "");
    }
    add(BUTTON, READ, TAB | 1, [8, 170, 90, 16], "P&review");
    add(BUTTON, SAVE, TAB, [102, 170, 100, 16], "&Save HTML");
    add(BUTTON, CHECK, TAB, [206, 170, 100, 16], "&Check HTML");
    add(
        BUTTON,
        BIND,
        TAB,
        [310, 170, 126, 16],
        "&Create plan with profile",
    );
    add(BUTTON, 2, TAB, [440, 170, 72, 16], "Back");
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 192, 504, 10],
        "The last four fields are used to create a new plan. Check it in the collection window.",
    );
    add(EDIT, DETAILS, PANE, [8, 208, 504, 128], "");
}

fn evaluate(
    action: u16,
    [file, choice, html, sha, pin, plan, expected, out]: [String; 8],
) -> (String, String) {
    let mut args = vec!["scope".into(), file];
    if !choice.is_empty() {
        if !matches!(choice.as_str(), "quick" | "incident" | "full") {
            return (
                "Enter quick, incident or full.   ·   code 64".into(),
                String::new(),
            );
        }
        args.push(choice);
    }
    match action {
        READ => (),
        SAVE if sha.is_empty() => args.extend(["--html".into(), html]),
        CHECK => args.extend(["--check".into(), html, sha]),
        BIND => args.extend(["--bind".into(), pin, plan, expected, out]),
        _ => {
            return (
                "Remove the report checksum before saving.   ·   code 64".into(),
                String::new(),
            );
        }
    }
    let r = difiro::interface::scope(&args);
    let status = match (action, r.code) {
        (READ, 6) => "Scope without data acquisition.",
        (SAVE, 6) => "Plan report saved.",
        (CHECK, 6) => "The report matches the planned scope.",
        (BIND, 6) => "Plan created. Check the list of actions before starting the session.",
        _ => "Operation not performed.",
    };
    let mut body = r.report_error.or(r.error).unwrap_or_default();
    if let Some(page) = r.report_sha256 {
        body.push_str(&format!(
            "Report SHA-256 · {page}\nManifest SHA-256 · {}\n",
            r.report_manifest_sha256.unwrap_or_default()
        ));
    }
    if r.code == 6
        && let Some(s) = r.result
    {
        body.push_str(&s.summary());
    }
    (
        format!("{status}   ·   code {}", r.code),
        body.replace('\n', "\r\n"),
    )
}
fn end(window: Window, code: isize) {
    // SAFETY: modal callback on its own thread.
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
            kit::select_all_shortcut(window, &[501, 506, 502, 503, 507, 508, 509, 510, DETAILS]);
            return 1;
        }
        WM_CLOSE => {
            end(window, 1);
            return 1;
        }
        WM_COMMAND => match (w as u16, (w >> 16) as u16) {
            (2, 0) => {
                end(window, 1);
                return 1;
            }
            (id, EN_CHANGE) if FIELDS.contains(&id) => (
                "Repeat the check after changing the data.".into(),
                String::new(),
            ),
            (action @ (READ | SAVE | CHECK | BIND), 0) => {
                let [
                    Some(a),
                    Some(b),
                    Some(c),
                    Some(d),
                    Some(e),
                    Some(f),
                    Some(g),
                    Some(h),
                ] = FIELDS.map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [a, b, c, d, e, f, g, h])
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
    let title = format!("DiFiro   |   Collection profiles   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: aligned template lives for the full modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), procedure, 0) == 1 }
}
#[test]
fn scope_layout_and_invalid_choice() {
    assert_eq!(kit::probe::layout(SIZE, controls), 24);
    let mut fields = FIELDS.map(|_| String::new());
    fields[1] = "--bind".into();
    assert!(evaluate(READ, fields).0.ends_with("code 64"));
}
