//! Native offline indicator set inspector.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, WM_CLOSE, WM_COMMAND, WM_INITDIALOG,
    Window,
};
use std::ptr::null_mut;
const FIELDS: [u16; 14] = [
    501, 502, 503, 506, 507, 508, 509, 510, 511, 512, 513, 514, 515, 516,
];
const STATUS: u16 = 504;
const DETAILS: u16 = 505;
const SIZE: [u16; 2] = [476, 336];
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const EDIT_RULE: u16 = 13;
const ARCHIVE: u16 = 14;
const RESTORE: u16 = 15;
const COMPARE: u16 = 16;
const COMPARE_HTML: u16 = 17;
const COMPARE_CHECK: u16 = 18;
const TEXT: u16 = 19;
const TEXT_HTML: u16 = 20;
const TEXT_CHECK: u16 = 21;
const SCORE: u16 = 22;
const SCORE_HTML: u16 = 23;
const SCORE_CHECK: u16 = 24;
const LIST: u16 = 25;
const LIST_HTML: u16 = 26;
const LIST_CHECK: u16 = 27;
fn controls(add: kit::Add) {
    for (i, (id, name)) in FIELDS[..12]
        .iter()
        .copied()
        .zip([
            "JSON &rule set",
            "&HTML report",
            "Report SHA-256",
            "Rule set SHA-256",
            "New &version",
            "Rule &ID",
            "New va&lue",
            "&New JSON file",
            "E&xceptions JSON",
            "Pac&kage folder",
            "Manifest SHA-256",
            "Copy or inventory JSON",
        ])
        .enumerate()
    {
        let y = 6 + i as u16 * 15;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 86, 10], name);
        add(EDIT, id, FIELD, [98, y, 370, 13], "");
    }
    add(BUTTON, READ, TAB | 1, [8, 188, 80, 16], "P&review");
    add(BUTTON, SAVE, TAB, [92, 188, 86, 16], "S&ave HTML");
    add(BUTTON, CHECK, TAB, [182, 188, 90, 16], "&Check HTML");
    add(
        BUTTON,
        EDIT_RULE,
        TAB,
        [276, 188, 112, 16],
        "Save rule c&hange",
    );
    add(BUTTON, 2, TAB, [392, 188, 76, 16], "Back");
    add(BUTTON, ARCHIVE, TAB, [8, 207, 112, 16], "Save &package");
    add(
        BUTTON,
        RESTORE,
        TAB,
        [124, 207, 112, 16],
        "Re&store package",
    );
    add(BUTTON, COMPARE, TAB, [240, 207, 86, 16], "Compare c&opy");
    add(BUTTON, COMPARE_HTML, TAB, [330, 207, 66, 16], "Copy HTML");
    add(
        BUTTON,
        COMPARE_CHECK,
        TAB,
        [400, 207, 68, 16],
        "Check result",
    );
    add(
        LABEL,
        30,
        PLAIN,
        [8, 229, 151, 10],
        "Buffer limit in B (up to 73728)",
    );
    add(EDIT, FIELDS[12], FIELD, [162, 227, 74, 13], "");
    add(BUTTON, TEXT, TAB, [240, 226, 86, 16], "Compare t&ext");
    add(BUTTON, TEXT_HTML, TAB, [330, 226, 66, 16], "Text HTML");
    add(BUTTON, TEXT_CHECK, TAB, [400, 226, 68, 16], "Check text");
    add(
        LABEL,
        31,
        PLAIN,
        [8, 248, 151, 10],
        "Exceptions · Unix UTC time (s)",
    );
    add(EDIT, FIELDS[13], FIELD, [162, 246, 74, 13], "");
    add(BUTTON, SCORE, TAB, [240, 245, 86, 16], "Assess copy");
    add(
        BUTTON,
        SCORE_HTML,
        TAB,
        [330, 245, 66, 16],
        "Assessment HTML",
    );
    add(
        BUTTON,
        SCORE_CHECK,
        TAB,
        [400, 245, 68, 16],
        "Check assessment",
    );
    add(
        LABEL,
        32,
        PLAIN,
        [8, 268, 226, 10],
        "The inventory requires UTC time and names next to the JSON file.",
    );
    add(BUTTON, LIST, TAB, [240, 264, 86, 16], "Reconcile inventory");
    add(BUTTON, LIST_HTML, TAB, [330, 264, 66, 16], "Inventory HTML");
    add(
        BUTTON,
        LIST_CHECK,
        TAB,
        [400, 264, 68, 16],
        "Check inventory",
    );
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 285, 460, 10],
        "Assessment requires a package, manifest checksum and copy. Empty time means assessment before exceptions.",
    );
    add(EDIT, DETAILS, PANE, [8, 297, 460, 31], "");
}
fn evaluate(
    action: u16,
    [
        file,
        html,
        sha,
        pin,
        version,
        id,
        value,
        out,
        exceptions,
        dir,
        anchor,
        copy,
        budget,
        at,
    ]: [String; 14],
) -> (String, String) {
    if matches!(
        action,
        COMPARE
            | COMPARE_HTML
            | COMPARE_CHECK
            | TEXT
            | TEXT_HTML
            | TEXT_CHECK
            | SCORE
            | SCORE_HTML
            | SCORE_CHECK
            | LIST
            | LIST_HTML
            | LIST_CHECK
    ) {
        let text = matches!(action, TEXT | TEXT_HTML | TEXT_CHECK);
        let score = matches!(action, SCORE | SCORE_HTML | SCORE_CHECK);
        let list = matches!(action, LIST | LIST_HTML | LIST_CHECK);
        let mut args = if list {
            vec!["indicator-account".into(), dir, anchor, copy]
        } else if score {
            vec!["indicator-score".into(), dir, anchor, copy]
        } else if text {
            vec!["indicator-text".into(), dir, anchor, copy, id]
        } else {
            vec!["indicator-compare".into(), dir, anchor, copy]
        };
        let filtered = (score || list) && !at.is_empty();
        if filtered {
            args.extend(["--at-unix".into(), at]);
        }
        if (text || score || list) && !budget.is_empty() {
            args.extend(["--buffer-bytes".into(), budget]);
        }
        if matches!(
            action,
            COMPARE_CHECK | TEXT_CHECK | SCORE_CHECK | LIST_CHECK
        ) {
            args.extend(["--check".into(), html, sha]);
        } else if matches!(action, COMPARE_HTML | TEXT_HTML | SCORE_HTML | LIST_HTML) {
            if !sha.is_empty() {
                return (
                    "Remove the report checksum before saving.   ·   code 64".into(),
                    String::new(),
                );
            }
            args.extend(["--html".into(), html]);
        }
        macro_rules! result_fields {
            ($r:expr) => {{
                let r = $r;
                (
                    r.code,
                    r.report_sha256,
                    r.report_error.or(r.error),
                    r.result.map(|m| m.summary()),
                )
            }};
        }
        let (code, page, err, summary) = if list {
            result_fields!(difiro::interface::indicator_account(&args))
        } else if score {
            result_fields!(difiro::interface::indicator_score(&args))
        } else if text {
            result_fields!(difiro::interface::indicator_text(&args))
        } else {
            result_fields!(difiro::interface::indicator_compare(&args))
        };
        let status = match (code, action) {
            (0, COMPARE_HTML | TEXT_HTML | SCORE_HTML | LIST_HTML) => "Compared and saved HTML.",
            (0, COMPARE_CHECK | TEXT_CHECK | SCORE_CHECK | LIST_CHECK) => {
                "Compared and confirmed that the HTML matches."
            }
            (0, LIST) => "The whole inventory assessed.",
            (6, LIST_HTML) => "Incomplete inventory assessment. HTML saved.",
            (6, LIST_CHECK) => "The report matches, inventory assessment incomplete.",
            (6, LIST) => "Incomplete inventory assessment.",
            (6, TEXT_HTML | SCORE_HTML) => "File not checked. The reason is saved in HTML.",
            (6, TEXT_CHECK | SCORE_CHECK) => "File not checked. The skip report matches.",
            (6, _) => "File not checked.",
            (0, SCORE) if filtered => "Copy assessed with exceptions.",
            (0, SCORE) => "Copy assessed before exceptions.",
            (0, TEXT) => "Text compared.",
            (0, _) => "Name and checksum compared.",
            _ => "Operation not performed.",
        };
        let mut body = err.unwrap_or_default();
        if matches!(code, 0 | 6)
            && let Some(summary) = summary
        {
            if let Some(page) = page {
                body.push_str(&format!("Report SHA-256 · {page}\n"));
            }
            body.push_str(&summary);
        }
        return (
            format!("{status}   ·   code {code}"),
            body.replace('\n', "\r\n"),
        );
    }
    if matches!(action, ARCHIVE | RESTORE) {
        let args = if action == ARCHIVE {
            if !anchor.is_empty() {
                return (
                    "Remove the manifest checksum before saving.   ·   code 64".into(),
                    String::new(),
                );
            }
            vec!["indicator-save".into(), file, exceptions, dir]
        } else {
            vec!["indicator-restore".into(), dir, anchor]
        };
        let r = difiro::interface::indicator_archive(&args);
        let status = match (action, r.code) {
            (ARCHIVE, 0) => "Package saved. Keep the manifest checksum separately.",
            (RESTORE, 0) => "Definitions matching the given checksum restored.",
            _ => "Operation not performed.",
        };
        let body = r
            .result
            .map(|a| a.summary())
            .or(r.error)
            .unwrap_or_default();
        return (
            format!("{status}   ·   code {}", r.code),
            body.replace('\n', "\r\n"),
        );
    }
    let mut args = vec!["indicator-check".into(), file.clone()];
    match action {
        READ => (),
        EDIT_RULE => args = vec!["indicator-edit".into(), file, pin, version, id, value, out],
        SAVE if sha.is_empty() => args.extend(["--html".into(), html]),
        CHECK => args.extend(["--check".into(), html, sha]),
        _ => {
            return (
                "Remove the report checksum before saving.   ·   code 64".into(),
                String::new(),
            );
        }
    }
    let r = if action == EDIT_RULE {
        difiro::interface::indicator_edit(&args)
    } else {
        difiro::interface::indicator_check(&args)
    };
    let status = match (action, r.code) {
        (EDIT_RULE, 0) => "New version saved. The original is unchanged.",
        (READ, 0) => "Format is valid.",
        (SAVE, 0) => "Report saved.",
        (CHECK, 0) => "The report matches the rule set and the given checksum.",
        _ => "Operation not performed.",
    };
    let mut body = r.report_error.or(r.error).unwrap_or_default();
    if let Some(page) = r.report_sha256 {
        body.push_str(&format!(
            "Report SHA-256 · {page}\nManifest SHA-256 · {}\n",
            r.report_manifest_sha256.unwrap_or_default()
        ));
    }
    if r.code == 0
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
            kit::select_all_shortcut(
                window,
                &[
                    501, 502, 503, 506, 507, 508, 509, 510, 511, 512, 513, 514, 515, 516, DETAILS,
                ],
            );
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
            (
                action @ (READ | SAVE | CHECK | EDIT_RULE | ARCHIVE | RESTORE | COMPARE
                | COMPARE_HTML | COMPARE_CHECK | TEXT | TEXT_HTML | TEXT_CHECK | SCORE
                | SCORE_HTML | SCORE_CHECK | LIST | LIST_HTML | LIST_CHECK),
                0,
            ) => {
                let [
                    Some(a),
                    Some(b),
                    Some(c),
                    Some(d),
                    Some(e),
                    Some(f),
                    Some(g),
                    Some(h),
                    Some(i),
                    Some(j),
                    Some(k),
                    Some(l),
                    Some(m),
                    Some(n),
                ] = FIELDS.map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [a, b, c, d, e, f, g, h, i, j, k, l, m, n])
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
    let title = format!("DiFiro   |   Indicators   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: aligned template lives for the full modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), procedure, 0) == 1 }
}
#[test]
fn indicators_layout_and_invalid_request() {
    assert_eq!(kit::probe::layout(SIZE, controls), 50);
    assert!(
        evaluate(CHECK, FIELDS.map(|_| String::new()))
            .0
            .ends_with("code 64")
    );
}

#[test]
fn text_requires_rule_and_refuses_stale_digest() {
    let mut fields = FIELDS.map(|_| String::new());
    fields[9] = "archive".into();
    fields[10] = "0".repeat(64);
    fields[11] = "copy".into();
    assert!(evaluate(TEXT, fields.clone()).0.ends_with("code 64"));
    fields[5] = "lab-text".into();
    fields[2] = "stale".into();
    assert!(evaluate(TEXT_HTML, fields).0.ends_with("code 64"));
}

#[test]
fn score_refuses_invalid_budget_and_stale_digest() {
    let mut fields = FIELDS.map(|_| String::new());
    fields[9] = "archive".into();
    fields[10] = "0".repeat(64);
    fields[11] = "copy".into();
    fields[12] = "73729".into();
    assert!(evaluate(SCORE, fields.clone()).0.ends_with("code 64"));
    fields[12].clear();
    fields[1] = "report.html".into();
    fields[2] = "stale".into();
    assert!(evaluate(SCORE_HTML, fields.clone()).0.ends_with("code 64"));
    assert!(evaluate(SCORE_CHECK, fields).0.ends_with("code 64"));
}

#[test]
fn score_requires_canonical_time() {
    let mut fields = FIELDS.map(|_| String::new());
    fields[9] = "archive".into();
    fields[10] = "0".repeat(64);
    fields[11] = "copy".into();
    for invalid in ["00", "-1", "1.0", "253402300800", " 1"] {
        fields[13] = invalid.into();
        assert!(evaluate(SCORE, fields.clone()).0.ends_with("code 64"));
    }
}

#[test]
fn list_requires_time_and_fresh_report() {
    let mut fields = FIELDS.map(|_| String::new());
    fields[9] = "archive".into();
    fields[10] = "0".repeat(64);
    fields[11] = "list.json".into();
    assert!(evaluate(LIST, fields.clone()).0.ends_with("code 64"));
    fields[13] = "0".into();
    fields[1] = "out.html".into();
    fields[2] = "stale".into();
    assert!(evaluate(LIST_HTML, fields.clone()).0.ends_with("code 64"));
    assert!(evaluate(LIST_CHECK, fields).0.ends_with("code 64"));
}
