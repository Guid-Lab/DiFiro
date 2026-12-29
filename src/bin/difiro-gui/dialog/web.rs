//! WEB-13. Explicit offline actions, with the same ordered inputs as web-profile.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::web_profile;
use std::{cell::RefCell, ptr::null_mut};

const DIRS: u16 = 501;
const HTML: u16 = 502;
const SHA: u16 = 503;
const STATUS: u16 = 504;
const MAIL: u16 = 507;
const RULES: u16 = 506;
const DETAILS: u16 = 505;
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 306];
const PROMPT: &str = "Give the profile copy folders in the order from the report. Separate paths with | without spaces.";
const CHANGED: &str = "Data changed. Repeat the read or check.";

thread_local! {
    static INITIAL: RefCell<String> = const { RefCell::new(String::new()) };
}

fn controls(add: kit::Add) {
    add(LABEL, 30, PLAIN, [8, 7, 504, 10], PROMPT);
    for (i, (id, name)) in [
        (DIRS, "Profile &folders"),
        (HTML, "&HTML report"),
        (SHA, "Report SHA-2&56"),
        (RULES, "&Add-on rules"),
        (MAIL, "&Webmail JSON"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 22 + i as u16 * 18;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 79, 10], name);
        add(EDIT, id, FIELD, [90, y, 422, 13], "");
    }
    add(BUTTON, READ, TAB | 1, [8, 113, 98, 16], "&Read profiles");
    add(BUTTON, SAVE, TAB, [110, 113, 106, 16], "&Save new report");
    add(BUTTON, CHECK, TAB, [220, 113, 116, 16], "&Check report");
    add(BUTTON, BACK, TAB, [450, 113, 62, 16], "&Back");
    add(
        LABEL,
        34,
        PLAIN,
        [8, 136, 504, 10],
        "The path and database layout do not confirm the browser brand, version or channel.",
    );
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 151, 504, 10],
        "Reading profiles does not save a report.",
    );
    add(EDIT, DETAILS, PANE, [8, 166, 504, 132], "");
}

// A folder must never switch a read to a write by supplying CLI options.
fn valid_dir(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s.starts_with("--")
        && !s.contains('|')
        && !s.chars().any(char::is_control)
}
pub(super) fn valid_initial(dirs: &[String]) -> bool {
    dirs.iter().all(|d| valid_dir(d))
}

fn evaluate(action: u16, [dirs, html, sha, rules, mail]: [String; 5]) -> (String, String) {
    let mut args = vec!["web-profile".into()];
    if !rules.is_empty() {
        if !valid_dir(&rules) {
            return ("Check the rules path.".into(), String::new());
        }
        args.extend(["--rules".into(), rules]);
    }
    if !mail.is_empty() {
        if !valid_dir(&mail) {
            return ("Check the mail map path.".into(), String::new());
        }
        args.extend(["--mail".into(), mail]);
    }
    for dir in dirs.split('|') {
        if !valid_dir(dir) {
            return ("Check the folder list.".into(), PROMPT.into());
        }
        args.push(dir.into());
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
    let r = web_profile(&args);
    let status = match (r.code, action) {
        (0, CHECK) => "The report matches the copies.",
        (6, CHECK) => "The report matches the copies. Gaps or anomalies remain.",
        (0, SAVE) => "New report saved.",
        (6, SAVE) => "Report saved with gaps or anomalies.",
        (0, _) => "Profiles read without saving a report.",
        (6, _) => "Profiles read with gaps or anomalies. Nothing saved.",
        (_, _) if r.report_error.is_some() => "Report write or check failed.",
        _ => "Could not read the profiles.",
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
            kit::select_all_shortcut(window, &[DIRS, HTML, SHA, RULES, MAIL, DETAILS]);
            let initial = INITIAL.take();
            if !initial.is_empty() && (!form.put(DIRS, &initial) || form.get(DIRS) != Some(initial))
            {
                end(window, 3);
            }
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
            (DIRS | HTML | SHA | RULES | MAIL, EN_CHANGE) => (CHANGED.into(), String::new()),
            (action @ (READ | SAVE | CHECK), 0) => {
                let [Some(d), Some(h), Some(s), Some(r), Some(m)] =
                    [DIRS, HTML, SHA, RULES, MAIL].map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [d, h, s, r, m])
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

fn modal(callback: Handler, dirs: &[String]) -> bool {
    let title = format!("DiFiro   |   Web profiles   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    INITIAL.set(dirs.join("|"));
    // SAFETY: the aligned template outlives the modal loop.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    INITIAL.take();
    result == 1
}
pub(super) fn ask(dirs: &[String]) -> bool {
    modal(procedure, dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN, click};

    #[test]
    fn layout_and_action_guards() {
        assert_eq!(kit::probe::layout(SIZE, controls), 18);
        for bad in [
            "",
            "A|",
            "|A",
            "A||B",
            "A| B",
            "A|--html|x.html",
            "A|--check|x.html",
            "A\nB",
        ] {
            let (s, _) = evaluate(
                READ,
                [
                    bad.into(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ],
            );
            assert!(s.contains("folder list"));
        }
        assert!(!valid_initial(&["A|B".into()]));
        for (action, file, sha, hint) in [
            (READ, "", "0", "Check report"),
            (SAVE, "x.html", "0", "Remove the checksum"),
            (SAVE, "", "", "report path"),
            (CHECK, "", "0", "report path"),
            (CHECK, "x.html", "", "64 hexadecimal"),
            (CHECK, "x.html", &"z".repeat(64), "64 hexadecimal"),
        ] {
            let (s, _) = evaluate(
                action,
                [
                    "A".into(),
                    file.into(),
                    sha.into(),
                    String::new(),
                    String::new(),
                ],
            );
            assert!(s.contains(hint));
        }
    }

    fn exercise(window: Window) {
        let form = Form(window);
        let get = |id| form.get(id).unwrap();
        assert_eq!(get(DIRS), "Profil A|Profil B");
        assert!(form.put(DIRS, "A||B"));
        click(window, READ);
        assert!(get(DETAILS).contains(PROMPT));
        for id in [DIRS, HTML, SHA, RULES, MAIL] {
            assert!(form.put(id, "A"));
            assert_eq!(get(STATUS), CHANGED);
            assert!(get(DETAILS).is_empty());
            assert!(form.put(DIRS, "A||B"));
            click(window, CHECK);
            assert_eq!(get(DETAILS), PROMPT);
        }
        click(window, BACK);
    }
    unsafe extern "system" fn test_proc(window: Window, message: u32, w: usize, l: isize) -> isize {
        if message == RUN {
            if std::panic::catch_unwind(|| exercise(window)).is_err() {
                end(window, 3);
            }
            return 1;
        }
        // SAFETY: queue the exercise on this dialog's own thread.
        unsafe {
            if message == WM_INITDIALOG && PostMessageW(window, RUN, 0, 0) == 0 {
                end(window, 3);
                return 1;
            }
            procedure(window, message, w, l)
        }
    }
    #[test]
    fn native_profile_fields() {
        assert!(modal(test_proc, &["Profil A".into(), "Profil B".into()]));
    }
}
