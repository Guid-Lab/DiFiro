//! MAIL-01–11 · explicit mail copy, no automatic writes.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::mail_headers;
use std::{cell::RefCell, ptr::null_mut};

const FILE: u16 = 501;
const HTML: u16 = 502;
const SHA: u16 = 503;
const STATUS: u16 = 504;
const DETAILS: u16 = 505;
const PACKAGE_SHA: u16 = 506;
const PROFILE: u16 = 507;
const PROFILE_SHA: u16 = 508;
const INPUTS: [u16; 6] = [FILE, HTML, SHA, PACKAGE_SHA, PROFILE, PROFILE_SHA];
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 342];
const PROMPT: &str = "MiB · EML 64, MSG 4, TBP/BAV 16, PST/OST 32, MBOX/Maildir/NTUSER/SOFTWARE/extensions.json 8, manifests and AppInstaller 1.";
const CHANGED: &str = "Data changed. Repeat the read or check.";

thread_local! {
    static INITIAL: RefCell<String> = const { RefCell::new(String::new()) };
}

fn controls(add: kit::Add) {
    add(LABEL, 30, PLAIN, [8, 7, 504, 10], PROMPT);
    for (i, (id, name)) in [
        (FILE, "&Copy or package"),
        (HTML, "&HTML report"),
        (SHA, "Report SHA-2&56"),
        (PACKAGE_SHA, "&Source SHA-256"),
        (PROFILE, "Profile · &JSON"),
        (PROFILE_SHA, "SHA-256 JS&ON"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 22 + i as u16 * 18;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 79, 10], name);
        add(EDIT, id, FIELD, [90, y, 422, 13], "");
    }
    add(BUTTON, READ, TAB | 1, [8, 132, 98, 16], "&Read");
    add(BUTTON, SAVE, TAB, [110, 132, 106, 16], "&Save new report");
    add(BUTTON, CHECK, TAB, [220, 132, 116, 16], "&Check report");
    add(BUTTON, BACK, TAB, [450, 132, 62, 16], "&Back");
    add(
        LABEL,
        34,
        PLAIN,
        [8, 155, 504, 10],
        "Give the source SHA-256 and the observations JSON with its checksum. To compare add-ons, select addon-rules.json.",
    );
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 170, 504, 10],
        "Reading does not save a report.",
    );
    add(EDIT, DETAILS, PANE, [8, 185, 504, 149], "");
}

fn evaluate(
    action: u16,
    [file, html, sha, manifest, profile, sum]: [String; 6],
) -> (String, String) {
    let mut args = vec!["mail-headers".into(), file];
    if !manifest.is_empty() || !profile.is_empty() || !sum.is_empty() {
        let digest = |v: &str| v.len() == 64 && v.bytes().all(|n| n.is_ascii_hexdigit());
        if !digest(&manifest) || !digest(&sum) || profile.trim().is_empty() {
            return (
                "Give both SHA-256 checksums and the profile observations JSON file.".into(),
                String::new(),
            );
        }
        let path = std::path::Path::new(&args[1]);
        let store = path.file_name().is_some_and(|s| {
            s.eq_ignore_ascii_case("addon-rules.json")
                || s.eq_ignore_ascii_case("extensions.json")
                || s.eq_ignore_ascii_case("manifest.json")
                || s.eq_ignore_ascii_case("AppxManifest.xml")
                || s.eq_ignore_ascii_case("emclient.appinstaller")
        }) || path.extension().is_some_and(|s| {
            s.eq_ignore_ascii_case("mbox")
                || s.eq_ignore_ascii_case("maildir")
                || s.eq_ignore_ascii_case("ntuser")
                || s.eq_ignore_ascii_case("software")
                || s.eq_ignore_ascii_case("tbp")
                || s.eq_ignore_ascii_case("bav")
        });
        args.extend([
            if store { "--store" } else { "--profile" }.into(),
            manifest.to_ascii_lowercase(),
            profile,
            sum.to_ascii_lowercase(),
        ]);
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
    let r = mail_headers(&args);
    let status = match (r.code, action) {
        (0, CHECK) => "The report matches the copy.",
        (6, CHECK) => "The report matches the copy. Gaps or anomalies remain.",
        (0, SAVE) => "New report saved.",
        (6, SAVE) => "Report saved with gaps or anomalies.",
        (0, _) => "Fields read without saving a report.",
        (6, _) => "Read incomplete. Nothing saved.",
        (_, _) if r.report_error.is_some() => "Report write or check failed.",
        _ if r.status == "missing_copy" => "Local copy not found.",
        _ if r.status == "access_denied" => "No permission for the copy.",
        _ => "Could not read the copy.",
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
                &[FILE, HTML, SHA, PACKAGE_SHA, PROFILE, PROFILE_SHA, DETAILS],
            );
            let initial = INITIAL.take();
            if !initial.is_empty() && (!form.put(FILE, &initial) || form.get(FILE) != Some(initial))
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
            (FILE | HTML | SHA | PACKAGE_SHA | PROFILE | PROFILE_SHA, EN_CHANGE) => {
                (CHANGED.into(), String::new())
            }
            (action @ (READ | SAVE | CHECK), 0) => {
                let [Some(d), Some(h), Some(s), Some(m), Some(p), Some(t)] =
                    INPUTS.map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [d, h, s, m, p, t])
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

fn modal(callback: Handler, file: &[String]) -> bool {
    let title = format!("DiFiro   |   Mail   ·   {}", difiro::VERSION);
    let data = kit::template(&title, SIZE, controls);
    INITIAL.set(file.first().cloned().unwrap_or_default());
    // SAFETY: the aligned template outlives the modal loop.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    INITIAL.take();
    result == 1
}
pub(super) fn ask(file: &[String]) -> bool {
    modal(procedure, file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_no_write_on_read() {
        assert_eq!(kit::probe::layout(SIZE, controls), 20);
        for id in 3..6 {
            let mut fields = [(); 6].map(|_| String::new());
            fields[id] = "partial".into();
            assert!(evaluate(READ, fields).0.contains("both SHA-256 checksums"));
        }
        assert!(
            evaluate(
                READ,
                [
                    "file.eml".into(),
                    "a.html".into(),
                    "0".repeat(64),
                    "".into(),
                    "".into(),
                    "".into()
                ]
            )
            .0
            .contains("Check report")
        );
        assert!(
            evaluate(
                CHECK,
                [
                    "file.eml".into(),
                    "a.html".into(),
                    String::new(),
                    "".into(),
                    "".into(),
                    "".into()
                ]
            )
            .0
            .contains("64")
        );
    }
}
