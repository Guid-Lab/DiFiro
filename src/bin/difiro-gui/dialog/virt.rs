//! Local service capture and offline inventory.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, WM_CLOSE, WM_COMMAND, WM_INITDIALOG,
    Window,
};
use difiro::interface::virt_inventory;
use std::ptr::null_mut;

const FILE: u16 = 501;
const PIN: u16 = 506;
const SCOPE: u16 = 507;
const RULE_PIN: u16 = 508;
const HTML: u16 = 502;
const SHA: u16 = 503;
const STATUS: u16 = 504;
const DETAILS: u16 = 505;
const READ: u16 = 10;
const SAVE: u16 = 11;
const CHECK: u16 = 12;
const SERVICE: u16 = 13;
const FEATURES: u16 = 14;
const PROGRAMS: u16 = 15;
const PROCESS: u16 = 16;
const PROFILE: u16 = 17;
const DISK_ID: u16 = 18;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 342];
const PROMPT: &str = "WSL profile|list[|locations|disks][|REGF[|import]]. HV objects|files[|map|base|child][|ID|settings]. HV lab + |[inventory|]current|checkpoint (without inventory 24 KiB). VHDX base|child.\r\nVMware inventory|hist[|VMX]. VBox XML|vbox|TSV[|VDI]. WSB left[|right]. QEMU processes|links|QCOW2[|observation]. Network inventory|events. Time archive|current. Disk ID: file.vhdx|new.tsv + disk-id.tsv.";
const CHANGED: &str = "Data changed. Repeat the read or check.";

fn controls(add: kit::Add) {
    add(LABEL, 30, PLAIN, [8, 6, 504, 20], PROMPT);
    for (i, (id, name)) in [
        (FILE, "&Inventory / History"),
        (PIN, "F&ile SHA-256"),
        (SCOPE, "&TSV scope"),
        (RULE_PIN, "Sco&pe SHA-256"),
        (HTML, "&HTML report"),
        (SHA, "Report SHA-2&56"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 28 + i as u16 * 17;
        add(LABEL, 40 + i as u16, 0, [8, y + 2, 79, 10], name);
        add(EDIT, id, FIELD, [90, y, 422, 13], "");
    }
    add(BUTTON, READ, TAB | 1, [8, 134, 63, 16], "&Read");
    add(BUTTON, SAVE, TAB, [75, 134, 76, 16], "&Save report");
    add(BUTTON, CHECK, TAB, [155, 134, 80, 16], "&Check report");
    add(BUTTON, SERVICE, TAB, [239, 134, 63, 16], "TSV s&ervice");
    add(BUTTON, FEATURES, TAB, [306, 134, 65, 16], "TSV fea&tures");
    add(BUTTON, PROGRAMS, TAB, [375, 134, 76, 16], "TSV pro&grams");
    add(BUTTON, PROCESS, TAB, [8, 154, 80, 16], "&QEMU process");
    add(BUTTON, PROFILE, TAB, [92, 154, 80, 16], "WS&L profile");
    add(BUTTON, DISK_ID, TAB, [176, 154, 68, 16], "Disk I&D");
    add(BUTTON, BACK, TAB, [455, 134, 57, 16], "&Back");
    add(
        LABEL,
        STATUS,
        PLAIN,
        [8, 174, 504, 10],
        "Reading does not save a report.",
    );
    add(EDIT, DETAILS, PANE, [8, 188, 504, 146], "");
}

fn evaluate(
    action: u16,
    [input, pin, scope, scope_pin, html, sha]: [String; 6],
) -> (String, String) {
    if matches!(
        action,
        SERVICE | FEATURES | PROGRAMS | PROCESS | PROFILE | DISK_ID
    ) {
        if !pin.is_empty() || !html.is_empty() || !sha.is_empty() {
            return (
                "Saving an inventory requires empty fields for the inventory checksum, report and its checksum.   ·   code 64"
                    .into(),
                String::new(),
            );
        }
        let cmd = if action == PROFILE {
            "virt-wsl-profile"
        } else if action == PROCESS {
            "virt-process"
        } else if action == PROGRAMS {
            "virt-programs"
        } else if action == FEATURES {
            "virt-features"
        } else {
            "virt-service"
        };
        let args = if action == DISK_ID {
            let Some((disk, out)) = input.split_once('|') else {
                return ("Give file.vhdx|new.tsv   ·   code 64".into(), String::new());
            };
            vec![
                "virt-disk-id".into(),
                disk.into(),
                out.into(),
                scope,
                scope_pin,
            ]
        } else {
            vec![cmd.into(), input, scope, scope_pin]
        };
        let reply = difiro::interface::virt_service(&args);
        let (status, details) = match reply.result {
            Some(result) => (
                "Partial inventory saved. Keep the inventory checksum.",
                result.summary(),
            ),
            None => (
                "Inventory acquisition or write failed.",
                reply.error.unwrap_or_default(),
            ),
        };
        return (
            format!("{status}   ·   code {}", reply.code),
            details.replace('\n', "\r\n"),
        );
    }
    let mut args = vec!["virt-inventory".into(), input, pin, scope, scope_pin];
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
    let r = virt_inventory(&args);
    let status = match (r.code, action) {
        (0, CHECK) => "The report matches the input data.",
        (6, CHECK) => "The report matches the input data. Gaps or anomalies remain.",
        (0, SAVE) => "New report saved.",
        (6, SAVE) => "Report saved with gaps or anomalies.",
        (0, _) => "Fields read without saving a report.",
        (6, _) => "Read incomplete. Nothing saved.",
        (_, _) if r.report_error.is_some() => "Report write or check failed.",
        _ => "Check the paths, scope and file checksums.",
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
            kit::select_all_shortcut(window, &[FILE, PIN, SCOPE, RULE_PIN, HTML, SHA, DETAILS]);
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
            (FILE | PIN | SCOPE | RULE_PIN | HTML | SHA, EN_CHANGE) => {
                (CHANGED.into(), String::new())
            }
            (
                action @ (READ | SAVE | CHECK | SERVICE | FEATURES | PROGRAMS | PROCESS | PROFILE
                | DISK_ID),
                0,
            ) => {
                let [Some(d), Some(e), Some(c), Some(p), Some(h), Some(s)] =
                    [FILE, PIN, SCOPE, RULE_PIN, HTML, SHA].map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [d, e, c, p, h, s])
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
    let title = format!(
        "DiFiro   |   Virtualization and WSL   ·   {}",
        difiro::VERSION
    );
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: the aligned template outlives the modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), procedure, 0) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_layout_and_missing_pins() {
        assert_eq!(kit::probe::layout(SIZE, controls), 25);
        let empty: [String; 6] = Default::default();
        assert!(evaluate(READ, empty.clone()).0.ends_with("code 64"));
        assert!(evaluate(DISK_ID, empty.clone()).0.ends_with("code 64"));
        let mut blocked = empty.clone();
        blocked[1] = "0".repeat(64);
        assert!(evaluate(PROFILE, blocked.clone()).0.ends_with("code 64"));
        assert!(evaluate(PROCESS, blocked.clone()).0.ends_with("code 64"));
        assert!(evaluate(PROGRAMS, blocked.clone()).0.ends_with("code 64"));
        assert!(evaluate(FEATURES, blocked.clone()).0.ends_with("code 64"));
        assert!(evaluate(SERVICE, blocked).0.ends_with("code 64"));
        assert!(evaluate(CHECK, empty).0.contains("HTML"));
    }
}
