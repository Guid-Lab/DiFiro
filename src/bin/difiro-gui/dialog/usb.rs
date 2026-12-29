//! USB-01. Work only on operator-selected copies. No live registry access.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::usb;
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const TIMELINE: u16 = 15;
const JL: u16 = 509;
const TRACES: u16 = 14;
const EVTX: u16 = 507;
const LNK: u16 = 508;
const COMPARE: u16 = 13;
const NTUSER: u16 = 502;
const VOLUMES: u16 = 12;
const TIMES: u16 = 11;
const READ: u16 = 10;
const BACK: u16 = 2;
const SYSTEM: u16 = 501;
const HTML: u16 = 504;
const ANCHOR: u16 = 505;
const FIELDS: [u16; 7] = [SYSTEM, NTUSER, EVTX, LNK, JL, HTML, ANCHOR];
const HEAD: u16 = 506;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 320;
const PROMPT: &str = "To compare with a Jump List, give SYSTEM, NTUSER.DAT, LNK and Jump List.";
const CHANGED: &str = "Data changed. Repeat the read.";
/// How the screen ended.
#[derive(Debug, PartialEq)]
pub(super) enum Outcome {
    Back,
    Failed,
}

thread_local! {
    // One screen per UI thread. No borrow is held across a Win32 call.
    static INITIAL: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    // A result is on the screen and a changed field makes it stale.
    static SHOWN: Cell<bool> = const { Cell::new(false) };
    // The screen is writing its own controls. Their notifications are echoes.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

// Creation order is the tab order. A label directly precedes the field it
// names, so its Alt shortcut moves the focus to that field.

fn controls(add: kit::Add) {
    for (i, (id, name)) in FIELDS
        .into_iter()
        .zip([
            "&SYSTEM",
            "&NTUSER.DAT",
            "&EVTX",
            "&LNK",
            "&Jump List",
            "&HTML report",
            "Report SHA-2&56",
        ])
        .enumerate()
    {
        let y = 6 + i as u16 * 17;
        add(LABEL, 30 + i as u16, 0, [8, y + 2, 74, 10], name);
        add(EDIT, id, FIELD, [86, y, 426, 13], "");
    }
    add(
        LABEL,
        37,
        PLAIN,
        [8, 127, 504, 10],
        "Read only: leave both report fields empty. Save: give a new HTML file. Check: give the file and checksum.",
    );
    add(BUTTON, READ, TAB | 1, [8, 142, 96, 15], "USB &instances");
    add(BUTTON, TIMES, TAB, [108, 142, 96, 15], "USB &times");
    add(
        BUTTON,
        VOLUMES,
        TAB,
        [208, 142, 96, 15],
        "&Volumes and letters",
    );
    add(
        BUTTON,
        COMPARE,
        TAB,
        [308, 142, 110, 15],
        "&Compare with profile",
    );
    add(BUTTON, TRACES, TAB, [422, 142, 90, 15], "EVTX and LN&K");
    add(
        BUTTON,
        TIMELINE,
        TAB,
        [8, 160, 172, 15],
        "Profile, J&ump List and LNK",
    );
    add(LABEL, HEAD, PLAIN, [8, 299, 432, 10], PROMPT);
    add(EDIT, DETAILS, PANE, [8, 179, 504, 111], "");
    add(BUTTON, BACK, TAB, [450, 297, 62, 15], "&Back");
}
fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   Artifacts / USB instances   ·   {}",
        difiro::VERSION
    );
    kit::template(&title, [WIDTH, HEIGHT], controls)
}

// Only constructed for the duration of a Windows callback.
#[derive(Clone, Copy)]
struct Screen(Window);

impl Screen {
    fn get(self, id: u16) -> Option<String> {
        Form(self.0).get(id)
    }

    // Writes a control without treating the echo as a change by the user.
    fn put(self, id: u16, text: &str) -> bool {
        let before = BUSY.replace(true);
        let done = Form(self.0).put(id, text);
        BUSY.set(before);
        done
    }

    fn end(self, code: isize) {
        // SAFETY: only called from the modal dialog procedure.
        unsafe {
            EndDialog(self.0, code);
        }
    }

    fn setup(self) -> bool {
        kit::select_all_shortcut(
            self.0,
            &[SYSTEM, NTUSER, EVTX, LNK, JL, HTML, ANCHOR, DETAILS],
        );
        INITIAL.take().is_none_or(|fields| {
            FIELDS
                .into_iter()
                .zip(fields)
                .all(|(id, v)| self.put(id, &v))
        })
    }
    fn read(self, command: &str) {
        let [
            Some(system),
            Some(ntuser),
            Some(ev),
            Some(lnk),
            Some(jl),
            Some(html),
            Some(anchor),
        ] = FIELDS.map(|id| self.get(id))
        else {
            return self.end(3);
        };
        let mut args = vec![command.to_owned(), system];
        if command == "usb-profile" {
            args.push(ntuser);
        } else if command == "usb-timeline" {
            args.extend([ntuser, jl, lnk]);
        } else if command == "usb-traces" {
            args.extend([ev, lnk]);
        }
        if !anchor.is_empty() {
            args.extend(["--check".into(), html, anchor]);
        } else if !html.is_empty() {
            args.extend(["--html".into(), html]);
        }
        let result = usb::instances(&args);
        SHOWN.set(true);
        if !(self.put(HEAD, usb::headline(&result)) && self.put(DETAILS, &usb::text(&result))) {
            self.end(3);
        }
    }
    // A changed field makes the result stale, also a refusal.
    fn forget(self) {
        if BUSY.get() || !SHOWN.replace(false) {
            return;
        }
        if !(self.put(HEAD, CHANGED) && self.put(DETAILS, "")) {
            self.end(3);
        }
    }

    fn handle(self, message: u32, w: usize) -> isize {
        match message {
            WM_INITDIALOG => {
                if !kit::screen_fits(self.0, controls) {
                    self.end(3);
                    return 1;
                }
                if !self.setup() {
                    self.end(3);
                }
            }
            WM_CLOSE => self.end(1),
            WM_COMMAND => match (w as u16, (w >> 16) as u16) {
                (TIMELINE, 0) => self.read("usb-timeline"),
                (TRACES, 0) => self.read("usb-traces"),
                (COMPARE, 0) => self.read("usb-profile"),
                (VOLUMES, 0) => self.read("usb-volumes"),
                (TIMES, 0) => self.read("usb-times"),
                (READ, 0) => self.read("usb-instances"),
                (BACK, 0) => self.end(1),
                (SYSTEM | NTUSER | EVTX | LNK | JL | HTML | ANCHOR, EN_CHANGE) => self.forget(),
                _ => return 0,
            },
            _ => return 0,
        }
        1
    }
}

unsafe extern "system" fn procedure(window: Window, message: u32, w: usize, _l: isize) -> isize {
    let screen = Screen(window);
    std::panic::catch_unwind(|| screen.handle(message, w)).unwrap_or_else(|_| {
        screen.end(3);
        1
    })
}

fn modal(callback: Handler, initial: Option<&[String]>) -> Outcome {
    INITIAL.set(initial.map(<[String]>::to_vec));
    SHOWN.set(false);
    BUSY.set(false);
    let data = template();
    // SAFETY: the aligned template outlives the modal loop.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    INITIAL.take();
    match result {
        1 => Outcome::Back,
        _ => Outcome::Failed,
    }
}

pub(super) fn ask(initial: Option<&[String]>) -> Outcome {
    modal(procedure, initial)
}
#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN, click};
    fn exercise(screen: Screen) {
        let get = |id| screen.get(id).unwrap();
        assert_eq!(get(HEAD), PROMPT);
        assert!(get(DETAILS).is_empty());
        let times = std::env::var_os("DIFIRO_USB_TIMES").is_some();
        let (command, button) = if std::env::var_os("DIFIRO_USB_JL").is_some() {
            ("usb-timeline", TIMELINE)
        } else if std::env::var_os("DIFIRO_USB_EVTX").is_some() {
            ("usb-traces", TRACES)
        } else if std::env::var_os("DIFIRO_USB_NTUSER").is_some() {
            ("usb-profile", COMPARE)
        } else if std::env::var_os("DIFIRO_USB_VOLUMES").is_some() {
            ("usb-volumes", VOLUMES)
        } else if times {
            ("usb-times", TIMES)
        } else {
            ("usb-instances", READ)
        };
        let mut args = vec![command.into(), get(SYSTEM)];
        if button == COMPARE {
            args.push(get(NTUSER));
        }
        if button == TIMELINE {
            args.extend([get(NTUSER), get(JL), get(LNK)]);
        }
        if button == TRACES {
            args.extend([get(EVTX), get(LNK)]);
        }
        let r = usb::instances(&args);
        click(screen.0, button);
        assert_eq!(get(HEAD), usb::headline(&r));
        assert_eq!(get(DETAILS), usb::text(&r));
        if let Ok(out) = std::env::var("DIFIRO_USB_OKNO") {
            assert_eq!(r.code, if button == TIMES { 6 } else { 0 });
            std::fs::write(out, get(DETAILS)).unwrap();
        } else {
            assert_eq!(r.code, 6);
        }
        assert!(Form(screen.0).put(
            match button {
                COMPARE => NTUSER,
                TIMELINE => JL,
                TRACES => LNK,
                _ => SYSTEM,
            },
            ""
        ));
        assert_eq!(get(HEAD), CHANGED);
        assert!(get(DETAILS).is_empty());
        click(screen.0, button);
        assert_eq!(get(HEAD), usb::headline(&usb::instances(&[])));
        click(screen.0, BACK);
    }
    unsafe extern "system" fn test_proc(window: Window, message: u32, w: usize, l: isize) -> isize {
        if message == RUN {
            if std::panic::catch_unwind(|| exercise(Screen(window))).is_err() {
                Screen(window).end(3);
            }
            return 1;
        }
        // SAFETY: forward original messages to the production handler.
        unsafe {
            if message == WM_INITDIALOG && PostMessageW(window, RUN, 0, 0) == 0 {
                Screen(window).end(3);
                return 1;
            }
            procedure(window, message, w, l)
        }
    }

    #[test]
    fn layout_keeps_every_control_apart() {
        // Label and edit per input, six actions, hint, status, output and Back.
        let count = 2 * FIELDS.len() + 6 + 4;
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), count);
    }

    #[test]
    fn native_usb_screen() {
        let paths = [
            "DIFIRO_USB_SYSTEM",
            "DIFIRO_USB_NTUSER",
            "DIFIRO_USB_EVTX",
            "DIFIRO_USB_LNK",
            "DIFIRO_USB_JL",
        ]
        .map(|v| {
            std::env::var(v).unwrap_or_else(|_| {
                std::env::temp_dir()
                    .join(format!("difiro-absent-{v}-{}", std::process::id()))
                    .display()
                    .to_string()
            })
        });

        assert_eq!(modal(test_proc, Some(&paths)), Outcome::Back);
    }
}
