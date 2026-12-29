//! SB-01 to SB-07. Work only on operator-selected copies. No live registry access.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::sb;
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const READ: u16 = 10;
const MRU: u16 = 11;
const TREE: u16 = 12;
const ITEMS: u16 = 13;
const SLOTS: u16 = 14;
const PATHS: u16 = 15;
const TIMES: u16 = 16;
const BACK: u16 = 2;

const PROFILE: u16 = 501;
const NT: u16 = 502;
const UC: u16 = 503;
const HTML: u16 = 504;
const ANCHOR: u16 = 505;
const FIELDS: [u16; 5] = [PROFILE, NT, UC, HTML, ANCHOR];
const HEAD: u16 = 506;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 320;
const PROMPT: &str =
    "Enter the profile and paths to both copies. Reading does not change the registry.";
const CHANGED: &str = "Data changed. Repeat the read.";
/// How the screen ended.
#[derive(Debug, PartialEq)]
pub(super) enum Outcome {
    Back,
    Failed,
}

thread_local! {
    // One screen per UI thread. No borrow is held across a Win32 call.
    static INITIAL: RefCell<Option<[String;3]>> = const { RefCell::new(None) };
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
            "&Profile",
            "&NTUSER.DAT",
            "&UsrClass.dat",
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
        35,
        PLAIN,
        [8, 93, 504, 10],
        "Read only: leave both report fields empty. Save: give a new HTML file. Check: give the file and checksum.",
    );
    add(BUTTON, READ, TAB | 1, [8, 109, 80, 15], "&Keys");
    add(BUTTON, MRU, TAB, [92, 109, 80, 15], "&MRUListEx");
    add(BUTTON, TREE, TAB, [176, 109, 66, 15], "&Tree");
    add(BUTTON, ITEMS, TAB, [246, 109, 66, 15], "&Items");
    add(BUTTON, SLOTS, TAB, [316, 109, 66, 15], "&Bags");
    add(BUTTON, PATHS, TAB, [386, 109, 62, 15], "P&aths");
    add(BUTTON, TIMES, TAB, [452, 109, 60, 15], "Tim&es");
    add(LABEL, HEAD, PLAIN, [8, 299, 432, 10], PROMPT);
    add(EDIT, DETAILS, PANE, [8, 130, 504, 160], "");
    add(BUTTON, BACK, TAB, [450, 297, 62, 15], "&Back");
}
fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   Artifacts / ShellBags   ·   {}",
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
        kit::select_all_shortcut(self.0, &[PROFILE, NT, UC, HTML, ANCHOR, DETAILS]);
        INITIAL.take().is_none_or(|fields| {
            FIELDS
                .into_iter()
                .zip(fields)
                .all(|(id, v)| self.put(id, &v))
        })
    }
    fn read(self, command: &str) {
        let [Some(profile), Some(nt), Some(uc), Some(html), Some(anchor)] =
            FIELDS.map(|id| self.get(id))
        else {
            return self.end(3);
        };
        let mut args = vec![command.to_owned(), profile, nt, uc];
        if !anchor.is_empty() {
            args.extend(["--check".into(), html, anchor]);
        } else if !html.is_empty() {
            args.extend(["--html".into(), html]);
        }
        let result = sb::sources(&args);
        SHOWN.set(true);
        if !(self.put(HEAD, sb::headline(&result)) && self.put(DETAILS, &sb::text(&result))) {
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
                (READ, 0) => self.read("sb-sources"),
                (MRU, 0) => self.read("sb-mru"),
                (TIMES, 0) => self.read("sb-times"),
                (PATHS, 0) => self.read("sb-paths"),
                (SLOTS, 0) => self.read("sb-slots"),
                (ITEMS, 0) => self.read("sb-items"),
                (TREE, 0) => self.read("sb-tree"),
                (BACK, 0) => self.end(1),
                (PROFILE | NT | UC | HTML | ANCHOR, EN_CHANGE) => self.forget(),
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

fn modal(callback: Handler, initial: Option<&[String; 3]>) -> Outcome {
    INITIAL.set(initial.cloned());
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

pub(super) fn ask(initial: Option<&[String; 3]>) -> Outcome {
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
        let args = vec!["sb-sources".into(), get(PROFILE), get(NT), get(UC)];
        let r = sb::sources(&args);
        click(screen.0, READ);
        assert_eq!(get(HEAD), sb::headline(&r));
        assert_eq!(get(DETAILS), sb::text(&r));
        if let Ok(out) = std::env::var("DIFIRO_SB_OKNO") {
            assert_eq!(r.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        } else {
            assert_eq!(r.code, 6);
        }
        let mut args = args;
        args[0] = "sb-mru".into();
        let order = sb::sources(&args);
        click(screen.0, MRU);
        assert_eq!(get(HEAD), sb::headline(&order));
        assert_eq!(get(DETAILS), sb::text(&order));
        if let Ok(out) = std::env::var("DIFIRO_SB_MRU_OKNO") {
            assert_eq!(order.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        }
        args[0] = "sb-tree".into();
        let tree = sb::sources(&args);
        click(screen.0, TREE);
        assert_eq!(get(HEAD), sb::headline(&tree));
        assert_eq!(get(DETAILS), sb::text(&tree));
        if let Ok(out) = std::env::var("DIFIRO_SB_TREE_OKNO") {
            assert_eq!(tree.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        }
        args[0] = "sb-items".into();
        let items = sb::sources(&args);
        click(screen.0, ITEMS);
        assert_eq!(get(HEAD), sb::headline(&items));
        assert_eq!(get(DETAILS), sb::text(&items));
        if let Ok(out) = std::env::var("DIFIRO_SB_ITEMS_OKNO") {
            assert_eq!(items.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        }
        args[0] = "sb-slots".into();
        let slots = sb::sources(&args);
        click(screen.0, SLOTS);
        assert_eq!(get(HEAD), sb::headline(&slots));
        assert_eq!(get(DETAILS), sb::text(&slots));
        if let Ok(out) = std::env::var("DIFIRO_SB_SLOTS_OKNO") {
            assert_eq!(slots.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        }
        args[0] = "sb-paths".into();
        let paths = sb::sources(&args);
        click(screen.0, PATHS);
        assert_eq!(get(HEAD), sb::headline(&paths));
        assert_eq!(get(DETAILS), sb::text(&paths));
        if let Ok(out) = std::env::var("DIFIRO_SB_PATHS_OKNO") {
            assert_eq!(paths.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        }
        args[0] = "sb-times".into();
        let times = sb::sources(&args);
        click(screen.0, TIMES);
        assert_eq!(get(HEAD), sb::headline(&times));
        assert_eq!(get(DETAILS), sb::text(&times));
        if let Ok(out) = std::env::var("DIFIRO_SB_TIMES_OKNO") {
            assert_eq!(times.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        }
        assert!(Form(screen.0).put(PROFILE, ""));
        assert_eq!(get(HEAD), CHANGED);
        assert!(get(DETAILS).is_empty());
        click(screen.0, READ);
        assert_eq!(get(HEAD), sb::headline(&sb::sources(&[])));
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
        // Label and edit per input, seven actions, hint, status, output and Back.
        let count = 2 * FIELDS.len() + 7 + 4;
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), count);
    }

    #[test]
    fn native_sb_screen() {
        let paths = ["DIFIRO_SB_NT", "DIFIRO_SB_UC"].map(|v| {
            std::env::var(v).unwrap_or_else(|_| {
                std::env::temp_dir()
                    .join(format!("difiro-absent-{v}-{}", std::process::id()))
                    .display()
                    .to_string()
            })
        });
        let [nt, uc] = paths;
        assert_eq!(
            modal(test_proc, Some(&["Lab-SB".into(), nt, uc])),
            Outcome::Back
        );
    }
}
