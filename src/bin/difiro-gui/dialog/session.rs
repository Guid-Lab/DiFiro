//! UI-17. Opening of a saved session. The control table, the header and the
//! text below come from `difiro::interface::control`, the call behind
//! `difiro.exe control`. The screen opens nothing by itself: it hands a
//! checked folder and reference to the viewer, which checks them again.
use super::kit::{
    self, BUTTON, DISABLED, EDIT, FIELD, LABEL, LIST as TABLE, PANE, PLAIN, REPORT, TAB,
};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EnableWindow, EndDialog, Form, GetDlgItem, Handler,
    SendMessageW, WM_CLOSE, WM_COMMAND, WM_INITDIALOG, Window,
};
use difiro::control::Control;
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const CHECK: u16 = 10;
const OPEN: u16 = 11;
const BACK: u16 = 2;
const DIR: u16 = 501;
const ANCHOR: u16 = 502;
const HEAD: u16 = 503;
const CAPTION: u16 = 504;
const LIST: u16 = 510;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 262;

const PROMPT: &str = "Give the session folder and the index SHA-256 from the collection record, then select Check checksums.";
const CHANGED: &str = "Folder or checksum changed. Check the checksums again.";
const FAILED: &str = "Window failed. The check was not shown. Use difiro.exe control.";

/// How the opening screen ended.
#[derive(Debug, PartialEq)]
pub(super) enum Outcome {
    Back,
    /// Folder and reference of a session that passed the control.
    Open([String; 2]),
    Failed,
}

thread_local! {
    // One screen per UI thread. No borrow is held across a Win32 call.
    static INITIAL: RefCell<Option<[String; 2]>> = const { RefCell::new(None) };
    // Folder and reference of the last control that allows opening.
    static CHECKED: RefCell<Option<[String; 2]>> = const { RefCell::new(None) };
    // A control result is on the screen and a changed field makes it stale.
    static SHOWN: Cell<bool> = const { Cell::new(false) };
    // The screen is writing its own controls. Their notifications are echoes.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

// Creation order is the tab order. A label directly precedes the field it
// names, so its Alt shortcut moves the focus to that field.
fn controls(add: kit::Add) {
    add(LABEL, 30, 0, [8, 8, 62, 10], "&Session folder");
    add(EDIT, DIR, FIELD, [72, 6, 372, 13], "");
    add(LABEL, 31, 0, [8, 24, 62, 10], "&Index SHA-256");
    add(EDIT, ANCHOR, FIELD, [72, 22, 372, 13], "");
    // BS_DEFPUSHBUTTON: Enter checks the session from any field.
    add(
        BUTTON,
        CHECK,
        TAB | 1,
        [450, 21, 62, 15],
        "Check &checksums",
    );
    add(LABEL, HEAD, PLAIN, [8, 42, 504, 10], PROMPT);
    // Two lines: a long case name wraps and is not cut off.
    add(LABEL, CAPTION, PLAIN, [8, 53, 504, 18], "");
    add(TABLE, LIST, REPORT, [8, 74, 504, 52], "");
    add(LABEL, 32, 0, [8, 131, 300, 10], "&Full check result");
    add(EDIT, DETAILS, PANE, [8, 142, 504, 86], "");
    add(
        LABEL,
        33,
        PLAIN,
        [8, 243, 300, 10],
        "Read-only. Source files remain unchanged.",
    );
    add(BUTTON, BACK, TAB, [384, 240, 62, 15], "&Back");
    // Disabled until a control allows opening.
    add(
        BUTTON,
        OPEN,
        TAB | DISABLED,
        [450, 240, 62, 15],
        "&Open session",
    );
}

fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   View / Session opening   ·   Read-only   ·   {}",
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

    fn child(self, id: u16) -> Window {
        // SAFETY: child lookup in the live dialog of this callback.
        unsafe { GetDlgItem(self.0, id.into()) }
    }

    fn end(self, code: isize) {
        if code != OPEN as isize {
            CHECKED.take();
        }
        // SAFETY: only called from the modal dialog procedure.
        unsafe {
            EndDialog(self.0, code);
        }
    }

    fn setup(self) -> bool {
        if !kit::columns(self.child(LIST), &difiro::control::COLUMNS) {
            return false;
        }
        kit::select_all_shortcut(self.0, &[DIR, ANCHOR, DETAILS]);
        match INITIAL.take() {
            Some([dir, anchor]) => self.put(DIR, &dir) && self.put(ANCHOR, &anchor),
            None => true,
        }
    }

    fn fill(self, control: Option<&Control>) -> bool {
        let before = BUSY.replace(true);
        let ok = kit::fill(
            self.child(LIST),
            difiro::control::COLUMNS.len(),
            control.iter().flat_map(|c| c.cells()),
        );
        BUSY.set(before);
        ok
    }

    // The whole visible state follows one reply of the shared control call.
    fn check(self) {
        let (Some(dir), Some(anchor)) = (self.get(DIR), self.get(ANCHOR)) else {
            return self.end(3);
        };
        let session = [dir.trim().to_owned(), anchor.trim().to_owned()];
        let [dir, anchor] = session.clone();
        let reply = difiro::interface::control(&["control".to_owned(), dir, anchor]);
        let head = difiro::interface::control_headline(&reply);
        let shown = self.fill(reply.result.as_ref());
        let (open, caption, text) = match reply.result.filter(|_| shown) {
            Some(control) => (control.open, control.caption(), control.text()),
            None => (false, String::new(), String::new()),
        };
        CHECKED.set(open.then_some(session));
        SHOWN.set(true);
        // SAFETY: live child of this dialog.
        unsafe {
            EnableWindow(self.child(OPEN), open.into());
        }
        let head = if shown { head.as_str() } else { FAILED };
        if !(self.put(HEAD, head) && self.put(CAPTION, &caption) && self.put(DETAILS, &text)) {
            return self.end(3);
        }
        if open {
            // WM_NEXTDLGCTL: the next Enter opens the session that was checked.
            // SAFETY: focus moves to an enabled button of this dialog.
            unsafe {
                SendMessageW(self.0, 0x28, self.child(OPEN) as usize, 1);
            }
        }
    }

    // A changed field makes the result stale, also a refusal.
    fn forget(self) {
        if BUSY.get() || !SHOWN.replace(false) {
            return;
        }
        CHECKED.take();
        self.fill(None);
        // SAFETY: live child of this dialog.
        unsafe {
            EnableWindow(self.child(OPEN), 0);
        }
        if !(self.put(HEAD, CHANGED) && self.put(CAPTION, "") && self.put(DETAILS, "")) {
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
                (CHECK, 0) => self.check(),
                (OPEN, 0) if CHECKED.with_borrow(Option::is_some) => self.end(OPEN as isize),
                (BACK, 0) => self.end(1),
                (DIR | ANCHOR, EN_CHANGE) => self.forget(),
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

fn modal(callback: Handler, initial: Option<&[String; 2]>) -> Outcome {
    INITIAL.set(initial.cloned());
    CHECKED.take();
    SHOWN.set(false);
    BUSY.set(false);
    kit::register_list();
    let data = template();
    // SAFETY: the list class is registered before the template names it. The
    // aligned template outlives the modal loop.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    INITIAL.take();
    match (result, CHECKED.take()) {
        (1, _) => Outcome::Back,
        (r, Some(session)) if r == OPEN as isize => Outcome::Open(session),
        _ => Outcome::Failed,
    }
}

/// Shows the opening screen, filled with the session viewed before, if any.
/// Nothing is checked until the operator asks for it.
pub(super) fn ask(last: Option<&[String; 2]>) -> Outcome {
    modal(procedure, last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN, click, enabled};
    use std::{fs, path::Path};

    thread_local! {
        static CASE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn core(dir: &str, anchor: &str) -> (String, Control) {
        let reply = difiro::interface::control(&["control".into(), dir.into(), anchor.into()]);
        (
            difiro::interface::control_headline(&reply),
            reply.result.unwrap(),
        )
    }

    fn exercise(screen: Screen) {
        let [dir, anchor] = CASE.with_borrow(|c| [c[0].clone(), c[1].clone()]);
        let get = |id| screen.get(id).unwrap();
        let grid = || kit::probe::grid(screen.child(LIST), 3);
        let cells = |c: &Control| -> Vec<Vec<String>> {
            c.cells()
                .map(|row| row.iter().map(|s| (*s).to_owned()).collect())
                .collect()
        };
        let state = || (grid().len(), enabled(screen.0, OPEN));

        // Filled from the session viewed before, but nothing is checked yet.
        assert_eq!((get(DIR), get(ANCHOR)), (dir.clone(), anchor.clone()));
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (PROMPT.to_owned(), String::new())
        );
        assert_eq!(state(), (0, false));
        let headers: Vec<_> = (0..3)
            .map(|c| kit::probe::header(screen.child(LIST), c))
            .collect();
        assert_eq!(headers, difiro::control::COLUMNS);
        click(screen.0, OPEN);

        // A passing control: the same cells and words as the shared call.
        click(screen.0, CHECK);
        let (head, control) = core(&dir, &anchor);
        assert!(control.open);
        assert_eq!(grid(), cells(&control));
        assert_eq!(
            grid()[0][..2],
            ["Index and checksum from the record", "Matches"]
        );
        assert_eq!(grid()[1][..2], ["Files and index", "Matches"]);
        assert_eq!(grid()[2][..2], ["Collection scope", "Limited check"]);
        assert_eq!(get(HEAD), head);
        assert!(get(HEAD).starts_with("Checksums match · limited content check"));
        assert_eq!(get(CAPTION), control.caption());
        assert_eq!(get(DETAILS), control.text());
        assert!(get(DETAILS).contains(&grid()[2][2]));
        assert_eq!(state(), (3, true));
        println!("CONTROL open {}", get(HEAD));

        // A changed field hides the result, then spaces around a pasted
        // reference do not change it.
        assert!(Form(screen.0).put(ANCHOR, &format!("  {anchor}\t")));
        assert_eq!(state(), (0, false));
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (CHANGED.to_owned(), String::new())
        );
        click(screen.0, CHECK);
        assert_eq!(state(), (3, true));

        // Refusals say which control stopped the session and open nothing.
        let refused = |dir: &str, anchor: &str, results: [&str; 3], start: &str| {
            assert!(Form(screen.0).put(DIR, dir) && Form(screen.0).put(ANCHOR, anchor));
            assert_eq!(state(), (0, false));
            click(screen.0, CHECK);
            let (head, control) = core(dir, anchor);
            assert!(!control.open);
            assert_eq!(grid(), cells(&control));
            let shown: Vec<_> = grid().into_iter().map(|row| row[1].clone()).collect();
            assert_eq!(shown, results);
            assert_eq!(get(HEAD), head);
            assert!(get(HEAD).starts_with(start), "{}", get(HEAD));
            assert_eq!(get(CAPTION), difiro::control::CLOSED);
            assert_eq!(get(DETAILS), control.text());
            assert!(!get(DETAILS).contains(&anchor.to_owned()) || anchor.is_empty());
            assert_eq!(state(), (3, false));
            click(screen.0, OPEN);
            println!("CONTROL refused {}", get(HEAD));
        };
        refused(
            &dir,
            &"0".repeat(64),
            ["Does not match", "Not checked", "Not checked"],
            "Session consistency not confirmed · session not opened",
        );
        refused(
            &dir,
            "",
            ["Not checked"; 3],
            "No reference checksum · session not opened",
        );
        refused(
            &dir,
            &anchor.to_uppercase(),
            ["Not checked"; 3],
            "Session consistency not confirmed · session not opened",
        );
        let missing = Path::new(&dir).with_file_name("none");
        refused(
            missing.to_str().unwrap(),
            &anchor,
            ["Read failed", "Not checked", "Not checked"],
            "Session read error · session not opened",
        );

        // One changed byte of a collected file: the index still matches the
        // reference, the files do not, and the session stays closed.
        let item = Path::new(&dir).join("item-0001");
        let payload = fs::read_dir(&item)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "bin"))
            .unwrap();
        let original = fs::read(&payload).unwrap();
        let mut changed = original.clone();
        changed[0] ^= 1;
        fs::write(&payload, &changed).unwrap();
        refused(
            &dir,
            &anchor,
            ["Matches", "Does not match", "Not checked"],
            "Session consistency not confirmed · session not opened",
        );
        fs::write(&payload, &original).unwrap();

        // Restored bytes pass again and Open session hands the pair over.
        click(screen.0, CHECK);
        assert_eq!(state(), (3, true));
        click(screen.0, OPEN);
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
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 13);
    }

    // The session is built here from documentation addresses, so the test
    // needs no prepared files on the lab disk. Folder names carry Polish
    // letters and a character outside the BMP, so the field, the path and the
    // table pass the same UTF-16 text in both directions.
    #[test]
    fn native_control() {
        let temp = std::env::temp_dir().join(format!(
            "difiro-otwarcie-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = temp.join("wejście");
        fs::create_dir_all(&base).unwrap();
        let (plan, files) = difiro::view::lab_plan();
        for (i, (_, raw)) in files.iter().enumerate() {
            fs::write(base.join(format!("tabela{}.bin", i + 1)), raw).unwrap();
        }
        let file = temp.join("plan.json");
        fs::write(&file, &plan).unwrap();
        let dir = temp.join("sesja Łódź źdźbło 🧪");
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let collected = difiro::interface::session(&[
            "collect".into(),
            text(&base),
            text(&file),
            text(&dir),
            "--plan-sha256".into(),
            difiro::hash(&plan),
        ]);
        let session = [text(&dir), collected.result.unwrap().manifest_sha256];
        CASE.set(session.to_vec());
        assert_eq!(
            modal(test_proc, Some(&session)),
            Outcome::Open(session.clone())
        );
        // Wstecz and the close box leave without a session.
        CASE.set(vec!["back".into()]);
        assert_eq!(modal(back_proc, None), Outcome::Back);
        fs::remove_dir_all(&temp).unwrap();
    }

    unsafe extern "system" fn back_proc(window: Window, message: u32, w: usize, l: isize) -> isize {
        if message == RUN {
            click(window, BACK);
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
}
