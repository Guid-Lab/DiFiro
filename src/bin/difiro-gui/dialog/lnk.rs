//! LNK-01 to LNK-08. One shortcut copy read as bytes: header, target IDList,
//! LinkInfo with its volume and share, strings, ExtraData blocks and the
//! compared target paths. The header line and the text below come from
//! `difiro::interface::lnk_info`, `lnk_info_headline` and `lnk_info_text`,
//! the calls behind `difiro.exe lnk-info`, so the window shows the same
//! fields as the CLI. The screen opens the copy for reading only; no target,
//! share, argument or icon named in it is opened, run or resolved.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const READ: u16 = 10;
const BACK: u16 = 2;
const FILE: u16 = 501;
const PAGE: u16 = 502;
const HEAD: u16 = 506;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 294;
const FIELDS: [u16; 2] = [FILE, PAGE];

const PROMPT: &str = "Give a .lnk file and use Read. The code page applies only to ANSI strings.";
const CHANGED: &str = "Fields changed. Use Read again.";

/// How the screen ended.
#[derive(Debug, PartialEq)]
pub(super) enum Outcome {
    Back,
    Failed,
}

thread_local! {
    // One screen per UI thread. No borrow is held across a Win32 call.
    static INITIAL: RefCell<Option<String>> = const { RefCell::new(None) };
    // A result is on the screen and a changed field makes it stale.
    static SHOWN: Cell<bool> = const { Cell::new(false) };
    // The screen is writing its own controls. Their notifications are echoes.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

// Creation order is the tab order. A label directly precedes the field it
// names, so its Alt shortcut moves the focus to that field.
fn controls(add: kit::Add) {
    add(LABEL, 30, 0, [8, 8, 62, 10], ".lnk &file");
    add(EDIT, FILE, FIELD, [72, 6, 372, 13], "");
    add(LABEL, 31, 0, [8, 24, 62, 10], "&Code page");
    add(EDIT, PAGE, FIELD, [72, 22, 40, 13], "");
    add(
        LABEL,
        32,
        PLAIN,
        [120, 24, 324, 10],
        "1250 or 1252; empty field: ANSI strings only as bytes",
    );
    // BS_DEFPUSHBUTTON: Enter reads the copy from either field.
    add(BUTTON, READ, TAB | 1, [450, 6, 62, 15], "&Read");
    add(LABEL, HEAD, PLAIN, [8, 42, 504, 10], PROMPT);
    add(LABEL, 33, 0, [8, 56, 504, 10], "&Full result");
    add(EDIT, DETAILS, PANE, [8, 67, 504, 200], "");
    add(
        LABEL,
        34,
        PLAIN,
        [8, 276, 436, 10],
        "The shortcut is read-only, as bytes; the target, shares and arguments are not opened.",
    );
    add(BUTTON, BACK, TAB, [450, 273, 62, 15], "&Back");
}

fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   Artifacts / .lnk shortcut read   ·   {}",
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
        kit::select_all_shortcut(self.0, &[FILE, PAGE, DETAILS]);
        match INITIAL.take() {
            Some(file) => self.put(FILE, &file),
            None => true,
        }
    }

    // The whole visible state follows one reply of the shared call.
    fn read(self) {
        let (Some(file), Some(page)) = (self.get(FILE), self.get(PAGE)) else {
            return self.end(3);
        };
        let reply = difiro::interface::lnk_info(&difiro::interface::lnk_info_args(&file, &page));
        SHOWN.set(true);
        if !(self.put(HEAD, &difiro::interface::lnk_info_headline(&reply))
            && self.put(DETAILS, &difiro::interface::lnk_info_text(&reply)))
        {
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
                (READ, 0) => self.read(),
                (BACK, 0) => self.end(1),
                (id, EN_CHANGE) if FIELDS.contains(&id) => self.forget(),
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

fn modal(callback: Handler, initial: Option<&String>) -> Outcome {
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

/// Shows the screen, with the file filled from the command line, if given.
/// Nothing is read until the operator asks.
pub(super) fn ask(initial: Option<&String>) -> Outcome {
    modal(procedure, initial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use difiro::interface::{lnk_info, lnk_info_args, lnk_info_headline, lnk_info_text};
    use kit::probe::{PostMessageW, RUN, click};
    use std::{fs, path::Path};

    /// Folder of shortcuts made in the lab for the batch trial. Every `.lnk`
    /// in it is read in the window with each code page.
    const SAMPLES: &str = "DIFIRO_LNK_PROBKI";
    /// Folder for the window text of each sample, one UTF-8 file per read.
    const OUT: &str = "DIFIRO_LNK_OKNO_WYNIK";

    thread_local! {
        static CASE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    // A 76-byte header with the Shell Link CLSID and the given flags.
    fn header(flags: u32, tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x4c];
        b[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        b[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        b[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        b[0x3c..0x40].copy_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(tail);
        b
    }

    // Every read opens the copy, and Windows may then move its last-access
    // time. The window and the twin call just after it can differ in that
    // one line of the "Shortcut file" section and nowhere else.
    fn steady(text: &str) -> String {
        const OWN: &str = "\r\nThe shortcut file itself";
        const ACCESS: &str = "\r\n- access: ";
        let Some((head, tail)) = text.split_once(OWN) else {
            return text.to_owned();
        };
        let Some((before, after)) = tail.split_once(ACCESS) else {
            return text.to_owned();
        };
        let rest = after.find("\r\n").map_or("", |i| &after[i..]);
        format!("{head}{OWN}{before}{ACCESS}(zmienia go sam odczyt){rest}")
    }

    fn exercise(screen: Screen) {
        let case = CASE.with_borrow(Clone::clone);
        let get = |id| screen.get(id).unwrap();
        let set = |id, text: &str| assert!(Form(screen.0).put(id, text));
        // The window shows exactly what the shared call gives for the same
        // fields, and the reply has the expected status and code.
        let read = |file: &str, page: &str, want: (&str, u8)| {
            set(FILE, file);
            set(PAGE, page);
            click(screen.0, READ);
            let twin = lnk_info(&lnk_info_args(file, page));
            assert_eq!((twin.status, twin.code), want, "{file} {page}");
            assert_eq!(get(HEAD), lnk_info_headline(&twin));
            assert_eq!(steady(&get(DETAILS)), steady(&lnk_info_text(&twin)));
            println!("LNK okno {} {page} {}", twin.status, get(HEAD));
            twin
        };

        // Filled from the command line, but nothing is read yet.
        assert_eq!((get(FILE), get(PAGE)), (case[0].clone(), String::new()));
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (PROMPT.to_owned(), String::new())
        );

        click(screen.0, READ);
        let ok = lnk_info(&lnk_info_args(&case[0], ""));
        assert_eq!((ok.status, ok.code), ("complete", 0));
        assert_eq!(get(HEAD), lnk_info_headline(&ok));
        assert_eq!(steady(&get(DETAILS)), steady(&lnk_info_text(&ok)));
        assert!(get(DETAILS).contains("\r\n"));

        // A changed field hides the result.
        set(PAGE, "1250");
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (CHANGED.to_owned(), String::new())
        );
        read(&case[0], "1250", ("complete", 0));
        read(&case[0], " 1252 ", ("complete", 0));
        read(&case[1], "", ("incomplete", 6));
        read(&case[2], "", ("rejected", 4));
        read(&case[3], "", ("io_error", 3));
        read("", "", ("usage", 64));
        read(&case[0], "852", ("usage", 64));
        assert!(get(DETAILS).contains("852"));

        // Shortcuts made in the lab: the text of each read is kept as the
        // window's evidence for the trial scripts.
        if let (Ok(dir), Ok(out)) = (std::env::var(SAMPLES), std::env::var(OUT)) {
            let mut names: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| n.to_lowercase().ends_with(".lnk"))
                .collect();
            names.sort();
            assert!(!names.is_empty(), "{dir}");
            for name in names {
                let file = Path::new(&dir).join(&name).to_str().unwrap().to_owned();
                for page in ["", "1250", "1252"] {
                    set(FILE, &file);
                    set(PAGE, page);
                    click(screen.0, READ);
                    let twin = lnk_info(&lnk_info_args(&file, page));
                    let (head, text) = (get(HEAD), get(DETAILS));
                    assert_eq!(head, lnk_info_headline(&twin), "{name} {page}");
                    assert_eq!(
                        steady(&text),
                        steady(&lnk_info_text(&twin)),
                        "{name} {page}"
                    );
                    let suffix = if page.is_empty() {
                        String::new()
                    } else {
                        format!(".{page}")
                    };
                    let mut saved = head.clone().into_bytes();
                    saved.extend(b"\r\n");
                    saved.extend(text.as_bytes());
                    fs::write(Path::new(&out).join(format!("{name}{suffix}.txt")), &saved).unwrap();
                    println!(
                        "LNK probka {name} {} {} {} {}",
                        if page.is_empty() { "-" } else { page },
                        twin.status,
                        twin.code,
                        difiro::hash(&saved)
                    );
                }
            }
        }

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
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 11);
    }

    // Synthetic shortcuts are written here, in a folder with Polish letters,
    // so the test needs no prepared files on the lab disk.
    #[test]
    fn native_lnk_screen() {
        let temp = std::env::temp_dir().join(format!(
            "difiro-lnk-okno-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lab = temp.join("skróty źdźbło");
        fs::create_dir_all(&lab).unwrap();
        let files = [
            ("ok.lnk", header(0x80, &[0; 4])),
            ("cut.lnk", header(0x83, &[])),
            ("x.bin", vec![0u8; 100]),
        ];
        for (name, bytes) in &files {
            fs::write(lab.join(name), bytes).unwrap();
        }
        let text = |n: &str| lab.join(n).to_str().unwrap().to_owned();
        let ok = text("ok.lnk");
        CASE.set(vec![
            ok.clone(),
            text("cut.lnk"),
            text("x.bin"),
            text("brak.lnk"),
        ]);
        assert_eq!(modal(test_proc, Some(&ok)), Outcome::Back);
        fs::remove_dir_all(&temp).unwrap();
    }
}
