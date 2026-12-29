//! JL-01 to JL-06 and JL-08. One Jump List copy read as bytes: its kind, the streams
//! of the compound file with their sector chains and the DestList with its
//! entries, and the shortcuts with their references. The header line and the text below come from
//! `difiro::interface::jl_view`, `jl_view_headline` and `jl_view_text`, built
//! on the calls behind `difiro.exe jl-kind`, `jl-streams`, `jl-destlist` and `jl-links`,
//! so the window shows the same fields as the CLI. The screen opens the copy
//! for reading only; no shortcut or path named in it is opened or resolved.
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
const HEAD: u16 = 506;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 294;

const PROMPT: &str =
    "Give a copy of an .automaticDestinations-ms or .customDestinations-ms file and use Read.";
const CHANGED: &str = "File changed. Use Read again.";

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
    add(LABEL, 30, 0, [8, 8, 62, 10], "&File");
    add(EDIT, FILE, FIELD, [72, 6, 372, 13], "");
    // BS_DEFPUSHBUTTON: Enter reads the copy from the field.
    add(BUTTON, READ, TAB | 1, [450, 6, 62, 15], "&Read");
    add(LABEL, HEAD, PLAIN, [8, 26, 504, 10], PROMPT);
    add(LABEL, 33, 0, [8, 40, 504, 10], "&Full result");
    add(EDIT, DETAILS, PANE, [8, 51, 504, 216], "");
    add(
        LABEL,
        34,
        PLAIN,
        [8, 276, 436, 10],
        "The copy is read-only, as bytes; shortcuts and paths from the list are not opened.",
    );
    add(BUTTON, BACK, TAB, [450, 273, 62, 15], "&Back");
}

fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   Artifacts / Jump List read   ·   {}",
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
        kit::select_all_shortcut(self.0, &[FILE, DETAILS]);
        match INITIAL.take() {
            Some(file) => self.put(FILE, &file),
            None => true,
        }
    }

    // The whole visible state follows one set of replies of the shared calls.
    fn read(self) {
        let Some(file) = self.get(FILE) else {
            return self.end(3);
        };
        let view = difiro::interface::jl_view(&file);
        SHOWN.set(true);
        if !(self.put(HEAD, &difiro::interface::jl_view_headline(&view))
            && self.put(DETAILS, &difiro::interface::jl_view_text(&view)))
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
                (FILE, EN_CHANGE) => self.forget(),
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
    use difiro::interface::{jl_view, jl_view_headline, jl_view_text};
    use kit::probe::{PostMessageW, RUN, click};
    use std::{fs, path::Path};

    /// Folder of Jump List copies made in the lab for the batch trial. Every
    /// file in it is read in the window.
    const SAMPLES: &str = "DIFIRO_JL_PROBKI";
    /// Folder for the window text of each sample, one UTF-8 file per read.
    const OUT: &str = "DIFIRO_JL_OKNO_WYNIK";

    thread_local! {
        static CASE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    // A Jump List built by the same synthetic builders as the core tests:
    // a DestList of version 4 with one pinned entry, and the stream of its
    // shortcut. `declared` is the entry count written in the header.
    fn automatic(declared: u32) -> Vec<u8> {
        use difiro::jumplist::{cfb::build as c, destlist::build as d};
        let e = d::E {
            number: 1,
            time: 134_421_480_000_000_000,
            pin: 0,
            count: 5,
            host: b"lab",
            path: "C:\\Próba\\a.txt",
        };
        c::file(
            3,
            &[
                c::Stream {
                    name: "DestList",
                    data: d::stream(4, &[e], Some((declared, 1))),
                },
                c::Stream {
                    name: "1",
                    data: vec![0x4C; 80],
                },
            ],
        )
    }

    fn exercise(screen: Screen) {
        let case = CASE.with_borrow(Clone::clone);
        let get = |id| screen.get(id).unwrap();
        let set = |text: &str| assert!(Form(screen.0).put(FILE, text));
        // The window shows exactly what the shared calls give for the same
        // file, with the expected codes of kind and DestList.
        let read = |file: &str, want: (u8, Option<u8>)| {
            set(file);
            click(screen.0, READ);
            let twin = jl_view(file);
            let got = (twin.kind.code, twin.destlist.as_ref().map(|d| d.code));
            assert_eq!(got, want, "{file}");
            assert_eq!(get(HEAD), jl_view_headline(&twin));
            assert_eq!(get(DETAILS), jl_view_text(&twin));
            println!("JL okno {}", get(HEAD));
            twin
        };

        // Filled from the command line, but nothing is read yet.
        assert_eq!(get(FILE), case[0]);
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (PROMPT.to_owned(), String::new())
        );
        click(screen.0, READ);
        let ok = jl_view(&case[0]);
        assert_eq!(get(HEAD), jl_view_headline(&ok));
        assert_eq!(get(DETAILS), jl_view_text(&ok));
        // Shortcuts and application follow DestList in the headline.
        assert!(
            get(HEAD).contains("   |   DestList · complete · code 0"),
            "{}",
            get(HEAD)
        );
        let text = get(DETAILS);
        for want in [
            "Version: 4 (layout v2+)\r\n",
            "- 1 · 1 · 2026-12-19T10:00:00.0000000Z · pinned, position 0 · 5 · lab · C:\\Próba\\a.txt\r\n",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }

        // A changed field hides the result.
        set(&case[1]);
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (CHANGED.to_owned(), String::new())
        );
        let odd = read(&case[1], (0, Some(6)));
        assert!(jl_view_text(&odd).contains("Entries: header 3, read 1\r\n"));
        read(&case[2], (0, Some(0)));
        read(&case[3], (4, None));
        read(&case[4], (3, None));
        read("", (64, None));

        // Copies made in the lab: the text of each read is kept as the
        // window's evidence for the trial scripts.
        if let (Ok(dir), Ok(out)) = (std::env::var(SAMPLES), std::env::var(OUT)) {
            let mut names: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert!(!names.is_empty(), "{dir}");
            for name in names {
                let file = Path::new(&dir).join(&name).to_str().unwrap().to_owned();
                set(&file);
                click(screen.0, READ);
                let twin = jl_view(&file);
                let (head, text) = (get(HEAD), get(DETAILS));
                assert_eq!(head, jl_view_headline(&twin), "{name}");
                assert_eq!(text, jl_view_text(&twin), "{name}");
                let mut saved = head.clone().into_bytes();
                saved.extend(b"\r\n");
                saved.extend(text.as_bytes());
                fs::write(Path::new(&out).join(format!("{name}.txt")), &saved).unwrap();
                println!("JL probka {name} {} {}", head, difiro::hash(&saved));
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
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 8);
    }

    // The core reads the synthetic container the same way as one from
    // Windows; checked here so a failing window test points at the window.
    #[test]
    fn synthetic_container_is_read_whole() {
        let temp = std::env::temp_dir().join(format!("difiro-jl-rdzen-{}", std::process::id()));
        fs::create_dir_all(&temp).unwrap();
        let f = temp.join("a.automaticDestinations-ms");
        fs::write(&f, automatic(1)).unwrap();
        let v = jl_view(f.to_str().unwrap());
        fs::remove_dir_all(&temp).unwrap();
        let s = v.streams.unwrap();
        assert_eq!((s.status, s.code), ("complete", 0), "{:?}", s.error);
        let d = v.destlist.unwrap();
        assert_eq!((d.status, d.code), ("complete", 0), "{:?}", d.error);
    }

    // Synthetic copies are written here, in a folder with Polish letters,
    // so the test needs no prepared files on the lab disk.
    #[test]
    fn native_jl_screen() {
        let temp = std::env::temp_dir().join(format!(
            "difiro-jl-okno-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lab = temp.join("listy źdźbło");
        fs::create_dir_all(&lab).unwrap();
        let mut custom = Vec::new();
        for v in [2u32, 1, 0, 1, 2, 0xBABF_FBAB] {
            custom.extend(v.to_le_bytes());
        }
        let files = [
            ("5f7b5f1e01b83767.automaticDestinations-ms", automatic(1)),
            ("odd.automaticDestinations-ms", automatic(3)),
            ("5f7b5f1e01b83767.customDestinations-ms", custom),
            ("x.bin", vec![0u8; 100]),
        ];
        for (name, bytes) in &files {
            fs::write(lab.join(name), bytes).unwrap();
        }
        let text = |n: &str| lab.join(n).to_str().unwrap().to_owned();
        let first = text(files[0].0);
        CASE.set(vec![
            first.clone(),
            text(files[1].0),
            text(files[2].0),
            text(files[3].0),
            text("brak.automaticDestinations-ms"),
        ]);
        assert_eq!(modal(test_proc, Some(&first)), Outcome::Back);
        fs::remove_dir_all(&temp).unwrap();
    }
}
