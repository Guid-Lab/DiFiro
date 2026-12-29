//! CRED-01 to CRED-05. Credential Manager and Vault, metadata only. Every
//! button makes the `difiro::interface` call behind the same `difiro.exe`
//! command. Decryption and content export are always refused, with a journal
//! record when a journal folder is given.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::cred::text;
use difiro::interface::{self, Reply};
use std::ptr::null_mut;

const PROFILE: u16 = 501;
const FROM: u16 = 502;
const TO: u16 = 503;
const RULES: u16 = 504;
const OBJECT: u16 = 505;
const JOURNAL: u16 = 506;
const STATUS: u16 = 510;
const DETAILS: u16 = 511;
const FILES: u16 = 10;
const LIVE: u16 = 11;
const HITS: u16 = 12;
const DECRYPT: u16 = 13;
const EXPORT: u16 = 14;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 342];
const FIELDS: [u16; 6] = [PROFILE, FROM, TO, RULES, OBJECT, JOURNAL];
const PROMPT: &str = "Metadata only. Passwords and encrypted content are not shown or saved.";
const CHANGED: &str = "Fields changed. Repeat the read.";

// Creation order is the tab order.
fn controls(add: kit::Add) {
    add(LABEL, 30, 0, [8, 8, 80, 10], "&Profile folder");
    add(EDIT, PROFILE, FIELD, [90, 6, 312, 13], "");
    add(
        BUTTON,
        FILES,
        TAB | 1,
        [410, 6, 102, 15],
        "&Credential files",
    );
    add(LABEL, 31, 0, [8, 27, 80, 10], "Window &from");
    add(EDIT, FROM, FIELD, [90, 25, 142, 13], "");
    add(LABEL, 32, 0, [240, 27, 16, 10], "&to");
    add(EDIT, TO, FIELD, [260, 25, 142, 13], "");
    add(BUTTON, LIVE, TAB, [410, 24, 102, 15], "Credential &Manager");
    add(LABEL, 33, 0, [8, 46, 80, 10], "&Rule set");
    add(EDIT, RULES, FIELD, [90, 44, 312, 13], "");
    add(BUTTON, HITS, TAB, [410, 43, 102, 15], "Entries in &window");
    add(LABEL, 34, 0, [8, 65, 80, 10], "O&bject");
    add(EDIT, OBJECT, FIELD, [90, 63, 312, 13], "");
    add(BUTTON, DECRYPT, TAB, [410, 62, 102, 15], "&Decrypt content");
    add(LABEL, 35, 0, [8, 84, 80, 10], "&Log folder");
    add(EDIT, JOURNAL, FIELD, [90, 82, 312, 13], "");
    add(BUTTON, EXPORT, TAB, [410, 81, 102, 15], "&Export content");
    add(
        LABEL,
        36,
        PLAIN,
        [8, 103, 504, 10],
        "Decrypting and exporting content are always refused. The given log gets a refusal entry.",
    );
    add(LABEL, STATUS, PLAIN, [8, 118, 504, 10], PROMPT);
    add(EDIT, DETAILS, PANE, [8, 132, 504, 184], "");
    add(BUTTON, BACK, TAB, [450, 321, 62, 15], "&Back");
}

fn show<T>(r: Reply<T>, done: &str, body: fn(&T) -> String) -> (String, String) {
    let status = match r.code {
        0 => done,
        6 => "Read with gaps or notes.",
        3 => "Read or write failed.",
        64 => "Fill in the fields.",
        _ => "Refused.",
    };
    let mut parts = Vec::new();
    parts.extend(r.error);
    parts.extend(r.result.as_ref().map(body));
    (
        format!("{status}   ·   code {}", r.code),
        parts.join("\n\n").replace('\n', "\r\n"),
    )
}

fn missing(what: &str) -> (String, String) {
    (what.into(), String::new())
}

fn evaluate(action: u16, fields: [String; 6]) -> (String, String) {
    let [profile, from, to, rules, object, journal] = fields.map(|s| s.trim().to_owned());
    let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match action {
        FILES if profile.is_empty() => missing("Give the user profile folder."),
        FILES => show(
            interface::cred_files(&args(&["cred-files", &profile])),
            "Files read, without content.",
            text::files,
        ),
        LIVE => show(
            interface::cred_live(&args(&["cred-live"])),
            "Entries read, without passwords.",
            text::live,
        ),
        HITS if from.is_empty() || to.is_empty() || rules.is_empty() => {
            missing("Give the window start and end and the rule set file.")
        }
        HITS => show(
            interface::cred_window(&args(&["cred-window", &from, &to, &rules])),
            "Compared with the window. A hit is only a clue.",
            text::window,
        ),
        _ if object.is_empty() => missing("Give the object the request refers to."),
        _ => {
            let command = if action == DECRYPT {
                "cred-decrypt"
            } else {
                "cred-export"
            };
            let mut list = args(&[command, &object]);
            if !journal.is_empty() {
                list.extend(args(&["--log", &journal]));
            }
            show(
                interface::cred_refuse_from("gui", &list),
                "Refused.",
                text::refusal,
            )
        }
    }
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
            kit::select_all_shortcut(window, &FIELDS);
            kit::select_all_shortcut(window, &[DETAILS]);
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
            (id, EN_CHANGE) if FIELDS.contains(&id) => (CHANGED.into(), String::new()),
            (action @ (FILES | LIVE | HITS | DECRYPT | EXPORT), 0) => {
                let [Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)] =
                    FIELDS.map(|id| form.get(id))
                else {
                    end(window, 3);
                    return 1;
                };
                evaluate(action, [a, b, c, d, e, f])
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

fn modal(callback: Handler) -> bool {
    let title = format!(
        "DiFiro   |   Artifacts / Credentials   ·   {}",
        difiro::VERSION
    );
    let data = kit::template(&title, SIZE, controls);
    // SAFETY: the aligned template outlives the modal loop.
    unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) == 1 }
}

pub(super) fn ask() -> bool {
    modal(procedure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN, click};
    use std::{cell::RefCell, fs, path::PathBuf};

    /// Folder for the window text of the trial: one UTF-8 file per action.
    const OUT: &str = "DIFIRO_CRED_OKNO_WYNIK";
    /// `OD;DO;ZESTAW_REGUL` for the window of the trial.
    const WINDOW: &str = "DIFIRO_CRED_OKNO";
    const CANARY: &str = "KANAREK-OKNO-NIE-POKAZUJ";

    thread_local! {
        static CASE: RefCell<PathBuf> = const { RefCell::new(PathBuf::new()) };
    }

    fn exercise(window: Window) {
        let root = CASE.with_borrow(Clone::clone);
        let get = |id| Form(window).get(id).unwrap();
        let set = |id, text: &str| assert!(Form(window).put(id, text));
        let press = |id, code: &str| {
            click(window, id);
            let (status, details) = (get(STATUS), get(DETAILS));
            assert!(status.ends_with(code), "{id} {status} {details}");
            assert!(!details.contains(CANARY), "{id}");
            println!("CRED okno {id} {status}");
            if let Ok(out) = std::env::var(OUT) {
                let name = PathBuf::from(out).join(format!("okno-{id}.txt"));
                fs::write(name, format!("{status}\r\n{details}")).unwrap();
            }
            details
        };
        assert_eq!((get(STATUS), get(DETAILS)), (PROMPT.into(), String::new()));

        // Nothing is read from empty fields.
        for id in [FILES, HITS, DECRYPT, EXPORT] {
            click(window, id);
            assert!(get(STATUS).starts_with("Give ") && get(DETAILS).is_empty());
        }

        // A profile with one file that is not a DPAPI blob.
        set(PROFILE, root.join("profile").to_str().unwrap());
        assert_eq!((get(STATUS), get(DETAILS)), (CHANGED.into(), String::new()));
        let text = press(FILES, "code 6");
        assert!(text.contains(&difiro::hash(CANARY.as_bytes())), "{text}");
        assert!(text.contains("\r\n- size: 24 B\r\n"), "{text}");
        set(PROFILE, root.join("none").to_str().unwrap());
        click(window, FILES);
        assert!(!get(STATUS).ends_with("code 0"), "{}", get(STATUS));

        // The entries of this user, whatever they are.
        assert!(press(LIVE, "code 0").starts_with("Read · "));

        // Both refusals leave a chained record that names the window.
        let journal = root.join("dziennik");
        set(OBJECT, "C:\\nie ma\\źdźbło");
        set(JOURNAL, journal.to_str().unwrap());
        assert!(press(DECRYPT, "code 4").contains("cred_decrypt_refused"));
        assert!(press(EXPORT, "code 4").contains("cred_export_refused"));
        for (name, action) in [
            ("odmowa-0001.json", "\"decrypt\""),
            ("odmowa-0002.json", "\"export_content\""),
        ] {
            let record = fs::read_to_string(journal.join(name)).unwrap();
            assert!(record.contains("\"gui\"") && record.contains(action));
        }
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 2);

        // Rules and time window of the trial, when it gives them.
        if let Ok(given) = std::env::var(WINDOW) {
            let mut part = given.split(';');
            for id in [FROM, TO, RULES] {
                set(id, part.next().unwrap());
            }
            press(HITS, "code 0");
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
        // SAFETY: forward original messages to the production handler.
        unsafe {
            if message == WM_INITDIALOG && PostMessageW(window, RUN, 0, 0) == 0 {
                end(window, 3);
                return 1;
            }
            procedure(window, message, w, l)
        }
    }

    #[test]
    fn layout_keeps_every_control_apart() {
        assert_eq!(kit::probe::layout(SIZE, controls), 21);
    }

    #[test]
    fn native_cred_screen() {
        let root =
            std::env::temp_dir().join(format!("difiro-cred-okno-źdźbło-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = root.join("profile\\AppData\\Local\\Microsoft\\Credentials");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir_all(root.join("dziennik")).unwrap();
        fs::write(store.join("0123456789ABCDEF0123456789ABCDEF"), CANARY).unwrap();
        CASE.set(root.clone());
        assert!(modal(test_proc));
        fs::remove_dir_all(&root).unwrap();
    }
}
