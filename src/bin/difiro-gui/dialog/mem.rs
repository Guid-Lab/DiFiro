//! MEM-01 to MEM-07 and VOL-01 to VOL-06. An offline memory image, its
//! structure profile and symbols. Every button makes the
//! `difiro::interface` call behind the same `difiro.exe` command. No live
//! memory and no driver.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::{self, Reply};
use difiro::mem::text;
use std::ptr::null_mut;

const IMAGE: u16 = 501;
const PROFILE: u16 = 502;
const SYMBOLS: u16 = 503;
const ADDRESS: u16 = 504;
const LENGTH: u16 = 505;
const PIDS: u16 = 506;
const BASE: u16 = 507;
const OUTPUT: u16 = 508;
const STATUS: u16 = 510;
const DETAILS: u16 = 511;
const MAP: u16 = 10;
const CHECK: u16 = 11;
const IDENTITY: u16 = 12;
const VIEW: u16 = 13;
const DTB: u16 = 14;
const EXPORT: u16 = 15;
const PROCESSES: u16 = 16;
const TIMES: u16 = 17;
const TRANSLATE: u16 = 18;
const LIST: u16 = 19;
const COMPARE: u16 = 20;
const REPORT: u16 = 21;
const BACK: u16 = 2;
const SIZE: [u16; 2] = [520, 342];
const FIELDS: [u16; 8] = [IMAGE, PROFILE, SYMBOLS, ADDRESS, LENGTH, PIDS, BASE, OUTPUT];
const PROMPT: &str = "Saved memory image, read-only. The memory of this computer is not read.";
const CHANGED: &str = "Fields changed. Repeat the read.";

// Creation order is the tab order.
fn controls(add: kit::Add) {
    const SIDE: u16 = 410;
    add(LABEL, 30, 0, [8, 8, 80, 10], "&Image description");
    add(EDIT, IMAGE, FIELD, [90, 6, 312, 13], "");
    add(BUTTON, MAP, TAB | 1, [SIDE, 6, 102, 15], "Range &map");
    add(LABEL, 31, 0, [8, 27, 80, 10], "Structure pro&file");
    add(EDIT, PROFILE, FIELD, [90, 25, 312, 13], "");
    add(BUTTON, CHECK, TAB, [SIDE, 24, 102, 15], "Profile ma&tch");
    add(LABEL, 32, 0, [8, 46, 80, 10], "&Symbol file");
    add(EDIT, SYMBOLS, FIELD, [90, 44, 312, 13], "");
    add(BUTTON, IDENTITY, TAB, [SIDE, 43, 102, 15], "S&ymbol match");
    add(LABEL, 33, 0, [8, 65, 80, 10], "&Address");
    add(EDIT, ADDRESS, FIELD, [90, 63, 142, 13], "");
    add(LABEL, 34, 0, [240, 65, 36, 10], "&Length");
    add(EDIT, LENGTH, FIELD, [280, 63, 122, 13], "");
    add(BUTTON, VIEW, TAB, [SIDE, 62, 102, 15], "Physical &bytes");
    add(LABEL, 35, 0, [8, 84, 80, 10], "&PID (space-separated)");
    add(EDIT, PIDS, FIELD, [90, 82, 142, 13], "");
    add(LABEL, 36, 0, [240, 84, 36, 10], "D&TB");
    add(EDIT, BASE, FIELD, [280, 82, 122, 13], "");
    add(BUTTON, DTB, TAB, [SIDE, 81, 102, 15], "Translation &base");
    add(LABEL, 37, 0, [8, 103, 80, 10], "Folder or .&html");
    add(EDIT, OUTPUT, FIELD, [90, 101, 312, 13], "");
    add(BUTTON, EXPORT, TAB, [SIDE, 100, 102, 15], "Table &export");
    for (n, (id, text)) in (0..).zip([
        (PROCESSES, "P&rocesses"),
        (TIMES, "&Times"),
        (TRANSLATE, "Trans&late address"),
        (LIST, "L&ist from symbols"),
        (COMPARE, "Co&mpare"),
        (REPORT, "HTML report (&G)"),
    ]) {
        add(BUTTON, id, TAB, [8 + 85 * n, 120, 79, 15], text);
    }
    add(LABEL, STATUS, PLAIN, [8, 141, 504, 10], PROMPT);
    add(EDIT, DETAILS, PANE, [8, 154, 504, 162], "");
    add(BUTTON, BACK, TAB, [450, 321, 62, 15], "Back (&K)");
}

fn show<T>(r: Reply<T>, body: fn(&T) -> String) -> (String, String) {
    let status = match r.code {
        0 => "Ready.",
        6 => "Read with gaps or notes.",
        3 => "Read or write failed.",
        64 => "Correct the fields: address, length, PID or DTB.",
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

/// The fields an action needs, with the request shown when one is empty.
fn needs(action: u16) -> (&'static [usize], &'static str) {
    match action {
        MAP | DTB => (&[0], "Give the image description."),
        IDENTITY | LIST => (&[0, 2], "Give the image description and the symbol file."),
        VIEW => (
            &[0, 3, 4],
            "Give the image description, address and length.",
        ),
        TRANSLATE => (&[0, 3], "Give the image description and a virtual address."),
        EXPORT => (
            &[0, 1, 7],
            "Give the image description, profile and a new folder.",
        ),
        COMPARE => (
            &[0, 1, 2],
            "Give the image description, profile and symbol file.",
        ),
        REPORT => (
            &[0, 1, 7],
            "Give the image description, profile and a new .html file.",
        ),
        _ => (&[0, 1], "Give the image description and profile."),
    }
}

fn evaluate(action: u16, fields: [String; 8]) -> (String, String) {
    let fields = fields.map(|s| s.trim().to_owned());
    let (needed, request) = needs(action);
    if needed.iter().any(|&n| fields[n].is_empty()) {
        return (request.into(), String::new());
    }
    let [image, profile, symbols, address, length, pids, base, output] = &fields;
    let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match action {
        MAP => show(interface::mem_map(&args(&["mem-map", image])), text::map),
        CHECK => show(
            interface::mem_profile(&args(&["mem-profile", image, profile])),
            text::profile,
        ),
        IDENTITY => show(
            interface::vol_symbols(&args(&["vol-symbols", image, symbols])),
            text::symbols,
        ),
        VIEW => show(
            interface::mem_view(&args(&["mem-view", image, address, length])),
            text::view,
        ),
        DTB => show(interface::vol_dtb(&args(&["vol-dtb", image])), text::dtb),
        EXPORT => show(
            interface::mem_export(&args(&["mem-export", image, profile, output])),
            text::export,
        ),
        PROCESSES => show(
            interface::mem_procs(&args(&["mem-procs", image, profile])),
            text::processes,
        ),
        TIMES => show(
            interface::mem_times(&args(&["mem-times", image, profile])),
            text::times,
        ),
        TRANSLATE => {
            let mut list = args(&["vol-translate", image]);
            list.extend(address.split_whitespace().map(String::from));
            if !base.is_empty() {
                list.extend(args(&["--dtb", base]));
            }
            show(interface::vol_translate(&list), text::translate)
        }
        LIST => {
            let mut list = args(&["vol-procs", image, symbols]);
            for pid in pids.split_whitespace() {
                list.extend(args(&["--pid", pid]));
            }
            show(interface::vol_procs(&list), text::list)
        }
        COMPARE => show(
            interface::vol_compare(&args(&["vol-compare", image, profile, symbols])),
            text::compare,
        ),
        _ => {
            let mut list = args(&["mem-report", image, profile, output]);
            if !symbols.is_empty() {
                list.extend(args(&["--symbols", symbols]));
            }
            show(interface::mem_report(&list), text::report)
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
            (action @ MAP..=REPORT, 0) => {
                let values = FIELDS.map(|id| form.get(id));
                if values.iter().any(Option::is_none) {
                    end(window, 3);
                    return 1;
                }
                evaluate(action, values.map(Option::unwrap_or_default))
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
        "DiFiro   |   Artifacts / Memory image   ·   {}",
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
    use difiro::mem::synth;
    use kit::probe::{PostMessageW, RUN, click};
    use std::{cell::RefCell, fs, path::PathBuf};

    /// Folder for the window text of the trial: one UTF-8 file per action.
    const OUT: &str = "DIFIRO_MEM_OKNO_WYNIK";
    /// `OBRAZ;PROFIL;SYMBOLE` made by the trial, instead of the built-in scene.
    const GIVEN: &str = "DIFIRO_MEM_OKNO";

    thread_local! {
        static CASE: RefCell<PathBuf> = const { RefCell::new(PathBuf::new()) };
    }

    fn exercise(window: Window) {
        let root = CASE.with_borrow(Clone::clone);
        let get = |id| Form(window).get(id).unwrap();
        let set = |id, text: &str| assert!(Form(window).put(id, text));
        let press = |id| {
            click(window, id);
            let (status, details) = (get(STATUS), get(DETAILS));
            println!("MEM okno {id} {status}");
            if let Ok(out) = std::env::var(OUT) {
                let name = PathBuf::from(out).join(format!("okno-{id}.txt"));
                fs::write(name, format!("{status}\r\n{details}")).unwrap();
            }
            (status, details)
        };
        assert_eq!((get(STATUS), get(DETAILS)), (PROMPT.into(), String::new()));

        // Nothing is read from empty fields.
        for id in MAP..=REPORT {
            click(window, id);
            assert!(get(STATUS).starts_with("Give ") && get(DETAILS).is_empty());
        }

        let (image, _) = synth::scene();
        let mut paths = [
            image.save(&root, "obraz"),
            synth::save_json(&root, "profil.json", &synth::profile()),
            synth::save_json(&root, "symbole.json", &synth::symbols()),
        ]
        .map(|p| p.to_str().unwrap().to_owned());
        if let Ok(given) = std::env::var(GIVEN) {
            for (path, part) in paths.iter_mut().zip(given.split(';')) {
                *path = part.to_owned();
            }
        }
        for (id, path) in [IMAGE, PROFILE, SYMBOLS].into_iter().zip(&paths) {
            set(id, path);
        }
        assert_eq!((get(STATUS), get(DETAILS)), (CHANGED.into(), String::new()));
        set(ADDRESS, "0x1000");
        set(LENGTH, "16");
        set(OUTPUT, root.join("export").to_str().unwrap());
        for id in MAP..REPORT {
            let (status, details) = press(id);
            assert!(
                status.ends_with("code 0") || status.ends_with("code 6"),
                "{id} {status} {details}"
            );
            assert!(!details.is_empty() && !details.replace("\r\n", "").contains('\n'));
        }
        assert!(root.join("export").join("processes.tsv").is_file());

        // The page is new, and a second one never replaces it.
        let page = root.join("raport źdźbło.html");
        set(OUTPUT, page.to_str().unwrap());
        let (status, details) = press(REPORT);
        assert!(page.is_file(), "{status} {details}");
        let bytes = fs::read(&page).unwrap();
        click(window, REPORT);
        assert!(get(STATUS).ends_with("code 4"), "{}", get(STATUS));
        assert_eq!(fs::read(&page).unwrap(), bytes);

        // A PID that is not a number and a missing image.
        set(PIDS, "4 x");
        click(window, LIST);
        assert!(get(STATUS).ends_with("code 64"), "{}", get(STATUS));
        set(IMAGE, root.join("brak.json").to_str().unwrap());
        click(window, MAP);
        assert!(get(STATUS).ends_with("code 3"), "{}", get(STATUS));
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
        assert_eq!(kit::probe::layout(SIZE, controls), 31);
    }

    #[test]
    fn native_memory_screen() {
        let root =
            std::env::temp_dir().join(format!("difiro-mem-okno-źdźbło-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        CASE.set(root.clone());
        assert!(modal(test_proc));
        fs::remove_dir_all(&root).unwrap();
    }
}
