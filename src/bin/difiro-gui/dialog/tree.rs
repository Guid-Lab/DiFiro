//! RC-06. Plan of one allowed directory tree. The table, the header and the
//! text below come from `difiro::interface::tree_plan`, the call behind
//! `difiro.exe tree-plan`. The screen writes only the new plan file, through
//! that call, and starts no collection. RC-07: the three pattern fields go to
//! the same call as `--include`, `--exclude-file` and `--exclude-dir`.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, LIST as TABLE, PANE, PLAIN, REPORT, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, GetDlgItem, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::tree_plan::{COLUMNS, Outcome as Plan};
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const CREATE: u16 = 10;
const BACK: u16 = 2;
const ROOT: u16 = 501;
const OUT: u16 = 502;
const HEAD: u16 = 503;
const MASKS: u16 = 504;
const SKIP_FILES: u16 = 505;
const SKIP_DIRS: u16 = 506;
const LIST: u16 = 510;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 284;
/// Rows below the pattern fields move down by this much.
const SHIFT: u16 = 48;

const PROMPT: &str = "Give a folder and a new plan file outside it, separate patterns with |; a pattern with \\ is relative to the folder. Then Create plan.";
const CHANGED: &str = "Folder, plan file or patterns changed. Create the plan again.";
const FAILED: &str = "Window failed. The result was not shown. Use difiro.exe tree-plan.";

/// How the plan screen ended.
#[derive(Debug, PartialEq)]
pub(super) enum Outcome {
    Back,
    Failed,
}

thread_local! {
    // One screen per UI thread. No borrow is held across a Win32 call.
    static INITIAL: RefCell<Option<[String; 2]>> = const { RefCell::new(None) };
    // A result is on the screen and a changed field makes it stale.
    static SHOWN: Cell<bool> = const { Cell::new(false) };
    // The screen is writing its own controls. Their notifications are echoes.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

// Creation order is the tab order. A label directly precedes the field it
// names, so its Alt shortcut moves the focus to that field.
fn controls(add: kit::Add) {
    add(LABEL, 30, 0, [8, 8, 62, 10], "&Folder");
    add(EDIT, ROOT, FIELD, [72, 6, 372, 13], "");
    add(LABEL, 31, 0, [8, 24, 62, 10], "&New .json plan");
    add(EDIT, OUT, FIELD, [72, 22, 372, 13], "");
    add(LABEL, 34, 0, [8, 40, 62, 10], "File &masks");
    add(EDIT, MASKS, FIELD, [72, 38, 372, 13], "");
    add(LABEL, 35, 0, [8, 56, 62, 10], "Exclude &files");
    add(EDIT, SKIP_FILES, FIELD, [72, 54, 372, 13], "");
    add(LABEL, 36, 0, [8, 72, 62, 10], "Exclude f&olders");
    add(EDIT, SKIP_DIRS, FIELD, [72, 70, 372, 13], "");
    // BS_DEFPUSHBUTTON: Enter creates the plan from any field.
    add(BUTTON, CREATE, TAB | 1, [450, 21, 62, 15], "&Create plan");
    let down = |[x, y, w, h]: [u16; 4]| [x, y + SHIFT, w, h];
    add(LABEL, HEAD, PLAIN, down([8, 42, 504, 10]), PROMPT);
    add(TABLE, LIST, REPORT, down([8, 56, 196, 154]), "");
    add(LABEL, 32, 0, down([212, 56, 300, 10]), "&Full result");
    add(EDIT, DETAILS, PANE, down([212, 67, 300, 143]), "");
    add(
        LABEL,
        33,
        PLAIN,
        down([8, 219, 370, 10]),
        "The tree is read-only. Writes go only to the new plan file.",
    );
    add(BUTTON, BACK, TAB, down([450, 216, 62, 15]), "&Back");
}

fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   Collection / Folder tree plan   ·   {}",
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
        // SAFETY: only called from the modal dialog procedure.
        unsafe {
            EndDialog(self.0, code);
        }
    }

    fn setup(self) -> bool {
        if !kit::columns(self.child(LIST), &COLUMNS) {
            return false;
        }
        kit::select_all_shortcut(self.0, &[ROOT, OUT, MASKS, SKIP_FILES, SKIP_DIRS, DETAILS]);
        match INITIAL.take() {
            Some([root, out]) => self.put(ROOT, &root) && self.put(OUT, &out),
            None => true,
        }
    }

    fn fill(self, plan: Option<&Plan>) -> bool {
        let before = BUSY.replace(true);
        let ok = kit::fill(
            self.child(LIST),
            COLUMNS.len(),
            plan.iter().flat_map(|p| p.summary.rows()),
        );
        BUSY.set(before);
        ok
    }

    // The whole visible state follows one reply of the shared call.
    fn create(self) {
        let mut args = vec!["tree-plan".to_owned()];
        for (id, option) in [
            (ROOT, ""),
            (OUT, ""),
            (MASKS, "--include"),
            (SKIP_FILES, "--exclude-file"),
            (SKIP_DIRS, "--exclude-dir"),
        ] {
            let Some(text) = self.get(id) else {
                return self.end(3);
            };
            if !option.is_empty() {
                args.push(option.to_owned());
            }
            args.push(text.trim().to_owned());
        }
        let reply = difiro::interface::tree_plan(&args);
        let shown = self.fill(reply.result.as_ref());
        let head = if shown {
            difiro::interface::tree_plan_headline(&reply)
        } else {
            FAILED.to_owned()
        };
        let text = difiro::interface::tree_plan_text(&reply);
        SHOWN.set(true);
        if !(self.put(HEAD, &head) && self.put(DETAILS, &text)) {
            self.end(3);
        }
    }

    // A changed field makes the result stale, also a refusal.
    fn forget(self) {
        if BUSY.get() || !SHOWN.replace(false) {
            return;
        }
        if !(self.fill(None) && self.put(HEAD, CHANGED) && self.put(DETAILS, "")) {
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
                (CREATE, 0) => self.create(),
                (BACK, 0) => self.end(1),
                (ROOT | OUT | MASKS | SKIP_FILES | SKIP_DIRS, EN_CHANGE) => self.forget(),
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
    SHOWN.set(false);
    BUSY.set(false);
    kit::register_list();
    let data = template();
    // SAFETY: the list class is registered before the template names it. The
    // aligned template outlives the modal loop.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    INITIAL.take();
    match result {
        1 => Outcome::Back,
        _ => Outcome::Failed,
    }
}

/// Shows the plan screen, with the fields filled from the command line, if
/// given. Nothing is planned until the operator asks for it.
pub(super) fn ask(initial: Option<&[String; 2]>) -> Outcome {
    modal(procedure, initial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN, click};
    use std::{fs, path::Path};

    thread_local! {
        static CASE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn core(root: &str, out: &str) -> difiro::interface::Reply<Plan> {
        difiro::interface::tree_plan(&["tree-plan".into(), root.into(), out.into()])
    }

    fn filtered(root: &str, out: &str, rules: [&str; 3]) -> difiro::interface::Reply<Plan> {
        let mut a = vec!["tree-plan".to_owned(), root.into(), out.into()];
        for (option, value) in ["--include", "--exclude-file", "--exclude-dir"]
            .into_iter()
            .zip(rules)
        {
            a.extend([option.to_owned(), value.to_owned()]);
        }
        difiro::interface::tree_plan(&a)
    }

    fn rows(p: &Plan) -> Vec<Vec<String>> {
        p.summary.rows().iter().map(|r| r.to_vec()).collect()
    }

    fn exercise(screen: Screen) {
        let case = CASE.with_borrow(Clone::clone);
        let [root, out, deep, plans, twins] = [0, 1, 2, 3, 4].map(|i| case[i].clone());
        let get = |id| screen.get(id).unwrap();
        let grid = || kit::probe::grid(screen.child(LIST), 2);
        let set = |id, text: &str| assert!(Form(screen.0).put(id, text));
        let plan = |name: &str| Path::new(&plans).join(name).to_str().unwrap().to_owned();

        // Filled from the command line, but nothing is planned yet.
        assert_eq!((get(ROOT), get(OUT)), (root.clone(), out.clone()));
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (PROMPT.to_owned(), String::new())
        );
        assert!(grid().is_empty() && !Path::new(&out).exists());
        let headers: Vec<_> = (0..2)
            .map(|c| kit::probe::header(screen.child(LIST), c))
            .collect();
        assert_eq!(headers, COLUMNS);

        // A complete plan: the window shows what the shared call returns for
        // the same tree, the file on disk is the one the text names.
        click(screen.0, CREATE);
        let saved = fs::read(&out).unwrap();
        let sha = difiro::hash(&saved);
        let twin = core(&root, &plan("twin.json"));
        let o = twin.result.as_ref().unwrap();
        assert_eq!((twin.code, o.complete), (0, true));
        assert_eq!(grid(), rows(o));
        assert_eq!(grid()[0], ["Files", "2"]);
        assert_eq!(grid()[1], ["File bytes", "8"]);
        assert_eq!(grid()[3], ["Empty folders", "1"]);
        assert_eq!(get(HEAD), difiro::interface::tree_plan_headline(&twin));
        let text = difiro::interface::tree_plan_text(&twin)
            .replace(&o.plan, &out)
            .replace(&o.plan_sha256, &sha);
        assert_eq!(get(DETAILS), text);
        let doc: serde_json::Value = serde_json::from_slice(&saved).unwrap();
        assert_eq!(doc["root"], root.as_str());
        assert_eq!(doc["complete"], true);
        println!("TREE complete {} {sha}", get(HEAD));

        // The same plan again: the file exists, nothing is overwritten.
        let again = |label: &str, codes: &[u8]| {
            click(screen.0, CREATE);
            let r = core(&get(ROOT), &get(OUT));
            assert!(codes.contains(&r.code), "{label}: {} {:?}", r.code, r.error);
            assert!(r.result.is_none());
            assert!(grid().is_empty());
            assert_eq!(get(HEAD), difiro::interface::tree_plan_headline(&r));
            assert_eq!(get(DETAILS), difiro::interface::tree_plan_text(&r));
            println!("TREE {label} {}", get(HEAD));
        };
        again("istnieje", &[3, 4]);
        assert_eq!(fs::read(&out).unwrap(), saved);

        // A changed field hides the result.
        set(OUT, &plan("w-srodku.json"));
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (CHANGED.to_owned(), String::new())
        );
        assert!(grid().is_empty());

        // Refusals: plan inside the tree, missing tree, empty fields.
        let inside = Path::new(&root).join("plan.json");
        set(OUT, inside.to_str().unwrap());
        again("w drzewie", &[4]);
        assert!(!inside.exists());
        let missing = Path::new(&plans).with_file_name("none");
        set(ROOT, missing.to_str().unwrap());
        set(OUT, &plan("brak.json"));
        again("brak katalogu", &[3, 4]);
        assert!(!Path::new(&plan("brak.json")).exists());
        set(ROOT, "");
        set(OUT, "");
        again("empty fields", &[3, 4, 64]);

        // Deeper than the limit: the plan is saved and incomplete.
        set(ROOT, &format!("  {deep}\t"));
        set(OUT, &plan("gleboki.json"));
        click(screen.0, CREATE);
        let twin = core(&deep, &plan("gleboki-twin.json"));
        let o = twin.result.as_ref().unwrap();
        assert_eq!((twin.code, o.complete, o.summary.limits), (6, false, 1));
        assert_eq!(grid(), rows(o));
        assert_eq!(get(HEAD), difiro::interface::tree_plan_headline(&twin));
        assert!(get(HEAD).starts_with("Plan incomplete"));
        assert!(get(DETAILS).contains("\r\nPlan incomplete: "));
        assert!(Path::new(&plan("gleboki.json")).exists());
        println!("TREE incomplete {}", get(HEAD));

        // RC-07. The same file name in two folders: a rule with a backslash
        // excludes one place, a rule without it the name everywhere. Case
        // does not matter. The window equals the shared call with the same
        // fields, and the saved plan records the rules as typed.
        assert_eq!(
            (get(MASKS), get(SKIP_FILES), get(SKIP_DIRS)),
            (String::new(), String::new(), String::new())
        );
        let step = |name: &str, rules: [&str; 3]| {
            set(ROOT, &twins);
            set(OUT, &plan(name));
            set(MASKS, rules[0]);
            set(SKIP_FILES, rules[1]);
            set(SKIP_DIRS, rules[2]);
            assert_eq!(get(HEAD), CHANGED);
            click(screen.0, CREATE);
            let twin = filtered(&twins, &plan(&format!("twin-{name}")), rules);
            assert_eq!(get(HEAD), difiro::interface::tree_plan_headline(&twin));
            let Some(o) = twin.result.as_ref() else {
                assert!(grid().is_empty());
                assert_eq!(get(DETAILS), difiro::interface::tree_plan_text(&twin));
                assert!(!Path::new(&plan(name)).exists());
                println!("TREE {name} {}", get(HEAD));
                return (twin.code, 0, 0, 0);
            };
            assert_eq!(grid(), rows(o));
            let saved = fs::read(plan(name)).unwrap();
            let text = difiro::interface::tree_plan_text(&twin)
                .replace(&o.plan, &plan(name))
                .replace(&o.plan_sha256, &difiro::hash(&saved));
            assert_eq!(get(DETAILS), text);
            let doc: serde_json::Value = serde_json::from_slice(&saved).unwrap();
            assert_eq!(doc["filters"], serde_json::to_value(&o.filters).unwrap());
            println!("TREE {name} {} {}", get(HEAD), difiro::hash(&saved));
            let s = &o.summary;
            (twin.code, s.files, s.excluded_files, s.excluded_directories)
        };
        assert_eq!(
            step("miejsce.json", ["", "x\\raport.txt", "TMP"]),
            (0, 1, 1, 1)
        );
        assert!(get(DETAILS).contains("Excluded files: x\\raport.txt\r\n"));
        assert_eq!(step("nazwa.json", ["", "RAPORT.TXT", ""]), (0, 1, 2, 0));
        assert_eq!(
            step("maski.json", ["*.bin | x\\*", "", "y\\tmp"]),
            (0, 1, 1, 1)
        );
        assert_eq!(step("zly.json", ["", "", "a|..\\b"]), (4, 0, 0, 0));
        assert!(get(DETAILS).contains("Invalid pattern “..\\b”"));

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
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 17);
    }

    // The trees are built here, so the test needs no prepared files on the lab
    // disk. Names carry Polish letters and a character outside the BMP.
    #[test]
    fn native_tree_plan() {
        let temp = std::env::temp_dir().join(format!(
            "difiro-drzewo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = temp.join("drzewo Łódź 🧪");
        fs::create_dir_all(root.join("pusty")).unwrap();
        fs::create_dir_all(root.join("źdźbło")).unwrap();
        fs::write(root.join("a 👣.bin"), [1, 2, 3]).unwrap();
        fs::write(root.join("źdźbło").join("c.txt"), b"abcde").unwrap();
        let mut deep = temp.join("gleboko");
        for i in 1..=34 {
            deep.push(format!("p{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let twins = temp.join("bliźniaki");
        for d in ["x", "y\\tmp"] {
            fs::create_dir_all(twins.join(d)).unwrap();
        }
        fs::write(twins.join("x").join("raport.txt"), b"x").unwrap();
        fs::write(twins.join("y").join("Raport.TXT"), b"yy").unwrap();
        fs::write(twins.join("y").join("tmp").join("t.bin"), b"zzz").unwrap();
        let plans = temp.join("plany ż");
        fs::create_dir_all(&plans).unwrap();
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let out = text(&plans.join("plan okno.json"));
        CASE.set(vec![
            text(&root),
            out.clone(),
            text(&temp.join("gleboko")),
            text(&plans),
            text(&twins),
        ]);
        assert_eq!(modal(test_proc, Some(&[text(&root), out])), Outcome::Back);
        fs::remove_dir_all(&temp).unwrap();
    }
}
