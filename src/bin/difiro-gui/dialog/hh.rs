//! HH-05 and HH-06. Module images in an offline memory model compared with
//! their reference files. "Groups" sorts every module into consistent, deviation
//! and not assessed and writes a new HTML page; "Matrix" sets these groups
//! against a labelled set of synthetic, neutral samples. The table, the header
//! and the text below come from `difiro::interface::hh_report` and
//! `hh_eval`, the calls behind `difiro.exe hh-report` and `hh-eval`. The
//! screen reads the model, the images and the labels and writes only the new
//! page, through those calls. Groups are observations against a file, not a
//! diagnosis.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, LIST as TABLE, PANE, PLAIN, REPORT, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, GetDlgItem, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::{HH_EVAL_COLUMNS, HH_GROUP_COLUMNS};
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const GROUPS: u16 = 10;
const MATRIX: u16 = 11;
const BACK: u16 = 2;
const MODEL: u16 = 501;
const IMAGES: u16 = 502;
const LABELS: u16 = 503;
const OUT: u16 = 504;
const PIDS: u16 = 505;
const HEAD: u16 = 506;
const LIST: u16 = 510;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 284;
/// Rows below the fields move down by this much.
const SHIFT: u16 = 48;
const FIELDS: [u16; 5] = [MODEL, IMAGES, LABELS, OUT, PIDS];

const PROMPT: &str = "Give a .json model and an image folder. Groups saves a new .html report, Matrix compares the groups with sample labels.";
const CHANGED: &str = "Fields changed. Use Groups or Matrix again.";
const FAILED: &str =
    "Window failed. The result was not shown. Use difiro.exe hh-report or hh-eval.";

/// How the screen ended.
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
    add(LABEL, 30, 0, [8, 8, 62, 10], "&Model .json");
    add(EDIT, MODEL, FIELD, [72, 6, 372, 13], "");
    add(LABEL, 31, 0, [8, 24, 62, 10], "Image &folder");
    add(EDIT, IMAGES, FIELD, [72, 22, 372, 13], "");
    add(LABEL, 32, 0, [8, 40, 62, 10], "&Labels .json");
    add(EDIT, LABELS, FIELD, [72, 38, 372, 13], "");
    add(LABEL, 33, 0, [8, 56, 62, 10], "&New report");
    add(EDIT, OUT, FIELD, [72, 54, 372, 13], "");
    add(LABEL, 34, 0, [8, 72, 62, 10], "&PID");
    add(EDIT, PIDS, FIELD, [72, 70, 372, 13], "");
    // BS_DEFPUSHBUTTON: Enter shows the groups from any field.
    add(BUTTON, GROUPS, TAB | 1, [450, 21, 62, 15], "&Groups");
    add(BUTTON, MATRIX, TAB, [450, 39, 62, 15], "Matri&x");
    let down = |[x, y, w, h]: [u16; 4]| [x, y + SHIFT, w, h];
    add(LABEL, HEAD, PLAIN, down([8, 42, 504, 10]), PROMPT);
    add(TABLE, LIST, REPORT, down([8, 56, 250, 154]), "");
    add(LABEL, 35, 0, down([266, 56, 246, 10]), "&Full result");
    add(EDIT, DETAILS, PANE, down([266, 67, 246, 143]), "");
    add(
        LABEL,
        36,
        PLAIN,
        down([8, 219, 436, 10]),
        "Model, images and labels are read-only. Writes go only to the new report.",
    );
    add(BUTTON, BACK, TAB, down([450, 216, 62, 15]), "&Back");
}

fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   Memory / Module image comparison   ·   {}",
        difiro::VERSION
    );
    kit::template(&title, [WIDTH, HEIGHT], controls)
}

/// The PID field: numbers separated by spaces, commas or |, each one a
/// `--pid` of the shared call, which checks them.
fn pids(text: &str) -> Vec<String> {
    text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '|'))
        .filter(|t| !t.is_empty())
        .flat_map(|t| ["--pid".to_owned(), t.to_owned()])
        .collect()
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
        if !kit::columns(self.child(LIST), &HH_GROUP_COLUMNS) {
            return false;
        }
        let mut ids = FIELDS.to_vec();
        ids.push(DETAILS);
        kit::select_all_shortcut(self.0, &ids);
        match INITIAL.take() {
            Some([model, images]) => self.put(MODEL, &model) && self.put(IMAGES, &images),
            None => true,
        }
    }

    // `columns` set anew when given; the rows always replaced.
    fn fill(self, columns: Option<&[&str; 5]>, rows: Vec<[String; 5]>) -> bool {
        let before = BUSY.replace(true);
        let list = self.child(LIST);
        let ok = columns.is_none_or(|c| kit::recolumn(list, c)) && kit::fill(list, 5, rows);
        BUSY.set(before);
        ok
    }

    fn field(self, id: u16) -> Option<String> {
        self.get(id).map(|t| t.trim().to_owned())
    }

    // The whole visible state follows one reply of the shared call.
    fn show(self, columns: &[&str; 5], rows: Vec<[String; 5]>, head: String, text: String) {
        let head = if self.fill(Some(columns), rows) {
            head
        } else {
            FAILED.to_owned()
        };
        SHOWN.set(true);
        if !(self.put(HEAD, &head) && self.put(DETAILS, &text)) {
            self.end(3);
        }
    }

    fn groups(self) {
        let (Some(model), Some(images), Some(out), Some(p)) = (
            self.field(MODEL),
            self.field(IMAGES),
            self.field(OUT),
            self.get(PIDS),
        ) else {
            return self.end(3);
        };
        let mut args = vec![
            "hh-report".to_owned(),
            model,
            out,
            "--images".into(),
            images,
        ];
        args.extend(pids(&p));
        let reply = difiro::interface::hh_report(&args);
        let rows = reply
            .result
            .as_ref()
            .map(difiro::interface::hh_report_rows)
            .unwrap_or_default();
        self.show(
            &HH_GROUP_COLUMNS,
            rows,
            difiro::interface::hh_report_headline(&reply),
            difiro::interface::hh_report_text(&reply),
        );
    }

    fn matrix(self) {
        let (Some(model), Some(labels), Some(images), Some(out), Some(p)) = (
            self.field(MODEL),
            self.field(LABELS),
            self.field(IMAGES),
            self.field(OUT),
            self.get(PIDS),
        ) else {
            return self.end(3);
        };
        let mut args = vec![
            "hh-eval".to_owned(),
            model,
            labels,
            "--images".into(),
            images,
        ];
        if !out.is_empty() {
            args.extend(["--report".to_owned(), out]);
        }
        args.extend(pids(&p));
        let reply = difiro::interface::hh_eval(&args);
        let rows = reply
            .result
            .as_ref()
            .map(difiro::interface::hh_eval_rows)
            .unwrap_or_default();
        self.show(
            &HH_EVAL_COLUMNS,
            rows,
            difiro::interface::hh_eval_headline(&reply),
            difiro::interface::hh_eval_text(&reply),
        );
    }

    // A changed field makes the result stale, also a refusal.
    fn forget(self) {
        if BUSY.get() || !SHOWN.replace(false) {
            return;
        }
        if !(self.fill(None, Vec::new()) && self.put(HEAD, CHANGED) && self.put(DETAILS, "")) {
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
                (GROUPS, 0) => self.groups(),
                (MATRIX, 0) => self.matrix(),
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

/// Shows the screen, with the model and the image folder filled from the
/// command line, if given. Nothing is compared until the operator asks.
pub(super) fn ask(initial: Option<&[String; 2]>) -> Outcome {
    modal(procedure, initial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use difiro::interface::{Reply, hh_eval, hh_eval_rows, hh_report, hh_report_rows};
    use difiro::mem::{hheval::EvalReport, hhreport::HhReport};
    use kit::probe::{PostMessageW, RUN, click};
    use std::{fs, path::Path};

    thread_local! {
        static CASE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn strings(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    fn table(rows: Vec<[String; 5]>) -> Vec<Vec<String>> {
        rows.into_iter().map(|r| r.to_vec()).collect()
    }

    fn twin_groups(model: &str, images: &str, out: &str, pid: &[&str]) -> Reply<HhReport> {
        let mut a = strings(&["hh-report", model, out, "--images", images]);
        a.extend(strings(pid));
        hh_report(&a)
    }

    fn twin_matrix(model: &str, labels: &str, images: &str, extra: &[&str]) -> Reply<EvalReport> {
        let mut a = strings(&["hh-eval", model, labels, "--images", images]);
        a.extend(strings(extra));
        hh_eval(&a)
    }

    fn exercise(screen: Screen) {
        let case = CASE.with_borrow(Clone::clone);
        let [model, images, labels, pages] = [0, 1, 2, 3].map(|i| case[i].clone());
        let get = |id| screen.get(id).unwrap();
        let grid = || kit::probe::grid(screen.child(LIST), 5);
        let headers = || -> Vec<String> {
            (0..5)
                .map(|c| kit::probe::header(screen.child(LIST), c))
                .collect()
        };
        let set = |id, text: &str| assert!(Form(screen.0).put(id, text));
        let page = |name: &str| Path::new(&pages).join(name).to_str().unwrap().to_owned();
        let clean = |t: &str| {
            let t = t.to_lowercase();
            assert!(!t.contains("malicious") && !t.contains("detected"), "{t}");
        };

        // Filled from the command line, but nothing is compared yet.
        assert_eq!((get(MODEL), get(IMAGES)), (model.clone(), images.clone()));
        assert_eq!((get(LABELS), get(OUT), get(PIDS)), Default::default());
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (PROMPT.to_owned(), String::new())
        );
        assert!(grid().is_empty());
        assert_eq!(headers(), HH_GROUP_COLUMNS);

        // Groups: the window shows what the shared call returns for the
        // same model; the page on disk is the one the text names. The twin
        // page name has the same length, so sizes agree.
        set(OUT, &page("grupy-okno.html"));
        click(screen.0, GROUPS);
        let saved = fs::read(page("grupy-okno.html")).unwrap();
        let sha = difiro::hash(&saved);
        let twin = twin_groups(&model, &images, &page("grupy-twin.html"), &[]);
        let r = twin.result.as_ref().unwrap();
        assert_eq!((twin.status, twin.code), ("deviations", 6));
        assert_eq!(grid(), table(hh_report_rows(r)));
        assert_eq!(grid().len(), 10);
        assert_eq!(get(HEAD), difiro::interface::hh_report_headline(&twin));
        let text = difiro::interface::hh_report_text(&twin)
            .replace(&r.report, &page("grupy-okno.html"))
            .replace(&r.report_sha256, &sha);
        assert_eq!(get(DETAILS), text);
        assert_eq!(saved.len(), r.report_size);
        grid().iter().flatten().for_each(|t| clean(t));
        clean(&get(DETAILS));
        println!("HH grupy {} {sha}", get(HEAD));

        // The same page again: nothing is overwritten.
        click(screen.0, GROUPS);
        let r = twin_groups(&model, &images, &page("grupy-okno.html"), &[]);
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(grid().is_empty());
        assert_eq!(get(HEAD), difiro::interface::hh_report_headline(&r));
        assert_eq!(get(DETAILS), difiro::interface::hh_report_text(&r));
        assert_eq!(fs::read(page("grupy-okno.html")).unwrap(), saved);
        println!("HH istnieje {}", get(HEAD));

        // A changed field hides the result.
        set(OUT, "");
        assert_eq!(
            (get(HEAD), get(DETAILS)),
            (CHANGED.to_owned(), String::new())
        );
        assert!(grid().is_empty());

        // Matrix without a page: the table switches to the matrix.
        set(LABELS, &labels);
        click(screen.0, MATRIX);
        let twin = twin_matrix(&model, &labels, &images, &[]);
        let r = twin.result.as_ref().unwrap();
        assert_eq!((twin.status, twin.code), ("ok", 0));
        assert_eq!(headers(), HH_EVAL_COLUMNS);
        assert_eq!(grid(), table(hh_eval_rows(r)));
        assert_eq!(
            grid(),
            [
                ["consistent", "3", "0", "0", "3"],
                ["deviation", "0", "4", "0", "4"],
                ["not assessed", "0", "0", "3", "3"],
            ]
        );
        assert_eq!(get(HEAD), difiro::interface::hh_eval_headline(&twin));
        assert_eq!(get(DETAILS), difiro::interface::hh_eval_text(&twin));
        assert!(get(DETAILS).contains("Disagreements: 0\r\n"));
        clean(&get(DETAILS));
        println!("HH macierz {}", get(HEAD));

        // Matrix with a page.
        set(OUT, &page("macierz-okno.html"));
        click(screen.0, MATRIX);
        let saved = fs::read(page("macierz-okno.html")).unwrap();
        let twin = twin_matrix(
            &model,
            &labels,
            &images,
            &["--report", &page("macierz-twin.html")],
        );
        let r = twin.result.as_ref().unwrap();
        let text = difiro::interface::hh_eval_text(&twin)
            .replace(r.report.as_deref().unwrap(), &page("macierz-okno.html"))
            .replace(r.report_sha256.as_deref().unwrap(), &difiro::hash(&saved));
        assert_eq!(get(DETAILS), text);
        assert_eq!(get(HEAD), difiro::interface::hh_eval_headline(&twin));
        assert!(get(HEAD).contains("new report saved"));
        println!("HH macierz-raport {} {}", get(HEAD), difiro::hash(&saved));

        // One PID: samples of the other processes stay without observation.
        set(OUT, "");
        set(PIDS, " 100 ");
        click(screen.0, MATRIX);
        let twin = twin_matrix(&model, &labels, &images, &["--pid", "100"]);
        assert_eq!((twin.status, twin.code), ("incomplete", 6));
        assert_eq!(grid(), table(hh_eval_rows(twin.result.as_ref().unwrap())));
        assert_eq!(get(HEAD), difiro::interface::hh_eval_headline(&twin));
        assert_eq!(get(DETAILS), difiro::interface::hh_eval_text(&twin));
        println!("HH pid {}", get(HEAD));

        // Back to the groups: the table switches back, two PIDs.
        set(OUT, &page("grupy-pid.html"));
        set(PIDS, "100, 101");
        click(screen.0, GROUPS);
        let twin = twin_groups(
            &model,
            &images,
            &page("grupy-pid2.html"),
            &["--pid", "100", "--pid", "101"],
        );
        assert_eq!(headers(), HH_GROUP_COLUMNS);
        assert_eq!(grid(), table(hh_report_rows(twin.result.as_ref().unwrap())));
        assert_eq!(get(HEAD), difiro::interface::hh_report_headline(&twin));
        // The process outside the filter stays listed, marked as excluded.
        let out: Vec<_> = grid().into_iter().filter(|r| r[1] == "200").collect();
        assert_eq!(out.len(), 1);
        assert!(out[0][4].contains("outside the PID filter"), "{:?}", out[0]);

        // Refusals: a PID that is not a number, labels of another model,
        // empty fields. No result in the table.
        let refused = |label: &str, button: u16, codes: &[u8]| {
            click(screen.0, button);
            assert!(grid().is_empty(), "{label}");
            let head = get(HEAD);
            assert!(
                codes.iter().any(|c| head.ends_with(&format!(" code {c}"))),
                "{label}: {head}"
            );
            println!("HH {label} {head}");
        };
        set(OUT, "");
        set(PIDS, "abc");
        refused("pid", MATRIX, &[64]);
        assert!(get(HEAD).starts_with("Choose the model, the labels and the image folder"));
        set(PIDS, "");
        let other = page("inne-etykiety.json");
        let t = fs::read_to_string(&labels).unwrap();
        let sha = serde_json::from_str::<serde_json::Value>(&t).unwrap()["model_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        fs::write(&other, t.replace(&sha, &"0".repeat(64))).unwrap();
        set(LABELS, &other);
        refused("obce etykiety", MATRIX, &[4]);
        assert!(get(DETAILS).contains("[hh_labels_model_mismatch]"));
        for id in FIELDS {
            set(id, "");
        }
        refused("puste pola grupy", GROUPS, &[3, 4, 64]);
        refused("puste pola macierz", MATRIX, &[3, 4, 64]);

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
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 18);
    }

    #[test]
    fn pid_field_splits_into_flags() {
        assert_eq!(pids(" 100, 101|7;8\t9 "), {
            let mut v = Vec::new();
            for n in ["100", "101", "7", "8", "9"] {
                v.extend(strings(&["--pid", n]));
            }
            v
        });
        assert!(pids("  ").is_empty());
    }

    // The synthetic HH-06 corpus is written here, so the test needs no
    // prepared files on the lab disk. Folder names carry Polish letters.
    #[test]
    fn native_hh_screen() {
        let temp = std::env::temp_dir().join(format!(
            "difiro-hh-okno-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lab = temp.join("korpus źdźbło");
        fs::create_dir_all(&lab).unwrap();
        let c = difiro::mem::hheval::corpus::write(&lab);
        let pages = temp.join("raporty ż");
        fs::create_dir_all(&pages).unwrap();
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let (model, images) = (text(&c.model), text(&c.images));
        CASE.set(vec![
            model.clone(),
            images.clone(),
            text(&c.labels),
            text(&pages),
        ]);
        assert_eq!(modal(test_proc, Some(&[model, images])), Outcome::Back);
        fs::remove_dir_all(&temp).unwrap();
    }
}
