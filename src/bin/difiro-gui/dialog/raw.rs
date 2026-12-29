//! RAW-01 to RAW-11. The operator supplies a local lab image and a byte range.
use super::kit::{self, BUTTON, EDIT, FIELD, LABEL, PANE, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, Handler, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, Window,
};
use difiro::interface::raw;
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};

const OFFSET: u16 = 502;
const LENGTH: u16 = 503;
const GEOMETRY: u16 = 11;
const SECTOR: u16 = 507;
const CLUSTER: u16 = 508;
const READ: u16 = 10;
const BACK: u16 = 2;
const IMAGE: u16 = 501;
const HTML: u16 = 504;
const ANCHOR: u16 = 505;
const FIND: u16 = 12;
const TARGET: u16 = 509;
const DEL_COMPARE: u16 = 46;
const DEL_PAIRS: u16 = 45;
const DEL_METADATA: u16 = 44;
const DEL_FRAGMENT: u16 = 43;
const IMG_STOP: u16 = 42;
const IMG_FAULT: u16 = 41;
const IMG_SPLIT: u16 = 40;
const IMG_PLAN: u16 = 39;
const IMG_LAYOUT: u16 = 38;
const HIB_INSPECT: u16 = 37;
const VSS_VERSIONS: u16 = 36;
const VSS_PATHS: u16 = 35;
const VSS_LIST: u16 = 34;
const DOWNLOAD: u16 = 33;
const EXPORT: u16 = 32;
const TRANSACTIONS: u16 = 31;
const LOGFILE: u16 = 30;
const RENAME: u16 = 29;
const CHANGES: u16 = 28;
const USN: u16 = 27;
const SDS: u16 = 26;
const I30: u16 = 25;
const SIZES: u16 = 24;
const PATHS: u16 = 23;
const NAMES: u16 = 22;
const TIMES: u16 = 21;
const FILE: u16 = 20;
const BOOT: u16 = 19;
const REGF: u16 = 18;
const STREAMS: u16 = 17;
const LIST: u16 = 16;
const RUNS: u16 = 15;
const RESIDENT: u16 = 14;
const CONFIRM: u16 = 13;
const RECORD: u16 = 512;
const SEQUENCE: u16 = 513;
const FIELDS: [u16; 10] = [
    IMAGE, OFFSET, LENGTH, SECTOR, CLUSTER, TARGET, RECORD, SEQUENCE, HTML, ANCHOR,
];
const HEAD: u16 = 506;
const DETAILS: u16 = 511;
const WIDTH: u16 = 520;
const HEIGHT: u16 = 337;
const PROMPT: &str = "IMG 4–6: segment, reserve, limit (B). Stop 7: after how many parts. Error 4: sector from 0. DEL 4: mask 0–7.";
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
            ".img i&mage",
            "&Start (B)",
            "&Length (B)",
            "&Sector / start / History",
            "&Cluster / len. / PF or -",
            "Fi&le / SHA / record B",
            "&Reference record",
            "Reference s&equence",
            "&HTML report",
            "Report SHA-2&56",
        ])
        .enumerate()
    {
        let y = 6 + i as u16 * 17;
        add(LABEL, 60 + i as u16, 0, [8, y + 2, 74, 10], name);
        add(EDIT, id, FIELD, [86, y, 426, 13], "");
    }
    add(
        BUTTON,
        IMG_LAYOUT,
        TAB,
        [381, 297, 65, 15],
        "IMG partitions",
    );
    add(
        BUTTON,
        DOWNLOAD,
        TAB,
        [288, 297, 89, 15],
        "Downloads and PF (C:)",
    );
    add(
        BUTTON,
        HIB_INSPECT,
        TAB,
        [215, 297, 69, 15],
        "HIB and page file",
    );
    add(
        BUTTON,
        VSS_VERSIONS,
        TAB,
        [146, 297, 65, 15],
        "VSS versions",
    );
    add(BUTTON, VSS_PATHS, TAB, [77, 297, 65, 15], "VSS paths");
    add(BUTTON, VSS_LIST, TAB, [8, 297, 65, 15], "VSS snapshots");
    add(BUTTON, EXPORT, TAB, [441, 232, 71, 15], "MFT export");
    add(BUTTON, USN, TAB, [8, 232, 65, 15], "USN versions");
    add(BUTTON, CHANGES, TAB, [77, 232, 74, 15], "USN changes");
    add(BUTTON, RENAME, TAB, [155, 232, 90, 15], "USN rename");
    add(
        BUTTON,
        TRANSACTIONS,
        TAB,
        [338, 232, 99, 15],
        "$LogFile transactions",
    );
    add(BUTTON, LOGFILE, TAB, [249, 232, 85, 15], "$LogFile pages");
    add(BUTTON, SDS, TAB, [8, 175, 54, 15], "$SDS ID");
    add(BUTTON, PATHS, TAB, [65, 175, 62, 15], "MFT paths");
    add(BUTTON, I30, TAB, [130, 175, 58, 15], "$I30 index");
    add(BUTTON, SIZES, TAB, [191, 175, 72, 15], "Data sizes");
    add(BUTTON, NAMES, TAB, [266, 175, 74, 15], "Names &and parents");
    add(BUTTON, TIMES, TAB, [343, 175, 74, 15], "&Times in FILE");
    add(BUTTON, FILE, TAB, [420, 175, 92, 15], "Check &FILE record");
    add(BUTTON, READ, TAB | 1, [8, 194, 85, 15], "Check &bounds");
    add(
        BUTTON,
        GEOMETRY,
        TAB,
        [97, 194, 113, 15],
        "Compare &NTFS geometry",
    );
    add(BUTTON, FIND, TAB, [214, 194, 95, 15], "&Find file in MFT");
    add(
        BUTTON,
        CONFIRM,
        TAB,
        [313, 194, 96, 15],
        "Compare &reference",
    );
    add(BUTTON, RESIDENT, TAB, [413, 194, 99, 15], "E&xtract data");
    add(BUTTON, RUNS, TAB, [8, 213, 95, 15], "&Runs, holes, LZNT1");
    add(BUTTON, LIST, TAB, [107, 213, 93, 15], "&Attribute list");
    add(BUTTON, STREAMS, TAB, [204, 213, 87, 15], "Str&eams");
    add(
        BUTTON,
        REGF,
        TAB,
        [295, 213, 115, 15],
        "SHA-256 and &REGF (LAB-ROOT)",
    );
    add(BUTTON, BOOT, TAB, [414, 213, 98, 15], "&MFT record size");
    add(LABEL, HEAD, PLAIN, [8, 318, 504, 12], PROMPT);
    add(EDIT, DETAILS, PANE, [8, 251, 231, 39], "");
    add(
        BUTTON,
        DEL_FRAGMENT,
        TAB,
        [312, 251, 65, 15],
        "Fragment DEL",
    );
    add(BUTTON, DEL_COMPARE, TAB, [243, 251, 65, 15], "Compare DEL");
    add(BUTTON, DEL_PAIRS, TAB, [243, 271, 65, 15], "DEL pairs");
    add(BUTTON, DEL_METADATA, TAB, [312, 271, 65, 15], "DEL trash");
    add(BUTTON, IMG_STOP, TAB, [381, 271, 65, 15], "Stop IMG");
    add(BUTTON, IMG_FAULT, TAB, [381, 251, 65, 15], "IMG error");
    add(BUTTON, IMG_SPLIT, TAB, [450, 271, 62, 15], "Split IMG");
    add(BUTTON, IMG_PLAN, TAB, [450, 251, 62, 15], "Plan IMG");
    add(BUTTON, BACK, TAB, [450, 297, 62, 15], "&Back");
}
fn template() -> Vec<u32> {
    let title = format!("DiFiro   |   Lab image / RAW   ·   {}", difiro::VERSION);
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
            &[
                IMAGE, OFFSET, LENGTH, SECTOR, CLUSTER, TARGET, RECORD, SEQUENCE, HTML, ANCHOR,
                DETAILS,
            ],
        );
        INITIAL.take().is_none_or(|fields| {
            FIELDS
                .into_iter()
                .zip(fields)
                .all(|(id, v)| self.put(id, &v))
        })
    }
    fn read(self, action: u16) {
        let [
            Some(image),
            Some(offset),
            Some(length),
            Some(sector),
            Some(cluster),
            Some(target),
            Some(record),
            Some(sequence),
            Some(html),
            Some(anchor),
        ] = FIELDS.map(|id| self.get(id))
        else {
            return self.end(3);
        };
        let mut args = if matches!(
            action,
            FIND | CONFIRM | RESIDENT | RUNS | SIZES | LIST | STREAMS
        ) {
            vec![
                if action == SIZES {
                    "mft-sizes"
                } else if action == STREAMS {
                    "raw-streams"
                } else if action == LIST {
                    "raw-list"
                } else if action == RUNS {
                    "raw-runs"
                } else if action == RESIDENT {
                    "raw-resident"
                } else if action == CONFIRM {
                    "raw-reference"
                } else {
                    "raw-path"
                }
                .into(),
                image,
                offset,
                length,
                sector,
                cluster,
                target,
            ]
        } else if action == DEL_COMPARE {
            vec!["del-compare".into(), image, offset, length]
        } else if action == DEL_PAIRS {
            vec!["del-pairs".into(), image, offset, length]
        } else if action == DEL_METADATA {
            vec!["del-metadata".into(), image, offset, length]
        } else if action == DEL_FRAGMENT {
            vec!["del-fragment".into(), image, offset, length, sector]
        } else if action == IMG_FAULT {
            vec!["img-fault".into(), image, offset, length, sector]
        } else if matches!(action, IMG_PLAN | IMG_SPLIT | IMG_STOP) {
            vec![
                if action == IMG_PLAN {
                    "img-plan"
                } else if action == IMG_STOP {
                    "img-stop"
                } else {
                    "img-split"
                }
                .into(),
                image,
                offset,
                length,
                sector,
                cluster,
                target,
            ]
        } else if action == IMG_LAYOUT {
            vec!["img-layout".into(), image, offset, length]
        } else if action == HIB_INSPECT {
            vec!["hib-inspect".into(), image, offset, length]
        } else if action == VSS_VERSIONS {
            vec!["vss-versions".into(), image, offset, length]
        } else if action == VSS_PATHS {
            vec!["vss-paths".into(), image, offset, length]
        } else if action == VSS_LIST {
            vec!["vss-list".into(), image, offset, length]
        } else if action == DOWNLOAD {
            vec![
                "time-download".into(),
                image,
                offset,
                length,
                target,
                record.clone(),
                sequence.clone(),
                sector,
                cluster,
            ]
        } else if action == EXPORT {
            vec!["mft-export".into(), image, offset, length, target]
        } else if action == PATHS {
            vec!["mft-paths".into(), image, offset, length, target]
        } else if action == RENAME {
            vec!["mft-rename".into(), image, offset, length, sector, cluster]
        } else if action == SDS {
            vec!["mft-sds".into(), image, offset, length, sector, cluster]
        } else if action == CHANGES {
            vec!["mft-changes".into(), image, offset, length]
        } else if action == TRANSACTIONS {
            vec!["mft-transactions".into(), image, offset, length]
        } else if action == LOGFILE {
            vec!["mft-logfile".into(), image, offset, length]
        } else if action == USN {
            vec!["mft-usn".into(), image, offset, length]
        } else if action == I30 {
            vec!["mft-i30".into(), image, offset, length]
        } else if action == NAMES {
            vec!["mft-names".into(), image, offset, length]
        } else if action == TIMES {
            vec!["mft-times".into(), image, offset, length]
        } else if action == FILE {
            vec!["mft-file".into(), image, offset, length]
        } else if action == REGF {
            vec!["raw-regf".into(), image, offset, length, target]
        } else if matches!(action, GEOMETRY | BOOT) {
            vec![
                if action == BOOT {
                    "mft-boot"
                } else {
                    "raw-geometry"
                }
                .into(),
                image,
                offset,
                length,
                sector,
                cluster,
            ]
        } else {
            vec!["raw-bounds".into(), image, offset, length]
        };
        if matches!(
            action,
            PATHS | CONFIRM | RESIDENT | RUNS | SIZES | LIST | STREAMS
        ) {
            args.extend([record, sequence]);
        } else if action == IMG_STOP {
            args.push(record);
        }
        if !anchor.is_empty() {
            args.extend(["--check".into(), html, anchor]);
        } else if !html.is_empty() {
            args.extend(["--html".into(), html]);
        }
        let result = raw::inspect(&args);
        SHOWN.set(true);
        if !(self.put(HEAD, raw::headline(&result)) && self.put(DETAILS, &raw::text(&result))) {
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
                (
                    id @ (READ | DEL_COMPARE | DEL_PAIRS | DEL_METADATA | DEL_FRAGMENT | IMG_STOP
                    | IMG_FAULT | IMG_SPLIT | IMG_PLAN | IMG_LAYOUT | HIB_INSPECT
                    | VSS_VERSIONS | VSS_PATHS | VSS_LIST | DOWNLOAD | PATHS | EXPORT
                    | TRANSACTIONS | LOGFILE | USN | CHANGES | RENAME | SDS | I30 | NAMES
                    | TIMES | FILE | BOOT | GEOMETRY | FIND | CONFIRM | RESIDENT | RUNS
                    | SIZES | LIST | STREAMS | REGF),
                    0,
                ) => self.read(id),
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
        let args = ["raw-bounds".into(), get(IMAGE), get(OFFSET), get(LENGTH)];
        let r = raw::inspect(&args);
        click(screen.0, READ);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        if let Ok(out) = std::env::var("DIFIRO_RAW_OKNO") {
            assert_eq!(r.code, 0);
            std::fs::write(out, get(DETAILS)).unwrap();
        } else if std::env::var("DIFIRO_RAW_GEOMETRY").is_err() {
            assert_ne!(r.code, 0);
        }
        assert!(Form(screen.0).put(SECTOR, "512"));
        assert!(Form(screen.0).put(CLUSTER, "1024"));
        click(screen.0, GEOMETRY);
        assert!(
            get(DETAILS).contains("[cluster_mismatch]")
                || std::env::var("DIFIRO_RAW_GEOMETRY").is_err()
        );
        assert!(Form(screen.0).put(CLUSTER, "2048"));
        assert!(get(DETAILS).is_empty());
        click(screen.0, GEOMETRY);
        let args = [
            "raw-geometry".into(),
            get(IMAGE),
            get(OFFSET),
            get(LENGTH),
            get(SECTOR),
            get(CLUSTER),
        ];
        let r = raw::inspect(&args);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        if let Ok(out) = std::env::var("DIFIRO_RAW_GEOMETRY") {
            assert_eq!(r.status, "geometry_matches");
            std::fs::write(out, get(DETAILS)).unwrap();
        } else {
            assert_ne!(r.code, 0);
        }
        assert!(Form(screen.0).put(TARGET, "A/file.txt"));
        assert!(get(DETAILS).is_empty());
        click(screen.0, FIND);
        let args = [
            "raw-path".into(),
            get(IMAGE),
            get(OFFSET),
            get(LENGTH),
            get(SECTOR),
            get(CLUSTER),
            get(TARGET),
        ];
        let r = raw::inspect(&args);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        assert_ne!(r.code, 0);
        assert!(Form(screen.0).put(RECORD, "18"));
        assert!(get(DETAILS).is_empty());
        click(screen.0, CONFIRM);
        assert_eq!(get(HEAD), raw::headline(&raw::inspect(&[])));
        assert!(Form(screen.0).put(SEQUENCE, "1"));
        assert!(get(DETAILS).is_empty());
        let mut args = Vec::from(args);
        args[0] = "raw-reference".into();
        args.extend([get(RECORD), get(SEQUENCE)]);
        let r = raw::inspect(&args);
        click(screen.0, CONFIRM);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        assert_ne!(r.code, 0);
        args[0] = "raw-resident".into();
        let r = raw::inspect(&args);
        click(screen.0, RESIDENT);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        assert_ne!(r.code, 0);
        args[0] = "raw-runs".into();
        let r = raw::inspect(&args);
        click(screen.0, RUNS);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        assert_ne!(r.code, 0);
        args[0] = "mft-sizes".into();
        let r = raw::inspect(&args);
        click(screen.0, SIZES);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        assert_ne!(r.code, 0);
        args[0] = "raw-streams".into();
        let r = raw::inspect(&args);
        click(screen.0, STREAMS);
        assert_eq!(get(HEAD), raw::headline(&r));
        assert_eq!(get(DETAILS), raw::text(&r));
        assert_ne!(r.code, 0);
        click(screen.0, REGF);
        assert_eq!(get(HEAD), raw::headline(&raw::inspect(&[])));
        for id in FIELDS {
            assert!(Form(screen.0).put(id, "x"));
            assert_eq!(get(HEAD), CHANGED);
            assert!(get(DETAILS).is_empty());
            click(screen.0, READ);
        }
        assert_eq!(get(HEAD), raw::headline(&raw::inspect(&[])));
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
        assert_eq!(
            kit::probe::layout([WIDTH, HEIGHT], controls),
            2 * FIELDS.len() + usize::from(DEL_COMPARE - READ + 1) + 3
        );
    }
    #[test]
    fn native_raw_screen() {
        let image = std::env::var("DIFIRO_RAW_IMAGE").unwrap_or_else(|_| "missing.img".into());
        let fields = [image, "512".into(), "4096".into()];
        assert_eq!(modal(test_proc, Some(&fields)), Outcome::Back);
    }
}
