//! UI-16. The start screen: Collect, View or, since RC-06, the plan of a
//! directory tree. It only names this computer
//! and the rights of this process, through `difiro::station`, the call behind
//! `difiro.exe station`. It reads no session and asks for no elevation.
use super::kit::{self, BUTTON, LABEL, PLAIN, TAB};
use super::{
    DialogBoxIndirectParamW, EndDialog, GetDlgItem, Handler, MapDialogRect, Rect, SendMessageW,
    WM_CLOSE, WM_COMMAND, WM_INITDIALOG, Window, wide,
};
use std::{cell::Cell, ptr::null_mut};

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike_out: u32,
        char_set: u32,
        precision: u32,
        clipping: u32,
        quality: u32,
        pitch: u32,
        face: *const u16,
    ) -> Window;
    fn DeleteObject(object: Window) -> i32;
}

const COLLECT: u16 = 10;
const VIEW: u16 = 11;
const TREE: u16 = 12;
const IMAGES: u16 = 13;
const SHORTCUT: u16 = 14;
const JUMP_LIST: u16 = 15;
const SHELLBAGS: u16 = 16;
const USB: u16 = 17;
const RAW: u16 = 18;
const WEB: u16 = 19;
const COPY_REPORT: u16 = 23;
const INDICATORS: u16 = 25;
const SCOPE: u16 = 24;
const CREDENTIALS: u16 = 26;
const MEMORY: u16 = 27;
const TIME: u16 = 22;
const CLOUD: u16 = 21;
const MAIL: u16 = 20;
const CLOSE: u16 = 2;
const HEADING: u16 = 401;
const STATION: u16 = 403;
const WIDTH: u16 = 340;
const HEIGHT: u16 = 257;
/// Height of the heading in dialog units, half as tall again as the text.
const TALL: i32 = 12;

const TITLE: &str = "What do you want to do?";
const LEAD: &str = "Choose whether to collect data from this computer or review a saved session.";
const COLLECT_TEXT: &str = "&Collect\r\nCreate a session on this computer. First you check the plan and the output location.";
const VIEW_TEXT: &str = "&View\r\nOpen a saved session read-only, after a checksum check.";
const IMAGES_TEXT: &str = "Module &image comparison";
const SHORTCUT_TEXT: &str = ".lnk &shortcut read";
const JUMP_LIST_TEXT: &str = "&Jump List read";

/// What the operator chose on the start screen.
#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum Choice {
    Collect,
    View,
    TreePlan,
    Images,
    Shortcut,
    JumpList,
    ShellBags,
    Usb,
    Raw,
    Web,
    Mail,
    Cloud,
    Credentials,
    Memory,
    CopyReport,
    Scope,
    Indicators,
    Chronology,
    Close,
    NoSpace,
    Failed,
}

thread_local! {
    // Font of the heading, owned from the first message to the end of `ask`.
    static FONT: Cell<Window> = const { Cell::new(null_mut()) };
}

// Creation order is the tab order: the first choice has the focus.
fn controls(add: kit::Add) {
    const CHOICE: u32 = TAB | 0x2000; // BS_MULTILINE
    add(LABEL, HEADING, PLAIN, [12, 10, 316, 14], TITLE);
    add(LABEL, 402, PLAIN, [12, 27, 316, 10], LEAD);
    add(BUTTON, COLLECT, CHOICE, [12, 42, 316, 36], COLLECT_TEXT);
    add(BUTTON, VIEW, CHOICE, [12, 82, 316, 36], VIEW_TEXT);
    add(LABEL, STATION, PLAIN, [12, 125, 316, 10], "");
    add(BUTTON, TREE, TAB, [12, 142, 156, 15], "Folder &tree plan");
    add(BUTTON, IMAGES, TAB, [172, 142, 156, 15], IMAGES_TEXT);
    add(BUTTON, SHORTCUT, TAB, [12, 160, 156, 15], SHORTCUT_TEXT);
    add(BUTTON, JUMP_LIST, TAB, [172, 160, 156, 15], JUMP_LIST_TEXT);
    add(BUTTON, INDICATORS, TAB, [12, 180, 96, 15], "&Indicators");
    add(
        BUTTON,
        SHELLBAGS,
        TAB,
        [112, 180, 98, 15],
        "ShellB&ags keys",
    );
    add(BUTTON, MAIL, TAB, [266, 180, 62, 15], "Mail (&E)");
    add(BUTTON, USB, TAB, [214, 180, 48, 15], "&USB");
    add(BUTTON, RAW, TAB, [112, 198, 76, 15], "&RAW image");
    add(BUTTON, CLOUD, TAB, [192, 198, 70, 15], "C&loud");
    add(BUTTON, WEB, TAB, [12, 198, 96, 15], "&Web profiles");
    add(BUTTON, COPY_REPORT, TAB, [90, 216, 76, 15], "Cop&y report");
    add(BUTTON, TIME, TAB, [12, 216, 74, 15], "Timeline (&T)");
    add(
        BUTTON,
        SCOPE,
        TAB,
        [170, 216, 82, 15],
        "Collection pro&files",
    );
    add(BUTTON, CREDENTIALS, TAB, [256, 216, 72, 15], "Cre&dentials");
    add(BUTTON, MEMORY, TAB, [12, 234, 96, 15], "&Memory image");
    add(BUTTON, CLOSE, TAB, [266, 198, 62, 15], "&Close");
}

fn template() -> Vec<u32> {
    let title = format!("DiFiro   |   Start   ·   {}   ·   GuidLab", difiro::VERSION);
    kit::template(&title, [WIDTH, HEIGHT], controls)
}

fn end(window: Window, code: isize) {
    // SAFETY: only called from the modal dialog procedure.
    unsafe {
        EndDialog(window, code);
    }
}

// Best effort: without the larger font the heading keeps the dialog font.
fn enlarge(window: Window) {
    let mut rect = Rect {
        bottom: TALL,
        ..Rect::default()
    };
    // SAFETY: live dialog and child of this callback. The strings outlive the
    // calls. The font is deleted in `ask`, after the dialog and its controls.
    unsafe {
        if MapDialogRect(window, &mut rect) == 0 {
            return;
        }
        // semibold, DEFAULT_CHARSET, CLEARTYPE_QUALITY
        let font = CreateFontW(
            rect.bottom,
            0,
            0,
            0,
            600,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Segoe UI").as_ptr(),
        );
        if !font.is_null() {
            FONT.set(font);
            // WM_SETFONT
            SendMessageW(GetDlgItem(window, HEADING.into()), 0x30, font as usize, 1);
        }
    }
}

// UI-10. Check the real outer bounds including the frame, taskbar and
// scaling before offering a choice. Negative monitor coordinates are valid.
pub(super) fn fits(work: Option<Rect>, outer: Option<Rect>) -> bool {
    work.zip(outer)
        .is_some_and(|(area, frame)| area.contains(frame))
}

fn handle(window: Window, message: u32, w: usize) -> isize {
    match message {
        WM_INITDIALOG => {
            if !kit::screen_fits(window, controls) {
                end(window, 4);
                return 1;
            }
            enlarge(window);
            let line = difiro::station::Station::current().line();
            if !super::Form(window).put(STATION, &line) {
                end(window, 3);
            }
        }
        WM_CLOSE => end(window, 1),
        WM_COMMAND => match (w as u16, (w >> 16) as u16) {
            (
                COLLECT | VIEW | TREE | IMAGES | SHORTCUT | JUMP_LIST | SHELLBAGS | USB | RAW | WEB
                | MAIL | CLOUD | TIME | COPY_REPORT | SCOPE | INDICATORS | CREDENTIALS | MEMORY,
                0,
            ) => end(window, (w & 0xFFFF) as isize),
            (CLOSE, 0) => end(window, 1),
            _ => return 0,
        },
        _ => return 0,
    }
    1
}

unsafe extern "system" fn procedure(window: Window, message: u32, w: usize, _l: isize) -> isize {
    std::panic::catch_unwind(|| handle(window, message, w)).unwrap_or_else(|_| {
        end(window, 3);
        1
    })
}

fn modal(callback: Handler) -> Choice {
    let data = template();
    // SAFETY: the aligned template outlives the modal loop. Only standard
    // system classes are used.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    let font = FONT.replace(null_mut());
    if !font.is_null() {
        // SAFETY: the dialog that used the font is destroyed.
        unsafe {
            DeleteObject(font);
        }
    }
    match result {
        1 => Choice::Close,
        4 => Choice::NoSpace,
        r if r == COLLECT as isize => Choice::Collect,
        r if r == VIEW as isize => Choice::View,
        r if r == TREE as isize => Choice::TreePlan,
        r if r == IMAGES as isize => Choice::Images,
        r if r == SHORTCUT as isize => Choice::Shortcut,
        r if r == JUMP_LIST as isize => Choice::JumpList,
        r if r == USB as isize => Choice::Usb,
        r if r == COPY_REPORT as isize => Choice::CopyReport,
        r if r == INDICATORS as isize => Choice::Indicators,
        r if r == SCOPE as isize => Choice::Scope,
        r if r == TIME as isize => Choice::Chronology,
        r if r == CLOUD as isize => Choice::Cloud,
        r if r == CREDENTIALS as isize => Choice::Credentials,
        r if r == MEMORY as isize => Choice::Memory,
        r if r == MAIL as isize => Choice::Mail,
        r if r == WEB as isize => Choice::Web,
        r if r == RAW as isize => Choice::Raw,
        r if r == SHELLBAGS as isize => Choice::ShellBags,
        _ => Choice::Failed,
    }
}

pub(super) fn ask() -> Choice {
    modal(procedure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN, click, enabled};

    thread_local! {
        static PRESS: Cell<u16> = const { Cell::new(0) };
    }

    fn exercise(window: Window) {
        let get = |id| super::super::Form(window).get(id).unwrap();
        let station = difiro::station::Station::current();
        assert_eq!(get(STATION), station.line());
        assert_eq!(get(HEADING), TITLE);
        // The line names this computer, as Windows reports it to every program.
        let name = std::env::var("COMPUTERNAME").unwrap();
        assert!(!name.is_empty() && station.name.len() >= name.len());
        assert!(station.name[..name.len()].eq_ignore_ascii_case(&name));
        assert!(get(STATION).starts_with(&format!("This computer: {}   ·   ", station.name)));
        assert!(get(COLLECT).starts_with("&Collect\r\n"));
        assert!(get(VIEW).starts_with("&View\r\n"));
        assert!(enabled(window, COLLECT) && enabled(window, VIEW) && enabled(window, CLOSE));
        assert!(enabled(window, TREE));
        assert_eq!(get(TREE), "Folder &tree plan");
        assert!(enabled(window, IMAGES));
        assert_eq!(get(IMAGES), IMAGES_TEXT);
        assert!(enabled(window, SHORTCUT));
        assert_eq!(get(SHORTCUT), SHORTCUT_TEXT);
        assert!(enabled(window, JUMP_LIST));
        assert_eq!(get(JUMP_LIST), JUMP_LIST_TEXT);
        assert!(enabled(window, SHELLBAGS));
        assert!(enabled(window, USB));
        assert!(enabled(window, RAW));
        assert!(enabled(window, WEB));
        assert!(enabled(window, SCOPE));
        assert!(enabled(window, CREDENTIALS));
        assert!(enabled(window, MEMORY));
        assert!(enabled(window, TIME));
        assert!(enabled(window, COPY_REPORT));
        assert_eq!(get(WEB), "&Web profiles");
        assert!(!FONT.get().is_null());
        if PRESS.get() == COLLECT {
            println!("START {}", get(STATION));
        }
        click(window, PRESS.get());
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
    fn small_work_area() {
        let area = Rect {
            left: -640,
            top: 0,
            right: 0,
            bottom: 480,
        };
        assert!(fits(Some(area), Some(area)));
        for cropped in [
            Rect { left: -641, ..area },
            Rect { top: -1, ..area },
            Rect { right: 1, ..area },
            Rect {
                bottom: 481,
                ..area
            },
            Rect { bottom: 0, ..area },
        ] {
            assert!(!fits(Some(area), Some(cropped)));
        }
        assert!(!fits(
            Some(Rect {
                bottom: 440,
                ..area
            }),
            Some(area)
        ));
        assert!(!fits(None, Some(area)));
        assert!(!fits(Some(area), None));
        assert!(super::super::LAYOUT_ERROR.contains("difiro.exe modules"));
        super::super::startup::TINY.set(true);
        let choice = modal(test_proc);
        super::super::startup::TINY.set(false);
        assert_eq!(choice, Choice::NoSpace);
        assert!(FONT.get().is_null());
    }

    #[test]
    fn layout_keeps_every_control_apart() {
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 22);
    }

    // Each button ends the screen with its own choice and frees the font.
    #[test]
    fn native_choices() {
        for (id, choice) in [
            (COLLECT, Choice::Collect),
            (VIEW, Choice::View),
            (TREE, Choice::TreePlan),
            (IMAGES, Choice::Images),
            (SHORTCUT, Choice::Shortcut),
            (JUMP_LIST, Choice::JumpList),
            (SHELLBAGS, Choice::ShellBags),
            (USB, Choice::Usb),
            (RAW, Choice::Raw),
            (WEB, Choice::Web),
            (MAIL, Choice::Mail),
            (CLOUD, Choice::Cloud),
            (CREDENTIALS, Choice::Credentials),
            (MEMORY, Choice::Memory),
            (COPY_REPORT, Choice::CopyReport),
            (TIME, Choice::Chronology),
            (SCOPE, Choice::Scope),
            (INDICATORS, Choice::Indicators),
            (CLOSE, Choice::Close),
        ] {
            PRESS.set(id);
            assert_eq!(modal(test_proc), choice);
            assert!(FONT.get().is_null());
        }
    }
}
