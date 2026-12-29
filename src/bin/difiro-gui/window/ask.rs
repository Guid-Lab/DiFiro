//! Small dialogs of the main window.
use super::win32::{self, Listed, WM_COMMAND, WM_NOTIFY, WS_BORDER, WS_TABSTOP, Window, list};
use std::path::Path;
use std::{
    cell::{Cell, RefCell},
    ffi::c_void,
    ptr::null_mut,
};

type Handler<'a> = &'a dyn Fn(Window, u32, usize, isize) -> isize;
// 32-bit Windows has these two under the names of the 32-bit forms.
#[allow(clashing_extern_declarations)]
unsafe extern "system" {
    fn DialogBoxIndirectParamW(
        instance: *mut c_void,
        template: *const u32,
        parent: Window,
        procedure: unsafe extern "system" fn(Window, u32, usize, isize) -> isize,
        value: isize,
    ) -> isize;
    fn EndDialog(window: Window, result: isize) -> i32;
    fn GetDlgItem(window: Window, id: i32) -> Window;
    #[cfg_attr(target_pointer_width = "32", link_name = "GetWindowLongW")]
    fn GetWindowLongPtrW(window: Window, index: i32) -> isize;
    #[cfg_attr(target_pointer_width = "32", link_name = "SetWindowLongW")]
    fn SetWindowLongPtrW(window: Window, index: i32, value: isize) -> isize;
}

const WM_INITDIALOG: u32 = 0x110;
/// Behind the result and the procedure of the dialog.
const DWLP_USER: i32 = 2 * size_of::<usize>() as i32;
const OK: usize = 1;
const CANCEL: usize = 2;
const EN_CHANGE: usize = 0x300;
const BM_GETCHECK: u32 = 0xf0;
const BS_AUTOCHECKBOX: u32 = 3;
const ES_PASSWORD: u32 = 0x20;

struct Part<'a> {
    class: &'a str,
    style: u32,
    /// Left, top, width and height in dialog units.
    area: [u16; 4],
    id: u16,
    text: &'a str,
}

fn label(id: u16, area: [u16; 4], text: &str) -> Part<'_> {
    Part {
        class: "Static",
        style: 0x80,
        area,
        id,
        text,
    }
}

/// Alt and the letter after & go to the field that follows.
fn field(id: u16, area: [u16; 4], text: &str) -> Part<'_> {
    Part {
        style: 0,
        ..label(id, area, text)
    }
}

fn button(id: usize, area: [u16; 4], text: &str) -> Part<'_> {
    Part {
        class: "Button",
        style: WS_TABSTOP | u32::from(id == OK),
        area,
        id: id as u16,
        text,
    }
}

fn template(title: &str, size: [u16; 2], parts: &[Part]) -> Vec<u32> {
    // DS_SETFONT | DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU
    let count = parts.len() as u16;
    let mut words = vec![0x08c0, 0x80c8, 0, 0, count, 0, 0, size[0], size[1], 0, 0];
    words.extend(win32::wide(title));
    words.push(9);
    words.extend(win32::wide("Segoe UI"));
    for part in parts {
        if words.len() % 2 == 1 {
            words.push(0);
        }
        let style = part.style | 0x5000_0000;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(part.area);
        words.push(part.id);
        words.extend(win32::wide(part.class));
        words.extend(win32::wide(part.text));
        words.push(0);
    }
    if words.len() % 2 == 1 {
        words.push(0);
    }
    words
        .chunks_exact(2)
        .map(|w| u32::from(w[0]) | u32::from(w[1]) << 16)
        .collect()
}

unsafe extern "system" fn procedure(window: Window, id: u32, w: usize, l: isize) -> isize {
    // SAFETY: the value is the handler that `dialog` keeps alive until the
    // dialog closes. Before WM_INITDIALOG it is zero.
    unsafe {
        if id == WM_INITDIALOG {
            SetWindowLongPtrW(window, DWLP_USER, l);
        }
        let handler = GetWindowLongPtrW(window, DWLP_USER) as *const Handler<'static>;
        if handler.is_null() {
            return 0;
        }
        (*handler)(window, id, w, l)
    }
}

fn dialog(parent: Window, title: &str, size: [u16; 2], parts: &[Part], handler: Handler) -> bool {
    let template = template(title, size, parts);
    // SAFETY: the template is aligned and complete. The call returns after the
    // dialog closed, so the handler outlives every message.
    unsafe {
        DialogBoxIndirectParamW(
            null_mut(),
            template.as_ptr(),
            parent,
            procedure,
            &raw const handler as isize,
        ) == OK as isize
    }
}

fn close(window: Window, result: usize) -> isize {
    // SAFETY: called from the procedure of this dialog.
    unsafe { EndDialog(window, result as isize) };
    1
}

fn part(window: Window, id: i32) -> Window {
    // SAFETY: a missing control gives null, which later calls ignore.
    unsafe { GetDlgItem(window, id) }
}

pub struct Choice {
    pub id: &'static str,
    pub name: &'static str,
    pub group: &'static str,
    pub state: String,
}

/// Go to category: the first match is selected, Enter opens it.
pub fn category(parent: Window, choices: &[Choice]) -> Option<&'static str> {
    const FIELD: i32 = 10;
    const LIST: i32 = 11;
    let shown = RefCell::new((0..choices.len()).collect::<Vec<_>>());
    let found = Cell::new(None);
    let refresh = |window: Window| {
        let text = win32::text_of(part(window, FIELD)).to_lowercase();
        let rows: Vec<_> = (0..choices.len())
            .filter(|&n| {
                let c = &choices[n];
                c.name.to_lowercase().contains(&text) || c.group.to_lowercase().contains(&text)
            })
            .collect();
        let rows_count = rows.len();
        // A name that starts with the text comes before one that contains it.
        let best = rows
            .iter()
            .position(|&n| choices[n].name.to_lowercase().starts_with(&text))
            .unwrap_or(0);
        *shown.borrow_mut() = rows;
        let table = part(window, LIST);
        list::select(table, None);
        list::count(table, rows_count);
        win32::enable(part(window, OK as i32), rows_count > 0);
        if rows_count > 0 {
            list::select(table, Some(best));
            list::see(table, best);
        }
        win32::redraw(table);
    };
    let accept = |window: Window| {
        let row = list::selected(part(window, LIST));
        let Some(n) = row.and_then(|r| shown.borrow().get(r).copied()) else {
            return 1;
        };
        found.set(Some(choices[n].id));
        close(window, OK)
    };
    let handler = |window: Window, id: u32, w: usize, l: isize| match id {
        WM_INITDIALOG => {
            let table = part(window, LIST);
            // LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER
            win32::send(table, 0x1036, 0, 0x10020);
            let px = |points: i32| points * win32::dpi(window) as i32 / 96;
            list::columns(
                table,
                &[
                    ("Category", px(170), false),
                    ("Group", px(140), false),
                    ("State", px(94), false),
                ],
            );
            refresh(window);
            1
        }
        WM_COMMAND => match (w & 0xffff, w >> 16) {
            (OK, _) => accept(window),
            (CANCEL, _) => close(window, CANCEL),
            (n, EN_CHANGE) if n == FIELD as usize => {
                refresh(window);
                1
            }
            _ => 0,
        },
        WM_NOTIFY => {
            // SAFETY: WM_NOTIFY carries a structure that starts with a notice.
            let notice = unsafe { *(l as *const win32::Notice) };
            if notice.id != LIST as usize {
                return 0;
            }
            match notice.code {
                list::GET_TEXT => {
                    // SAFETY: the code names an item request.
                    unsafe {
                        list::answer(l, |row, column| {
                            let rows = shown.borrow();
                            let Some(c) = rows.get(row).and_then(|&n| choices.get(n)) else {
                                return String::new();
                            };
                            match column {
                                0 => c.name.to_string(),
                                1 => c.group.to_string(),
                                _ => c.state.clone(),
                            }
                        });
                    }
                    0
                }
                list::DOUBLE_CLICK => {
                    // SAFETY: the code names a list notice.
                    let row = unsafe { (*(l as *const Listed)).item };
                    if row >= 0 { accept(window) } else { 0 }
                }
                _ => 0,
            }
        }
        _ => 0,
    };
    let parts = [
        field(20, [8, 8, 246, 9], "&Category or group:"),
        Part {
            class: "Edit",
            style: WS_TABSTOP | WS_BORDER | 0x80,
            area: [8, 19, 246, 13],
            id: FIELD as u16,
            text: "",
        },
        Part {
            class: "SysListView32",
            style: WS_TABSTOP | WS_BORDER | 0x500d,
            area: [8, 37, 246, 96],
            id: LIST as u16,
            text: "Categories",
        },
        label(
            21,
            [8, 138, 246, 9],
            "Categories without entries are listed too.",
        ),
        button(OK, [150, 152, 50, 14], "Go to"),
        button(CANCEL, [204, 152, 50, 14], "Cancel"),
    ];
    dialog(parent, "Go to category", [262, 172], &parts, &handler);
    found.get()
}

pub fn about(parent: Window, automatic: bool) {
    let version = format!(
        "Version {}   /   {}-bit",
        env!("CARGO_PKG_VERSION"),
        usize::BITS
    );
    let updates = if automatic {
        "Daily rule updates are on. DiFiro checks GitHub."
    } else {
        "Daily rule updates are off."
    };
    let parts = [
        Part {
            style: 0x0d,
            ..label(10, [0, 0, 292, 46], "DiFiro")
        },
        label(11, [14, 56, 260, 14], "Windows forensics"),
        label(12, [14, 72, 260, 12], &version),
        label(
            13,
            [14, 87, 260, 14],
            "Laboratory build. Use synthetic data only.",
        ),
        label(14, [14, 110, 260, 12], "Data and network access"),
        label(15, [14, 126, 264, 12], updates),
        label(
            16,
            [14, 140, 264, 24],
            "Manage updates in Rules. Online lookups send file hashes only when you request them.",
        ),
        label(
            17,
            [14, 166, 264, 22],
            "Live view does not save a session. Choose Collect evidence to save one.",
        ),
        button(20, [14, 197, 105, 16], "Artwork credits…"),
        button(OK, [214, 197, 64, 16], "Close"),
    ];
    let bold = win32::font(super::layout::px(15, win32::dpi(parent)), true);
    let handler = |window: Window, id: u32, w: usize, l: isize| match (id, w & 0xffff) {
        (WM_INITDIALOG, _) => {
            win32::centre_dialog(window, parent);
            for n in [11, 14] {
                win32::send(part(window, n), win32::WM_SETFONT, bold as usize, 1);
            }
            win32::focus(part(window, OK as i32));
            0
        }
        (win32::WM_DRAWITEM, 10) => {
            // SAFETY: the owner-drawn static supplies a DRAWITEMSTRUCT.
            let item = unsafe { &*(l as *const win32::DrawnItem) };
            let dpi = win32::dpi(window);
            win32::fill(item.dc, item.area, win32::NIGHT);
            let pad = super::layout::px(12, dpi);
            win32::logo(
                item.dc,
                win32::Edges {
                    left: pad * 2,
                    top: pad,
                    bottom: item.area.bottom - pad,
                    ..item.area
                },
            );
            1
        }
        (WM_COMMAND, 20) => {
            text(
                window,
                "Artwork credits",
                "DiFiro logo and Fira the lynx by the DiFiro project.\nCC BY 4.0   https://creativecommons.org/licenses/by/4.0/\n\nThe logo was rendered on a dark background. The original Fira drawing was made in PixelLab. The HD icon is an AI-assisted redraw using GPT Image.",
            );
            1
        }
        (WM_COMMAND, n @ (OK | CANCEL)) => close(window, n),
        _ => 0,
    };
    dialog(parent, "About DiFiro", [292, 224], &parts, &handler);
    win32::delete(bold);
}

/// Read-only text that can be selected and copied.
pub fn text(parent: Window, title: &str, body: &str) {
    let body = body.replace("\r\n", "\n").replace('\n', "\r\n");
    let handler = |window: Window, id: u32, w: usize, _: isize| match (id, w & 0xffff) {
        (WM_INITDIALOG, _) => {
            win32::set_text(part(window, 10), &body);
            1
        }
        (WM_COMMAND, n @ (OK | CANCEL)) => close(window, n),
        _ => 0,
    };
    let parts = [
        button(OK, [274, 184, 50, 14], "Close"),
        Part {
            class: "Edit",
            // ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL
            style: WS_TABSTOP | WS_BORDER | 0x20_0844,
            area: [8, 8, 316, 170],
            id: 10,
            text: "",
        },
    ];
    dialog(parent, title, [332, 204], &parts, &handler);
}

/// The first of the buttons beside the lines, two for each line.
const FILES: usize = 50;

/// The buttons that fill a line with a path.
#[derive(Clone, Copy, PartialEq)]
pub enum Browse {
    No,
    /// A file or a folder. The text is the filter of the file dialog.
    Path(&'static str),
    Folder,
    /// A file. The text is the filter of the file dialog.
    File(&'static str),
    /// A box to tick. The answer is empty when it is not ticked.
    Tick,
}

pub const ANY: Browse = Browse::Path("All files|*.*");
pub const ONE: Browse = Browse::File("All files|*.*");
pub const RULES: Browse = Browse::Path("YARA rules and indicator sets|*.yar;*.yara;*.json");
pub const SIGNATURES: Browse = Browse::Path("Signature sets|*.json");

/// A few lines of text. `check` turns them into the answer or says what is
/// wrong with them.
pub fn lines<T>(
    parent: Window,
    title: &str,
    fields: &[(&str, &str, Browse)],
    note: &str,
    done: &str,
    check: &dyn Fn(&[String]) -> Result<T, String>,
) -> Option<T> {
    let found = RefCell::new(None);
    let ids = 10..10 + fields.len() as i32;
    let handler = |window: Window, id: u32, w: usize, _: isize| match (id, w & 0xffff) {
        (WM_INITDIALOG, _) => {
            for (id, (_, value, browse)) in ids.clone().zip(fields) {
                if *browse == Browse::Tick && !value.is_empty() {
                    win32::send(part(window, id), 0xf1, 1, 0);
                }
            }
            1
        }
        (WM_COMMAND, OK) => {
            let read = |id: i32| {
                let control = part(window, id);
                match fields[(id - 10) as usize].2 {
                    Browse::Tick if win32::send(control, BM_GETCHECK, 0, 0) != 1 => String::new(),
                    _ => win32::text_of(control).trim().to_owned(),
                }
            };
            match check(&ids.clone().map(read).collect::<Vec<_>>()) {
                Ok(answer) => {
                    *found.borrow_mut() = Some(answer);
                    close(window, OK)
                }
                Err(why) => {
                    win32::message(window, &why, 0x30);
                    1
                }
            }
        }
        (WM_COMMAND, CANCEL) => close(window, CANCEL),
        (WM_COMMAND, from) if from >= FILES => {
            let n = (from - FILES) / 2;
            let filter = match fields.get(n) {
                Some((_, _, Browse::Path(filter) | Browse::File(filter))) => Some(filter),
                Some((_, _, Browse::Folder)) => None,
                _ => return 0,
            };
            let edit = part(window, 10 + n as i32);
            let chosen = match filter {
                Some(filter) if (from - FILES).is_multiple_of(2) => {
                    win32::open_file(window, filter)
                }
                _ => {
                    let start = win32::text_of(edit);
                    win32::form::pick_folder(window, title, Path::new(start.trim()))
                }
            };
            if let Some(path) = chosen {
                win32::set_text(edit, &path.to_string_lossy());
                win32::focus(edit);
            }
            1
        }
        _ => 0,
    };
    let mut parts = Vec::new();
    let mut top = 8;
    for (n, (name, value, browse)) in fields.iter().enumerate() {
        if *browse == Browse::Tick {
            parts.push(Part {
                class: "Button",
                style: WS_TABSTOP | BS_AUTOCHECKBOX,
                area: [8, top, 296, 12],
                id: 10 + n as u16,
                text: name,
            });
            top += 18;
            continue;
        }
        let width = match browse {
            Browse::No | Browse::Tick => 296,
            Browse::Folder | Browse::File(_) => 242,
            Browse::Path(_) => 188,
        };
        parts.push(field(20 + n as u16, [8, top, 296, 9], name));
        parts.push(Part {
            class: "Edit",
            style: WS_TABSTOP | WS_BORDER | 0x80,
            area: [8, top + 11, width, 13],
            id: 10 + n as u16,
            text: value,
        });
        let id = FILES + 2 * n;
        if matches!(browse, Browse::Path(_)) {
            parts.push(button(id, [200, top + 10, 50, 14], "File\u{2026}"));
        }
        if matches!(browse, Browse::File(_)) {
            parts.push(button(id, [254, top + 10, 50, 14], "File\u{2026}"));
        }
        if matches!(browse, Browse::Path(_) | Browse::Folder) {
            parts.push(button(id + 1, [254, top + 10, 50, 14], "Folder\u{2026}"));
        }
        top += 30;
    }
    parts.push(label(40, [8, top, 296, 34], note));
    parts.push(button(OK, [200, top + 38, 50, 14], done));
    parts.push(button(CANCEL, [254, top + 38, 50, 14], "Cancel"));
    dialog(parent, title, [312, top + 58], &parts, &handler);
    found.into_inner()
}

/// The SHA-256 of `index.json` that the examiner noted at collection.
pub fn checksum(parent: Window, folder: &str) -> Option<String> {
    let saved = difiro::evidence::saved_checksum(Path::new(folder));
    let note = saved.as_ref().map_or_else(
        || "Use the checksum noted when the session was collected. DiFiro checks every file in the session against it.".to_owned(),
        |(_, file)| {
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            format!("Read from {name}, next to the session. Compare it with your own notes. DiFiro checks every file in the session against it.")
        },
    );
    let anchor = saved.map(|(sha, _)| sha).unwrap_or_default();
    let found = RefCell::new(None);
    let handler = |window: Window, id: u32, w: usize, _: isize| match (id, w & 0xffff) {
        (WM_INITDIALOG, _) => 1,
        (WM_COMMAND, OK) => {
            let text = win32::text_of(part(window, 10)).trim().to_ascii_lowercase();
            if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
                *found.borrow_mut() = Some(text);
                close(window, OK)
            } else {
                win32::message(
                    window,
                    "A SHA-256 checksum has 64 characters, 0-9 and a-f.",
                    0x30,
                );
                win32::focus(part(window, 10));
                1
            }
        }
        (WM_COMMAND, CANCEL) => close(window, CANCEL),
        _ => 0,
    };
    let parts = [
        label(20, [8, 8, 296, 9], "Session folder:"),
        Part {
            class: "Edit",
            style: WS_TABSTOP | 0x880,
            area: [8, 19, 296, 11],
            id: 12,
            text: folder,
        },
        field(21, [8, 36, 296, 9], "&SHA-256 of index.json:"),
        Part {
            class: "Edit",
            style: WS_TABSTOP | WS_BORDER | 0x80,
            area: [8, 47, 296, 13],
            id: 10,
            text: &anchor,
        },
        label(22, [8, 65, 296, 24], &note),
        button(OK, [200, 92, 50, 14], "Open"),
        button(CANCEL, [254, 92, 50, 14], "Cancel"),
    ];
    dialog(parent, "Open session", [312, 112], &parts, &handler);
    found.into_inner()
}

/// The default button always leaves the operation unstarted.
pub fn confirm(parent: Window, title: &str, body: &str, action: &str) -> bool {
    let parts = [
        Part {
            class: "Edit",
            style: WS_TABSTOP | WS_BORDER | 0x20_0844,
            area: [10, 10, 326, 123],
            id: 10,
            text: "",
        },
        Part {
            style: WS_TABSTOP,
            ..button(OK, [158, 142, 100, 16], action)
        },
        Part {
            style: WS_TABSTOP | 1,
            ..button(CANCEL, [264, 142, 72, 16], "Cancel")
        },
    ];
    dialog(
        parent,
        title,
        [346, 168],
        &parts,
        &|w, id, code, _| match (id, code & 0xffff) {
            (WM_INITDIALOG, _) => {
                win32::centre_dialog(w, parent);
                win32::send(w, 0x401, CANCEL, 0);
                win32::set_text(part(w, 10), body);
                win32::focus(part(w, CANCEL as i32));
                0
            }
            (WM_COMMAND, n @ (OK | CANCEL)) => close(w, n),
            _ => 0,
        },
    )
}

pub enum KeyChange {
    Keep,
    Remove,
    Replace(String),
}

pub fn integrations(parent: Window, online: bool, has_key: bool) -> Option<(bool, KeyChange)> {
    let result = RefCell::new(None);
    let remove = Cell::new(false);
    let toggle = |id, y, text| Part {
        class: "Button",
        style: WS_TABSTOP | BS_AUTOCHECKBOX,
        area: [12, y, 294, 14],
        id,
        text,
    };
    let parts = [
        toggle(10, 10, "Allow &online hash lookup with CIRCL"),
        label(
            20,
            [24, 26, 280, 24],
            "hashlookup.circl.lu   ·   No key required. You confirm each SHA-256 before sending.",
        ),
        toggle(11, 54, "Also ask &VirusTotal"),
        label(21, [24, 71, 280, 12], "www.virustotal.com   ·   Optional"),
        field(22, [24, 89, 280, 12], "API &key for this run"),
        Part {
            class: "Edit",
            style: WS_TABSTOP | WS_BORDER | 0x80 | ES_PASSWORD,
            area: [24, 102, 186, 15],
            id: 12,
            text: "",
        },
        button(13, [216, 101, 84, 17], "&Remove key"),
        label(14, [24, 122, 280, 22], ""),
        label(
            23,
            [12, 150, 294, 25],
            "Apply sends nothing. The key stays in memory until removed or DiFiro closes. Rule updates have separate settings.",
        ),
        button(OK, [169, 181, 64, 16], "&Apply"),
        button(CANCEL, [239, 181, 64, 16], "Cancel"),
    ];
    let handler = |w: Window, msg: u32, code: usize, _: isize| {
        let on = |id| win32::send(part(w, id), BM_GETCHECK, 0, 0) == 1;
        let tick = |id, yes: bool| {
            win32::send(part(w, id), 0xf1, usize::from(yes), 0);
        };
        let clear = || {
            win32::set_text(part(w, 12), "");
            win32::send(part(w, 12), 205, 0, 0);
        };
        let refresh = || {
            let vt = on(10) && on(11);
            win32::enable(part(w, 11), on(10));
            win32::enable(part(w, 12), vt);
            win32::enable(part(w, 13), vt);
            let note = if remove.get() && vt {
                "Enter a new key to enable VirusTotal."
            } else if has_key && !vt {
                "Apply to remove the key from memory."
            } else if has_key {
                "Key in memory. Leave blank to keep it or enter a replacement."
            } else if vt {
                "Enter a key to enable VirusTotal."
            } else {
                "VirusTotal is off."
            };
            win32::set_text(part(w, 14), note);
        };
        match (msg, code & 0xffff) {
            (WM_INITDIALOG, _) => {
                win32::centre_dialog(w, parent);
                tick(10, online);
                tick(11, has_key);
                refresh();
                1
            }
            (WM_COMMAND, 10 | 11 | 13) => {
                if !on(10) || code & 0xffff == 13 {
                    tick(11, false);
                }
                if !on(11) {
                    remove.set(true);
                    clear();
                }
                refresh();
                1
            }
            (WM_COMMAND, 12) if code >> 16 == EN_CHANGE => {
                win32::send(part(w, 12), 205, 0, 0);
                1
            }
            (WM_COMMAND, OK) => {
                let change = if !on(10) || !on(11) {
                    KeyChange::Remove
                } else {
                    let value = win32::text_of(part(w, 12));
                    if value.is_empty() && has_key && !remove.get() {
                        KeyChange::Keep
                    } else if value.is_empty()
                        || difiro::live::hashlookup::key_problem(&value).is_some()
                    {
                        win32::set_text(
                            part(w, 14),
                            "Enter 1 to 256 letters or digits, or switch off VirusTotal.",
                        );
                        win32::focus(part(w, 12));
                        return 1;
                    } else {
                        KeyChange::Replace(value)
                    }
                };
                result.replace(Some((on(10), change)));
                clear();
                close(w, OK)
            }
            (WM_COMMAND, CANCEL) => {
                clear();
                close(w, CANCEL)
            }
            _ => 0,
        }
    };
    dialog(parent, "Integrations", [316, 207], &parts, &handler);
    result.into_inner()
}

pub fn rule_updates(parent: Window, on: bool, state: &str) -> Option<bool> {
    let choice = Cell::new(None);
    let parts = [
        Part {
            class: "Button",
            style: WS_TABSTOP | BS_AUTOCHECKBOX,
            area: [12, 10, 296, 15],
            id: 10,
            text: "Check for rule updates &daily at startup",
        },
        label(
            11,
            [12, 32, 296, 13],
            difiro::live::disk::content::RULE_SOURCE,
        ),
        Part {
            class: "Edit",
            style: WS_TABSTOP | WS_BORDER | 0x20_0844,
            area: [12, 50, 296, 60],
            id: 12,
            text: "",
        },
        label(
            13,
            [12, 118, 296, 24],
            "Apply changes the startup setting only. To check now, use Rules. Hash lookups are configured separately.",
        ),
        button(OK, [174, 148, 64, 16], "&Apply"),
        button(CANCEL, [244, 148, 64, 16], "Cancel"),
    ];
    dialog(
        parent,
        "Rule updates",
        [320, 174],
        &parts,
        &|w, msg, code, _| match (msg, code & 0xffff) {
            (WM_INITDIALOG, _) => {
                win32::centre_dialog(w, parent);
                win32::set_text(part(w, 12), state);
                win32::send(part(w, 10), 0xf1, usize::from(on), 0);
                1
            }
            (WM_COMMAND, OK) => {
                choice.set(Some(win32::send(part(w, 10), BM_GETCHECK, 0, 0) == 1));
                close(w, OK)
            }
            (WM_COMMAND, CANCEL) => close(w, CANCEL),
            _ => 0,
        },
    );
    choice.get()
}
