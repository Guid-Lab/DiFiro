//! UI-15, UI-18, UI-19. Read-only viewer of a checked session. The category list
//! comes from `difiro::interface::catalog`, every cell, the header and the
//! export from `difiro::interface::view`, the calls behind `difiro.exe view`.
//! The window formats nothing on its own and never asks for elevation.
use super::kit::{
    self, BUTTON, DISABLED, EDIT, FIELD, Item, LABEL, LIST as TABLE, LVM_GETNEXTITEM,
    LVM_SETITEMSTATE, PANE, PLAIN, REPORT, TAB, WM_NOTIFY,
};
use super::{
    DialogBoxIndirectParamW, EN_CHANGE, EndDialog, Form, GetDlgItem, Handler, SendMessageW,
    WM_CLOSE, WM_COMMAND, WM_INITDIALOG, Window,
};
use difiro::view::{Catalog, Table};
use std::{
    cell::{Cell, RefCell},
    path::Path,
    ptr::null_mut,
};

const OPEN: u16 = 10;
const EXPORT: u16 = 11;
const CLOSE: u16 = 2;
const DIR: u16 = 301;
const ANCHOR: u16 = 302;
const FILTER: u16 = 303;
const HEAD: u16 = 304;
const CAPTION: u16 = 305;
const LIST: u16 = 310;
const SOURCE: u16 = 311;
const STATUS: u16 = 312;
const OUT: u16 = 313;
const RESULT: u16 = 314;
const CATEGORIES: u16 = 315;
const WIDTH: u16 = 640;
const HEIGHT: u16 = 320;

const PROMPT: &str = "Give the session folder and the index SHA-256 from the collection record, then select Open session.";
const CHANGED: &str = "Session data or filter changed. Open the session again.";
const HINT: &str = "Select a row to see the source file, record position and SHA-256.";
const FAILED: &str = "Window failed. The table was not shown. Use difiro.exe view.";
// Left column of the category list and right column of the table. UI-19:
// wide enough for every category cell without a horizontal scroll bar.
const SIDE: u16 = 176;
const MAIN: u16 = 190;
const WIDE: u16 = 442;
const HINTS: u16 = 23;

struct Opened {
    /// Arguments of the call that produced the table, reused by the export.
    args: Vec<String>,
    table: Table,
}

thread_local! {
    // One viewer per UI thread. No borrow is held across a Win32 call.
    static STATE: RefCell<Option<Opened>> = const { RefCell::new(None) };
    static INITIAL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    // The window is writing its own controls. Their notifications are echoes.
    static BUSY: Cell<bool> = const { Cell::new(false) };
    // Row described in the source pane. -2 forces a refresh.
    static SHOWN: Cell<isize> = const { Cell::new(-2) };
    // UI-18. Categories of the open session with the header of their check,
    // the category on screen and the one the operator chose last.
    static CATALOG: RefCell<Option<(Catalog, String)>> = const { RefCell::new(None) };
    static CHOSEN: Cell<isize> = const { Cell::new(-1) };
    static PICKED: Cell<&'static str> = const { Cell::new(difiro::view::CONNECTIONS) };
    // UI-19. The view whose columns the table shows.
    static HEADERS: Cell<&'static str> = const { Cell::new(difiro::view::CONNECTIONS) };
}

// UI-19. What the filter field accepts in the category on screen.
fn hint(id: &str) -> &'static str {
    match id {
        difiro::view::CONNECTIONS => "family,protocol,port,PID   e.g. 6,tcp,443,*",
        difiro::view::PROCESSES => "pid=88, name=Lab.exe or prefix=Lab",
        _ => "This category has no table. The filter does not apply to it.",
    }
}

// Creation order is the tab order. A label directly precedes the field it
// names, so its Alt shortcut moves the focus to that field.
fn controls(add: kit::Add) {
    add(LABEL, 20, 0, [8, 8, 62, 10], "&Session folder");
    add(EDIT, DIR, FIELD, [72, 6, 404, 13], "");
    add(LABEL, 21, 0, [8, 24, 62, 10], "&Index SHA-256");
    add(EDIT, ANCHOR, FIELD, [72, 22, 404, 13], "");
    add(LABEL, 22, 0, [8, 40, 62, 10], "&Filter");
    add(EDIT, FILTER, FIELD, [72, 38, 110, 13], "");
    add(
        LABEL,
        HINTS,
        PLAIN,
        [186, 40, 290, 10],
        hint(difiro::view::CONNECTIONS),
    );
    // BS_DEFPUSHBUTTON: Enter opens the session from any field.
    add(BUTTON, OPEN, TAB | 1, [484, 21, 148, 15], "&Open session");
    add(LABEL, HEAD, PLAIN, [8, 56, 624, 10], PROMPT);
    // Two lines: a long case name wraps and is not cut off.
    add(LABEL, CAPTION, PLAIN, [8, 67, 624, 18], "");
    add(LABEL, 26, 0, [8, 88, SIDE, 10], "&Categories");
    add(TABLE, CATEGORIES, REPORT, [8, 99, SIDE, 170], "");
    add(TABLE, LIST, REPORT, [MAIN, 88, WIDE, 128], "");
    add(
        LABEL,
        24,
        0,
        [MAIN, 220, 300, 10],
        "So&urce of selected row",
    );
    add(EDIT, SOURCE, PANE, [MAIN, 231, WIDE, 38], HINT);
    add(LABEL, STATUS, PLAIN, [8, 273, 624, 10], "");
    add(LABEL, 25, 0, [8, 290, 62, 10], "New .&tsv file");
    add(EDIT, OUT, FIELD, [72, 288, 404, 13], "");
    // Disabled until a table is open.
    add(
        BUTTON,
        EXPORT,
        TAB | DISABLED,
        [484, 287, 72, 15],
        "&Export view",
    );
    add(BUTTON, CLOSE, TAB, [560, 287, 72, 15], "&Close");
    // Read-only field: the path and SHA-256 of the export can be copied.
    add(EDIT, RESULT, FIELD | 0x800, [8, 305, 624, 12], "");
}

fn template() -> Vec<u32> {
    let title = format!(
        "DiFiro   |   View   ·   Read-only   ·   {}",
        difiro::VERSION
    );
    kit::template(&title, [WIDTH, HEIGHT], controls)
}

// Only constructed for the duration of a Windows callback.
#[derive(Clone, Copy)]
struct View(Window);

impl View {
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

    fn list(self, msg: u32, w: usize, l: isize) -> isize {
        self.send(LIST, msg, w, l)
    }

    fn send(self, id: u16, msg: u32, w: usize, l: isize) -> isize {
        // SAFETY: the list belongs to this dialog. Pointers passed in `l`
        // outlive the synchronous call and are not retained by the control.
        unsafe { SendMessageW(self.child(id), msg, w, l) }
    }

    // LVNI_SELECTED from the start of the list. -1 when nothing is selected.
    fn selected(self, id: u16) -> isize {
        self.send(id, LVM_GETNEXTITEM, usize::MAX, 2)
    }

    fn end(self, code: isize) {
        STATE.take();
        CATALOG.take();
        // SAFETY: only called from the modal dialog procedure.
        unsafe {
            EndDialog(self.0, code);
        }
    }

    // Selects and focuses one row. A negative row clears the selection.
    fn select(self, row: isize) -> bool {
        self.mark(LIST, row)
    }

    fn mark(self, id: u16, row: isize) -> bool {
        let mut item = Item::new(0, 0, null_mut(), 0);
        item.state_mask = 3; // LVIS_FOCUSED | LVIS_SELECTED
        item.state = if row < 0 { 0 } else { 3 };
        self.send(id, LVM_SETITEMSTATE, row as usize, &raw const item as isize) != 0
    }

    fn enable(self, id: u16, enabled: bool) {
        // SAFETY: live child of this dialog.
        unsafe {
            super::EnableWindow(self.child(id), enabled.into());
        }
    }

    fn setup(self) -> bool {
        if !kit::columns(self.child(LIST), &difiro::view::CONNECTION_COLUMNS)
            || !kit::columns(self.child(CATEGORIES), &difiro::view::CATEGORY_COLUMNS)
        {
            return false;
        }
        kit::select_all_shortcut(self.0, &[DIR, ANCHOR, FILTER, SOURCE, OUT, RESULT]);
        let initial = INITIAL.take();
        if let [dir, anchor] = initial.as_slice() {
            if !self.put(DIR, dir) || !self.put(ANCHOR, anchor) {
                return false;
            }
            self.open();
        }
        true
    }

    // Replaces the rows. Leaves an empty list when Windows refuses a row.
    fn fill(self, table: Option<&Table>) -> bool {
        let before = BUSY.replace(true);
        let rows = table.iter().flat_map(|t| &t.rows).map(|row| &row.cells);
        let ok = kit::fill(
            self.child(LIST),
            difiro::view::columns(HEADERS.get()).len(),
            rows,
        );
        BUSY.set(before);
        ok
    }

    // The whole visible state follows one reply of the shared view call.
    fn present(self, args: Vec<String>, reply: difiro::interface::Reply<Table>) {
        let head = difiro::interface::view_headline(&reply);
        let (caption, status) = match &reply.result {
            Some(table) => (table.caption(), table.status()),
            None => (String::new(), reply.error.clone().unwrap_or_default()),
        };
        let shown = self.fill(reply.result.as_ref());
        let open = shown && reply.result.is_some();
        // A name the window proposed follows the view. A typed one stays.
        let id = args
            .get(3)
            .map_or(difiro::view::CONNECTIONS, String::as_str);
        let proposed =
            [difiro::view::CONNECTIONS, difiro::view::PROCESSES].map(|v| suggestion(&args[1], v));
        if open
            && self
                .get(OUT)
                .is_some_and(|s| s.is_empty() || proposed.contains(&s))
        {
            self.put(OUT, &suggestion(&args[1], id));
        }
        STATE.set(
            reply
                .result
                .filter(|_| open)
                .map(|table| Opened { args, table }),
        );
        self.enable(EXPORT, open);
        let written = if shown {
            self.put(HEAD, &head) && self.put(CAPTION, &caption) && self.put(STATUS, &status)
        } else {
            self.put(HEAD, FAILED) && self.put(CAPTION, "") && self.put(STATUS, "")
        };
        if !written {
            return self.end(3);
        }
        SHOWN.set(-2);
        self.selection();
    }

    // UI-18. The session is checked once for the list of categories. The
    // category on screen is kept, the first one is shown otherwise.
    fn open(self) {
        let (Some(dir), Some(anchor)) = (self.get(DIR), self.get(ANCHOR)) else {
            return self.end(3);
        };
        let args = vec![
            "view".to_owned(),
            dir.trim().to_owned(),
            anchor.trim().to_owned(),
        ];
        self.put(RESULT, "");
        let reply = difiro::interface::catalog(&args);
        let before = BUSY.replace(true);
        let listed = kit::fill(
            self.child(CATEGORIES),
            difiro::view::CATEGORY_COLUMNS.len(),
            reply
                .result
                .iter()
                .flat_map(|c| &c.categories)
                .map(|c| c.cells()),
        );
        BUSY.set(before);
        let Some(catalog) = reply.result.as_ref().filter(|_| listed) else {
            CATALOG.take();
            CHOSEN.set(-1);
            let head = difiro::interface::catalog_headline(&reply);
            let error = reply.error.clone().unwrap_or_default();
            return self.closed(if listed { &head } else { FAILED }, &error);
        };
        let index = catalog.position(PICKED.get()).unwrap_or(0);
        let head = difiro::interface::catalog_headline(&reply);
        CATALOG.set(reply.result.map(|c| (c, head)));
        CHOSEN.set(-2);
        let before = BUSY.replace(true);
        let marked = self.mark(CATEGORIES, index as isize);
        BUSY.set(before);
        if !marked {
            return self.end(3);
        }
        self.category(index);
    }

    // Nothing of the session is on screen.
    fn closed(self, head: &str, status: &str) {
        STATE.take();
        self.fill(None);
        self.enable(EXPORT, false);
        if !(self.put(HEAD, head) && self.put(CAPTION, "") && self.put(STATUS, status)) {
            return self.end(3);
        }
        SHOWN.set(-2);
        self.selection();
    }

    // UI-18. A category with a table repeats the whole check for its rows.
    // Any other category names its items and shows no row counter.
    fn category(self, index: usize) {
        if CHOSEN.replace(index as isize) == index as isize {
            return;
        }
        let Some((view, id, head, caption, status)) = CATALOG.with_borrow(|c| {
            let (c, head) = c.as_ref()?;
            let category = c.categories.get(index)?;
            Some((
                category.view,
                category.id,
                head.clone(),
                c.caption(),
                category.status(),
            ))
        }) else {
            return;
        };
        PICKED.set(id);
        if !self.put(HINTS, hint(id)) {
            return self.end(3);
        }
        if view {
            // UI-19. Each view brings its own columns, named by the core.
            if HEADERS.get() != id {
                if !kit::recolumn(self.child(LIST), difiro::view::columns(id)) {
                    return self.end(3);
                }
                HEADERS.set(id);
            }
            let Some(filter) = self.get(FILTER) else {
                return self.end(3);
            };
            let (Some(dir), Some(anchor)) = (self.get(DIR), self.get(ANCHOR)) else {
                return self.end(3);
            };
            let mut args = vec![
                "view".to_owned(),
                dir.trim().to_owned(),
                anchor.trim().to_owned(),
                id.to_owned(),
            ];
            if !filter.trim().is_empty() {
                args.extend(["--filter".to_owned(), filter.trim().to_owned()]);
            }
            let reply = difiro::interface::view(&args);
            return self.present(args, reply);
        }
        STATE.take();
        let shown = self.fill(None);
        self.enable(EXPORT, false);
        let written = if shown {
            self.put(HEAD, &head) && self.put(CAPTION, &caption) && self.put(STATUS, &status)
        } else {
            self.put(HEAD, FAILED) && self.put(CAPTION, "") && self.put(STATUS, "")
        };
        if !written {
            return self.end(3);
        }
        SHOWN.set(-2);
        self.selection();
    }

    // The operator chose another category in the list.
    fn choose(self) {
        if BUSY.get() {
            return;
        }
        let Ok(index) = usize::try_from(self.selected(CATEGORIES)) else {
            return;
        };
        self.category(index);
    }

    // The export repeats the whole check, so the file never comes from rows
    // that were only correct when the table was opened.
    fn export(self) {
        let Some(base) = STATE.with_borrow(|s| s.as_ref().map(|o| o.args.clone())) else {
            return;
        };
        let Some(out) = self.get(OUT) else {
            return self.end(3);
        };
        let out = out.trim();
        let selected = self.list(LVM_GETNEXTITEM, usize::MAX, 2);
        let mut args = base.clone();
        args.insert(4, out.to_owned());
        let reply = difiro::interface::view(&args);
        let result = match (&reply.report_sha256, &reply.report_error, &reply.error) {
            (Some(hash), _, _) => format!("Saved {out} · file SHA-256: {hash}"),
            (_, Some(error), _) | (_, _, Some(error)) => format!("Export not saved. {error}"),
            _ => "Export not saved.".to_owned(),
        };
        // Without a table either the target was refused before reading or the
        // session no longer passes the check. A fresh read shows which.
        let reply = match reply.result {
            Some(_) => reply,
            None => difiro::interface::view(&base),
        };
        let same = STATE.with_borrow(|s| s.as_ref().map(|o| &o.table) == reply.result.as_ref());
        self.present(base, reply);
        if same && selected >= 0 {
            self.select(selected);
        }
        if !self.put(RESULT, &result) {
            self.end(3);
        }
    }

    fn forget(self) {
        let table = STATE.take().is_some();
        if BUSY.get() || !(table || CATALOG.with_borrow(Option::is_some)) {
            return;
        }
        CATALOG.take();
        CHOSEN.set(-1);
        let before = BUSY.replace(true);
        kit::fill(
            self.child(CATEGORIES),
            difiro::view::CATEGORY_COLUMNS.len(),
            std::iter::empty::<[&str; 0]>(),
        );
        BUSY.set(before);
        self.fill(None);
        self.enable(EXPORT, false);
        if !(self.put(HEAD, CHANGED) && self.put(CAPTION, "") && self.put(STATUS, "")) {
            return self.end(3);
        }
        SHOWN.set(-2);
        self.selection();
    }

    fn selection(self) {
        if BUSY.get() {
            return;
        }
        // LVNI_SELECTED from the start of the list. -1 when nothing is selected.
        let index = self.list(LVM_GETNEXTITEM, usize::MAX, 2);
        if SHOWN.replace(index) == index {
            return;
        }
        let text = usize::try_from(index)
            .ok()
            .and_then(|row| STATE.with_borrow(|s| s.as_ref()?.table.origin(row)))
            .or_else(|| self.members());
        if !self.put(SOURCE, text.as_deref().unwrap_or(HINT)) {
            self.end(3);
        }
    }

    // The items of a category on screen that has no table.
    fn members(self) -> Option<String> {
        let index = usize::try_from(CHOSEN.get()).ok()?;
        CATALOG.with_borrow(|c| {
            let category = c.as_ref()?.0.categories.get(index)?;
            (!category.view).then(|| category.members())
        })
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
            WM_NOTIFY if w == usize::from(LIST) => {
                self.selection();
                // Not consumed: the list keeps its default handling.
                return 0;
            }
            WM_NOTIFY if w == usize::from(CATEGORIES) => {
                self.choose();
                return 0;
            }
            WM_COMMAND => match (w as u16, (w >> 16) as u16) {
                (OPEN, 0) => self.open(),
                (EXPORT, 0) => self.export(),
                (CLOSE, 0) => self.end(1),
                (DIR | ANCHOR | FILTER, EN_CHANGE) => self.forget(),
                _ => return 0,
            },
            _ => return 0,
        }
        1
    }
}

// A free name beside the session. The shared call still refuses an existing
// file, so the suggestion can never overwrite anything.
fn suggestion(dir: &str, view: &str) -> String {
    let kind = match view {
        difiro::view::PROCESSES => "processes",
        _ => "connections",
    };
    let dir = Path::new(dir);
    match (dir.parent(), dir.file_name().and_then(|n| n.to_str())) {
        (Some(parent), Some(name)) => parent
            .join(format!("{name}-{kind}.tsv"))
            .to_string_lossy()
            .into_owned(),
        _ => String::new(),
    }
}

unsafe extern "system" fn procedure(window: Window, message: u32, w: usize, _l: isize) -> isize {
    let view = View(window);
    std::panic::catch_unwind(|| view.handle(message, w)).unwrap_or_else(|_| {
        view.end(3);
        1
    })
}

fn modal(callback: Handler, initial: &[String]) -> isize {
    INITIAL.set(initial.to_vec());
    BUSY.set(false);
    SHOWN.set(-2);
    CHOSEN.set(-1);
    PICKED.set(difiro::view::CONNECTIONS);
    HEADERS.set(difiro::view::CONNECTIONS);
    kit::register_list();
    let data = template();
    // SAFETY: the list class is registered before the template names it. The
    // aligned template outlives the modal loop.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    STATE.take();
    CATALOG.take();
    INITIAL.take();
    result
}

/// The table of one session, opened at once. False when the window failed.
pub(super) fn show(session: &[String; 2]) -> bool {
    modal(procedure, session) == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use kit::probe::{PostMessageW, RUN};
    use std::fs;

    thread_local! {
        static CASE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static EXERCISE: Cell<fn(View)> = const { Cell::new(exercise) };
    }

    fn click(view: View, id: u16) {
        kit::probe::click(view.0, id)
    }

    fn enabled(view: View, id: u16) -> bool {
        kit::probe::enabled(view.0, id)
    }

    fn header(view: View, column: usize) -> String {
        kit::probe::header(view.child(LIST), column)
    }

    fn grid(view: View) -> Vec<Vec<String>> {
        kit::probe::grid(view.child(LIST), 8)
    }

    fn select(view: View, row: isize) {
        assert!(view.select(row));
    }

    fn categories(view: View) -> Vec<Vec<String>> {
        kit::probe::grid(view.child(CATEGORIES), 3)
    }

    // UI-19. Every category cell is readable without a horizontal scroll bar.
    fn fits(view: View) {
        let (widths, inner) = kit::probe::widths(view.child(CATEGORIES), 3);
        println!("VIEW columns {widths:?} of {inner}");
        assert!(widths.iter().all(|&w| w > 0));
        assert!(widths.iter().sum::<i32>() <= inner, "{widths:?} > {inner}");
    }

    // The operator's choice arrives as a notification of the list.
    fn choose(view: View, row: isize) {
        assert!(view.mark(CATEGORIES, row));
    }

    fn core(args: &[&str]) -> Table {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        difiro::interface::view(&args).result.unwrap()
    }

    fn exercise(view: View) {
        let [dir, anchor, out] = CASE.with_borrow(|c| [c[0].clone(), c[1].clone(), c[2].clone()]);
        let get = |id| view.get(id).unwrap();

        // Opened from the command line: the same cells as the shared call.
        let table = core(&["view", &dir, &anchor, "connections"]);
        assert_eq!((get(DIR), get(ANCHOR)), (dir.clone(), anchor.clone()));
        // UI-18. The categories are the shared catalog, Connections first.
        let catalog = difiro::interface::catalog(&["view".into(), dir.clone(), anchor.clone()])
            .result
            .unwrap();
        let kinds: Vec<_> = catalog.categories.iter().map(|c| c.cells()).collect();
        assert_eq!(categories(view), kinds);
        assert_eq!(kinds.len(), 9);
        assert_eq!(kinds[0], ["Connections", "4", "Table"]);
        assert_eq!(kinds[2], ["Libraries", "0", "None"]);
        fits(view);
        assert_eq!(kinds[8], ["Registry", "0", "Planned"]);
        assert_eq!(view.selected(CATEGORIES), 0);
        println!("VIEW catalog {}", catalog.status());
        let headers: Vec<_> = (0..8).map(|c| header(view, c)).collect();
        assert_eq!(headers, table.columns);
        let cells: Vec<_> = table.rows.iter().map(|r| r.cells.clone()).collect();
        assert_eq!(table.rows.len(), 8);
        assert_eq!(grid(view), cells);
        assert_eq!(get(STATUS), table.status());
        assert_eq!(get(CAPTION), table.caption());
        assert!(get(HEAD).starts_with("Checksums match · limited content check"));
        assert!(get(HEAD).ends_with("Read-only"));
        assert!(enabled(view, EXPORT));
        assert_eq!(get(SOURCE), HINT);
        println!("VIEW open {}", get(STATUS));

        // The selected row names its file, byte position and SHA-256.
        select(view, 4);
        assert_eq!(get(SOURCE), table.origin(4).unwrap());
        assert!(get(SOURCE).contains("Record position: byte 60"));
        assert!(get(SOURCE).contains(&table.sources[1].sha256));
        select(view, -1);
        assert_eq!(get(SOURCE), HINT);
        println!(
            "VIEW source {}",
            table.origin(4).unwrap().replace("\r\n", " | ")
        );

        // Export of the full view equals the shared text. No second write.
        assert_eq!(
            get(OUT),
            Path::new(&dir)
                .with_file_name("sesja-connections.tsv")
                .to_string_lossy()
        );
        assert!(view.put(OUT, &out));
        click(view, EXPORT);
        let written = fs::read(&out).unwrap();
        assert_eq!(written, table.tsv().as_bytes());
        assert_eq!(
            get(RESULT),
            format!("Saved {out} · file SHA-256: {}", difiro::hash(&written))
        );
        assert_eq!(grid(view), cells);
        click(view, EXPORT);
        assert!(get(RESULT).starts_with("Export not saved. "));
        assert_eq!(fs::read(&out).unwrap(), written);
        assert_eq!(grid(view), cells);
        assert!(get(HEAD).contains("export write error"));
        // The export keeps the row that the operator was reading.
        select(view, 6);
        click(view, EXPORT);
        assert_eq!(get(SOURCE), table.origin(6).unwrap());
        // A target inside the session is refused and the table stays.
        let inside = Path::new(&dir).join("w.tsv");
        assert!(view.put(OUT, inside.to_str().unwrap()));
        click(view, EXPORT);
        assert!(get(RESULT).starts_with("Export not saved. "));
        assert!(!inside.exists());
        assert_eq!(grid(view), cells);
        assert!(get(HEAD).starts_with("Checksums match"));
        println!("VIEW export {}", difiro::hash(&written));

        // UI-19. Procesy has a table of its own columns, empty here.
        choose(view, 1);
        let processes = core(&["view", &dir, &anchor, "processes"]);
        let named: Vec<_> = (0..6).map(|c| header(view, c)).collect();
        assert_eq!(named, processes.columns);
        assert_eq!(named, difiro::view::PROCESS_COLUMNS);
        assert_eq!(grid(view).len(), 0);
        assert_eq!(get(STATUS), processes.status());
        assert!(get(STATUS).ends_with("The session contains no process lists"));
        assert_eq!(get(HINTS), hint(difiro::view::PROCESSES));
        assert_eq!(get(SOURCE), HINT);
        println!("VIEW processes {}", get(STATUS));
        // UI-18. A category without a table names its items, shows no rows
        // and offers no export. Connections brings the same table back.
        choose(view, 2);
        let libraries = &catalog.categories[2];
        assert_eq!(libraries.title, "Libraries");
        assert_eq!((grid(view).len(), enabled(view, EXPORT)), (0, false));
        assert_eq!(get(STATUS), libraries.status());
        assert_eq!(get(SOURCE), libraries.members());
        assert_eq!(
            get(SOURCE),
            "The session contains no items in category Libraries."
        );
        assert_eq!(get(HINTS), hint(difiro::view::LIBRARIES));
        assert_eq!(get(CAPTION), catalog.caption());
        assert!(get(HEAD).starts_with("Checksums match · limited content check"));
        assert!(!get(STATUS).contains("Visible"));
        println!("VIEW category {}", get(STATUS));
        choose(view, 8);
        assert_eq!(get(STATUS), catalog.categories[8].status());
        assert!(get(STATUS).contains("Planned"));
        // The choice survives a new opening of the session.
        assert!(Form(view.0).put(FILTER, " "));
        assert_eq!(categories(view).len(), 0);
        click(view, OPEN);
        assert_eq!(view.selected(CATEGORIES), 8);
        assert_eq!(get(STATUS), catalog.categories[8].status());
        assert!(Form(view.0).put(FILTER, ""));
        click(view, OPEN);
        choose(view, 0);
        assert_eq!(grid(view), cells);
        let headers: Vec<_> = (0..8).map(|c| header(view, c)).collect();
        assert_eq!(headers, table.columns);
        assert_eq!(get(HINTS), hint(difiro::view::CONNECTIONS));
        assert_eq!(get(STATUS), table.status());
        assert!(enabled(view, EXPORT));
        assert_eq!(get(SOURCE), HINT);

        // A changed field hides the table until the session is opened again.
        assert!(Form(view.0).put(FILTER, "*,*,*,4321"));
        assert_eq!((grid(view).len(), get(HEAD)), (0, CHANGED.to_owned()));
        assert!(!enabled(view, EXPORT));
        click(view, EXPORT);
        click(view, OPEN);
        let narrow = core(&[
            "view",
            &dir,
            &anchor,
            "connections",
            "--filter",
            "*,*,*,4321",
        ]);
        assert_eq!(get(STATUS), "Visible: 2 of 8 · Hidden: 6 · Sources: 4");
        assert_eq!(get(STATUS), narrow.status());
        let cells: Vec<_> = narrow.rows.iter().map(|r| r.cells.clone()).collect();
        assert_eq!(grid(view), cells);
        select(view, 1);
        assert_eq!(get(SOURCE), narrow.origin(1).unwrap());
        println!("VIEW filter {}", get(STATUS));

        // A filter of another view and a wrong reference open nothing.
        assert!(Form(view.0).put(FILTER, "pid=4321"));
        click(view, OPEN);
        assert_eq!((grid(view).len(), enabled(view, EXPORT)), (0, false));
        assert!(get(HEAD).contains("table not opened"));
        assert_eq!(
            get(STATUS),
            "The connections view accepts only an IP filter"
        );
        assert_eq!(get(SOURCE), HINT);
        assert!(Form(view.0).put(FILTER, ""));
        assert!(Form(view.0).put(ANCHOR, &"0".repeat(64)));
        click(view, OPEN);
        assert_eq!((grid(view).len(), enabled(view, EXPORT)), (0, false));
        assert!(get(HEAD).starts_with("Session consistency not confirmed · session not opened"));
        assert_eq!(get(CAPTION), "");
        assert_eq!(categories(view).len(), 0);
        assert!(Form(view.0).put(ANCHOR, ""));
        click(view, OPEN);
        assert!(get(HEAD).starts_with("No reference checksum · session not opened"));
        assert_eq!(categories(view).len(), 0);
        println!("VIEW refused {}", get(HEAD));

        // Surrounding spaces of a pasted reference do not change the result.
        assert!(Form(view.0).put(ANCHOR, &format!("  {anchor}\t")));
        click(view, OPEN);
        assert_eq!(grid(view).len(), 8);
        assert_eq!(categories(view).len(), 9);
        view.end(1);
    }

    // UI-19. A session of two process lists, Polish names included.
    fn exercise_processes(view: View) {
        let [dir, anchor, out] = CASE.with_borrow(|c| [c[0].clone(), c[1].clone(), c[2].clone()]);
        let get = |id| view.get(id).unwrap();
        let rows = |view: View| kit::probe::grid(view.child(LIST), 6);

        // Opened from the command line on Connections, which is empty here.
        assert_eq!(categories(view)[0], ["Connections", "0", "None"]);
        assert_eq!(categories(view)[1], ["Processes", "2", "Table"]);
        fits(view);
        assert_eq!(grid(view).len(), 0);
        assert!(get(STATUS).ends_with("The session contains no connection tables"));

        choose(view, 1);
        let table = core(&["view", &dir, &anchor, "processes"]);
        let named: Vec<_> = (0..6).map(|c| header(view, c)).collect();
        assert_eq!(named, table.columns);
        let cells: Vec<_> = table.rows.iter().map(|r| r.cells.clone()).collect();
        assert_eq!(cells.len(), 7);
        assert_eq!(rows(view), cells);
        assert_eq!(rows(view)[2][0], "Łódź-ćma.exe");
        assert_eq!(rows(view)[5][0], "Żuraw.exe");
        assert_eq!(get(STATUS), "Visible: 7 of 7 · Hidden: 0 · Sources: 2");
        assert_eq!(get(STATUS), table.status());
        assert_eq!(get(HINTS), hint(difiro::view::PROCESSES));
        assert!(enabled(view, EXPORT));
        println!("VIEW processes {}", get(STATUS));
        for row in rows(view) {
            println!("VIEW row {}", row.join(" | "));
        }

        // The selected row names its list file, byte position and SHA-256.
        select(view, 5);
        assert_eq!(get(SOURCE), table.origin(5).unwrap());
        assert!(get(SOURCE).contains("Record position: byte 160"));
        println!(
            "VIEW source {}",
            table.origin(5).unwrap().replace("\r\n", " | ")
        );

        // The proposed name follows the view; the export is the shared text.
        assert_eq!(
            get(OUT),
            Path::new(&dir)
                .with_file_name("sesja-processes.tsv")
                .to_string_lossy()
        );
        assert!(view.put(OUT, &out));
        click(view, EXPORT);
        let written = fs::read(&out).unwrap();
        assert_eq!(written, table.tsv().as_bytes());
        assert!(written.starts_with(b"\xef\xbb\xbf"));
        assert_eq!(
            get(RESULT),
            format!("Saved {out} · file SHA-256: {}", difiro::hash(&written))
        );
        println!("VIEW export {}", difiro::hash(&written));

        // A process filter narrows the rows; an IP filter opens nothing.
        assert!(Form(view.0).put(FILTER, "prefix=Ż"));
        click(view, OPEN);
        let narrow = core(&["view", &dir, &anchor, "processes", "--filter", "prefix=Ż"]);
        assert_eq!(get(STATUS), "Visible: 1 of 7 · Hidden: 6 · Sources: 2");
        assert_eq!(get(STATUS), narrow.status());
        assert_eq!(rows(view)[0][0], "Żuraw.exe");
        assert_eq!(rows(view).len(), 1);
        println!("VIEW filter {}", get(STATUS));
        assert!(Form(view.0).put(FILTER, "6,tcp,443,*"));
        click(view, OPEN);
        assert_eq!((grid(view).len(), enabled(view, EXPORT)), (0, false));
        assert_eq!(
            get(STATUS),
            "The processes view accepts only a pid=, name=, or prefix= filter"
        );
        println!("VIEW refused {}", get(STATUS));

        // Connections brings its own columns back.
        assert!(Form(view.0).put(FILTER, ""));
        click(view, OPEN);
        assert_eq!(rows(view).len(), 7);
        choose(view, 0);
        let headers: Vec<_> = (0..8).map(|c| header(view, c)).collect();
        assert_eq!(headers, difiro::view::CONNECTION_COLUMNS);
        assert_eq!(get(HINTS), hint(difiro::view::CONNECTIONS));
        view.end(1);
    }

    unsafe extern "system" fn test_proc(window: Window, message: u32, w: usize, l: isize) -> isize {
        if message == RUN {
            let run = EXERCISE.get();
            if std::panic::catch_unwind(|| run(View(window))).is_err() {
                View(window).end(3);
            }
            return 1;
        }
        // SAFETY: forward original messages to the production handler.
        unsafe {
            if message == WM_INITDIALOG && PostMessageW(window, RUN, 0, 0) == 0 {
                View(window).end(3);
                return 1;
            }
            procedure(window, message, w, l)
        }
    }

    #[test]
    fn layout_keeps_every_control_apart() {
        assert_eq!(kit::probe::layout([WIDTH, HEIGHT], controls), 21);
    }

    // The session is built from synthetic files, so the test needs no
    // prepared files on the lab disk.
    fn native(kind: &str, exercise: fn(View)) {
        let temp = std::env::temp_dir().join(format!(
            "difiro-podglad-{kind}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = temp.join("inputs");
        fs::create_dir_all(&base).unwrap();
        let (plan, files): (_, Vec<_>) = match kind {
            "processes" => {
                let (plan, files) = difiro::view::lab_processes();
                (plan, files.into_iter().collect())
            }
            _ => {
                let (plan, files) = difiro::view::lab_plan();
                (plan, files.into_iter().collect())
            }
        };
        for (i, (_, raw)) in files.iter().enumerate() {
            let name = if kind == "table" { "tabela" } else { "procesy" };
            fs::write(base.join(format!("{name}{}.bin", i + 1)), raw).unwrap();
        }
        let file = temp.join("plan.json");
        fs::write(&file, &plan).unwrap();
        let dir = temp.join("sesja");
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let collected = difiro::interface::session(&[
            "collect".into(),
            text(&base),
            text(&file),
            text(&dir),
            "--plan-sha256".into(),
            difiro::hash(&plan),
        ]);
        let anchor = collected.result.unwrap().manifest_sha256;
        CASE.set(vec![
            text(&dir),
            anchor.clone(),
            text(&temp.join("okno.tsv")),
        ]);
        EXERCISE.set(exercise);
        assert_eq!(modal(test_proc, &[text(&dir), anchor]), 1);
        fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn native_table() {
        native("table", exercise);
    }

    #[test]
    fn native_processes() {
        native("processes", exercise_processes);
    }
}
