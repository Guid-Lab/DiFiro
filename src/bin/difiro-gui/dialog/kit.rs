//! Parts shared by the screens of the two modes: the in-memory dialog
//! template, the report list and the Ctrl+A handling of text fields. The
//! collection form keeps its own older copies.
use super::{
    DefSubclassProc, EM_SETSEL, GetDlgItem, RemoveWindowSubclass, SendMessageW, SetWindowSubclass,
    WM_CHAR, Window, wide,
};
use std::{ffi::c_void, ptr::null_mut};

#[repr(C)]
struct CommonControls {
    size: u32,
    classes: u32,
}

#[link(name = "comctl32")]
unsafe extern "system" {
    fn InitCommonControlsEx(classes: *const c_void) -> i32;
}
unsafe extern "system" {
    fn InvalidateRect(window: Window, rect: *const c_void, erase: i32) -> i32;
}

// LVCOLUMNW and LVITEMW. The mask names the fields that Windows reads.
#[repr(C)]
pub(super) struct Column {
    pub(super) mask: u32,
    pub(super) format: i32,
    pub(super) width: i32,
    pub(super) text: *mut u16,
    pub(super) capacity: i32,
    pub(super) sub_item: i32,
    pub(super) image: i32,
    pub(super) order: i32,
    pub(super) min_width: i32,
    pub(super) default_width: i32,
    pub(super) ideal_width: i32,
}

impl Column {
    /// `mask` 4 reads the header text into the buffer.
    pub(super) fn new(mask: u32, sub_item: usize, text: *mut u16, capacity: usize) -> Self {
        Self {
            mask,
            format: 0,
            width: 90,
            text,
            capacity: capacity as i32,
            sub_item: sub_item as i32,
            image: 0,
            order: 0,
            min_width: 0,
            default_width: 0,
            ideal_width: 0,
        }
    }
}

#[repr(C)]
pub(super) struct Item {
    pub(super) mask: u32,
    pub(super) item: i32,
    pub(super) sub_item: i32,
    pub(super) state: u32,
    pub(super) state_mask: u32,
    pub(super) text: *mut u16,
    pub(super) capacity: i32,
    pub(super) image: i32,
    pub(super) param: isize,
    pub(super) indent: i32,
    pub(super) group_id: i32,
    pub(super) columns: u32,
    pub(super) column_list: *mut u32,
    pub(super) column_formats: *mut i32,
    pub(super) group: i32,
}

impl Item {
    pub(super) fn new(item: usize, sub_item: usize, text: *mut u16, capacity: usize) -> Self {
        Self {
            mask: 1, // LVIF_TEXT
            item: item as i32,
            sub_item: sub_item as i32,
            state: 0,
            state_mask: 0,
            text,
            capacity: capacity as i32,
            image: 0,
            param: 0,
            indent: 0,
            group_id: 0,
            columns: 0,
            column_list: null_mut(),
            column_formats: null_mut(),
            group: 0,
        }
    }
}

pub(super) const LVM: u32 = 0x1000;
pub(super) const LVM_DELETEALLITEMS: u32 = LVM + 9;
pub(super) const LVM_GETNEXTITEM: u32 = LVM + 12;
const LVM_DELETECOLUMN: u32 = LVM + 28;
pub(super) const LVM_SETCOLUMNWIDTH: u32 = LVM + 30;
pub(super) const LVM_SETITEMSTATE: u32 = LVM + 43;
pub(super) const LVM_SETEXTENDEDSTYLE: u32 = LVM + 54;
pub(super) const LVM_INSERTITEMW: u32 = LVM + 77;
pub(super) const LVM_INSERTCOLUMNW: u32 = LVM + 97;
pub(super) const LVM_SETITEMTEXTW: u32 = LVM + 116;
pub(super) const WM_SETREDRAW: u32 = 0x0b;
pub(super) const WM_NOTIFY: u32 = 0x4e;

pub(super) const BUTTON: Class = Class::Atom(0x80);
pub(super) const EDIT: Class = Class::Atom(0x81);
pub(super) const LABEL: Class = Class::Atom(0x82);
pub(super) const LIST: Class = Class::Name("SysListView32");
pub(super) const TAB: u32 = 0x10000;
pub(super) const BORDER: u32 = 0x800000;
pub(super) const FIELD: u32 = BORDER | TAB | 0x80; // ES_AUTOHSCROLL
pub(super) const PLAIN: u32 = 0x80; // SS_NOPREFIX, paths may contain an ampersand
/// Vertical scroll, multiline, read-only: text to read and copy.
pub(super) const PANE: u32 = BORDER | TAB | 0x200000 | 0x804;
/// Report, single selection, selection visible without focus, no sorting.
pub(super) const REPORT: u32 = BORDER | TAB | 0x1 | 0x4 | 0x8 | 0x8000;
pub(super) const DISABLED: u32 = 0x08000000;

pub(super) enum Class {
    Atom(u16),
    Name(&'static str),
}

/// One control of a template: class, ID, style, rectangle in dialog units, text.
pub(super) type Add<'a> = &'a mut dyn FnMut(Class, u16, u32, [u16; 4], &str);

// DLGTEMPLATE with DWORD-aligned items, like the collection form. The list is
// the only control named by class text instead of a system atom.
pub(super) fn template(title: &str, [width, height]: [u16; 2], fill: impl FnOnce(Add)) -> Vec<u32> {
    // popup, caption, system menu, minimize box, DS_CENTER, DS_SETFONT, modal frame
    let mut words = vec![0x08c0, 0x80ca, 0, 0, 0, 0, 0, width, height, 0, 0];
    words.extend(wide(title));
    words.push(9);
    words.extend(wide("Segoe UI"));
    let mut count = 0;
    fill(&mut |class, id, style, rect, text| {
        if !words.len().is_multiple_of(2) {
            words.push(0)
        }
        let style = style | 0x50000000; // WS_VISIBLE | WS_CHILD
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(rect);
        words.push(id);
        match class {
            Class::Atom(atom) => words.extend([0xffff, atom]),
            Class::Name(name) => words.extend(wide(name)),
        }
        words.extend(wide(text));
        words.push(0); // no creation data
        count += 1;
    });
    words[4] = count;
    if !words.len().is_multiple_of(2) {
        words.push(0)
    }
    words
        .chunks_exact(2)
        .map(|p| u32::from(p[0]) | (u32::from(p[1]) << 16))
        .collect()
}

/// Registers the list class. Call before a template that names it.
pub(super) fn register_list() {
    let classes = CommonControls {
        size: size_of::<CommonControls>() as u32,
        classes: 0x1, // ICC_LISTVIEW_CLASSES
    };
    // SAFETY: the structure outlives the synchronous call.
    unsafe {
        InitCommonControlsEx((&raw const classes).cast());
    }
}

// Ctrl+A selects the whole field, as in the collection form. Best effort:
// without it the screen still shows the same data.
unsafe extern "system" fn edit_proc(
    window: Window,
    msg: u32,
    w: usize,
    l: isize,
    id: usize,
    _data: usize,
) -> isize {
    const WM_NCDESTROY: u32 = 0x82;
    // SAFETY: runs only on EDIT controls of our dialogs, on the dialog thread.
    unsafe {
        if msg == WM_CHAR && w == 1 {
            SendMessageW(window, EM_SETSEL, 0, -1);
            return 0;
        }
        if msg == WM_NCDESTROY {
            RemoveWindowSubclass(window, edit_proc, id);
        }
        DefSubclassProc(window, msg, w, l)
    }
}

pub(super) fn select_all_shortcut(dialog: Window, ids: &[u16]) {
    for &id in ids {
        // SAFETY: live EDIT child, callback with the subclass signature.
        unsafe {
            SetWindowSubclass(GetDlgItem(dialog, id.into()), edit_proc, id.into(), 0);
        }
    }
}

fn send(list: Window, msg: u32, w: usize, l: isize) -> isize {
    // SAFETY: the list belongs to the dialog of the running callback. Pointers
    // passed in `l` outlive the synchronous call and are not retained.
    unsafe { SendMessageW(list, msg, w, l) }
}

/// Whole-row selection, grid lines and the headers, as in the reference tools.
pub(super) fn columns(list: Window, names: &[&str]) -> bool {
    if list.is_null() {
        return false;
    }
    send(list, LVM_SETEXTENDEDSTYLE, 0, 0x20 | 0x1);
    names.iter().enumerate().all(|(i, name)| {
        let mut text = wide(name);
        // format, width, text, sub-item
        let column = Column::new(1 | 2 | 4 | 8, i, text.as_mut_ptr(), 0);
        send(list, LVM_INSERTCOLUMNW, i, &raw const column as isize) == i as isize
    })
}

/// UI-19. Replaces every column of a list that shows another view. The rows
/// go first, so no row keeps cells of the old columns.
pub(super) fn recolumn(list: Window, names: &[&str]) -> bool {
    if list.is_null() {
        return false;
    }
    send(list, LVM_DELETEALLITEMS, 0, 0);
    // LVM_DELETECOLUMN answers 0 once no column is left.
    while send(list, LVM_DELETECOLUMN, 0, 0) != 0 {}
    columns(list, names)
}

/// Replaces the rows. Leaves an empty list when Windows refuses a row.
pub(super) fn fill<R>(list: Window, columns: usize, rows: R) -> bool
where
    R: IntoIterator,
    R::Item: IntoIterator,
    <R::Item as IntoIterator>::Item: AsRef<str>,
{
    send(list, WM_SETREDRAW, 0, 0);
    let mut ok = send(list, LVM_DELETEALLITEMS, 0, 0) != 0;
    for (r, row) in rows.into_iter().enumerate() {
        for (c, cell) in row.into_iter().enumerate() {
            let mut text = wide(cell.as_ref());
            let item = Item::new(r, c, text.as_mut_ptr(), 0);
            let l = &raw const item as isize;
            ok &= if c == 0 {
                send(list, LVM_INSERTITEMW, 0, l) == r as isize
            } else {
                send(list, LVM_SETITEMTEXTW, r, l) != 0
            };
        }
        if !ok {
            break;
        }
    }
    if !ok {
        send(list, LVM_DELETEALLITEMS, 0, 0);
    }
    for c in 0..columns {
        // LVSCW_AUTOSIZE_USEHEADER: the wider of the header and the cells.
        send(list, LVM_SETCOLUMNWIDTH, c, 0xfffe);
    }
    send(list, WM_SETREDRAW, 1, 0);
    // SAFETY: repaint request for our own live control.
    unsafe {
        InvalidateRect(list, std::ptr::null(), 1);
    }
    ok
}

/// Helpers for the native tests of the screens.
#[cfg(test)]
pub(super) mod probe {
    use super::*;
    pub(in super::super) const RUN: u32 = 0x8001;
    const LVM_GETITEMCOUNT: u32 = LVM + 4;
    const LVM_GETCOLUMNW: u32 = LVM + 95;
    const LVM_GETITEMTEXTW: u32 = LVM + 115;
    const LVM_GETCOLUMNWIDTH: u32 = LVM + 29;
    unsafe extern "system" {
        pub(in super::super) fn PostMessageW(window: Window, msg: u32, w: usize, l: isize) -> i32;
        fn IsWindowEnabled(window: Window) -> i32;
    }

    /// Pixel widths of the columns and the inner width of the list. A sum
    /// above the inner width means a horizontal scroll bar.
    pub(in super::super) fn widths(list: Window, columns: usize) -> (Vec<i32>, i32) {
        let widths = (0..columns)
            .map(|c| send(list, LVM_GETCOLUMNWIDTH, c, 0) as i32)
            .collect();
        let mut rect = super::super::Rect::default();
        // SAFETY: live list and writable Win32 RECT.
        assert_ne!(unsafe { super::super::GetClientRect(list, &mut rect) }, 0);
        (widths, rect.right - rect.left)
    }

    fn child(dialog: Window, id: u16) -> Window {
        // SAFETY: child lookup in the live test dialog.
        let child = unsafe { GetDlgItem(dialog, id.into()) };
        assert!(!child.is_null(), "control {id}");
        child
    }

    pub(in super::super) fn click(dialog: Window, id: u16) {
        // SAFETY: synthetic BM_CLICK on our own button in the test dialog.
        unsafe {
            SendMessageW(child(dialog, id), 0xf5, 0, 0);
        }
    }

    pub(in super::super) fn enabled(dialog: Window, id: u16) -> bool {
        // SAFETY: inspect the test dialog's live control.
        unsafe { IsWindowEnabled(child(dialog, id)) != 0 }
    }

    pub(in super::super) fn header(list: Window, column: usize) -> String {
        let mut text = [0u16; 64];
        let request = Column::new(4, 0, text.as_mut_ptr(), text.len());
        assert_ne!(
            send(list, LVM_GETCOLUMNW, column, &raw const request as isize),
            0
        );
        let len = text.iter().position(|&c| c == 0).unwrap();
        String::from_utf16(&text[..len]).unwrap()
    }

    pub(in super::super) fn grid(list: Window, columns: usize) -> Vec<Vec<String>> {
        let rows = send(list, LVM_GETITEMCOUNT, 0, 0) as usize;
        let cell = |row, column| {
            let mut text = [0u16; 512];
            let item = Item::new(row, column, text.as_mut_ptr(), text.len());
            let len = send(list, LVM_GETITEMTEXTW, row, &raw const item as isize);
            String::from_utf16(&text[..len as usize]).unwrap()
        };
        (0..rows)
            .map(|r| (0..columns).map(|c| cell(r, c)).collect())
            .collect()
    }

    /// Controls stay inside the dialog and apart from each other.
    pub(in super::super) fn layout([width, height]: [u16; 2], fill: impl FnOnce(Add)) -> usize {
        let mut rows: Vec<(u16, u16, u16, u16, u16)> = Vec::new();
        fill(&mut |_, id, _, [x, y, w, h], _| {
            assert!(x >= 8 && y >= 6 && x + w <= width - 8 && y + h <= height - 3);
            for &(other, left, top, right, bottom) in &rows {
                assert!(
                    id != other && (x + w <= left || right <= x || y + h <= top || bottom <= y),
                    "{id} and {other}"
                );
            }
            rows.push((id, x, y, x + w, y + h));
        });
        rows.len()
    }
}

// UI-11. Measure after Windows scales the dialog, before loading input.
thread_local! {
    static CLIPPED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn take_clipped() -> bool {
    CLIPPED.take()
}

pub(super) fn screen_fits(window: Window, fill: impl FnOnce(Add)) -> bool {
    let work = super::work_area(window);
    // Check the layout at its full size, then shrink only what is too large.
    let fits = fields_fit(window, fill)
        && (super::start::fits(work, super::bounds(window))
            || work.is_some_and(|area| super::scroll::attach(window, area)));
    CLIPPED.set(!fits);
    fits
}

pub(super) fn fields_fit(window: Window, fill: impl FnOnce(Add)) -> bool {
    controls_fit(window, |visit| fill(&mut |_, id, _, _, _| visit(id)))
}

pub(super) fn controls_fit(window: Window, ids: impl FnOnce(&mut dyn FnMut(u16))) -> bool {
    use super::{ClientToScreen, GetClientRect, Rect, bounds};
    let mut client = Rect::default();
    let mut origin = [0; 2];
    // SAFETY: WM_INITDIALOG, valid RECT and POINT owned by this thread.
    unsafe {
        if GetClientRect(window, &mut client) == 0 || ClientToScreen(window, &mut origin) == 0 {
            return false;
        }
    }
    let (Some(right), Some(bottom)) = (
        origin[0].checked_add(client.right),
        origin[1].checked_add(client.bottom),
    ) else {
        return false;
    };
    let area = Rect {
        left: origin[0],
        top: origin[1],
        right,
        bottom,
    };
    let mut seen: Vec<Rect> = Vec::new();
    let mut ok = true;
    ids(&mut |id| {
        // SAFETY: read-only lookup in the live dialog. No handles escape.
        let child = unsafe { GetDlgItem(window, id.into()) };
        let Some(rect) = (!child.is_null()).then(|| bounds(child)).flatten() else {
            ok = false;
            return;
        };
        ok &= area.contains(rect)
            && seen.iter().all(|other| {
                other.right <= rect.left
                    || rect.right <= other.left
                    || other.bottom <= rect.top
                    || rect.bottom <= other.top
            });
        seen.push(rect);
    });
    ok && !seen.is_empty()
}

#[cfg(test)]
mod scale_tests {
    use super::super::{DialogBoxIndirectParamW, EndDialog, WM_INITDIALOG};
    use super::*;

    fn fields(add: Add) {
        add(EDIT, 40, FIELD, [8, 8, 100, 14], "");
        add(BUTTON, 41, TAB, [8, 30, 100, 16], "OK");
    }

    unsafe extern "system" fn inspect(window: Window, msg: u32, _: usize, _: isize) -> isize {
        if msg != WM_INITDIALOG {
            return 0;
        }
        let result = std::panic::catch_unwind(|| {
            assert!(screen_fits(window, fields));
            assert!(!take_clipped());
            assert!(!controls_fit(window, |visit| visit(99)));
            assert!(!controls_fit(window, |_| {}));
            // SAFETY: move the test button only, never touch a user window.
            unsafe {
                let b = GetDlgItem(window, 41);
                for (x, y) in [(0, 0), (-20, 70)] {
                    assert_ne!(
                        super::super::SetWindowPos(b, null_mut(), x, y, 180, 60, 0x14),
                        0
                    );
                    assert!(!screen_fits(window, fields));
                    assert!(take_clipped());
                    assert!(!take_clipped());
                }
            }
        });
        // SAFETY: close the test dialog even when an assertion failed.
        unsafe {
            EndDialog(window, isize::from(result.is_ok()));
        }
        1
    }

    #[test]
    fn native_clipping_and_overlap() {
        let data = template("UI-11", [150, 95], fields);
        // SAFETY: the aligned template outlives the modal loop.
        assert_eq!(
            unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), inspect, 0) },
            1
        );
    }
}
