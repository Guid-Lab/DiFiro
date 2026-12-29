//! QA-05. A dialog larger than the work area gets scroll bars. The font and
//! the layout stay as designed, and the focused control is always shown.
//! Windows keeps the position in the scroll bar, so no state is held here.
use super::{
    DefSubclassProc, GetClientRect, Rect, RemoveWindowSubclass, SetWindowPos, SetWindowSubclass,
    Window, bounds,
};
use std::{ffi::c_void, ptr::null_mut};

#[repr(C)]
#[derive(Default)]
struct Info {
    size: u32,
    mask: u32,
    min: i32,
    max: i32,
    page: u32,
    pos: i32,
    track: i32,
}
unsafe extern "system" {
    fn GetWindowLongW(window: Window, index: i32) -> i32;
    fn SetWindowLongW(window: Window, index: i32, value: i32) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetWindow(window: Window, relation: u32) -> Window;
    fn GetParent(window: Window) -> Window;
    fn GetKeyState(key: i32) -> i16;
    fn IsWindowVisible(window: Window) -> i32;
    fn GetScrollInfo(window: Window, bar: i32, info: *mut Info) -> i32;
    fn SetScrollInfo(window: Window, bar: i32, info: *const Info, redraw: i32) -> i32;
    fn ScrollWindowEx(
        window: Window,
        dx: i32,
        dy: i32,
        area: *const Rect,
        clip: *const Rect,
        update: *mut c_void,
        changed: *mut Rect,
        flags: u32,
    ) -> i32;
}

const HORIZONTAL: i32 = 0;
const VERTICAL: i32 = 1;
const ALL: u32 = 0x17; // SIF_RANGE | SIF_PAGE | SIF_POS | SIF_TRACKPOS
const LINE: i32 = 24;
/// Below this size a scrolled screen is not usable. The caller refuses.
const SMALLEST: [i32; 2] = [480, 320];
const STYLE: i32 = -16; // GWL_STYLE
const ID: usize = 0xD1F1;

/// Outer size and the bars (horizontal, vertical) for a frame in a work area.
/// A bar takes room itself, so one bar can make the other necessary.
fn plan(outer: [i32; 2], work: [i32; 2], bars: [i32; 2]) -> Option<([i32; 2], [bool; 2])> {
    if work[0] < SMALLEST[0] || work[1] < SMALLEST[1] || outer.iter().any(|&side| side <= 0) {
        return None;
    }
    let mut across = outer[0] > work[0];
    let down = outer[1] + if across { bars[1] } else { 0 } > work[1];
    across |= down && outer[0] + bars[0] > work[0];
    let down = down || (across && outer[1] + bars[1] > work[1]);
    let size = [
        (outer[0] + if down { bars[0] } else { 0 }).min(work[0]),
        (outer[1] + if across { bars[1] } else { 0 }).min(work[1]),
    ];
    Some((size, [across, down]))
}

/// Shrinks the dialog to the work area. Called once, on WM_INITDIALOG.
pub(super) fn attach(window: Window, work: Rect) -> bool {
    let Some(outer) = bounds(window) else {
        return false;
    };
    let mut full = Rect::default();
    // SAFETY: own live dialog on its thread, before input. Every structure
    // lives through its synchronous call. The callbacks are static functions.
    unsafe {
        if GetClientRect(window, &mut full) == 0 {
            return false;
        }
        let room = [work.right - work.left, work.bottom - work.top];
        // SM_CXVSCROLL, SM_CYHSCROLL
        let bars = [GetSystemMetrics(2), GetSystemMetrics(3)];
        let outer = [outer.right - outer.left, outer.bottom - outer.top];
        let Some((size, [across, down])) = plan(outer, room, bars) else {
            return false;
        };
        let mut style = GetWindowLongW(window, STYLE);
        if across {
            style |= 0x10_0000; // WS_HSCROLL
        }
        if down {
            style |= 0x20_0000; // WS_VSCROLL
        }
        SetWindowLongW(window, STYLE, style);
        // SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
        let moved = SetWindowPos(
            window,
            null_mut(),
            work.left + (room[0] - size[0]) / 2,
            work.top + (room[1] - size[1]) / 2,
            size[0],
            size[1],
            0x34,
        ) != 0;
        let mut client = Rect::default();
        if !moved
            || GetClientRect(window, &mut client) == 0
            || !bounds(window).is_some_and(|frame| work.contains(frame))
        {
            return false;
        }
        for (bar, used, whole, page) in [
            (HORIZONTAL, across, full.right, client.right),
            (VERTICAL, down, full.bottom, client.bottom),
        ] {
            if used {
                let info = Info {
                    size: size_of::<Info>() as u32,
                    mask: 7, // SIF_RANGE | SIF_PAGE | SIF_POS
                    max: whole - 1,
                    page: page.max(0) as u32,
                    ..Info::default()
                };
                SetScrollInfo(window, bar, &info, 1);
            }
        }
        let mut ok = SetWindowSubclass(window, pane, ID, 0) != 0;
        let mut child = GetWindow(window, 5); // GW_CHILD
        while !child.is_null() {
            ok &= SetWindowSubclass(child, control, ID, 0) != 0;
            child = GetWindow(child, 2); // GW_HWNDNEXT
        }
        ok
    }
}

fn state(window: Window, bar: i32) -> Option<Info> {
    let mut info = Info {
        size: size_of::<Info>() as u32,
        mask: ALL,
        ..Info::default()
    };
    // SAFETY: live window and a writable SCROLLINFO with its size.
    (unsafe { GetScrollInfo(window, bar, &mut info) } != 0 && info.page > 0).then_some(info)
}

fn scroll_to(window: Window, bar: i32, target: i32) {
    let Some(old) = state(window, bar) else {
        return;
    };
    let last = (old.max - old.page as i32 + 1).max(0);
    let pos = target.clamp(0, last);
    if pos == old.pos {
        return;
    }
    let info = Info {
        size: size_of::<Info>() as u32,
        mask: 4, // SIF_POS
        pos,
        ..Info::default()
    };
    let moved = old.pos - pos;
    let (dx, dy) = if bar == HORIZONTAL {
        (moved, 0)
    } else {
        (0, moved)
    };
    // SAFETY: own live dialog. SW_SCROLLCHILDREN | SW_INVALIDATE | SW_ERASE,
    // the optional rectangles and region are absent.
    unsafe {
        SetScrollInfo(window, bar, &info, 1);
        if IsWindowVisible(window) != 0 {
            ScrollWindowEx(
                window,
                dx,
                dy,
                std::ptr::null(),
                std::ptr::null(),
                null_mut(),
                null_mut(),
                7,
            );
            return;
        }
        // Windows does not scroll a hidden window. The first control gets
        // the focus before the dialog is shown, so move the controls here.
        let mut origin = [0; 2];
        if super::ClientToScreen(window, &mut origin) == 0 {
            return;
        }
        let mut child = GetWindow(window, 5); // GW_CHILD
        while !child.is_null() {
            if let Some(at) = bounds(child) {
                // SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE
                SetWindowPos(
                    child,
                    null_mut(),
                    at.left - origin[0] + dx,
                    at.top - origin[1] + dy,
                    0,
                    0,
                    0x15,
                );
            }
            child = GetWindow(child, 2); // GW_HWNDNEXT
        }
    }
}

/// Where a bar message leads. Unknown codes keep the position.
fn target(info: &Info, code: usize) -> i32 {
    let page = (info.page as i32 - LINE).max(LINE);
    match code {
        0 => info.pos - LINE,
        1 => info.pos + LINE,
        2 => info.pos - page,
        3 => info.pos + page,
        4 | 5 => info.track,
        6 => 0,
        7 => info.max,
        _ => info.pos,
    }
}

/// Move needed to show `[from, to]` in a page of the given length.
fn shift([from, to]: [i32; 2], page: i32) -> i32 {
    if from < 0 || to - from > page {
        from
    } else {
        (to - page).max(0)
    }
}

/// Shows the control with a margin, so its label or frame stays in view.
fn reveal(window: Window, child: Window) {
    let mut client = Rect::default();
    let mut origin = [0; 2];
    // SAFETY: live parent and child of this callback, writable structures.
    let known = unsafe {
        GetClientRect(window, &mut client) != 0 && super::ClientToScreen(window, &mut origin) != 0
    };
    let Some(rect) = bounds(child).filter(|_| known) else {
        return;
    };
    for (bar, side, page) in [
        (
            HORIZONTAL,
            [rect.left - origin[0] - LINE, rect.right - origin[0] + LINE],
            client.right,
        ),
        (
            VERTICAL,
            [rect.top - origin[1] - LINE, rect.bottom - origin[1] + LINE],
            client.bottom,
        ),
    ] {
        if let Some(info) = state(window, bar) {
            scroll_to(window, bar, info.pos + shift(side, page));
        }
    }
}

unsafe extern "system" fn pane(
    window: Window,
    msg: u32,
    w: usize,
    l: isize,
    id: usize,
    _: usize,
) -> isize {
    let code = w & 0xffff;
    match msg {
        // WM_HSCROLL and WM_VSCROLL of the dialog, not of a child control.
        0x114 | 0x115 if l == 0 => {
            let bar = (msg - 0x114) as i32;
            if let Some(info) = state(window, bar) {
                scroll_to(window, bar, target(&info, code));
            }
            return 0;
        }
        // WM_MOUSEWHEEL that no control used.
        0x20a => {
            let turned = i32::from((w >> 16) as u16 as i16);
            if let Some(info) = state(window, VERTICAL) {
                scroll_to(window, VERTICAL, info.pos - turned * 3 * LINE / 120);
                return 0;
            }
        }
        // SAFETY: WM_NCDESTROY removes the callback installed in `attach`.
        0x82 => unsafe {
            RemoveWindowSubclass(window, pane, id);
        },
        _ => {}
    }
    // SAFETY: forward the original message in a live subclass callback.
    unsafe { DefSubclassProc(window, msg, w, l) }
}

unsafe extern "system" fn control(
    window: Window,
    msg: u32,
    w: usize,
    l: isize,
    id: usize,
    _: usize,
) -> isize {
    // SAFETY: live child on the dialog thread, original message forwarded.
    unsafe {
        if msg == 0x82 {
            RemoveWindowSubclass(window, control, id);
        }
        let result = DefSubclassProc(window, msg, w, l);
        // WM_SETFOCUS. Do not move a control under a pressed mouse button,
        // the click would be lost.
        if msg == 7 && GetKeyState(1) >= 0 {
            reveal(GetParent(window), window);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DialogBoxIndirectParamW, EndDialog, GetDlgItem, WM_INITDIALOG, kit};
    use super::*;

    #[test]
    fn plan_bars() {
        let bars = [17, 17];
        let work = [800, 552];
        for (outer, size, used) in [
            ([700, 560], [717, 552], [false, true]),
            ([910, 500], [800, 517], [true, false]),
            ([910, 640], [800, 552], [true, true]),
            // One bar takes the room that the other side needed.
            ([790, 560], [800, 552], [true, true]),
            ([810, 540], [800, 552], [true, true]),
        ] {
            assert_eq!(plan(outer, work, bars), Some((size, used)), "{outer:?}");
        }
        assert_eq!(plan([910, 640], [479, 552], bars), None);
        assert_eq!(plan([910, 640], [800, 319], bars), None);
        assert_eq!(plan([0, 640], work, bars), None);
    }

    #[test]
    fn positions() {
        let info = Info {
            max: 999,
            page: 400,
            pos: 100,
            track: 321,
            ..Info::default()
        };
        let found: Vec<_> = (0..9).map(|code| target(&info, code)).collect();
        assert_eq!(found, [76, 124, -276, 476, 321, 321, 0, 999, 100]);
        assert_eq!(shift([10, 30], 100), 0);
        assert_eq!(shift([-5, 30], 100), -5);
        assert_eq!(shift([90, 130], 100), 30);
        // Longer than the page: show its start.
        assert_eq!(shift([20, 230], 100), 20);
    }
    unsafe extern "system" {
        fn SetFocus(window: Window) -> Window;
        fn ShowWindow(window: Window, command: i32) -> i32;
        fn SendMessageW(window: Window, msg: u32, w: usize, l: isize) -> isize;
    }

    const CORNERS: [u16; 4] = [40, 41, 42, 43];

    fn fields(add: kit::Add) {
        for (id, x, y) in [(40, 8, 8), (41, 400, 8), (42, 8, 300), (43, 400, 300)] {
            add(kit::BUTTON, id, kit::TAB, [x, y, 80, 16], "OK");
        }
    }

    unsafe extern "system" fn inspect(window: Window, msg: u32, _: usize, _: isize) -> isize {
        if msg != WM_INITDIALOG {
            return 0;
        }
        let result = std::panic::catch_unwind(|| {
            let work = Rect {
                left: 10,
                top: 20,
                right: 510,
                bottom: 380,
            };
            assert!(!attach(window, Rect { right: 400, ..work }));
            assert!(attach(window, work));
            assert!(work.contains(bounds(window).unwrap()));
            let mut client = Rect::default();
            // SAFETY: own live test dialog, controls and structures.
            unsafe {
                assert_ne!(GetClientRect(window, &mut client), 0);
                // First hidden, as when the first control gets the focus.
                for (step, id) in [CORNERS, CORNERS]
                    .concat()
                    .into_iter()
                    .chain([40])
                    .enumerate()
                {
                    if step == CORNERS.len() {
                        ShowWindow(window, 5);
                    }
                    assert_eq!(IsWindowVisible(window) != 0, step >= CORNERS.len());
                    let child = GetDlgItem(window, id.into());
                    reveal(window, child);
                    let mut origin = [0; 2];
                    assert_ne!(super::super::ClientToScreen(window, &mut origin), 0);
                    let area = Rect {
                        left: origin[0],
                        top: origin[1],
                        right: origin[0] + client.right,
                        bottom: origin[1] + client.bottom,
                    };
                    assert!(area.contains(bounds(child).unwrap()), "{id}");
                }
                let at = || [HORIZONTAL, VERTICAL].map(|bar| state(window, bar).unwrap().pos);
                assert_eq!(at(), [0, 0]);
                SendMessageW(window, 0x115, 7, 0);
                SendMessageW(window, 0x114, 1, 0);
                let [x, y] = at();
                assert!(x == LINE && y > LINE);
                // One wheel step up, then a bar message of a child control.
                SendMessageW(window, 0x20a, 120 << 16, 0);
                assert_eq!(at(), [LINE, y - 3 * LINE]);
                SendMessageW(window, 0x115, 6, 1);
                assert_eq!(at(), [LINE, y - 3 * LINE]);
                SendMessageW(window, 0x115, 6, 0);
                assert_eq!(at(), [LINE, 0]);
                SetFocus(GetDlgItem(window, 43));
                let [x, y] = at();
                assert!(x > LINE && y > 0);
            }
        });
        // SAFETY: close the test dialog even when an assertion failed.
        unsafe {
            EndDialog(window, isize::from(result.is_ok()));
        }
        1
    }

    #[test]
    fn native_scrolled_screen() {
        let data = kit::template("QA-05", [490, 330], fields);
        // SAFETY: the aligned template outlives the modal loop.
        assert_eq!(
            unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), inspect, 0) },
            1
        );
    }
}
