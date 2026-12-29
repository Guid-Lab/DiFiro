//! The part of the Windows API that the main window uses. Every wrapper takes
//! plain values and strings, so the window code itself needs no `unsafe`.
use super::layout::Rect;
use std::{
    ffi::{c_char, c_void},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::OnceLock,
};

pub type Window = *mut c_void;
pub type Handle = *mut c_void;
pub type Procedure = unsafe extern "system" fn(Window, u32, usize, isize) -> isize;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Edges {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
struct Class {
    size: u32,
    style: u32,
    procedure: Procedure,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: isize,
    menu: *const u16,
    name: *const u16,
    small_icon: Handle,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Message {
    pub window: Window,
    pub id: u32,
    pub wparam: usize,
    pub lparam: isize,
    time: u32,
    point: [i32; 2],
}

#[repr(C)]
struct Paint {
    dc: Handle,
    erase: i32,
    area: Edges,
    restore: i32,
    update: i32,
    reserved: [u8; 32],
}

pub mod form;

/// NMHDR, the start of every notification.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Notice {
    pub from: Window,
    pub id: usize,
    pub code: u32,
}

/// LVITEMW.
#[repr(C)]
pub struct Item {
    pub mask: u32,
    pub item: i32,
    pub sub_item: i32,
    pub state: u32,
    pub state_mask: u32,
    pub text: *mut u16,
    pub capacity: i32,
    pub image: i32,
    pub param: isize,
    pub indent: i32,
    pub group_id: i32,
    pub columns: u32,
    pub column_list: *mut u32,
    pub column_formats: *mut i32,
    pub group: i32,
}

/// NMLVDISPINFOW.
#[repr(C)]
pub struct Wanted {
    pub notice: Notice,
    pub item: Item,
}

/// NMLISTVIEW.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Listed {
    pub notice: Notice,
    pub item: i32,
    pub sub_item: i32,
    pub new_state: u32,
    pub old_state: u32,
    pub changed: u32,
    pub point: [i32; 2],
    pub param: isize,
}

/// NMLVCUSTOMDRAW up to the sub-item.
#[repr(C)]
pub struct Draw {
    pub notice: Notice,
    pub stage: u32,
    pub dc: Handle,
    pub area: Edges,
    pub item: usize,
    pub state: u32,
    pub param: isize,
    pub text: u32,
    pub back: u32,
    pub sub_item: i32,
}

/// DRAWITEMSTRUCT.
#[repr(C)]
pub struct DrawnItem {
    pub kind: u32,
    pub id: u32,
    pub item: u32,
    pub action: u32,
    pub state: u32,
    pub window: Window,
    pub dc: Handle,
    pub area: Edges,
    pub data: usize,
}

/// LVCOLUMNW.
#[repr(C)]
struct ListColumn {
    mask: u32,
    format: i32,
    width: i32,
    text: *mut u16,
    capacity: i32,
    sub_item: i32,
    image: i32,
    order: i32,
    min_width: i32,
    default_width: i32,
    ideal_width: i32,
}

/// HDITEMW.
#[repr(C)]
struct HeaderItem {
    mask: u32,
    width: i32,
    text: *mut u16,
    bitmap: Handle,
    capacity: i32,
    format: i32,
    param: isize,
    image: i32,
    order: i32,
    kind: u32,
    filter: Handle,
    state: u32,
}

/// TCITEMW.
#[repr(C)]
struct TabItem {
    mask: u32,
    state: u32,
    state_mask: u32,
    text: *mut u16,
    capacity: i32,
    image: i32,
    param: isize,
}

#[repr(C)]
struct MonitorInfo {
    size: u32,
    monitor: Edges,
    work: Edges,
    flags: u32,
}

#[repr(C)]
struct HighContrast {
    size: u32,
    flags: u32,
    scheme: *mut u16,
}

#[repr(C)]
struct OpenFileName {
    size: u32,
    owner: Window,
    instance: Handle,
    filter: *const u16,
    custom_filter: *mut u16,
    custom_capacity: u32,
    filter_index: u32,
    file: *mut u16,
    file_capacity: u32,
    title: *mut u16,
    title_capacity: u32,
    directory: *const u16,
    caption: *const u16,
    flags: u32,
    file_offset: u16,
    extension_offset: u16,
    default_extension: *const u16,
    param: isize,
    hook: Handle,
    template: *const u16,
    reserved: Handle,
    reserved_number: u32,
    more_flags: u32,
}
unsafe extern "system" {
    fn ModifyMenuW(menu: Handle, command: u32, flags: u32, id: usize, text: *const u16) -> i32;
    fn AppendMenuW(menu: Handle, flags: u32, id: usize, text: *const u16) -> i32;
    fn BeginPaint(window: Window, paint: *mut Paint) -> Handle;
    fn CheckMenuItem(menu: Handle, id: u32, flags: u32) -> u32;
    fn ClientToScreen(window: Window, point: *mut [i32; 2]) -> i32;
    fn CloseClipboard() -> i32;
    fn CreateMenu() -> Handle;
    fn CreatePopupMenu() -> Handle;
    fn CreateWindowExW(
        extended: u32,
        class: *const u16,
        text: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Window,
        menu: Handle,
        instance: Handle,
        data: *const c_void,
    ) -> Window;
    fn DefWindowProcW(window: Window, id: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyMenu(menu: Handle) -> i32;
    fn DestroyWindow(window: Window) -> i32;
    fn DispatchMessageW(message: *const Message) -> isize;
    fn EmptyClipboard() -> i32;
    fn EnableMenuItem(menu: Handle, id: u32, flags: u32) -> i32;
    fn EnableWindow(window: Window, on: i32) -> i32;
    fn EndPaint(window: Window, paint: *const Paint) -> i32;
    fn FillRect(dc: Handle, area: *const Edges, brush: Handle) -> i32;
    fn GetClientRect(window: Window, area: *mut Edges) -> i32;
    fn GetCursorPos(point: *mut [i32; 2]) -> i32;
    fn GetDC(window: Window) -> Handle;
    fn GetFocus() -> Window;
    fn GetKeyState(key: i32) -> i16;
    fn GetMessageW(message: *mut Message, window: Window, first: u32, last: u32) -> i32;
    fn GetMonitorInfoW(monitor: Handle, info: *mut MonitorInfo) -> i32;
    fn GetSysColor(index: i32) -> u32;
    fn GetParent(window: Window) -> Window;
    fn GetWindowRect(window: Window, area: *mut Edges) -> i32;
    fn GetWindowTextLengthW(window: Window) -> i32;
    fn GetWindowTextW(window: Window, text: *mut u16, capacity: i32) -> i32;
    fn InvalidateRect(window: Window, area: *const c_void, erase: i32) -> i32;
    fn IsDialogMessageW(window: Window, message: *const Message) -> i32;
    fn IsWindowVisible(window: Window) -> i32;
    fn KillTimer(window: Window, id: usize) -> i32;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn LoadImageW(
        instance: Handle,
        name: *const u16,
        kind: u32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> Handle;
    fn MessageBoxW(window: Window, text: *const u16, title: *const u16, flags: u32) -> i32;
    fn MonitorFromWindow(window: Window, flags: u32) -> Handle;
    fn OpenClipboard(window: Window) -> i32;
    fn PostMessageW(window: Window, id: u32, wparam: usize, lparam: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn RegisterClassExW(class: *const Class) -> u16;
    fn ReleaseCapture() -> i32;
    fn ReleaseDC(window: Window, dc: Handle) -> i32;
    fn ScreenToClient(window: Window, point: *mut [i32; 2]) -> i32;
    fn SendMessageW(window: Window, id: u32, wparam: usize, lparam: isize) -> isize;
    fn SetCapture(window: Window) -> Window;
    fn SetClipboardData(format: u32, data: Handle) -> Handle;
    fn SetCursor(cursor: Handle) -> Handle;
    fn SetFocus(window: Window) -> Window;
    fn AllowSetForegroundWindow(process: u32) -> i32;
    fn SetForegroundWindow(window: Window) -> i32;
    fn SetMenu(window: Window, menu: Handle) -> i32;
    fn SetTimer(window: Window, id: usize, period_ms: u32, callback: *const c_void) -> usize;
    fn SetWindowPos(
        window: Window,
        after: Window,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    fn SetWindowTextW(window: Window, text: *const u16) -> i32;
    fn ShowWindow(window: Window, command: i32) -> i32;
    fn SystemParametersInfoW(action: u32, size: u32, data: *mut c_void, flags: u32) -> i32;
    fn TrackPopupMenu(
        menu: Handle,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        window: Window,
        area: *const Edges,
    ) -> i32;
    fn TranslateMessage(message: *const Message) -> i32;
}

unsafe extern "system" {
    fn ChangeWindowMessageFilterEx(
        window: Window,
        message: u32,
        action: u32,
        status: *mut c_void,
    ) -> i32;
}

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
        strike: u32,
        charset: u32,
        precision: u32,
        clip: u32,
        quality: u32,
        family: u32,
        face: *const u16,
    ) -> Handle;
    fn CreatePen(style: i32, width: i32, colour: u32) -> Handle;
    fn Polyline(dc: Handle, points: *const [i32; 2], count: i32) -> i32;
    fn SetStretchBltMode(dc: Handle, mode: i32) -> i32;
    fn SetBrushOrgEx(dc: Handle, x: i32, y: i32, old: *mut [i32; 2]) -> i32;
    fn StretchDIBits(
        dc: Handle,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        sx: i32,
        sy: i32,
        sw: i32,
        sh: i32,
        bits: *const u8,
        info: *const u32,
        usage: u32,
        rop: u32,
    ) -> i32;
    fn CreateSolidBrush(color: u32) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
    fn GetDeviceCaps(dc: Handle, index: i32) -> i32;
    fn GetTextFaceW(dc: Handle, length: i32, name: *mut u16) -> i32;
    fn GetGlyphIndicesW(
        dc: Handle,
        text: *const u16,
        length: i32,
        glyphs: *mut u16,
        flags: u32,
    ) -> u32;
    fn GetTextExtentPoint32W(dc: Handle, text: *const u16, length: i32, size: *mut [i32; 2])
    -> i32;
    fn ExtTextOutW(
        dc: Handle,
        x: i32,
        y: i32,
        options: u32,
        area: *const Edges,
        text: *const u16,
        length: u32,
        gaps: *const i32,
    ) -> i32;
    fn SelectObject(dc: Handle, object: Handle) -> Handle;
    fn SetBkMode(dc: Handle, mode: i32) -> i32;
    fn SetBkColor(dc: Handle, color: u32) -> u32;
    fn SetTextColor(dc: Handle, color: u32) -> u32;
}

#[link(name = "comctl32")]
unsafe extern "system" {
    fn ImageList_Create(width: i32, height: i32, flags: u32, initial: i32, grow: i32) -> Handle;
    fn ImageList_Destroy(list: Handle) -> i32;
    fn InitCommonControlsEx(classes: *const c_void) -> i32;
}
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const c_char) -> *const c_void;
    fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
    fn GlobalFree(memory: Handle) -> Handle;
    fn GlobalLock(memory: Handle) -> *mut c_void;
    fn GlobalUnlock(memory: Handle) -> i32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "uxtheme", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "uxtheme", kind = "raw-dylib"))]
unsafe extern "system" {
    fn SetWindowTheme(window: Window, name: *const u16, list: *const u16) -> i32;
}

#[cfg_attr(
    target_arch = "x86",
    link(
        name = "comdlg32",
        kind = "raw-dylib",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "comdlg32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetOpenFileNameW(data: *mut OpenFileName) -> i32;
    fn GetSaveFileNameW(data: *mut OpenFileName) -> i32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "shell32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "shell32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn DragAcceptFiles(window: Window, on: i32);
    fn DragFinish(drop: Handle);
    fn DragQueryFileW(drop: Handle, index: u32, text: *mut u16, capacity: u32) -> u32;
}

pub const WM_DESTROY: u32 = 0x02;
pub const WM_SIZE: u32 = 0x05;
pub const WM_SETFOCUS: u32 = 0x07;
pub const WM_PAINT: u32 = 0x0f;
pub const WM_CLOSE: u32 = 0x10;
pub const WM_SETTINGCHANGE: u32 = 0x1a;
pub const WM_SETCURSOR: u32 = 0x20;
pub const WM_GETMINMAXINFO: u32 = 0x24;
pub const WM_DRAWITEM: u32 = 0x2b;
pub const WM_SETFONT: u32 = 0x30;
pub const WM_NOTIFY: u32 = 0x4e;
pub const WM_CONTEXTMENU: u32 = 0x7b;
pub const WM_KEYDOWN: u32 = 0x100;
pub const WM_SYSKEYDOWN: u32 = 0x104;
pub const WM_COMMAND: u32 = 0x111;
pub const WM_TIMER: u32 = 0x113;
pub const WM_INITMENUPOPUP: u32 = 0x117;
pub const WM_CTLCOLORSTATIC: u32 = 0x138;
pub const WM_MOUSEMOVE: u32 = 0x200;
pub const WM_LBUTTONDOWN: u32 = 0x201;
pub const WM_LBUTTONUP: u32 = 0x202;
pub const WM_DROPFILES: u32 = 0x233;
pub const WM_DPICHANGED: u32 = 0x2e0;
pub const WM_THEMECHANGED: u32 = 0x31a;
pub const WM_DONE: u32 = 0x8001;

const CLIP_CHILDREN: u32 = 0x0200_0000;
pub const WS_TABSTOP: u32 = 0x1_0000;
pub const WS_BORDER: u32 = 0x80_0000;
const WS_CHILD: u32 = 0x4000_0000;

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn module() -> Handle {
    // SAFETY: no name means the running program.
    unsafe { GetModuleHandleW(null()) }
}

/// Creates the main window and a class for it.
pub fn main_window(title: &str, procedure: Procedure) -> Window {
    let (class, title) = (wide("DiFiro.Window"), wide(title));
    let icon = |size: i32| {
        // SAFETY: icon 1 belongs to this program. 0x8000 shares the handle.
        unsafe {
            LoadImageW(
                module(),
                std::ptr::without_provenance::<u16>(1),
                1,
                size,
                size,
                0x8000,
            )
        }
    };
    let data = Class {
        size: size_of::<Class>() as u32,
        style: 0,
        procedure,
        class_extra: 0,
        window_extra: 0,
        instance: module(),
        icon: icon(32),
        // SAFETY: 32512 is the system arrow.
        cursor: unsafe { LoadCursorW(null_mut(), 32512 as *const u16) },
        background: 0,
        menu: null(),
        name: class.as_ptr(),
        small_icon: icon(16),
    };
    let classes = [8u32, 0x400f];
    // SAFETY: the class data and the names outlive both calls. 0x400f loads
    // the list, tab and standard classes.
    unsafe {
        InitCommonControlsEx((&raw const classes).cast());
        RegisterClassExW(&data);
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0x00cf_0000 | CLIP_CHILDREN,
            i32::MIN,
            0,
            1280,
            800,
            null_mut(),
            null_mut(),
            module(),
            null(),
        )
    }
}

pub fn child(parent: Window, class: &str, id: u16, style: u32, text: &str) -> Window {
    let (class, text) = (wide(class), wide(text));
    // SAFETY: the names outlive the call. For a child the menu is its ID.
    unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            style | WS_CHILD,
            0,
            0,
            0,
            0,
            parent,
            usize::from(id) as Handle,
            module(),
            null(),
        )
    }
}

pub fn send(window: Window, id: u32, wparam: usize, lparam: isize) -> isize {
    // SAFETY: callers pass a control of this window and values of the message.
    unsafe { SendMessageW(window, id, wparam, lparam) }
}

/// Sets the note of a command link. Releases before Vista have no such button
/// and draw nothing, so there the owner draws it.
pub fn command_link(button: Window, note: &str) -> bool {
    const BCM_SETNOTE: u32 = 0x1609;
    const BM_SETSTYLE: u32 = 0xf4;
    const BS_OWNERDRAW: usize = 0xb;
    let known = send(button, BCM_SETNOTE, 0, wide(note).as_ptr() as isize) != 0;
    if !known {
        send(button, BM_SETSTYLE, BS_OWNERDRAW, 1);
    }
    known
}

pub fn default(window: Window, id: u32, wparam: usize, lparam: isize) -> isize {
    // SAFETY: the arguments of a message that Windows sent.
    unsafe { DefWindowProcW(window, id, wparam, lparam) }
}

/// Runs until the window closes. `keys` sees every message first.
pub fn pump(window: Window, mut keys: impl FnMut(&Message) -> bool) {
    let mut message = Message {
        window: null_mut(),
        id: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        point: [0; 2],
    };
    // SAFETY: the message is written before it is used.
    unsafe {
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            if keys(&message) || IsDialogMessageW(window, &message) != 0 {
                continue;
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

pub fn quit() {
    // SAFETY: ends the loop of this thread.
    unsafe { PostQuitMessage(0) }
}

pub fn destroy(window: Window) {
    // SAFETY: a window of this thread.
    unsafe {
        KillTimer(window, 1);
        DestroyWindow(window);
    }
}

pub fn timer(window: Window, period_ms: u32) {
    // SAFETY: the timer sends WM_TIMER to a window of this thread.
    unsafe {
        SetTimer(window, 1, period_ms, null());
    }
}

pub fn now_ms() -> u64 {
    difiro::live::win::since_start()
}

/// Hands a value to the window thread. The value is dropped when the window
/// is gone.
pub fn post<T>(window: usize, value: T) {
    let raw = Box::into_raw(Box::new(value));
    // SAFETY: the message gives the box to `take`. When it was not sent, the
    // box is still ours.
    unsafe {
        if PostMessageW(window as Window, WM_DONE, 0, raw as isize) == 0 {
            drop(Box::from_raw(raw));
        }
    }
}

/// # Safety
/// `lparam` comes from a WM_DONE message that `post` sent with the same type.
pub unsafe fn take<T>(lparam: isize) -> Box<T> {
    // SAFETY: see above. The message arrives once.
    unsafe { Box::from_raw(lparam as *mut T) }
}

pub fn text_of(window: Window) -> String {
    // SAFETY: the buffer has the length that is passed.
    unsafe {
        let mut text = vec![0u16; GetWindowTextLengthW(window) as usize + 1];
        let length = GetWindowTextW(window, text.as_mut_ptr(), text.len() as i32);
        String::from_utf16_lossy(&text[..length as usize])
    }
}

/// Writes only a changed text, so nothing flickers.
pub fn set_text(window: Window, text: &str) {
    if text_of(window) != text {
        // SAFETY: the string outlives the call.
        unsafe { SetWindowTextW(window, wide(text).as_ptr()) };
    }
}

/// Moves a child, or hides it when it has no room.
pub fn place(window: Window, r: Rect) {
    // SAFETY: a child of this thread. No activation, no order change.
    unsafe {
        if r.seen() {
            let mut now = Edges::default();
            GetWindowRect(window, &mut now);
            let mut at = [now.left, now.top];
            ScreenToClient(GetParent(window), &mut at);
            let size = [now.right - now.left, now.bottom - now.top];
            // A neighbour that moved first may cover the old picture, so a
            // moved child is drawn again and not copied.
            let copy = if at == [r.x, r.y] && size == [r.w, r.h] {
                0
            } else {
                0x0100
            };
            let flags = 0x0014 | 0x0040 | copy;
            SetWindowPos(window, null_mut(), r.x, r.y, r.w, r.h, flags);
        } else {
            ShowWindow(window, 0);
        }
    }
}

pub fn visible(window: Window) -> bool {
    // SAFETY: a query.
    unsafe { IsWindowVisible(window) != 0 }
}

pub fn enable(window: Window, on: bool) {
    // SAFETY: a control of this thread.
    unsafe { EnableWindow(window, on.into()) };
}

pub fn show(window: Window) {
    // SAFETY: a window of this thread.
    unsafe {
        ShowWindow(window, 5);
        SetForegroundWindow(window);
    }
}

pub fn focus(window: Window) {
    // SAFETY: a window of this thread.
    unsafe { SetFocus(window) };
}

pub fn focused() -> Window {
    // SAFETY: a query.
    unsafe { GetFocus() }
}

pub fn held(key: i32) -> bool {
    // SAFETY: a query.
    unsafe { GetKeyState(key) < 0 }
}

type WindowDpi = unsafe extern "system" fn(Window) -> u32;
type MonitorDpi = unsafe extern "system" fn(Handle, i32, *mut u32, *mut u32) -> i32;

/// The DPI query of this release: Windows 10 1607, then 8.1, then any.
enum DpiQuery {
    Window(WindowDpi),
    Monitor(MonitorDpi),
    Screen,
}

fn dpi_query() -> DpiQuery {
    let user = wide("user32.dll");
    // SAFETY: documented signatures; user32 stays loaded and shcore is never released.
    unsafe {
        let found = GetProcAddress(GetModuleHandleW(user.as_ptr()), c"GetDpiForWindow".as_ptr());
        if !found.is_null() {
            return DpiQuery::Window(std::mem::transmute::<*const c_void, WindowDpi>(found));
        }
        let library = difiro::live::win::system_library("shcore.dll");
        if !library.is_null() {
            let found = GetProcAddress(library, c"GetDpiForMonitor".as_ptr());
            if !found.is_null() {
                return DpiQuery::Monitor(std::mem::transmute::<*const c_void, MonitorDpi>(found));
            }
        }
    }
    DpiQuery::Screen
}

fn dpi_from(query: &DpiQuery, window: Window) -> u32 {
    let (mut x, mut y) = (0, 0);
    // SAFETY: queries. Zero or an error means an invalid window. 2 takes the nearest monitor,
    // 0 its effective DPI, 88 is LOGPIXELSX.
    unsafe {
        match query {
            DpiQuery::Window(f) => x = f(window),
            DpiQuery::Monitor(f) => {
                if f(MonitorFromWindow(window, 2), 0, &mut x, &mut y) != 0 {
                    x = 0;
                }
            }
            DpiQuery::Screen => {
                let dc = GetDC(null_mut());
                x = GetDeviceCaps(dc, 88) as u32;
                ReleaseDC(null_mut(), dc);
            }
        }
    }
    x.max(96)
}

pub fn dpi(window: Window) -> u32 {
    static QUERY: OnceLock<DpiQuery> = OnceLock::new();
    dpi_from(QUERY.get_or_init(dpi_query), window)
}

pub fn client(window: Window) -> [i32; 2] {
    let mut area = Edges::default();
    // SAFETY: writes one RECT.
    unsafe { GetClientRect(window, &mut area) };
    [area.right, area.bottom]
}

pub fn centre_dialog(window: Window, parent: Window) {
    let mut info = MonitorInfo {
        size: size_of::<MonitorInfo>() as u32,
        monitor: Edges::default(),
        work: Edges::default(),
        flags: 0,
    };
    let mut owner = Edges::default();
    let mut area = Edges::default();
    // SAFETY: both windows are alive throughout WM_INITDIALOG.
    unsafe {
        if GetMonitorInfoW(MonitorFromWindow(parent, 2), &mut info) == 0
            || GetWindowRect(parent, &mut owner) == 0
            || GetWindowRect(window, &mut area) == 0
        {
            return;
        }
        let work = info.work;
        let width = area.right - area.left;
        let height = area.bottom - area.top;
        let x = ((owner.left + owner.right - width) / 2)
            .clamp(work.left, (work.right - width).max(work.left));
        let y = ((owner.top + owner.bottom - height) / 2)
            .clamp(work.top, (work.bottom - height).max(work.top));
        SetWindowPos(window, null_mut(), x, y, 0, 0, 0x15);
    }
}

/// A size in points, inside the work area of the screen, in its middle.
pub fn centre(window: Window, [width, height]: [i32; 2]) {
    let mut info = MonitorInfo {
        size: size_of::<MonitorInfo>() as u32,
        monitor: Edges::default(),
        work: Edges::default(),
        flags: 0,
    };
    // SAFETY: writes one MONITORINFO of the given size.
    unsafe {
        if GetMonitorInfoW(MonitorFromWindow(window, 1), &mut info) == 0 {
            return;
        }
    }
    let room = [
        info.work.right - info.work.left,
        info.work.bottom - info.work.top,
    ];
    let scale = dpi(window) as i32;
    let size = [
        (width * scale / 96).min(room[0]),
        (height * scale / 96).min(room[1]),
    ];
    // SAFETY: a window of this thread.
    unsafe {
        SetWindowPos(
            window,
            null_mut(),
            info.work.left + (room[0] - size[0]) / 2,
            info.work.top + (room[1] - size[1]) / 2,
            size[0],
            size[1],
            0x0014,
        );
    }
}

/// # Safety
/// `lparam` comes from WM_DPICHANGED.
pub unsafe fn suggested(window: Window, lparam: isize) {
    // SAFETY: Windows passes one RECT.
    unsafe {
        let r = *(lparam as *const Edges);
        SetWindowPos(
            window,
            null_mut(),
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            0x0014,
        );
    }
}

pub fn to_screen(window: Window, mut point: [i32; 2]) -> [i32; 2] {
    // SAFETY: writes one POINT.
    unsafe { ClientToScreen(window, &mut point) };
    point
}

pub fn pointer(window: Window) -> [i32; 2] {
    let mut point = [0; 2];
    // SAFETY: both write one POINT.
    unsafe {
        GetCursorPos(&mut point);
        ScreenToClient(window, &mut point);
    }
    point
}

pub fn below(window: Window) -> [i32; 2] {
    let mut area = Edges::default();
    // SAFETY: writes one RECT.
    unsafe { GetWindowRect(window, &mut area) };
    [area.left, area.bottom]
}

pub fn capture(window: Window, on: bool) {
    // SAFETY: a window of this thread.
    unsafe {
        if on {
            SetCapture(window);
        } else {
            ReleaseCapture();
        }
    }
}

/// The vertical resize pointer.
pub fn resize_pointer() {
    // SAFETY: 32645 is a system cursor.
    unsafe { SetCursor(LoadCursorW(null_mut(), 32645 as *const u16)) };
}

/// The pointer of a longer task, until the mouse moves again.
pub fn wait_pointer() {
    // SAFETY: 32514 is a system cursor.
    unsafe { SetCursor(LoadCursorW(null_mut(), 32514 as *const u16)) };
}

pub fn redraw(window: Window) {
    // SAFETY: a window of this thread.
    unsafe { InvalidateRect(window, null(), 1) };
}

/// Text height in pixels.
pub fn font(height: i32, bold: bool) -> Handle {
    static NAME: OnceLock<&str> = OnceLock::new();
    let name = NAME.get_or_init(|| {
        if installed("Segoe UI") {
            "Segoe UI"
        } else {
            "Arial"
        }
    });
    face(name, height, bold)
}

/// Every character has the same width, so that the bytes of a file line up.
pub fn fixed_font(height: i32) -> Handle {
    static NAME: OnceLock<&str> = OnceLock::new();
    let name = NAME.get_or_init(|| {
        if installed("Consolas") {
            "Consolas"
        } else {
            "Courier New"
        }
    });
    face(name, height, false)
}

/// Windows XP and 2003 have no Segoe UI and may pick a bitmap font instead,
/// which lacks characters.
fn installed(name: &str) -> bool {
    let font = face(name, 12, false);
    let mut chosen = [0u16; 32];
    // SAFETY: the buffer has the given length and the DC is returned.
    let length = unsafe {
        let dc = GetDC(null_mut());
        let before = SelectObject(dc, font);
        let length = GetTextFaceW(dc, chosen.len() as i32, chosen.as_mut_ptr());
        SelectObject(dc, before);
        ReleaseDC(null_mut(), dc);
        length
    };
    delete(font);
    let end = chosen.iter().position(|c| *c == 0).unwrap_or(0);
    length > 0 && String::from_utf16_lossy(&chosen[..end]) == name
}

/// The symbols that Windows 10 and 11 both have.
pub fn symbols(height: i32) -> Handle {
    face("Segoe MDL2 Assets", height, false)
}

/// The symbols of the releases before Windows 10.
pub fn older_symbols(height: i32) -> Handle {
    face("Segoe UI Symbol", height, false)
}

/// Whether the font itself draws every character.
pub fn draws(font: Handle, text: &str) -> bool {
    let text: Vec<u16> = text.encode_utf16().collect();
    let mut glyphs = vec![u16::MAX; text.len()];
    // SAFETY: the buffer has one entry per unit and the DC is returned.
    // 1 marks a missing glyph with 0xffff.
    unsafe {
        let dc = GetDC(null_mut());
        let before = SelectObject(dc, font);
        GetGlyphIndicesW(dc, text.as_ptr(), text.len() as i32, glyphs.as_mut_ptr(), 1);
        SelectObject(dc, before);
        ReleaseDC(null_mut(), dc);
    }
    !glyphs.contains(&u16::MAX)
}

/// The signs of an open and a closed branch. Fonts before Windows 7 lack the
/// small ones.
pub fn signs() -> [char; 2] {
    let small = ['\u{25be}', '\u{25b8}'];
    let fonts = [font(12, false), older_symbols(12)];
    let known = fonts.map(|font| {
        let known = draws(font, &String::from_iter(small));
        delete(font);
        known
    });
    if known.contains(&true) {
        small
    } else {
        ['\u{25bc}', '\u{25ba}']
    }
}

fn face(name: &str, height: i32, bold: bool) -> Handle {
    // SAFETY: the name outlives the call. 5 is ClearType.
    unsafe {
        CreateFontW(
            -height,
            0,
            0,
            0,
            if bold { 600 } else { 400 },
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide(name).as_ptr(),
        )
    }
}

pub fn brush(color: u32) -> Handle {
    // SAFETY: a new object. The caller deletes it.
    unsafe { CreateSolidBrush(color) }
}

pub fn delete(object: Handle) {
    if !object.is_null() {
        // SAFETY: an object from `font` or `brush` that no window uses.
        unsafe { DeleteObject(object) };
    }
}

pub fn select(dc: Handle, object: Handle) {
    // SAFETY: both handles are valid during the paint message.
    unsafe { SelectObject(dc, object) };
}

pub fn ink(dc: Handle, text: u32, back: u32) {
    // SAFETY: the DC comes from a paint message.
    unsafe {
        SetTextColor(dc, text);
        SetBkColor(dc, back);
    }
}

/// Text width in pixels.
pub fn measure(window: Window, font: Handle, text: &str) -> i32 {
    extent(window, font, text)[0]
}

/// Text width and line height in pixels.
pub fn extent(window: Window, font: Handle, text: &str) -> [i32; 2] {
    let text: Vec<u16> = text.encode_utf16().collect();
    let mut size = [0; 2];
    // SAFETY: the DC is returned after the measurement.
    unsafe {
        let dc = GetDC(window);
        let before = SelectObject(dc, font);
        GetTextExtentPoint32W(dc, text.as_ptr(), text.len() as i32, &mut size);
        SelectObject(dc, before);
        ReleaseDC(window, dc);
    }
    size
}

pub fn stroke(dc: Handle, width: i32, colour: u32, points: &[[i32; 2]]) {
    // SAFETY: the pen is deselected before it is released.
    unsafe {
        let pen = CreatePen(0, width, colour);
        if !pen.is_null() {
            let old = SelectObject(dc, pen);
            Polyline(dc, points.as_ptr(), points.len() as i32);
            SelectObject(dc, old);
            DeleteObject(pen);
        }
    }
}

pub const NIGHT: u32 = 0x2a_141d;

pub fn logo(dc: Handle, area: Edges) {
    const PIXELS: &[u8; 846 * 200 * 4] = include_bytes!("../../../../assets/DiFiro.bgra");
    // Top-down 32-bit BI_RGB, with no colour table.
    const INFO: [u32; 11] = [
        40,
        846,
        (-200i32) as u32,
        1 | (32 << 16),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let w = (area.right - area.left).min((area.bottom - area.top) * 423 / 100);
    let h = w * 100 / 423;
    let y = area.top + (area.bottom - area.top - h) / 2;
    fill(dc, area, NIGHT);
    // SAFETY: INFO describes the entire embedded buffer. Restore both DC settings.
    unsafe {
        let before = SetStretchBltMode(dc, 4);
        let mut origin = [0; 2];
        SetBrushOrgEx(dc, 0, 0, &mut origin);
        StretchDIBits(
            dc,
            area.left,
            y,
            w,
            h,
            0,
            0,
            846,
            200,
            PIXELS.as_ptr(),
            INFO.as_ptr(),
            0,
            0xcc0020,
        );
        SetStretchBltMode(dc, before);
        SetBrushOrgEx(dc, origin[0], origin[1], null_mut());
    }
}

/// Fills an area with one colour.
pub fn fill(dc: Handle, area: Edges, colour: u32) {
    // SAFETY: the DC of a drawing request. 2 fills the area without text.
    unsafe {
        let before = SetBkColor(dc, colour);
        ExtTextOutW(dc, 0, 0, 2, &area, null(), 0, null());
        SetBkColor(dc, before);
    }
}

/// Writes one line inside an area, on what is already there.
pub fn write(dc: Handle, font: Handle, colour: u32, at: [i32; 2], area: Edges, text: &str) {
    let text: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: the DC of a drawing request, restored after the line. 4 clips.
    unsafe {
        let font = SelectObject(dc, font);
        let ink = SetTextColor(dc, colour);
        let mode = SetBkMode(dc, 1);
        let length = text.len() as u32;
        ExtTextOutW(dc, at[0], at[1], 4, &area, text.as_ptr(), length, null());
        SetBkMode(dc, mode);
        SetTextColor(dc, ink);
        SelectObject(dc, font);
    }
}

pub fn paint(window: Window, areas: &[(Rect, Handle)]) {
    let mut paint = Paint {
        dc: null_mut(),
        erase: 0,
        area: Edges::default(),
        restore: 0,
        update: 0,
        reserved: [0; 32],
    };
    // SAFETY: BeginPaint and EndPaint come in a pair around the drawing.
    unsafe {
        let dc = BeginPaint(window, &mut paint);
        for (r, brush) in areas {
            let area = Edges {
                left: r.x,
                top: r.y,
                right: r.right(),
                bottom: r.bottom(),
            };
            FillRect(dc, &area, *brush);
        }
        EndPaint(window, &paint);
    }
}

pub fn system_color(index: i32) -> u32 {
    // SAFETY: a query.
    unsafe { GetSysColor(index) }
}

pub fn high_contrast() -> bool {
    let mut data = HighContrast {
        size: size_of::<HighContrast>() as u32,
        flags: 0,
        scheme: null_mut(),
    };
    // SAFETY: writes one HIGHCONTRASTW of the given size.
    unsafe {
        SystemParametersInfoW(0x42, data.size, (&raw mut data).cast(), 0) != 0
            && data.flags & 1 != 0
    }
}

/// Menu entries. `Line` separates two parts.
pub enum Entry {
    Item {
        id: u16,
        text: String,
        checked: bool,
        enabled: bool,
    },
    Line,
    Menu(String, Vec<Entry>),
}

fn fill_menu(menu: Handle, entries: &[Entry]) {
    for entry in entries {
        // SAFETY: the texts outlive the call, a submenu passes to its parent.
        unsafe {
            match entry {
                Entry::Item {
                    id,
                    text,
                    checked,
                    enabled,
                } => {
                    let flags = u32::from(*checked) * 8 + u32::from(!*enabled);
                    AppendMenuW(menu, flags, usize::from(*id), wide(text).as_ptr());
                }
                Entry::Line => {
                    AppendMenuW(menu, 0x800, 0, null());
                }
                Entry::Menu(text, entries) => {
                    let below = CreatePopupMenu();
                    fill_menu(below, entries);
                    AppendMenuW(menu, 0x10, below as usize, wide(text).as_ptr());
                }
            }
        }
    }
}

pub fn menu_bar(window: Window, entries: &[Entry]) {
    // SAFETY: the window owns the menu from here on.
    unsafe {
        let menu = CreateMenu();
        fill_menu(menu, entries);
        SetMenu(window, menu);
    }
}

pub fn category_item(menu: Handle, id: u16, text: &str, checked: bool) {
    // SAFETY: the string stays valid through the call. Keep the existing command ID.
    unsafe {
        ModifyMenuW(
            menu,
            id.into(),
            u32::from(checked) * 8,
            id.into(),
            wide(text).as_ptr(),
        )
    };
}

pub fn update_item(menu: Handle, id: u16, checked: bool, enabled: bool) {
    // SAFETY: an item of an open menu, by its command.
    unsafe {
        CheckMenuItem(menu, id.into(), u32::from(checked) * 8);
        EnableMenuItem(menu, id.into(), u32::from(!enabled));
    }
}

/// Shows a menu at a screen point and returns the chosen command.
pub fn choose(window: Window, [x, y]: [i32; 2], entries: &[Entry]) -> Option<u16> {
    // SAFETY: the menu lives until it closes. 0x100 returns the command,
    // 0x80 sends no other message.
    let id = unsafe {
        let menu = CreatePopupMenu();
        fill_menu(menu, entries);
        let id = TrackPopupMenu(menu, 0x180, x, y, 0, window, null());
        DestroyMenu(menu);
        id
    };
    u16::try_from(id).ok().filter(|id| *id > 0)
}

pub fn message(window: Window, text: &str, flags: u32) -> i32 {
    // SAFETY: both strings outlive the box.
    unsafe { MessageBoxW(window, wide(text).as_ptr(), wide("DiFiro").as_ptr(), flags) }
}

fn file_dialog(window: Window, filter: &str, name: &str, save: bool) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let filter: Vec<u16> = filter
        .replace('|', "\0")
        .encode_utf16()
        .chain([0, 0])
        .collect();
    let mut file = vec![0u16; 32768];
    for (to, from) in file.iter_mut().zip(name.encode_utf16()) {
        *to = from;
    }
    let extension = name.rsplit_once('.').map(|(_, after)| wide(after));
    let mut data = OpenFileName {
        size: size_of::<OpenFileName>() as u32,
        owner: window,
        instance: null_mut(),
        filter: filter.as_ptr(),
        custom_filter: null_mut(),
        custom_capacity: 0,
        filter_index: 1,
        file: file.as_mut_ptr(),
        file_capacity: file.len() as u32,
        title: null_mut(),
        title_capacity: 0,
        directory: null(),
        caption: null(),
        // Explorer style, no read-only box, keep the current folder, existing
        // folder, no entry in the list of recent files. Saving asks before it
        // overwrites, opening wants an existing file.
        flags: 0x0208_080c | if save { 0x2 } else { 0x1000 },
        file_offset: 0,
        extension_offset: 0,
        default_extension: match &extension {
            Some(after) if save => after.as_ptr(),
            _ => null(),
        },
        param: 0,
        hook: null_mut(),
        template: null(),
        reserved: null_mut(),
        reserved_number: 0,
        more_flags: 0,
    };
    // SAFETY: every buffer outlives the dialog.
    let done = unsafe {
        if save {
            GetSaveFileNameW(&mut data)
        } else {
            GetOpenFileNameW(&mut data)
        }
    };
    let end = file.iter().position(|c| *c == 0)?;
    (done != 0).then(|| std::ffi::OsString::from_wide(&file[..end]).into())
}

pub fn open_file(window: Window, filter: &str) -> Option<PathBuf> {
    file_dialog(window, filter, "", false)
}

pub fn save_file(window: Window, filter: &str, name: &str) -> Option<PathBuf> {
    file_dialog(window, filter, name, true)
}

pub fn accept_files(window: Window) {
    // SAFETY: the window takes dropped files. An elevated window gets them
    // only when the messages are allowed from other programs.
    unsafe {
        DragAcceptFiles(window, 1);
        for id in [WM_DROPFILES, 0x4a, 0x49] {
            ChangeWindowMessageFilterEx(window, id, 1, null_mut());
        }
    }
}

/// The first dropped path. Further ones are not opened.
pub fn dropped(wparam: usize) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut text = vec![0u16; 32768];
    // SAFETY: the handle comes from WM_DROPFILES and is freed once.
    let length = unsafe {
        let drop = wparam as Handle;
        let length = DragQueryFileW(drop, 0, text.as_mut_ptr(), text.len() as u32);
        DragFinish(drop);
        length as usize
    };
    (length > 0).then(|| std::ffi::OsString::from_wide(&text[..length]).into())
}

pub fn copy(window: Window, text: &str) -> bool {
    let text = wide(text);
    // SAFETY: the memory has room for the text. Windows owns it only after a
    // successful SetClipboardData.
    unsafe {
        if OpenClipboard(window) == 0 {
            return false;
        }
        EmptyClipboard();
        let memory = GlobalAlloc(2, text.len() * 2);
        let mut done = false;
        if !memory.is_null() {
            let to = GlobalLock(memory).cast::<u16>();
            if !to.is_null() {
                to.copy_from_nonoverlapping(text.as_ptr(), text.len());
                GlobalUnlock(memory);
                done = !SetClipboardData(13, memory).is_null();
            }
            if !done {
                GlobalFree(memory);
            }
        }
        CloseClipboard();
        done
    }
}

/// A report list that asks for its texts.
pub mod list {
    use super::*;

    const BASE: u32 = 0x1000;
    pub const HEADER_CLICK: u32 = -108i32 as u32;
    pub const ITEM_CHANGED: u32 = -101i32 as u32;
    pub const GET_TEXT: u32 = -177i32 as u32;
    pub const CUSTOM_DRAW: u32 = -12i32 as u32;
    pub const DOUBLE_CLICK: u32 = -3i32 as u32;
    pub const CLICK: u32 = -2i32 as u32;

    pub fn new(parent: Window, id: u16, name: &str, header: bool) -> Window {
        // Report, single selection, always shown, own data.
        let style = 0x100d | if header { 0 } else { 0x4000 } | WS_TABSTOP;
        let list = child(parent, "SysListView32", id, style, name);
        // Full row, no flicker, tips for cut texts.
        send(list, BASE + 54, 0, 0x1_4020);
        // SAFETY: the name outlives the call.
        unsafe { SetWindowTheme(list, wide("Explorer").as_ptr(), null()) };
        list
    }

    /// Row height in pixels, through an image list with empty images.
    pub fn row_height(list: Window, height: i32) {
        // SAFETY: the list frees the last image list, the old one is ours.
        unsafe {
            let images = ImageList_Create(1, height, 0, 0, 1);
            let old = send(list, BASE + 3, 1, images as isize);
            if old != 0 {
                ImageList_Destroy(old as Handle);
            }
        }
    }

    /// The whole row, also when only one of its cells is painted.
    pub fn row_area(list: Window, row: usize) -> Option<Edges> {
        let mut area = Edges::default();
        let at = std::ptr::from_mut(&mut area) as isize;
        (send(list, BASE + 14, row, at) != 0).then_some(area)
    }

    pub fn header(list: Window) -> Window {
        send(list, BASE + 31, 0, 0) as Window
    }

    /// Replaces all columns: name, width in pixels, right alignment.
    pub fn columns(list: Window, columns: &[(&str, i32, bool)]) {
        while send(list, BASE + 28, 0, 0) != 0 {}
        for (at, (name, width, right)) in columns.iter().enumerate() {
            let mut name = wide(name);
            let column = ListColumn {
                mask: 0xf,
                format: i32::from(*right),
                width: *width,
                text: name.as_mut_ptr(),
                capacity: 0,
                sub_item: at as i32,
                image: 0,
                order: 0,
                min_width: 0,
                default_width: 0,
                ideal_width: 0,
            };
            send(list, BASE + 97, at, &raw const column as isize);
        }
    }

    pub fn set_width(list: Window, column: usize, width: i32) {
        if send(list, BASE + 29, column, 0) == width as isize {
            return;
        }
        send(list, BASE + 30, column, width as isize);
        // The list moves the old pixels. That breaks rows drawn across columns.
        super::redraw(list);
    }

    /// The sort arrow. `Some(true)` points down.
    pub fn arrow(list: Window, column: usize, sorted: Option<bool>) {
        let mut item = HeaderItem {
            mask: 4,
            width: 0,
            text: null_mut(),
            bitmap: null_mut(),
            capacity: 0,
            format: 0,
            param: 0,
            image: 0,
            order: 0,
            kind: 0,
            filter: null_mut(),
            state: 0,
        };
        let header = header(list);
        send(header, 0x1200 + 11, column, &raw mut item as isize);
        item.format = item.format & !0x600
            | match sorted {
                Some(true) => 0x200,
                Some(false) => 0x400,
                None => 0,
            };
        send(header, 0x1200 + 12, column, &raw const item as isize);
    }

    /// Changes the number of rows without scrolling.
    pub fn count(list: Window, rows: usize) {
        send(list, BASE + 47, rows, 3);
        redraw(list);
    }

    pub fn selected(list: Window) -> Option<usize> {
        usize::try_from(send(list, BASE + 12, usize::MAX, 2)).ok()
    }

    pub fn select(list: Window, row: Option<usize>) {
        let mut item = Item {
            mask: 8,
            item: 0,
            sub_item: 0,
            state: 0,
            state_mask: 3,
            text: null_mut(),
            capacity: 0,
            image: 0,
            param: 0,
            indent: 0,
            group_id: 0,
            columns: 0,
            column_list: null_mut(),
            column_formats: null_mut(),
            group: 0,
        };
        if selected(list) != row {
            send(list, BASE + 43, usize::MAX, &raw const item as isize);
        }
        if let Some(row) = row {
            item.state = 3;
            send(list, BASE + 43, row, &raw const item as isize);
        }
    }

    pub fn see(list: Window, row: usize) {
        send(list, BASE + 19, row, 0);
    }

    pub fn top(list: Window) -> usize {
        send(list, BASE + 39, 0, 0).max(0) as usize
    }

    pub fn scroll_to(list: Window, row: usize, height: i32) {
        let by = row as i32 - top(list) as i32;
        if by != 0 {
            send(list, BASE + 20, 0, (by * height) as isize);
        }
    }

    /// # Safety
    /// `lparam` comes from a GET_TEXT notification.
    pub unsafe fn answer(lparam: isize, text: impl FnOnce(usize, usize) -> String) {
        // SAFETY: Windows passes one NMLVDISPINFOW with a buffer of the given
        // capacity.
        unsafe {
            let item = &mut (*(lparam as *mut Wanted)).item;
            if item.mask & 1 == 0 || item.text.is_null() || item.capacity < 1 {
                return;
            }
            let text = text(item.item.max(0) as usize, item.sub_item.max(0) as usize);
            let to = std::slice::from_raw_parts_mut(item.text, item.capacity as usize);
            let mut length = 0;
            for (place, unit) in to.iter_mut().zip(text.encode_utf16()) {
                *place = unit;
                length += 1;
            }
            if length == to.len() {
                length -= 1;
                // Never half of a pair.
                if length > 0 && (0xd800..0xdc00).contains(&to[length - 1]) {
                    length -= 1;
                }
            }
            to[length] = 0;
        }
    }
}

/// Tabs.
pub mod tabs {
    use super::*;

    pub const CHANGED: u32 = -551i32 as u32;

    pub fn set(tabs: Window, titles: &[String]) {
        let now = send(tabs, 0x1304, 0, 0).max(0) as usize;
        for _ in titles.len()..now {
            send(tabs, 0x1308, titles.len(), 0);
        }
        for (at, title) in titles.iter().enumerate() {
            let mut title = wide(title);
            let mut item = TabItem {
                mask: 1,
                state: 0,
                state_mask: 0,
                text: title.as_mut_ptr(),
                capacity: 0,
                image: 0,
                param: 0,
            };
            if at >= now {
                send(tabs, 0x133e, at, &raw const item as isize);
                continue;
            }
            let mut old = [0u16; 200];
            item.text = old.as_mut_ptr();
            item.capacity = old.len() as i32;
            send(tabs, 0x133c, at, &raw mut item as isize);
            if !old.starts_with(&title) {
                item.text = title.as_mut_ptr();
                send(tabs, 0x133d, at, &raw const item as isize);
            }
        }
    }

    pub fn select(tabs: Window, at: usize) {
        if selected(tabs) != at {
            send(tabs, 0x130c, at, 0);
        }
    }

    pub fn selected(tabs: Window) -> usize {
        send(tabs, 0x130b, 0, 0).max(0) as usize
    }
}

/// Starts this program again in another mode.
pub fn start_again(arguments: &[&Path]) -> std::io::Result<()> {
    std::process::Command::new(std::env::current_exe()?)
        .args(arguments)
        .spawn()
        .map(drop)
}
unsafe extern "system" {
    fn ShellExecuteW(
        window: Window,
        verb: *const u16,
        file: *const u16,
        arguments: *const u16,
        directory: *const u16,
        show: i32,
    ) -> isize;
}

/// Starts this program again after the consent prompt of Windows.
/// Error 1223 means that the user refused.
pub fn run_as_administrator(arguments: &str) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let program: Vec<u16> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let (verb, arguments) = (wide("runas"), wide(arguments));
    // SAFETY: all strings end with a zero and outlive the call. The new
    // process may come to the front, its number is not known yet.
    let result = unsafe {
        AllowSetForegroundWindow(u32::MAX);
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            program.as_ptr(),
            arguments.as_ptr(),
            null(),
            1,
        )
    };
    if result > 32 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dpi_query_answers_on_this_release() {
        let queries = [dpi_query(), DpiQuery::Screen];
        for query in &queries {
            let found = dpi_from(query, null_mut());
            assert!((96..=960).contains(&found), "{found}");
        }
    }
}
