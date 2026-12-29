//! Controls of a form: panel, drop-down list, check list and folder picker.
use super::*;
use std::path::Path;

/// Creates a child window that holds controls. Tab moves through them.
pub fn panel(parent: Window, id: u16, name: &str, procedure: Procedure) -> Window {
    let (class, name) = (wide("DiFiro.Panel"), wide(name));
    let data = Class {
        size: size_of::<Class>() as u32,
        style: 0,
        procedure,
        class_extra: 0,
        window_extra: 0,
        instance: module(),
        icon: null_mut(),
        // SAFETY: 32512 is the system arrow.
        cursor: unsafe { LoadCursorW(null_mut(), 32512 as *const u16) },
        background: 0,
        menu: null(),
        name: class.as_ptr(),
        small_icon: null_mut(),
    };
    let classes = [8u32, 0x20];
    // SAFETY: the class data and the names outlive the calls. 0x20 loads the
    // progress bar, 0x10000 marks a parent of controls.
    unsafe {
        InitCommonControlsEx((&raw const classes).cast());
        RegisterClassExW(&data);
        CreateWindowExW(
            0x1_0000,
            class.as_ptr(),
            name.as_ptr(),
            WS_CHILD | CLIP_CHILDREN,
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

/// A drop-down list without a text field.
pub mod choice {
    use super::*;

    pub const CHANGED: usize = 1;
    pub const STYLE: u32 = 0x20_0003 | WS_TABSTOP;

    pub fn set(choice: Window, texts: &[String], at: Option<usize>) {
        send(choice, 0x14b, 0, 0);
        for (index, text) in texts.iter().enumerate() {
            if send(choice, 0x143, 0, wide(text).as_ptr() as isize) != index as isize {
                send(choice, 0x14b, 0, 0);
                return;
            }
        }
        if let Some(at) = at {
            send(choice, 0x14e, at, 0);
        }
    }

    pub fn toggle(choice: Window) {
        let open = send(choice, 0x157, 0, 0) != 0;
        send(choice, 0x14f, usize::from(!open), 0);
    }

    pub fn selected(choice: Window) -> Option<usize> {
        usize::try_from(send(choice, 0x147, 0, 0)).ok()
    }
}

/// A list that holds its own texts, with optional check boxes.
pub mod checks {
    use super::*;

    const BASE: u32 = 0x1000;
    const BOX: u32 = 0xf000;

    pub fn new(parent: Window, id: u16, name: &str, boxes: bool) -> Window {
        // Report, single selection, always shown, columns are not sortable.
        let list = child(parent, "SysListView32", id, 0x800d | WS_TABSTOP, name);
        send(list, BASE + 54, 0, 0x1_4020 | if boxes { 4 } else { 0 });
        // SAFETY: the name outlives the call.
        unsafe { SetWindowTheme(list, wide("Explorer").as_ptr(), null()) };
        list
    }

    fn item(row: usize, column: usize) -> Item {
        Item {
            mask: 0,
            item: row as i32,
            sub_item: column as i32,
            state: 0,
            state_mask: 0,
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
        }
    }

    pub fn clear(list: Window) {
        send(list, BASE + 9, 0, 0);
    }

    pub fn add(list: Window, row: usize, texts: &[&str]) {
        let mut name = wide(texts.first().copied().unwrap_or_default());
        let mut new = item(row, 0);
        new.mask = 1;
        new.text = name.as_mut_ptr();
        send(list, BASE + 77, 0, &raw const new as isize);
        for (column, text) in texts.iter().enumerate().skip(1) {
            write(list, row, column, text);
        }
    }

    pub fn write(list: Window, row: usize, column: usize, text: &str) {
        let mut text = wide(text);
        let mut cell = item(row, column);
        cell.text = text.as_mut_ptr();
        send(list, BASE + 116, row, &raw const cell as isize);
    }

    /// `None` takes the check box away.
    pub fn check(list: Window, row: usize, on: Option<bool>) {
        let mut state = item(row, 0);
        state.state_mask = BOX;
        state.state = on.map_or(0, |on| if on { 0x2000 } else { 0x1000 });
        send(list, BASE + 43, row, &raw const state as isize);
    }

    pub fn checked(list: Window, row: usize) -> bool {
        send(list, BASE + 44, row, BOX as isize) as u32 & BOX == 0x2000
    }

    /// Whether a notification reports a changed check box.
    pub fn toggled(change: &Listed) -> bool {
        change.changed & 8 != 0 && (change.new_state ^ change.old_state) & BOX != 0
    }
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ole32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ole32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *const c_void, model: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        class: *const Guid,
        outer: *const c_void,
        context: u32,
        interface: *const Guid,
        object: *mut *mut c_void,
    ) -> i32;
    fn CoTaskMemFree(memory: *mut c_void);
}

unsafe extern "system" {
    fn SHCreateItemFromParsingName(
        name: *const u16,
        context: *const c_void,
        interface: *const Guid,
        object: *mut *mut c_void,
    ) -> i32;
}

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

const FILE_OPEN_DIALOG: Guid = Guid(
    0xdc1c_5a9c,
    0xe88a,
    0x4dde,
    [0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7],
);
const IFILE_OPEN_DIALOG: Guid = Guid(
    0xd57c_7288,
    0xd4ad,
    0x4768,
    [0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60],
);
const ISHELL_ITEM: Guid = Guid(
    0x4382_6d1e,
    0xe718,
    0x42ee,
    [0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe],
);

/// A COM object that is released when it goes out of use.
struct Com(*mut c_void);

impl Com {
    /// # Safety
    /// `F` is the type of the method at this place of the interface.
    unsafe fn method<F: Copy>(&self, at: usize) -> F {
        // SAFETY: a COM object starts with a pointer to its method table.
        unsafe {
            let table = *self.0.cast::<*const *const c_void>();
            std::mem::transmute_copy(&*table.add(at))
        }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: Release is the third method of every interface.
        unsafe { self.method::<unsafe extern "system" fn(*mut c_void) -> u32>(2)(self.0) };
    }
}

type Pointer = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
type Number = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type Object = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
type Name = unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32;

/// The folder picker of Windows, opened at `start` when that folder exists.
pub fn pick_folder(window: Window, title: &str, start: &Path) -> Option<PathBuf> {
    let start = start.ancestors().find(|p| p.is_dir());
    // SAFETY: one apartment for this thread, left after the last object.
    let entered = unsafe { CoInitializeEx(null(), 2) } >= 0;
    // SAFETY: the picker runs on the thread that owns the window.
    let picked = unsafe { pick(window, title, start) };
    if entered {
        // SAFETY: pairs with the successful call above.
        unsafe { CoUninitialize() };
    }
    picked
}

unsafe fn pick(window: Window, title: &str, start: Option<&Path>) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    // SAFETY: method numbers follow IFileDialog and IShellItem of the SDK.
    // Every pointer outlives the call that gets it.
    unsafe {
        let mut object = null_mut();
        if CoCreateInstance(
            &FILE_OPEN_DIALOG,
            null(),
            1,
            &IFILE_OPEN_DIALOG,
            &mut object,
        ) < 0
        {
            return browse(window, title, start);
        }
        let dialog = Com(object);
        // Folders of the file system only, no recent list, keep the current folder.
        dialog.method::<Number>(9)(dialog.0, 0x0200_0868);
        let title = wide(title);
        dialog.method::<Pointer>(17)(dialog.0, title.as_ptr() as *mut c_void);
        if let Some(start) = start {
            let start: Vec<u16> = start.as_os_str().encode_wide().chain([0]).collect();
            let mut object = null_mut();
            if SHCreateItemFromParsingName(start.as_ptr(), null(), &ISHELL_ITEM, &mut object) >= 0 {
                let folder = Com(object);
                dialog.method::<Pointer>(12)(dialog.0, folder.0);
            }
        }
        if dialog.method::<Pointer>(3)(dialog.0, window) < 0 {
            return None;
        }
        let mut object = null_mut();
        if dialog.method::<Object>(20)(dialog.0, &mut object) < 0 {
            return None;
        }
        let folder = Com(object);
        let mut name: *mut u16 = null_mut();
        if folder.method::<Name>(5)(folder.0, 0x8005_8000, &mut name) < 0 {
            return None;
        }
        let length = (0..).take_while(|at| *name.add(*at) != 0).count();
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(name, length));
        CoTaskMemFree(name.cast());
        Some(path.into())
    }
}

unsafe extern "system" {
    fn SHBrowseForFolderW(data: *const Browse) -> *mut c_void;
    fn SHGetPathFromIDListW(list: *const c_void, path: *mut u16) -> i32;
}

#[repr(C)]
struct Browse {
    owner: Window,
    root: *const c_void,
    name: *mut u16,
    title: *const u16,
    flags: u32,
    called: unsafe extern "system" fn(Window, u32, isize, isize) -> i32,
    value: isize,
    image: i32,
}

/// Selects the start folder when the older picker opens.
unsafe extern "system" fn browsing(window: Window, message: u32, _: isize, start: isize) -> i32 {
    const INITIALIZED: u32 = 1;
    const SET_SELECTION: u32 = 0x467;
    if message == INITIALIZED && start != 0 {
        // SAFETY: the null-terminated start folder outlives the picker.
        unsafe { SendMessageW(window, SET_SELECTION, 1, start) };
    }
    0
}

/// The folder picker of Windows before Vista.
unsafe fn browse(window: Window, title: &str, start: Option<&Path>) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    const FILE_SYSTEM: u32 = 0x1;
    const RESIZABLE: u32 = 0x40;
    let title = wide(title);
    let start: Option<Vec<u16>> =
        start.map(|start| start.as_os_str().encode_wide().chain([0]).collect());
    let mut name = [0u16; 260];
    let data = Browse {
        owner: window,
        root: null(),
        name: name.as_mut_ptr(),
        title: title.as_ptr(),
        flags: FILE_SYSTEM | RESIZABLE,
        called: browsing,
        value: start.as_ref().map_or(0, |start| start.as_ptr() as isize),
        image: 0,
    };
    // SAFETY: every pointer in the record outlives the call; the item list is
    // released once.
    unsafe {
        let list = SHBrowseForFolderW(&data);
        if list.is_null() {
            return None;
        }
        let mut path = [0u16; 260];
        let found = SHGetPathFromIDListW(list, path.as_mut_ptr()) != 0;
        CoTaskMemFree(list);
        let length = path.iter().position(|unit| *unit == 0)?;
        (found && length != 0).then(|| std::ffi::OsString::from_wide(&path[..length]).into())
    }
}

/// Opens a folder or a report with the program that Windows chose for it.
pub fn open_path(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the strings end with a zero and outlive the call.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            path.as_ptr(),
            null(),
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
