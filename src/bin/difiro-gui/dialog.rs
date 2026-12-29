//! The only Win32 boundary in this binary. No external resources or DLL bundles.
use std::{
    cell::{Cell, RefCell},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{Builder, JoinHandle},
};
use std::{ffi::c_void, process::ExitCode, ptr::null_mut};
type Window = *mut c_void;
type Handler = unsafe extern "system" fn(Window, u32, usize, isize) -> isize;
unsafe extern "system" {
    fn DialogBoxIndirectParamW(
        module: Window,
        template: *const u32,
        parent: Window,
        callback: Handler,
        data: isize,
    ) -> isize;
    fn SendMessageW(window: Window, msg: u32, w: usize, l: isize) -> isize;
    fn EnableWindow(control: Window, enabled: i32) -> i32;
    fn SetTimer(window: Window, id: usize, ms: u32, callback: *const c_void) -> usize;
    fn KillTimer(window: Window, id: usize) -> i32;
    fn EndDialog(window: Window, result: isize) -> i32;
    fn GetDlgItem(window: Window, id: i32) -> Window;
    fn GetWindowTextLengthW(control: Window) -> i32;
    fn GetDlgItemTextW(window: Window, id: i32, buf: *mut u16, len: i32) -> u32;
    fn SetDlgItemTextW(window: Window, id: i32, text: *const u16) -> i32;
    fn MessageBoxW(window: Window, text: *const u16, title: *const u16, flags: u32) -> i32;
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Rect {
    fn contains(self, r: Self) -> bool {
        self.left <= r.left
            && r.left < r.right
            && r.right <= self.right
            && self.top <= r.top
            && r.top < r.bottom
            && r.bottom <= self.bottom
    }
}

#[repr(C)]
#[derive(Default)]
struct MonitorInfo {
    size: u32,
    monitor: Rect,
    work: Rect,
    flags: u32,
}
unsafe extern "system" {
    fn SystemParametersInfoW(action: u32, param: u32, data: *mut c_void, flags: u32) -> i32;
    fn MapDialogRect(window: Window, rect: *mut Rect) -> i32;
    fn SetWindowPos(
        window: Window,
        after: Window,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    fn GetWindowRect(window: Window, rect: *mut Rect) -> i32;
    fn ClientToScreen(window: Window, point: *mut [i32; 2]) -> i32;
    fn GetClientRect(window: Window, rect: *mut Rect) -> i32;
    fn MonitorFromWindow(window: Window, flags: u32) -> Window;
    fn GetMonitorInfoW(monitor: Window, info: *mut MonitorInfo) -> i32;
    fn SetForegroundWindow(window: Window) -> i32;
}

fn bounds(window: Window) -> Option<Rect> {
    let mut rect = Rect::default();
    // SAFETY: live window and writable Win32 RECT.
    (unsafe { GetWindowRect(window, &mut rect) } != 0).then_some(rect)
}

fn work_area(window: Window) -> Option<Rect> {
    #[cfg(test)]
    if startup::TINY.get() {
        return Some(Rect {
            right: 100,
            bottom: 100,
            ..Default::default()
        });
    }
    let mut info = MonitorInfo {
        size: size_of::<MonitorInfo>() as u32,
        ..Default::default()
    };
    // SAFETY: MONITOR_DEFAULTTONEAREST, no retained pointers. cbSize
    // describes the base MONITORINFO, without a device name.
    unsafe {
        let monitor = MonitorFromWindow(window, 2);
        (!monitor.is_null() && GetMonitorInfoW(monitor, &mut info) != 0).then_some(info.work)
    }
}

type Subclass = unsafe extern "system" fn(Window, u32, usize, isize, usize, usize) -> isize;
#[link(name = "comctl32")]
unsafe extern "system" {
    fn SetWindowSubclass(window: Window, proc: Subclass, id: usize, data: usize) -> i32;
    fn RemoveWindowSubclass(window: Window, proc: Subclass, id: usize) -> i32;
    fn DefSubclassProc(window: Window, msg: u32, w: usize, l: isize) -> isize;
}

const WM_CHAR: u32 = 0x102;
const EM_SETSEL: u32 = 0xb1;

unsafe extern "system" fn edit_proc(
    window: Window,
    msg: u32,
    w: usize,
    l: isize,
    id: usize,
    _data: usize,
) -> isize {
    const WM_NCDESTROY: u32 = 0x82;
    // Use the translated control character, not the physical A key (AltGr+A).
    // SAFETY: this callback only runs on our EDIT controls on the dialog thread.
    // EM_SETSEL takes integer offsets. No state is borrowed across reentry.
    unsafe {
        #[cfg(test)]
        if msg == startup::PROBE {
            return 1;
        }
        if msg == WM_CHAR && w == 1 {
            SendMessageW(window, EM_SETSEL, 0, -1);
            return 0;
        }
        if msg == WM_NCDESTROY {
            let _removed = RemoveWindowSubclass(window, edit_proc, id);
            #[cfg(test)]
            startup::record_removal(window, _removed);
        }
        DefSubclassProc(window, msg, w, l)
    }
}
unsafe extern "system" {
    fn SetLastError(code: u32);
    fn GetLastError() -> u32;
}

const CHECK: u16 = 1;
const CLOSE: u16 = 2;
const NOTICES: u16 = 3;
const COLLECT: u16 = 4;
const STOP: u16 = 5;
const REVIEW: u16 = 6;
const REPORT: u16 = 7;
const FILTER: u16 = 108;
const OUTPUT_PATH: u16 = 107;
const OFFLINE: [u16; 2] = [105, 106];
const REVIEW_PENDING: &str =
    "Enter the index SHA, entry@file, or start with plan:, chain:, html: or case:.";
const CHAIN_HELP: &str = "Handover · chain:SHA_INDEX\r\nIn the filter field, give the path of the JSON declaration. In the save field, give a new .chain.json file outside the session. Select Save file.\r\nCheck · chain:SHA_INDEX:SHA_ENTRY\r\nIn the filter field, give the path of the .chain.json entry. Select Check offline, or save an .html report next to the session. After a response, append :SHA_RESPONSE to the checksums.\r\nResponse · chain:SHA_INDEX:SHA_ENTRY:reply\r\nIn the filter, give the JSON decision file; in the save field, the existing handover entry. Save file adds a separate response. To repeat a handover before a response, use :retry and the original declaration.\r\nRole check · append :roles:SHA_ROLES after the check checksums. In the filter, give the paths ENTRY.chain.json|ROLES.json.\r\nTime · append :time:SHA_TIME at the end of the check checksums and |TIME.json at the end of the filter.\r\nExisting report · append :check:SHA_RECORD and |REPORT.html at the end of the respective fields. Select Check offline.";
const WM_TIMER: u32 = 0x113;
const POLL: usize = 0xD1F0;

enum Operation {
    Collection(Arc<AtomicBool>),
    Review([String; 2], Option<String>, String),
}

struct Job {
    operation: Operation,
    worker: JoinHandle<(u8, String, String)>,
}
fn busy() -> bool {
    JOB.with_borrow(Option::is_some)
}
fn request_stop() -> bool {
    JOB.with_borrow(|job| match job.as_ref().map(|j| &j.operation) {
        Some(Operation::Collection(stop)) => !stop.swap(true, Ordering::Relaxed),
        _ => false,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Pending,
    Initializing,
    Active,
    Closed,
    Failed(&'static str),
}

const SHORTCUT_ERROR: &str = "Keyboard handling cannot be enabled in all fields. The form was closed without running the operation. You can use difiro.exe.";
const LAYOUT_ERROR: &str = "The window does not fit on the screen. Collection was not started.\r\nOpen a command prompt in the program folder.\r\nModule list: difiro.exe modules\r\nPlan check: difiro.exe preflight SOURCES PLAN.json TARGET";

struct Preview {
    module: Option<&'static str>,
    fields: [String; 4],
    reference: String,
}
thread_local! {
    // One modal form per UI thread. No borrow across synchronous Win32 calls.
    static PHASE: Cell<Phase> = const { Cell::new(Phase::Closed) };
    static JOB: RefCell<Option<Job>> = const { RefCell::new(None) };
    static READY: Cell<Option<Preview>> = const { Cell::new(None) };
}
const INPUTS: [u16; 4] = [101, 102, 103, 104];
const STATUS: u16 = 201;
const DETAIL: u16 = 202;
const PENDING: &str = "Enter the data and check the plan.";
const WM_INITDIALOG: u32 = 0x110;
const WM_COMMAND: u32 = 0x111;
const WM_CLOSE: u32 = 0x10;
const EN_CHANGE: u16 = 0x300;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

// Standard DLGTEMPLATE, followed by DWORD-aligned DLGITEMTEMPLATE records.
// All coordinates are dialog units scaled by the system dialog font.
fn template() -> Vec<u32> {
    // popup, caption, system menu, DS_CENTER, DS_SETFONT, modal frame
    let mut words = vec![0x08c0, 0x80c8, 0, 0, 0, 0, 0, 372, FULL, 0, 0];
    words.extend(wide(&format!(
        "DiFiro   |   Session collection and checking   ·   {}",
        difiro::VERSION
    )));
    words.push(9);
    words.extend(wide("Segoe UI"));
    let mut count = 0;
    controls(FULL, |class, id, style, rect, text| {
        if !words.len().is_multiple_of(2) {
            words.push(0)
        }
        let style = style | 0x50000000; // WS_VISIBLE | WS_CHILD
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        let [x, y, w, h] = rect;
        words.extend([x, y, w, modules::height(id, h)]);
        words.extend([id, 0xffff, class]);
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

const FULL: u16 = 381;
const MIN_HEIGHT: u16 = 246;

// Same control IDs, tab order and horizontal coordinates in both layouts.
// The result keeps at least 26 dialog units and its own scrollbar.
fn controls(height: u16, mut add: impl FnMut(u16, u16, u32, [u16; 4], &str)) {
    const BUTTON: u16 = 0x80;
    const EDIT: u16 = 0x81;
    const LABEL: u16 = 0x82;
    const TAB: u32 = 0x10000;
    const BORDER: u32 = 0x800000;
    const FIELD: u32 = BORDER | TAB | 0x80; // ES_AUTOHSCROLL
    const OUTPUT: u32 = BORDER | TAB | 0x200000 | 0x804 | 0x40; // vertical scroll, multiline, read-only
    // Interpolate between two measured layouts. Give the detail area
    // progressively more room, without a sudden jump at a breakpoint.
    let at = |small: u16, large: u16| {
        small + (large - small) * (height - MIN_HEIGHT) / (FULL - MIN_HEIGHT)
    };
    let top = at(2, 10);
    let first = at(15, 28);
    let buttons = 21 + at(83, 119);
    let heading = 21 + at(102, 148);
    let dir = 21 + at(115, 164);
    let index = 21 + at(132, 184);
    let html = 21 + at(151, 206);
    let status = 21 + at(170, 233);
    let detail = 21 + at(183, 250);
    let footer = 21 + at(211, 339);
    let label = at(12, 13);
    let field = at(15, 16);
    let button = at(17, 19);
    add(
        LABEL,
        10,
        0,
        [12, top, 348, label],
        elevation::headline(difiro::rights::Rights::current()),
    );
    for (i, label) in [
        "So&urce folder",
        "&Plan JSON",
        "New &target folder",
        "&Limit in B (optional)",
    ]
    .into_iter()
    .enumerate()
    {
        let y = first + at(17 * i as u16, 22 * i as u16);
        add(LABEL, 20 + i as u16, 0, [12, y + 2, 100, at(12, 14)], label);
        add(EDIT, INPUTS[i], FIELD, [114, y, 246, field], "");
    }
    let module_y = buttons - 21;
    add(
        LABEL,
        modules::LABEL,
        0,
        [12, module_y + 2, 100, label],
        "&Module in the plan",
    );
    // COMBOBOX, CBS_DROPDOWNLIST | WS_VSCROLL. No free text or sorting.
    add(
        0x85,
        MODULE,
        TAB | 0x200000 | 3,
        [114, module_y, 246, 16],
        "",
    );
    add(
        BUTTON,
        CHECK,
        TAB | 1,
        [12, buttons, 102, button],
        "&Check plan and space",
    );
    add(
        BUTTON,
        COLLECT,
        TAB | 0x08000000,
        [118, buttons, 64, button],
        "Collec&t session",
    );
    add(
        BUTTON,
        STOP,
        TAB | 0x08000000,
        [186, buttons, 56, button],
        "&Stop",
    );
    add(
        BUTTON,
        NOTICES,
        TAB,
        [246, buttons, 55, button],
        "&Libraries",
    );
    add(BUTTON, CLOSE, TAB, [305, buttons, 55, button], "&Close");
    add(
        LABEL,
        12,
        0,
        [12, heading, 206, label],
        "&Filter or path of the report to check",
    );
    add(EDIT, FILTER, FIELD, [222, heading, 138, at(12, 15)], "");
    add(
        LABEL,
        24,
        0,
        [12, dir + 2, 100, at(12, 14)],
        "&Session folder",
    );
    add(EDIT, OFFLINE[0], FIELD, [114, dir, 246, field], "");
    add(
        LABEL,
        25,
        0,
        [12, index + 4, 100, at(12, 14)],
        "&Index SHA / entry@file",
    );
    add(EDIT, OFFLINE[1], FIELD, [114, index + 2, 152, field], "");
    add(
        BUTTON,
        REVIEW,
        TAB,
        [270, index, 90, button],
        "Check &offline",
    );
    add(
        LABEL,
        26,
        0,
        [12, html + 4, 100, at(12, 14)],
        "New file (e.g. .&html)",
    );
    add(EDIT, OUTPUT_PATH, FIELD, [114, html + 2, 152, field], "");
    add(BUTTON, REPORT, TAB, [270, html, 90, button], "Sa&ve file");
    add(LABEL, STATUS, 0, [12, status, 348, at(12, 16)], PENDING);
    add(EDIT, DETAIL, OUTPUT, [12, detail, 348, at(26, 81)], "");
    add(
        LABEL,
        11,
        0,
        [12, footer, 348, at(12, 14)],
        "IP filter · family,protocol,port,PID · * any value. compare=BEFORE,AFTER compares autostart.",
    );
}

// Only constructed for the duration of a Windows callback.
#[derive(Clone, Copy)]
struct Form(Window);
impl Form {
    fn fit(self, work: Rect) -> Option<()> {
        let outer = bounds(self.0)?;
        if work.contains(outer) {
            return Some(());
        }
        let mut client = Rect::default();
        let mut units = Rect {
            bottom: 8,
            ..Default::default()
        };
        // SAFETY: WM_INITDIALOG, before user input. All child handles are
        // local, RECTs live through synchronous calls. Never reorder or focus.
        unsafe {
            if GetClientRect(self.0, &mut client) == 0 || MapDialogRect(self.0, &mut units) == 0 {
                return None;
            }
            let width = outer.right - outer.left;
            let frame = outer.bottom - outer.top - client.bottom;
            let horizontal = work.right - work.left - width;
            let available = work.bottom - work.top - frame;
            if horizontal < 0 || frame < 0 || units.bottom <= 0 || available <= 0 {
                return None;
            }
            // Round down to whole dialog units. Do not shrink the font.
            let height = ((available * 8 / units.bottom).min(FULL.into())) as u16;
            if height < MIN_HEIGHT {
                return None;
            }
            let pixels = (i32::from(height) * units.bottom + 4) / 8;
            let flags = 0x04 | 0x10; // SWP_NOZORDER | SWP_NOACTIVATE
            if SetWindowPos(
                self.0,
                null_mut(),
                work.left + horizontal / 2,
                work.top + (available - pixels) / 2,
                width,
                pixels + frame,
                flags,
            ) == 0
                || !work.contains(bounds(self.0)?)
            {
                return None;
            }
            let mut ok = true;
            controls(height, |_, id, _, rect, _| {
                let [x, y, w, h] = rect;
                let [x, y, w, h] = [x, y, w, modules::height(id, h)].map(i32::from);
                let mut pos = Rect {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                };
                let child = GetDlgItem(self.0, id.into());
                ok &= !child.is_null()
                    && MapDialogRect(self.0, &mut pos) != 0
                    && SetWindowPos(
                        child,
                        null_mut(),
                        pos.left,
                        pos.top,
                        pos.right - pos.left,
                        pos.bottom - pos.top,
                        flags,
                    ) != 0;
            });
            ok.then_some(())
        }
    }

    /// Show the form above other windows. After consent in UAC Windows puts it
    /// behind the console. Best effort: a refused focus does not block work.
    fn raise(self) {
        // SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_SHOWWINDOW
        const FLAGS: u32 = 0x01 | 0x02 | 0x10 | 0x40;
        // SAFETY: own live dialog on its thread. HWND_TOPMOST (-1), then
        // HWND_NOTOPMOST (-2), so the form does not stay above others.
        unsafe {
            for after in [-1_isize, -2] {
                SetWindowPos(self.0, after as Window, 0, 0, 0, 0, FLAGS);
            }
            SetForegroundWindow(self.0);
        }
    }

    fn install_shortcuts(self) -> bool {
        INPUTS
            .into_iter()
            .chain(OFFLINE)
            .chain([OUTPUT_PATH, FILTER, DETAIL])
            .all(|id| {
                // SAFETY: WM_INITDIALOG runs after creation of the child controls.
                // Static callback, no pointer to Rust data or external hook.
                unsafe {
                    let edit = GetDlgItem(self.0, id.into());
                    #[cfg(test)]
                    if startup::refuse(self, id) {
                        return false;
                    }
                    !edit.is_null() && SetWindowSubclass(edit, edit_proc, 1, 0) != 0
                }
            })
    }

    fn get(self, id: u16) -> Option<String> {
        // SAFETY: child belongs to this dialog on the same thread. Reserve a
        // sentinel beyond the terminator so truncation never yields a path.
        unsafe {
            let child = GetDlgItem(self.0, id.into());
            if child.is_null() {
                return None;
            }
            SetLastError(0);
            let len = GetWindowTextLengthW(child);
            if len == 0 && GetLastError() != 0 {
                return None;
            }
            // Only the read-only details hold long texts, such as the notices.
            let most = if id == DETAIL { 1 << 20 } else { 65535 };
            if !(0..=most).contains(&len) {
                return None;
            }
            let mut buf = vec![0; len as usize + 2];
            SetLastError(0);
            let got = GetDlgItemTextW(self.0, id.into(), buf.as_mut_ptr(), len + 2) as usize;
            if got != len as usize || (got == 0 && GetLastError() != 0) {
                return None;
            }
            String::from_utf16(&buf[..got]).ok()
        }
    }
    fn put(self, id: u16, text: &str) -> bool {
        // SAFETY: synchronous copy from a live, nul-terminated UTF-16 buffer.
        unsafe { SetDlgItemTextW(self.0, id.into(), wide(text).as_ptr()) != 0 }
    }
    fn show(self, title: &str, body: &str) -> bool {
        if !self.put(DETAIL, body) || !self.put(STATUS, title) {
            self.close(3);
            return false;
        }
        true
    }
    fn close(self, code: isize) {
        self.end(code, Phase::Closed);
    }
    fn end(self, code: isize, phase: Phase) {
        // EndDialog is deferred. Disarm before any synchronous reentry.
        PHASE.set(phase);
        READY.take();
        // SAFETY: only called from the modal dialog procedure.
        unsafe {
            EndDialog(self.0, code);
        }
    }
    fn fields(self) -> Option<[String; 4]> {
        let [base, plan, target, limit] = INPUTS.map(|id| self.get(id));
        Some([base?, plan?, target?, limit?])
    }
    fn offline(self) -> Option<[String; 2]> {
        Some([self.get(OFFLINE[0])?, self.get(OFFLINE[1])?])
    }
    fn replace(self, preview: Option<Preview>) -> Option<Preview> {
        let enabled = preview.is_some();
        let old = READY.replace(preview);
        self.enable(COLLECT, enabled);
        old
    }
    fn enable(self, id: u16, enabled: bool) {
        // SAFETY: control belongs to the dialog on this thread.
        unsafe {
            EnableWindow(GetDlgItem(self.0, id.into()), enabled.into());
        }
    }
    fn running(self, active: bool, collecting: bool) {
        self.enable(STOP, collecting);
        self.enable(CLOSE, !active || collecting);
        for id in INPUTS
            .into_iter()
            .chain(OFFLINE)
            .chain([OUTPUT_PATH, FILTER, REPORT])
            .chain([REVIEW, CHECK, NOTICES, MODULE])
        {
            self.enable(id, !active);
        }
    }
    fn stop(self) {
        if request_stop() {
            self.enable(STOP, false);
            self.show(
                "Stop requested. Wait for the result…",
                "The program is finishing the current operation and accounting for the plan.",
            );
        }
    }
    fn cancel_timer(self) {
        // SAFETY: this dialog owns POLL. Already queued ticks are harmless.
        unsafe {
            KillTimer(self.0, POLL);
        }
    }
    fn poll(self) {
        if !JOB.with_borrow(|job| job.as_ref().is_some_and(|j| j.worker.is_finished())) {
            return;
        }
        self.cancel_timer();
        let Some(job) = JOB.take() else { return };
        let outcome = job.worker.join();
        self.running(false, false);
        let requested = match &job.operation {
            Operation::Collection(stop) => stop.load(Ordering::Relaxed),
            Operation::Review(fields, output, filter) => {
                let changed = self.offline().as_ref() != Some(fields)
                    || self.get(FILTER).as_ref() != Some(filter);
                if let Some(path) = output
                    && (changed || self.get(OUTPUT_PATH).as_ref() != Some(path))
                {
                    self.show("Fields changed during writing",
                        &format!("The result does not refer to the current fields. Check the original target offline.\r\n{path:?}"));
                    return;
                }
                if changed {
                    self.show(
                        REVIEW_PENDING,
                        "Data changed during the read. Repeat the check.",
                    );
                    return;
                }
                false
            }
        };
        match outcome {
            Ok((code, title, mut body)) => {
                if requested && code != 7 {
                    body.insert_str(0, "Stop not confirmed. Check the session result.\r\n");
                }
                self.show(&title, &body);
            }
            Err(_) if matches!(job.operation, Operation::Review(_, Some(_), _)) => {
                self.show(
                    "File write failed",
                    "Write not confirmed. Check the target offline.",
                );
            }
            Err(_) if matches!(job.operation, Operation::Review(_, None, _)) => {
                self.show("Check thread failed", "Session consistency not confirmed.");
            }
            Err(_) => {
                self.show(
                    "Collection thread failed",
                    "Write not confirmed. Keep the folder for examination.",
                );
            }
        }
    }
    fn check(self) {
        self.replace(None);
        self.show("Checking the plan…", "");
        let Some(fields) = self.fields() else {
            self.show(
                "Cannot read the form fields.",
                "Check the data length and encoding.",
            );
            return;
        };
        let Some(module) = self.selection() else {
            self.show(modules::ERROR, "");
            return;
        };
        let (title, body, reference) = super::evaluate(fields.clone(), module);
        self.show(&title, &body);
        if let Some(reference) = reference
            && self.get(DETAIL).as_ref() == Some(&body)
            && self.fields().as_ref() == Some(&fields)
            && self.selection() == Some(module)
        {
            self.replace(Some(Preview {
                fields,
                reference,
                module,
            }));
        }
    }
    fn collect(self) {
        let Some(preview) = self.replace(None) else {
            return;
        };
        if self.fields().as_ref() != Some(&preview.fields)
            || self.selection() != Some(preview.module)
        {
            self.show(PENDING, "");
            return;
        }
        if !self.show(
            "Session collection in progress…",
            "Select “Stop” to finish early.",
        ) {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        self.start(Operation::Collection(stop), move || {
            #[cfg(test)]
            let mut checks = 0;
            super::collect(preview.fields, preview.reference, &mut || {
                #[cfg(test)]
                tests::checkpoint(&mut checks, &flag);
                flag.load(Ordering::Relaxed)
            })
        });
    }
    fn review(self, writing: bool) {
        self.replace(None);
        let Some(fields) = self.offline() else {
            self.show(
                "Cannot read the check fields.",
                "Check the data length and encoding.",
            );
            return;
        };
        let Some(filter) = self.get(FILTER) else {
            self.show(
                "Cannot read the filter.",
                "Check the data length and encoding.",
            );
            return;
        };
        let (output, title) = if writing {
            let Some(path) = self.get(OUTPUT_PATH) else {
                self.show(
                    "Cannot read the file path.",
                    "Check the data length and encoding.",
                );
                return;
            };
            (Some(path), "Check and file write in progress…")
        } else {
            (None, "Offline check in progress…")
        };
        if self.show(title, "Wait for the operation result.") {
            self.start(
                Operation::Review(fields.clone(), output.clone(), filter.clone()),
                move || super::review(fields, output, filter),
            );
        }
    }
    fn start(
        self,
        operation: Operation,
        run: impl FnOnce() -> (u8, String, String) + Send + 'static,
    ) {
        // SAFETY: no callback or shared pointer. The UI thread processes WM_TIMER.
        if unsafe { SetTimer(self.0, POLL, 50, std::ptr::null()) } == 0 {
            self.show("Task not started", "Cannot enable completion checking.");
            return;
        }
        match Builder::new().spawn(run) {
            Ok(worker) => {
                let collecting = matches!(operation, Operation::Collection(_));
                JOB.replace(Some(Job { operation, worker }));
                self.running(true, collecting);
            }
            Err(e) => {
                self.cancel_timer();
                self.show("Task not started", &e.to_string());
            }
        }
    }
    fn handle(self, message: u32, w: usize) -> isize {
        match message {
            WM_INITDIALOG if PHASE.get() == Phase::Pending => {
                PHASE.set(Phase::Initializing);
                if work_area(self.0).and_then(|work| self.fit(work)).is_none()
                    || !kit::controls_fit(self.0, |visit| {
                        controls(FULL, |_, id, _, _, _| visit(id))
                    })
                {
                    self.end(3, Phase::Failed(LAYOUT_ERROR));
                    return 0;
                }
                if !self.fill_modules() {
                    self.end(3, Phase::Failed(modules::ERROR));
                    return 0;
                }
                if !self.install_shortcuts() {
                    self.end(3, Phase::Failed(SHORTCUT_ERROR));
                    return 0;
                }
                self.replace(None);
                PHASE.set(Phase::Active);
                self.raise();
                return 1;
            }
            WM_INITDIALOG => return 0,
            WM_COMMAND | WM_CLOSE | WM_TIMER if PHASE.get() != Phase::Active => return 1,
            WM_TIMER if w == POLL => self.poll(),
            WM_CLOSE if busy() => self.stop(),
            WM_CLOSE => self.close(1),
            WM_COMMAND if busy() => {
                if w == usize::from(CLOSE) || w == usize::from(STOP) {
                    self.stop();
                }
            }
            WM_COMMAND => match (w as u16, (w >> 16) as u16) {
                (MODULE, modules::CHANGE) => self.module_changed(),
                (CHECK, 0) => self.check(),
                (COLLECT, 0) => self.collect(),
                (REVIEW, 0) => self.review(false),
                (REPORT, 0) => self.review(true),
                (CLOSE, 0) => self.close(1),
                (NOTICES, 0) => {
                    self.replace(None);
                    self.show(
                        "Libraries and licenses",
                        &include_str!("../../../docs/biblioteki.md").replace('\n', "\r\n"),
                    );
                }
                (id, EN_CHANGE) if OFFLINE.contains(&id) || id == OUTPUT_PATH || id == FILTER => {
                    self.replace(None);
                    let anchor = self.get(OFFLINE[1]).unwrap_or_default();
                    if anchor.starts_with("case:") || anchor.starts_with("html:") {
                        self.show("Report and origin record", crate::derivative::HELP);
                    } else if anchor.starts_with("chain:") {
                        self.show("Session handover · lab declaration", CHAIN_HELP);
                    } else {
                        self.show(REVIEW_PENDING, "");
                    }
                }
                (id, EN_CHANGE) if INPUTS.contains(&id) => {
                    self.replace(None);
                    self.show(PENDING, "");
                }
                _ => return 0,
            },
            _ => return 0,
        }
        1
    }
}

unsafe extern "system" fn procedure(window: Window, message: u32, w: usize, _l: isize) -> isize {
    let form = Form(window);
    std::panic::catch_unwind(|| form.handle(message, w)).unwrap_or_else(|_| {
        form.close(3);
        1
    })
}

fn modal(callback: Handler) -> isize {
    let data = template();
    PHASE.set(Phase::Pending);
    // SAFETY: the aligned template outlives the modal loop. No pointers to
    // user data pass through messages. Only standard system classes are used.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), data.as_ptr(), null_mut(), callback, 0) };
    READY.take();
    if !matches!(PHASE.get(), Phase::Failed(_)) {
        PHASE.set(Phase::Closed);
    }
    // Unexpected dialog destruction must not detach a writer at process exit.
    if let Some(job) = JOB.take() {
        if let Operation::Collection(stop) = job.operation {
            stop.store(true, Ordering::Relaxed);
        }
        let _ = job.worker.join();
        return 3;
    }
    result
}

pub(super) fn run() -> ExitCode {
    if elevation::handed_over() {
        return ExitCode::SUCCESS;
    }
    if modal(procedure) == 1 {
        return ExitCode::SUCCESS;
    }
    let reason = match PHASE.get() {
        Phase::Failed(reason) => reason,
        _ => "Form error. Check the session state before repeating the operation.",
    };
    fail(reason, 3)
}

/// First argument that opens the window on Collect evidence.
const COLLECT_MODE: &str = "collect";
/// First argument of the older form, which collects by a prepared plan file.
pub(super) const PLAN_MODE: &str = "collect-plan";
/// First argument of a read-only start: `view [FOLDER SHA256]`.
pub(super) const VIEW_MODE: &str = "view";
/// First argument of the tree plan screen: `tree-plan [KATALOG NOWY_PLAN.json]`.
pub(super) const TREE_MODE: &str = "tree-plan";

pub(super) const HH_MODE: &str = "hh";
/// First argument of the shortcut screen: `lnk [PLIK.lnk]`.
pub(super) const LNK_MODE: &str = "lnk";
/// First argument of the Jump List screen: `jl [PLIK_JUMP_LIST]`.
pub(super) const JL_MODE: &str = "jl";
const USAGE: &str = "The program accepts: difiro-gui.exe, difiro-gui.exe window [CATEGORY[:SCOPE]], difiro-gui.exe collect, difiro-gui.exe collect-plan, difiro-gui.exe view [FOLDER SHA256], difiro-gui.exe tree-plan [FOLDER NEW_PLAN.json], difiro-gui.exe hh [MODEL.json IMAGE_FOLDER], difiro-gui.exe lnk [FILE.lnk], difiro-gui.exe jl [JUMP_LIST_FILE], difiro-gui.exe raw [IMAGE.img START_B LENGTH_B [SECTOR_B CLUSTER_B [FOLDER/FILE [RECORD SEQUENCE]]]], difiro-gui.exe usb [SYSTEM_COPY [NTUSER_COPY [EVTX LNK [JL]]]], difiro-gui.exe copy-report, difiro-gui.exe indicators, difiro-gui.exe scope, difiro-gui.exe timeline, difiro-gui.exe virt, difiro-gui.exe cloud, difiro-gui.exe cred, difiro-gui.exe mem, difiro-gui.exe mail [COPY.{eml,pst,ost,msg,mbox}], difiro-gui.exe web [PROFILE_FOLDER ...] or difiro-gui.exe sb [PROFILE NTUSER_COPY USRCLASS_COPY].";
const TREE_FAILED: &str = "Tree plan window failed. difiro.exe tree-plan creates the same plan.";
const HH_FAILED: &str =
    "Image comparison window failed. difiro.exe hh-report and hh-eval give the same result.";
const LNK_FAILED: &str = "Shortcut window failed. difiro.exe lnk-info gives the same result.";
const RAW_FAILED: &str = "RAW window failed. Use difiro.exe raw-bounds.";
const USB_FAILED: &str = "USB window failed. Use difiro.exe usb-instances.";
const COPY_FAILED: &str = "Copy report window failed. Use difiro.exe copy-report.";
const INDICATORS_FAILED: &str = "Indicators window failed. Use difiro.exe indicator-check.";
const SCOPE_FAILED: &str = "Profiles window failed. Use difiro.exe scope.";
const TIME_FAILED: &str = "Timeline window failed. Use difiro.exe timeline.";
const CLOUD_FAILED: &str = "Sync window failed. Use difiro.exe cloud-state.";
const CRED_FAILED: &str = "Credentials window failed. Use difiro.exe cred-files.";
const MEM_FAILED: &str = "Memory image window failed. Use difiro.exe mem-map.";
const MAIL_FAILED: &str = "Mail window failed. Use difiro.exe mail-headers.";
const WEB_FAILED: &str = "Web profiles window failed. Use difiro.exe web-profile.";
const SB_FAILED: &str = "ShellBags window failed. Use difiro.exe sb-sources.";
const JL_FAILED: &str = "Jump List window failed. difiro.exe jl-kind, jl-streams, jl-destlist and jl-links give the same result.";

fn fail(reason: &str, code: u8) -> ExitCode {
    let message;
    let reason = if kit::take_clipped() {
        message = format!(
            "Cannot display all fields.\r\nEnlarge the work area or reduce scaling.\r\n{reason}"
        );
        &message
    } else {
        reason
    };
    // SAFETY: both UTF-16 strings outlive the synchronous message box.
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(reason).as_ptr(),
            wide("DiFiro").as_ptr(),
            0x10,
        );
    }
    ExitCode::from(code)
}

/// UI-16. The start screen. Zbieranie hands over to the collection form,
/// View to the opening screen, and Back there returns here.
pub(super) fn start() -> ExitCode {
    let mut last = None;
    loop {
        match start::ask() {
            start::Choice::Close => return ExitCode::SUCCESS,
            start::Choice::Collect => return crate::window::open(&[COLLECT_MODE.to_owned()]),
            start::Choice::View => {
                if let Some(code) = browse(&mut last) {
                    return code;
                }
            }
            start::Choice::TreePlan => {
                if tree::ask(None) == tree::Outcome::Failed {
                    return fail(TREE_FAILED, 3);
                }
            }
            start::Choice::Images => {
                if hh::ask(None) == hh::Outcome::Failed {
                    return fail(HH_FAILED, 3);
                }
            }
            start::Choice::Shortcut => {
                if lnk::ask(None) == lnk::Outcome::Failed {
                    return fail(LNK_FAILED, 3);
                }
            }
            start::Choice::JumpList => {
                if jl::ask(None) == jl::Outcome::Failed {
                    return fail(JL_FAILED, 3);
                }
            }
            start::Choice::Raw => {
                if raw::ask(None) == raw::Outcome::Failed {
                    return fail(RAW_FAILED, 3);
                }
            }
            start::Choice::Usb => {
                if usb::ask(None) == usb::Outcome::Failed {
                    return fail(USB_FAILED, 3);
                }
            }
            start::Choice::CopyReport => {
                if !single::ask() {
                    return fail(COPY_FAILED, 3);
                }
            }
            start::Choice::Indicators => {
                if !indicators::ask() {
                    return fail(INDICATORS_FAILED, 3);
                }
            }
            start::Choice::Scope => {
                if !scope::ask() {
                    return fail(SCOPE_FAILED, 3);
                }
            }
            start::Choice::Chronology => {
                if !chronology::ask() {
                    return fail(TIME_FAILED, 3);
                }
            }

            start::Choice::Cloud => {
                if !cloud::ask() {
                    return fail(CLOUD_FAILED, 3);
                }
            }
            start::Choice::Credentials => {
                if !cred::ask() {
                    return fail(CRED_FAILED, 3);
                }
            }
            start::Choice::Memory => {
                if !mem::ask() {
                    return fail(MEM_FAILED, 3);
                }
            }
            start::Choice::Mail => {
                if !mail::ask(&[]) {
                    return fail(MAIL_FAILED, 3);
                }
            }
            start::Choice::Web => {
                if !web::ask(&[]) {
                    return fail(WEB_FAILED, 3);
                }
            }
            start::Choice::ShellBags => {
                if sb::ask(None) == sb::Outcome::Failed {
                    return fail(SB_FAILED, 3);
                }
            }
            start::Choice::NoSpace => return fail(LAYOUT_ERROR, 3),
            start::Choice::Failed => {
                return fail(
                    "Start screen failed. difiro.exe station shows the computer state.",
                    3,
                );
            }
        }
    }
}

/// UI-17. Opening screen, then the viewer of the checked session, then the
/// opening screen again with the same session. `None` after Wstecz.
fn browse(last: &mut Option<[String; 2]>) -> Option<ExitCode> {
    loop {
        match session::ask(last.as_ref()) {
            session::Outcome::Back => return None,
            session::Outcome::Open(checked) => {
                if !viewer::show(&checked) {
                    return Some(fail(
                        "View window failed. difiro.exe view shows the same table.",
                        3,
                    ));
                }
                *last = Some(checked);
            }
            session::Outcome::Failed => {
                return Some(fail(
                    "Session opening window failed. difiro.exe control shows the same check.",
                    3,
                ));
            }
        }
    }
}

// Before any direct command can read its input or request elevation, check
// the physical work area of the primary display. Actual window placement is
// checked separately, in window coordinates, by Start and the collection form.
fn primary_area() -> Option<Rect> {
    const SPI_GETWORKAREA: u32 = 0x0030;
    let mut area = Rect::default();
    // SAFETY: SPI_GETWORKAREA writes one RECT. No settings are changed.
    (unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut area).cast(), 0) } != 0)
        .then_some(area)
}

fn small_screen_message(area: Option<Rect>, mode: Option<&str>) -> Option<String> {
    let fits = area.is_some_and(|r| {
        let w = i64::from(r.right) - i64::from(r.left);
        let h = i64::from(r.bottom) - i64::from(r.top);
        w > 0 && h > 0 && (w > 640 || h > 480)
    });
    if fits {
        return None;
    }
    let hint = match mode {
        Some(VIEW_MODE) => "view FOLDER SHA256",
        Some(TREE_MODE) => "tree-plan",
        Some(HH_MODE) => "hh-report",
        Some(LNK_MODE) => "lnk-info",
        Some(JL_MODE) => "jl-kind",
        Some("raw") => "raw-bounds",
        Some("usb") => "usb-instances",
        Some("copy-report") => "copy-report",
        Some("indicators") => "indicator-check",
        Some("scope") => "scope",
        Some("timeline") => "timeline",
        Some("virt") => "virt-inventory",
        Some("cloud") => "cloud-state",
        Some("cred") => "cred-files",
        Some("mem") => "mem-map",
        Some("mail") => "mail-headers",
        Some("web") => "web-profile",
        Some("sb") => "sb-sources",
        _ => "preflight SOURCES PLAN.json TARGET",
    };
    Some(format!(
        "Not enough space or no screen measurement.\r\nWork was not started. In the program folder,\r\nopen a command prompt and type\r\ndifiro.exe modules\r\nCommand for this mode\r\ndifiro.exe {hint}"
    ))
}

// Keep the acknowledgement and keyboard default under our control even on
// systems where the message box does not expose a child with IDOK.
const REFUSAL_SIZE: [u16; 2] = [228, 110];

fn refusal_fields(add: kit::Add, message: &str) {
    add(kit::LABEL, 10, kit::PLAIN, [10, 8, 208, 74], message);
    add(kit::BUTTON, 1, kit::TAB | 1, [86, 86, 56, 16], "OK");
}

fn small_screen_refusal(message: &str) -> ExitCode {
    unsafe extern "system" fn procedure(window: Window, msg: u32, w: usize, _: isize) -> isize {
        let result = match msg {
            WM_INITDIALOG => {
                let fits = std::panic::catch_unwind(|| {
                    kit::screen_fits(window, |add| refusal_fields(add, ""))
                })
                .unwrap_or(false);
                if fits {
                    return 1;
                }
                0
            }
            WM_CLOSE => 1,
            WM_COMMAND if matches!(w, 1 | 2) => 1,
            _ => return 0,
        };
        // SAFETY: this is our own modal dialog on its creating thread.
        unsafe { EndDialog(window, result) };
        1
    }
    let template = kit::template("DiFiro", REFUSAL_SIZE, |add| refusal_fields(add, message));
    // SAFETY: the aligned template is live until this modal call returns.
    let result =
        unsafe { DialogBoxIndirectParamW(null_mut(), template.as_ptr(), null_mut(), procedure, 0) };
    if result == 1 {
        ExitCode::from(3)
    } else {
        fail(message, 3)
    }
}

/// Arguments after the program name. `None` is an argument outside Unicode.
pub(super) fn dispatch(args: Option<Vec<String>>) -> ExitCode {
    let mode = args.as_ref().and_then(|a| a.first()).map(String::as_str);
    if let Some(message) = small_screen_message(primary_area(), mode) {
        return small_screen_refusal(&message);
    }
    match args.as_deref() {
        Some([]) => crate::window::open(&[]),
        Some([mode, place @ ..])
            if mode == "window"
                && (matches!(place.len(), 0 | 1 | 6)
                    || (place.len() == 7 && place[0] == "collect")) =>
        {
            crate::window::open(place)
        }
        Some([mode]) if mode == "tools" => start(),
        Some([mode]) if mode == COLLECT_MODE => crate::window::open(&[COLLECT_MODE.to_owned()]),
        Some([mode]) if mode == PLAN_MODE => run(),
        Some([mode]) if mode == VIEW_MODE => browse(&mut None).unwrap_or(ExitCode::SUCCESS),
        // A session named on the command line opens at once. The viewer runs
        // the full review itself, as `difiro.exe view` does.
        Some([mode, dir, anchor]) if mode == VIEW_MODE => {
            if viewer::show(&[dir.clone(), anchor.clone()]) {
                ExitCode::SUCCESS
            } else {
                fail(
                    "View window failed. difiro.exe view shows the same table.",
                    3,
                )
            }
        }
        Some([mode]) if mode == TREE_MODE => tree_screen(None),
        Some([mode, root, out]) if mode == TREE_MODE => {
            tree_screen(Some(&[root.clone(), out.clone()]))
        }
        Some([mode]) if mode == HH_MODE => hh_screen(None),
        Some([mode, model, images]) if mode == HH_MODE => {
            hh_screen(Some(&[model.clone(), images.clone()]))
        }
        Some([mode]) if mode == LNK_MODE => lnk_screen(None),
        Some([mode, file]) if mode == LNK_MODE => lnk_screen(Some(file)),
        Some([mode]) if mode == JL_MODE => jl_screen(None),
        Some([mode, file]) if mode == JL_MODE => jl_screen(Some(file)),
        Some([mode, fields @ ..])
            if mode == "raw" && matches!(fields.len(), 0 | 3 | 4 | 5 | 6 | 8 | 9 | 10) =>
        {
            match raw::ask(Some(fields)) {
                raw::Outcome::Back => ExitCode::SUCCESS,
                raw::Outcome::Failed => fail(RAW_FAILED, 3),
            }
        }
        Some([mode, fields @ ..]) if mode == "usb" && matches!(fields.len(), 0..=2 | 4..=5) => {
            match usb::ask(Some(fields)) {
                usb::Outcome::Back => ExitCode::SUCCESS,
                usb::Outcome::Failed => fail(USB_FAILED, 3),
            }
        }
        Some([mode]) if mode == "copy-report" => {
            if single::ask() {
                ExitCode::SUCCESS
            } else {
                fail(COPY_FAILED, 3)
            }
        }
        Some([mode]) if mode == "indicators" => {
            if indicators::ask() {
                ExitCode::SUCCESS
            } else {
                fail(INDICATORS_FAILED, 3)
            }
        }
        Some([mode]) if mode == "scope" => {
            if scope::ask() {
                ExitCode::SUCCESS
            } else {
                fail(SCOPE_FAILED, 3)
            }
        }
        Some([mode]) if mode == "timeline" => {
            if chronology::ask() {
                ExitCode::SUCCESS
            } else {
                fail(TIME_FAILED, 3)
            }
        }

        Some([mode]) if mode == "virt" => {
            if virt::ask() {
                ExitCode::SUCCESS
            } else {
                fail(
                    "Virtualization window failed. Use difiro.exe virt-inventory.",
                    3,
                )
            }
        }
        Some([mode]) if mode == "cloud" => {
            if cloud::ask() {
                ExitCode::SUCCESS
            } else {
                fail(CLOUD_FAILED, 3)
            }
        }
        Some([mode]) if mode == "cred" => {
            if cred::ask() {
                ExitCode::SUCCESS
            } else {
                fail(CRED_FAILED, 3)
            }
        }
        Some([mode]) if mode == "mem" => {
            if mem::ask() {
                ExitCode::SUCCESS
            } else {
                fail(MEM_FAILED, 3)
            }
        }
        Some([mode, file @ ..])
            if mode == "mail" && file.len() <= 1 && web::valid_initial(file) =>
        {
            if mail::ask(file) {
                ExitCode::SUCCESS
            } else {
                fail(MAIL_FAILED, 3)
            }
        }
        Some([mode, dirs @ ..]) if mode == "web" && web::valid_initial(dirs) => {
            if web::ask(dirs) {
                ExitCode::SUCCESS
            } else {
                fail(WEB_FAILED, 3)
            }
        }
        Some([mode, fields @ ..]) if mode == "sb" && matches!(fields.len(), 0 | 3) => {
            let initial = fields.try_into().ok();
            match sb::ask(initial) {
                sb::Outcome::Back => ExitCode::SUCCESS,
                sb::Outcome::Failed => fail(SB_FAILED, 3),
            }
        }
        _ => fail(USAGE, 64),
    }
}

/// RC-06. The plan screen opened from the command line, fields filled but
/// nothing planned until the operator asks.
fn tree_screen(initial: Option<&[String; 2]>) -> ExitCode {
    match tree::ask(initial) {
        tree::Outcome::Back => ExitCode::SUCCESS,
        tree::Outcome::Failed => fail(TREE_FAILED, 3),
    }
}

/// HH-05 and HH-06. The image comparison screen opened from the command
/// line, model and image folder filled but nothing compared until the
/// operator asks.
fn hh_screen(initial: Option<&[String; 2]>) -> ExitCode {
    match hh::ask(initial) {
        hh::Outcome::Back => ExitCode::SUCCESS,
        hh::Outcome::Failed => fail(HH_FAILED, 3),
    }
}

/// LNK-01 to LNK-08. The shortcut screen opened from the command line, the
/// file filled but nothing read until the operator asks.
fn lnk_screen(initial: Option<&String>) -> ExitCode {
    match lnk::ask(initial) {
        lnk::Outcome::Back => ExitCode::SUCCESS,
        lnk::Outcome::Failed => fail(LNK_FAILED, 3),
    }
}

/// JL-01 to JL-04. The Jump List screen opened from the command line, the
/// file filled but nothing read until the operator asks.
fn jl_screen(initial: Option<&String>) -> ExitCode {
    match jl::ask(initial) {
        jl::Outcome::Back => ExitCode::SUCCESS,
        jl::Outcome::Failed => fail(JL_FAILED, 3),
    }
}

mod chronology;
mod cloud;
mod cred;
mod elevation;
mod hh;
mod jl;
mod kit;
mod lnk;
mod mail;
mod mem;
mod modules;
mod virt;
use modules::MODULE;
mod indicators;
mod raw;
mod sb;
mod scope;
mod scroll;
mod session;
mod single;
mod start;
#[cfg(test)]
mod startup;
mod tree;
mod usb;
mod viewer;
mod web;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::window::Message;
    const RUN: u32 = 0x8001;
    unsafe extern "system" {
        fn GetMessageW(msg: *mut Message, window: Window, first: u32, last: u32) -> i32;
        fn DispatchMessageW(msg: *const Message) -> isize;
        fn IsWindowEnabled(window: Window) -> i32;
        fn PostMessageW(window: Window, msg: u32, w: usize, l: isize) -> i32;
    }

    fn tick(form: Form) {
        // SAFETY: one MSG with Win32 layout. Only dispatch timer messages
        // returned by GetMessage for this thread's own test dialog.
        unsafe {
            let mut msg = std::mem::MaybeUninit::<Message>::uninit();
            assert!(GetMessageW(msg.as_mut_ptr(), form.0, WM_TIMER, WM_TIMER) > 0);
            DispatchMessageW(msg.as_ptr());
        }
    }

    fn enabled(form: Form, id: u16) -> bool {
        // SAFETY: child of the live test dialog.
        unsafe { IsWindowEnabled(GetDlgItem(form.0, id.into())) != 0 }
    }

    fn finish(form: Form) {
        while busy() {
            tick(form);
        }
        assert!(!ready(form) && !enabled(form, STOP) && enabled(form, CLOSE));
        for id in INPUTS
            .into_iter()
            .chain(OFFLINE)
            .chain([OUTPUT_PATH, FILTER, REPORT])
            .chain([REVIEW, CHECK, NOTICES, MODULE])
        {
            assert!(enabled(form, id));
        }
    }

    // Only the test EXE waits for a signal at the second block of item 1.
    static PAUSE: AtomicBool = AtomicBool::new(false);
    static REACHED: AtomicBool = AtomicBool::new(false);

    pub(super) fn checkpoint(checks: &mut usize, flag: &AtomicBool) {
        *checks += 1;
        if *checks == 3 && PAUSE.load(Ordering::Relaxed) {
            REACHED.store(true, Ordering::Release);
            let start = std::time::Instant::now();
            while !flag.load(Ordering::Relaxed) {
                assert!(start.elapsed().as_secs() < 10);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    fn exercise_stop(form: Form) {
        for (i, button) in [STOP, CLOSE, 0].into_iter().enumerate() {
            let output = format!("gui-stop-{i}");
            for (id, value) in
                INPUTS
                    .into_iter()
                    .zip(["stop/inputs", "stop/plan.json", &output, ""])
            {
                assert!(form.put(id, value));
            }
            activate(form, CHECK);
            assert!(ready(form));
            REACHED.store(false, Ordering::Relaxed);
            PAUSE.store(true, Ordering::Relaxed);
            activate(form, COLLECT);
            assert!(busy() && enabled(form, STOP) && !ready(form));
            while !REACHED.load(Ordering::Acquire) {
                assert!(busy());
                tick(form);
            }
            for id in INPUTS
                .into_iter()
                .chain(OFFLINE)
                .chain([OUTPUT_PATH, FILTER, REPORT])
                .chain([REVIEW, CHECK, NOTICES, COLLECT])
            {
                assert!(!enabled(form, id));
                form.handle(WM_COMMAND, id.into());
            }
            assert!(
                form.get(STATUS)
                    .unwrap()
                    .starts_with("Session collection in progress")
            );
            if button == 0 {
                // SAFETY: send a close request to the synthetic modal dialog.
                unsafe {
                    SendMessageW(form.0, WM_CLOSE, 0, 0);
                }
            } else {
                activate(form, button);
            }
            assert!(busy() && !enabled(form, STOP));
            form.handle(WM_CLOSE, 0);
            form.handle(WM_COMMAND, COLLECT.into());
            assert!(form.get(STATUS).unwrap().starts_with("Stop requested"));
            finish(form);
            PAUSE.store(false, Ordering::Relaxed);
            let result = (form.get(STATUS).unwrap(), form.get(DETAIL).unwrap());
            assert!(result.0.ends_with("batch_stopped   ·   code 7"));
            assert!(result.1.contains("Interrupted  1   ·   Not started  2"));
            form.handle(WM_TIMER, POLL);
            assert_eq!(form.get(STATUS).unwrap(), result.0);
            println!("STOP {}", serde_json::to_string(&result).unwrap());
        }
    }

    fn activate(form: Form, id: u16) {
        // SAFETY: synthetic BM_CLICK on our own button in this test dialog.
        unsafe {
            let button = GetDlgItem(form.0, id.into());
            assert!(!button.is_null());
            SendMessageW(button, 0xf5, 0, 0);
        }
    }

    fn ready(form: Form) -> bool {
        // SAFETY: inspect the test dialog's live button.
        unsafe { IsWindowEnabled(GetDlgItem(form.0, COLLECT.into())) != 0 }
    }

    fn edit_message(form: Form, id: u16, msg: u32, w: usize, l: isize) -> isize {
        // SAFETY: local EDIT only. Messages below use integers or null pointers.
        unsafe {
            let edit = GetDlgItem(form.0, id.into());
            assert!(!edit.is_null());
            SendMessageW(edit, msg, w, l)
        }
    }

    fn select_all(form: Form, id: u16) {
        const EM_GETSEL: u32 = 0xb0;
        let before = form.get(id).unwrap();
        let end = before.encode_utf16().count();
        assert!(end < 65536);
        edit_message(form, id, EM_SETSEL, end, end as isize); // place caret at end
        for _ in 0..2 {
            edit_message(form, id, WM_CHAR, 1, 1); // WM_CHAR after Ctrl+A
            assert_eq!(form.get(id).as_ref(), Some(&before));
            let range = edit_message(form, id, EM_GETSEL, 0, 0);
            assert_eq!(range, (end as isize) << 16, "control {id}");
        }
    }

    fn exercise_keyboard(form: Form) {
        assert!(form.put(OUTPUT_PATH, "report.html"));
        edit_message(form, OUTPUT_PATH, EM_SETSEL, 11, 11);
        edit_message(form, OUTPUT_PATH, WM_CHAR, 1, 1);
        edit_message(form, OUTPUT_PATH, WM_CHAR, b'x' as usize, 1);
        assert_eq!(form.get(OUTPUT_PATH).as_deref(), Some("x"));
        for id in INPUTS
            .into_iter()
            .chain(OFFLINE)
            .chain([OUTPUT_PATH, FILTER])
        {
            assert!(form.put(id, ""));
            select_all(form, id);
            assert!(form.put(id, "Łódź 🧪"));
            select_all(form, id);
            for unit in "xaą".encode_utf16() {
                edit_message(form, id, WM_CHAR, unit.into(), 1);
            }
            assert_eq!(form.get(id).as_deref(), Some("xaą"));
            assert!(form.put(id, ""));
        }
        let text = "Pierwsza linia\r\nDruga 🧪";
        assert!(form.put(DETAIL, text));
        select_all(form, DETAIL);
        edit_message(form, DETAIL, WM_CHAR, b'x' as usize, 1);
        assert_eq!(form.get(DETAIL).as_deref(), Some(text));
        assert!(form.show(PENDING, ""));
        println!("Ctrl+A: 8 inputs and read-only details OK");
    }

    fn exercise_start(form: Form) {
        use std::{fs, path::Path};
        let fields = ["full/inputs", "full/plan.json", "gui-session", "9999999"];
        for (id, value) in INPUTS.into_iter().zip(fields) {
            assert!(form.put(id, value));
        }
        let target = Path::new(fields[2]);
        assert!(!target.exists());
        for (id, value) in INPUTS.into_iter().zip(fields) {
            activate(form, CHECK);
            assert!(ready(form));
            assert!(form.put(id, "changed"));
            assert!(form.put(id, value));
            assert!(!ready(form));
            form.handle(WM_COMMAND, COLLECT.into());
            assert!(!target.exists());
        }
        activate(form, CHECK);
        assert!(ready(form));
        let preview = form.get(DETAIL).unwrap();
        for field in [
            "Planned impact",
            "Uprawnienia ·",
            "Czas ·",
            "Miejsce ·",
            "Spodziewane zmiany ·",
        ] {
            assert!(preview.contains(field), "{field}");
        }
        select_all(form, INPUTS[2]);
        assert!(ready(form));
        edit_message(form, INPUTS[2], WM_CHAR, b'x' as usize, 1);
        assert!(!ready(form));
        assert_eq!(form.get(INPUTS[2]).as_deref(), Some("x"));
        assert!(!target.exists());
        assert!(form.put(INPUTS[2], fields[2]));
        activate(form, CHECK);
        activate(form, NOTICES);
        assert!(!ready(form));
        activate(form, CHECK);
        assert!(ready(form));
        assert!(form.put(OFFLINE[0], "gui-stop-0"));
        assert!(!ready(form));
        activate(form, CHECK);
        assert!(ready(form));
        assert_eq!(form.get(OFFLINE[1]).as_deref(), Some(""));
        activate(form, REVIEW);
        finish(form);
        assert!(
            form.get(STATUS)
                .unwrap()
                .ends_with("missing_reference   ·   code 2")
        );
        assert!(!ready(form) && !target.exists());
        activate(form, CHECK);
        assert!(ready(form));
        // Only the disposable fixtures provided by the test runner.
        let original = fs::read(fields[1]).unwrap();
        let other = fs::read("other.json").unwrap();
        assert_eq!(original.len(), other.len());
        assert_ne!(original, other);
        fs::write(fields[1], other).unwrap();
        activate(form, COLLECT);
        finish(form);
        assert!(!ready(form) && !target.exists());
        assert!(form.get(STATUS).unwrap().ends_with("rejected   ·   code 4"));
        assert!(form.get(DETAIL).unwrap().contains("Plan SHA-256"));
        fs::write(fields[1], original).unwrap();
        form.handle(WM_COMMAND, COLLECT.into());
        assert!(!target.exists());
        activate(form, CHECK);
        // Destination occupied after preview. A fresh check must reject it.
        fs::create_dir(target).unwrap();
        activate(form, COLLECT);
        finish(form);
        assert!(form.get(STATUS).unwrap().ends_with("code 3"));
        assert_eq!(fs::read_dir(target).unwrap().count(), 0);
        fs::remove_dir(target).unwrap();
        for (base, output, code) in [
            ("full", fields[2], 2),
            ("live", "gui-live", 2),
            ("partial", "gui-partial", 5),
        ] {
            assert!(form.put(INPUTS[0], &format!("{base}/inputs")));
            assert!(form.put(INPUTS[1], &format!("{base}/plan.json")));
            assert!(form.put(INPUTS[2], output));
            activate(form, CHECK);
            assert!(ready(form));
            if base == "live" {
                assert!(
                    form.get(DETAIL)
                        .unwrap()
                        .contains("the Windows architecture")
                );
                assert!(form.get(DETAIL).unwrap().contains("the Windows time zone"));
                assert!(form.get(DETAIL).unwrap().contains("the Windows version"));
            }
            activate(form, COLLECT);
            finish(form);
            assert!(!ready(form));
            let result = (form.get(STATUS).unwrap(), form.get(DETAIL).unwrap());
            println!("START {}", serde_json::to_string(&result).unwrap());
            assert!(result.0.ends_with(&format!("code {code}")));
            assert!(Path::new(output).join("index.json").exists());
        }
        // Request after the final check, before the next timer notification.
        assert!(form.put(INPUTS[2], "gui-late"));
        activate(form, CHECK);
        activate(form, COLLECT);
        let start = std::time::Instant::now();
        while !JOB.with_borrow(|job| job.as_ref().unwrap().worker.is_finished()) {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        activate(form, STOP);
        finish(form);
        assert!(form.get(STATUS).unwrap().ends_with("code 5"));
        assert!(form.get(DETAIL).unwrap().starts_with("Stop not confirmed"));
        assert!(Path::new("gui-late/index.json").exists());
        println!("Late stop retained incomplete status OK");
    }

    fn exercise_review(form: Form) {
        let cases: Vec<[String; 2]> =
            serde_json::from_slice(&std::fs::read("reviews.json").unwrap()).unwrap();
        assert!(!cases.is_empty());
        assert_eq!(form.offline().unwrap(), ["", ""]);
        assert_eq!(form.fields().unwrap(), ["", "", "", ""]);
        assert!(form.put(OUTPUT_PATH, "ignored.html"));
        let anchor = cases.iter().find(|c| c[0] == "gui-limited").unwrap()[1].clone();
        for fields in cases {
            for (id, value) in OFFLINE.into_iter().zip(&fields) {
                assert!(form.put(id, value));
                assert_eq!(form.get(STATUS).as_deref(), Some(REVIEW_PENDING));
                assert_eq!(form.get(DETAIL).as_deref(), Some(""));
            }
            assert_eq!(form.offline().unwrap(), fields);
            activate(form, REVIEW);
            assert!(busy());
            for id in INPUTS
                .into_iter()
                .chain(OFFLINE)
                .chain([OUTPUT_PATH, FILTER, REPORT])
                .chain([CHECK, COLLECT, REVIEW, STOP, CLOSE, NOTICES])
            {
                assert!(!enabled(form, id));
                form.handle(WM_COMMAND, id.into());
            }
            form.handle(WM_CLOSE, 0);
            assert_eq!(form.get(STATUS).unwrap(), "Offline check in progress…");
            finish(form);
            let result = (form.get(STATUS).unwrap(), form.get(DETAIL).unwrap());
            assert!(result.0.contains("code ") && !result.1.is_empty());
            println!("REVIEW {}", serde_json::to_string(&result).unwrap());
            assert_eq!(form.offline().unwrap(), fields);
        }
        assert!(form.put(OFFLINE[0], "gui-limited") && form.put(OFFLINE[1], &anchor));
        assert!(form.put(FILTER, "6,tcp,443,42"));
        activate(form, REVIEW);
        finish(form);
        let body = form.get(DETAIL).unwrap();
        assert!(body.contains("IP filter 6,tcp,443,42 · showing 1 of 4"));
        assert!(
            body.contains("[fe80::b]:443")
                && !body.contains("192.0.2.9:513")
                && body.contains("State changes · 1")
        );
        println!("NET-23 TCP6 filtered, UDP4 hidden, pair unchanged");
        assert!(form.put(FILTER, "6,tcp,65536,*"));
        activate(form, REVIEW);
        finish(form);
        assert!(form.get(STATUS).unwrap().ends_with("code 4"));
        assert!(form.put(FILTER, ""));
        for (query, expected) in [("pid=88", "1"), ("prefix=Łó", "1"), ("name=Łó", "0")] {
            assert!(form.put(FILTER, query));
            activate(form, REVIEW);
            finish(form);
            let body = form.get(DETAIL).unwrap();
            assert!(body.contains(&format!("Process filter {query} · showing {expected} of 3")));
            assert_eq!(
                body.contains("PID 88 · PPID 4 · Łódź & Test.exe"),
                expected == "1"
            );
            assert!(!body.contains("Process tree"));
        }
        assert!(form.put(FILTER, "pid=01"));
        activate(form, REVIEW);
        finish(form);
        assert!(form.get(STATUS).unwrap().ends_with("code 4"));
        assert!(form.put(FILTER, ""));
        println!("PROC-08 PID, prefix, exact name and invalid filter OK");
        // A programmatic change may still arrive while editing is disabled.
        activate(form, REVIEW);
        assert!(busy() && form.put(OFFLINE[0], "changed"));
        finish(form);
        assert_eq!(form.get(STATUS).as_deref(), Some(REVIEW_PENDING));
        assert!(form.get(DETAIL).unwrap().contains("Repeat the check."));
    }

    // RUN-10. One collected publisher session, named in publisher.json as
    // [directory, index SHA-256, visible name, hidden name].
    fn exercise_publisher(form: Form) {
        let [dir, anchor, visible, hidden]: [String; 4] =
            serde_json::from_slice(&std::fs::read("publisher.json").unwrap()).unwrap();
        assert!(form.put(OFFLINE[0], &dir) && form.put(OFFLINE[1], &anchor));
        activate(form, REVIEW);
        finish(form);
        let plain = form.get(DETAIL).unwrap();
        assert!(form.get(STATUS).unwrap().ends_with("code 6"));
        assert!(plain.contains(&visible) && plain.contains(&hidden));
        assert!(!plain.contains("Publisher filter") && !plain.contains("Hidden in view"));
        assert!(form.put(FILTER, "hide-publisher=*"));
        activate(form, REVIEW);
        finish(form);
        let body = form.get(DETAIL).unwrap();
        assert!(form.get(STATUS).unwrap().ends_with("code 6"));
        assert!(body.contains("Publisher filter hide-publisher=* · showing "));
        assert!(body.contains("hidden ones remain in the report"));
        assert!(
            body.contains("Hidden in view · ") && body.contains("entries remain in the report")
        );
        assert!(body.contains(&visible) && !body.contains(&hidden));
        println!(
            "RUN-10 view {}",
            body.lines()
                .find(|l| l.contains("Publisher filter"))
                .unwrap()
        );
        assert!(form.put(OUTPUT_PATH, "gui-test-filtr.html"));
        activate(form, REPORT);
        finish(form);
        assert!(
            form.get(STATUS)
                .unwrap()
                .starts_with("HTML and report record saved")
        );
        let page = std::fs::read_to_string("gui-test-filtr.html").unwrap();
        let cut = page.find("<details><summary>Hidden in view").unwrap();
        let name = hidden.replace('&', "&amp;");
        assert!(!page[..cut].contains(&format!("<td>{name}")) && page[cut..].contains(&name));
        assert!(std::path::Path::new("gui-test-filtr.html.json").exists());
        println!("RUN-10 report keeps hidden entries after the visible table");
        for bad in ["hide-publisher=", "hide-publisher=*|x", "hide-publisher= x"] {
            assert!(form.put(FILTER, bad));
            activate(form, REVIEW);
            finish(form);
            assert!(form.get(STATUS).unwrap().ends_with("code 4"), "{bad}");
        }
        assert!(form.put(FILTER, "6,tcp,443,*"));
        activate(form, REVIEW);
        finish(form);
        assert!(form.get(STATUS).unwrap().ends_with("code 4"));
        assert!(form.put(FILTER, ""));
        println!("RUN-10 invalid publisher filters and foreign filter refused");
    }

    // RUN-11. One collected session with two reads of the same startup source, named in
    // compare.json as [directory, index SHA-256, filter, then texts the view must hold].
    fn exercise_compare(form: Form) {
        let all: Vec<String> =
            serde_json::from_slice(&std::fs::read("compare.json").unwrap()).unwrap();
        let [dir, anchor, query, texts @ ..] = all.as_slice() else {
            panic!("compare.json")
        };
        assert!(!texts.is_empty());
        assert!(form.put(OFFLINE[0], dir) && form.put(OFFLINE[1], anchor));
        assert!(form.put(FILTER, query));
        activate(form, REVIEW);
        finish(form);
        let body = form.get(DETAIL).unwrap();
        assert!(form.get(STATUS).unwrap().ends_with("code 6"));
        for t in texts {
            assert!(body.contains(t), "{t}");
        }
        for line in body
            .lines()
            .filter(|l| l.contains("Autostart state comparison"))
        {
            println!("RUN-11 view {line}");
        }
        assert!(form.put(OUTPUT_PATH, "gui-test-porownanie.html"));
        activate(form, REPORT);
        finish(form);
        assert!(
            form.get(STATUS)
                .unwrap()
                .starts_with("HTML and report record saved")
        );
        let page = std::fs::read_to_string("gui-test-porownanie.html").unwrap();
        assert!(page.contains("Autostart state comparison") && page.contains(query));
        assert!(std::path::Path::new("gui-test-porownanie.html.json").exists());
        println!("RUN-11 report keeps the comparison and the query");
        for bad in ["compare=", "compare=BRAK,BRAK2", "compare=*,*"] {
            assert!(form.put(FILTER, bad));
            activate(form, REVIEW);
            finish(form);
            assert!(form.get(STATUS).unwrap().ends_with("code 4"), "{bad}");
        }
        assert!(form.put(FILTER, ""));
        println!("RUN-11 invalid comparisons refused");
    }

    fn exercise_reports(form: Form) {
        let cases: Vec<[String; 3]> =
            serde_json::from_slice(&std::fs::read("reports.json").unwrap()).unwrap();
        assert!(!cases.is_empty());
        for [dir, anchor, path] in cases {
            assert!(form.put(OFFLINE[0], &dir));
            assert!(form.put(OFFLINE[1], &anchor));
            assert!(form.put(OUTPUT_PATH, &path));
            assert_eq!(form.get(OUTPUT_PATH).unwrap(), path);
            activate(form, REPORT);
            assert!(busy());
            for id in INPUTS.into_iter().chain(OFFLINE).chain([
                OUTPUT_PATH,
                REPORT,
                CHECK,
                COLLECT,
                REVIEW,
                STOP,
                CLOSE,
                NOTICES,
            ]) {
                assert!(!enabled(form, id));
                form.handle(WM_COMMAND, id.into());
            }
            form.handle(WM_CLOSE, 0);
            assert!(
                form.get(STATUS)
                    .unwrap()
                    .starts_with("Check and file write in progress")
            );
            finish(form);
            let result = (form.get(STATUS).unwrap(), form.get(DETAIL).unwrap());
            println!("REPORT {}", serde_json::to_string(&result).unwrap());
            assert!(form.put(OUTPUT_PATH, "changed.html"));
            assert_eq!(form.get(STATUS).as_deref(), Some(REVIEW_PENDING));
            assert_eq!(form.get(DETAIL).as_deref(), Some(""));
        }
        // An external change cannot redirect a pending write or relabel its result.
        assert!(form.put(OUTPUT_PATH, "initial.html"));
        activate(form, REPORT);
        assert!(busy() && form.put(OUTPUT_PATH, "redirected.html"));
        finish(form);
        assert!(form.get(STATUS).unwrap().starts_with("Fields changed"));
        assert!(form.get(DETAIL).unwrap().contains("initial.html"));
    }

    fn exercise_layout(form: Form, work: Rect) {
        unsafe extern "system" {
            fn GetNextDlgTabItem(window: Window, current: Window, previous: i32) -> Window;
        }
        let outer = bounds(form.0).unwrap();
        let mut unit = Rect {
            right: 4,
            bottom: 8,
            ..Default::default()
        };
        // SAFETY: measure the font selected by this dialog, including scaling.
        assert_ne!(unsafe { MapDialogRect(form.0, &mut unit) }, 0);
        println!(
            "work {work:?}, dialog {outer:?}, base {}x{}",
            unit.right, unit.bottom
        );
        for tiny in [
            Rect {
                right: work.left + 100,
                ..work
            },
            Rect {
                bottom: work.top + 100,
                ..work
            },
        ] {
            assert!(form.fit(tiny).is_none());
            let current = bounds(form.0).unwrap();
            assert!(outer.contains(current) && current.contains(outer));
        }
        assert!(work.contains(outer), "window outside work area");
        // Compare actual child windows in screen coordinates, independently
        // of the template and its dialog unit conversion.
        let mut client = Rect::default();
        let mut origin = [0; 2];
        // SAFETY: handles are live on this thread, RECT and POINT are writable.
        unsafe {
            assert_ne!(GetClientRect(form.0, &mut client), 0);
            assert_ne!(ClientToScreen(form.0, &mut origin), 0);
        }
        client.left = origin[0];
        client.top = origin[1];
        client.right += origin[0];
        client.bottom += origin[1];
        let mut seen: Vec<(u16, Rect)> = Vec::new();
        // SAFETY: read-only queries on children of the live test dialog.
        unsafe {
            for id in (1..=7)
                .chain(10..=12)
                .chain(20..=27)
                .chain(101..=109)
                .chain([STATUS, DETAIL])
            {
                let child = GetDlgItem(form.0, id.into());
                assert!(!child.is_null());
                let rect = bounds(child).unwrap();
                assert!(client.contains(rect), "{id} {rect:?} outside {client:?}");
                for (other, r) in &seen {
                    assert!(
                        rect.right <= r.left
                            || r.right <= rect.left
                            || rect.bottom <= r.top
                            || r.bottom <= rect.top,
                        "overlap {id} {rect:?} and {other} {r:?}"
                    );
                }
                seen.push((id, rect));
            }
            let order = [
                101, 102, 103, 104, MODULE, CHECK, NOTICES, CLOSE, FILTER, 105, 106, REVIEW, 107,
                REPORT, DETAIL,
            ];
            for (id, next) in order.into_iter().zip(order.into_iter().cycle().skip(1)) {
                let a = GetDlgItem(form.0, id.into());
                let b = GetDlgItem(form.0, next.into());
                assert_eq!(GetNextDlgTabItem(form.0, a, 0), b, "Tab from {id}");
                assert_eq!(GetNextDlgTabItem(form.0, b, 1), a, "Shift+Tab from {next}");
            }
        }
        let lines = "Wynik kontroli\r\n".repeat(80) + "Koniec";
        assert!(form.put(DETAIL, &lines));
        const EM_GETFIRSTVISIBLELINE: u32 = 0xce;
        // A selection on an unfocused EDIT need not move its viewport.
        // Scroll the actual text and check both directions independently.
        const EM_LINESCROLL: u32 = 0xb6;
        assert_ne!(edit_message(form, DETAIL, EM_LINESCROLL, 0, 80), 0);
        assert!(edit_message(form, DETAIL, EM_GETFIRSTVISIBLELINE, 0, 0) > 0);
        assert_ne!(edit_message(form, DETAIL, EM_LINESCROLL, 0, -80), 0);
        assert_eq!(edit_message(form, DETAIL, EM_GETFIRSTVISIBLELINE, 0, 0), 0);
        assert_eq!(form.get(DETAIL).as_ref(), Some(&lines));
        assert!(form.put(DETAIL, ""));
        println!(
            "{} controls, Tab in both directions and scrolling OK",
            seen.len()
        );
    }

    fn exercise(form: Form) {
        let work = work_area(form.0).unwrap();
        exercise_layout(form, work);
        // Force the smallest supported height even on a large Windows desktop,
        // without changing the user’s display settings.
        let mut client = Rect::default();
        let mut units = Rect {
            bottom: 8,
            ..Default::default()
        };
        // SAFETY: local output buffers on the test UI thread.
        unsafe {
            assert_ne!(GetClientRect(form.0, &mut client), 0);
            assert_ne!(MapDialogRect(form.0, &mut units), 0);
        }
        let outer = bounds(form.0).unwrap();
        let frame = outer.bottom - outer.top - client.bottom;
        let height = (i32::from(MIN_HEIGHT) * units.bottom + 7) / 8 + frame;
        let short = Rect {
            bottom: work.top + height,
            ..work
        };
        assert!(work.contains(short));
        assert!(
            form.fit(Rect {
                bottom: short.bottom - 1,
                ..short
            })
            .is_none()
        );
        form.fit(short).unwrap();
        exercise_layout(form, short);
        assert!(!ready(form));
        if std::env::var_os("DIFIRO_SYNTHETIC_REPORT").is_some() {
            exercise_reports(form);
            activate(form, CLOSE);
            return;
        }
        if std::env::var_os("DIFIRO_SYNTHETIC_PUBLISHER").is_some() {
            exercise_publisher(form);
            activate(form, CLOSE);
            return;
        }
        if std::env::var_os("DIFIRO_SYNTHETIC_COMPARE").is_some() {
            exercise_compare(form);
            activate(form, CLOSE);
            return;
        }
        if std::env::var_os("DIFIRO_SYNTHETIC_REVIEW").is_some() {
            exercise_review(form);
            activate(form, CLOSE);
            return;
        }
        if std::env::var_os("DIFIRO_SYNTHETIC_START").is_some() {
            exercise_stop(form);
            exercise_start(form);
            activate(form, CLOSE);
            return;
        }
        modules::exercise(form);
        exercise_keyboard(form);
        assert_eq!(form.get(STATUS).as_deref(), Some(PENDING));
        activate(form, NOTICES);
        assert_eq!(
            form.get(DETAIL).unwrap().replace("\r\n", "\n"),
            include_str!("../../../docs/biblioteki.md")
        );
        let cases: Vec<[String; 4]> = if std::env::var_os("DIFIRO_SYNTHETIC_FORM").is_some() {
            serde_json::from_slice(&std::fs::read("synthetic.json").unwrap()).unwrap()
        } else {
            vec![[".".into(), "x".into(), "y".into(), "-1".into()]]
        };
        assert!(!cases.is_empty());
        for fields in cases {
            for (id, value) in INPUTS.into_iter().zip(&fields) {
                assert!(form.put(id, value));
                assert_eq!(form.get(id).as_ref(), Some(value));
            }
            assert_eq!(form.get(STATUS).as_deref(), Some(PENDING));
            assert_eq!(form.get(DETAIL).as_deref(), Some(""));
            activate(form, CHECK);
            let result = (form.get(STATUS).unwrap(), form.get(DETAIL).unwrap());
            assert!(result.0.contains("code ") && !result.1.is_empty());
            assert_eq!(ready(form), result.0.ends_with("code 0"));
            println!("FORM {}", serde_json::to_string(&result).unwrap());
        }
        for id in INPUTS {
            assert!(form.put(id, "change"));
            assert_eq!(form.get(STATUS).as_deref(), Some(PENDING));
            assert_eq!(form.get(DETAIL).as_deref(), Some(""));
            activate(form, NOTICES);
        }
        activate(form, CLOSE);
    }
    unsafe extern "system" fn test_proc(window: Window, message: u32, w: usize, l: isize) -> isize {
        if message == RUN {
            if std::panic::catch_unwind(|| exercise(Form(window))).is_err() {
                Form(window).close(3);
            }
            return 1;
        }
        // SAFETY: forward original messages to the production handler.
        unsafe {
            if message == WM_INITDIALOG && PostMessageW(window, RUN, 0, 0) == 0 {
                Form(window).close(3);
                return 1;
            }
            procedure(window, message, w, l)
        }
    }
    #[test]
    fn layout_at_every_supported_height() {
        let mut previous = 0;
        for height in MIN_HEIGHT..=FULL {
            let mut rows = Vec::new();
            controls(height, |_, id, _, [x, y, w, h], _| {
                assert!(x > 0 && y > 0 && w > 0 && h >= 12);
                assert!(x + w < 372 && y + h < height);
                for &(other, left, top, right, bottom) in &rows {
                    assert!(
                        id != other && (x + w < left || right < x || y + h < top || bottom < y),
                        "height {height}, {id} and {other}"
                    );
                }
                if id == DETAIL {
                    assert!(h >= 26 && h >= previous);
                    previous = h;
                }
                rows.push((id, x, y, x + w, y + h));
            });
            assert_eq!(rows.len(), 29);
        }
        assert_eq!(previous, 81);
    }

    #[test]
    fn native_controls() {
        assert_eq!(modal(test_proc), 1);
    }
}
