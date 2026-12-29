//! Fault injection in the test binary only, scoped to this dialog thread.
use super::*;

const EDITS: [u16; 9] = [101, 102, 103, 104, 105, 106, 107, 108, 202];
thread_local! {
    pub(super) static TINY: Cell<bool> = const { Cell::new(false) };
    static REFUSE: Cell<Option<u16>> = const { Cell::new(None) };
    static ATTEMPTS: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
    static WINDOWS: RefCell<Vec<Window>> = const { RefCell::new(Vec::new()) };
    static REMOVED: RefCell<Vec<Window>> = const { RefCell::new(Vec::new()) };
    static INSPECTED: Cell<bool> = const { Cell::new(false) };
}
pub(super) const PROBE: u32 = 0x8002;

pub(super) fn refuse(form: Form, id: u16) -> bool {
    if let Some(target) = REFUSE.get() {
        ATTEMPTS.with_borrow_mut(|ids| ids.push(id));
        if id == target {
            // A synchronous notification during registration must not start work.
            form.handle(WM_COMMAND, REPORT.into());
            assert!(!busy());
            return true;
        }
    }
    false
}

pub(super) fn record_removal(window: Window, removed: i32) {
    if REFUSE.get().is_some() && removed != 0 {
        REMOVED.with_borrow_mut(|handles| handles.push(window));
    }
}
unsafe extern "system" {
    fn IsWindow(window: Window) -> i32;
    fn IsWindowVisible(window: Window) -> i32;
    fn GetWindowLongW(window: Window, index: i32) -> i32;
}

fn inspect(form: Form, result: isize) {
    let target = REFUSE.get();
    let failed = TINY.get() || target.is_some();
    assert_eq!(result, isize::from(!failed));
    let mut handles = vec![form.0];
    for id in EDITS {
        // SAFETY: the dialog procedure has not yet returned to the modal loop.
        // Query the live child on its owning thread without passing pointers.
        unsafe {
            let child = GetDlgItem(form.0, id.into());
            assert!(!child.is_null());
            handles.push(child);
            let hooked = SendMessageW(child, PROBE, 0, 0) == 1;
            assert_eq!(
                hooked,
                !TINY.get() && target.is_none_or(|refused| id < refused),
                "edit {id}"
            );
        }
    }
    WINDOWS.replace(handles);
    if failed {
        // EndDialog is deferred. Simulate synchronous commands while still
        // inside WM_INITDIALOG, before the modal manager destroys the window.
        assert_eq!(form.handle(WM_INITDIALOG, 0), 0);
        for id in [REPORT, REVIEW, CHECK, COLLECT, NOTICES, STOP, CLOSE] {
            // SAFETY: send a command without pointers to our test window.
            unsafe {
                SendMessageW(form.0, WM_COMMAND, id.into(), 0);
            }
            assert!(!busy(), "worker started for command {id}");
            assert_eq!(form.get(STATUS).as_deref(), Some(PENDING));
            assert_eq!(form.get(DETAIL).as_deref(), Some(""));
        }
        form.handle(WM_TIMER, POLL);
        form.handle(WM_CLOSE, 0);
    } else {
        // Raised at start, but never left above other programs (WS_EX_TOPMOST).
        // SAFETY: plain queries of our live dialog on its thread.
        unsafe {
            assert_ne!(IsWindowVisible(form.0), 0);
            assert_eq!(GetWindowLongW(form.0, -20) & 8, 0);
        }
        // Same-thread recovery must handle a real command again.
        // SAFETY: synchronous local command with no payload.
        unsafe {
            SendMessageW(form.0, WM_COMMAND, NOTICES.into(), 0);
        }
        assert_eq!(form.get(STATUS).as_deref(), Some("Libraries and licenses"));
        form.close(1);
    }
    INSPECTED.set(true);
}

unsafe extern "system" fn probe(window: Window, msg: u32, w: usize, l: isize) -> isize {
    // SAFETY: forward original messages on the owning thread.
    let result = unsafe { procedure(window, msg, w, l) };
    if msg == WM_INITDIALOG && std::panic::catch_unwind(|| inspect(Form(window), result)).is_err() {
        Form(window).close(99);
    }
    result
}

#[test]
fn shortcut_failure_closes_without_work() {
    for (i, target) in EDITS.into_iter().map(Some).chain([None]).enumerate() {
        REFUSE.set(target);
        let result = modal(probe);
        REFUSE.set(None);
        assert_eq!(
            PHASE.get(),
            if target.is_some() {
                Phase::Failed(SHORTCUT_ERROR)
            } else {
                Phase::Closed
            }
        );
        assert_eq!(result, if target.is_some() { 3 } else { 1 }, "{target:?}");
        assert!(INSPECTED.take());
        let handles = WINDOWS.take();
        assert_eq!(handles.len(), EDITS.len() + 1);
        if target.is_some() {
            let removed = REMOVED.take();
            assert_eq!(removed.len(), i);
            assert!(handles[1..1 + i].iter().all(|h| removed.contains(h)));
        }
        // SAFETY: immediate check on this thread, before creating another window.
        assert!(handles.into_iter().all(|h| unsafe { IsWindow(h) } == 0));
        assert!(!busy() && READY.take().is_none());
        if let Some(id) = target {
            assert_eq!(ATTEMPTS.take(), EDITS[..=i]);
            println!("refused {id}, {i} installed, no operation, dialog and edits destroyed");
        }
    }
}

#[test]
fn layout_failure_closes_without_work() {
    TINY.set(true);
    let result = modal(probe);
    TINY.set(false);
    assert_eq!(result, 3);
    assert_eq!(PHASE.get(), Phase::Failed(LAYOUT_ERROR));
    assert!(INSPECTED.take());
    let handles = WINDOWS.take();
    assert_eq!(handles.len(), EDITS.len() + 1);
    // SAFETY: check our own handles before opening another dialog.
    assert!(handles.into_iter().all(|h| unsafe { IsWindow(h) } == 0));
    assert!(!busy() && READY.take().is_none());
}

#[test]
fn direct_small_screen() {
    let mut button = false;
    assert_eq!(
        kit::probe::layout(REFUSAL_SIZE, |add| {
            refusal_fields(
                &mut |class, id, style, rect, text| {
                    if matches!(class, kit::Class::Atom(0x80)) {
                        assert_eq!((id, style, text), (1, kit::TAB | 1, "OK"));
                        button = true;
                    }
                    add(class, id, style, rect, text);
                },
                "instruction",
            );
        }),
        2
    );
    assert!(button);
    let area = Rect {
        left: -320,
        top: 8,
        right: 320,
        bottom: 488,
    };
    for r in [
        None,
        Some(area),
        Some(Rect {
            bottom: 448,
            ..area
        }),
        Some(Rect {
            right: -321,
            bottom: 900,
            ..area
        }),
    ] {
        let msg = small_screen_message(r, Some("view")).unwrap();
        assert!(msg.contains("difiro.exe modules"));
        assert!(msg.ends_with("difiro.exe view FOLDER SHA256"));
    }
    for mode in [None, Some("collect"), Some("not-a-mode")] {
        assert!(
            small_screen_message(Some(area), mode)
                .unwrap()
                .ends_with("preflight SOURCES PLAN.json TARGET")
        );
    }
    for r in [
        Rect { right: 321, ..area },
        Rect {
            bottom: 489,
            ..area
        },
        Rect {
            left: i32::MIN,
            right: i32::MAX,
            ..area
        },
    ] {
        assert!(small_screen_message(Some(r), None).is_none());
    }
    assert!(primary_area().is_some());
}
