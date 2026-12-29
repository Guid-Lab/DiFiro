//! Elevation before the form opens. Windows asks for consent, DiFiro never
//! stores or sees credentials. A refusal leaves the current process running.
use super::{MessageBoxW, Window, wide};
use difiro::rights::Rights;
use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};

const CANCELLED: i32 = 1223;
const YES: i32 = 6;

/// One line of the form, kept visible until it closes.
pub(super) fn headline(rights: Rights) -> &'static str {
    match rights {
        Rights::Administrator => "Lab   ·   Check the plan before writing copies to a new folder",
        Rights::Standard => {
            "NO ADMINISTRATOR RIGHTS   ·   Results may be incomplete, not recommended"
        }
        Rights::Unknown => "RIGHTS NOT DETERMINED   ·   Results may be incomplete",
    }
}

/// Above other windows until answered. After the UAC screen Windows gives the
/// focus back to the console, which would otherwise cover the message.
fn message(text: &str, flags: u32) -> i32 {
    const FRONT: u32 = 0x1_0000 | 0x4_0000; // MB_SETFOREGROUND | MB_TOPMOST
    // SAFETY: both UTF-16 strings outlive the synchronous message box.
    unsafe {
        MessageBoxW(
            null_mut(),
            wide(text).as_ptr(),
            wide("DiFiro").as_ptr(),
            flags | FRONT,
        )
    }
}

fn start(program: &Path, directory: &Path) -> io::Result<()> {
    unsafe extern "system" {
        fn ShellExecuteW(
            window: Window,
            verb: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }
    unsafe extern "system" {
        fn AllowSetForegroundWindow(process: u32) -> i32;
    }
    let path = |p: &Path| -> io::Result<Vec<u16>> {
        let mut text: Vec<_> = p.as_os_str().encode_wide().collect();
        if text.is_empty() || text.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        text.push(0);
        Ok(text)
    };
    let (verb, program, directory) = (wide("runas"), path(program)?, path(directory)?);
    // The elevated copy opens the collection form at once. The start screen
    // and View stay in processes that were not elevated for them.
    let mode = wide(super::PLAN_MODE);
    // SAFETY: all strings are terminated and outlive the call, the window is
    // optional. Results above 32 mean a started program.
    // ASFW_ANY: the new process may take the focus, its ID is not known here.
    let result = unsafe {
        AllowSetForegroundWindow(u32::MAX);
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            program.as_ptr(),
            mode.as_ptr(),
            directory.as_ptr(),
            1,
        )
    };
    if result > 32 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// True when an elevated copy replaces this process.
pub(super) fn handed_over() -> bool {
    let rights = Rights::current();
    let Some(warning) = rights.warning() else {
        return false;
    };
    let question = format!(
        "{warning}\r\n\r\nRestart DiFiro as administrator? Windows will ask for consent.\r\n\r\nNo means working without these rights, with a warning in the window and in the report."
    );
    // Yes and No with a warning icon.
    if message(&question, 0x34) != YES {
        return false;
    }
    let started = std::env::current_exe()
        .and_then(|program| Ok((program, std::env::current_dir()?)))
        .and_then(|(program, directory)| start(&program, &directory));
    let Err(error) = started else {
        return true;
    };
    let reason = if error.raw_os_error() == Some(CANCELLED) {
        "Consent not given.".into()
    } else {
        format!("Windows did not start the program as administrator. {error}")
    };
    message(
        &format!("{reason}\r\n\r\nDiFiro continues without administrator rights. {warning}"),
        0x30,
    );
    false
}
