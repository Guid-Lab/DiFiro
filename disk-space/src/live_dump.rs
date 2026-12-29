//! UI-47. The memory of one process as a minidump file, written by the
//! dbghelp.dll of Windows. No privilege is enabled for it.
pub use native::write;

/// How much the dump holds besides the memory, the modules and the threads.
pub type Extent = &'static str;

pub const FULL: Extent = "full";
/// The library of older Windows does not know the newer streams.
pub const BASIC: Extent = "basic";

#[cfg(not(windows))]
mod native {
    use super::Extent;
    use crate::live_details::Read;

    pub fn write(_: u32, _: Option<u64>, _: &mut std::fs::File) -> Read<(u64, Extent)> {
        Err(50)
    }
}

#[cfg(windows)]
mod native {
    use super::{BASIC, Extent, FULL};
    use crate::live_details::{Read, function, open, same_width};
    use crate::live_processes::last;
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Seek;
    use std::mem::transmute;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null;
    use std::sync::{Mutex, PoisonError};

    type H = *mut c_void;
    type Write = unsafe extern "system" fn(
        H,
        u32,
        H,
        u32,
        *const c_void,
        *const c_void,
        *const c_void,
    ) -> i32;

    const MEMORY: u32 = 0x2;
    const UNLOADED: u32 = 0x20;
    const REGIONS: u32 = 0x800;
    const THREADS: u32 = 0x1000;
    const SKIP_UNREADABLE: u32 = 0x2_0000;

    /// The library serves one caller at a time.
    static ONE: Mutex<()> = Mutex::new(());

    /// Writes the dump of the process that began at `start` and gives its
    /// start time. The process stands still while the library reads it.
    pub fn write(pid: u32, start: Option<u64>, file: &mut File) -> Read<(u64, Extent)> {
        let call = function("dbghelp.dll", c"MiniDumpWriteDump")?;
        // SAFETY: the documented signature of this export.
        let call: Write = unsafe { transmute(call) };
        let (process, created) = open(pid, 0x410)?;
        if start.is_some_and(|start| start != created) {
            return Err(87);
        }
        same_width(&process)?;
        let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let rich = MEMORY | UNLOADED | REGIONS | THREADS | SKIP_UNREADABLE;
        let mut end = 0;
        for (kind, extent) in [(rich, FULL), (MEMORY | UNLOADED, BASIC), (MEMORY, BASIC)] {
            file.set_len(0)
                .and_then(|()| file.rewind())
                .map_err(|e| e.raw_os_error().map_or(29, |e| e as u32))?;
            // SAFETY: two live handles, and no optional structure is given.
            let ok = unsafe {
                call(
                    process.0,
                    pid,
                    file.as_raw_handle(),
                    kind,
                    null(),
                    null(),
                    null(),
                )
            };
            if ok != 0 {
                return Ok((created, extent));
            }
            // The library gives a HRESULT that holds the code of Windows.
            end = match last() {
                code if code >> 16 == 0x8007 => code & 0xFFFF,
                code => code,
            };
            if end != 87 {
                break;
            }
        }
        Err(end)
    }
}
