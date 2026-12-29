//! UI-20. Raw process table of the running system, read only.
use std::{ffi::c_void, io};

const LIMIT: usize = 64 << 20;
const LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, data: *mut c_void, size: u32, used: *mut u32) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetProcessTimes(
        handle: *mut c_void,
        created: *mut u64,
        exited: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn QueryFullProcessImageNameW(
        handle: *mut c_void,
        flags: u32,
        text: *mut u16,
        size: *mut u32,
    ) -> i32;
}

pub(crate) struct Handle(pub(crate) *mut c_void);
// SAFETY: the system accepts a process handle from every thread.
unsafe impl Sync for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner of a valid process handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(crate) fn last() -> u32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or_default() as u32
}

/// SystemProcessInformation records and the address they were written at.
/// Name pointers inside the records are relative to that address.
pub fn table() -> Result<(Vec<u8>, u64), u32> {
    let mut size = 1 << 20;
    while size <= LIMIT {
        let mut data = vec![0u64; size / 8];
        let mut used = 0;
        // SAFETY: the buffer is aligned, writable and has the given size.
        let status = unsafe {
            NtQuerySystemInformation(5, data.as_mut_ptr().cast(), size as u32, &mut used)
        };
        if status >= 0 {
            let base = data.as_ptr() as u64;
            let mut bytes: Vec<u8> = data.iter().flat_map(|v| v.to_le_bytes()).collect();
            bytes.truncate(used as usize);
            return Ok((bytes, base));
        }
        if status != LENGTH_MISMATCH {
            // SAFETY: a pure conversion of the status code.
            return Err(unsafe { RtlNtStatusToDosError(status) });
        }
        size *= 2;
    }
    Err(122)
}

/// Creation time and image path of one process, without memory access.
pub fn image(pid: u32) -> Result<(u64, Result<String, u32>), u32> {
    // SAFETY: the least query right for one PID, not inherited.
    let raw = unsafe { OpenProcess(crate::compat::query_right(), 0, pid) };
    if raw.is_null() {
        return Err(last());
    }
    let process = Handle(raw);
    let (mut created, mut exited, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: the handle is live and every FILETIME has a writable u64.
    if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0
    {
        return Err(last());
    }
    let mut text = vec![0u16; 32768];
    let mut len = text.len() as u32;
    // SAFETY: len is the number of writable UTF-16 code units.
    let ok = unsafe { QueryFullProcessImageNameW(process.0, 0, text.as_mut_ptr(), &mut len) };
    let path = if ok == 0 {
        Err(last())
    } else {
        text.get(..len as usize)
            .and_then(|t| String::from_utf16(t).ok())
            .ok_or(13)
    };
    Ok((created, path))
}
