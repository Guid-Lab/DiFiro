//! One local service registration. No enumeration, status, configuration or changes.
use std::{ffi::c_void, io, ptr::null};
type Handle = *mut c_void;
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    fn OpenServiceW(manager: Handle, name: *const u16, access: u32) -> Handle;
    fn CloseServiceHandle(handle: Handle) -> i32;
}

/// (SCM error, service error). None means no service call was made.
pub fn vmms_registration() -> io::Result<(u32, Option<u32>)> {
    let name: Vec<_> = "vmms".encode_utf16().chain([0]).collect();
    let error = || -> io::Result<u32> {
        io::Error::last_os_error()
            .raw_os_error()
            .map(|n| n as u32)
            .filter(|n| *n != 0)
            .ok_or_else(|| io::Error::other("No Windows code"))
    };
    // SAFETY: local active database only, SC_MANAGER_CONNECT and SERVICE_QUERY_STATUS.
    // The fixed NUL-terminated name lives across the call. No handle escapes.
    unsafe {
        let manager = OpenSCManagerW(null(), null(), 1);
        if manager.is_null() {
            return Ok((error()?, None));
        }
        let service = OpenServiceW(manager, name.as_ptr(), 4);
        let code = if service.is_null() {
            error()
        } else if CloseServiceHandle(service) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(0)
        };
        if CloseServiceHandle(manager) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((0, Some(code?)))
    }
}
