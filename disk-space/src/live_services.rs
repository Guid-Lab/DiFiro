//! UI-23. Services of the running system over the SCM, read only. The command
//! line is cut to the program inside this module and its buffer is wiped.
use crate::live_processes::last;
use std::{collections::HashSet, ffi::c_void, ptr::null};

#[repr(C)]
#[derive(Clone, Copy)]
struct Status {
    name: *const u16,
    display: *const u16,
    service_type: u32,
    state: u32,
    controls: u32,
    exit: u32,
    specific: u32,
    checkpoint: u32,
    hint: u32,
    pid: u32,
    flags: u32,
}
#[repr(C)]
struct Config {
    service_type: u32,
    start: u32,
    error_control: u32,
    path: *const u16,
    group: *const u16,
    tag: u32,
    dependencies: *const u16,
    account: *const u16,
    display: *const u16,
}
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Status>() == 56 && size_of::<Config>() == 64);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(size_of::<Status>() == 44 && size_of::<Config>() == 36);

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
    fn OpenServiceW(manager: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn CloseServiceHandle(handle: *mut c_void) -> i32;
    fn EnumServicesStatusExW(
        manager: *mut c_void,
        level: i32,
        kind: u32,
        state: u32,
        out: *mut u8,
        size: u32,
        needed: *mut u32,
        returned: *mut u32,
        resume: *mut u32,
        group: *const u16,
    ) -> i32;
    fn QueryServiceConfigW(
        service: *mut c_void,
        out: *mut Config,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    fn QueryServiceConfig2W(
        service: *mut c_void,
        level: u32,
        out: *mut u8,
        size: u32,
        needed: *mut u32,
    ) -> i32;
}

/// SC_MANAGER_CONNECT and SC_MANAGER_ENUMERATE_SERVICE.
const CONNECT_ENUMERATE: u32 = 0x1 | 0x4;
const SERVICE_QUERY_CONFIG: u32 = 0x1;
/// Every type, with user service templates and packaged services. Older releases refuse the bits
/// they do not know: packaged services came with Windows 10 1709, user services with Windows 10.
const KINDS: [u32; 3] = [0x3FF, 0xFF, 0x3B];
const INVALID_PARAMETER: u32 = 87;
const STATE_ALL: u32 = 3;
const DESCRIPTION: u32 = 1;
const DELAYED_AUTO_START: u32 = 3;
const MORE_DATA: u32 = 234;
const INVALID_DATA: u32 = 13;
/// Documented maximum of the enumeration buffer, in 8-byte units.
const PAGE: usize = (256 << 10) / 8;
/// Documented maximum of both configuration calls.
const CONFIG: usize = (8 << 10) / 8;
const MAX_SERVICES: usize = 65_536;

/// Splits a command line into the program and whether something was cut.
pub type Cut = fn(&[u16]) -> (Vec<u16>, bool);

pub struct Setup {
    pub start: u32,
    pub program: String,
    pub arguments_cut: bool,
    pub account: String,
    pub dependencies: Vec<String>,
}
pub struct Service {
    pub name: String,
    pub display: String,
    pub service_type: u32,
    pub state: u32,
    pub pid: u32,
    pub setup: Result<Setup, u32>,
    /// Only read for automatic services.
    pub delayed: Result<bool, u32>,
    pub description: Result<String, u32>,
}

struct Scm(*mut c_void);
impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: an owned SCM or service handle, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}
fn own(raw: *mut c_void) -> Result<Scm, u32> {
    if raw.is_null() {
        Err(last())
    } else {
        Ok(Scm(raw))
    }
}

/// UTF-16 units from `at` to the end of `page`. The address must lie inside it.
fn rest(page: &[u64], at: *const u16) -> Option<&[u16]> {
    let start = (at as usize).checked_sub(page.as_ptr() as usize)?;
    if !start.is_multiple_of(2) || start >= size_of_val(page) {
        return None;
    }
    // SAFETY: start is even and inside the initialized, 8-byte aligned page.
    Some(unsafe {
        std::slice::from_raw_parts(
            page.as_ptr().cast::<u16>().add(start / 2),
            (size_of_val(page) - start) / 2,
        )
    })
}
fn units(page: &[u64], at: *const u16) -> Option<&[u16]> {
    if at.is_null() {
        return Some(&[]);
    }
    let all = rest(page, at)?;
    Some(&all[..all.iter().position(|u| *u == 0)?])
}
fn text(page: &[u64], at: *const u16) -> Result<String, u32> {
    units(page, at)
        .map(String::from_utf16_lossy)
        .ok_or(INVALID_DATA)
}
/// A list of strings that ends with an empty one.
fn list(page: &[u64], at: *const u16) -> Result<Vec<String>, u32> {
    if at.is_null() {
        return Ok(Vec::new());
    }
    let mut all = rest(page, at).ok_or(INVALID_DATA)?;
    let mut out = Vec::new();
    loop {
        let end = all.iter().position(|u| *u == 0).ok_or(INVALID_DATA)?;
        if end == 0 {
            return Ok(out);
        }
        out.push(String::from_utf16_lossy(&all[..end]));
        all = &all[end + 1..];
    }
}
fn wipe<T: Copy + Default>(all: &mut [T]) {
    for u in all {
        // SAFETY: a valid exclusive reference; volatile so the write is not removed.
        unsafe { std::ptr::write_volatile(u, T::default()) }
    }
}

fn setup(service: &Scm, page: &mut [u64], cut: Cut) -> Result<Setup, u32> {
    let mut needed = 0;
    let size = size_of_val(page) as u32;
    // SAFETY: an open handle and an aligned buffer of the given size.
    if unsafe { QueryServiceConfigW(service.0, page.as_mut_ptr().cast(), size, &mut needed) } == 0 {
        return Err(last());
    }
    let read = || {
        // SAFETY: success fills at least one aligned QUERY_SERVICE_CONFIGW.
        let c = unsafe { &*page.as_ptr().cast::<Config>() };
        let (program, arguments_cut) = cut(units(page, c.path).ok_or(INVALID_DATA)?);
        Ok(Setup {
            start: c.start,
            program: String::from_utf16_lossy(&program),
            arguments_cut,
            account: text(page, c.account)?,
            dependencies: list(page, c.dependencies)?,
        })
    };
    let out = read();
    wipe(page);
    out
}
fn delayed(service: &Scm) -> Result<bool, u32> {
    let (mut value, mut needed) = (0u32, 0);
    // SAFETY: SERVICE_DELAYED_AUTO_START_INFO is one BOOL.
    let ok = unsafe {
        QueryServiceConfig2W(
            service.0,
            DELAYED_AUTO_START,
            (&raw mut value).cast(),
            4,
            &mut needed,
        )
    };
    match (ok, last()) {
        // This Windows has no delayed start (ERROR_INVALID_LEVEL).
        (0, 124) => Ok(false),
        (0, code) => Err(code),
        _ => Ok(value != 0),
    }
}
fn description(service: &Scm, page: &mut [u64]) -> Result<String, u32> {
    let mut needed = 0;
    let size = size_of_val(page) as u32;
    // SAFETY: an open handle and an aligned buffer of the given size.
    let ok = unsafe {
        QueryServiceConfig2W(
            service.0,
            DESCRIPTION,
            page.as_mut_ptr().cast(),
            size,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last());
    }
    // SERVICE_DESCRIPTIONW is one pointer into the same buffer.
    text(page, page[0] as *const u16)
}

fn details(manager: &Scm, name: &[u16], page: &mut [u64], cut: Cut) -> Details {
    let zero: Vec<u16> = name.iter().copied().chain([0]).collect();
    // SAFETY: an open manager and a NUL-terminated name.
    let service = match own(unsafe { OpenServiceW(manager.0, zero.as_ptr(), SERVICE_QUERY_CONFIG) })
    {
        Ok(h) => h,
        Err(code) => return (Err(code), Err(code), Err(code)),
    };
    let setup = setup(&service, page, cut);
    let late = match &setup {
        Ok(s) if s.start == 2 => delayed(&service),
        Ok(_) => Ok(false),
        Err(code) => Err(*code),
    };
    (setup, late, description(&service, page))
}
type Details = (Result<Setup, u32>, Result<bool, u32>, Result<String, u32>);

/// Every service with its own result, so one refusal hides nothing else.
pub fn services(cut: Cut) -> Result<Vec<Service>, u32> {
    // SAFETY: the local machine and its active database.
    let manager = own(unsafe { OpenSCManagerW(null(), null(), CONNECT_ENUMERATE) })?;
    let mut page = vec![0u64; PAGE];
    let mut scratch = vec![0u64; CONFIG];
    let mut kinds = 0;
    let (mut out, mut seen, mut resume) = (Vec::new(), HashSet::new(), 0u32);
    loop {
        let (mut needed, mut returned) = (0u32, 0u32);
        // SAFETY: an open manager, an aligned buffer of the given size and valid outputs.
        let ok = unsafe {
            EnumServicesStatusExW(
                manager.0,
                0,
                KINDS[kinds],
                STATE_ALL,
                page.as_mut_ptr().cast(),
                size_of_val(&page[..]) as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                null(),
            )
        };
        let code = if ok == 0 { last() } else { 0 };
        if code == INVALID_PARAMETER && out.is_empty() && kinds + 1 < KINDS.len() {
            (kinds, resume) = (kinds + 1, 0);
            continue;
        }
        if !matches!(code, 0 | MORE_DATA) {
            return Err(code);
        }
        let count = returned as usize;
        if count * size_of::<Status>() > size_of_val(&page[..]) {
            return Err(INVALID_DATA);
        }
        // SAFETY: the SCM filled `returned` aligned structures, checked against the buffer.
        let rows = unsafe { std::slice::from_raw_parts(page.as_ptr().cast::<Status>(), count) };
        let before = out.len();
        for s in rows {
            let name = units(&page, s.name).ok_or(INVALID_DATA)?;
            if !seen.insert(name.to_vec()) {
                continue;
            }
            let (setup, delayed, description) = details(&manager, name, &mut scratch, cut);
            out.push(Service {
                name: String::from_utf16_lossy(name),
                display: text(&page, s.display)?,
                service_type: s.service_type,
                state: s.state,
                pid: s.pid,
                setup,
                delayed,
                description,
            });
        }
        if code == 0 {
            return Ok(out);
        }
        // More data promised, nothing new delivered.
        if out.len() == before || out.len() > MAX_SERVICES {
            return Err(MORE_DATA);
        }
    }
}
