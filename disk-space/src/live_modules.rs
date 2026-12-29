//! UI-21. Modules of one process and the version block of their files, read only.
use crate::live_processes::{Handle, last};
use std::{ffi::c_void, ptr::null_mut};

const BAD_LENGTH: u32 = 24;
const NO_MORE_FILES: u32 = 18;
const INVALID_PARAMETER: u32 = 87;
const MAX_MODULES: usize = 16_384;
const MAX_VERSION: u32 = 4 << 20;

/// MODULEENTRY32W
#[repr(C)]
struct Entry {
    size: u32,
    module_id: u32,
    pid: u32,
    global: u32,
    local: u32,
    base: usize,
    bytes: u32,
    module: usize,
    name: [u16; 256],
    path: [u16; 260],
}
const _: () = assert!(size_of::<Entry>() == if size_of::<usize>() == 8 { 1080 } else { 1064 });

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetProcessTimes(
        handle: *mut c_void,
        created: *mut u64,
        exited: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Module32FirstW(snapshot: *mut c_void, entry: *mut Entry) -> i32;
    fn Module32NextW(snapshot: *mut c_void, entry: *mut Entry) -> i32;
}
unsafe extern "system" {
    fn GetFileVersionInfoSizeExW(flags: u32, path: *const u16, handle: *mut u32) -> u32;
    fn GetFileVersionInfoExW(
        flags: u32,
        path: *const u16,
        handle: u32,
        size: u32,
        data: *mut c_void,
    ) -> i32;
    fn VerQueryValueW(
        block: *const c_void,
        name: *const u16,
        value: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

pub struct Module {
    pub base: u64,
    pub size: u32,
    pub name: String,
    pub path: String,
}

fn text(units: &[u16]) -> String {
    let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

pub(crate) fn times(process: &Handle) -> Result<(u64, u64), u32> {
    let (mut created, mut exited, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: the handle is live and every FILETIME has a writable u64.
    if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0
    {
        return Err(last());
    }
    Ok((created, exited))
}

/// Creation time of the process and its modules in loader order. The open
/// handle keeps the PID from being reused while the list is read.
pub fn modules(pid: u32) -> Result<(u64, Result<Vec<Module>, u32>), u32> {
    // SAFETY: the least query right for one PID, not inherited.
    let raw = unsafe { OpenProcess(crate::compat::query_right(), 0, pid) };
    if raw.is_null() {
        return Err(last());
    }
    let process = Handle(raw);
    let (created, exited) = times(&process)?;
    if exited != 0 {
        return Err(INVALID_PARAMETER);
    }
    let list = list(pid);
    if times(&process)?.1 != 0 {
        return Err(INVALID_PARAMETER);
    }
    Ok((created, list))
}

fn list(pid: u32) -> Result<Vec<Module>, u32> {
    let mut tries = 0;
    let snapshot = loop {
        // SAFETY: TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32 for one PID.
        let raw = unsafe { CreateToolhelp32Snapshot(0x18, pid) };
        if raw as isize != -1 {
            break Handle(raw);
        }
        let code = last();
        tries += 1;
        // The loader list changed during the read.
        if code != BAD_LENGTH || tries == 8 {
            return Err(code);
        }
    };
    // SAFETY: a plain structure of integers, valid when zeroed.
    let mut entry: Entry = unsafe { std::mem::zeroed() };
    entry.size = size_of::<Entry>() as u32;
    let mut out: Vec<Module> = Vec::new();
    // SAFETY: a live snapshot and an entry with its size set.
    let mut more = unsafe { Module32FirstW(snapshot.0, &mut entry) };
    while more != 0 {
        if out.len() == MAX_MODULES {
            return Err(BAD_LENGTH);
        }
        let module = Module {
            base: entry.base as u64,
            size: entry.bytes,
            name: text(&entry.name),
            path: text(&entry.path),
        };
        // A 32-bit process has its program in both loader lists.
        if !out
            .iter()
            .any(|m| m.base == module.base && m.name.eq_ignore_ascii_case(&module.name))
        {
            out.push(module);
        }
        // SAFETY: as above.
        more = unsafe { Module32NextW(snapshot.0, &mut entry) };
    }
    match last() {
        NO_MORE_FILES => Ok(out),
        code => Err(code),
    }
}

/// The version block of a file. `None` when the file has no version resource.
fn block(path: &str) -> Result<Option<Vec<u64>>, u32> {
    const NEUTRAL: u32 = 2;
    // System files report their real version only to a program with a manifest.
    crate::resources::link();
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut zero = 0;
    // SAFETY: a NUL-terminated path and a writable handle.
    let size = unsafe { GetFileVersionInfoSizeExW(NEUTRAL, wide.as_ptr(), &mut zero) };
    if size == 0 {
        return match last() {
            // No resource section, type, name or language.
            1812..=1815 => Ok(None),
            code => Err(code),
        };
    }
    if size > MAX_VERSION {
        return Err(BAD_LENGTH);
    }
    let mut data = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: the buffer is aligned and has at least `size` writable bytes.
    if unsafe { GetFileVersionInfoExW(NEUTRAL, wide.as_ptr(), 0, size, data.as_mut_ptr().cast()) }
        == 0
    {
        return Err(last());
    }
    Ok(Some(data))
}

/// One value of a version block: `unit` is the size that its length counts in.
fn value<'a>(data: &'a [u64], name: &str, unit: usize) -> Option<&'a [u8]> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let (mut at, mut len) = (null_mut(), 0);
    // SAFETY: a block filled by Windows, a NUL-terminated name and writable outputs.
    let ok = unsafe { VerQueryValueW(data.as_ptr().cast(), wide.as_ptr(), &mut at, &mut len) };
    let start = (at as usize).checked_sub(data.as_ptr() as usize)?;
    let len = (len as usize).checked_mul(unit)?;
    if ok == 0 || start.checked_add(len)? > data.len() * 8 {
        return None;
    }
    // SAFETY: the bytes lie inside the initialized block.
    Some(unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>().add(start), len) })
}

/// VS_FIXEDFILEINFO of a file. `None` when the file has no version resource.
pub fn version(path: &str) -> Result<Option<[u32; 13]>, u32> {
    let Some(data) = block(path)? else {
        return Ok(None);
    };
    let Some(bytes) = value(&data, "\\", 1).filter(|b| b.len() >= 52) else {
        return Ok(None);
    };
    let mut out = [0; 13];
    for (v, b) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *v = u32::from_le_bytes(*b);
    }
    Ok(Some(out))
}

/// CompanyName and FileDescription as the file states them. Nobody confirms them.
pub fn names(path: &str) -> Result<[Option<String>; 2], u32> {
    let Some(data) = block(path)? else {
        return Ok([None, None]);
    };
    let language = value(&data, r"\VarFileInfo\Translation", 1)
        .and_then(|b| b.first_chunk::<4>())
        .map_or([0x0409, 0x04B0], |b| {
            [
                u16::from_le_bytes([b[0], b[1]]),
                u16::from_le_bytes([b[2], b[3]]),
            ]
        });
    Ok(["CompanyName", "FileDescription"].map(|name| {
        let path = format!(
            r"\StringFileInfo\{:04x}{:04x}\{name}",
            language[0], language[1]
        );
        let bytes = value(&data, &path, 2)?;
        let units = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b));
        let units: Vec<u16> = units.take_while(|&u| u != 0).collect();
        let text = String::from_utf16_lossy(&units).trim().to_owned();
        (!text.is_empty()).then_some(text)
    }))
}
