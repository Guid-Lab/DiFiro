//! VIRT-01 and VIRT-07. Tool Help process snapshot. Only `command_lines` opens
//! the accepted processes, with limited query rights and without memory access.
use std::{ffi::c_void, io, mem::size_of};

#[repr(C)]
struct Entry {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    name: [u16; 260],
}
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Entry>() == 568 && std::mem::offset_of!(Entry, name) == 44);

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Process32FirstW(handle: *mut c_void, entry: *mut Entry) -> i32;
    fn Process32NextW(handle: *mut c_void, entry: *mut Entry) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetProcessTimes(
        handle: *mut c_void,
        created: *mut u64,
        exited: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        handle: *mut c_void,
        class: u32,
        data: *mut c_void,
        size: u32,
        used: *mut u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}
struct Snapshot(*mut c_void);
impl Drop for Snapshot {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner of the valid snapshot handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn last() -> u32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or_default() as u32
}

/// Feed one transient basename at a time. Return the terminal operation and error.
pub fn visit(emit: &mut dyn FnMut(&str)) -> (&'static str, u32) {
    entries(&mut |_, name| emit(name))
}

/// One accepted process. The command line exists only in memory.
pub struct Process {
    pub pid: u32,
    pub name: String,
    /// FILETIME of creation, zero when the process could not be opened.
    pub created: u64,
    pub command: Result<String, u32>,
}

/// Command lines of processes accepted by name, in snapshot order.
pub fn command_lines(
    accept: impl Fn(&str) -> bool,
    limit: usize,
) -> (Vec<Process>, &'static str, u32) {
    let mut found = Vec::new();
    let mut full = false;
    let (stage, code) = entries(&mut |pid, name| {
        if accept(name) {
            if found.len() < limit {
                found.push((pid, name.to_owned()));
            } else {
                full = true;
            }
        }
    });
    let rows = found
        .into_iter()
        .map(|(pid, name)| {
            let (created, command) = command_line(pid);
            Process {
                pid,
                name,
                created,
                command,
            }
        })
        .collect();
    if full {
        (rows, "limit", 0)
    } else {
        (rows, stage, code)
    }
}

pub(crate) fn command_line(pid: u32) -> (u64, Result<String, u32>) {
    // SAFETY: the least query right for one PID, not inherited.
    let handle = unsafe { OpenProcess(crate::compat::query_right(), 0, pid) };
    if handle.is_null() {
        return (0, Err(last()));
    }
    let process = Snapshot(handle);
    let (mut created, mut exited, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: the handle is live and every FILETIME has a writable u64.
    if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0
    {
        return (0, Err(last()));
    }
    // UNICODE_STRING followed by at most 65534 bytes of text.
    let mut data = vec![0u64; 8200];
    let mut used = 0;
    // SAFETY: ProcessCommandLineInformation writes at most the given size.
    let status = unsafe {
        NtQueryInformationProcess(
            process.0,
            60,
            data.as_mut_ptr().cast(),
            (data.len() * 8) as u32,
            &mut used,
        )
    };
    if status < 0 {
        // SAFETY: a pure conversion of the status code.
        return (created, Err(unsafe { RtlNtStatusToDosError(status) }));
    }
    let bytes = data[0].to_le_bytes();
    let units = usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) / 2;
    // Do not follow the returned pointer: the text must lie in our own buffer.
    let word = size_of::<usize>();
    let pointer = if word == 4 { data[0] >> 32 } else { data[1] };
    let start = (pointer as usize).wrapping_sub(data.as_ptr() as usize);
    let text = (start.is_multiple_of(2) && start >= 2 * word)
        .then(|| {
            data.iter()
                .flat_map(|v| v.to_le_bytes())
                .skip(start)
                .take(units * 2)
                .collect::<Vec<u8>>()
        })
        .filter(|b| b.len() == units * 2)
        .map(|b| {
            b.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>()
        });
    (
        created,
        text.and_then(|t| String::from_utf16(&t).ok()).ok_or(13),
    )
}

fn entries(emit: &mut dyn FnMut(u32, &str)) -> (&'static str, u32) {
    // SAFETY: TH32CS_SNAPPROCESS ignores the PID argument.
    let handle = unsafe { CreateToolhelp32Snapshot(2, 0) };
    if handle as isize == -1 {
        return ("snapshot", last());
    }
    let snapshot = Snapshot(handle);
    // SAFETY: Entry contains only integer fields. Set dwSize before the first call.
    let mut entry: Entry = unsafe { std::mem::zeroed() };
    entry.size = size_of::<Entry>() as u32;
    let mut stage = "first";
    for i in 0..=65536 {
        entry.name.fill(0xffff);
        // SAFETY: the snapshot remains live and the writable buffer has the native layout.
        let ok = unsafe {
            if i == 0 {
                Process32FirstW(snapshot.0, &mut entry)
            } else {
                Process32NextW(snapshot.0, &mut entry)
            }
        };
        if ok == 0 {
            return (stage, last());
        }
        if i == 65536 {
            return ("limit", 0);
        }
        let Some(n) = entry.name.iter().position(|u| *u == 0) else {
            return ("invalid", 0);
        };
        let Ok(name) = String::from_utf16(&entry.name[..n]) else {
            return ("invalid", 0);
        };
        if name.is_empty() || name.contains(['/', '\\']) {
            return ("invalid", 0);
        }
        emit(entry.pid, &name);
        stage = "next";
    }
    unreachable!()
}
