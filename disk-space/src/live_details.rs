//! UI-32. Token, threads, handles, memory map and windows of one process,
//! read only. The memory of the process itself is not read here.
use std::collections::BTreeMap;

/// A 32-bit program asked about a 64-bit process.
pub const OTHER_WIDTH: u32 = 0x2000_0001;

pub type Read<T> = Result<T, u32>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    pub id: String,
    pub name: Option<String>,
    pub attributes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logon {
    pub user: String,
    pub domain: String,
    pub package: String,
    pub kind: u32,
    pub time: u64,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub user: Read<Sid>,
    pub groups: Read<Vec<Sid>>,
    /// Name and attributes.
    pub privileges: Read<Vec<(String, u32)>>,
    pub logon_id: Read<u64>,
    pub logon: Read<Logon>,
    pub session: Read<u32>,
    pub elevation: Read<u32>,
    pub elevated: Read<u32>,
    pub virtualized: Read<u32>,
    pub integrity: Read<u32>,
    pub ui_access: Read<u32>,
    pub container: Read<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Memory {
    pub private: u64,
    pub peak_private: u64,
    pub working_set: u64,
    pub peak_working_set: u64,
    pub virtual_size: u64,
    pub peak_virtual: u64,
    pub faults: u64,
}

#[derive(Debug, Clone)]
pub struct Details {
    pub created: u64,
    /// Machine codes of the process and of Windows. A process code of 0 is a
    /// process without an emulation layer.
    pub machine: Read<(u16, u16)>,
    pub priority: Read<u32>,
    pub protection: Read<u8>,
    pub critical: Read<u32>,
    pub debugged: Read<bool>,
    pub job: Read<bool>,
    /// Reads, writes and others, then the bytes of each.
    pub io: Read<[u64; 6]>,
    pub memory: Read<Memory>,
    /// Length of the command line in characters.
    pub command: Read<usize>,
    /// Number of a mitigation policy and its flags.
    pub policies: Vec<(u32, Read<u32>)>,
    pub token: Read<Token>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    pub address: Read<u64>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    None,
    Text(String),
    Process(u32),
    Thread(u32, u32),
    Failed(u32),
    /// The driver behind the handle did not answer in time.
    Silent,
    /// Not asked, because too many earlier questions have no answer yet.
    NotAsked,
    /// Not asked, because this kind of handle can block on this Windows.
    CanBlock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub value: u64,
    pub access: u32,
    pub attributes: u32,
    pub kind: u16,
}

#[derive(Debug, Clone)]
pub struct Handles {
    pub created: u64,
    pub rows: Vec<(Entry, Name)>,
    pub kinds: BTreeMap<u16, String>,
    /// Whether the handles could be asked for their type and name.
    pub opened: Read<()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub allocation: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
    pub file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub handle: u64,
    pub thread: u32,
    pub title: String,
    pub class: String,
    pub visible: bool,
}

/// Object type names by their number, from an OBJECT_TYPES_INFORMATION.
pub fn kinds(table: &[u8], word: usize, version: (u32, u32)) -> Option<BTreeMap<u16, String>> {
    let half = |at: usize| Some(u16::from_le_bytes(table.get(at..at + 2)?.try_into().ok()?));
    let count = u32::from_le_bytes(table.get(..4)?.try_into().ok()?);
    let head = 2 * word + 88;
    let mut at = word;
    let mut out = BTreeMap::new();
    for i in 0..u16::try_from(count).ok()? {
        let number = match version {
            (6, 3..) | (7.., _) => u16::from(*table.get(at + 2 * word + 74)?),
            (6, 1..) => i + 2,
            _ => i + 1,
        };
        let text = table.get(at + head..at + head + usize::from(half(at)?))?;
        let text: Vec<u16> = text
            .as_chunks()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        out.insert(number, String::from_utf16_lossy(&text));
        at = (at + head + usize::from(half(at + 2)?)).next_multiple_of(word);
    }
    Some(out)
}

/// Entries of SystemExtendedHandleInformation with the PID of their process.
pub fn entries(table: &[u8], word: usize) -> Option<Vec<(u64, Entry)>> {
    let at = |b: &[u8], at: usize| -> Option<u64> {
        let part = b.get(at..at + word)?;
        Some(part.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
    };
    let half = |b: &[u8], at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let count = usize::try_from(at(table, 0)?).ok()?;
    let size = 3 * word + 16;
    let list = table.get(2 * word..)?;
    let list = list.get(..count.checked_mul(size)?)?;
    let entry = |row| {
        let entry = Entry {
            value: at(row, 2 * word)?,
            access: half(row, 3 * word)?,
            kind: (half(row, 3 * word + 4)? >> 16) as u16,
            attributes: half(row, 3 * word + 8)?,
        };
        Some((at(row, word)?, entry))
    };
    list.chunks_exact(size).map(entry).collect()
}

/// Whether Windows can name a SID without asking a domain controller.
/// `machine` is the SID of the local account database.
pub fn named_locally(sid: &[u8], machine: Option<&[u8]>) -> bool {
    let Some(parts) = sid.get(8..) else {
        return false;
    };
    let part = |i: usize| {
        let b = parts.get(4 * i..4 * i + 4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    let count = parts.len() / 4;
    let ours = machine.is_some_and(|m| sid.len() == m.len() + 4 && sid[2..].starts_with(&m[2..]));
    match (u32::from(sid[7]), part(0)) {
        _ if sid[2..7] != [0; 5] => false,
        (1..=3 | 16, _) => count == 1,
        (5, Some(1..=20)) => count == 1,
        (5, Some(32)) => count == 2,
        (5, Some(80 | 82 | 83 | 90 | 96)) => true,
        (5, Some(21)) => ours,
        (15, Some(2 | 3)) => count == 2,
        _ => false,
    }
}

#[cfg(windows)]
pub use native::*;

#[cfg(not(windows))]
mod none {
    use super::*;
    const NO: u32 = 50;

    pub fn details(_: u32) -> Read<Details> {
        Err(NO)
    }
    pub fn starts(_: u32, _: &[u32]) -> Read<Vec<Start>> {
        Err(NO)
    }
    pub fn handles(_: u32) -> Read<Handles> {
        Err(NO)
    }
    pub fn all_handles(_: &mut dyn FnMut(u32, Read<Handles>) -> bool) -> Read<()> {
        Err(NO)
    }
    pub fn regions(_: u32) -> Read<(u64, Vec<Region>)> {
        Err(NO)
    }
    pub fn windows(_: u32) -> Read<(u64, Vec<Window>)> {
        Err(NO)
    }
    pub fn holders(_: &str) -> Read<Vec<u32>> {
        Err(NO)
    }
}
#[cfg(not(windows))]
pub use none::*;

#[cfg(windows)]
#[allow(clashing_extern_declarations)]
mod native {
    use super::*;
    use crate::compat::{export, library, query_right};
    use crate::live_modules::times;
    use crate::live_processes::{Handle, last};
    use std::{
        collections::BTreeSet,
        ffi::{CStr, c_void},
        mem::transmute,
        ptr::{null, null_mut},
        sync::{
            Arc, Mutex, Weak,
            mpsc::{Receiver, Sender, channel},
        },
        time::Duration,
    };

    type H = *mut c_void;
    const WORD: usize = size_of::<usize>();
    const INVALID_PARAMETER: u32 = 87;
    const NOT_SUPPORTED: u32 = 50;
    const LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    const MAX_REGIONS: usize = 1 << 20;
    const MAX_WINDOWS: usize = 1 << 16;
    /// Bytes of the longest object name with its header.
    pub(crate) const NAME: usize = 0x1_0020;
    const ANSWER: Duration = Duration::from_millis(300);
    const MAX_SILENT: usize = 8;
    const MAX_SILENT_IN_ALL: usize = 32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> H;
        pub(crate) fn OpenThread(access: u32, inherit: i32, tid: u32) -> H;
        fn GetCurrentProcess() -> H;
        fn GetCurrentProcessId() -> u32;
        fn GetProcessId(process: H) -> u32;
        fn GetPriorityClass(process: H) -> u32;
        fn GetProcessIoCounters(process: H, out: *mut [u64; 6]) -> i32;
        pub(crate) fn IsProcessInJob(process: H, job: H, out: *mut i32) -> i32;
        fn GetNativeSystemInfo(out: *mut [u64; 6]);
        fn VirtualQueryEx(process: H, at: *const c_void, out: *mut Block, size: usize) -> usize;
        fn DuplicateHandle(
            from: H,
            handle: H,
            to: H,
            out: *mut H,
            access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
        fn CreateFileW(
            path: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            disposition: u32,
            flags: u32,
            template: H,
        ) -> H;
        fn GetLogicalDrives() -> u32;
        fn QueryDosDeviceW(name: *const u16, out: *mut u16, count: u32) -> u32;
        fn SetLastError(code: u32);
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlNtStatusToDosError(status: i32) -> u32;
        fn NtQuerySystemInformation(class: u32, out: H, size: u32, used: *mut u32) -> i32;
        fn NtQueryInformationProcess(
            process: H,
            class: u32,
            out: H,
            size: u32,
            used: *mut u32,
        ) -> i32;
        pub(crate) fn NtQueryInformationThread(
            thread: H,
            class: u32,
            out: H,
            size: u32,
            used: *mut u32,
        ) -> i32;
        fn NtQueryObject(object: H, class: u32, out: H, size: u32, used: *mut u32) -> i32;
        pub(crate) fn NtQueryVirtualMemory(
            process: H,
            at: *const c_void,
            class: u32,
            out: H,
            size: usize,
            used: *mut usize,
        ) -> i32;
        fn NtQueryInformationFile(
            file: H,
            io: *mut [usize; 2],
            out: H,
            size: u32,
            class: u32,
        ) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: H, access: u32, out: *mut H) -> i32;
        fn GetTokenInformation(token: H, class: u32, out: H, size: u32, used: *mut u32) -> i32;
        fn LookupPrivilegeNameW(
            system: *const u16,
            id: *const [u32; 2],
            out: *mut u16,
            count: *mut u32,
        ) -> i32;
        fn LookupAccountSidW(
            system: *const u16,
            sid: *const u8,
            name: *mut u16,
            name_count: *mut u32,
            domain: *mut u16,
            domain_count: *mut u32,
            kind: *mut u32,
        ) -> i32;
        fn LsaOpenPolicy(
            system: *const c_void,
            attributes: *const [usize; 6],
            access: u32,
            out: *mut H,
        ) -> i32;
        fn LsaQueryInformationPolicy(policy: H, class: u32, out: *mut *mut AccountDomain) -> i32;
        fn LsaFreeMemory(data: *mut c_void) -> i32;
        fn LsaClose(policy: H) -> i32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(each: unsafe extern "system" fn(H, isize) -> i32, data: isize) -> i32;
        fn GetWindowThreadProcessId(window: H, pid: *mut u32) -> u32;
        fn GetClassNameW(window: H, out: *mut u16, count: i32) -> i32;
        fn IsWindowVisible(window: H) -> i32;
    }

    /// UNICODE_STRING
    #[repr(C)]
    struct Text {
        length: u16,
        capacity: u16,
        data: *const u16,
    }
    /// POLICY_ACCOUNT_DOMAIN_INFO
    #[repr(C)]
    struct AccountDomain {
        name: Text,
        sid: *const u8,
    }
    /// SECURITY_LOGON_SESSION_DATA up to the logon time.
    #[repr(C)]
    struct Session {
        size: u32,
        id: [u32; 2],
        user: Text,
        domain: Text,
        package: Text,
        kind: u32,
        session: u32,
        sid: *const u8,
        time: u64,
    }
    /// MEMORY_BASIC_INFORMATION
    #[repr(C)]
    struct Block {
        base: usize,
        allocation: usize,
        allocation_protect: u32,
        #[cfg(target_pointer_width = "64")]
        partition: u32,
        size: usize,
        state: u32,
        protect: u32,
        kind: u32,
    }

    pub(crate) fn error(status: i32) -> u32 {
        // SAFETY: a pure conversion of the status code.
        unsafe { RtlNtStatusToDosError(status) }
    }

    fn units(text: &[u16]) -> String {
        let end = text.iter().position(|u| *u == 0).unwrap_or(text.len());
        String::from_utf16_lossy(&text[..end])
    }

    /// An answer of Windows whose pointers are followed only inside itself.
    pub(crate) struct Data {
        words: Vec<u64>,
        used: usize,
    }
    impl Data {
        pub(crate) fn new(size: usize) -> Self {
            Self {
                words: vec![0; size.div_ceil(8).max(1)],
                used: 0,
            }
        }
        fn size(&self) -> u32 {
            (self.words.len() * 8) as u32
        }
        fn out(&mut self) -> H {
            self.words.as_mut_ptr().cast()
        }
        pub(crate) fn bytes(&self) -> &[u8] {
            let used = self.used.min(self.words.len() * 8);
            // SAFETY: initialized integers, read as bytes for their lifetime.
            unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), used) }
        }
        fn half(&self, at: usize) -> Option<u32> {
            Some(u32::from_le_bytes(
                self.bytes().get(at..at + 4)?.try_into().ok()?,
            ))
        }
        pub(crate) fn word(&self, at: usize) -> Option<usize> {
            Some(usize::from_le_bytes(
                self.bytes().get(at..at + WORD)?.try_into().ok()?,
            ))
        }
        /// The bytes from the address at `at` to the end of this answer.
        fn follow(&self, at: usize) -> Option<&[u8]> {
            let start = self.word(at)?.checked_sub(self.words.as_ptr() as usize)?;
            self.bytes().get(start..)
        }
        fn sid(&self, at: usize) -> Option<&[u8]> {
            let b = self.follow(at)?;
            b.get(..8 + 4 * usize::from(*b.get(1)?))
        }
        /// A UNICODE_STRING at `at`.
        fn text(&self, at: usize) -> Option<Vec<u16>> {
            let length = (self.half(at)? & 0xFFFF) as usize;
            if length == 0 {
                return Some(Vec::new());
            }
            let b = self.follow(at + WORD)?.get(..length)?;
            Some(
                b.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|u| u16::from_le_bytes(*u))
                    .collect(),
            )
        }
    }

    pub(crate) fn open(pid: u32, right: u32) -> Read<(Handle, u64)> {
        // SAFETY: one PID, not inherited.
        let raw = unsafe { OpenProcess(right, 0, pid) };
        if raw.is_null() {
            return Err(last());
        }
        let process = Handle(raw);
        // A handle with another right cannot always be asked for its times.
        let created = if right & (query_right() | 0x400) != 0 {
            running(&process)?
        } else {
            0
        };
        Ok((process, created))
    }

    fn running(process: &Handle) -> Read<u64> {
        match times(process)? {
            (created, 0) => Ok(created),
            _ => Err(INVALID_PARAMETER),
        }
    }

    pub(crate) fn function(dll: &str, name: &CStr) -> Read<*const c_void> {
        let module = library(dll);
        let found = if module.is_null() {
            null()
        } else {
            export(module, name)
        };
        if found.is_null() {
            Err(NOT_SUPPORTED)
        } else {
            Ok(found)
        }
    }

    pub(crate) fn wow(process: H) -> Read<bool> {
        let call = function("kernel32.dll", c"IsWow64Process")?;
        // SAFETY: the documented signature of this export.
        let call: unsafe extern "system" fn(H, *mut i32) -> i32 = unsafe { transmute(call) };
        let mut out = 0;
        // SAFETY: a live handle and a writable BOOL.
        if unsafe { call(process, &mut out) } == 0 {
            return Err(last());
        }
        Ok(out != 0)
    }

    /// Addresses of a 64-bit process do not fit a 32-bit program.
    pub(crate) fn same_width(process: &Handle) -> Read<()> {
        // SAFETY: a pseudo handle that needs no release.
        let own = unsafe { GetCurrentProcess() };
        if WORD == 4 && wow(own).unwrap_or(false) && !wow(process.0)? {
            return Err(OTHER_WIDTH);
        }
        Ok(())
    }

    pub(crate) fn machine(process: H) -> Read<(u16, u16)> {
        if let Ok(call) = function("kernel32.dll", c"IsWow64Process2") {
            // SAFETY: the documented signature of this export.
            let call: unsafe extern "system" fn(H, *mut u16, *mut u16) -> i32 =
                unsafe { transmute(call) };
            let (mut own, mut native) = (0, 0);
            // SAFETY: a live handle and two writable values.
            if unsafe { call(process, &mut own, &mut native) } == 0 {
                return Err(last());
            }
            return Ok((own, native));
        }
        let mut info = [0u64; 6];
        // SAFETY: SYSTEM_INFO has 48 or 36 bytes.
        unsafe { GetNativeSystemInfo(&mut info) };
        let native = match info[0] as u16 {
            0 => 0x14C,
            9 => 0x8664,
            12 => 0xAA64,
            _ => return Err(NOT_SUPPORTED),
        };
        let own = if native != 0x14C && wow(process)? {
            0x14C
        } else {
            0
        };
        Ok((own, native))
    }

    pub(crate) fn information(process: H, class: u32, size: usize) -> Read<Data> {
        let mut data = Data::new(size);
        let mut used = 0;
        // SAFETY: a live handle and a writable buffer of at least this size.
        let status = unsafe {
            NtQueryInformationProcess(process, class, data.out(), size as u32, &mut used)
        };
        if status < 0 {
            return Err(error(status));
        }
        data.used = size;
        Ok(data)
    }

    fn memory(process: H) -> Read<Memory> {
        let data = information(process, 3, 11 * WORD)?;
        let at = |i: usize| data.word(i * WORD).unwrap_or_default() as u64;
        Ok(Memory {
            peak_virtual: at(0),
            virtual_size: at(1),
            faults: at(2) & 0xFFFF_FFFF,
            peak_working_set: at(3),
            working_set: at(4),
            private: at(9),
            peak_private: at(10),
        })
    }

    fn command(process: H) -> Read<usize> {
        let mut data = Data::new(8200 * 8);
        let mut used = 0;
        let size = data.size();
        // SAFETY: ProcessCommandLineInformation writes at most this size.
        let status = unsafe { NtQueryInformationProcess(process, 60, data.out(), size, &mut used) };
        if status < 0 {
            return Err(error(status));
        }
        data.used = used as usize;
        let text = data.text(0).ok_or(INVALID_PARAMETER)?;
        Ok(String::from_utf16_lossy(&text).chars().count())
    }

    fn policies(pid: u32) -> Vec<(u32, Read<u32>)> {
        // Number of the policy and size of its structure.
        const ASKED: [(u32, usize); 10] = [
            (0, 8),
            (1, 4),
            (2, 4),
            (6, 4),
            (7, 4),
            (8, 4),
            (10, 4),
            (13, 4),
            (15, 4),
            (3, 4),
        ];
        let call = function("kernel32.dll", c"GetProcessMitigationPolicy");
        // SAFETY: one PID with the full query right that this function needs.
        let raw = unsafe { OpenProcess(0x400, 0, pid) };
        let refused = if raw.is_null() { last() } else { 0 };
        let process = (!raw.is_null()).then(|| Handle(raw));
        ASKED
            .iter()
            .map(|(number, size)| {
                let got = call.and_then(|call| {
                    let process = process.as_ref().ok_or(refused)?;
                    // SAFETY: the documented signature of this export.
                    let call: unsafe extern "system" fn(H, u32, *mut u32, usize) -> i32 =
                        unsafe { transmute(call) };
                    let mut flags = [0u32; 2];
                    // SAFETY: a live handle and a buffer of at least `size`.
                    match unsafe { call(process.0, *number, flags.as_mut_ptr(), *size) } {
                        0 => Err(last()),
                        _ => Ok(flags[0]),
                    }
                });
                (*number, got)
            })
            .collect()
    }

    pub fn details(pid: u32) -> Read<Details> {
        let (process, created) = open(pid, query_right())?;
        let h = process.0;
        let priority = || {
            // SAFETY: a live handle.
            match unsafe { GetPriorityClass(h) } {
                0 => Err(last()),
                class => Ok(class),
            }
        };
        let io = || {
            let mut out = [0; 6];
            // SAFETY: a live handle and a writable IO_COUNTERS.
            match unsafe { GetProcessIoCounters(h, &mut out) } {
                0 => Err(last()),
                _ => Ok(out),
            }
        };
        let job = || {
            let mut out = 0;
            // SAFETY: a live handle; a null job asks about any job.
            match unsafe { IsProcessInJob(h, null_mut(), &mut out) } {
                0 => Err(last()),
                _ => Ok(out != 0),
            }
        };
        // These two need the full query right.
        let full = || open(pid, 0x400).map(|(process, _)| process);
        let out = Details {
            created,
            machine: machine(h),
            priority: priority(),
            protection: information(h, 61, 1).map(|d| d.bytes()[0]),
            critical: full().and_then(|p| Ok(information(p.0, 29, 4)?.half(0).unwrap_or_default())),
            debugged: full()
                .and_then(|p| Ok(information(p.0, 7, WORD)?.word(0).unwrap_or_default() != 0)),
            job: job(),
            io: io(),
            memory: memory(h),
            command: command(h),
            policies: policies(pid),
            token: token(h),
        };
        running(&process)?;
        Ok(out)
    }

    fn token_part(token: &Handle, class: u32) -> Read<Data> {
        let mut size = 256;
        for _ in 0..8 {
            let mut data = Data::new(size as usize);
            let mut used = 0;
            let room = data.size();
            // SAFETY: a live token and a writable buffer of this size.
            if unsafe { GetTokenInformation(token.0, class, data.out(), room, &mut used) } != 0 {
                data.used = used as usize;
                return Ok(data);
            }
            let code = last();
            if used <= room {
                return Err(code);
            }
            size = used;
        }
        Err(INVALID_PARAMETER)
    }

    /// Windows 7 refuses a buffer longer than the number for some classes.
    fn number(token: &Handle, class: u32) -> Read<u32> {
        let (mut value, mut used) = (0u32, 0);
        // SAFETY: a live token and a writable number of this size.
        let ok =
            unsafe { GetTokenInformation(token.0, class, (&raw mut value).cast(), 4, &mut used) };
        match ok {
            0 => Err(last()),
            _ => Ok(value),
        }
    }

    /// SID of the local account database.
    fn machine_sid() -> Option<Vec<u8>> {
        let mut attributes = [0usize; 6];
        attributes[0] = 6 * WORD;
        let mut policy = null_mut();
        // SAFETY: the local system and POLICY_VIEW_LOCAL_INFORMATION.
        if unsafe { LsaOpenPolicy(null(), &attributes, 1, &mut policy) } < 0 {
            return None;
        }
        let mut info: *mut AccountDomain = null_mut();
        // SAFETY: PolicyAccountDomainInformation; the SID is copied before
        // Windows gets its buffer back.
        unsafe {
            let status = LsaQueryInformationPolicy(policy, 5, &mut info);
            let out = (status >= 0 && !info.is_null()).then(|| {
                let sid = sid_bytes((*info).sid);
                LsaFreeMemory(info.cast());
                sid
            });
            LsaClose(policy);
            out.flatten()
        }
    }

    /// # Safety
    /// `sid` is null or a valid SID.
    unsafe fn sid_bytes(sid: *const u8) -> Option<Vec<u8>> {
        if sid.is_null() {
            return None;
        }
        // SAFETY: the second byte is the count of the parts that follow.
        unsafe {
            let count = usize::from(*sid.add(1));
            Some(std::slice::from_raw_parts(sid, 8 + 4 * count).to_vec())
        }
    }

    fn account(sid: &[u8]) -> Option<String> {
        let (mut name, mut domain) = ([0u16; 512], [0u16; 512]);
        let (mut names, mut domains, mut kind) = (512, 512, 0);
        // SAFETY: a complete SID and buffers of the stated sizes.
        let ok = unsafe {
            LookupAccountSidW(
                null(),
                sid.as_ptr(),
                name.as_mut_ptr(),
                &mut names,
                domain.as_mut_ptr(),
                &mut domains,
                &mut kind,
            )
        };
        let (name, domain) = (units(&name), units(&domain));
        match (ok, domain.is_empty()) {
            (0, _) => None,
            (_, true) => Some(name),
            _ => Some(format!(r"{domain}\{name}")),
        }
    }

    fn described(sid: &[u8], attributes: u32, machine: Option<&[u8]>) -> Sid {
        let name = named_locally(sid, machine).then(|| account(sid)).flatten();
        Sid {
            id: crate::event_record::sid(sid).unwrap_or_default(),
            name,
            attributes,
        }
    }

    fn logon(id: u64) -> Read<(Logon, Option<Vec<u8>>)> {
        let ask = function("secur32.dll", c"LsaGetLogonSessionData")?;
        let free = function("secur32.dll", c"LsaFreeReturnBuffer")?;
        // SAFETY: the documented signatures of these exports.
        let (ask, free) = unsafe {
            (
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*const u64, *mut *mut Session) -> i32,
                >(ask),
                transmute::<*const c_void, unsafe extern "system" fn(*mut c_void) -> i32>(free),
            )
        };
        let mut data: *mut Session = null_mut();
        // SAFETY: a LUID and a writable pointer.
        let status = unsafe { ask(&id, &mut data) };
        if status < 0 {
            return Err(error(status));
        }
        if data.is_null() {
            return Err(INVALID_PARAMETER);
        }
        // SAFETY: Windows returned a complete structure, which is copied
        // before it is freed.
        unsafe {
            let s = &*data;
            let text = |t: &Text| match t.data.is_null() {
                true => String::new(),
                false => String::from_utf16_lossy(std::slice::from_raw_parts(
                    t.data,
                    usize::from(t.length) / 2,
                )),
            };
            let out = Logon {
                user: text(&s.user),
                domain: text(&s.domain),
                package: text(&s.package),
                kind: s.kind,
                time: s.time,
            };
            let sid = sid_bytes(s.sid);
            free(data.cast());
            Ok((out, sid))
        }
    }

    fn token(process: H) -> Read<Token> {
        let mut raw = null_mut();
        // SAFETY: a live process and TOKEN_QUERY.
        if unsafe { OpenProcessToken(process, 8, &mut raw) } == 0 {
            return Err(last());
        }
        let token = Handle(raw);
        let machine = machine_sid();
        let machine = machine.as_deref();
        let logon_id = token_part(&token, 10).and_then(|d| {
            let (low, high) = (d.half(8), d.half(12));
            let (Some(low), Some(high)) = (low, high) else {
                return Err(INVALID_PARAMETER);
            };
            Ok(u64::from(high) << 32 | u64::from(low))
        });
        let session = logon_id.and_then(logon);
        let user = token_part(&token, 1).and_then(|d| {
            let sid = d.sid(0).ok_or(INVALID_PARAMETER)?;
            let mut user = described(sid, 0, machine);
            // The logon session knows its own user without a network request.
            if let (None, Ok((logon, Some(own)))) = (&user.name, &session)
                && own == sid
            {
                user.name = Some(match logon.domain.is_empty() {
                    true => logon.user.clone(),
                    false => format!(r"{}\{}", logon.domain, logon.user),
                });
            }
            Ok(user)
        });
        let groups = token_part(&token, 2).and_then(|d| {
            let count = d.half(0).ok_or(INVALID_PARAMETER)? as usize;
            (0..count)
                .map(|i| {
                    let at = WORD + 2 * WORD * i;
                    let sid = d.sid(at)?;
                    Some(described(sid, d.half(at + WORD)?, machine))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(INVALID_PARAMETER)
        });
        let privileges = token_part(&token, 3).and_then(|d| {
            let count = d.half(0).ok_or(INVALID_PARAMETER)? as usize;
            (0..count)
                .map(|i| {
                    let at = 4 + 12 * i;
                    let id = [d.half(at)?, d.half(at + 4)?];
                    Some((privilege(id), d.half(at + 8)?))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(INVALID_PARAMETER)
        });
        let integrity = token_part(&token, 25).and_then(|d| {
            let sid = d.sid(0).ok_or(INVALID_PARAMETER)?;
            let rid = sid.last_chunk::<4>().ok_or(INVALID_PARAMETER)?;
            Ok(u32::from_le_bytes(*rid))
        });
        Ok(Token {
            user,
            groups,
            privileges,
            logon_id,
            logon: session.map(|(logon, _)| logon),
            session: number(&token, 12),
            elevation: number(&token, 18),
            elevated: number(&token, 20),
            virtualized: number(&token, 24),
            integrity,
            ui_access: number(&token, 26),
            container: number(&token, 29),
        })
    }

    fn privilege(id: [u32; 2]) -> String {
        let mut out = [0u16; 128];
        let mut count = 128;
        // SAFETY: a LUID and a writable buffer of the stated size.
        match unsafe { LookupPrivilegeNameW(null(), &id, out.as_mut_ptr(), &mut count) } {
            0 => format!("Privilege {}", id[0]),
            _ => units(&out),
        }
    }

    /// Start address and name of each thread, in the order of `threads`.
    pub fn starts(pid: u32, threads: &[u32]) -> Read<Vec<Start>> {
        let (process, _) = open(pid, query_right())?;
        let width = same_width(&process);
        Ok(threads.iter().map(|tid| start(pid, *tid, width)).collect())
    }

    fn start(pid: u32, tid: u32, width: Read<()>) -> Start {
        let limited = if query_right() == 0x1000 { 0x800 } else { 0x40 };
        // SAFETY: THREAD_QUERY_INFORMATION, or its limited form, for one TID.
        let open = |right| match unsafe { OpenThread(right, 0, tid) } {
            h if h.is_null() => Err(last()),
            h => Ok(Handle(h)),
        };
        let full = open(0x40);
        let refused = full.as_ref().err().copied();
        let mut out = Start {
            address: Err(refused.unwrap_or(INVALID_PARAMETER)),
            name: None,
        };
        let Ok(thread) = full.or_else(|_| open(limited)) else {
            return out;
        };
        // A thread ID can be used again.
        if owner(&thread).is_ok_and(|(process, _)| process != pid) {
            out.address = Err(INVALID_PARAMETER);
            return out;
        }
        if refused.is_none() {
            let mut address = 0usize;
            // SAFETY: ThreadQuerySetWin32StartAddress writes one pointer.
            let status = unsafe {
                NtQueryInformationThread(
                    thread.0,
                    9,
                    (&raw mut address).cast(),
                    WORD as u32,
                    null_mut(),
                )
            };
            out.address = match (width, status) {
                (Err(code), _) => Err(code),
                (_, ..0) => Err(error(status)),
                _ => Ok(address as u64),
            };
        }
        let mut data = Data::new(2048);
        let (mut used, size) = (0, data.size());
        // SAFETY: ThreadNameInformation writes at most this size.
        let status = unsafe { NtQueryInformationThread(thread.0, 38, data.out(), size, &mut used) };
        if status >= 0 {
            data.used = size as usize;
            out.name = data
                .text(0)
                .filter(|t| !t.is_empty())
                .map(|t| String::from_utf16_lossy(&t));
        }
        out
    }

    /// Native names of the drives with a letter.
    struct Drives(Vec<(String, char)>);
    impl Drives {
        fn read() -> Self {
            // SAFETY: no input.
            let present = unsafe { GetLogicalDrives() };
            let mut out = Vec::new();
            for index in (0..26u8).filter(|i| present >> i & 1 != 0) {
                let letter = char::from(b'A' + index);
                let name = [letter as u16, u16::from(b':'), 0];
                let mut target = [0u16; 1024];
                // SAFETY: a null-terminated name and a writable buffer.
                if unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), 1024) } != 0 {
                    out.push((units(&target), letter));
                }
            }
            Self(out)
        }
        fn path(&self, native: &[u16]) -> String {
            let text = String::from_utf16_lossy(native);
            for (device, letter) in &self.0 {
                if let Some(rest) = text.strip_prefix(device.as_str())
                    && (rest.is_empty() || rest.starts_with('\\'))
                {
                    return format!("{letter}:{rest}");
                }
            }
            for start in [r"\Device\Mup\", r"\Device\LanmanRedirector\"] {
                if let Some(mut rest) = text.strip_prefix(start) {
                    while rest.starts_with(';') {
                        rest = rest.split_once('\\').map_or("", |(_, rest)| rest);
                    }
                    return format!(r"\\{rest}");
                }
            }
            text
        }
    }

    pub(crate) fn object(handle: &Handle, class: u32, data: &mut Data) -> Read<Vec<u16>> {
        let size = data.size();
        // SAFETY: a live handle and a writable buffer of this size.
        let status = unsafe { NtQueryObject(handle.0, class, data.out(), size, null_mut()) };
        if status < 0 {
            return Err(error(status));
        }
        data.used = size as usize;
        data.text(0).ok_or(INVALID_PARAMETER)
    }

    pub(crate) fn duplicate(process: &Handle, value: u64, access: u32) -> Read<Handle> {
        let mut out = null_mut();
        // SAFETY: a copy into this process. The source handle stays open.
        let ok = unsafe {
            DuplicateHandle(
                process.0,
                value as usize as H,
                GetCurrentProcess(),
                &mut out,
                access,
                0,
                0,
            )
        };
        if ok == 0 {
            Err(last())
        } else {
            Ok(Handle(out))
        }
    }

    struct Moved(Handle);
    // SAFETY: a kernel handle belongs to the process, not to a thread.
    unsafe impl Send for Moved {}

    /// Threads that wait for a driver that does not answer.
    static WAITING: Mutex<Vec<Weak<()>>> = Mutex::new(Vec::new());
    /// PID, creation time and value of handles that gave no answer.
    static SILENT: Mutex<BTreeSet<(u32, u64, u64)>> = Mutex::new(BTreeSet::new());

    fn waiting() -> usize {
        let mut list = WAITING.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.strong_count() != 0);
        list.len()
    }

    /// A thread that asks files for their names. A pipe with a pending read
    /// can hold the question, so the thread is left behind when it is late.
    struct Asker {
        to: Sender<Moved>,
        from: Receiver<Read<Vec<u16>>>,
        alive: Weak<()>,
    }
    impl Asker {
        fn new() -> Read<Self> {
            let (to, questions) = channel::<Moved>();
            let (answers, from) = channel();
            let life = Arc::new(());
            let alive = Arc::downgrade(&life);
            std::thread::Builder::new()
                .stack_size(128 << 10)
                .spawn(move || {
                    let _life = life;
                    let mut data = Data::new(NAME);
                    for Moved(handle) in questions {
                        let answer = object(&handle, 1, &mut data);
                        drop(handle);
                        if answers.send(answer).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|e| e.raw_os_error().unwrap_or_default() as u32)?;
            Ok(Self { to, from, alive })
        }
    }

    fn file_name(
        asker: &mut Option<Asker>,
        handle: Handle,
        id: (u32, u64, u64),
        drives: &Drives,
        max_silent: usize,
    ) -> Name {
        let silent = || SILENT.lock().unwrap_or_else(|e| e.into_inner());
        if silent().contains(&id) {
            return Name::Silent;
        }
        if asker.is_none() {
            if waiting() >= max_silent {
                return Name::NotAsked;
            }
            *asker = match Asker::new() {
                Ok(new) => Some(new),
                Err(code) => return Name::Failed(code),
            };
        }
        let Some(now) = asker.as_ref() else {
            return Name::NotAsked;
        };
        let answer = match now.to.send(Moved(handle)) {
            Ok(()) => now.from.recv_timeout(ANSWER).ok(),
            Err(_) => None,
        };
        match answer {
            Some(Ok(text)) if text.is_empty() => Name::None,
            Some(Ok(text)) => Name::Text(drives.path(&text)),
            Some(Err(code)) => Name::Failed(code),
            None => {
                let mut list = WAITING.lock().unwrap_or_else(|e| e.into_inner());
                list.push(now.alive.clone());
                drop(list);
                let mut list = silent();
                if list.len() >= 4096 {
                    list.clear();
                }
                list.insert(id);
                drop(list);
                *asker = None;
                Name::Silent
            }
        }
    }

    pub(crate) fn table() -> Read<Data> {
        let mut size = 4 << 20;
        while size <= 256 << 20 {
            let mut data = Data::new(size);
            let mut used = 0;
            // SAFETY: SystemExtendedHandleInformation writes at most `size`.
            let status =
                unsafe { NtQuerySystemInformation(64, data.out(), size as u32, &mut used) };
            if status >= 0 {
                data.used = size;
                return Ok(data);
            }
            if status != LENGTH_MISMATCH {
                return Err(error(status));
            }
            size *= 2;
        }
        Err(error(LENGTH_MISMATCH))
    }

    /// Types without a handle that can be copied are named only here.
    pub(crate) fn all_kinds() -> Option<BTreeMap<u16, String>> {
        let mut data = Data::new(1 << 18);
        let size = data.size();
        // SAFETY: ObjectTypesInformation takes no object and writes at most `size`.
        let status = unsafe { NtQueryObject(null_mut(), 3, data.out(), size, null_mut()) };
        if status < 0 {
            return None;
        }
        data.used = size as usize;
        let version = crate::os_version_fields();
        let part = |at: usize| u32::from_le_bytes(version[at..at + 4].try_into().unwrap());
        super::kinds(data.bytes(), WORD, (part(4), part(8)))
    }

    /// What the handles of several processes have in common.
    struct Names {
        kinds: BTreeMap<u16, String>,
        asker: Option<Asker>,
        data: Data,
        drives: Drives,
        max_silent: usize,
    }

    pub fn handles(pid: u32) -> Read<Handles> {
        let (_process, _) = open(pid, query_right())?;
        let all = entries(table()?.bytes(), WORD).ok_or(INVALID_PARAMETER)?;
        let own = all.into_iter().filter(|(of, _)| *of == u64::from(pid));
        Names::new(MAX_SILENT).describe(pid, own.map(|(_, entry)| entry).collect())
    }

    /// Handles of every other process, from one list, until `go` returns false.
    pub fn all_handles(go: &mut dyn FnMut(u32, Read<Handles>) -> bool) -> Read<()> {
        let mut all = BTreeMap::<u32, Vec<Entry>>::new();
        for (pid, entry) in entries(table()?.bytes(), WORD).ok_or(INVALID_PARAMETER)? {
            all.entry(pid as u32).or_default().push(entry);
        }
        // SAFETY: no input.
        all.remove(&unsafe { GetCurrentProcessId() });
        let mut names = Names::new(MAX_SILENT_IN_ALL);
        for (pid, list) in all {
            if !go(pid, names.describe(pid, list)) {
                break;
            }
        }
        Ok(())
    }

    impl Names {
        fn new(max_silent: usize) -> Self {
            Self {
                kinds: all_kinds().unwrap_or_default(),
                asker: None,
                data: Data::new(NAME),
                drives: Drives::read(),
                max_silent,
            }
        }

        fn describe(&mut self, pid: u32, list: Vec<Entry>) -> Read<Handles> {
            let (process, created) = open(pid, query_right())?;
            let source = open(pid, 0x40).map(|(process, _)| process);
            let mut rows = Vec::with_capacity(list.len());
            for entry in list {
                let name = match &source {
                    Ok(source) => self.name(source, &entry, (pid, created)),
                    Err(_) => Name::None,
                };
                rows.push((entry, name));
            }
            running(&process)?;
            Ok(Handles {
                created,
                rows,
                kinds: self.kinds.clone(),
                opened: source.map(|_| ()),
            })
        }

        fn name(&mut self, source: &Handle, entry: &Entry, (pid, created): (u32, u64)) -> Name {
            let copy = match duplicate(source, entry.value, 0) {
                Ok(copy) => copy,
                Err(code) => return Name::Failed(code),
            };
            if let std::collections::btree_map::Entry::Vacant(free) = self.kinds.entry(entry.kind)
                && let Ok(kind) = object(&copy, 2, &mut self.data)
            {
                free.insert(String::from_utf16_lossy(&kind));
            }
            match self.kinds.get(&entry.kind).map_or("", String::as_str) {
                "File" => {
                    let old = query_right() == 0x400;
                    // Rights of pipe handles whose name question cannot be ended.
                    if old && matches!(entry.access, 0x12_019F | 0x1A_019F | 0x12_0189 | 0x10_0000)
                    {
                        return Name::CanBlock;
                    }
                    let id = (pid, created, entry.value);
                    file_name(&mut self.asker, copy, id, &self.drives, self.max_silent)
                }
                "Process" => match duplicate(source, entry.value, query_right()) {
                    // SAFETY: a live process handle with the query right.
                    Ok(copy) => match unsafe { GetProcessId(copy.0) } {
                        0 => Name::Failed(last()),
                        pid => Name::Process(pid),
                    },
                    Err(code) => Name::Failed(code),
                },
                "Thread" => {
                    let right = if query_right() == 0x1000 { 0x800 } else { 0x40 };
                    match duplicate(source, entry.value, right).and_then(|copy| owner(&copy)) {
                        Ok((pid, tid)) => Name::Thread(pid, tid),
                        Err(code) => Name::Failed(code),
                    }
                }
                _ => match object(&copy, 1, &mut self.data) {
                    Ok(text) if text.is_empty() => Name::None,
                    Ok(text) => Name::Text(self.drives.path(&text)),
                    Err(code) => Name::Failed(code),
                },
            }
        }
    }

    /// Process and thread ID behind a thread handle.
    pub(crate) fn owner(thread: &Handle) -> Read<(u32, u32)> {
        // THREAD_BASIC_INFORMATION. Windows accepts no other size.
        const SIZE: usize = if WORD == 8 { 48 } else { 28 };
        let mut data = Data::new(SIZE);
        // SAFETY: a live thread and a writable buffer of this size.
        let status =
            unsafe { NtQueryInformationThread(thread.0, 0, data.out(), SIZE as u32, null_mut()) };
        if status < 0 {
            return Err(error(status));
        }
        data.used = SIZE;
        let id = |at| data.word(at * WORD).unwrap_or_default() as u32;
        Ok((id(2), id(3)))
    }

    pub fn regions(pid: u32) -> Read<(u64, Vec<Region>)> {
        let (process, created) = open(pid, 0x400)?;
        same_width(&process)?;
        let drives = Drives::read();
        let mut names = Data::new(NAME);
        let mut out = Vec::new();
        let mut at = 0usize;
        loop {
            // SAFETY: a plain structure of integers, valid when zeroed.
            let mut block: Block = unsafe { std::mem::zeroed() };
            // SAFETY: a live process and a writable structure. Only the map
            // is read, not the memory.
            let got = unsafe { VirtualQueryEx(process.0, at as _, &mut block, size_of::<Block>()) };
            if got == 0 {
                let code = last();
                // The address after the last region ends the map.
                if code != INVALID_PARAMETER || out.is_empty() {
                    return Err(code);
                }
                break;
            }
            if block.state != 0x1_0000 {
                if out.len() == MAX_REGIONS {
                    return Err(NOT_SUPPORTED);
                }
                // Mapped files and programs.
                let file = matches!(block.kind, 0x4_0000 | 0x100_0000)
                    .then(|| mapped(&process, block.base, &mut names))
                    .flatten()
                    .map(|text| drives.path(&text));
                out.push(Region {
                    base: block.base as u64,
                    size: block.size as u64,
                    allocation: block.allocation as u64,
                    state: block.state,
                    protect: block.protect,
                    kind: block.kind,
                    file,
                });
            }
            match block.base.checked_add(block.size) {
                Some(next) if next > at => at = next,
                _ => break,
            }
        }
        running(&process)?;
        Ok((created, out))
    }

    fn mapped(process: &Handle, at: usize, data: &mut Data) -> Option<Vec<u16>> {
        let size = data.size() as usize;
        let mut used = 0;
        // SAFETY: MemoryMappedFilenameInformation writes at most this size.
        let status =
            unsafe { NtQueryVirtualMemory(process.0, at as _, 2, data.out(), size, &mut used) };
        if status < 0 {
            return None;
        }
        data.used = size;
        data.text(0).filter(|t| !t.is_empty())
    }

    struct Search {
        pid: u32,
        text: Option<unsafe extern "system" fn(H, *mut u16, i32) -> i32>,
        found: Vec<Window>,
    }

    pub fn windows(pid: u32) -> Read<(u64, Vec<Window>)> {
        let (process, created) = open(pid, query_right())?;
        // Reads the title that Windows keeps. It never sends a message.
        let text = function("user32.dll", c"InternalGetWindowText")
            .ok()
            // SAFETY: the documented signature of this export.
            .map(|f| unsafe { transmute(f) });
        let mut search = Search {
            pid,
            text,
            found: Vec::new(),
        };
        // SAFETY: the callback runs only during this call.
        unsafe {
            SetLastError(0);
            if EnumWindows(each, (&raw mut search) as isize) == 0 && last() != 0 {
                return Err(last());
            }
        }
        running(&process)?;
        Ok((created, search.found))
    }

    unsafe extern "system" fn each(window: H, search: isize) -> i32 {
        // SAFETY: the address given to EnumWindows, used by this thread only.
        let search = unsafe { &mut *(search as *mut Search) };
        let mut pid = 0;
        // SAFETY: a window handle may be stale; the functions then fail.
        let thread = unsafe { GetWindowThreadProcessId(window, &mut pid) };
        if thread == 0 || pid != search.pid {
            return 1;
        }
        let (mut title, mut class) = ([0u16; 512], [0u16; 260]);
        // SAFETY: writable buffers of the stated sizes.
        let visible = unsafe {
            if let Some(text) = search.text {
                text(window, title.as_mut_ptr(), 512);
            }
            GetClassNameW(window, class.as_mut_ptr(), 260);
            IsWindowVisible(window) != 0
        };
        search.found.push(Window {
            handle: window as usize as u64,
            thread,
            title: units(&title),
            class: units(&class),
            visible,
        });
        i32::from(search.found.len() < MAX_WINDOWS)
    }

    /// Processes that have the file or folder open, without this one.
    pub fn holders(path: &str) -> Read<Vec<u32>> {
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        // SAFETY: only the attributes, shared with everyone, without a recall
        // of a file that is kept in the cloud.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x80,
                7,
                null(),
                3,
                0x0200_0000 | 0x0010_0000,
                null_mut(),
            )
        };
        if raw as isize == -1 {
            return Err(last());
        }
        let file = Handle(raw);
        let mut size = 4096;
        while size <= 4 << 20 {
            let mut data = Data::new(size);
            let mut io = [0; 2];
            // SAFETY: FileProcessIdsUsingFileInformation writes at most `size`.
            let status =
                unsafe { NtQueryInformationFile(file.0, &mut io, data.out(), size as u32, 47) };
            if status == LENGTH_MISMATCH {
                size *= 4;
                continue;
            }
            if status < 0 {
                return Err(error(status));
            }
            data.used = size;
            let count = data.half(0).unwrap_or_default() as usize;
            // SAFETY: no input.
            let own = unsafe { GetCurrentProcessId() };
            let mut out: Vec<u32> = (0..count)
                .map(|i| data.word(WORD * (i + 1)).map(|pid| pid as u32))
                .collect::<Option<_>>()
                .ok_or(INVALID_PARAMETER)?;
            out.sort_unstable();
            out.dedup();
            out.retain(|pid| *pid != own);
            return Ok(out);
        }
        Err(error(LENGTH_MISMATCH))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(authority: u8, parts: &[u32]) -> Vec<u8> {
        let mut out = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, authority];
        parts.iter().for_each(|p| out.extend(p.to_le_bytes()));
        out
    }

    #[test]
    fn only_accounts_that_this_computer_knows_are_looked_up() {
        let machine = sid(5, &[21, 1, 2, 3]);
        let ours = |s: &[u8]| named_locally(s, Some(&machine));
        for (authority, parts) in [
            (5, &[18][..]),
            (5, &[32, 544]),
            (1, &[0]),
            (16, &[0x3000]),
            (5, &[80, 1, 2, 3, 4, 5]),
            (15, &[2, 1]),
            (5, &[21, 1, 2, 3, 1001]),
        ] {
            assert!(ours(&sid(authority, parts)), "{authority} {parts:?}");
        }
        for (authority, parts) in [
            (5, &[21, 1, 2, 4, 1001][..]),
            (5, &[21, 1, 2, 3]),
            (5, &[5, 0, 700]),
            (12, &[1, 7, 8, 9, 10]),
            (15, &[3, 1024, 5, 6, 7]),
        ] {
            assert!(!ours(&sid(authority, parts)), "{authority} {parts:?}");
        }
        assert!(!named_locally(&sid(5, &[21, 1, 2, 3, 500]), None));
        assert!(!named_locally(&[1, 0, 0], None));
    }

    #[test]
    fn type_names_are_numbered_as_the_system_numbers_them() {
        for word in [4usize, 8] {
            let mut table = vec![0; word];
            table[0] = 2;
            for (name, number) in [("Type", 2u8), ("Directory", 7)] {
                let at = table.len();
                table.resize(at + 2 * word + 88, 0);
                table[at] = name.len() as u8 * 2;
                table[at + 2] = name.len() as u8 * 2 + 2;
                table[at + 2 * word + 74] = number;
                table.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                table.resize(table.len().next_multiple_of(word), 0);
            }
            let read = |version| kinds(&table, word, version).unwrap();
            let named = |a, b| [(a, "Type".to_owned()), (b, "Directory".to_owned())].into();
            assert_eq!(read((5, 1)), named(1, 2));
            assert_eq!(read((6, 1)), named(2, 3));
            assert_eq!(read((10, 0)), named(2, 7));
            assert_eq!(kinds(&table[..table.len() - 24], word, (10, 0)), None);
        }
    }

    #[test]
    fn handles_of_one_process_are_read_in_both_widths() {
        for word in [4usize, 8] {
            let mut table = Vec::new();
            let mut put = |v: u64, n: usize| table.extend_from_slice(&v.to_le_bytes()[..n]);
            put(2, word);
            put(0, word);
            for (pid, value) in [(8u64, 0x44u64), (700, 0x1F4)] {
                put(0x8000_1000, word);
                put(pid, word);
                put(value, word);
                put(0x12_019F, 4);
                put(0, 2);
                put(37, 2);
                put(2, 4);
                put(0, 4);
            }
            let rows = entries(&table, word).unwrap();
            let row = Entry {
                value: 0x1F4,
                access: 0x12_019F,
                attributes: 2,
                kind: 37,
            };
            assert_eq!((rows.len(), rows[0].0), (2, 8));
            assert_eq!(rows[1], (700, row));
            assert!(entries(&table[..table.len() - 1], word).is_none());
        }
    }
}
