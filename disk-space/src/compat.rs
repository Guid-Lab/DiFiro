//! One program for every Windows since XP. Functions that newer Windows
//! versions added are looked up at run time: the system function is used when
//! it exists, else the replacement below. The definitions carry the system
//! names, so they also serve the calls of the Rust standard library.
use std::{
    ffi::{CStr, c_void},
    mem::{size_of, transmute},
    ptr::{addr_of, addr_of_mut, null, null_mut},
    sync::atomic::{
        AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::*,
    },
};

type H = *mut c_void;

#[repr(C)]
struct Text {
    length: u16,
    capacity: u16,
    data: *mut u16,
}
#[repr(C)]
struct Attributes {
    length: u32,
    root: H,
    name: *const Text,
    flags: u32,
    security: H,
    quality: H,
}
#[repr(C)]
#[derive(Default)]
struct Io {
    status: usize,
    information: usize,
}

const _: () = {
    assert!(size_of::<Text>() == 2 * size_of::<usize>());
    assert!(size_of::<Attributes>() == 6 * size_of::<usize>());
    assert!(size_of::<Io>() == 2 * size_of::<usize>());
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> H;
    fn LoadLibraryExW(name: *const u16, file: H, flags: u32) -> H;
    fn GetProcAddress(module: H, name: *const std::ffi::c_char) -> *const c_void;
    fn GetSystemDirectoryW(out: *mut u16, size: u32) -> u32;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn GetSystemTimeAsFileTime(out: *mut u64);
    fn GetTickCount() -> u32;
    fn SetErrorMode(mode: u32) -> u32;
    fn GetLogicalDrives() -> u32;
    fn QueryDosDeviceW(name: *const u16, out: *mut u16, count: u32) -> u32;
    fn GetLongPathNameW(short: *const u16, long: *mut u16, count: u32) -> u32;
    fn CreateEventW(security: *const c_void, manual: i32, set: i32, name: *const u16) -> H;
    fn SetEvent(event: H) -> i32;
    fn WaitForSingleObject(handle: H, timeout: u32) -> u32;
    fn CloseHandle(handle: H) -> i32;
    fn Sleep(milliseconds: u32);
}
// The programs take these libraries from here: a library that the linker meets
// before this crate would win over the replacements below.
#[link(name = "user32")]
unsafe extern "system" {}
#[link(name = "shell32")]
unsafe extern "system" {}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlNtStatusToDosError(status: i32) -> u32;
    fn RtlUpcaseUnicodeChar(unit: u16) -> u16;
    fn NtOpenFile(
        out: *mut H,
        access: u32,
        attributes: *const Attributes,
        io: *mut Io,
        share: u32,
        options: u32,
    ) -> i32;
    fn NtQueryInformationFile(file: H, io: *mut Io, out: *mut c_void, size: u32, class: u32)
    -> i32;
    fn NtSetInformationFile(
        file: H,
        io: *mut Io,
        data: *const c_void,
        size: u32,
        class: u32,
    ) -> i32;
    fn NtQueryDirectoryFile(
        file: H,
        event: H,
        apc: *const c_void,
        context: *const c_void,
        io: *mut Io,
        out: *mut c_void,
        size: u32,
        class: u32,
        single: u8,
        name: *const Text,
        restart: u8,
    ) -> i32;
    fn NtQueryVolumeInformationFile(
        file: H,
        io: *mut Io,
        out: *mut c_void,
        size: u32,
        class: u32,
    ) -> i32;
    fn NtQueryObject(object: H, class: u32, out: *mut c_void, size: u32, used: *mut u32) -> i32;
    fn NtQuerySystemInformation(class: u32, out: *mut c_void, size: u32, used: *mut u32) -> i32;
    fn NtQueryInformationProcess(
        process: H,
        class: u32,
        out: *mut c_void,
        size: u32,
        used: *mut u32,
    ) -> i32;
}

const INVALID_PARAMETER: u32 = 87;
const CALL_NOT_IMPLEMENTED: u32 = 120;
const INSUFFICIENT_BUFFER: u32 = 122;
const TIMEOUT: u32 = 1460;

/// A system library by its base name, only from the system directory. Library
/// search flags of newer Windows are not used: XP ignores them and would look
/// in the folder of the program first.
pub(crate) fn library(name: &str) -> H {
    const ALTERED_SEARCH_PATH: u32 = 8;
    let mut path = [0u16; 300];
    // SAFETY: the buffer is writable for the stated size.
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), 260) } as usize;
    if length == 0 || length + name.len() + 2 > path.len() {
        return null_mut();
    }
    path[length] = b'\\'.into();
    for (to, from) in path[length + 1..].iter_mut().zip(name.bytes()) {
        *to = from.into();
    }
    path[length + 1 + name.len()] = 0;
    // SAFETY: a null-terminated full path; the module is never released.
    unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), ALTERED_SEARCH_PATH) }
}

/// The same loader for the programs: null when this Windows has no such library.
pub fn system_library(name: &str) -> *mut c_void {
    library(name)
}

/// The least right to query a process. Windows before Vista has only the
/// full query right.
pub(crate) fn query_right() -> u32 {
    static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
    let limited = find(&SLOT, loaded, "kernel32.dll", c"QueryFullProcessImageNameW");
    if limited.is_some() { 0x1000 } else { 0x400 }
}

/// The function that `since_start` reads on this Windows.
pub fn uptime_source() -> &'static str {
    static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
    if find(&SLOT, loaded, "kernel32.dll", c"GetTickCount64").is_some() {
        "GetTickCount64"
    } else {
        "NtQuerySystemInformation(SystemTimeOfDayInformation)"
    }
}

/// An exported function of a loaded module, or null.
pub(crate) fn export(module: H, name: &CStr) -> *const c_void {
    // SAFETY: a module that is never freed and a null-terminated name.
    unsafe { GetProcAddress(module, name.as_ptr()) }
}

/// A library that Windows itself always loads. No loader lock is taken for
/// longer than the lookup, so this also serves the synchronisation functions.
fn loaded(name: &str) -> H {
    let mut wide = [0u16; 32];
    for (to, from) in wide[..31].iter_mut().zip(name.bytes()) {
        *to = from.into();
    }
    // SAFETY: a null-terminated name.
    unsafe { GetModuleHandleW(wide.as_ptr()) }
}

const UNKNOWN: usize = 0;
const ABSENT: usize = 1;

fn find(slot: &AtomicUsize, from: fn(&str) -> H, dll: &str, name: &CStr) -> Option<usize> {
    let mut address = slot.load(Acquire);
    if address == UNKNOWN {
        // SAFETY: the last error of the caller is kept; the name is terminated.
        unsafe {
            let error = GetLastError();
            let module = from(dll);
            address = if module.is_null() {
                ABSENT
            } else {
                (GetProcAddress(module, name.as_ptr()) as usize).max(ABSENT)
            };
            SetLastError(error);
        }
        slot.store(address, Release);
    }
    (address != ABSENT).then_some(address)
}

macro_rules! late {
    ($from:ident $dll:literal; $(
        fn $name:ident($($arg:ident: $kind:ty),* $(,)?) $(-> $ret:ty)? $old:block
    )*) => {$(
        #[unsafe(no_mangle)]
        unsafe extern "system" fn $name($($arg: $kind),*) $(-> $ret)? {
            static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
            const NAME: &CStr = match CStr::from_bytes_with_nul(
                concat!(stringify!($name), "\0").as_bytes(),
            ) {
                Ok(name) => name,
                Err(_) => panic!(),
            };
            if let Some(address) = find(&SLOT, $from, $dll, NAME) {
                // SAFETY: the exported function has exactly this signature.
                let call: unsafe extern "system" fn($($kind),*) $(-> $ret)? =
                    unsafe { transmute(address) };
                return unsafe { call($($arg),*) };
            }
            // SAFETY: the replacement has the contract of the function.
            #[allow(unused_unsafe)]
            unsafe { $old }
        }
    )*};
}

/// Whether this Windows has the precise clock (Windows 8 and later).
pub fn precise_clock() -> bool {
    static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
    find(
        &SLOT,
        loaded,
        "kernel32.dll",
        c"GetSystemTimePreciseAsFileTime",
    )
    .is_some()
}

unsafe fn refuse(code: u32) -> i32 {
    unsafe { SetLastError(code) };
    0
}

/// The Win32 result of a native call.
unsafe fn done(status: i32) -> i32 {
    if status >= 0 {
        1
    } else {
        unsafe { refuse(RtlNtStatusToDosError(status)) }
    }
}

late! { loaded "kernel32.dll";
    fn GetSystemTimePreciseAsFileTime(out: *mut u64) {
        GetSystemTimeAsFileTime(out)
    }
    fn GetTickCount64() -> u64 {
        const TIME_OF_DAY: u32 = 3;
        // Boot time, current time, zone bias, zone id: 100 ns units.
        let mut data = [0i64; 4];
        let status =
            NtQuerySystemInformation(TIME_OF_DAY, data.as_mut_ptr().cast(), 32, null_mut());
        match data[1].checked_sub(data[0]) {
            Some(up) if status >= 0 && up > 0 => up as u64 / 10_000,
            _ => GetTickCount().into(),
        }
    }
    fn SetThreadErrorMode(mode: u32, old: *mut u32) -> i32 {
        let before = SetErrorMode(mode);
        if !old.is_null() {
            old.write(before);
        }
        1
    }
    fn SetThreadStackGuarantee(_size: *mut u32) -> i32 {
        refuse(CALL_NOT_IMPLEMENTED)
    }
    fn CreateSymbolicLinkW(_link: *const u16, _target: *const u16, _flags: u32) -> u8 {
        refuse(CALL_NOT_IMPLEMENTED) as u8
    }
    fn CreateWaitableTimerExW(
        _security: *const c_void,
        _name: *const u16,
        _flags: u32,
        _access: u32,
    ) -> H {
        refuse(CALL_NOT_IMPLEMENTED);
        null_mut()
    }
    fn InitializeProcThreadAttributeList(
        _list: *mut c_void,
        _count: u32,
        _flags: u32,
        _size: *mut usize,
    ) -> i32 {
        refuse(CALL_NOT_IMPLEMENTED)
    }
    fn UpdateProcThreadAttribute(
        _list: *mut c_void,
        _flags: u32,
        _attribute: usize,
        _value: *const c_void,
        _size: usize,
        _previous: *mut c_void,
        _returned: *const usize,
    ) -> i32 {
        refuse(CALL_NOT_IMPLEMENTED)
    }
    fn DeleteProcThreadAttributeList(_list: *mut c_void) {}
    fn InitOnceBeginInitialize(
        once: *mut c_void,
        _flags: u32,
        pending: *mut i32,
        _context: *mut *mut c_void,
    ) -> i32 {
        let state = AtomicUsize::from_ptr(once.cast());
        loop {
            match state.compare_exchange(0, 1, AcqRel, Acquire) {
                Ok(_) => pending.write(1),
                Err(1) => {
                    Sleep(1);
                    continue;
                }
                Err(_) => pending.write(0),
            }
            return 1;
        }
    }
    fn InitOnceComplete(once: *mut c_void, flags: u32, _context: *mut c_void) -> i32 {
        const INIT_FAILED: u32 = 4;
        let state = if flags & INIT_FAILED == 0 { 2 } else { 0 };
        AtomicUsize::from_ptr(once.cast()).store(state, Release);
        1
    }
    fn CompareStringOrdinal(
        left: *const u16,
        left_count: i32,
        right: *const u16,
        right_count: i32,
        ignore_case: i32,
    ) -> i32 {
        const LESS: i32 = 1;
        if left.is_null() || right.is_null() || left_count < -1 || right_count < -1 {
            return refuse(INVALID_PARAMETER);
        }
        let fold = |unit| if ignore_case != 0 { RtlUpcaseUnicodeChar(unit) } else { unit };
        let order = units(left, left_count)
            .iter()
            .map(|u| fold(*u))
            .cmp(units(right, right_count).iter().map(|u| fold(*u)));
        LESS + 1 + order as i32
    }
    // The time zone reader reports this as unavailable, never as another API.
    fn GetDynamicTimeZoneInformation(_zone: *mut c_void) -> u32 {
        refuse(CALL_NOT_IMPLEMENTED);
        u32::MAX
    }
    fn GetFileInformationByHandleEx(file: H, class: i32, out: *mut c_void, size: u32) -> i32 {
        let mut io = Io::default();
        let status = match class {
            0 | 1 | 9 => {
                let class = [4, 5, 0, 0, 0, 0, 0, 0, 0, 35][class as usize];
                NtQueryInformationFile(file, &mut io, out, size, class)
            }
            // FileIdBothDirectoryInfo and its restarting form.
            10 | 11 => NtQueryDirectoryFile(
                file, null_mut(), null(), null(), &mut io, out, size, 37, 0, null(),
                u8::from(class == 11),
            ),
            _ => return refuse(INVALID_PARAMETER),
        };
        done(status)
    }
    fn SetFileInformationByHandle(file: H, class: i32, data: *const c_void, size: u32) -> i32 {
        let class = match class {
            0 => 4,
            4 => 13,
            5 => 19,
            6 => 20,
            _ => return refuse(INVALID_PARAMETER),
        };
        done(NtSetInformationFile(file, &mut Io::default(), data, size, class))
    }
    fn GetFinalPathNameByHandleW(file: H, out: *mut u16, count: u32, flags: u32) -> u32 {
        const OBJECT_NAME: u32 = 1;
        // Only VOLUME_NAME_DOS, which is what callers in this program ask for.
        if flags & 7 != 0 {
            return refuse(INVALID_PARAMETER) as u32;
        }
        let mut data = vec![0usize; 0x1_1000 / size_of::<usize>()];
        let size = (data.len() * size_of::<usize>()) as u32;
        let status =
            NtQueryObject(file, OBJECT_NAME, data.as_mut_ptr().cast(), size, null_mut());
        if status < 0 {
            return done(status) as u32;
        }
        let Some(path) = dos(text(data.as_ptr().cast())) else {
            return refuse(3) as u32;
        };
        give(&long(path), out, count, true)
    }
    fn QueryFullProcessImageNameW(process: H, flags: u32, out: *mut u16, count: *mut u32) -> i32 {
        const IMAGE_FILE_NAME: u32 = 27;
        let mut data = vec![0usize; 0x1_1000 / size_of::<usize>()];
        let size = (data.len() * size_of::<usize>()) as u32;
        let status = NtQueryInformationProcess(
            process, IMAGE_FILE_NAME, data.as_mut_ptr().cast(), size, null_mut(),
        );
        if status < 0 {
            return done(status);
        }
        let native = text(data.as_ptr().cast());
        let path = if flags & 1 != 0 {
            native.to_vec()
        } else {
            match dos(native) {
                // The Win32 form has no \\?\ prefix.
                Some(path) if path.starts_with(&PREFIX) && path.get(5) == Some(&(b':'.into())) => {
                    path[4..].to_vec()
                }
                Some(path) => path,
                None => return refuse(3),
            }
        };
        let room = count.read();
        if room as usize <= path.len() {
            return refuse(INSUFFICIENT_BUFFER);
        }
        count.write(give(&path, out, room, false));
        1
    }
    fn ReOpenFile(file: H, access: u32, share: u32, flags: u32) -> H {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const READ_ATTRIBUTES: u32 = 0x80;
        const SYNCHRONOUS: u32 = 0x20;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FOR_BACKUP: u32 = 0x4000;
        let name = Text { length: 0, capacity: 0, data: null_mut() };
        let attributes = Attributes {
            length: size_of::<Attributes>() as u32,
            root: file,
            name: &name,
            flags: 0,
            security: null_mut(),
            quality: null_mut(),
        };
        let mut out = null_mut();
        let status = NtOpenFile(
            &mut out,
            access | SYNCHRONIZE | READ_ATTRIBUTES,
            &attributes,
            &mut Io::default(),
            share,
            SYNCHRONOUS | FOR_BACKUP | (flags & OPEN_REPARSE_POINT),
        );
        if done(status) != 0 { out } else { -1isize as H }
    }
    fn GetVolumeInformationByHandleW(
        file: H,
        label: *mut u16,
        label_count: u32,
        serial: *mut u32,
        component: *mut u32,
        flags: *mut u32,
        system: *mut u16,
        system_count: u32,
    ) -> i32 {
        const VOLUME: u32 = 1;
        const ATTRIBUTE: u32 = 5;
        let mut io = Io::default();
        let mut data = [0u64; 80];
        let bytes = data.as_mut_ptr().cast::<u8>();
        // Creation time, serial, label bytes, object support; label at 18.
        let status = NtQueryVolumeInformationFile(file, &mut io, bytes.cast(), 640, VOLUME);
        if status < 0 {
            return done(status);
        }
        if !serial.is_null() {
            serial.write(bytes.add(8).cast::<u32>().read());
        }
        if !label.is_null() && !field(bytes, 12, 18, label, label_count) {
            return refuse(INSUFFICIENT_BUFFER);
        }
        // Flags, longest component, name bytes; name at 12.
        let status = NtQueryVolumeInformationFile(file, &mut io, bytes.cast(), 640, ATTRIBUTE);
        if status < 0 {
            return done(status);
        }
        if !flags.is_null() {
            flags.write(bytes.cast::<u32>().read());
        }
        if !component.is_null() {
            component.write(bytes.add(4).cast::<u32>().read());
        }
        if !system.is_null() && !field(bytes, 8, 12, system, system_count) {
            return refuse(INSUFFICIENT_BUFFER);
        }
        1
    }
}

late! { library "ws2_32.dll";
    fn GetHostNameW(_name: *mut u16, _count: i32) -> i32 {
        const NOT_SUPPORTED: u32 = 10045;
        refuse(NOT_SUPPORTED);
        -1
    }
}

const PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];

unsafe fn units<'a>(start: *const u16, count: i32) -> &'a [u16] {
    let length = usize::try_from(count).unwrap_or_else(|_| {
        // SAFETY: a count of -1 promises a null-terminated string.
        (0..).take_while(|i| unsafe { *start.add(*i) } != 0).count()
    });
    // SAFETY: the caller promises that many readable units.
    unsafe { std::slice::from_raw_parts(start, length) }
}

unsafe fn text<'a>(at: *const Text) -> &'a [u16] {
    // SAFETY: a UNICODE_STRING that the kernel filled, with its text behind it.
    unsafe {
        if (*at).data.is_null() {
            &[]
        } else {
            std::slice::from_raw_parts((*at).data, usize::from((*at).length) / 2)
        }
    }
}

/// Copies one name of a volume record of 640 bytes and terminates it.
unsafe fn field(record: *const u8, size_at: usize, at: usize, out: *mut u16, room: u32) -> bool {
    // SAFETY: both offsets are inside the record, the length is limited to it
    // and the output has the stated room.
    unsafe {
        let length = record.add(size_at).cast::<u32>().read() as usize / 2;
        if length >= room as usize || at + 2 * length > 640 {
            return false;
        }
        std::ptr::copy_nonoverlapping(record.add(at).cast::<u16>(), out, length);
        out.add(length).write(0);
        true
    }
}

/// The count without the terminator, or the needed count when `needed`.
unsafe fn give(path: &[u16], out: *mut u16, room: u32, needed: bool) -> u32 {
    if room as usize <= path.len() {
        return if needed { path.len() as u32 + 1 } else { 0 };
    }
    // SAFETY: the output has room for the path and its terminator.
    unsafe {
        std::ptr::copy_nonoverlapping(path.as_ptr(), out, path.len());
        out.add(path.len()).write(0);
    }
    path.len() as u32
}

/// `\Device\HarddiskVolume1\a` as `\\?\C:\a`, a redirector path as UNC.
fn dos(native: &[u16]) -> Option<Vec<u16>> {
    let wide = |s: &str| s.encode_utf16().collect::<Vec<_>>();
    let same = |a: &[u16], b: &[u16]| {
        a.len() == b.len()
            && a.iter().zip(b).all(|(a, b)| {
                // SAFETY: a plain value conversion.
                unsafe { RtlUpcaseUnicodeChar(*a) == RtlUpcaseUnicodeChar(*b) }
            })
    };
    let slash = u16::from(b'\\');
    for start in [r"\Device\LanmanRedirector\", r"\Device\Mup\"] {
        let start = wide(start);
        if native.len() > start.len() && same(&native[..start.len()], &start) {
            let mut rest = &native[start.len()..];
            while rest.first() == Some(&(b';'.into())) {
                rest = &rest[rest.iter().position(|u| *u == slash)? + 1..];
            }
            return Some([&wide(r"\\?\UNC\"), rest].concat());
        }
    }
    // SAFETY: no input.
    let drives = unsafe { GetLogicalDrives() };
    for index in (0..26u16).filter(|i| drives >> i & 1 != 0) {
        let name = [u16::from(b'A') + index, b':'.into(), 0];
        let mut target = [0u16; 1024];
        // SAFETY: a null-terminated name and a writable buffer.
        if unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), 1024) } == 0 {
            continue;
        }
        let length = target.iter().position(|u| *u == 0)?;
        if length != 0
            && native.len() >= length
            && same(&native[..length], &target[..length])
            && native.get(length).is_none_or(|u| *u == slash)
        {
            return Some([&PREFIX, &name[..2], &native[length..]].concat());
        }
    }
    None
}

/// The path with long names. A path that cannot be read again stays as it is.
fn long(mut path: Vec<u16>) -> Vec<u16> {
    path.push(0);
    let mut out = vec![0u16; 0x8000];
    // SAFETY: a null-terminated path and a writable buffer.
    let length = unsafe { GetLongPathNameW(path.as_ptr(), out.as_mut_ptr(), 0x8000) } as usize;
    if length == 0 || length >= out.len() {
        path.pop();
        return path;
    }
    out.truncate(length);
    out
}

/// Waiting threads of a Windows without WaitOnAddress. The record is on the
/// stack of its thread, which takes the lock again before the record ends.
struct Waiter {
    address: usize,
    event: H,
    next: *mut Waiter,
    queued: bool,
}
static LOCK: AtomicU32 = AtomicU32::new(0);
static FIRST: AtomicPtr<Waiter> = AtomicPtr::new(null_mut());

struct Locked;
fn lock() -> Locked {
    let mut tries = 0u32;
    while LOCK.compare_exchange(0, 1, SeqCst, Relaxed).is_err() {
        tries += 1;
        if tries > 64 {
            // SAFETY: lets a thread of any priority finish its short section.
            unsafe { Sleep(u32::from(tries > 128)) };
        } else {
            std::hint::spin_loop();
        }
    }
    Locked
}
impl Drop for Locked {
    fn drop(&mut self) {
        LOCK.store(0, SeqCst);
    }
}

/// Takes the matching waiters out of the list, oldest first.
unsafe fn unlink(_held: &Locked, mut found: impl FnMut(*mut Waiter) -> bool, all: bool) {
    let mut link = FIRST.as_ptr();
    // SAFETY: records in the list are live while the lock is held.
    unsafe {
        while !(*link).is_null() {
            let waiter = *link;
            if found(waiter) {
                *link = (*waiter).next;
                (*waiter).queued = false;
                if !all {
                    return;
                }
            } else {
                link = addr_of_mut!((*waiter).next);
            }
        }
    }
}

unsafe fn wake(address: *const c_void, all: bool) {
    let held = lock();
    // SAFETY: the event of a queued record is open while the lock is held.
    unsafe {
        unlink(
            &held,
            |w| (*w).address == address as usize && SetEvent((*w).event) != 0,
            all,
        )
    };
}

late! { loaded "kernelbase.dll";
    fn WaitOnAddress(
        address: *const c_void,
        compare: *const c_void,
        size: usize,
        timeout: u32,
    ) -> i32 {
        const WAIT_TIMEOUT: u32 = 258;
        let changed = || match size {
            1 => {
                AtomicU8::from_ptr(address as *mut u8).load(SeqCst) != compare.cast::<u8>().read()
            }
            2 => {
                AtomicU16::from_ptr(address as *mut u16).load(SeqCst)
                    != compare.cast::<u16>().read()
            }
            4 => {
                AtomicU32::from_ptr(address as *mut u32).load(SeqCst)
                    != compare.cast::<u32>().read()
            }
            _ => {
                AtomicU64::from_ptr(address as *mut u64).load(SeqCst)
                    != compare.cast::<u64>().read()
            }
        };
        if !matches!(size, 1 | 2 | 4 | 8) {
            return refuse(INVALID_PARAMETER);
        }
        let event = CreateEventW(null(), 0, 0, null());
        if event.is_null() {
            // A return without a wake is allowed; callers check the value.
            Sleep(1);
            return 1;
        }
        let mut waiter = Waiter {
            address: address as usize,
            event,
            next: null_mut(),
            queued: true,
        };
        let me = addr_of_mut!(waiter);
        {
            let _held = lock();
            if changed() {
                CloseHandle(event);
                return 1;
            }
            let mut link = FIRST.as_ptr();
            while !(*link).is_null() {
                link = addr_of_mut!((**link).next);
            }
            *link = me;
        }
        let result = WaitForSingleObject(event, timeout);
        let expired = {
            let held = lock();
            let queued = addr_of!((*me).queued).read_volatile();
            if queued {
                unlink(&held, |w| w == me, false);
            }
            queued && result == WAIT_TIMEOUT
        };
        CloseHandle(event);
        if expired { refuse(TIMEOUT) } else { 1 }
    }
    fn WakeByAddressSingle(address: *const c_void) {
        wake(address, false)
    }
    fn WakeByAddressAll(address: *const c_void) {
        wake(address, true)
    }
}

late! { library "bcryptprimitives.dll";
    fn ProcessPrng(out: *mut u8, size: usize) -> i32 {
        static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
        // RtlGenRandom, the system generator of Windows XP and later.
        let Some(address) = find(&SLOT, library, "advapi32.dll", c"SystemFunction036") else {
            return refuse(CALL_NOT_IMPLEMENTED);
        };
        let fill: unsafe extern "system" fn(*mut u8, u32) -> u8 = transmute(address);
        std::slice::from_raw_parts_mut(out, size)
            .chunks_mut(1 << 20)
            .all(|part| fill(part.as_mut_ptr(), part.len() as u32) != 0)
            .into()
    }
}

/// The standard library calls these through import pointers. The x86 compiler
/// adds one more underscore in front.
macro_rules! imported {
    ($($x86:literal $symbol:literal $name:ident: $kind:ty;)*) => {$(
        const _: () = {
            #[repr(transparent)]
            struct Import($kind);
            #[cfg_attr(target_arch = "x86", unsafe(export_name = $x86))]
            #[cfg_attr(not(target_arch = "x86"), unsafe(export_name = $symbol))]
            static IMPORT: Import = Import($name);
        };
    )*};
}
imported! {
    "_imp_WaitOnAddress" "__imp_WaitOnAddress" WaitOnAddress:
        unsafe extern "system" fn(*const c_void, *const c_void, usize, u32) -> i32;
    "_imp_WakeByAddressSingle" "__imp_WakeByAddressSingle" WakeByAddressSingle: unsafe extern "system" fn(*const c_void);
    "_imp_WakeByAddressAll" "__imp_WakeByAddressAll" WakeByAddressAll: unsafe extern "system" fn(*const c_void);
    "_imp_ProcessPrng" "__imp_ProcessPrng" ProcessPrng: unsafe extern "system" fn(*mut u8, usize) -> i32;
}

type FindFirst =
    unsafe extern "system" fn(*const u16, i32, *mut c_void, i32, *mut c_void, u32) -> H;

/// The standard library lists folders without short names. Windows before 7
/// refuses that level as an invalid parameter and gets the full one.
#[unsafe(no_mangle)]
unsafe extern "system" fn FindFirstFileExW(
    name: *const u16,
    level: i32,
    data: *mut c_void,
    search: i32,
    filter: *mut c_void,
    flags: u32,
) -> H {
    const STANDARD: i32 = 0;
    const BASIC: i32 = 1;
    const LARGE_FETCH: u32 = 2;
    const INVALID_HANDLE: H = usize::MAX as H;
    static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
    let Some(address) = find(&SLOT, loaded, "kernel32.dll", c"FindFirstFileExW") else {
        // SAFETY: only sets the last error.
        unsafe { refuse(CALL_NOT_IMPLEMENTED) };
        return INVALID_HANDLE;
    };
    // SAFETY: the system function has this signature; the arguments are those
    // of the caller, and both levels fill the same structure.
    unsafe {
        let call: FindFirst = transmute(address);
        let found = call(name, level, data, search, filter, flags);
        if found == INVALID_HANDLE && level == BASIC && GetLastError() == INVALID_PARAMETER {
            return call(name, STANDARD, data, search, filter, flags & !LARGE_FETCH);
        }
        found
    }
}

late! { library "version.dll";
    fn GetFileVersionInfoSizeExW(_flags: u32, path: *const u16, handle: *mut u32) -> u32 {
        static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
        let Some(address) = find(&SLOT, library, "version.dll", c"GetFileVersionInfoSizeW") else {
            return refuse(CALL_NOT_IMPLEMENTED) as u32;
        };
        let call: unsafe extern "system" fn(*const u16, *mut u32) -> u32 = transmute(address);
        call(path, handle)
    }
    fn GetFileVersionInfoExW(
        _flags: u32,
        path: *const u16,
        _handle: u32,
        size: u32,
        out: *mut c_void,
    ) -> i32 {
        static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
        let Some(address) = find(&SLOT, library, "version.dll", c"GetFileVersionInfoW") else {
            return refuse(CALL_NOT_IMPLEMENTED);
        };
        let call: unsafe extern "system" fn(*const u16, u32, u32, *mut c_void) -> i32 =
            transmute(address);
        call(path, 0, size, out)
    }
}

late! { library "version.dll";
    fn VerQueryValueW(
        _block: *const c_void,
        _name: *const u16,
        _value: *mut *mut c_void,
        _size: *mut u32,
    ) -> i32 {
        refuse(CALL_NOT_IMPLEMENTED)
    }
}

late! { loaded "user32.dll";
    fn ChangeWindowMessageFilterEx(_window: H, message: u32, action: u32, _status: H) -> i32 {
        static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
        // Vista filters for the whole process, XP does not filter at all.
        match find(&SLOT, loaded, "user32.dll", c"ChangeWindowMessageFilter") {
            Some(address) => {
                let call: unsafe extern "system" fn(u32, u32) -> i32 = transmute(address);
                call(message, action)
            }
            None => 1,
        }
    }
}

late! { library "shell32.dll";
    fn SHCreateItemFromParsingName(
        _name: *const u16,
        _context: *const c_void,
        _interface: *const c_void,
        _object: *mut *mut c_void,
    ) -> i32 {
        const NOT_IMPLEMENTED: i32 = 0x8000_4001_u32 as i32;
        NOT_IMPLEMENTED
    }
}

late! { library "cfgmgr32.dll";
    fn CM_Get_DevNode_PropertyW(
        node: u32,
        key: *const Key,
        kind: *mut u32,
        out: *mut u8,
        size: *mut u32,
        _flags: u32,
    ) -> u32 {
        const NO_SUCH_VALUE: u32 = 0x25;
        const FAILURE: u32 = 0x13;
        const DEVICE: [u8; 16] = [
            0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e, 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8,
            0x50, 0xe0,
        ];
        const REG_SZ: u32 = 1;
        const TYPE_STRING: u32 = 0x12;
        // Windows before Vista keeps no dates of a device here.
        let property = match (*key).pid {
            _ if (*key).group != DEVICE => return NO_SUCH_VALUE,
            2 => 0x1,
            6 => 0x5,
            9 => 0x8,
            13 => 0xc,
            14 => 0xd,
            15 => 0xe,
            _ => return NO_SUCH_VALUE,
        };
        static SLOT: AtomicUsize = AtomicUsize::new(UNKNOWN);
        const OLD: &CStr = c"CM_Get_DevNode_Registry_PropertyW";
        let Some(address) = find(&SLOT, library, "cfgmgr32.dll", OLD) else {
            return FAILURE;
        };
        let call: unsafe extern "system" fn(u32, u32, *mut u32, *mut u8, *mut u32, u32) -> u32 =
            transmute(address);
        let mut stored = 0;
        let code = call(node, property, &mut stored, out, size, 0);
        if code == 0 && stored != REG_SZ {
            return NO_SUCH_VALUE;
        }
        kind.write(TYPE_STRING);
        code
    }
}

#[repr(C)]
struct Key {
    group: [u8; 16],
    pid: u32,
}

/// Windows before Vista has no such event service: every call fails with
/// ERROR_CALL_NOT_IMPLEMENTED.
macro_rules! events {
    ($(fn $name:ident($($arg:ident: $kind:ty),*) -> $ret:ty;)*) => {
        late! { library "wevtapi.dll";
            $(fn $name($($arg: $kind),*) -> $ret {
                $(let _ = $arg;)*
                refuse(CALL_NOT_IMPLEMENTED) as $ret
            })*
        }
    };
}
events! {
    fn EvtClose(handle: H) -> i32;
    fn EvtOpenChannelEnum(session: H, flags: u32) -> H;
    fn EvtNextChannelPath(list: H, size: u32, path: *mut u16, used: *mut u32) -> i32;
    fn EvtQuery(session: H, path: *const u16, query: *const u16, flags: u32) -> H;
    fn EvtNext(
        results: H, size: u32, events: *mut H, timeout: u32, flags: u32, returned: *mut u32
    ) -> i32;
    fn EvtSeek(results: H, position: i64, bookmark: H, timeout: u32, flags: u32) -> i32;
    fn EvtCreateRenderContext(count: u32, paths: *const *const u16, flags: u32) -> H;
    fn EvtRender(
        context: H, event: H, flags: u32, size: u32, out: *mut c_void, used: *mut u32,
        count: *mut u32
    ) -> i32;
    fn EvtOpenChannelConfig(session: H, path: *const u16, flags: u32) -> H;
    fn EvtGetChannelConfigProperty(
        config: H, id: u32, flags: u32, size: u32, out: *mut c_void, used: *mut u32
    ) -> i32;
    fn EvtOpenLog(session: H, path: *const u16, flags: u32) -> H;
    fn EvtGetLogInfo(log: H, id: u32, size: u32, out: *mut c_void, used: *mut u32) -> i32;
}
