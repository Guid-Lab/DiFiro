//! Volumes with a drive letter, memory and time since the start.
use std::ptr::null_mut;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetVolumeInformationW(
        root: *const u16,
        label: *mut u16,
        label_len: u32,
        serial: *mut u32,
        component: *mut u32,
        flags: *mut u32,
        system: *mut u16,
        system_len: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        root: *const u16,
        caller: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> i32;
    fn GetTickCount64() -> u64;
    fn GlobalMemoryStatusEx(status: *mut Memory) -> i32;
    fn GetLastError() -> u32;
    fn SetThreadErrorMode(mode: u32, old: *mut u32) -> i32;
}

#[repr(C)]
#[derive(Default)]
struct Memory {
    length: u32,
    load: u32,
    total: u64,
    rest: [u64; 6],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    pub letter: char,
    /// Result of GetDriveTypeW.
    pub kind: u32,
    /// Label, file system and serial number, or the Windows error.
    pub volume: Result<(String, String, u32), u32>,
    /// Total and free bytes, or the Windows error.
    pub space: Result<(u64, u64), u32>,
}

fn text(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn error() -> u32 {
    // SAFETY: no parameters, only the error of this thread.
    unsafe { GetLastError() }
}

pub fn drives() -> Vec<Drive> {
    const FAIL_CRITICAL: u32 = 1;
    let mut old = 0u32;
    // SAFETY: `old` is a valid output. The mode is per thread and is restored
    // below; it stops the "no disk" message of an empty reader.
    let changed = unsafe { SetThreadErrorMode(FAIL_CRITICAL, &mut old) } != 0;
    // SAFETY: no parameters.
    let mask = unsafe { GetLogicalDrives() };
    let one = |i: u8| {
        let letter = char::from(b'A' + i);
        let root: Vec<u16> = format!("{letter}:\\\0").encode_utf16().collect();
        let (mut label, mut system, mut serial) = ([0u16; 261], [0u16; 261], 0u32);
        // SAFETY: `root` ends with NUL and both buffers have the stated length.
        // The outputs that are not needed are null, as the API allows.
        let (kind, named) = unsafe {
            (
                GetDriveTypeW(root.as_ptr()),
                GetVolumeInformationW(
                    root.as_ptr(),
                    label.as_mut_ptr(),
                    261,
                    &mut serial,
                    null_mut(),
                    null_mut(),
                    system.as_mut_ptr(),
                    261,
                ) != 0,
            )
        };
        let volume = if named {
            Ok((text(&label), text(&system), serial))
        } else {
            Err(error())
        };
        let (mut total, mut free) = (0u64, 0u64);
        // SAFETY: `root` ends with NUL, the outputs are valid or null.
        let sized =
            unsafe { GetDiskFreeSpaceExW(root.as_ptr(), null_mut(), &mut total, &mut free) } != 0;
        let space = if sized {
            Ok((total, free))
        } else {
            Err(error())
        };
        Drive {
            letter,
            kind,
            volume,
            space,
        }
    };
    let all = (0u8..26).filter(|i| mask >> i & 1 != 0).map(one).collect();
    if changed {
        // SAFETY: restores the mode read above; the output is not needed.
        unsafe { SetThreadErrorMode(old, null_mut()) };
    }
    all
}

/// Milliseconds since Windows started. Sleep is included.
pub fn since_start() -> u64 {
    // SAFETY: no parameters.
    unsafe { GetTickCount64() }
}

/// Bytes of memory that Windows can use.
pub fn memory() -> Option<u64> {
    let mut m = Memory {
        length: size_of::<Memory>() as u32,
        ..Memory::default()
    };
    // SAFETY: the structure carries its own size and lives through the call.
    (unsafe { GlobalMemoryStatusEx(&mut m) } != 0).then_some(m.total)
}
