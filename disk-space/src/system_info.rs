//! Keep the optional API out of the loader's import table.
use crate::compat;
use std::ffi::c_void;
type Handle = *mut c_void;
type Query = unsafe extern "system" fn(Handle, *mut u16, *mut u16) -> i32;

#[repr(C)]
#[derive(Default)]
struct SystemInfo {
    architecture: u16,
    reserved: u16,
    page_size: u32,
    min: usize,
    max: usize,
    mask: usize,
    count: u32,
    processor_type: u32,
    granularity: u32,
    level: u16,
    revision: u16,
}

const _: () = {
    use std::mem::offset_of;
    let word = size_of::<usize>();
    assert!(size_of::<SystemInfo>() == 24 + 3 * word && align_of::<SystemInfo>() == word);
    assert!(offset_of!(SystemInfo, architecture) == 0);
    assert!(offset_of!(SystemInfo, reserved) == 2);
    assert!(offset_of!(SystemInfo, count) == 8 + 3 * word);
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetNativeSystemInfo(out: *mut SystemInfo);
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetCurrentProcess() -> Handle;
    fn GetLastError() -> u32;
}

/// IMAGE_FILE_MACHINE of this build, independent of WOW64.
const TARGET: u16 = if size_of::<usize>() == 8 {
    0x8664
} else {
    0x14C
};

/// DFSIL001 fields 8..32. Stage 1/2 records a lookup failure, 0 an API call.
pub fn system_info_fields() -> [u8; 24] {
    let mut info = SystemInfo::default();
    let mut native = 0u16;
    let mut process = 0u16;
    let name: Vec<_> = "kernel32.dll\0".encode_utf16().collect();
    // SAFETY: integer-only C layout checked above. kernel32 remains loaded
    // throughout the process. Both names are terminated and live across the
    // calls. The resolved function has the documented IsWow64Process2 ABI.
    // Only the current pseudo-handle and distinct writable USHORTs are used.
    let (stage, status, error) = unsafe {
        GetNativeSystemInfo(&mut info);
        let module = GetModuleHandleW(name.as_ptr());
        if module.is_null() {
            (1u16, 0, GetLastError())
        } else {
            let address = compat::export(module, c"IsWow64Process2");
            if address.is_null() {
                (2, 0, GetLastError())
            } else {
                let query = std::mem::transmute::<*const c_void, Query>(address);
                let status = query(GetCurrentProcess(), &mut process, &mut native);
                (0, status, if status == 0 { GetLastError() } else { 0 })
            }
        }
    };
    let mut data = [0; 24];
    for (pos, word) in [
        (0, info.architecture),
        (2, info.reserved),
        (8, native),
        (10, TARGET),
        (12, process),
        (14, stage),
    ] {
        data[pos..pos + 2].copy_from_slice(&word.to_le_bytes());
    }
    data[4..8].copy_from_slice(&info.count.to_le_bytes());
    data[16..20].copy_from_slice(&status.to_le_bytes());
    data[20..24].copy_from_slice(&error.to_le_bytes());
    data
}

/// Original 284-byte response, lookup stage, NTSTATUS and lookup error.
/// Stage 0 means the call ran. At stages 1/2 there is no NTSTATUS.
pub fn os_version_fields() -> [u8; 296] {
    // All fields are integers. The largest alignment in RTL_OSVERSIONINFOEXW
    // is DWORD. Zero the complete buffer, including the reserved byte.
    #[repr(C, align(4))]
    struct Version([u8; 284]);
    const _: () = assert!(size_of::<Version>() == 284);
    type GetVersion = unsafe extern "system" fn(*mut Version) -> i32;
    let mut buffer = Version([0; 284]);
    buffer.0[..4].copy_from_slice(&(size_of::<Version>() as u32).to_le_bytes());
    let name: Vec<_> = "ntdll.dll\0".encode_utf16().collect();
    // SAFETY: ntdll remains mapped for the process lifetime. Request only its
    // fixed export by a nul-terminated name. The system ABI takes one pointer
    // to the writable, aligned version structure and returns a 32-bit NTSTATUS.
    let (stage, status, error) = unsafe {
        let module = GetModuleHandleW(name.as_ptr());
        if module.is_null() {
            (1u32, 0, GetLastError())
        } else {
            let address = compat::export(module, c"RtlGetVersion");
            if address.is_null() {
                (2, 0, GetLastError())
            } else {
                let query = std::mem::transmute::<*const c_void, GetVersion>(address);
                (0, query(&mut buffer), 0)
            }
        }
    };
    let mut fields = [0; 296];
    fields[..284].copy_from_slice(&buffer.0);
    fields[284..288].copy_from_slice(&stage.to_le_bytes());
    fields[288..292].copy_from_slice(&status.to_le_bytes());
    fields[292..].copy_from_slice(&error.to_le_bytes());
    fields
}
