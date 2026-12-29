//! Local read-only adapter. No handles or pointers escape these calls.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{io, path::Path};

#[cfg(unix)]
pub fn available(dir: &Path) -> io::Result<u64> {
    use std::{ffi::CString, mem::MaybeUninit, os::unix::ffi::OsStrExt};
    let path = CString::new(dir.as_os_str().as_bytes())?;
    let mut buf = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the C string outlives the call and buf is writable and aligned.
    if unsafe { libc::statvfs(path.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs returned success and initialized the output structure.
    let s = unsafe { buf.assume_init() };
    let unit = u128::from(s.f_frsize);
    let count = u128::from(s.f_bavail);
    if unit == 0 || count > u128::from(s.f_blocks) || s.f_flag & libc::ST_RDONLY != 0 {
        return Err(io::Error::other("Invalid measurement or read-only medium"));
    }
    u64::try_from(unit * count).map_err(|_| io::Error::other("Result out of range"))
}

#[cfg(windows)]
pub fn available(dir: &Path) -> io::Result<u64> {
    use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            path: *const u16,
            caller: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let mut path: Vec<_> = dir.as_os_str().encode_wide().collect();
    if path.is_empty() || path.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if !path.ends_with(&[92]) {
        path.push(92);
    }
    path.push(0);
    let mut caller = 0;
    // SAFETY: NUL-terminated UTF-16 lives through the call, the first output
    // is a writable 64-bit integer and both optional outputs are null.
    if unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut caller, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(caller)
}

/// Configure once in the single-threaded CLI, before it opens any output.
/// A write above RLIMIT_FSIZE still fails with EFBIG. This prevents a default
/// fatal signal from aborting the process before the error can be recorded.
#[cfg(target_os = "linux")]
pub fn report_file_limit_errors() -> io::Result<()> {
    // SAFETY: SIG_IGN is a valid disposition for SIGXFSZ. No handler or
    // mutable Rust state is exposed to asynchronous execution.
    if unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Resolve a DOS drive in the caller's namespace before probing the root.
/// Return only the current mapping, never a fallback from the MULTI_SZ.
#[cfg(windows)]
pub fn drive_target(letter: u8) -> io::Result<String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryDosDeviceW(name: *const u16, output: *mut u16, count: u32) -> u32;
    }
    if !letter.is_ascii_alphabetic() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let name = [u16::from(letter.to_ascii_uppercase()), 58, 0];
    let mut buffer = [0u16; 2048];
    // SAFETY: name is terminated, output holds count UTF-16 units for the call.
    let count = unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = buffer[..count as usize]
        .iter()
        .position(|&x| x == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    String::from_utf16(&buffer[..end]).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// DNS host name of this computer as configured, without the domain. Not the
/// NetBIOS name, which Windows cuts at 15 characters. On a cluster node this
/// is the name of the node, not of the cluster.
#[cfg(windows)]
pub fn computer_name() -> io::Result<String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetComputerNameExW(kind: i32, output: *mut u16, count: *mut u32) -> i32;
    }
    const PHYSICAL_DNS_HOSTNAME: i32 = 5;
    let mut buffer = [0u16; 256];
    let mut count = buffer.len() as u32;
    // SAFETY: output holds count UTF-16 units, count is a live local. On
    // success Windows stores the length without the terminator in count.
    if unsafe { GetComputerNameExW(PHYSICAL_DNS_HOSTNAME, buffer.as_mut_ptr(), &mut count) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let name = buffer
        .get(..count as usize)
        .ok_or(io::ErrorKind::InvalidData)?;
    String::from_utf16(name).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// Whether the token of this process is elevated. Nothing is enabled or changed.
#[cfg(windows)]
pub fn elevated() -> io::Result<bool> {
    let mut value = 0u32;
    match token_info(TokenOutput::Elevation(&mut value)) {
        // Before Vista a token is never split: an administrator is elevated.
        Err(e) if e.raw_os_error() == Some(87) && compat::query_right() == 0x400 => {
            return administrator();
        }
        size => {
            if size? != size_of::<u32>() {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }
    Ok(value != 0)
}

#[cfg(windows)]
fn administrator() -> io::Result<bool> {
    use std::{ffi::c_void, ptr::null_mut};
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CheckTokenMembership(token: *mut c_void, sid: *const c_void, member: *mut i32) -> i32;
    }
    // S-1-5-32-544, the Administrators group.
    const GROUP: [u32; 4] = [0x0000_0201, 0x0500_0000, 32, 544];
    let mut member = 0;
    // SAFETY: a complete, aligned SID; no token means the current thread.
    if unsafe { CheckTokenMembership(null_mut(), GROUP.as_ptr().cast(), &mut member) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

/// SID of the current process user. No account lookup or name resolution.
#[cfg(windows)]
pub fn profile_sid() -> io::Result<Vec<u8>> {
    let mut data = [0usize; 32];
    let size = token_info(TokenOutput::User(&mut data))?;
    let bad = io::ErrorKind::InvalidData;
    // TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid. Use only its offset
    // inside the returned data, never dereference the pointer itself.
    let offset = data[0].checked_sub(data.as_ptr() as usize).ok_or(bad)?;
    if offset < 2 * size_of::<usize>() {
        return Err(bad.into());
    }
    let bytes: Vec<_> = data.into_iter().flat_map(usize::to_ne_bytes).collect();
    let sid = bytes.get(offset..size).ok_or(bad)?;
    let count = usize::from(*sid.get(1).ok_or(bad)?);
    if count > 15 || sid[0] != 1 {
        return Err(bad.into());
    }
    Ok(sid.get(..8 + 4 * count).ok_or(bad)?.to_vec())
}

#[cfg(windows)]
enum TokenOutput<'a> {
    Elevation(&'a mut u32),
    User(&'a mut [usize; 32]),
    Statistics(&'a mut [u64; 7]),
}

/// The LUID of the logon session this program runs in.
#[cfg(windows)]
pub fn logon_session() -> io::Result<u64> {
    let mut data = [0u64; 7];
    token_info(TokenOutput::Statistics(&mut data))?;
    // TOKEN_STATISTICS: the token, then its logon session.
    Ok(data[1])
}

#[cfg(windows)]
fn token_info(output: TokenOutput<'_>) -> io::Result<usize> {
    use std::{ffi::c_void, ptr::null_mut};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            class: u32,
            output: *mut c_void,
            size: u32,
            needed: *mut u32,
        ) -> i32;
    }
    // TokenElevation has exactly one DWORD, even on a 64-bit system.
    // Only the variable-length TokenUser requires pointer-aligned storage.
    let (class, buffer, bytes): (u32, *mut c_void, usize) = match output {
        TokenOutput::Elevation(value) => (20, std::ptr::from_mut(value).cast(), size_of::<u32>()),
        TokenOutput::User(data) => (1, data.as_mut_ptr().cast(), std::mem::size_of_val(data)),
        TokenOutput::Statistics(data) => {
            (10, data.as_mut_ptr().cast(), std::mem::size_of_val(data))
        }
    };
    const TOKEN_QUERY: u32 = 8;
    let (mut token, mut needed) = (null_mut(), 0);
    // SAFETY: the pseudo handle needs no closing and token is a writable output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: every arm binds the class to a live, aligned writable
    // buffer and its exact size. The call retains no pointer.
    let ok = unsafe { GetTokenInformation(token, class, buffer, bytes as u32, &mut needed) };
    let error = io::Error::last_os_error();
    // SAFETY: the handle opened above is closed exactly once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(error);
    }
    Ok(needed as usize)
}

#[cfg(windows)]
pub fn drive_type(letter: u8) -> io::Result<u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    if !letter.is_ascii_alphabetic() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let root = [u16::from(letter.to_ascii_uppercase()), 58, 92, 0];
    // SAFETY: root is a NUL-terminated drive root, live until return.
    Ok(unsafe { GetDriveTypeW(root.as_ptr()) })
}

/// Read the directory entry's attributes without opening its target.
#[cfg(windows)]
pub fn attributes(path: &str) -> io::Result<u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileAttributesW(path: *const u16) -> u32;
    }
    let mut wide: Vec<_> = path.encode_utf16().collect();
    if wide.is_empty() || wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    // SAFETY: the string is NUL-terminated and lives through this call.
    let flags = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if flags == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

#[cfg(windows)]
mod handles;
#[cfg(windows)]
pub use handles::{
    allow_whole_volume, basic_info, directory_chunk, file_id, handle_state, make_junction,
    security_descriptor, set_dacl_sddl, volume_entry,
};

/// Index reported by GetFileInformationByHandle, with independent volume data.
/// This is not a general replacement for a 128-bit file ID.
#[derive(Clone, Debug)]
pub struct VolumeEntry {
    pub filesystem: String,
    pub flags: u32,
    pub serial: u32,
    pub entry_serial: u32,
    pub index: u64,
    pub links: u32,
    pub attributes: u32,
}

/// FILE_BASIC_INFO times in FILETIME units (100 ns since 1601 UTC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicInfo {
    pub creation: i64,
    pub last_access: i64,
    pub last_write: i64,
    pub change: i64,
    pub attributes: u32,
}

pub struct HandleState {
    pub links: u32,
    pub pending: bool,
    pub directory: bool,
}

/// Original FILETIME bytes from the local Windows clock. No setting changes.
#[cfg(windows)]
pub fn precise_filetime() -> [u8; 8] {
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemTimePreciseAsFileTime(out: *mut FileTime);
    }
    // A completely unwritten result must fail the supported date range.
    let mut time = FileTime {
        low: u32::MAX,
        high: u32::MAX,
    };
    // SAFETY: two consecutive DWORDs with C layout, exclusively writable for
    // this synchronous call. The API returns void and retains no pointer.
    unsafe { GetSystemTimePreciseAsFileTime(&mut time) };
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&time.low.to_le_bytes());
    bytes[4..].copy_from_slice(&time.high.to_le_bytes());
    bytes
}

#[cfg(windows)]
mod compat;
#[cfg(windows)]
pub use compat::{precise_clock, system_library, uptime_source};

#[cfg(windows)]
mod timezone;
#[cfg(windows)]
pub use timezone::dynamic_timezone;

#[cfg(any(windows, test))]
mod event_record;
#[cfg(windows)]
mod eventlog;
#[cfg(windows)]
pub use eventlog::{ChannelConfig, LogInfo, channel_config, count, log_info};

#[cfg(windows)]
mod netaccounts;
#[cfg(windows)]
pub use netaccounts::{
    MemberEntry, UserEntry, account_sid, group_members, local_groups, user_sid, users,
};

#[cfg(windows)]
mod credentials;
#[cfg(windows)]
pub use credentials::{CredentialEntry, credentials};

#[cfg(windows)]
mod system_info;
#[cfg(windows)]
pub use system_info::{os_version_fields, system_info_fields};

/// Only the four explicitly supported local IP Helper queries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}
#[cfg(windows)]
pub fn ip_table(table: Table, output: &mut [u8]) -> (u32, u32) {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }
    // IP Helper needs DWORD alignment even for a byte buffer.
    let Ok(mut size) = u32::try_from(output.len()) else {
        return (87, 0);
    };
    if !output.is_empty() && !output.as_ptr().cast::<u32>().is_aligned() {
        return (87, 0);
    }
    let ptr = if output.is_empty() {
        std::ptr::null_mut()
    } else {
        output.as_mut_ptr().cast()
    };
    // SAFETY: null for sizing, otherwise a DWORD-aligned writable slice of
    // exactly size bytes. Both outputs live until the synchronous call returns.
    let status = unsafe {
        match table {
            Table::Tcp4 => GetExtendedTcpTable(ptr, &mut size, 0, 2, 5, 0),
            Table::Tcp6 => GetExtendedTcpTable(ptr, &mut size, 0, 23, 5, 0),
            Table::Udp6 => GetExtendedUdpTable(ptr, &mut size, 0, 23, 1, 0),
            Table::Udp4 => GetExtendedUdpTable(ptr, &mut size, 0, 2, 1, 0),
        }
    };
    (status, size)
}

#[cfg(windows)]
pub mod devices;
#[cfg(windows)]
pub mod drives;
#[cfg(windows)]
pub mod events;
#[cfg(windows)]
pub mod folder;
pub mod live_audit;
#[cfg(windows)]
pub mod live_connections;
pub mod live_details;
pub mod live_dump;
pub mod live_environment;
pub mod live_firmware;
pub mod live_http;
pub mod live_job;
pub mod live_ldap;
pub mod live_loader;
pub mod live_logons;
pub mod live_memory;
#[cfg(windows)]
pub mod live_modules;
#[cfg(windows)]
pub mod live_processes;
#[cfg(windows)]
pub mod live_services;
pub mod live_stack;
pub mod live_waits;
#[cfg(windows)]
pub mod process_names;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod resources;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod trust;
#[cfg(windows)]
pub mod uninstall;

/// Resolve a fixed system tool without consulting PATH or the working directory.
#[cfg(windows)]
pub fn system_dism() -> io::Result<std::path::PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = vec![0u16; 32768];
    // SAFETY: size is the number of writable UTF-16 code units, including the NUL.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= buffer.len() {
        return Err(io::Error::other("System folder path too long"));
    }
    let dir = PathBuf::from(OsString::from_wide(&buffer[..len]));
    if !dir.is_absolute() {
        return Err(io::Error::other("Incomplete system folder path"));
    }
    Ok(dir.join("dism.exe"))
}
