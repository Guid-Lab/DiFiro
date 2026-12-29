//! Synchronous kernel32 queries. Every call borrows the same live handle.
use super::{BasicInfo, HandleState, VolumeEntry};
use std::{ffi::c_void, fs::File, io, os::windows::io::AsRawHandle, ptr};

#[repr(C)]
#[derive(Default)]
struct FileIdInfo {
    volume: u64,
    id: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct FileStandardInfo {
    allocation: i64,
    end: i64,
    links: u32,
    pending: u8,
    directory: u8,
}

#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    attributes: u32,
    times: [[u32; 2]; 3],
    serial: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}

#[repr(C)]
#[derive(Default)]
struct FileBasicInfo {
    creation: i64,
    last_access: i64,
    last_write: i64,
    change: i64,
    attributes: u32,
}

const _: () = {
    assert!(size_of::<FileBasicInfo>() == 40);
    assert!(size_of::<FileIdInfo>() == 24);
    assert!(size_of::<FileStandardInfo>() == 24);
    assert!(size_of::<ByHandleFileInformation>() == 52);
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        handle: *mut c_void,
        class: i32,
        out: *mut c_void,
        size: u32,
    ) -> i32;
    fn GetFileInformationByHandle(handle: *mut c_void, out: *mut ByHandleFileInformation) -> i32;
    fn GetVolumeInformationByHandleW(
        handle: *mut c_void,
        label: *mut u16,
        label_size: u32,
        serial: *mut u32,
        max_component: *mut u32,
        flags: *mut u32,
        filesystem: *mut u16,
        filesystem_size: u32,
    ) -> i32;
}

pub fn file_id(file: &File) -> io::Result<(u64, [u8; 16])> {
    const FILE_ID_INFO: i32 = 18;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    let mut id = FileIdInfo::default();
    // SAFETY: File keeps the handle live. The class matches the writable repr(C) output.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_ID_INFO,
            ptr::from_mut(&mut id).cast(),
            size_of::<FileIdInfo>() as u32,
        )
    } != 0
    {
        return Ok((id.volume, id.id));
    }
    let e = io::Error::last_os_error();
    // Pre-Windows 8 (XP, Vista, 7) and some non-NTFS filesystems do not support
    // FileIdInfo. Synthesize a 128-bit id from the legacy BY_HANDLE_FILE_INFORMATION:
    // the 64-bit file index goes in the low half, the volume serial is zero-extended.
    if e.raw_os_error() != Some(ERROR_INVALID_PARAMETER) {
        return Err(e);
    }
    let mut legacy = ByHandleFileInformation::default();
    // SAFETY: File keeps the handle live and legacy is the matching repr(C) buffer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut legacy) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(legacy.index_high) << 32) | u64::from(legacy.index_low);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&index.to_le_bytes());
    Ok((u64::from(legacy.serial), bytes))
}

/// One FileIdBothDirectoryInfo batch read through an already open directory
/// handle. No path is resolved and no reparse point is followed here.
/// Returns false after the last batch (ERROR_NO_MORE_FILES).
pub fn directory_chunk(dir: &File, restart: bool, buffer: &mut [u64]) -> io::Result<bool> {
    const FILE_ID_BOTH_DIRECTORY_INFO: i32 = 10;
    const FILE_ID_BOTH_DIRECTORY_RESTART_INFO: i32 = 11;
    const ERROR_NO_MORE_FILES: i32 = 18;
    let class = if restart {
        FILE_ID_BOTH_DIRECTORY_RESTART_INFO
    } else {
        FILE_ID_BOTH_DIRECTORY_INFO
    };
    let size = u32::try_from(size_of_val(buffer)).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: File keeps the handle live. The u64 buffer is 8-byte aligned,
    // writable for `size` bytes and is not retained after the synchronous call.
    if unsafe {
        GetFileInformationByHandleEx(dir.as_raw_handle(), class, buffer.as_mut_ptr().cast(), size)
    } != 0
    {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_NO_MORE_FILES) {
        Ok(false)
    } else {
        Err(e)
    }
}

/// FILE_BASIC_INFO of an open handle: four FILETIME values and attributes.
/// Read only. Querying does not set any time on the file.
pub fn basic_info(file: &File) -> io::Result<BasicInfo> {
    const FILE_BASIC_INFO: i32 = 0;
    let mut info = FileBasicInfo::default();
    // SAFETY: File keeps the handle live. The class matches the writable repr(C) output.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_BASIC_INFO,
            ptr::from_mut(&mut info).cast(),
            size_of::<FileBasicInfo>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(BasicInfo {
        creation: info.creation,
        last_access: info.last_access,
        last_write: info.last_write,
        change: info.change,
        attributes: info.attributes,
    })
}

pub fn handle_state(file: &File) -> io::Result<HandleState> {
    const FILE_STANDARD_INFO: i32 = 1;
    let mut state = FileStandardInfo::default();
    // SAFETY: File keeps the handle live. The class matches the writable repr(C) output.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_STANDARD_INFO,
            ptr::from_mut(&mut state).cast(),
            size_of::<FileStandardInfo>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(HandleState {
        links: state.links,
        pending: state.pending != 0,
        directory: state.directory != 0,
    })
}

/// Lets a volume handle read past the last whole cluster. Only this handle
/// changes, not the volume.
pub fn allow_whole_volume(volume: &File) -> io::Result<()> {
    const ALLOW_EXTENDED_DASD_IO: u32 = 0x0009_0083;
    let mut returned = 0;
    // SAFETY: a live handle and a control code without buffers.
    let ok = unsafe {
        DeviceIoControl(
            volume.as_raw_handle(),
            ALLOW_EXTENDED_DASD_IO,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn volume_entry(file: &File) -> io::Result<VolumeEntry> {
    let mut entry = ByHandleFileInformation::default();
    let mut filesystem = [0xffffu16; 261];
    let (mut serial, mut flags) = (0, 0);
    let handle = file.as_raw_handle();
    // SAFETY: the live file is borrowed. Both scalar outputs and the UTF-16
    // array (sized in code units) are writable. Unused outputs are optional.
    if unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            &mut serial,
            ptr::null_mut(),
            &mut flags,
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        )
    } == 0
    {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("GetVolumeInformationByHandleW: {e}"),
        ));
    }
    let end = filesystem
        .iter()
        .position(|&x| x == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let filesystem =
        String::from_utf16(&filesystem[..end]).map_err(|_| io::ErrorKind::InvalidData)?;
    // SAFETY: the handle is still live and entry is the corresponding repr(C) buffer.
    if unsafe { GetFileInformationByHandle(handle, &mut entry) } == 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("GetFileInformationByHandle: {e}"),
        ));
    }
    Ok(VolumeEntry {
        filesystem,
        flags,
        serial,
        entry_serial: entry.serial,
        index: (u64::from(entry.index_high) << 32) | u64::from(entry.index_low),
        links: entry.links,
        attributes: entry.attributes,
    })
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ReOpenFile(handle: *mut c_void, access: u32, share: u32, flags: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn DeviceIoControl(
        handle: *mut c_void,
        code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetKernelObjectSecurity(
        handle: *mut c_void,
        requested: u32,
        descriptor: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorLength(descriptor: *const c_void) -> u32;
}

/// Self-relative security descriptor of the object behind an open handle:
/// owner, group and DACL (OWNER | GROUP | DACL_SECURITY_INFORMATION). The SACL
/// is not requested, because it needs SeSecurityPrivilege. The handle is
/// reopened with READ_CONTROL only, so the same object is read without a new
/// path lookup. A DACL that denies READ_CONTROL ends with ERROR_ACCESS_DENIED
/// (5), which the caller must keep apart from an empty list.
pub fn security_descriptor(file: &File) -> io::Result<Vec<u8>> {
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_SHARE_READ: u32 = 1;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const REQUESTED: u32 = 0x7;
    const INSUFFICIENT_BUFFER: i32 = 122;
    // SAFETY: File keeps the source handle live during the call. The result is
    // a new handle owned here and closed exactly once below.
    let handle = unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            READ_CONTROL,
            FILE_SHARE_READ,
            OPEN_REPARSE_POINT,
        )
    };
    if handle as isize == -1 || handle.is_null() {
        // The bare OS error keeps raw_os_error (5 = denied) for the caller.
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u8; 512];
    let result = loop {
        let mut needed = 0u32;
        // SAFETY: the handle is live and buffer is writable for its length.
        let ok = unsafe {
            GetKernelObjectSecurity(
                handle,
                REQUESTED,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut needed,
            )
        };
        if ok != 0 {
            // SAFETY: the call above filled buffer with a valid descriptor.
            let length = unsafe { GetSecurityDescriptorLength(buffer.as_ptr().cast()) } as usize;
            if length < 20 || length > buffer.len() {
                break Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            buffer.truncate(length);
            break Ok(());
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(INSUFFICIENT_BUFFER)
            && needed as usize > buffer.len()
            && needed <= 1 << 20
        {
            buffer.resize(needed as usize, 0);
            continue;
        }
        break Err(e);
    };
    // SAFETY: the handle was returned by ReOpenFile above and is closed once.
    unsafe { CloseHandle(handle) };
    result.map(|()| buffer)
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn SetFileSecurityW(path: *const u16, requested: u32, descriptor: *mut c_void) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

/// Lab and test helper only: a new folder `link` as a junction to the absolute
/// folder `target`. Windows before Vista has no mklink.
pub fn make_junction(link: &std::path::Path, target: &std::path::Path) -> io::Result<()> {
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt};
    const SET_REPARSE_POINT: u32 = 0x0009_00a4;
    const MOUNT_POINT: u32 = 0xa000_0003;
    let shown: Vec<u16> = target.as_os_str().encode_wide().collect();
    let native: Vec<u16> = r"\??\"
        .encode_utf16()
        .chain(shown.iter().copied())
        .collect();
    let (native_size, shown_size) = (native.len() * 2, shown.len() * 2);
    let mut data = Vec::new();
    data.extend(MOUNT_POINT.to_le_bytes());
    for n in [
        8 + native_size + 2 + shown_size + 2,
        0,
        0,
        native_size,
        native_size + 2,
        shown_size,
    ] {
        let n = u16::try_from(n).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        data.extend(n.to_le_bytes());
    }
    for unit in native.iter().chain(&[0]).chain(&shown).chain(&[0]) {
        data.extend(unit.to_le_bytes());
    }
    std::fs::create_dir(link)?;
    // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
    let folder = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(0x0220_0000)
        .open(link)?;
    let mut returned = 0;
    // SAFETY: a live folder handle and an input buffer of the stated size.
    let ok = unsafe {
        DeviceIoControl(
            folder.as_raw_handle(),
            SET_REPARSE_POINT,
            data.as_ptr().cast(),
            data.len() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Lab and test helper only: replaces the DACL of a file with the DACL of an
/// SDDL text (DACL_SECURITY_INFORMATION). DiFiro never changes a source; the
/// synthetic tests use it to build the states recorded by RC-09.
pub fn set_dacl_sddl(path: &std::path::Path, sddl: &str) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const DACL: u32 = 4;
    let text: Vec<u16> = std::ffi::OsStr::new(sddl)
        .encode_wide()
        .chain([0])
        .collect();
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    if sddl == "D:NO_ACCESS_CONTROL" {
        // Windows before Vista does not know this text. A self-relative
        // descriptor: revision 1, DACL present, no DACL.
        let mut null = [0x8004_0001_u32, 0, 0, 0, 0];
        // SAFETY: name is NUL-terminated, null is a whole aligned descriptor.
        if unsafe { SetFileSecurityW(name.as_ptr(), DACL, null.as_mut_ptr().cast()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }
    let mut descriptor = ptr::null_mut();
    // SAFETY: text is NUL-terminated; descriptor receives a LocalAlloc block.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("SDDL {sddl}: {e}")));
    }
    // SAFETY: name is NUL-terminated and descriptor was made above.
    let ok = unsafe { SetFileSecurityW(name.as_ptr(), DACL, descriptor) };
    let e = io::Error::last_os_error();
    // SAFETY: descriptor came from LocalAlloc in the conversion call; freed once.
    unsafe { LocalFree(descriptor) };
    if ok == 0 {
        return Err(io::Error::new(
            e.kind(),
            format!("SetFileSecurityW {sddl}: {e}"),
        ));
    }
    Ok(())
}
