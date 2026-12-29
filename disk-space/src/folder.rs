//! Entries of one folder with all the facts that Windows lists about them.
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::{fs::OpenOptions, path::Path};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        file: *mut std::ffi::c_void,
        class: i32,
        out: *mut std::ffi::c_void,
        size: u32,
    ) -> i32;
    fn SetThreadErrorMode(mode: u32, old: *mut u32) -> i32;
}

/// Times are FILETIME values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub created: u64,
    pub accessed: u64,
    pub modified: u64,
    pub changed: u64,
    pub size: u64,
    pub attributes: u32,
    /// The tag of a reparse point.
    pub tag: Option<u32>,
    pub id: u64,
}

/// At most `limit` entries, and whether the folder has more.
pub fn folder(path: &Path, limit: usize) -> Result<(Vec<Entry>, bool), u32> {
    const FAIL_CRITICAL: u32 = 1;
    let mut old = 0u32;
    // SAFETY: `old` is a valid output. The mode is per thread and is restored
    // below; it stops the "no disk" message of an empty reader.
    let changed = unsafe { SetThreadErrorMode(FAIL_CRITICAL, &mut old) } != 0;
    let got = read(path, limit);
    if changed {
        // SAFETY: restores the mode read above; the output is not needed.
        unsafe { SetThreadErrorMode(old, std::ptr::null_mut()) };
    }
    got
}

fn read(path: &Path, limit: usize) -> Result<(Vec<Entry>, bool), u32> {
    const LIST: u32 = 1;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const ID_BOTH: i32 = 10;
    const NO_MORE: u32 = 18;
    // The answer for the root of an empty volume.
    const NO_FILE: u32 = 2;
    let code = |e: std::io::Error| e.raw_os_error().map_or(u32::MAX, |c| c as u32);
    let file = OpenOptions::new()
        .access_mode(LIST)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
        .map_err(code)?;
    // 64 KB in units of 8 bytes, the alignment of FILE_ID_BOTH_DIR_INFO.
    let mut buffer = vec![0u64; 8192];
    let mut out = Vec::new();
    loop {
        // SAFETY: the handle is open for the whole call and the buffer is
        // writable, aligned to 8 bytes and as long as stated.
        let got = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                ID_BOTH,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
            )
        };
        if got == 0 {
            return match code(std::io::Error::last_os_error()) {
                NO_MORE | NO_FILE => Ok((out, false)),
                e => Err(e),
            };
        }
        let bytes: Vec<u8> = buffer.iter().flat_map(|n| n.to_le_bytes()).collect();
        let mut at = 0;
        while let Some((entry, next)) = entry(&bytes[at..]) {
            if entry.name != "." && entry.name != ".." {
                if out.len() == limit {
                    return Ok((out, true));
                }
                out.push(entry);
            }
            if next == 0 || at + next >= bytes.len() {
                break;
            }
            at += next;
        }
    }
}

/// One FILE_ID_BOTH_DIR_INFO and the distance to the next one.
fn entry(b: &[u8]) -> Option<(Entry, usize)> {
    let u32_at = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?));
    let name: Vec<u16> = b
        .get(104..104 + u32_at(60)? as usize)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let attributes = u32_at(56)?;
    let entry = Entry {
        name: String::from_utf16_lossy(&name),
        created: u64_at(8)?,
        accessed: u64_at(16)?,
        modified: u64_at(24)?,
        changed: u64_at(32)?,
        size: u64_at(40)?,
        attributes,
        // The field of the extended attributes has the tag instead.
        tag: (attributes & 0x400 != 0).then_some(u32_at(64)?),
        id: u64_at(96)?,
    };
    Some((entry, u32_at(0)? as usize))
}
