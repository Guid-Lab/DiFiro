//! Entries of the Credential Manager of the current user (advapi32.dll,
//! CredEnumerateW), read only.
//!
//! Metadata only: the first thing done with every entry is overwriting its
//! CredentialBlob in the API buffer with zeros; the blob is never copied and
//! only its size is reported. Attribute values are not read either (their
//! count is). The user name is reported only as present or absent.
//! Declarations follow wincred.h (Microsoft Learn: CREDENTIALW,
//! CredEnumerateW, CredFree). Strings are copied out before CredFree.
use std::{ffi::c_void, io, ptr::null_mut};

/// Layout only: `attributes` and `target_alias` are never read.
#[allow(dead_code)]
#[repr(C)]
struct Credential {
    flags: u32,
    kind: u32,
    target: *const u16,
    comment: *const u16,
    written_low: u32,
    written_high: u32,
    blob_size: u32,
    blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *const c_void,
    target_alias: *const u16,
    user_name: *const u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Credential>() == 80);
    assert!(offset_of!(Credential, target) == 8);
    assert!(offset_of!(Credential, written_low) == 24);
    assert!(offset_of!(Credential, blob_size) == 32);
    assert!(offset_of!(Credential, blob) == 40);
    assert!(offset_of!(Credential, persist) == 48);
    assert!(offset_of!(Credential, user_name) == 72);
};

#[cfg_attr(
    target_arch = "x86",
    link(
        name = "advapi32",
        kind = "raw-dylib",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "advapi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CredEnumerateW(
        filter: *const u16,
        flags: u32,
        count: *mut u32,
        credentials: *mut *mut *mut Credential,
    ) -> i32;
    fn CredFree(buffer: *mut c_void);
}

/// ERROR_NOT_FOUND: the credential set is empty.
const NOT_FOUND: i32 = 1168;
/// Longest string copied, in UTF-16 units (CRED_MAX_GENERIC_TARGET_NAME_LENGTH
/// is 32767).
const TEXT_LIMIT: usize = 32_768;
/// CRED_MAX_CREDENTIAL_BLOB_SIZE.
const BLOB_LIMIT: u32 = 5 * 512;

struct CredBuf(*mut *mut Credential);
impl Drop for CredBuf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the block returned by CredEnumerateW, freed only here.
            unsafe { CredFree(self.0.cast()) };
        }
    }
}

/// CREDENTIALW without the secret, the attributes, the user name and the comment;
/// of the last two only their presence is kept.
#[derive(Clone, Debug, PartialEq)]
pub struct CredentialEntry {
    pub target: String,
    pub has_comment: bool,
    pub flags: u32,
    /// CRED_TYPE_*.
    pub kind: u32,
    /// CRED_PERSIST_*.
    pub persist: u32,
    /// FILETIME, UTC.
    pub last_written: u64,
    /// Size of the secret in bytes; the secret itself is zeroed.
    pub blob_size: u32,
    /// The zeroed buffer was read back as zeros only.
    pub blob_zeroed: bool,
    pub attribute_count: u32,
    pub has_user_name: bool,
}

/// Overwrite `len` bytes with zeros in a way the compiler keeps, then read
/// them back.
///
/// SAFETY: `p` is valid for reads and writes of `len` bytes.
unsafe fn wipe(p: *mut u8, len: usize) -> bool {
    for i in 0..len {
        // SAFETY: i < len.
        unsafe { p.add(i).write_volatile(0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    // SAFETY: i < len.
    (0..len).all(|i| unsafe { p.add(i).read_volatile() } == 0)
}

/// SAFETY: `p` is NULL or a NUL-terminated UTF-16 string in a live buffer.
unsafe fn text(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: reads stop at the terminating NUL or at TEXT_LIMIT.
    while n < TEXT_LIMIT && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: the n units before the NUL were just read one by one.
    (n > 0).then(|| String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) }))
}

/// Every entry of the current user's credential set; an empty set is Ok.
pub fn credentials() -> io::Result<Vec<CredentialEntry>> {
    let mut count = 0u32;
    let mut raw = null_mut();
    // SAFETY: NULL filter with flags 0 lists all entries; out pointers are
    // locals and the block is owned by CredBuf right after the call.
    let ok = unsafe { CredEnumerateW(std::ptr::null(), 0, &mut count, &mut raw) };
    let error = io::Error::last_os_error();
    if ok == 0 {
        return if error.raw_os_error() == Some(NOT_FOUND) {
            Ok(Vec::new())
        } else {
            Err(error)
        };
    }
    let buffer = CredBuf(raw);
    if buffer.0.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Secrets first: no string is copied before every blob is zeroed.
    let mut zeroed = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        // SAFETY: the API returned `count` pointers to CREDENTIALW in the
        // live block; the blob lies in the same block.
        zeroed.push(unsafe {
            let c = *buffer.0.add(i);
            if c.is_null() {
                false
            } else {
                let (p, n) = ((*c).blob, (*c).blob_size);
                n == 0 || (!p.is_null() && n <= BLOB_LIMIT && wipe(p, n as usize))
            }
        });
    }
    let mut out = Vec::with_capacity(count as usize);
    for (i, blob_zeroed) in zeroed.into_iter().enumerate() {
        // SAFETY: as above; the reference ends before CredFree.
        let c = unsafe { (*buffer.0.add(i)).as_ref() }.ok_or(io::ErrorKind::InvalidData)?;
        out.push(CredentialEntry {
            // SAFETY: strings of a live CREDENTIALW.
            target: unsafe { text(c.target) }.unwrap_or_default(),
            // SAFETY: only the first unit is read.
            has_comment: !c.comment.is_null() && unsafe { *c.comment } != 0,
            flags: c.flags,
            kind: c.kind,
            persist: c.persist,
            last_written: u64::from(c.written_high) << 32 | u64::from(c.written_low),
            blob_size: c.blob_size,
            blob_zeroed,
            attribute_count: c.attribute_count,
            // SAFETY: only the first unit is read.
            has_user_name: !c.user_name.is_null() && unsafe { *c.user_name } != 0,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_only_the_given_length() {
        let mut b = *b"DIFIRO-KANAREK-CRED";
        // SAFETY: 14 bytes of a live local array.
        assert!(unsafe { wipe(b.as_mut_ptr(), 14) });
        assert_eq!(&b[..14], &[0; 14]);
        assert_eq!(&b[14..], b"-CRED");
    }
}
