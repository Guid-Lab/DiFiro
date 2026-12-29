//! Local accounts and local groups from the Security Accounts Manager through
//! the network management API (netapi32.dll), read only, local computer only.
//!
//! Metadata only: the password member of USER_INFO_3 (always NULL from
//! NetUserEnum) and `usri3_parms` are never read; no hash, key or secret is
//! asked for. Declarations follow lmaccess.h (Microsoft Learn: NetUserEnum,
//! USER_INFO_3, NetUserGetInfo, USER_INFO_23, NetLocalGroupEnum,
//! LOCALGROUP_INFO_1, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_2,
//! NetApiBufferFree) and winbase.h/securitybaseapi.h (LookupAccountNameW,
//! IsValidSid, GetLengthSid). Every buffer is freed before return; strings
//! and SIDs are copied out first.
use std::{ffi::c_void, io, ptr::null_mut};

type Sid = *mut c_void;

/// Layout only: `password`, `parms` and the other unused members are never read.
#[allow(dead_code)]
#[repr(C)]
struct UserInfo3 {
    name: *const u16,
    password: *const u16,
    password_age: u32,
    privilege: u32,
    home_dir: *const u16,
    comment: *const u16,
    flags: u32,
    script_path: *const u16,
    auth_flags: u32,
    full_name: *const u16,
    usr_comment: *const u16,
    parms: *const u16,
    workstations: *const u16,
    last_logon: u32,
    last_logoff: u32,
    acct_expires: u32,
    max_storage: u32,
    units_per_week: u32,
    logon_hours: *const u8,
    bad_pw_count: u32,
    num_logons: u32,
    logon_server: *const u16,
    country_code: u32,
    code_page: u32,
    user_id: u32,
    primary_group_id: u32,
    profile: *const u16,
    home_dir_drive: *const u16,
    password_expired: u32,
}

#[allow(dead_code)]
#[repr(C)]
struct UserInfo23 {
    name: *const u16,
    full_name: *const u16,
    comment: *const u16,
    flags: u32,
    user_sid: Sid,
}

#[repr(C)]
struct LocalGroupInfo1 {
    name: *const u16,
    comment: *const u16,
}

#[repr(C)]
struct LocalGroupMembersInfo2 {
    sid: Sid,
    sid_usage: i32,
    domain_and_name: *const u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<UserInfo3>() == 184);
    assert!(offset_of!(UserInfo3, flags) == 40);
    assert!(offset_of!(UserInfo3, last_logon) == 96);
    assert!(offset_of!(UserInfo3, logon_hours) == 120);
    assert!(offset_of!(UserInfo3, user_id) == 152);
    assert!(offset_of!(UserInfo3, password_expired) == 176);
    assert!(size_of::<UserInfo23>() == 40 && offset_of!(UserInfo23, user_sid) == 32);
    assert!(size_of::<LocalGroupInfo1>() == 16);
    assert!(size_of::<LocalGroupMembersInfo2>() == 24);
    assert!(offset_of!(LocalGroupMembersInfo2, domain_and_name) == 16);
};

#[cfg_attr(
    target_arch = "x86",
    link(
        name = "netapi32",
        kind = "raw-dylib",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "netapi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NetUserEnum(
        server: *const u16,
        level: u32,
        filter: u32,
        buffer: *mut *mut u8,
        max_len: u32,
        read: *mut u32,
        total: *mut u32,
        resume: *mut u32,
    ) -> u32;
    fn NetUserGetInfo(
        server: *const u16,
        user: *const u16,
        level: u32,
        buffer: *mut *mut u8,
    ) -> u32;
    fn NetLocalGroupEnum(
        server: *const u16,
        level: u32,
        buffer: *mut *mut u8,
        max_len: u32,
        read: *mut u32,
        total: *mut u32,
        resume: *mut usize,
    ) -> u32;
    fn NetLocalGroupGetMembers(
        server: *const u16,
        group: *const u16,
        level: u32,
        buffer: *mut *mut u8,
        max_len: u32,
        read: *mut u32,
        total: *mut u32,
        resume: *mut usize,
    ) -> u32;
    fn NetApiBufferFree(buffer: *mut c_void) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn LookupAccountNameW(
        system: *const u16,
        name: *const u16,
        sid: *mut c_void,
        sid_size: *mut u32,
        domain: *mut u16,
        domain_size: *mut u32,
        usage: *mut i32,
    ) -> i32;
    fn IsValidSid(sid: Sid) -> i32;
    fn GetLengthSid(sid: Sid) -> u32;
}

const MAX_PREFERRED_LENGTH: u32 = u32::MAX;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
/// Enumeration stops with an error beyond this many entries.
const ENTRY_LIMIT: usize = 100_000;
/// Strings longer than this (UTF-16 units) are cut; SAM names are far shorter.
const TEXT_LIMIT: usize = 32_768;
/// A SID has at most 15 sub-authorities: 8 + 15 * 4 bytes.
const SID_LIMIT: u32 = 68;

/// One buffer allocated by the network management API.
struct NetBuf(*mut u8);
impl Drop for NetBuf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a buffer returned by a Net* call, freed only here.
            unsafe { NetApiBufferFree(self.0.cast()) };
        }
    }
}

fn status(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn wide(s: &str) -> io::Result<Vec<u16>> {
    if s.is_empty() || s.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(s.encode_utf16().chain([0]).collect())
}

/// Copy a NUL-terminated string; NULL and "" both give None.
///
/// SAFETY: `p` is NULL or points to a NUL-terminated UTF-16 string that
/// stays valid for this call (inside a live NetApi buffer).
unsafe fn text(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: reads stop at the terminating NUL or at TEXT_LIMIT.
    while n < TEXT_LIMIT && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    if n == 0 {
        return None;
    }
    // SAFETY: the n units before the NUL were just read one by one.
    let units = unsafe { std::slice::from_raw_parts(p, n) };
    Some(String::from_utf16_lossy(units))
}

/// Copy the bytes of a SID after the API itself has checked it.
///
/// SAFETY: `sid` is NULL or points to memory that stays valid for this call.
unsafe fn sid_bytes(sid: Sid) -> Option<Vec<u8>> {
    // SAFETY: IsValidSid accepts any pointer to a would-be SID structure.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    // SAFETY: a valid SID; GetLengthSid reads its own header.
    let len = unsafe { GetLengthSid(sid) };
    if !(8..=SID_LIMIT).contains(&len) {
        return None;
    }
    // SAFETY: GetLengthSid reported len readable bytes of this SID.
    Some(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len as usize) }.to_vec())
}

/// USER_INFO_3 without the password member and without `usri3_parms`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserEntry {
    pub name: String,
    pub full_name: Option<String>,
    pub comment: Option<String>,
    pub usr_comment: Option<String>,
    pub flags: u32,
    /// USER_PRIV_GUEST 0, USER_PRIV_USER 1, USER_PRIV_ADMIN 2.
    pub privilege: u32,
    pub auth_flags: u32,
    /// Seconds since the password was last changed.
    pub password_age: u32,
    /// Seconds since 1970-01-01 UTC; 0 = never or unknown.
    pub last_logon: u32,
    pub last_logoff: u32,
    /// Seconds since 1970-01-01 UTC; u32::MAX (TIMEQ_FOREVER) = never.
    pub acct_expires: u32,
    /// u32::MAX (-1) = unknown.
    pub bad_pw_count: u32,
    /// u32::MAX (-1) = unknown.
    pub num_logons: u32,
    pub user_id: u32,
    pub primary_group_id: u32,
    pub profile: Option<String>,
    pub home_dir: Option<String>,
    pub script_path: Option<String>,
    pub password_expired: u32,
}

/// One member of a local group.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberEntry {
    /// None when the API gave no valid SID.
    pub sid: Option<Vec<u8>>,
    /// SID_NAME_USE.
    pub usage: i32,
    /// `DOMAIN\name`, None for a SID that no longer resolves.
    pub name: Option<String>,
}

/// Every account of the local SAM (NetUserEnum, level 3, filter 0).
pub fn users() -> io::Result<Vec<UserEntry>> {
    let mut out = Vec::new();
    let mut resume = 0u32;
    loop {
        let mut buffer = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: local computer (NULL), every out pointer is a local; the
        // buffer is owned by NetBuf right after the call.
        let code = unsafe {
            NetUserEnum(
                std::ptr::null(),
                3,
                0,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        let buffer = NetBuf(buffer);
        if code != 0 && code != ERROR_MORE_DATA {
            return Err(status(code));
        }
        if !buffer.0.is_null() {
            let base = buffer.0.cast::<UserInfo3>();
            for i in 0..read as usize {
                // SAFETY: the API returned `read` consecutive USER_INFO_3 in
                // the live buffer; strings point into the same allocation.
                let u = unsafe { &*base.add(i) };
                let name = unsafe { text(u.name) }.ok_or(io::ErrorKind::InvalidData)?;
                out.push(UserEntry {
                    name,
                    full_name: unsafe { text(u.full_name) },
                    comment: unsafe { text(u.comment) },
                    usr_comment: unsafe { text(u.usr_comment) },
                    flags: u.flags,
                    privilege: u.privilege,
                    auth_flags: u.auth_flags,
                    password_age: u.password_age,
                    last_logon: u.last_logon,
                    last_logoff: u.last_logoff,
                    acct_expires: u.acct_expires,
                    bad_pw_count: u.bad_pw_count,
                    num_logons: u.num_logons,
                    user_id: u.user_id,
                    primary_group_id: u.primary_group_id,
                    profile: unsafe { text(u.profile) },
                    home_dir: unsafe { text(u.home_dir) },
                    script_path: unsafe { text(u.script_path) },
                    password_expired: u.password_expired,
                });
            }
        }
        if out.len() > ENTRY_LIMIT {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        if code == 0 {
            return Ok(out);
        }
        if read == 0 {
            return Err(status(code));
        }
    }
}

/// SID of one local account (NetUserGetInfo, level 23).
pub fn user_sid(name: &str) -> io::Result<Vec<u8>> {
    let user = wide(name)?;
    let mut buffer = null_mut();
    // SAFETY: NUL-terminated name that outlives the call, local computer.
    let code = unsafe { NetUserGetInfo(std::ptr::null(), user.as_ptr(), 23, &mut buffer) };
    let buffer = NetBuf(buffer);
    if code != 0 {
        return Err(status(code));
    }
    if buffer.0.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: one USER_INFO_23 in the live buffer; its SID is inside it.
    let info = unsafe { &*buffer.0.cast::<UserInfo23>() };
    unsafe { sid_bytes(info.user_sid) }.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Name and comment of every local group (NetLocalGroupEnum, level 1).
pub fn local_groups() -> io::Result<Vec<(String, Option<String>)>> {
    let mut out = Vec::new();
    let mut resume = 0usize;
    loop {
        let mut buffer = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: as in users().
        let code = unsafe {
            NetLocalGroupEnum(
                std::ptr::null(),
                1,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        let buffer = NetBuf(buffer);
        if code != 0 && code != ERROR_MORE_DATA {
            return Err(status(code));
        }
        if !buffer.0.is_null() {
            let base = buffer.0.cast::<LocalGroupInfo1>();
            for i in 0..read as usize {
                // SAFETY: `read` LOCALGROUP_INFO_1 entries in the live buffer.
                let g = unsafe { &*base.add(i) };
                let name = unsafe { text(g.name) }.ok_or(io::ErrorKind::InvalidData)?;
                out.push((name, unsafe { text(g.comment) }));
            }
        }
        if out.len() > ENTRY_LIMIT {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        if code == 0 {
            return Ok(out);
        }
        if read == 0 {
            return Err(status(code));
        }
    }
}

/// Members of one local group (NetLocalGroupGetMembers, level 2).
pub fn group_members(group: &str) -> io::Result<Vec<MemberEntry>> {
    let name = wide(group)?;
    let mut out = Vec::new();
    let mut resume = 0usize;
    loop {
        let mut buffer = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: as in users(); the group name outlives the call.
        let code = unsafe {
            NetLocalGroupGetMembers(
                std::ptr::null(),
                name.as_ptr(),
                2,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        let buffer = NetBuf(buffer);
        if code != 0 && code != ERROR_MORE_DATA {
            return Err(status(code));
        }
        if !buffer.0.is_null() {
            let base = buffer.0.cast::<LocalGroupMembersInfo2>();
            for i in 0..read as usize {
                // SAFETY: `read` LOCALGROUP_MEMBERS_INFO_2 in the live buffer.
                let m = unsafe { &*base.add(i) };
                out.push(MemberEntry {
                    sid: unsafe { sid_bytes(m.sid) },
                    usage: m.sid_usage,
                    name: unsafe { text(m.domain_and_name) },
                });
            }
        }
        if out.len() > ENTRY_LIMIT {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        if code == 0 {
            return Ok(out);
        }
        if read == 0 {
            return Err(status(code));
        }
    }
}

/// SID and SID_NAME_USE of a local account or group name (LookupAccountNameW).
pub fn account_sid(name: &str) -> io::Result<(Vec<u8>, i32)> {
    let account = wide(name)?;
    let mut sid = [0u8; SID_LIMIT as usize];
    let mut domain = vec![0u16; 256];
    loop {
        let mut sid_size = SID_LIMIT;
        let mut domain_size =
            u32::try_from(domain.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        let mut usage = 0i32;
        // SAFETY: sid and domain are writable for the sizes given; the name
        // is NUL-terminated and outlives the call; local computer.
        let ok = unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                account.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut usage,
            )
        };
        if ok != 0 {
            // SAFETY: the API wrote a SID into the local array.
            let bytes = unsafe { sid_bytes(sid.as_mut_ptr().cast()) };
            return bytes
                .map(|b| (b, usage))
                .ok_or_else(|| io::ErrorKind::InvalidData.into());
        }
        let e = io::Error::last_os_error();
        let grow = e.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER)
            && sid_size <= SID_LIMIT
            && domain_size as usize > domain.len()
            && domain_size <= 4096;
        if !grow {
            return Err(e);
        }
        domain = vec![0u16; domain_size as usize];
    }
}
