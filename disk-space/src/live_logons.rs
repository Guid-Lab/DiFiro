//! Logon sessions, the names and times of their Kerberos tickets and the
//! domain role of this computer. No ticket, key or password is requested.

pub type Read<T> = Result<T, u32>;

/// Fields that this release of Windows does not report are none.
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub user: String,
    pub domain: String,
    pub package: String,
    pub kind: u32,
    pub session: u32,
    pub sid: Option<String>,
    pub time: u64,
    pub server: String,
    pub dns_domain: String,
    pub upn: String,
    pub more: Option<More>,
}

#[derive(Debug, Clone, Default)]
pub struct More {
    pub flags: u32,
    pub last_logon: u64,
    pub last_failed: u64,
    pub failed: u32,
    pub script: String,
    pub profile: String,
    pub home: String,
    pub kick_off: u64,
    pub password_set: u64,
    pub password_must_change: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ticket {
    pub client: String,
    pub client_realm: String,
    pub server: String,
    pub server_realm: String,
    pub start: u64,
    pub end: u64,
    pub renew: u64,
    pub encryption: i32,
    pub flags: u32,
    pub key_type: Option<i32>,
    pub cache_flags: Option<u32>,
    pub kdc: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Role {
    pub role: u32,
    pub flags: u32,
    pub flat: Option<String>,
    pub dns: Option<String>,
    pub forest: Option<String>,
    pub guid: Option<[u8; 16]>,
}

pub use native::{Kerberos, role, sessions};

/// KERB_QUERY_TKT_CACHE_EX_RESPONSE, or its EX3 form when `long`, that lay at
/// `base` in a process with pointers of `word` bytes. Names are followed only
/// inside the answer.
#[cfg(any(windows, test))]
fn parse(data: &[u8], base: u64, word: usize, long: bool) -> Option<Vec<Ticket>> {
    let half = |at: usize| Some(u32::from_le_bytes(*data.get(at..)?.first_chunk()?));
    let long_number = |at: usize| Some(u64::from_le_bytes(*data.get(at..)?.first_chunk()?));
    let text = |at: usize| {
        let length = (half(at)? & 0xFFFF) as usize;
        if length == 0 {
            return Some(String::new());
        }
        let pointer = match word {
            4 => half(at + 4)?.into(),
            _ => long_number(at + 8)?,
        };
        let start = usize::try_from(pointer.checked_sub(base)?).ok()?;
        let bytes = data.get(start..start.checked_add(length)?)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|u| u16::from_le_bytes(*u))
            .collect();
        Some(String::from_utf16_lossy(&units))
    };
    let string = 2 * word;
    let times = 4 * string;
    let kdc = (times + 44).next_multiple_of(word);
    let size = if long {
        (kdc + string).next_multiple_of(8)
    } else {
        times + 32
    };
    let count = half(4)? as usize;
    if count > data.len() / size {
        return None;
    }
    let one = |n: usize| {
        let at = 8 + n * size;
        data.get(at..at + size)?;
        let end = at + times;
        Some(Ticket {
            client: text(at)?,
            client_realm: text(at + string)?,
            server: text(at + 2 * string)?,
            server_realm: text(at + 3 * string)?,
            start: long_number(end)?,
            end: long_number(end + 8)?,
            renew: long_number(end + 16)?,
            encryption: half(end + 24)? as i32,
            flags: half(end + 28)?,
            key_type: match long {
                true => Some(half(end + 32)? as i32),
                false => None,
            },
            cache_flags: match long {
                true => Some(half(end + 40)?),
                false => None,
            },
            kdc: match long {
                true => Some(text(at + kdc)?),
                false => None,
            },
        })
    };
    (0..count).map(one).collect()
}

#[cfg(not(windows))]
mod native {
    use super::{Read, Role, Session, Ticket};

    pub fn sessions() -> Read<Vec<(u64, Read<Session>)>> {
        Err(50)
    }

    pub fn role() -> Read<Role> {
        Err(50)
    }

    pub struct Kerberos(());

    impl Kerberos {
        pub fn open() -> Read<Self> {
            Err(50)
        }
        pub fn tickets(&self, _: u64) -> Read<Vec<Ticket>> {
            Err(50)
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{More, Read, Role, Session, Ticket, parse};
    use crate::live_details::{error, function};
    use std::ffi::c_void;
    use std::mem::{offset_of, size_of, transmute, zeroed};
    use std::ptr::{copy_nonoverlapping, null, null_mut};

    type H = *mut c_void;

    const INVALID_DATA: u32 = 13;
    const INVALID_PARAMETER: u32 = 87;
    const NO_SUCH_SESSION: u32 = 1312;
    const MANY: u32 = 100_000;

    /// UNICODE_STRING
    #[repr(C)]
    struct Text {
        length: u16,
        capacity: u16,
        data: *const u16,
    }

    /// SECURITY_LOGON_SESSION_DATA
    #[repr(C)]
    struct Raw {
        size: u32,
        id: [u32; 2],
        user: Text,
        domain: Text,
        package: Text,
        kind: u32,
        session: u32,
        sid: *const u8,
        time: u64,
        server: Text,
        dns_domain: Text,
        upn: Text,
        flags: u32,
        last_logon: u64,
        last_failed: u64,
        failed: u32,
        script: Text,
        profile: Text,
        home: Text,
        drive: Text,
        logoff: u64,
        kick_off: u64,
        password_set: u64,
        password_can_change: u64,
        password_must_change: u64,
    }

    /// DSROLE_PRIMARY_DOMAIN_INFO_BASIC
    #[repr(C)]
    struct RawRole {
        role: u32,
        flags: u32,
        flat: *const u16,
        dns: *const u16,
        forest: *const u16,
        guid: [u8; 16],
    }

    type Release = unsafe extern "system" fn(H) -> i32;

    /// Vista gives some texts a length but only zeros.
    ///
    /// # Safety
    /// `t` holds `length` bytes at `data` or ends with a zero before that, or
    /// is a null pointer.
    unsafe fn text(t: &Text) -> String {
        if t.data.is_null() {
            return String::new();
        }
        let units: Vec<u16> = (0..usize::from(t.length) / 2)
            // SAFETY: stated by the caller; nothing after a zero is read.
            .map(|i| unsafe { t.data.add(i).read_unaligned() })
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }

    /// # Safety
    /// `at` is null or a text that ends with a zero.
    unsafe fn zero_ended(at: *const u16) -> Option<String> {
        if at.is_null() {
            return None;
        }
        let mut units = Vec::new();
        // SAFETY: read up to the zero that the caller guarantees.
        unsafe {
            while *at.add(units.len()) != 0 {
                units.push(*at.add(units.len()));
            }
        }
        Some(String::from_utf16_lossy(&units)).filter(|t| !t.is_empty())
    }

    /// # Safety
    /// `sid` is null or a valid SID.
    unsafe fn sid(sid: *const u8) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        // SAFETY: the second byte is the count of the parts that follow.
        let bytes = unsafe { std::slice::from_raw_parts(sid, 8 + 4 * usize::from(*sid.add(1))) };
        crate::event_record::sid(bytes)
    }

    fn release() -> Read<Release> {
        let free = function("secur32.dll", c"LsaFreeReturnBuffer")?;
        // SAFETY: the documented signature of this export.
        Ok(unsafe { transmute::<*const c_void, Release>(free) })
    }

    /// Every logon session of this computer. One that this user may not read
    /// has its error instead.
    pub fn sessions() -> Read<Vec<(u64, Read<Session>)>> {
        type List = unsafe extern "system" fn(*mut u32, *mut *mut u64) -> i32;
        let list = function("secur32.dll", c"LsaEnumerateLogonSessions")?;
        // SAFETY: the documented signature of this export.
        let list = unsafe { transmute::<*const c_void, List>(list) };
        let free = release()?;
        let (mut count, mut data) = (0, null_mut());
        // SAFETY: two writable places.
        let status = unsafe { list(&mut count, &mut data) };
        if status < 0 {
            return Err(error(status));
        }
        if data.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: Windows returned `count` LUIDs, copied before they are freed.
        let ids: Vec<u64> = unsafe {
            let ids = (0..count.min(MANY) as usize)
                .map(|n| data.add(n).read_unaligned())
                .collect();
            free(data.cast());
            ids
        };
        Ok(ids.into_iter().map(|id| (id, session(id, free))).collect())
    }

    fn session(id: u64, free: Release) -> Read<Session> {
        type Ask = unsafe extern "system" fn(*const u64, *mut *mut u8) -> i32;
        let ask = function("secur32.dll", c"LsaGetLogonSessionData")?;
        // SAFETY: the documented signature of this export.
        let ask = unsafe { transmute::<*const c_void, Ask>(ask) };
        let mut data = null_mut();
        // SAFETY: a LUID and a writable pointer.
        let status = unsafe { ask(&id, &mut data) };
        if status < 0 {
            return Err(error(status));
        }
        if data.is_null() {
            return Err(INVALID_DATA);
        }
        // SAFETY: the structure begins with its size and only that much of it
        // is copied. Its texts are read before it is freed.
        unsafe {
            let size = (data.cast::<u32>().read_unaligned() as usize).min(size_of::<Raw>());
            let mut raw: Raw = zeroed();
            copy_nonoverlapping(data, (&raw mut raw).cast::<u8>(), size);
            let full = size >= offset_of!(Raw, password_must_change) + 8;
            let out = Session {
                user: text(&raw.user),
                domain: text(&raw.domain),
                package: text(&raw.package),
                kind: raw.kind,
                session: raw.session,
                sid: sid(raw.sid),
                time: raw.time,
                server: text(&raw.server),
                dns_domain: text(&raw.dns_domain),
                upn: text(&raw.upn),
                more: full.then(|| More {
                    flags: raw.flags,
                    last_logon: raw.last_logon,
                    last_failed: raw.last_failed,
                    failed: raw.failed,
                    script: text(&raw.script),
                    profile: text(&raw.profile),
                    home: text(&raw.home),
                    kick_off: raw.kick_off,
                    password_set: raw.password_set,
                    password_must_change: raw.password_must_change,
                }),
            };
            free(data.cast());
            Ok(out)
        }
    }

    /// Asks Windows about this computer only, never a domain controller.
    pub fn role() -> Read<Role> {
        type Ask = unsafe extern "system" fn(*const u16, u32, *mut *mut RawRole) -> u32;
        type Free = unsafe extern "system" fn(H);
        let ask = function("netapi32.dll", c"DsRoleGetPrimaryDomainInformation")?;
        let free = function("netapi32.dll", c"DsRoleFreeMemory")?;
        // SAFETY: the documented signatures of these exports.
        let (ask, free) = unsafe {
            (
                transmute::<*const c_void, Ask>(ask),
                transmute::<*const c_void, Free>(free),
            )
        };
        let mut data = null_mut();
        // SAFETY: this computer, the basic level and a writable pointer.
        match unsafe { ask(null(), 1, &mut data) } {
            0 if data.is_null() => Err(INVALID_DATA),
            // SAFETY: a complete structure, copied before it is freed.
            0 => unsafe {
                let raw = &*data;
                let out = Role {
                    role: raw.role,
                    flags: raw.flags,
                    flat: zero_ended(raw.flat),
                    dns: zero_ended(raw.dns),
                    forest: zero_ended(raw.forest),
                    guid: (raw.flags & 0x0100_0000 != 0).then_some(raw.guid),
                };
                free(data.cast());
                Ok(out)
            },
            e => Err(e),
        }
    }

    type Call =
        unsafe extern "system" fn(H, u32, *const c_void, u32, *mut H, *mut u32, *mut i32) -> i32;

    /// A connection to the Kerberos package that only lists its ticket cache.
    pub struct Kerberos {
        lsa: H,
        package: u32,
        call: Call,
        free: Release,
        close: Release,
    }

    impl Drop for Kerberos {
        fn drop(&mut self) {
            // SAFETY: the handle that `open` made.
            unsafe { (self.close)(self.lsa) };
        }
    }

    impl Kerberos {
        pub fn open() -> Read<Self> {
            /// STRING
            #[repr(C)]
            struct Name {
                length: u16,
                capacity: u16,
                data: *const u8,
            }
            type Connect = unsafe extern "system" fn(*mut H) -> i32;
            type Find = unsafe extern "system" fn(H, *const Name, *mut u32) -> i32;
            let connect = function("secur32.dll", c"LsaConnectUntrusted")?;
            let find = function("secur32.dll", c"LsaLookupAuthenticationPackage")?;
            let call = function("secur32.dll", c"LsaCallAuthenticationPackage")?;
            let close = function("secur32.dll", c"LsaDeregisterLogonProcess")?;
            let free = release()?;
            // SAFETY: the documented signatures of these exports.
            let (connect, find, call, close) = unsafe {
                (
                    transmute::<*const c_void, Connect>(connect),
                    transmute::<*const c_void, Find>(find),
                    transmute::<*const c_void, Call>(call),
                    transmute::<*const c_void, Release>(close),
                )
            };
            let mut lsa = null_mut();
            // SAFETY: a writable handle.
            let status = unsafe { connect(&mut lsa) };
            if status < 0 {
                return Err(error(status));
            }
            let mut it = Self {
                lsa,
                package: 0,
                call,
                free,
                close,
            };
            let name = c"Kerberos";
            let name = Name {
                length: 8,
                capacity: 9,
                data: name.as_ptr().cast(),
            };
            // SAFETY: a live handle, a text of the stated length and a place
            // for the number.
            let status = unsafe { find(lsa, &name, &mut it.package) };
            if status < 0 {
                return Err(error(status));
            }
            Ok(it)
        }

        /// The cache of one logon session. A session that ended has none.
        pub fn tickets(&self, id: u64) -> Read<Vec<Ticket>> {
            const EX: u32 = 14;
            const EX3: u32 = 25;
            // Naming a session takes rights that only Windows itself has. The
            // one of this program is asked for without its number.
            let id = if crate::logon_session().is_ok_and(|own| own == id) {
                0
            } else {
                id
            };
            let got = match self.query(EX3, id) {
                Err(INVALID_PARAMETER) => self.query(EX, id),
                got => got,
            };
            match got {
                Err(NO_SUCH_SESSION) => Ok(Vec::new()),
                got => got,
            }
        }

        fn query(&self, message: u32, id: u64) -> Read<Vec<Ticket>> {
            let ask = [message, id as u32, (id >> 32) as u32];
            let (mut data, mut size, mut inner) = (null_mut(), 0, 0);
            // SAFETY: KERB_QUERY_TKT_CACHE_REQUEST of twelve bytes and three
            // writable places.
            let status = unsafe {
                (self.call)(
                    self.lsa,
                    self.package,
                    ask.as_ptr().cast(),
                    12,
                    &mut data,
                    &mut size,
                    &mut inner,
                )
            };
            // Vista leaves a stray address and size behind a refused message.
            for status in [status, inner] {
                if status < 0 {
                    return Err(error(status));
                }
            }
            if data.is_null() {
                return Err(INVALID_DATA);
            }
            // SAFETY: Windows returned `size` bytes, copied before they are freed.
            let bytes = unsafe {
                let bytes = std::slice::from_raw_parts(data.cast::<u8>(), size as usize).to_vec();
                (self.free)(data);
                bytes
            };
            parse(&bytes, data as u64, size_of::<usize>(), message == 25).ok_or(INVALID_DATA)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One ticket as Windows lays it out, with its names behind it.
    fn answer(base: u64, word: usize, long: bool) -> Vec<u8> {
        let size = match (word, long) {
            (8, false) => 96,
            (8, true) => 128,
            (_, false) => 64,
            (_, true) => 88,
        };
        let mut head = [2u32, 1].map(u32::to_le_bytes).concat();
        let mut names = Vec::new();
        let mut text = |t: &str| {
            let units: Vec<u8> = t.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let at = base + 8 + size + names.len() as u64;
            let length = units.len() as u16;
            names.extend(units);
            let mut out = [length, length].map(u16::to_le_bytes).concat();
            match word {
                4 => out.extend((at as u32).to_le_bytes()),
                _ => {
                    out.extend([0; 4]);
                    out.extend(at.to_le_bytes());
                }
            }
            out
        };
        for t in ["ann", "LAB.TEST", "krbtgt/LAB.TEST", "LAB.TEST"] {
            head.extend(text(t));
        }
        for t in [10u64, 20, 30] {
            head.extend(t.to_le_bytes());
        }
        head.extend(18u32.to_le_bytes());
        head.extend(0x40E1_0000u32.to_le_bytes());
        if long {
            for n in [23u32, 0, 1] {
                head.extend(n.to_le_bytes());
            }
            if word == 8 {
                head.extend([0; 4]);
            }
            head.extend(text("DC1"));
            if word == 4 {
                head.extend([0; 4]);
            }
        }
        assert_eq!(head.len() as u64, 8 + size);
        head.extend(names);
        head
    }

    #[test]
    fn a_ticket_is_read_in_every_layout() {
        for (word, long) in [(8, true), (8, false), (4, true), (4, false)] {
            let base = 0x12_3450;
            let data = answer(base, word, long);
            let all = parse(&data, base, word, long).unwrap();
            let expected = Ticket {
                client: "ann".into(),
                client_realm: "LAB.TEST".into(),
                server: "krbtgt/LAB.TEST".into(),
                server_realm: "LAB.TEST".into(),
                start: 10,
                end: 20,
                renew: 30,
                encryption: 18,
                flags: 0x40E1_0000,
                key_type: long.then_some(23),
                cache_flags: long.then_some(1),
                kdc: long.then(|| "DC1".into()),
            };
            assert_eq!(all, [expected]);
            for end in 0..data.len() {
                assert_eq!(parse(&data[..end], base, word, long), None, "{end}");
            }
        }
    }

    #[test]
    fn a_name_outside_the_answer_is_not_followed() {
        let data = answer(0x1000, 8, true);
        assert_eq!(parse(&data, 0x2000, 8, true), None);
        assert_eq!(parse(&data, 0x10, 8, true), None);
        let mut many = data;
        many[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse(&many, 0x1000, 8, true), None);
        assert_eq!(parse(&[2, 0, 0, 0, 0, 0, 0, 0], 0, 8, true), Some(vec![]));
    }
}
