//! One HTTPS question to a named server. The program sends one when the user
//! looks up a hash, and for the update of its rule sets. Redirects, cookies and
//! automatic sign-in are off, so the headers reach no other server.
//! winhttp.dll is loaded only then.

/// TLS 1.2 cannot be switched on in this Windows.
pub const NO_TLS: u32 = 50;
/// The answer is longer than the caller takes.
pub const TOO_LONG: u32 = 223;

pub use native::get;

#[cfg(not(windows))]
mod native {
    pub fn get(_: &str, _: &str, _: &str, _: usize) -> Result<(u32, Vec<u8>), u32> {
        Err(super::NO_TLS)
    }
}

#[cfg(windows)]
mod native {
    use super::{NO_TLS, TOO_LONG};
    use crate::live_details::function;
    use std::ffi::{CStr, c_void};
    use std::mem::transmute;
    use std::ptr::{null, null_mut};

    type H = *mut c_void;
    type Wide = *const u16;

    const LIBRARY: &str = "winhttp.dll";
    const AGENT: &str = "DiFiro";
    const HTTPS: u16 = 443;
    const DEFAULT_PROXY: u32 = 0;
    const AUTOMATIC_PROXY: u32 = 4;
    const DISABLE_FEATURE: u32 = 63;
    const SECURE_PROTOCOLS: u32 = 84;
    /// Cookies, redirects and authentication.
    const OFF: u32 = 1 | 2 | 4;
    const TLS12: u32 = 0x0800;
    const TLS13: u32 = 0x2000;
    const SECURE: u32 = 0x0080_0000;
    const STATUS_AS_NUMBER: u32 = 19 | 0x2000_0000;
    const WAIT_MS: i32 = 30_000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }

    fn last() -> u32 {
        // SAFETY: no arguments and no preconditions.
        match unsafe { GetLastError() } {
            0 => 31,
            code => code,
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    type Close = unsafe extern "system" fn(H) -> i32;

    struct Handle(H, Close);

    impl Handle {
        fn new(h: H, close: Close) -> Result<Self, u32> {
            if h.is_null() {
                Err(last())
            } else {
                Ok(Self(h, close))
            }
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle is open and closed only here.
            unsafe { (self.1)(self.0) };
        }
    }

    fn done(ok: i32) -> Result<(), u32> {
        if ok == 0 { Err(last()) } else { Ok(()) }
    }

    /// The status and the body of `https://HOST/PATH`. `headers` are whole
    /// lines, each with its line end.
    pub fn get(
        host: &str,
        path: &str,
        headers: &str,
        longest: usize,
    ) -> Result<(u32, Vec<u8>), u32> {
        let export = |name: &CStr| function(LIBRARY, name);
        // SAFETY: the documented signatures of these exports.
        let (open, option, times, connect, request, send, receive, query, read, close) = unsafe {
            (
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(Wide, u32, Wide, Wide, u32) -> H,
                >(export(c"WinHttpOpen")?),
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(H, u32, *const c_void, u32) -> i32,
                >(export(c"WinHttpSetOption")?),
                transmute::<*const c_void, unsafe extern "system" fn(H, i32, i32, i32, i32) -> i32>(
                    export(c"WinHttpSetTimeouts")?,
                ),
                transmute::<*const c_void, unsafe extern "system" fn(H, Wide, u16, u32) -> H>(
                    export(c"WinHttpConnect")?,
                ),
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(H, Wide, Wide, Wide, Wide, *const Wide, u32) -> H,
                >(export(c"WinHttpOpenRequest")?),
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(H, Wide, u32, *const c_void, u32, u32, usize) -> i32,
                >(export(c"WinHttpSendRequest")?),
                transmute::<*const c_void, unsafe extern "system" fn(H, *mut c_void) -> i32>(
                    export(c"WinHttpReceiveResponse")?,
                ),
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(H, u32, Wide, *mut c_void, *mut u32, *mut u32) -> i32,
                >(export(c"WinHttpQueryHeaders")?),
                transmute::<
                    *const c_void,
                    unsafe extern "system" fn(H, *mut c_void, u32, *mut u32) -> i32,
                >(export(c"WinHttpReadData")?),
                transmute::<*const c_void, Close>(export(c"WinHttpCloseHandle")?),
            )
        };
        let set = |h: &Handle, what: u32, value: u32| {
            // SAFETY: an open handle and a DWORD of the given size.
            done(unsafe { option(h.0, what, (&raw const value).cast(), 4) })
        };
        let (agent, host) = (wide(AGENT), wide(host));
        let (path, verb, headers) = (wide(path), wide("GET"), wide(headers));
        // SAFETY: every text is terminated and outlives the handles, every
        // handle is open, and each buffer has the size that is given with it.
        unsafe {
            // The automatic proxy is known since Windows 8.1.
            let session = Handle::new(
                open(agent.as_ptr(), AUTOMATIC_PROXY, null(), null(), 0),
                close,
            )
            .or_else(|_| {
                Handle::new(
                    open(agent.as_ptr(), DEFAULT_PROXY, null(), null(), 0),
                    close,
                )
            })?;
            set(&session, SECURE_PROTOCOLS, TLS12 | TLS13)
                .or_else(|_| set(&session, SECURE_PROTOCOLS, TLS12))
                .map_err(|_| NO_TLS)?;
            done(times(session.0, WAIT_MS, WAIT_MS, WAIT_MS, WAIT_MS))?;
            let server = Handle::new(connect(session.0, host.as_ptr(), HTTPS, 0), close)?;
            let asked = Handle::new(
                request(
                    server.0,
                    verb.as_ptr(),
                    path.as_ptr(),
                    null(),
                    null(),
                    null(),
                    SECURE,
                ),
                close,
            )?;
            set(&asked, DISABLE_FEATURE, OFF)?;
            let length = headers.len() as u32 - 1;
            done(send(asked.0, headers.as_ptr(), length, null(), 0, 0, 0))?;
            done(receive(asked.0, null_mut()))?;
            let (mut status, mut size) = (0u32, 4u32);
            done(query(
                asked.0,
                STATUS_AS_NUMBER,
                null(),
                (&raw mut status).cast(),
                &mut size,
                null_mut(),
            ))?;
            let (mut body, mut part) = (Vec::new(), vec![0u8; 64 << 10]);
            loop {
                let mut n = 0u32;
                done(read(
                    asked.0,
                    part.as_mut_ptr().cast(),
                    part.len() as u32,
                    &mut n,
                ))?;
                if n == 0 {
                    return Ok((status, body));
                }
                if body.len() + n as usize > longest {
                    return Err(TOO_LONG);
                }
                body.extend(&part[..n as usize]);
            }
        }
    }
}
