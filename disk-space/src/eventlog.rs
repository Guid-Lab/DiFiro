//! Windows Event Log service (wevtapi.dll), read only: channel settings, log
//! counters and the number of events that match one XPath query. Every handle
//! is closed before return; no handle or pointer leaves this module.
//! Declarations follow winevt.h (Microsoft Learn: EvtOpenChannelConfig,
//! EvtGetChannelConfigProperty, EvtOpenLog, EvtGetLogInfo, EvtQuery, EvtNext).
use crate::events::classic;
use std::{ffi::c_void, io, ptr::null_mut};

type Handle = *mut c_void;

unsafe extern "system" {
    fn EvtOpenChannelConfig(session: Handle, path: *const u16, flags: u32) -> Handle;
    fn EvtGetChannelConfigProperty(
        config: Handle,
        id: u32,
        flags: u32,
        size: u32,
        buffer: *mut c_void,
        used: *mut u32,
    ) -> i32;
    fn EvtOpenLog(session: Handle, path: *const u16, flags: u32) -> Handle;
    fn EvtGetLogInfo(log: Handle, id: u32, size: u32, buffer: *mut c_void, used: *mut u32) -> i32;
    fn EvtQuery(session: Handle, path: *const u16, query: *const u16, flags: u32) -> Handle;
    fn EvtNext(
        results: Handle,
        size: u32,
        events: *mut Handle,
        timeout: u32,
        flags: u32,
        returned: *mut u32,
    ) -> i32;
    fn EvtClose(handle: Handle) -> i32;
}

/// EvtOpenChannelPath (EVT_OPEN_LOG_FLAGS) and EvtQueryChannelPath share 0x1.
const CHANNEL_PATH: u32 = 0x1;
const QUERY_FORWARD: u32 = 0x100;
const ERROR_NO_MORE_ITEMS: i32 = 259;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
/// One EvtNext call waits at most this long for the next batch.
const NEXT_TIMEOUT_MS: u32 = 30_000;
const BATCH: usize = 64;
/// Property values above this size are refused instead of allocated.
const VALUE_LIMIT: u32 = 1 << 20;

// EVT_CHANNEL_CONFIG_PROPERTY_ID
const CONFIG_ENABLED: u32 = 0;
const CONFIG_TYPE: u32 = 2;
const CONFIG_CLASSIC: u32 = 4;
const CONFIG_MAX_SIZE: u32 = 8;
const CONFIG_LOG_FILE_PATH: u32 = 9;
// EVT_LOG_PROPERTY_ID
const LOG_FILE_SIZE: u32 = 3;
const LOG_RECORDS: u32 = 5;
const LOG_OLDEST: u32 = 6;
// EVT_VARIANT_TYPE
const VAR_NULL: u32 = 0;
const VAR_STRING: u32 = 1;
const VAR_UINT32: u32 = 8;
const VAR_UINT64: u32 = 10;
const VAR_BOOLEAN: u32 = 13;

struct Owned(Handle);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: a non-null handle returned by wevtapi and closed only here.
        unsafe { EvtClose(self.0) };
    }
}

fn owned(h: Handle) -> io::Result<Owned> {
    if h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Owned(h))
    }
}

fn wide(s: &str) -> io::Result<Vec<u16>> {
    if s.is_empty() || s.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(s.encode_utf16().chain([0]).collect())
}

/// One EVT_VARIANT copied out of the service buffer.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    U32(u32),
    U64(u64),
    Text(String),
    Other,
}

/// Call `get(size, buffer, used)` once with room for one EVT_VARIANT and once
/// more with the size the service asks for.
fn variant(mut get: impl FnMut(u32, *mut c_void, *mut u32) -> i32) -> io::Result<Value> {
    // u64 words keep the 8-byte alignment of EVT_VARIANT.
    let mut buffer = vec![0u64; 2];
    let mut used = 0u32;
    loop {
        let size = u32::try_from(buffer.len() * 8).map_err(|_| io::ErrorKind::InvalidData)?;
        if get(size, buffer.as_mut_ptr().cast(), &mut used) != 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) || used <= size || used > VALUE_LIMIT
        {
            return Err(e);
        }
        buffer = vec![0u64; (used as usize).div_ceil(8)];
    }
    Ok(decode(&buffer))
}

/// Read the variant without dereferencing: a string must point inside the
/// same buffer, behind the 16-byte variant, at an even offset.
fn decode(buffer: &[u64]) -> Value {
    let value = buffer[0];
    let kind = (buffer[1] >> 32) as u32;
    if kind & 0x80 != 0 {
        return Value::Other;
    }
    match kind & 0x7f {
        VAR_NULL => Value::Null,
        VAR_BOOLEAN => Value::Bool(value as u32 != 0),
        VAR_UINT32 => Value::U32(value as u32),
        VAR_UINT64 => Value::U64(value),
        VAR_STRING if value as usize == 0 => Value::Null,
        VAR_STRING => {
            let base = buffer.as_ptr() as usize;
            let Some(at) = (value as usize).checked_sub(base) else {
                return Value::Other;
            };
            let bytes: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
            if at < 16 || at % 2 != 0 || at >= bytes.len() {
                return Value::Other;
            }
            let units: Vec<u16> = bytes[at..]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            Value::Text(String::from_utf16_lossy(&units))
        }
        _ => Value::Other,
    }
}

/// Settings of one channel as the Event Log service reports them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChannelConfig {
    pub enabled: Option<bool>,
    /// EVT_CHANNEL_TYPE: 0 Admin, 1 Operational, 2 Analytic, 3 Debug.
    pub channel_type: Option<u32>,
    pub classic: Option<bool>,
    pub max_size: Option<u64>,
    /// As configured, environment variables not expanded.
    pub log_file_path: Option<String>,
}

/// Counters of the log file behind one channel.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogInfo {
    pub records: Option<u64>,
    pub oldest_record: Option<u64>,
    pub file_size: Option<u64>,
}

/// Open the channel configuration. A missing channel fails here with
/// ERROR_EVT_CHANNEL_NOT_FOUND (15007); a property that cannot be read stays
/// unknown.
pub fn channel_config(channel: &str) -> io::Result<ChannelConfig> {
    let name = wide(channel)?;
    // SAFETY: NUL-terminated UTF-16 that outlives the call; local session.
    let config = match owned(unsafe { EvtOpenChannelConfig(null_mut(), name.as_ptr(), 0) }) {
        Err(e) if classic::needed(&e) => return classic::channel_config(channel),
        config => config?,
    };
    let read = |id| {
        variant(|size, buffer, used| {
            // SAFETY: buffer is writable for size bytes, used is a local u32.
            unsafe { EvtGetChannelConfigProperty(config.0, id, 0, size, buffer, used) }
        })
        .ok()
    };
    let flag = |v: Option<Value>| match v {
        Some(Value::Bool(b)) => Some(b),
        _ => None,
    };
    Ok(ChannelConfig {
        enabled: flag(read(CONFIG_ENABLED)),
        channel_type: match read(CONFIG_TYPE) {
            Some(Value::U32(t)) => Some(t),
            _ => None,
        },
        classic: flag(read(CONFIG_CLASSIC)),
        max_size: match read(CONFIG_MAX_SIZE) {
            Some(Value::U64(n)) => Some(n),
            _ => None,
        },
        log_file_path: match read(CONFIG_LOG_FILE_PATH) {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        },
    })
}

/// Open the log of a channel (access is checked here) and read its counters.
pub fn log_info(channel: &str) -> io::Result<LogInfo> {
    let name = wide(channel)?;
    // SAFETY: NUL-terminated UTF-16 that outlives the call; local session.
    let log = match owned(unsafe { EvtOpenLog(null_mut(), name.as_ptr(), CHANNEL_PATH) }) {
        Err(e) if classic::needed(&e) => return classic::log_info(channel),
        log => log?,
    };
    let read = |id| {
        match variant(|size, buffer, used| {
            // SAFETY: buffer is writable for size bytes, used is a local u32.
            unsafe { EvtGetLogInfo(log.0, id, size, buffer, used) }
        }) {
            Ok(Value::U64(n)) => Some(n),
            _ => None,
        }
    };
    Ok(LogInfo {
        records: read(LOG_RECORDS),
        oldest_record: read(LOG_OLDEST),
        file_size: read(LOG_FILE_SIZE),
    })
}

/// Count events of a channel that match an XPath query, stopping once `cap`
/// is reached. Returns the count and whether it stopped early.
pub fn count(channel: &str, query: &str, cap: u64) -> io::Result<(u64, bool)> {
    let (name, xpath) = (wide(channel)?, wide(query)?);
    // SAFETY: both strings are NUL-terminated UTF-16 that outlive the call.
    let results = match owned(unsafe {
        EvtQuery(
            null_mut(),
            name.as_ptr(),
            xpath.as_ptr(),
            CHANNEL_PATH | QUERY_FORWARD,
        )
    }) {
        Err(e) if classic::needed(&e) => return classic::count(channel, query, cap),
        results => results?,
    };
    let mut total = 0u64;
    let mut events = [null_mut(); BATCH];
    loop {
        if total >= cap {
            return Ok((total, true));
        }
        let mut got = 0u32;
        // SAFETY: events has room for BATCH handles, got is a local u32.
        let ok = unsafe {
            EvtNext(
                results.0,
                BATCH as u32,
                events.as_mut_ptr(),
                NEXT_TIMEOUT_MS,
                0,
                &mut got,
            )
        };
        // Keep the error before EvtClose can change it.
        let error = (ok == 0).then(io::Error::last_os_error);
        let got = (got as usize).min(BATCH);
        for h in &mut events[..got] {
            // SAFETY: event handles returned by EvtNext, each closed once.
            unsafe { EvtClose(*h) };
            *h = null_mut();
        }
        match error {
            None => total += got as u64,
            Some(e) if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS) => {
                return Ok((total, false));
            }
            Some(e) => return Err(e),
        }
    }
}
