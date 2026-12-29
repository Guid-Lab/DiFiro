//! Event Logging API (advapi32), used only when Windows has no wevtapi.dll,
//! so before Vista. Read only: logs are opened, never cleared or registered.
use super::Event;
use crate::{
    event_record::{Filter, Record},
    eventlog::{ChannelConfig, LogInfo},
    registry::{Key, Root, Value, expand},
};
use std::{ffi::c_void, io, ptr::null};

type Handle = *mut c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenEventLogW(server: *const u16, source: *const u16) -> Handle;
    fn ReadEventLogW(
        log: Handle,
        flags: u32,
        offset: u32,
        buffer: *mut c_void,
        size: u32,
        read: *mut u32,
        needed: *mut u32,
    ) -> i32;
    fn GetNumberOfEventLogRecords(log: Handle, records: *mut u32) -> i32;
    fn GetOldestEventLogRecord(log: Handle, oldest: *mut u32) -> i32;
    fn CloseEventLog(log: Handle) -> i32;
}

const LOGS: &str = r"SYSTEM\CurrentControlSet\Services\EventLog";
const SEQUENTIAL: u32 = 1;
const BACKWARDS: u32 = 8;
const FILE_NOT_FOUND: u32 = 2;
const HANDLE_EOF: i32 = 38;
const CALL_NOT_IMPLEMENTED: i32 = 120;
const INSUFFICIENT_BUFFER: i32 = 122;
const INVALID_QUERY: i32 = 15001;
const CHANNEL_NOT_FOUND: i32 = 15007;
/// The largest buffer that ReadEventLogW accepts.
const LARGEST: usize = 0x7ffff;

pub(crate) fn needed(e: &io::Error) -> bool {
    e.raw_os_error() == Some(CALL_NOT_IMPLEMENTED)
}

struct Log(Handle);
impl Drop for Log {
    fn drop(&mut self) {
        // SAFETY: a non-null handle of OpenEventLogW, closed only here.
        unsafe { CloseEventLog(self.0) };
    }
}

fn code(n: u32) -> io::Error {
    io::Error::from_raw_os_error(n as i32)
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// OpenEventLogW gives the Application log for a name it does not know, so
/// the name is looked up first.
fn settings(channel: &str) -> io::Result<Key> {
    if channel.is_empty() || channel.contains(['\0', '\\']) {
        return Err(io::Error::from_raw_os_error(CHANNEL_NOT_FOUND));
    }
    Key::open(Root::LocalMachine, &format!(r"{LOGS}\{channel}")).map_err(|n| match n {
        FILE_NOT_FOUND => io::Error::from_raw_os_error(CHANNEL_NOT_FOUND),
        n => code(n),
    })
}

fn open(channel: &str) -> io::Result<Log> {
    settings(channel)?;
    let name: Vec<u16> = channel.encode_utf16().chain([0]).collect();
    // SAFETY: a terminated name that outlives the call, local computer.
    let log = unsafe { OpenEventLogW(null(), name.as_ptr()) };
    if log.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Log(log))
    }
}

pub(super) fn registered(names: &mut Vec<String>) -> io::Result<()> {
    let logs = Key::open(Root::LocalMachine, LOGS).map_err(code)?;
    names.extend(logs.subkeys().map_err(code)?.into_iter().map(|k| k.name));
    Ok(())
}

/// Matching records, newest first, until `visit` says no.
fn each(channel: &str, query: &str, mut visit: impl FnMut(Record) -> bool) -> io::Result<()> {
    let filter = Filter::parse(query).ok_or_else(|| io::Error::from_raw_os_error(INVALID_QUERY))?;
    let log = open(channel)?;
    // DWORD words keep the alignment of EVENTLOGRECORD.
    let mut buffer = vec![0u32; 0x4000];
    loop {
        let (mut read, mut need) = (0, 0);
        // SAFETY: the buffer is writable for the given size, outputs are locals.
        let ok = unsafe {
            ReadEventLogW(
                log.0,
                SEQUENTIAL | BACKWARDS,
                0,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 4) as u32,
                &mut read,
                &mut need,
            )
        };
        if let Err(e) = check(ok) {
            let need = need as usize;
            match e.raw_os_error() {
                Some(HANDLE_EOF) => return Ok(()),
                Some(INSUFFICIENT_BUFFER) if need > buffer.len() * 4 && need <= LARGEST => {
                    buffer = vec![0; need.div_ceil(4)];
                    continue;
                }
                _ => return Err(e),
            }
        }
        let bytes: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut rest = bytes.get(..read as usize).unwrap_or_default();
        if rest.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        while !rest.is_empty() {
            let (record, len) = Record::parse(rest).ok_or(io::ErrorKind::InvalidData)?;
            rest = &rest[len..];
            if filter.matches(&record) && !visit(record) {
                return Ok(());
            }
        }
    }
}

pub(super) fn newest(
    channel: &str,
    query: &str,
    limit: usize,
    user: bool,
) -> io::Result<Vec<Event>> {
    let mut out = Vec::new();
    if limit == 0 {
        return Ok(out);
    }
    each(channel, query, |r| {
        out.push(Event {
            event_id: r.id.into(),
            level: r.level(),
            task: r.category.into(),
            keywords: r.keywords(),
            time: r.filetime(),
            record: r.number.into(),
            channel: channel.to_owned(),
            data: if user { r.strings } else { Vec::new() },
            provider: r.source,
            computer: r.computer,
            user: r.user,
            ..Event::default()
        });
        out.len() < limit
    })?;
    Ok(out)
}

pub(super) fn each_document(
    channel: &str,
    query: &str,
    visit: &mut dyn FnMut(String) -> bool,
) -> io::Result<()> {
    each(channel, query, |r| visit(r.xml(channel)))
}

pub(crate) fn count(channel: &str, query: &str, cap: u64) -> io::Result<(u64, bool)> {
    let mut total = 0;
    if cap == 0 {
        return Ok((0, true));
    }
    each(channel, query, |_| {
        total += 1;
        total < cap
    })?;
    Ok((total, total >= cap))
}

pub(crate) fn channel_config(channel: &str) -> io::Result<ChannelConfig> {
    let key = settings(channel)?;
    let read = |name| key.value(name).ok().flatten();
    Ok(ChannelConfig {
        enabled: Some(true),
        channel_type: Some(0),
        classic: Some(true),
        max_size: read("MaxSize")
            .and_then(|v| Some(u32::from_le_bytes(v.data.get(..4)?.try_into().ok()?).into())),
        log_file_path: read("File").map(|v| text(&v)),
    })
}

fn text(v: &Value) -> String {
    let units: Vec<u16> = v
        .data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

pub(crate) fn log_info(channel: &str) -> io::Result<LogInfo> {
    let log = open(channel)?;
    let read = |get: unsafe extern "system" fn(Handle, *mut u32) -> i32| {
        let mut n = 0;
        // SAFETY: a live log handle and a local output.
        check(unsafe { get(log.0, &mut n) })
            .ok()
            .map(|()| u64::from(n))
    };
    let path = channel_config(channel)?.log_file_path;
    Ok(LogInfo {
        records: read(GetNumberOfEventLogRecords),
        oldest_record: read(GetOldestEventLogRecord),
        file_size: path
            .and_then(|p| std::fs::metadata(expand(&p)).ok())
            .map(|m| m.len()),
    })
}
