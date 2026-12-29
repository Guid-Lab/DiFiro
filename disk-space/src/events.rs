//! UI-27. Events of a live channel, newest first, read only. Every handle is
//! closed before return. Layouts follow winevt.h.
use std::{
    ffi::c_void,
    io,
    ptr::{null, null_mut},
};

use crate::event_record::sid;

pub(crate) mod classic;

type Handle = *mut c_void;

unsafe extern "system" {
    fn EvtOpenChannelEnum(session: Handle, flags: u32) -> Handle;
    fn EvtNextChannelPath(list: Handle, size: u32, path: *mut u16, used: *mut u32) -> i32;
    fn EvtQuery(session: Handle, path: *const u16, query: *const u16, flags: u32) -> Handle;
    fn EvtNext(
        results: Handle,
        size: u32,
        events: *mut Handle,
        timeout: u32,
        flags: u32,
        returned: *mut u32,
    ) -> i32;
    fn EvtSeek(results: Handle, position: i64, bookmark: Handle, timeout: u32, flags: u32) -> i32;
    fn EvtCreateRenderContext(count: u32, paths: *const *const u16, flags: u32) -> Handle;
    fn EvtRender(
        context: Handle,
        event: Handle,
        flags: u32,
        size: u32,
        out: *mut c_void,
        used: *mut u32,
        count: *mut u32,
    ) -> i32;
    fn EvtClose(handle: Handle) -> i32;
}

const CHANNEL_PATH: u32 = 0x1;
const REVERSE: u32 = 0x200;
const CONTEXT_SYSTEM: u32 = 1;
const CONTEXT_USER: u32 = 2;
const RENDER_VALUES: u32 = 0;
const RENDER_XML: u32 = 1;
const NO_MORE_ITEMS: i32 = 259;
const INSUFFICIENT_BUFFER: i32 = 122;
const INVALID_BOUND: i32 = 1734;
const FROM_FIRST: u32 = 1;
const BATCH: usize = 256;
const TIMEOUT_MS: u32 = 30_000;
const LIMIT: u32 = 4 << 20;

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
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().filter(|u| *u != 0).chain([0]).collect()
}

pub fn registered(names: &mut Vec<String>) -> io::Result<()> {
    // SAFETY: local session, reserved flags are zero.
    let list = match owned(unsafe { EvtOpenChannelEnum(null_mut(), 0) }) {
        Err(e) if classic::needed(&e) => return classic::registered(names),
        list => list?,
    };
    let mut path = vec![0u16; 512];
    loop {
        let mut used = 0;
        // SAFETY: size and used count UTF-16 code units, not bytes.
        let ok =
            unsafe { EvtNextChannelPath(list.0, path.len() as u32, path.as_mut_ptr(), &mut used) };
        let n = used as usize;
        if ok == 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(NO_MORE_ITEMS) => return Ok(()),
                Some(INSUFFICIENT_BUFFER) if n > path.len() && n <= 32768 => {
                    path.resize(n, 0);
                    continue;
                }
                _ => return Err(error),
            }
        }
        let units = path.get(..n).ok_or(io::ErrorKind::InvalidData)?;
        let units = units.strip_suffix(&[0]).unwrap_or(units);
        if units.is_empty() || units.contains(&0) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        names.push(String::from_utf16(units).map_err(|_| io::ErrorKind::InvalidData)?);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub provider: String,
    pub event_id: u32,
    pub version: u32,
    pub level: u32,
    pub task: u32,
    pub opcode: u32,
    pub keywords: u64,
    /// FILETIME.
    pub time: u64,
    pub record: u64,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub channel: String,
    pub computer: String,
    pub user: Option<String>,
    /// Values of the event data, in order.
    pub data: Vec<String>,
}

struct Buffer {
    words: Vec<u64>,
    count: usize,
    used: usize,
}

impl Buffer {
    fn render(&mut self, context: Handle, event: Handle, flags: u32) -> io::Result<()> {
        loop {
            let (mut used, mut count) = (0, 0);
            let size = (self.words.len() * 8) as u32;
            // SAFETY: the buffer is writable for size bytes, handles are live.
            let ok = unsafe {
                EvtRender(
                    context,
                    event,
                    flags,
                    size,
                    self.words.as_mut_ptr().cast(),
                    &mut used,
                    &mut count,
                )
            };
            if ok != 0 {
                self.count = count as usize;
                self.used = used as usize;
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(INSUFFICIENT_BUFFER) || used <= size || used > LIMIT {
                return Err(e);
            }
            self.words = vec![0; (used as usize).div_ceil(8)];
        }
    }

    /// Bytes behind a pointer, only when it points into this buffer.
    fn at(&self, pointer: u64) -> Option<&[u8]> {
        let base = self.words.as_ptr() as usize;
        let at = (pointer as usize).checked_sub(base)?;
        // SAFETY: the words are initialised and u8 has no alignment need.
        let all = unsafe {
            std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.words.len() * 8)
        };
        all.get(at..self.used)
    }

    fn slot(&self, i: usize) -> (u64, u32, u32) {
        if i >= self.count || i * 2 + 1 >= self.words.len() {
            return (0, 0, 0);
        }
        let tail = self.words[i * 2 + 1];
        (self.words[i * 2], tail as u32, (tail >> 32) as u32)
    }
    fn number(&self, i: usize) -> Option<u64> {
        let (v, _, kind) = self.slot(i);
        Some(match kind {
            4 => v & 0xff,
            6 => v & 0xffff,
            8 | 20 => v & 0xffff_ffff,
            10 | 17 | 21 => v,
            _ => return None,
        })
    }
    fn text(&self, i: usize) -> Option<String> {
        let (v, n, kind) = self.slot(i);
        self.value(v, n, kind)
    }

    fn value(&self, v: u64, n: u32, kind: u32) -> Option<String> {
        Some(match kind {
            1 => utf16(self.at(v)?),
            2 => {
                let bytes = self.at(v)?;
                let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
                String::from_utf8_lossy(&bytes[..end]).into_owned()
            }
            3 => (v as i8).to_string(),
            4 => (v as u8).to_string(),
            5 => (v as i16).to_string(),
            6 => (v as u16).to_string(),
            7 => (v as i32).to_string(),
            8 => (v as u32).to_string(),
            9 => (v as i64).to_string(),
            10 | 16 => v.to_string(),
            11 => f32::from_bits(v as u32).to_string(),
            12 => f64::from_bits(v).to_string(),
            13 => (v as u32 != 0).to_string(),
            14 => hex(self.at(v)?.get(..n as usize)?),
            15 => guid(self.at(v)?.get(..16)?),
            17 => format!("FILETIME {v}"),
            18 => {
                let b = self.at(v)?.get(..16)?;
                let w = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                    w(0),
                    w(1),
                    w(3),
                    w(4),
                    w(5),
                    w(6),
                    w(7)
                )
            }
            19 => sid(self.at(v)?)?,
            20 => format!("{:#x}", v as u32),
            21 => format!("{v:#x}"),
            // An array of strings holds pointers into the same buffer.
            0x81 => {
                let list = self.at(v)?;
                let all: Vec<String> = list
                    .chunks_exact(size_of::<usize>())
                    .take(n as usize)
                    .filter_map(|c| {
                        let pointer = usize::from_le_bytes(c.try_into().ok()?);
                        self.at(pointer as u64).map(utf16)
                    })
                    .collect();
                all.join(", ")
            }
            _ => return None,
        })
    }
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}
fn hex(bytes: &[u8]) -> String {
    let shown: String = bytes.iter().take(64).map(|b| format!("{b:02X}")).collect();
    if bytes.len() > 64 {
        format!("{shown}… ({} bytes)", bytes.len())
    } else {
        shown
    }
}
fn guid(b: &[u8]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn each(
    channel: &str,
    query: &str,
    mut visit: impl FnMut(Handle) -> io::Result<bool>,
) -> io::Result<()> {
    let (path, query) = (wide(channel), wide(query));
    // SAFETY: terminated strings that outlive the call, local session.
    let results = owned(unsafe {
        EvtQuery(
            null_mut(),
            path.as_ptr(),
            query.as_ptr(),
            CHANNEL_PATH | REVERSE,
        )
    })?;
    let (mut size, mut seen) = (BATCH, 0);
    loop {
        let mut handles = [null_mut(); BATCH];
        let mut got = 0;
        // SAFETY: room for BATCH handles, and size is never larger.
        let ok = unsafe {
            EvtNext(
                results.0,
                size as u32,
                handles.as_mut_ptr(),
                TIMEOUT_MS,
                0,
                &mut got,
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(NO_MORE_ITEMS) => return Ok(()),
                // The events of one call have a common size limit.
                Some(INVALID_BOUND) if size > 1 => {
                    size /= 2;
                    // SAFETY: the open result set, no bookmark.
                    if unsafe { EvtSeek(results.0, seen, null_mut(), 0, FROM_FIRST) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    continue;
                }
                _ => return Err(e),
            }
        }
        let batch: Vec<Owned> = handles[..got as usize].iter().map(|h| Owned(*h)).collect();
        seen += i64::from(got);
        for event in &batch {
            if !visit(event.0)? {
                return Ok(());
            }
        }
    }
}

/// The newest events of a channel that match an XPath query. `user` also
/// reads the values of the event data.
pub fn newest(channel: &str, query: &str, limit: usize, user: bool) -> io::Result<Vec<Event>> {
    // SAFETY: no paths are given for a system or user context.
    let system = match owned(unsafe { EvtCreateRenderContext(0, null(), CONTEXT_SYSTEM) }) {
        Err(e) if classic::needed(&e) => return classic::newest(channel, query, limit, user),
        system => system?,
    };
    // SAFETY: as above.
    let data = owned(unsafe { EvtCreateRenderContext(0, null(), CONTEXT_USER) })?;
    let mut buffer = Buffer {
        words: vec![0; 1024],
        count: 0,
        used: 0,
    };
    let mut out = Vec::new();
    if limit == 0 {
        return Ok(out);
    }
    each(channel, query, |event| {
        buffer.render(system.0, event, RENDER_VALUES)?;
        let small = |i| buffer.number(i).unwrap_or(0) as u32;
        let mut e = Event {
            provider: buffer.text(0).unwrap_or_default(),
            event_id: small(2),
            level: small(4),
            task: small(5),
            opcode: small(6),
            keywords: buffer.number(7).unwrap_or(0),
            time: buffer.number(8).unwrap_or(0),
            record: buffer.number(9).unwrap_or(0),
            pid: buffer.number(12).map(|n| n as u32),
            tid: buffer.number(13).map(|n| n as u32),
            channel: buffer.text(14).unwrap_or_default(),
            computer: buffer.text(15).unwrap_or_default(),
            user: buffer.text(16),
            version: small(17),
            data: Vec::new(),
        };
        if user && buffer.render(data.0, event, RENDER_VALUES).is_ok() {
            e.data = (0..buffer.count)
                .map(|i| buffer.text(i).unwrap_or_default())
                .collect();
        }
        out.push(e);
        Ok(out.len() < limit)
    })?;
    Ok(out)
}

/// The XML of the first event that matches.
pub fn xml(channel: &str, query: &str) -> io::Result<Option<String>> {
    Ok(documents(channel, query, 1)?.pop())
}

/// Gives every event that matches as XML, newest first, until `visit` says no.
pub fn each_document(
    channel: &str,
    query: &str,
    mut visit: impl FnMut(String) -> bool,
) -> io::Result<()> {
    let mut buffer = Buffer {
        words: vec![0; 2048],
        count: 0,
        used: 0,
    };
    let read = each(channel, query, |event| {
        buffer.render(null_mut(), event, RENDER_XML)?;
        let bytes: Vec<u8> = buffer.words[..buffer.used.div_ceil(8).min(buffer.words.len())]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        Ok(visit(utf16(&bytes[..buffer.used.min(bytes.len())])))
    });
    match read {
        // Refused by the first call, before any event was visited.
        Err(e) if classic::needed(&e) => classic::each_document(channel, query, &mut visit),
        read => read,
    }
}

/// Several events as XML, newest first.
pub fn documents(channel: &str, query: &str, limit: usize) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    each_document(channel, query, |document| {
        out.push(document);
        out.len() < limit
    })?;
    Ok(out)
}
