//! UI-20. Live process list with the fields shown by Process Explorer.
//! The result is a view of the running system, not evidence.
pub mod analysis;
pub mod assemblies;
pub mod connections;
pub mod directory;
pub mod directory_events;
pub mod disk;
pub mod domain;
pub mod file;
pub mod find;
pub mod folders;
pub mod hardware;
pub mod hashlookup;
pub mod host;
pub(crate) mod inflate;
pub mod jobs;
pub mod logs;
pub mod machines;
pub mod memcheck;
pub mod memdump;
pub mod memtext;
pub mod memyara;
pub mod modules;
pub mod net;
pub mod page;
pub mod process;
pub mod process_job;
pub mod reading;
pub mod registry;
pub mod scan;
pub mod services;
pub mod stacks;
pub mod startup;
pub mod usage;
pub mod variables;
pub mod volume;
pub mod waits;
pub mod win;

use serde::Serialize;
use std::collections::HashMap;

use crate::original::utc;
use crate::{Error, Result};

pub const SCHEMA: &str = "difiro.live-processes/1";
const SOURCE: &str =
    "NtQuerySystemInformation(SystemProcessInformation), QueryFullProcessImageNameW";
const NOTE: &str = "Live view is not evidence. Nothing is saved.";

/// Offsets in SYSTEM_PROCESS_INFORMATION as this program receives it.
struct Layout {
    word: usize,
    header: usize,
    thread: usize,
    name: usize,
    pid: usize,
    parent: usize,
    handles: usize,
    session: usize,
    virtual_size: usize,
    working_set: usize,
}
#[cfg(any(test, target_pointer_width = "64"))]
const WIN64: Layout = Layout {
    word: 8,
    header: 0x100,
    thread: 0x50,
    name: 0x40,
    pid: 0x50,
    parent: 0x58,
    handles: 0x60,
    session: 0x64,
    virtual_size: 0x78,
    working_set: 0x90,
};
#[cfg(any(test, target_pointer_width = "32"))]
const WIN32: Layout = Layout {
    word: 4,
    header: 0xB8,
    thread: 0x40,
    name: 0x3C,
    pid: 0x44,
    parent: 0x48,
    handles: 0x4C,
    session: 0x50,
    virtual_size: 0x5C,
    working_set: 0x68,
};
#[cfg(target_pointer_width = "64")]
const NATIVE: Layout = WIN64;
#[cfg(target_pointer_width = "32")]
const NATIVE: Layout = WIN32;
const MAX_PROCESSES: usize = 65_536;

/// One record of the process table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
    pub created: u64,
    pub cpu: u64,
    pub working_set: u64,
    pub virtual_size: u64,
    pub threads: u32,
    pub handles: u32,
    pub session: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Image {
    /// "ok", "failed", "exited" or "not_applicable".
    pub state: &'static str,
    pub path: Option<String>,
    /// Win32 error of a failed read.
    pub error: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Process {
    pub pid: u32,
    pub parent_pid: u32,
    /// "running", "exited", "pid_reused" or "none".
    pub parent_status: &'static str,
    pub name: String,
    pub cpu_time: String,
    /// 100 ns units as decimal text: JSON readers keep all 64 bits.
    pub cpu_ticks: String,
    pub working_set_bytes: u64,
    pub virtual_size_bytes: String,
    pub threads: u32,
    pub handles: u32,
    pub session: u32,
    /// Absent for the system processes that have no start time.
    pub started_utc: Option<String>,
    pub started_filetime: String,
    pub image: Image,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub evidence: bool,
    pub source: &'static str,
    pub read_started_utc: String,
    pub read_finished_utc: String,
    pub state: &'static str,
    pub count: usize,
    /// Processes whose image path could not be read.
    pub unread_paths: usize,
    pub processes: Vec<Process>,
    pub note: &'static str,
}

/// One value read with its own Windows call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Field<T> {
    /// "ok", "none", "failed" or "not_applicable".
    pub state: &'static str,
    pub value: Option<T>,
    /// Win32 error of a failed read.
    pub error: Option<u32>,
}

impl<T> Field<T> {
    fn ok(value: T) -> Self {
        Self {
            state: "ok",
            value: Some(value),
            error: None,
        }
    }
    fn empty(state: &'static str) -> Self {
        Self {
            state,
            value: None,
            error: None,
        }
    }
    fn failed(error: u32) -> Self {
        Self {
            state: "failed",
            value: None,
            error: Some(error),
        }
    }
}

fn refuse(detail: &str) -> Error {
    Error::Invalid(detail.into())
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

impl Layout {
    fn word_at(&self, b: &[u8], at: usize) -> u64 {
        if self.word == 8 {
            u64_at(b, at)
        } else {
            u32_at(b, at).into()
        }
    }
}

/// Parse the table written by Windows at address `base`.
pub fn parse(table: &[u8], base: u64) -> Result<Vec<Raw>> {
    parse_as(&NATIVE, table, base)
}

/// The record of every process, each with its complete thread list.
fn records<'a>(layout: &Layout, table: &'a [u8]) -> Result<Vec<&'a [u8]>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        if out.len() == MAX_PROCESSES {
            return Err(refuse("too many processes"));
        }
        let rest = table
            .get(at..)
            .filter(|r| r.len() >= layout.header)
            .ok_or_else(|| refuse("truncated process record"))?;
        let next = u32_at(rest, 0) as usize;
        let record = if next == 0 {
            rest
        } else {
            rest.get(..next)
                .filter(|r| r.len() >= layout.header && next.is_multiple_of(layout.word))
                .ok_or_else(|| refuse("invalid process record length"))?
        };
        if (u32_at(record, 4) as usize)
            .checked_mul(layout.thread)
            .is_none_or(|n| n > record.len() - layout.header)
        {
            return Err(refuse("thread list outside the process record"));
        }
        out.push(record);
        if next == 0 {
            return Ok(out);
        }
        at += next;
    }
}

fn id_at(layout: &Layout, record: &[u8], at: usize) -> Result<u32> {
    u32::try_from(layout.word_at(record, at)).map_err(|_| refuse("process ID out of range"))
}

/// One thread of a process in the process table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    pub tid: u32,
    pub created: u64,
    pub kernel: u64,
    pub user: u64,
    pub priority: i32,
    pub base_priority: i32,
    pub switches: u32,
    pub state: u32,
    pub wait: u32,
}

/// Creation time and threads of one process, when the table has it.
fn threads_as(layout: &Layout, table: &[u8], pid: u32) -> Result<Option<(u64, Vec<Thread>)>> {
    for record in records(layout, table)? {
        if id_at(layout, record, layout.pid)? != pid {
            continue;
        }
        // The thread ID follows the start address and the process ID.
        let tid = 0x18 + if layout.word == 8 { 0x18 } else { 0xC };
        let rest = tid + layout.word;
        let count = u32_at(record, 4) as usize;
        let list = &record[layout.header..layout.header + count * layout.thread];
        let threads = list
            .chunks_exact(layout.thread)
            .map(|t| {
                Ok(Thread {
                    tid: id_at(layout, t, tid)?,
                    created: u64_at(t, 0x10),
                    kernel: u64_at(t, 0),
                    user: u64_at(t, 8),
                    priority: u32_at(t, rest) as i32,
                    base_priority: u32_at(t, rest + 4) as i32,
                    switches: u32_at(t, rest + 8),
                    state: u32_at(t, rest + 0xC),
                    wait: u32_at(t, rest + 0x10),
                })
            })
            .collect::<Result<_>>()?;
        return Ok(Some((u64_at(record, 0x20), threads)));
    }
    Ok(None)
}

fn parse_as(layout: &Layout, table: &[u8], base: u64) -> Result<Vec<Raw>> {
    let mut rows = Vec::new();
    for record in records(layout, table)? {
        let pid = id_at(layout, record, layout.pid)?;
        rows.push(Raw {
            pid,
            parent: id_at(layout, record, layout.parent)?,
            name: name(layout, table, base, record, pid)?,
            created: u64_at(record, 0x20),
            cpu: u64_at(record, 0x28)
                .checked_add(u64_at(record, 0x30))
                .ok_or_else(|| refuse("CPU time out of range"))?,
            working_set: layout.word_at(record, layout.working_set),
            virtual_size: layout.word_at(record, layout.virtual_size),
            threads: u32_at(record, 4),
            handles: u32_at(record, layout.handles),
            session: u32_at(record, layout.session),
        });
    }
    let mut seen = std::collections::HashSet::new();
    if !rows.iter().all(|r| seen.insert(r.pid)) {
        return Err(refuse("repeated process ID"));
    }
    Ok(rows)
}

/// The name must lie inside the table: its pointer is never followed.
fn name(layout: &Layout, table: &[u8], base: u64, record: &[u8], pid: u32) -> Result<String> {
    let len = usize::from(u16::from_le_bytes([record[0x38], record[0x39]]));
    if len == 0 {
        return if pid == 0 {
            Ok("System Idle Process".into())
        } else {
            Err(refuse("process without a name"))
        };
    }
    let text = layout
        .word_at(record, layout.name)
        .checked_sub(base)
        .and_then(|s| usize::try_from(s).ok())
        .and_then(|s| table.get(s..s.checked_add(len)?))
        .filter(|t| t.len().is_multiple_of(2))
        .ok_or_else(|| refuse("process name outside the table"))?;
    let units: Vec<u16> = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

/// h:mm:ss.fff, truncated to milliseconds.
pub fn cpu_time(ticks: u64) -> String {
    let ms = ticks / 10_000;
    let (s, ms) = (ms / 1000, ms % 1000);
    format!("{}:{:02}:{:02}.{ms:03}", s / 3600, s / 60 % 60, s % 60)
}

/// Result of opening one process: its creation time and its image path.
pub type Opened = std::result::Result<(u64, std::result::Result<String, u32>), u32>;

fn image(raw: &Raw, open: &mut dyn FnMut(u32) -> Opened) -> Image {
    let state = |state, path, error| Image { state, path, error };
    // Idle and System have no image file.
    if matches!(raw.pid, 0 | 4) {
        return state("not_applicable", None, None);
    }
    match open(raw.pid) {
        // The PID no longer exists or belongs to a newer process.
        Err(87) => state("exited", None, None),
        Ok((created, _)) if created != raw.created => state("exited", None, None),
        Ok((_, Ok(path))) => state("ok", Some(path), None),
        Ok((_, Err(e))) | Err(e) => state("failed", None, Some(e)),
    }
}

/// Build the view in table order. `open` is called once per process.
pub fn view(
    raw: &[Raw],
    open: &mut dyn FnMut(u32) -> Opened,
    started: u64,
    finished: &dyn Fn() -> u64,
) -> Report {
    let created: HashMap<u32, u64> = raw.iter().map(|r| (r.pid, r.created)).collect();
    let processes: Vec<Process> = raw
        .iter()
        .map(|r| Process {
            pid: r.pid,
            parent_pid: r.parent,
            parent_status: match created.get(&r.parent) {
                _ if matches!(r.pid, 0 | 4) => "none",
                None => "exited",
                Some(parent) if *parent > r.created => "pid_reused",
                Some(_) => "running",
            },
            name: r.name.clone(),
            cpu_time: cpu_time(r.cpu),
            cpu_ticks: r.cpu.to_string(),
            working_set_bytes: r.working_set,
            virtual_size_bytes: r.virtual_size.to_string(),
            threads: r.threads,
            handles: r.handles,
            session: r.session,
            started_utc: (r.created != 0).then(|| utc(r.created)),
            started_filetime: r.created.to_string(),
            image: image(r, open),
        })
        .collect();
    let unread = processes
        .iter()
        .filter(|p| p.image.state == "failed")
        .count();
    Report {
        schema: SCHEMA,
        evidence: false,
        source: SOURCE,
        read_started_utc: utc(started),
        read_finished_utc: utc(finished()),
        state: if unread == 0 { "ok" } else { "partial" },
        count: processes.len(),
        unread_paths: unread,
        processes,
        note: NOTE,
    }
}

#[cfg(windows)]
fn read_table() -> std::result::Result<(Vec<u8>, u64), u32> {
    difiro_disk_space::live_processes::table()
}
#[cfg(not(windows))]
fn read_table() -> std::result::Result<(Vec<u8>, u64), u32> {
    Err(50)
}

fn table_bytes() -> Result<(Vec<u8>, u64)> {
    read_table().map_err(|e| {
        refuse(&format!(
            "the process list could not be read, Win32 error {e}"
        ))
    })
}

fn table() -> Result<Vec<Raw>> {
    let (table, base) = table_bytes()?;
    parse(&table, base)
}

fn threads(pid: u32) -> Result<Option<(u64, Vec<Thread>)>> {
    threads_as(&NATIVE, &table_bytes()?.0, pid)
}

#[cfg(windows)]
pub fn processes() -> Result<Report> {
    let started = crate::cred::now();
    Ok(view(
        &table()?,
        &mut difiro_disk_space::live_processes::image,
        started,
        &crate::cred::now,
    ))
}

#[cfg(not(windows))]
pub fn processes() -> Result<Report> {
    Err(refuse("available only on Windows"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = WIN64.header;
    const THREAD: usize = WIN64.thread;
    const BASE: u64 = 0x7000_0000;

    fn parse(table: &[u8], base: u64) -> Result<Vec<Raw>> {
        parse_as(&WIN64, table, base)
    }

    #[test]
    fn threads_are_read_in_both_widths() {
        for layout in [&WIN64, &WIN32] {
            let mut b = vec![0u8; layout.header + 2 * layout.thread];
            b[4] = 2;
            put(&mut b, 0x20, 77);
            b[layout.pid] = 9;
            let at = layout.header + layout.thread;
            put(&mut b, at, 10);
            put(&mut b, at + 8, 20);
            put(&mut b, at + 0x10, 30);
            // The fields after the start address, as CLIENT_ID and numbers.
            let tid = if layout.word == 8 { 0x30 } else { 0x24 };
            b[at + tid] = 12;
            for (i, v) in [8u8, 9, 40, 5, 6].into_iter().enumerate() {
                b[at + tid + layout.word + 4 * i] = v;
            }
            let (created, threads) = threads_as(layout, &b, 9).unwrap().unwrap();
            assert_eq!((created, threads.len()), (77, 2));
            let expected = Thread {
                tid: 12,
                created: 30,
                kernel: 10,
                user: 20,
                priority: 8,
                base_priority: 9,
                switches: 40,
                state: 5,
                wait: 6,
            };
            assert_eq!(threads[1], expected);
            assert!(threads_as(layout, &b, 8).unwrap().is_none());
            b.pop();
            assert!(threads_as(layout, &b, 9).is_err());
        }
    }

    #[test]
    fn a_32_bit_table_is_read_with_its_own_offsets() {
        let mut t = vec![0u8; 0x248];
        let mut set = |at: usize, v: u32| t[at..at + 4].copy_from_slice(&v.to_le_bytes());
        // The idle process has no name; the next record starts at 0xF8.
        set(0, 0xF8);
        set(4, 1);
        let r = 0xF8;
        set(r + 4, 2);
        set(r + 0x20, 7);
        set(r + 0x28, 3);
        set(r + 0x30, 4);
        set(r + 0x38, 0x0010_000A);
        set(r + 0x3C, BASE as u32 + 0xF8 + 0x138);
        set(r + 0x44, 616);
        set(r + 0x48, 4);
        set(r + 0x4C, 21);
        set(r + 0x50, 9);
        set(r + 0x5C, 0x40_0000);
        set(r + 0x68, 0x5000);
        for (i, unit) in "a.exe".encode_utf16().enumerate() {
            t[r + 0x138 + 2 * i..][..2].copy_from_slice(&unit.to_le_bytes());
        }
        let rows = parse_as(&WIN32, &t, BASE).unwrap();
        assert_eq!(rows[0].name, "System Idle Process");
        assert_eq!(
            rows[1],
            Raw {
                pid: 616,
                parent: 4,
                name: "a.exe".into(),
                created: 7,
                cpu: 7,
                working_set: 0x5000,
                virtual_size: 0x40_0000,
                threads: 2,
                handles: 21,
                session: 9,
            }
        );
        assert!(parse_as(&WIN32, &t[..0xF8 + 0xB7], BASE).is_err());
        assert!(parse_as(&WIN32, &t, BASE + 0x1000).is_err());
    }
    const T: u64 = 134_413_344_000_000_000;

    struct P(u64, u64, &'static str, u64, u32);

    fn put(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn table(list: &[P]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, p) in list.iter().enumerate() {
            let text: Vec<u8> = p.2.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let fixed = HEADER + THREAD * p.4 as usize;
            let len = (fixed + text.len()).next_multiple_of(8);
            let mut r = vec![0u8; len];
            if i + 1 < list.len() {
                r[..4].copy_from_slice(&(len as u32).to_le_bytes());
            }
            r[4..8].copy_from_slice(&p.4.to_le_bytes());
            put(&mut r, 0x20, p.3);
            put(&mut r, 0x28, 10_000);
            put(&mut r, 0x30, 25_000);
            r[0x38..0x3a].copy_from_slice(&(text.len() as u16).to_le_bytes());
            put(&mut r, 0x40, BASE + (out.len() + fixed) as u64);
            put(&mut r, 0x50, p.0);
            put(&mut r, 0x58, p.1);
            r[0x60..0x64].copy_from_slice(&77u32.to_le_bytes());
            r[0x64..0x68].copy_from_slice(&1u32.to_le_bytes());
            put(&mut r, 0x78, 5 << 40);
            put(&mut r, 0x90, 4096);
            r[fixed..fixed + text.len()].copy_from_slice(&text);
            out.extend(r);
        }
        out
    }

    fn sample() -> Vec<u8> {
        table(&[
            P(0, 0, "", 0, 2),
            P(4, 0, "System", T, 1),
            P(100, 4, "zażółć.exe", T + 10, 3),
            P(200, 100, "child.exe", T + 5, 1),
            P(300, 999, "orphan.exe", T + 20, 1),
        ])
    }

    #[test]
    fn fields_are_read_from_their_offsets() {
        let rows = parse(&sample(), BASE).unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].name, "System Idle Process");
        assert_eq!(
            rows[2],
            Raw {
                pid: 100,
                parent: 4,
                name: "zażółć.exe".into(),
                created: T + 10,
                cpu: 35_000,
                working_set: 4096,
                virtual_size: 5 << 40,
                threads: 3,
                handles: 77,
                session: 1,
            }
        );
    }

    #[test]
    fn damaged_tables_are_refused() {
        let good = sample();
        assert!(parse(&[], BASE).is_err());
        assert!(parse(&good[..good.len() - 40], BASE).is_err());
        assert!(parse(&good, BASE + (1 << 20)).is_err());
        for (at, v) in [(0, 8u32), (0, 0x101), (0, u32::MAX), (4, u32::MAX)] {
            let mut bad = good.clone();
            bad[at..at + 4].copy_from_slice(&v.to_le_bytes());
            assert!(parse(&bad, BASE).is_err(), "{at} {v}");
        }
        let mut wide = good.clone();
        put(&mut wide, 0x50, 1 << 32);
        assert!(parse(&wide, BASE).is_err());
        assert!(parse(&table(&[P(7, 0, "a", T, 1), P(7, 0, "b", T, 1)]), BASE).is_err());
        assert!(parse(&table(&[P(7, 0, "", T, 1)]), BASE).is_err());
    }

    #[test]
    fn unread_and_exited_processes_stay_visible() {
        let rows = parse(&sample(), BASE).unwrap();
        let mut asked = Vec::new();
        let r = view(
            &rows,
            &mut |pid| {
                asked.push(pid);
                match pid {
                    100 => Err(5),
                    200 => Ok((T + 5, Ok(r"C:\x\child.exe".into()))),
                    _ => Ok((T + 99, Ok(r"C:\x\other.exe".into()))),
                }
            },
            T,
            &|| T + 1,
        );
        assert_eq!(asked, [100, 200, 300]);
        assert_eq!((r.state, r.count, r.unread_paths), ("partial", 5, 1));
        assert!(!r.evidence);
        let seen: Vec<_> = r
            .processes
            .iter()
            .map(|p| (p.image.state, p.image.error, p.parent_status))
            .collect();
        assert_eq!(
            seen,
            [
                ("not_applicable", None, "none"),
                ("not_applicable", None, "none"),
                ("failed", Some(5), "running"),
                ("ok", None, "pid_reused"),
                ("exited", None, "exited"),
            ]
        );
        assert_eq!(r.processes[4].image.path, None);
        assert_eq!(r.processes[0].started_utc, None);
        assert_eq!(view(&rows[..2], &mut |_| Err(5), T, &|| T).state, "ok");
    }

    #[test]
    fn cpu_time_has_milliseconds_and_long_hours() {
        assert_eq!(cpu_time(0), "0:00:00.000");
        assert_eq!(cpu_time(35_999), "0:00:00.003");
        assert_eq!(cpu_time(1_234_567 * 10_000_000), "342:56:07.000");
    }
}
