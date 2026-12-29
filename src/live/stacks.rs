//! UI-42. The user-mode stacks of the waiting threads of one process. No
//! thread is stopped, nothing is downloaded and no debug symbols are used.
use super::memcheck::{Block, IMAGE, Memory, blocks, holding, place, runs};
use super::page::{Tab, tab};
use super::process::{cause, opened, same, target};
use super::reading::{MAX_ROWS, Reading};
use super::win::details::{self as api, Read};
use super::win::{Space, stack};
use crate::Result;
use crate::grid::spec::{self, Spec};
use crate::grid::{Column, Missing};
use serde_json::{Value, json};
use stack::Registers;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

const T: &str = "stacks";
/// Longest wait for one thread. Windows can leave the question unanswered.
const ANSWER: Duration = Duration::from_secs(10);
const LIMIT: Duration = Duration::from_secs(60);
const FRAMES: usize = 256;
const WAITING: u32 = 5;
const TRIES: usize = 3;
const SP: usize = 4;
const BP: usize = 5;
/// Parts of one function, each with its own unwind data.
const PARTS: usize = 32;
const EXPORTS: u32 = 16 << 20;
/// Furthest name before an address whose function has no known start.
const NEAR: u32 = 4096;

const RUNNING: &str = "Running, so its stack cannot be read without stopping it";
const MOVED: &str = "The thread ran while its stack was read";
const NO_FILE: &str = "Code without a program file";
const ENDS_NO_FILE: &str = "Code without a program file, the callers are not known";
const NOT_CODE: &str = "Not an address of code, the callers are not known";
const NO_DATA: &str = "No unwind data, the callers are not known";
const LOST: &str = "The stack could not be read further";
const MANY: &str = "More functions follow";

pub const STACKS: &[Tab] = &[tab(Spec {
    id: T,
    title: "Stacks",
    rows: "/tables/stacks",
    key: &["/tid", "/frame"],
    fields: &[
        spec::number("TID", 70, "/tid"),
        spec::number("Frame", 70, "/frame").or(Missing::NotApplicable),
        spec::text("Location", 270, "/location").or(Missing::NotApplicable),
        spec::text("Nearest Export", 300, "/export"),
        spec::field(
            Column::new("Address", 150).right(),
            "/address",
            spec::Kind::Hex,
        )
        .or(Missing::NotApplicable),
        spec::field(
            Column::new("Stack Address", 150).right(),
            "/stack",
            spec::Kind::Hex,
        )
        .or(Missing::NotApplicable),
        spec::text("Remark", 420, "/remark"),
    ],
    sort: None,
})];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Frame {
    at: u64,
    sp: u64,
    location: String,
    export: Option<String>,
    remark: Option<&'static str>,
}

fn dword(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?))
}

/// One program file as it is in the memory of the process.
#[derive(Default)]
struct Image {
    base: u64,
    /// RUNTIME_FUNCTION entries: their first address and their number.
    functions: (u64, u32),
    exports: BTreeMap<u32, String>,
}

impl Image {
    fn read(memory: &dyn Memory, base: u64) -> Option<Self> {
        let mut head = [0; 64];
        memory.read(base, &mut head).ok()?;
        let new = dword(&head, 60).filter(|_| head.starts_with(b"MZ"))?;
        // The signature, the file header and the optional header.
        let mut head = [0; 24 + 240];
        memory.read(base + u64::from(new), &mut head).ok()?;
        let list = match (&head[..4], &head[24..26]) {
            (b"PE\0\0", [0x0B, 2]) => 24 + 112,
            (b"PE\0\0", [0x0B, 1]) => 24 + 96,
            _ => return None,
        };
        let count = dword(&head, list - 4)?;
        let part = |n: usize| {
            let known = (n as u32) < count;
            let (at, size) = (dword(&head, list + 8 * n)?, dword(&head, list + 8 * n + 4)?);
            (known && at != 0).then_some((at, size))
        };
        let functions = part(3).map_or((0, 0), |(at, size)| (base + u64::from(at), size / 12));
        let exports = part(0)
            .filter(|(_, size)| (40..=EXPORTS).contains(size))
            .and_then(|(at, size)| {
                let mut all = vec![0; size as usize];
                memory.read(base + u64::from(at), &mut all).ok()?;
                exports(at, &all)
            });
        Some(Self {
            base,
            functions,
            exports: exports.unwrap_or_default(),
        })
    }

    /// The entry of the function that holds this address.
    fn function(&self, memory: &dyn Memory, rva: u32) -> Read<Option<[u32; 3]>> {
        let (mut from, mut to) = (0, self.functions.1);
        while from < to {
            let middle = from + (to - from) / 2;
            let entry = entry(memory, self.functions.0 + u64::from(middle) * 12)?;
            if rva < entry[0] {
                to = middle;
            } else if rva >= entry[1] {
                from = middle + 1;
            } else {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// `begin` is the start of the function when it is known.
    fn export(&self, rva: u32, begin: Option<u32>) -> Option<String> {
        let (at, name) = self.exports.range(..=rva).next_back()?;
        let close = match begin {
            Some(begin) => *at >= begin,
            None => rva - at <= NEAR,
        };
        close.then(|| format!("{name}+0x{:X}", rva - at))
    }
}

fn entry(memory: &dyn Memory, at: u64) -> Read<[u32; 3]> {
    let mut b = [0; 12];
    memory.read(at, &mut b)?;
    Ok([0, 4, 8].map(|n| dword(&b, n).unwrap_or_default()))
}

/// Names of an export directory that was read as one block.
fn exports(start: u32, all: &[u8]) -> Option<BTreeMap<u32, String>> {
    let inside = |rva: u32| rva.checked_sub(start).map(|n| n as usize);
    let functions = dword(all, 20)?.min(0x1_0000);
    let names = dword(all, 24)?.min(0x1_0000);
    let addresses = inside(dword(all, 28)?)?;
    let texts = inside(dword(all, 32)?)?;
    let numbers = inside(dword(all, 36)?)?;
    let mut out = BTreeMap::new();
    for n in 0..names as usize {
        let number = all.get(numbers + 2 * n..)?.first_chunk()?;
        let number = u16::from_le_bytes(*number);
        if u32::from(number) >= functions {
            continue;
        }
        let at = dword(all, addresses + 4 * usize::from(number))?;
        // An address inside the directory is the name of another module.
        if inside(at).is_some_and(|n| n < all.len()) {
            continue;
        }
        let Some(text) = inside(dword(all, texts + 4 * n)?).and_then(|n| all.get(n..)) else {
            continue;
        };
        let Some(end) = text.iter().take(512).position(|b| *b == 0) else {
            continue;
        };
        out.entry(at)
            .or_insert_with(|| String::from_utf8_lossy(&text[..end]).into_owned());
    }
    Some(out)
}

struct Walk<'a> {
    memory: &'a dyn Memory,
    all: &'a [Block<'a>],
    wide: bool,
    images: HashMap<u64, Rc<Image>>,
}

/// What one step to the caller found out about the function.
struct Step {
    begin: Option<u32>,
    /// The registers are those of an interrupted function, not of a caller.
    interrupted: bool,
}

impl Walk<'_> {
    fn image(&mut self, base: u64) -> Rc<Image> {
        let memory = self.memory;
        let new = || {
            let empty = Image {
                base,
                ..Image::default()
            };
            Rc::new(Image::read(memory, base).unwrap_or(empty))
        };
        self.images.entry(base).or_insert_with(new).clone()
    }

    fn word(&self, at: u64) -> Read<u64> {
        let mut b = [0; 8];
        self.memory
            .read(at, &mut b[..if self.wide { 8 } else { 4 }])?;
        Ok(u64::from_le_bytes(b))
    }

    fn pop(&self, r: &mut Registers) -> Read<u64> {
        let value = self.word(r.general[SP])?;
        r.general[SP] += if self.wide { 8 } else { 4 };
        Ok(value)
    }

    fn code(&self, at: u64) -> Option<&Block<'_>> {
        let b = holding(self.all, at)?;
        let holds = |m: &&&api::Region| m.base <= at && at < m.base + m.size;
        b.regions
            .iter()
            .find(holds)
            .is_some_and(|m| runs(m))
            .then_some(b)
    }

    /// The program file at an address and the address inside it.
    fn inside(&mut self, at: u64) -> Option<(Rc<Image>, u32)> {
        let base = self.code(at).filter(|b| b.kind == IMAGE)?.base;
        let rva = u32::try_from(at - base).ok()?;
        Some((self.image(base), rva))
    }

    fn frame(&mut self, r: &Registers) -> Frame {
        Frame {
            at: r.ip,
            sp: r.general[SP],
            location: place(self.all, r.ip),
            ..Frame::default()
        }
    }

    fn walk(&mut self, r: Registers) -> Vec<Frame> {
        let mut out = if self.wide {
            self.walk_wide(r)
        } else {
            self.walk_narrow(r)
        };
        if out.len() > FRAMES {
            out.truncate(FRAMES);
            out[FRAMES - 1].remark = Some(MANY);
        }
        out
    }

    fn walk_wide(&mut self, mut r: Registers) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut interrupted = true;
        while r.ip != 0 && out.len() <= FRAMES {
            let mut frame = self.frame(&r);
            let before = r.general[SP];
            let step = match self.inside(r.ip) {
                Some((image, rva)) => {
                    let step = self.caller(&image, rva, &mut r, interrupted);
                    let begin = step.as_ref().ok().and_then(|s| s.begin);
                    frame.export = image.export(rva, begin);
                    step
                }
                None if self.code(r.ip).is_some() => Err(ENDS_NO_FILE),
                None => Err(NOT_CODE),
            };
            let sp = r.general[SP];
            let step = step.and_then(|s| match sp > before && sp.is_multiple_of(8) {
                true => Ok(s),
                false => Err(LOST),
            });
            frame.remark = step.as_ref().err().copied();
            out.push(frame);
            match step {
                Ok(step) => interrupted = step.interrupted,
                Err(_) => break,
            }
        }
        out
    }

    /// Changes the registers to those of the caller, as RtlVirtualUnwind does.
    fn caller(
        &self,
        image: &Image,
        rva: u32,
        r: &mut Registers,
        interrupted: bool,
    ) -> std::result::Result<Step, &'static str> {
        let lost = |_| LOST;
        let Some(mut entry) = image.function(self.memory, rva).map_err(lost)? else {
            // Only a function that calls no other has no unwind data.
            if !interrupted {
                return Err(NO_DATA);
            }
            r.ip = self.pop(r).map_err(lost)?;
            return Ok(Step {
                begin: None,
                interrupted: false,
            });
        };
        let mut base = None;
        for _ in 0..PARTS {
            if entry[2] & 1 != 0 {
                let at = image.base + u64::from(entry[2] & !1);
                entry = self::entry(self.memory, at).map_err(lost)?;
                continue;
            }
            let at = image.base + u64::from(entry[2]);
            let mut head = [0; 4];
            self.memory.read(at, &mut head).map_err(lost)?;
            let [kind, prolog, count, frame] = head;
            if !matches!(kind & 7, 1 | 2) {
                return Err(NO_DATA);
            }
            let mut codes = vec![0; 2 * usize::from(count)];
            self.memory.read(at + 4, &mut codes).map_err(lost)?;
            let codes: Vec<[u8; 2]> = codes.as_chunks::<2>().0.to_vec();
            let done = rva.wrapping_sub(entry[0]);
            let base = *base.get_or_insert_with(|| {
                let register = usize::from(frame & 15);
                let set = done >= prolog.into()
                    || codes
                        .iter()
                        .any(|c| c[1] & 15 == 3 && u32::from(c[0]) <= done);
                match register {
                    0 => r.general[SP],
                    _ if !set => r.general[SP],
                    _ => r.general[register].wrapping_sub(u64::from(frame >> 4) * 16),
                }
            });
            if self.undo(&codes, done, base, r)? {
                return Ok(Step {
                    begin: Some(entry[0]),
                    interrupted: true,
                });
            }
            if kind >> 3 & 4 == 0 {
                r.ip = self.pop(r).map_err(lost)?;
                return Ok(Step {
                    begin: Some(entry[0]),
                    interrupted: false,
                });
            }
            // The data of the function that this part belongs to.
            let next = at + 4 + 2 * u64::from(count.next_multiple_of(2));
            entry = self::entry(self.memory, next).map_err(lost)?;
        }
        Err(LOST)
    }

    /// Undoes the first instructions of a function. `true` when Windows had
    /// interrupted the code before it, so that nothing is left to undo.
    fn undo(
        &self,
        codes: &[[u8; 2]],
        done: u32,
        base: u64,
        r: &mut Registers,
    ) -> std::result::Result<bool, &'static str> {
        let lost = |_| LOST;
        let slot = |n: usize| {
            let c = codes.get(n).ok_or(NO_DATA)?;
            Ok::<_, &'static str>(u64::from(u16::from_le_bytes(*c)))
        };
        let long = |n: usize| Ok::<_, &'static str>(slot(n)? | slot(n + 1)? << 16);
        let mut n = 0;
        while let Some([offset, code]) = codes.get(n) {
            let info = usize::from(code >> 4);
            let code = code & 15;
            let size = match code {
                0 | 2 | 3 | 10 => 1,
                1 if info == 0 => 2,
                1 => 3,
                4 | 6 | 8 => 2,
                5 | 7 | 9 => 3,
                _ => return Err(NO_DATA),
            };
            if u32::from(*offset) <= done {
                let sp = r.general[SP];
                match code {
                    0 => r.general[info] = self.pop(r).map_err(lost)?,
                    1 => {
                        let more = match info {
                            0 => slot(n + 1)? * 8,
                            _ => long(n + 1)?,
                        };
                        r.general[SP] = sp.wrapping_add(more);
                    }
                    2 => r.general[SP] = sp.wrapping_add(info as u64 * 8 + 8),
                    3 => r.general[SP] = base,
                    4 | 5 => {
                        let at = match code {
                            4 => slot(n + 1)? * 8,
                            _ => long(n + 1)?,
                        };
                        r.general[info] = self.word(base.wrapping_add(at)).map_err(lost)?;
                    }
                    10 => {
                        let at = sp.wrapping_add(if info == 0 { 0 } else { 8 });
                        r.ip = self.word(at).map_err(lost)?;
                        r.general[SP] = self.word(at.wrapping_add(24)).map_err(lost)?;
                        return Ok(true);
                    }
                    _ => {}
                }
            }
            n += size;
        }
        Ok(false)
    }

    /// 32-bit code has no unwind data. Its functions usually chain EBP.
    fn walk_narrow(&mut self, mut r: Registers) -> Vec<Frame> {
        let mut out = vec![self.narrow(&r)];
        // The end of a system call: ADD ESP, RET or RET with a size.
        for _ in 0..4 {
            let mut code = [0; 3];
            if self.code(r.ip).is_none() || self.memory.read(r.ip, &mut code).is_err() {
                break;
            }
            let skip = match code {
                [0x83, 0xC4, more] => {
                    r.general[SP] += u64::from(more);
                    r.ip += 3;
                    continue;
                }
                [0xC3, ..] => 0,
                [0xC2, low, high] => u64::from(u16::from_le_bytes([low, high])),
                _ => break,
            };
            let Ok(next) = self.pop(&mut r) else { break };
            r.ip = next;
            r.general[SP] += skip;
            if next == 0 {
                return out;
            }
            out.push(self.narrow(&r));
        }
        let mut below = r.general[SP];
        let mut at = r.general[BP];
        let last = |out: &mut Vec<Frame>, why| {
            let frame = out.last_mut().unwrap();
            frame.remark = frame.remark.or(Some(why));
        };
        while at != 0 && out.len() <= FRAMES {
            if at < below || !at.is_multiple_of(4) {
                last(&mut out, LOST);
                break;
            }
            let (Ok(next), Ok(back)) = (self.word(at), self.word(at + 4)) else {
                last(&mut out, LOST);
                break;
            };
            if back == 0 {
                break;
            }
            r.ip = back;
            r.general[SP] = at + 8;
            let frame = self.narrow(&r);
            let code = frame.remark != Some(NOT_CODE);
            out.push(frame);
            if !code {
                break;
            }
            (below, at) = (at + 8, next);
        }
        out
    }

    fn narrow(&mut self, r: &Registers) -> Frame {
        let mut frame = self.frame(r);
        match self.inside(r.ip) {
            Some((image, rva)) => frame.export = image.export(rva, None),
            None if self.code(r.ip).is_some() => frame.remark = Some(NO_FILE),
            None => frame.remark = Some(NOT_CODE),
        }
        frame
    }
}

fn remark(tid: u32, text: &str) -> Vec<Value> {
    vec![json!({"tid": tid, "remark": text})]
}

fn rows(tid: u32, frames: &[Frame], wide: bool) -> Vec<Value> {
    let hex = |at: u64| match wide {
        true => format!("0x{at:016X}"),
        false => format!("0x{at:08X}"),
    };
    let row = |(n, f): (usize, &Frame)| {
        json!({
            "tid": tid, "frame": n, "address": hex(f.at), "location": f.location,
            "export": f.export, "stack": hex(f.sp), "remark": f.remark,
        })
    };
    frames.iter().enumerate().map(row).collect()
}

fn stack_of(walk: &mut Walk, registers: &dyn Fn() -> Read<Registers>) -> Read<Option<Vec<Frame>>> {
    let mut before = registers()?;
    for _ in 0..TRIES {
        let frames = walk.walk(before);
        let after = registers()?;
        if before.same_place(&after) {
            return Ok(Some(frames));
        }
        before = after;
    }
    Ok(None)
}

enum Part {
    Opened(Read<(u64, bool)>),
    Thread(u32, Read<Vec<Value>>),
    Stopped,
}

fn work(pid: u32, threads: &[(u32, u32)], to: &Sender<Part>) -> Read<()> {
    let process = stack::Process::open(pid)?;
    let space = Space::open(pid)?;
    let (created, regions) = api::regions(pid)?;
    if created != process.created || created != space.created {
        return Err(87);
    }
    let _ = to.send(Part::Opened(Ok((created, process.wide))));
    let all = blocks(&regions);
    let mut walk = Walk {
        memory: &space,
        all: &all,
        wide: process.wide,
        images: HashMap::new(),
    };
    let started = Instant::now();
    for (tid, state) in threads {
        let got = if *state == WAITING {
            process.thread(*tid).and_then(|t| {
                let frames = stack_of(&mut walk, &|| t.registers())?;
                Ok(frames.map_or_else(|| remark(*tid, MOVED), |f| rows(*tid, &f, process.wide)))
            })
        } else {
            Ok(remark(*tid, RUNNING))
        };
        if to.send(Part::Thread(*tid, got)).is_err() {
            break;
        }
        if started.elapsed() > LIMIT {
            let _ = to.send(Part::Stopped);
            break;
        }
    }
    Ok(())
}

/// Runs `work` beside this thread and gives up when an answer takes too long.
fn answers<T: Send + 'static>(
    wait: Duration,
    work: impl FnOnce(&Sender<T>) + Send + 'static,
    each: &mut dyn FnMut(T),
) -> bool {
    let (to, from) = channel();
    if std::thread::Builder::new()
        .name("stacks".into())
        .spawn(move || work(&to))
        .is_err()
    {
        return false;
    }
    loop {
        match from.recv_timeout(wait) {
            Ok(part) => each(part),
            Err(e) => return e == RecvTimeoutError::Disconnected,
        }
    }
}

pub fn stacks(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new(T);
    let (created, list) = super::threads(pid)?
        .ok_or_else(|| super::refuse(&format!("process {pid} is not running")))?;
    same(pid, start, created)?;
    let threads: Vec<(u32, u32)> = list.iter().map(|t| (t.tid, t.state)).collect();
    let count = threads.len();
    let (mut all, mut failed) = (Vec::new(), Vec::new());
    let (mut process, mut read, mut stopped) = (None, 0, false);
    let done = answers(
        ANSWER,
        move |to| {
            if let Err(e) = work(pid, &threads, to) {
                let _ = to.send(Part::Opened(Err(e)));
            }
        },
        &mut |part| match part {
            Part::Opened(got) => process = Some(got),
            Part::Stopped => stopped = true,
            Part::Thread(tid, got) => {
                read += 1;
                match got {
                    Ok(rows) => all.extend(rows),
                    // The thread ended since the list was read.
                    Err(87) => {}
                    Err(e) => failed.push((tid, e)),
                }
            }
        },
    );
    if let Some(got) = process {
        let (time, wide) = opened(pid, got)?;
        same(pid, Some(created), time)?;
        if !wide {
            r.note(T, "32-bit code does not describe its stack, so functions can be missing. Of a 32-bit process on 64-bit Windows only the 32-bit stacks are shown.");
        }
    }
    for (tid, e) in failed {
        r.unread(T, format!("Thread {tid}"), cause(e));
    }
    if !done || (stopped && read < count) {
        let why = match done {
            true => format!("stopped after {} seconds", LIMIT.as_secs()),
            false => "no answer in time".to_owned(),
        };
        r.unread(T, format!("Stacks of {} threads", count - read), why);
    }
    r.note(T, "A name is the nearest exported function before the address, not always the function itself. No debug symbols are used.");
    if all.len() > MAX_ROWS {
        all.truncate(MAX_ROWS + 1);
    }
    r.table(T, all);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use api::Region;

    const BASE: u64 = 0x1_4000_0000;
    const STACK: u64 = 0x20_0000;

    struct Fake(Vec<(u64, Vec<u8>)>);

    impl Memory for Fake {
        fn read(&self, at: u64, out: &mut [u8]) -> Read<()> {
            let end = at + out.len() as u64;
            let holds = |p: &&(u64, Vec<u8>)| p.0 <= at && end <= p.0 + p.1.len() as u64;
            let (base, bytes) = self.0.iter().find(holds).ok_or(299u32)?;
            let from = (at - base) as usize;
            out.copy_from_slice(&bytes[from..from + out.len()]);
            Ok(())
        }
        fn own(&self, _: u64, _: usize) -> Read<Vec<bool>> {
            Err(50)
        }
    }

    fn region(base: u64, size: u64, kind: u32, protect: u32) -> Region {
        Region {
            base,
            size,
            allocation: base,
            state: 0x1000,
            protect,
            kind,
            file: (kind == IMAGE).then(|| r"C:\App\a.dll".to_owned()),
        }
    }

    fn regions(base: u64) -> Vec<Region> {
        vec![
            region(STACK, 0x1000, 0x2_0000, 4),
            region(0x30_0000, 0x1000, 0x2_0000, 0x40),
            region(base, 0x5000, IMAGE, 0x20),
        ]
    }

    fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
        b[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn dwords(b: &mut [u8], at: usize, values: &[u32]) {
        for (n, v) in values.iter().enumerate() {
            put(b, at + 4 * n, &v.to_le_bytes());
        }
    }

    /// Headers, exports at 0x4000 and, in a 64-bit file, functions at 0x3000.
    fn file(wide: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x5000];
        put(&mut b, 0, b"MZ");
        dwords(&mut b, 60, &[0x80]);
        put(&mut b, 0x80, b"PE\0\0");
        put(&mut b, 0x98, if wide { &[0x0B, 2] } else { &[0x0B, 1] });
        let list = 0x98 + if wide { 112 } else { 96 };
        dwords(&mut b, list - 4, &[16, 0x4000, 0x200]);
        dwords(&mut b, 0x4000 + 20, &[3, 3, 0x4028, 0x4034, 0x4040]);
        dwords(&mut b, 0x4028, &[0x1000, 0x1200, 0x4050]);
        dwords(&mut b, 0x4034, &[0x4050, 0x4056, 0x405C]);
        for n in 0..3u8 {
            put(&mut b, 0x4040 + 2 * usize::from(n), &[n, 0]);
        }
        put(&mut b, 0x4050, b"Alpha\0Gamma\0Other.Thing\0");
        if wide {
            dwords(&mut b, list + 24, &[0x3000, 36]);
            dwords(
                &mut b,
                0x3000,
                &[
                    0x1000, 0x1100, 0x2000, 0x1100, 0x1200, 0x2020, 0x1200, 0x1300, 0x2041,
                ],
            );
            // PUSH RBX, SUB RSP 0x20
            put(&mut b, 0x2000, &[1, 6, 2, 0, 6, 0x32, 2, 0x30]);
            // RBP is RSP + 0x20 after SUB RSP 0x100, RSI is kept at 0x80.
            put(
                &mut b,
                0x2020,
                &[
                    1, 20, 6, 0x25, 20, 0x64, 0x10, 0, 14, 3, 8, 1, 0x20, 0, 1, 0x50,
                ],
            );
            // An indirect entry, a part of the first function after it.
            dwords(&mut b, 0x2040, &[0x1200, 0x1300, 0x2060]);
            put(&mut b, 0x2060, &[1 | 4 << 3, 0, 1, 0, 0, 0x02, 0, 0]);
            dwords(&mut b, 0x2068, &[0x1000, 0x1100, 0x2000]);
        }
        b
    }

    fn quads(values: &[(usize, u64)]) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        for (at, v) in values {
            put(&mut b, *at, &v.to_le_bytes());
        }
        b
    }

    fn run(wide: bool, base: u64, image: Vec<u8>, stack: Vec<u8>, r: Registers) -> Vec<Frame> {
        let regions = regions(base);
        let all = blocks(&regions);
        let memory = Fake(vec![
            (STACK, stack),
            (0x30_0000, vec![0x90; 0x1000]),
            (base, image),
        ]);
        let mut walk = Walk {
            memory: &memory,
            all: &all,
            wide,
            images: HashMap::new(),
        };
        walk.walk(r)
    }

    fn registers(ip: u64, sp: u64, bp: u64) -> Registers {
        let mut r = Registers {
            ip,
            ..Registers::default()
        };
        (r.general[SP], r.general[BP]) = (sp, bp);
        r
    }

    #[test]
    fn unwind_data_leads_to_every_caller() {
        // A leaf without data, a function with a frame register, a part of
        // another function and its plain form.
        let stack = quads(&[
            (0x00, BASE + 0x1150),
            // Frame of 0x1100: RSP 0x208, RBP 0x228.
            (0x88, 0x5151),
            (0x108, STACK + 0x900),
            (0x110, BASE + 0x1280),
            // 8 bytes of the part, 0x20 and RBX of its function.
            (0x118 + 8 + 0x20, 0xB0B),
            (0x118 + 0x30, BASE + 0x1050),
            (0x150 + 0x20, 0xB0C),
            (0x150 + 0x28, 0),
        ]);
        let mut r = registers(BASE + 0x1400, STACK, STACK + 0x28);
        r.general[6] = 1;
        let got = run(true, BASE, file(true), stack, r);
        let at: Vec<_> = got.iter().map(|f| (f.at - BASE, f.sp - STACK)).collect();
        assert_eq!(
            at,
            [(0x1400, 0), (0x1150, 8), (0x1280, 0x118), (0x1050, 0x150)]
        );
        assert!(got.iter().all(|f| f.remark.is_none()));
        let names: Vec<_> = got.iter().map(|f| f.export.as_deref()).collect();
        assert_eq!(
            names,
            [
                Some("Gamma+0x200"),
                None,
                Some("Gamma+0x80"),
                Some("Alpha+0x50")
            ]
        );
        assert_eq!(got[3].location, "a.dll+0x1050");
    }

    #[test]
    fn a_function_can_be_left_before_its_start_is_done() {
        // Only PUSH RBX was done.
        let stack = quads(&[(0, 0xB0B), (8, 0)]);
        let r = registers(BASE + 0x1003, STACK, 0);
        let got = run(true, BASE, file(true), stack, r);
        assert_eq!((got.len(), got[0].remark), (1, None));
    }

    #[test]
    fn an_interrupted_function_is_followed() {
        let mut image = file(true);
        // A frame of the processor with an error code.
        put(&mut image, 0x2000, &[1, 0, 1, 0, 0, 0x1A, 0, 0]);
        let stack = quads(&[(8, BASE + 0x1400), (8 + 24, STACK + 0x100), (0x100, 0)]);
        let r = registers(BASE + 0x1010, STACK, 0);
        let got = run(true, BASE, image, stack, r);
        let at: Vec<_> = got.iter().map(|f| (f.at - BASE, f.sp - STACK)).collect();
        assert_eq!(at, [(0x1010, 0), (0x1400, 0x100)]);
        assert!(got.iter().all(|f| f.remark.is_none()));
    }

    #[test]
    fn a_stack_that_cannot_be_followed_says_so() {
        let end = |values: &[(usize, u64)], ip| {
            let r = registers(ip, STACK, 0);
            let got = run(true, BASE, file(true), quads(values), r);
            (got.len(), got.last().unwrap().remark)
        };
        let plain = BASE + 0x1050;
        assert_eq!(end(&[(0x28, 0x30_0010)], plain), (2, Some(ENDS_NO_FILE)));
        assert_eq!(end(&[(0x28, STACK)], plain), (2, Some(NOT_CODE)));
        assert_eq!(end(&[(0x28, 0x77)], plain), (2, Some(NOT_CODE)));
        assert_eq!(end(&[(0x28, BASE + 0x1400)], plain), (2, Some(NO_DATA)));
        let r = registers(plain, STACK + 0xFF0, 0);
        let got = run(true, BASE, file(true), quads(&[]), r);
        assert_eq!((got.len(), got[0].remark), (1, Some(LOST)));

        // Every function is its own caller: the end is at the limit.
        let all: Vec<_> = (0..0x200).map(|n| (n * 8, BASE + 0x1400)).collect();
        let got = end(&all, BASE + 0x1400);
        assert_eq!(got, (2, Some(NO_DATA)));
    }

    #[test]
    fn narrow_code_is_followed_by_its_frame_pointers() {
        let base = 0x1000_0000;
        let mut image = file(false);
        // The end of a system call in two forms.
        put(&mut image, 0x1300, &[0xC3]);
        put(&mut image, 0x1310, &[0x83, 0xC4, 4, 0xC2, 8, 0]);
        let mut stack = vec![0u8; 0x1000];
        let at = |n: u32| 0x1000_0000 + n;
        dwords(&mut stack, 0, &[at(0x1310), 0, at(0x1050), 0, 0]);
        dwords(&mut stack, 0x100, &[0x20_0200, at(0x1204)]);
        dwords(&mut stack, 0x200, &[0x20_0300, 0x30_0010]);
        dwords(&mut stack, 0x300, &[0, 0]);
        let r = registers(base + 0x1300, STACK, STACK + 0x100);
        let got = run(false, base, image.clone(), stack.clone(), r);
        let all: Vec<_> = got.iter().map(|f| (f.at, f.remark)).collect();
        assert_eq!(
            all,
            [
                (base + 0x1300, None),
                (base + 0x1310, None),
                (base + 0x1050, None),
                (base + 0x1204, None),
                (0x30_0010, Some(NO_FILE)),
            ]
        );
        assert_eq!(got[2].export.as_deref(), Some("Alpha+0x50"));
        assert_eq!(got[2].sp, STACK + 0x14);

        // A chain that goes back ends.
        dwords(&mut stack, 0x200, &[0x20_0100, at(0x1204)]);
        let got = run(false, base, image, stack, r);
        assert_eq!((got.len(), got[4].remark), (5, Some(LOST)));
    }

    #[test]
    fn a_thread_that_runs_is_tried_again() {
        let regions = regions(BASE);
        let all = blocks(&regions);
        let memory = Fake(vec![(STACK, vec![0; 0x1000]), (BASE, file(true))]);
        let mut walk = Walk {
            memory: &memory,
            all: &all,
            wide: true,
            images: HashMap::new(),
        };
        let asked = std::cell::Cell::new(0);
        let moving = |stops: u64| {
            asked.set(0);
            let asked = &asked;
            move || {
                asked.set(asked.get() + 1);
                let n = asked.get().min(stops);
                Ok(registers(BASE + 0x1400, STACK + 8 * n, 0))
            }
        };
        let got = stack_of(&mut walk, &moving(2)).unwrap().unwrap();
        assert_eq!((got[0].sp, asked.get()), (STACK + 16, 3));
        assert_eq!(stack_of(&mut walk, &moving(99)), Ok(None));
        assert_eq!(asked.get(), 1 + TRIES as u64);
        assert_eq!(stack_of(&mut walk, &|| Err(5)), Err(5));
    }

    #[test]
    fn a_silent_thread_does_not_hold_the_program() {
        let mut got = Vec::new();
        let wait = Duration::from_millis(200);
        let (hold, held) = channel::<()>();
        let done = answers(
            wait,
            move |to| {
                let _ = to.send(1);
                let _ = held.recv();
            },
            &mut |n| got.push(n),
        );
        assert!(!done);
        drop(hold);
        let work = |to: &Sender<i32>| {
            let _ = to.send(2);
        };
        assert!(answers(wait, work, &mut |n| got.push(n)));
        assert_eq!(got, [1, 2]);
    }

    #[cfg(windows)]
    #[test]
    fn waiting_threads_of_this_program_have_their_callers() {
        let (hold, held) = channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = held.recv();
        });
        let whole = |all: &[Value]| {
            let name = |v: &Value| v["export"].as_str().unwrap_or_default().to_owned();
            all.len() > 3
                && all.iter().all(|v| v["remark"].is_null())
                && name(&all[all.len() - 1]).starts_with("RtlUserThreadStart+")
                && name(&all[all.len() - 2]).starts_with("BaseThreadInitThunk+")
        };
        let mut found = false;
        let mut got = Value::Null;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(100));
            got = stacks(&std::process::id().to_string()).unwrap();
            let rows = got["tables"][T].as_array().unwrap();
            // The names are those of 64-bit Windows, 32-bit code can lose callers.
            found = match cfg!(target_pointer_width = "64") {
                true => rows.chunk_by(|a, b| a["tid"] == b["tid"]).any(whole),
                false => rows.iter().any(|v| v["frame"] == 2),
            };
            if found {
                break;
            }
        }
        drop(hold);
        thread.join().unwrap();
        assert!(found, "{got}");
    }
}
