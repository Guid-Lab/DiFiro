//! UI-40. YARA rules on the memory of running programs. Only the rule, the
//! address and the length of a match are kept, never the bytes: memory can
//! hold passwords and private data. Read only.
use super::disk::content::{Kept, USED, at_hand, bytes, many, or_shipped};
use super::memcheck::{EVERY, Memory, Silent, blocks, place};
use super::memdump::keeps_credentials;
use super::page::{Tab, tab};
use super::process::{cause, opened, protect, same, target};
use super::reading::{MAX_ROWS, Reading};
use super::win::details::{self as api, Read, Region as Mapped};
use super::win::{Space, image};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::yara::{Found, PER_STRING, Rules};
use crate::{Error, Result};
use boreal::memory::{FragmentedMemory, MemoryParams, Region, RegionDescription};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

const HITS: &str = "yaramemory";
const PLACES: &str = "yaramemoryplaces";
const RULES: &str = "yaramemoryrules";
const LIMIT: Duration = Duration::from_secs(900);
const ONE_OF_ALL: Duration = Duration::from_secs(60);
const ONE: Duration = Duration::from_secs(300);
/// Memory that is held at once.
const PART: u64 = if cfg!(target_pointer_width = "64") {
    128 << 20
} else {
    32 << 20
};
const PIECE: usize = 1 << 20;
pub(super) const PAGE: usize = 4096;
const COMMITTED: u32 = 0x1000;
/// Guard pages, and memory of devices, where a read can have an effect.
const LEFT_OUT: u32 = 0x100 | 0x200 | 0x400;

pub const SCAN: &[Tab] = &[
    tab(Spec {
        id: HITS,
        title: "Processes",
        rows: "/tables/yaramemory",
        key: &["/pid", "/rulepath", "/rule"],
        fields: &[
            spec::text("Process", 170, "/process").or(Missing::NotCollected),
            spec::number("PID", 70, "/pid"),
            spec::text("Rule", 220, "/rule"),
            spec::number("Matches", 70, "/matches"),
            spec::text("Address", 150, "/address").or(Missing::NotApplicable),
            spec::text("Location", 320, "/location").or(Missing::NotApplicable),
            spec::text("Description", 300, "/description"),
            spec::text("Author", 140, "/author"),
            spec::text("Tags", 120, "/tags"),
            spec::text("Reference", 220, "/reference").hidden(),
            spec::text("Rule file", 160, "/rulefile"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: PLACES,
        title: "Matches",
        rows: "/tables/yaramemoryplaces",
        key: &[
            "/pid",
            "/rulepath",
            "/rule",
            "/string",
            "/address",
            "/length",
        ],
        fields: &[
            spec::text("Process", 170, "/process").or(Missing::NotCollected),
            spec::number("PID", 70, "/pid"),
            spec::text("Rule", 220, "/rule"),
            spec::text("String", 100, "/string"),
            spec::text("Address", 150, "/address"),
            spec::number("Length", 70, "/length"),
            spec::text("Location", 380, "/location"),
            spec::text("Protection", 160, "/protection"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: RULES,
        title: "Rules Used",
        rows: "/tables/yaramemoryrules",
        key: &["/path"],
        fields: USED,
        sort: None,
    }),
];

/// The scope of a scan of one process or of every process.
pub fn task(rules: &str, who: &str) -> std::result::Result<String, String> {
    let scope = format!("{}|{who}", at_hand(rules)?.display());
    request(&scope)?;
    Ok(scope)
}

/// A process ID and the start time, when it is known.
type One = (u32, Option<u64>);

fn request(scope: &str) -> std::result::Result<(&Path, Option<One>), String> {
    let (rules, who) = scope.rsplit_once('|').unwrap_or(("", scope));
    let one = match who.trim() {
        "" => return Err("a scan is written as \"all\", \"PROCESS ID\" or \"RULES|all\"".into()),
        EVERY => None,
        who => Some(target(who).map_err(|e| e.to_string())?),
    };
    Ok((or_shipped(rules), one))
}

/// The parts of memory to scan, by address.
pub(super) fn parts(regions: &[Mapped]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for m in regions {
        let readable = m.protect & 0xFF > 1 && m.protect & LEFT_OUT == 0;
        if m.state != COMMITTED || !readable {
            continue;
        }
        let end = m.base.saturating_add(m.size);
        let mut at = m.base;
        while at < end {
            let len = PART.min(end - at);
            if let (Ok(at), Ok(len)) = (usize::try_from(at), usize::try_from(len)) {
                out.push((at, len));
            }
            at += len;
        }
    }
    out
}

/// The memory of a process, one part at a time.
struct View<'a, M> {
    memory: &'a M,
    parts: Vec<(usize, usize)>,
    next: usize,
    /// The part in `data`. The engine asks for some of them again.
    held: Option<usize>,
    data: Vec<u8>,
    /// Parts that were counted.
    seen: usize,
    read: &'a AtomicU64,
    lost: &'a AtomicU64,
    end: Instant,
}

impl<M> std::fmt::Debug for View<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "part {} of {}", self.next, self.parts.len())
    }
}

/// Reads as much as possible. The rest is zero, and its length is the result.
pub(super) fn fill(memory: &impl Memory, at: usize, out: &mut [u8]) -> usize {
    let mut lost = 0;
    for (n, piece) in out.chunks_mut(PIECE).enumerate() {
        let at = at + n * PIECE;
        if memory.read(at as u64, piece).is_ok() {
            continue;
        }
        for (n, page) in piece.chunks_mut(PAGE).enumerate() {
            if memory.read((at + n * PAGE) as u64, page).is_err() {
                page.fill(0);
                lost += page.len();
            }
        }
    }
    lost
}

impl<M: Memory + Sync> FragmentedMemory for View<'_, M> {
    fn next(&mut self, _: &MemoryParams) -> Option<RegionDescription> {
        let (start, length) = *self.parts.get(self.next)?;
        self.next += 1;
        Some(RegionDescription { start, length })
    }

    fn fetch(&mut self, _: &MemoryParams) -> Option<Region<'_>> {
        let n = self.next.checked_sub(1)?;
        let (start, len) = *self.parts.get(n)?;
        if self.held != Some(n) {
            self.held = None;
            self.data.clear();
            let ready = Instant::now() < self.end && self.data.try_reserve_exact(len).is_ok();
            let lost = if ready {
                self.data.resize(len, 0);
                fill(self.memory, start, &mut self.data)
            } else {
                len
            };
            if n >= self.seen {
                self.seen = n + 1;
                self.read.fetch_add((len - lost) as u64, Relaxed);
                self.lost.fetch_add(lost as u64, Relaxed);
            }
            if lost == len {
                return None;
            }
            self.held = Some(n);
        }
        Some(Region {
            start,
            mem: &self.data,
        })
    }

    fn reset(&mut self) {
        self.next = 0;
    }
}

struct Scanned {
    found: Vec<Found>,
    problem: Option<String>,
    read: u64,
    lost: u64,
}

fn scan_view(
    rules: &mut Rules,
    path: &Path,
    memory: &(impl Memory + Sync),
    regions: &[Mapped],
    time: Duration,
) -> Scanned {
    let (read, lost) = (AtomicU64::new(0), AtomicU64::new(0));
    let view = View {
        memory,
        parts: parts(regions),
        next: 0,
        held: None,
        data: Vec::new(),
        seen: 0,
        read: &read,
        lost: &lost,
        end: Instant::now() + time,
    };
    let (found, problem) = rules.scan_memory(path, time, view);
    Scanned {
        found,
        problem,
        read: read.into_inner(),
        lost: lost.into_inner(),
    }
}

enum Outcome {
    Withheld,
    Done(Scanned, Vec<Mapped>),
}

fn process(rules: &mut Rules, pid: u32, name: &str, time: Duration) -> Read<(u64, Outcome)> {
    let path = image(pid).ok().and_then(|(_, path)| path.ok());
    let path = path.unwrap_or_else(|| name.to_owned());
    if keeps_credentials(&path) {
        let created = image(pid).map_or(0, |(created, _)| created);
        return Ok((created, Outcome::Withheld));
    }
    let space = Space::open(pid)?;
    let (created, regions) = api::regions(pid)?;
    if created != space.created {
        return Err(87);
    }
    let done = scan_view(rules, Path::new(&path), &space, &regions, time);
    Ok((created, Outcome::Done(done, regions)))
}

pub(super) fn hex(at: usize) -> String {
    format!("0x{at:016X}")
}

#[derive(Default)]
struct Rows {
    hits: Vec<Value>,
    places: Vec<Value>,
    cut: bool,
}

impl Rows {
    fn add(&mut self, rules: &Rules, who: (&str, u32), found: Vec<Found>, regions: &[Mapped]) {
        let all = blocks(regions);
        let protection = |at: u64| {
            let n = regions.partition_point(|m| m.base <= at).checked_sub(1)?;
            Some(protect(regions[n].protect))
        };
        let (process, pid) = who;
        for f in found {
            let from = &rules.files[f.file].path;
            let first = f.places.first().map(|p| p.at);
            self.hits.push(json!({
                "process": process, "pid": pid, "rule": f.rule, "matches": f.places.len(),
                "address": first.map(hex), "location": first.map(|at| place(&all, at as u64)),
                "description": f.description, "author": f.author, "tags": f.tags,
                "reference": f.reference, "rulepath": from.to_string_lossy(),
                "rulefile": from.file_name().unwrap_or_default().to_string_lossy(),
            }));
            for p in &f.places {
                if self.places.len() == MAX_ROWS {
                    self.cut = true;
                    break;
                }
                self.places.push(json!({
                    "process": process, "pid": pid, "rule": f.rule,
                    "rulepath": from.to_string_lossy(), "string": p.string,
                    "address": hex(p.at), "length": p.len,
                    "location": place(&all, p.at as u64), "protection": protection(p.at as u64),
                }));
            }
        }
    }
}

pub fn scan(scope: &str) -> Result<Value> {
    let mut r = Reading::new(HITS);
    if scope.is_empty() {
        for table in [HITS, PLACES, RULES] {
            r.note(
                table,
                "Choose Scan, \"Scan memory with YARA rules\u{2026}\" to check running programs with your rules.",
            );
            r.table(table, Vec::new());
        }
        return r.finish();
    }
    let (rules, one) = request(scope).map_err(Error::Invalid)?;
    let own = std::process::id();
    if one.is_some_and(|(pid, _)| pid == own) {
        return Err(Error::Invalid(
            "this program holds the rules itself, so they would always match".into(),
        ));
    }
    let mut kept = Kept::open(rules).map_err(Error::Invalid)?;
    let started = Instant::now();
    let (table, base) = super::table_bytes()?;
    let list = super::parse(&table, base)?;
    let mut silent = Silent::default();
    let mut rows = Rows::default();
    let (mut count, mut read, mut lost, mut withheld) = (0u64, 0u64, 0u64, false);
    let targets: Vec<_> = list
        .iter()
        .filter(|p| match one {
            Some((pid, _)) => p.pid == pid,
            None => p.pid > 4 && p.pid != own,
        })
        .collect();
    let total = targets.len();
    for (examined, p) in targets.into_iter().enumerate() {
        if crate::live::scan::measured(examined, rows.hits.len(), Some(total)) {
            r.unread(HITS, "Memory", "Stopped by the operator");
            break;
        }
        let left = LIMIT.saturating_sub(started.elapsed());
        if one.is_none() && left.is_zero() {
            let why = format!("Stopped after {} seconds", LIMIT.as_secs());
            r.unread(HITS, "Memory", why);
            break;
        }
        if rows.hits.len() >= MAX_ROWS {
            r.row_limit(HITS, format!("Stopped after {MAX_ROWS} results."));
            break;
        }
        let title = format!("{} (PID {})", p.name, p.pid);
        let time = if one.is_some() {
            ONE
        } else {
            ONE_OF_ALL.min(left)
        };
        let outcome = match (one, process(&mut kept.rules, p.pid, &p.name, time)) {
            (Some((pid, start)), got) => {
                let (created, outcome) = opened(pid, got)?;
                same(pid, start, created)?;
                outcome
            }
            (None, Ok((_, outcome))) => outcome,
            (None, Err(code)) => {
                if code != 87 {
                    silent.add("Memory of", cause(code), &title);
                }
                continue;
            }
        };
        let (done, regions) = match outcome {
            Outcome::Withheld => {
                withheld = true;
                continue;
            }
            Outcome::Done(done, regions) => (done, regions),
        };
        count += 1;
        read += done.read;
        lost += done.lost;
        if done.lost > 0 {
            let why = "it changed or could not be read during the scan";
            silent.add("A part of the memory of", why.into(), &title);
        }
        if let Some(why) = done.problem {
            silent.add("Rules on", why, &title);
        }
        rows.add(&kept.rules, (&p.name, p.pid), done.found, &regions);
    }
    if let Some((pid, _)) = one
        && !list.iter().any(|p| p.pid == pid)
    {
        opened::<()>(pid, Err(87))?;
    }
    r.note(
        HITS,
        format!(
            "{} on {}, {} read{}.",
            many(kept.rules.count() as u64, "rule"),
            if count == 1 {
                "1 process".into()
            } else {
                format!("{count} processes")
            },
            bytes(read),
            match lost {
                0 => String::new(),
                lost => format!(", {} not read", bytes(lost)),
            }
        ),
    );
    r.note(
        HITS,
        "Indicators with a SHA-256 value, and rules on the size of a file, only fit files. Security \
         products hold the same texts as the rules and can match too.",
    );
    if withheld {
        r.note(
            HITS,
            "The memory of lsass.exe was not scanned: it keeps the credentials of signed-in users.",
        );
    }
    r.note(
        PLACES,
        format!(
            "The content of a match is not shown, because memory can hold passwords and private \
             data. At most {PER_STRING} matches of one string in one process."
        ),
    );
    if rows.cut {
        r.row_limit(PLACES, format!("The first {MAX_ROWS} matches are shown."));
    }
    r.note(
        RULES,
        "The report of the scan keeps the full text of every rule file.",
    );
    silent.tell(&mut r, HITS);
    let used = kept.used(&mut r, HITS);
    r.table(HITS, rows.hits);
    r.table(PLACES, rows.places);
    r.table(RULES, used);
    r.finish()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::path::PathBuf;

    const HEAP: u32 = 0x2_0000;

    /// Memory from `base`, without the pages in `gone`.
    pub struct Fake {
        pub base: u64,
        pub bytes: Vec<u8>,
        pub gone: Vec<usize>,
    }

    impl Memory for Fake {
        fn read(&self, at: u64, out: &mut [u8]) -> Read<()> {
            let from = at.checked_sub(self.base).ok_or(299u32)? as usize;
            let end = from + out.len();
            let pages = from / PAGE..end.div_ceil(PAGE);
            if self.gone.iter().any(|n| pages.contains(n)) {
                return Err(299);
            }
            out.copy_from_slice(self.bytes.get(from..end).ok_or(299u32)?);
            Ok(())
        }
        fn own(&self, _: u64, _: usize) -> Read<Vec<bool>> {
            Err(50)
        }
    }

    pub fn region(base: u64, size: u64, protect: u32) -> Mapped {
        Mapped {
            base,
            size,
            allocation: base,
            state: COMMITTED,
            protect,
            kind: HEAP,
            file: None,
        }
    }

    fn rules(text: &str) -> Rules {
        let rules = Rules::new(vec![(
            PathBuf::from("own.yar"),
            Ok(text.as_bytes().to_vec()),
        )]);
        assert_eq!(rules.files[0].problem, None);
        rules
    }

    const MARK: &[u8] = b"DIFIRO-HARMLESS-MARK";

    fn planted(size: usize, at: &[usize]) -> Fake {
        let mut bytes = vec![0; size];
        for at in at {
            bytes[*at..*at + MARK.len()].copy_from_slice(MARK);
        }
        Fake {
            base: 0x10_0000,
            bytes,
            gone: Vec::new(),
        }
    }

    #[test]
    fn only_readable_memory_of_programs_is_scanned() {
        let mut reserved = region(0x60_0000, 0x1000, 0x04);
        reserved.state = 0x2000;
        let list = [
            region(0x10_0000, 0x1000, 0x04),
            region(0x20_0000, 0x1000, 0x01),
            region(0x30_0000, 0x1000, 0x104),
            region(0x40_0000, 0x1000, 0x204),
            region(0x50_0000, 0x1000, 0x404),
            reserved,
            region(0x100_0000, PART + 0x2000, 0x20),
        ];
        let part = PART as usize;
        assert_eq!(
            parts(&list),
            [
                (0x10_0000, 0x1000),
                (0x100_0000, part),
                (0x100_0000 + part, 0x2000)
            ]
        );
    }

    #[test]
    fn matches_have_the_address_in_the_process() {
        let text = r#"rule mark { strings: $a = "DIFIRO-HARMLESS-MARK" condition: #a == 2 }"#;
        let memory = planted(0x4000, &[0x10, 0x3100]);
        let list = [
            region(0x10_0000, 0x2000, 0x04),
            region(0x10_2000, 0x2000, 0x40),
        ];
        let mut rules = rules(text);
        let done = scan_view(&mut rules, Path::new("a.exe"), &memory, &list, ONE);
        assert_eq!((done.problem, done.read, done.lost), (None, 0x4000, 0));
        let at: Vec<_> = done.found[0].places.iter().map(|p| p.at).collect();
        assert_eq!(at, [0x10_0010, 0x10_3100]);

        let mut rows = Rows::default();
        rows.add(&rules, ("a.exe", 7), done.found, &list);
        assert_eq!(rows.hits[0]["address"], "0x0000000000100010");
        assert_eq!(rows.places.len(), 2);
        assert_eq!(rows.places[1]["protection"], "Execute, read, write");
        let all = format!("{:?}{:?}", rows.hits, rows.places);
        assert!(!all.contains("HARMLESS"), "{all}");
    }

    #[test]
    fn pages_that_cannot_be_read_do_not_hide_the_others() {
        let text = r#"rule mark { strings: $a = "DIFIRO-HARMLESS-MARK" condition: $a }"#;
        let mut memory = planted(0x3000, &[0x2000]);
        memory.gone = vec![0];
        let list = [region(0x10_0000, 0x3000, 0x04)];
        let done = scan_view(&mut rules(text), Path::new("a"), &memory, &list, ONE);
        assert_eq!((done.read, done.lost), (0x2000, 0x1000));
        assert_eq!(done.found[0].places[0].at, 0x10_2000);

        memory.gone = vec![0, 1, 2];
        let done = scan_view(&mut rules(text), Path::new("a"), &memory, &list, ONE);
        assert_eq!((done.read, done.lost), (0, 0x3000));
        assert!(done.found.is_empty());
    }

    #[test]
    fn conditions_can_read_memory_again() {
        let text = r#"
            rule again { condition: uint8(0x100010) == 0x44 and uint8(0x103000) == 0x44 }
            rule size { condition: filesize < 1MB }
            rule path { condition: filename == "a.exe" }"#;
        let memory = planted(0x4000, &[0x10, 0x3000]);
        let list = [
            region(0x10_0000, 0x1000, 0x04),
            region(0x10_3000, 0x1000, 0x04),
        ];
        let done = scan_view(&mut rules(text), Path::new("a.exe"), &memory, &list, ONE);
        let names: Vec<_> = done.found.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(names, ["again", "path"]);
        assert_eq!((done.read, done.lost), (0x2000, 0));
    }

    #[test]
    fn a_scan_stops_at_its_limit() {
        let text = r#"rule mark { strings: $a = "DIFIRO-HARMLESS-MARK" condition: $a }"#;
        let memory = planted(0x1000, &[0x10]);
        let list = [region(0x10_0000, 0x1000, 0x04)];
        let done = scan_view(
            &mut rules(text),
            Path::new("a"),
            &memory,
            &list,
            Duration::ZERO,
        );
        assert!(done.found.is_empty());
        assert!(done.lost > 0 || done.problem.is_some());
    }

    #[test]
    fn a_request_names_rules_and_processes() {
        assert_eq!(
            request(r"C:\a|b\r.yar|all"),
            Ok((Path::new(r"C:\a|b\r.yar"), None))
        );
        assert_eq!(
            request("r.yar | 12:34"),
            Ok((Path::new("r.yar"), Some((12, Some(34)))))
        );
        let shipped = Path::new("DiFiro rules");
        assert_eq!(request("all"), Ok((shipped, None)));
        assert_eq!(request("|12"), Ok((shipped, Some((12, None)))));
        for bad in ["r.yar", "r.yar|", "|", "", "r.yar|0", "r.yar|x"] {
            assert!(request(bad).is_err(), "{bad}");
        }
        assert_eq!(task("", EVERY).unwrap(), "DiFiro rules|all");
        assert!(task("/no/such/rules.yar", EVERY).is_err());
    }

    #[test]
    fn the_credential_store_is_left_out_by_its_place() {
        assert!(keeps_credentials(r"C:\Windows\System32\lsass.exe"));
        assert!(!keeps_credentials(r"C:\Users\Public\lsass.exe"));
        assert!(!keeps_credentials("lsass.exe"));
    }

    #[test]
    fn a_reading_without_a_scope_only_explains() {
        let report = scan("").unwrap();
        for table in [HITS, PLACES, RULES] {
            assert_eq!(report["tables"][table], json!([]));
        }
        let own = format!("r.yar|{}", std::process::id());
        assert!(scan(&own).is_err());
    }
}
