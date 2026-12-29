//! UI-48. Text in the memory of one running program: a text or bytes that
//! the user looks for, or every readable text. Shown on demand and left out
//! of saved evidence, because memory can hold passwords. Read only.
use super::disk::content::{
    AFTER, BEFORE, Form, Hit, LONGEST_PATTERN, around, bytes, many, runs, wanted,
};
use super::memcheck::{Memory, blocks, place};
use super::memdump::allowed;
use super::memyara::{PAGE, fill, hex, parts};
use super::page::{Tab, tab};
use super::process::{opened, protect, target};
use super::reading::{MAX_ROWS, Reading};
use super::win::details::{self as api, Region as Mapped};
use super::win::{Space, image};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::{Error, Result};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const TEXTS: &str = "memorytext";
const WINDOW: u64 = 4 << 20;
/// Read before and after a window, for a text that crosses its end.
const EDGE: u64 = PAGE as u64;
const LIMIT: Duration = Duration::from_secs(300);
const SHORTEST: usize = 4;
const LONGEST: usize = 256;
pub const USUAL: usize = 10;
const SHOWN: usize = 1_000;
const _: () = assert!(LONGEST_PATTERN + AFTER <= PAGE && BEFORE <= PAGE && 2 * LONGEST <= PAGE);

pub const TABS: &[Tab] = &[tab(Spec {
    id: TEXTS,
    title: "Texts",
    rows: "/tables/memorytext",
    key: &["/address", "/encoding"],
    fields: &[
        spec::text("Address", 150, "/address"),
        spec::text("Text", 520, "/text"),
        spec::text("Encoding", 90, "/encoding"),
        spec::number("Characters", 80, "/length").or(Missing::NotApplicable),
        spec::text("Location", 320, "/location"),
        spec::text("Protection", 150, "/protection"),
    ],
    sort: None,
})];

#[derive(Debug)]
enum Wanted {
    These(Vec<Form>),
    All(usize),
}

/// "text WORDS|PID", "hex BYTES|PID" or "all LENGTH|PID". The process can
/// have its start time.
fn request(scope: &str) -> std::result::Result<(Wanted, &str), String> {
    let (query, who) = scope
        .rsplit_once('|')
        .map(|(query, who)| (query, who.trim()))
        .filter(|(_, who)| !who.is_empty())
        .ok_or(
            "a search is written as \"text WORDS|PROCESS ID\", \"hex 4D 5A ?? 00|PROCESS ID\" or \
             \"all LENGTH|PROCESS ID\"",
        )?;
    let wanted = match query.trim().split_once(' ').unwrap_or((query.trim(), "")) {
        ("all", length) => {
            let length = match length.trim() {
                "" => Some(USUAL),
                n => n.parse().ok(),
            };
            let length = length.filter(|n| (SHORTEST..=LONGEST).contains(n));
            Wanted::All(length.ok_or(format!(
                "the shortest text has from {SHORTEST} to {LONGEST} characters"
            ))?)
        }
        ("text" | "hex", _) => Wanted::These(wanted(query)?.0),
        _ => return Err("a search begins with \"text\", \"hex\" or \"all\"".into()),
    };
    Ok((wanted, who))
}

/// The scope for what the user typed. Without a text and without bytes every
/// text from `length` characters is listed.
pub fn question(
    who: &str,
    text: &str,
    hex: &str,
    length: &str,
) -> std::result::Result<String, String> {
    let query = match (text, hex) {
        ("", "") => format!("all {length}"),
        (text, "") => format!("text {text}"),
        ("", hex) => format!("hex {hex}"),
        _ => return Err("Search for text or for bytes, not both.".into()),
    };
    let scope = format!("{query}|{who}");
    request(&scope)?;
    Ok(scope)
}

struct Text {
    at: u64,
    encoding: &'static str,
    length: Option<usize>,
    text: String,
}

#[derive(Default)]
struct Scanned {
    texts: Vec<Text>,
    more: bool,
    late: bool,
    read: u64,
    lost: u64,
}

/// Readable memory as pieces without a gap: address and end.
fn spans(regions: &[Mapped]) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (at, len) in parts(regions) {
        let (at, end) = (at as u64, (at + len) as u64);
        match out.last_mut() {
            Some(last) if last.1 == at => last.1 = end,
            _ => out.push((at, end)),
        }
    }
    out
}

fn read(
    memory: &impl Memory,
    regions: &[Mapped],
    wanted: &Wanted,
    limit: usize,
    until: Instant,
) -> Scanned {
    let mut out = Scanned::default();
    let mut data = Vec::new();
    for (first, last) in spans(regions) {
        let mut at = first;
        while at < last {
            if Instant::now() >= until {
                out.late = true;
                return out;
            }
            let end = last.min(at + WINDOW);
            let from = first.max(at.saturating_sub(EDGE));
            let to = last.min(end + EDGE);
            let (back, stop) = ((at - from) as usize, (end - from) as usize);
            data.clear();
            data.resize((to - from) as usize, 0);
            fill(memory, from as usize, &mut data[..back]);
            let lost = fill(memory, at as usize, &mut data[back..stop]);
            fill(memory, end as usize, &mut data[stop..]);
            out.lost += lost as u64;
            out.read += (stop - back - lost) as u64;
            let already = out.texts.len();
            if lost < stop - back {
                let room = limit + 1 - already;
                out.texts
                    .extend(texts(&data, from, back..stop, wanted, room));
            }
            if out.texts.len() > limit {
                out.texts.truncate(limit);
                out.more = true;
                return out;
            }
            at = end;
        }
    }
    out
}

/// At most `room` texts of `data` that begin in `part`, by address.
fn texts(
    data: &[u8],
    base: u64,
    part: std::ops::Range<usize>,
    wanted: &Wanted,
    room: usize,
) -> Vec<Text> {
    let mut out = Vec::new();
    match wanted {
        Wanted::All(shortest) => {
            let found = runs(data, *shortest).into_iter();
            let found = found.filter(|f| part.contains(&f.at));
            out.extend(found.map(|f| Text {
                at: base + f.at as u64,
                encoding: f.encoding,
                length: Some(f.text.chars().count()),
                text: f.text.chars().take(SHOWN).collect(),
            }));
        }
        Wanted::These(forms) => {
            for form in forms {
                let mut left = room;
                form.find(data, part.end, |from| {
                    if from < part.start {
                        return true;
                    }
                    let stop = (from + form.bytes.len().max(AFTER)).min(data.len());
                    let hit = Hit {
                        at: base + from as u64,
                        form: form.name,
                        before: data[from.saturating_sub(BEFORE)..from].to_vec(),
                        rest: data[from..stop].to_vec(),
                    };
                    out.push(Text {
                        at: hit.at,
                        encoding: hit.form,
                        length: None,
                        text: around(&hit),
                    });
                    left -= 1;
                    left > 0
                });
            }
            out.sort_by_key(|t| t.at);
        }
    }
    out.truncate(room);
    out
}

pub fn search(scope: &str) -> Result<Value> {
    let mut r = Reading::new(TEXTS);
    if scope.is_empty() {
        r.note(
            TEXTS,
            "Select a process and choose Scan, \"Find text in memory\u{2026}\".",
        );
        r.table(TEXTS, Vec::new());
        return r.finish();
    }
    let (wanted, who) = request(scope).map_err(Error::Invalid)?;
    let (pid, start) = target(who)?;
    let (created, path) = allowed(pid, start, image(pid))?;
    let space = opened(pid, Space::open(pid))?;
    let (again, regions) = opened(pid, api::regions(pid))?;
    if [space.created, again] != [created; 2] {
        opened::<()>(pid, Err(87))?;
    }
    let done = read(&space, &regions, &wanted, MAX_ROWS, Instant::now() + LIMIT);
    let name = path.rsplit('\\').next().unwrap_or_default();
    let title = format!("{name} (PID {pid})");
    r.note(
        TEXTS,
        format!(
            "{} in {title}, {} read{}.",
            many(done.texts.len() as u64, "text"),
            bytes(done.read),
            match done.lost {
                0 => String::new(),
                lost => format!(", {} not read", bytes(lost)),
            }
        ),
    );
    r.note(
        TEXTS,
        match wanted {
            Wanted::These(_) => {
                "Upper and lower case are the same. The text around a match is shown with it."
                    .into()
            }
            Wanted::All(n) => {
                format!("At least {n} characters, ASCII and UTF-16 with Latin letters.")
            }
        },
    );
    r.note(
        TEXTS,
        "Memory can hold passwords and private data. These texts are not saved with the evidence.",
    );
    if done.lost > 0 {
        let why = "it changed or could not be read during the search";
        r.unread(TEXTS, format!("A part of the memory of {title}"), why);
    }
    if done.late {
        let why = format!("Stopped after {} seconds", LIMIT.as_secs());
        r.unread(TEXTS, format!("The rest of the memory of {title}"), why);
    }
    if done.more {
        r.row_limit(TEXTS, format!("The first {MAX_ROWS} texts are shown."));
    }
    let all = blocks(&regions);
    let rows = done.texts.into_iter().map(|t| {
        let n = regions.partition_point(|m| m.base <= t.at);
        let protection = n.checked_sub(1).map(|n| protect(regions[n].protect));
        json!({
            "address": hex(t.at as usize), "text": t.text, "encoding": t.encoding,
            "length": t.length, "location": place(&all, t.at), "protection": protection,
        })
    });
    r.table(TEXTS, rows.collect());
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::memyara::tests::{Fake, region};
    use super::*;

    const BASE: u64 = 0x10_0000;
    const MARK: &str = "Harmless Mark 42";

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn memory(size: usize, texts: &[(usize, Vec<u8>)]) -> Fake {
        let mut bytes = vec![0; size];
        for (at, text) in texts {
            bytes[*at..at + text.len()].copy_from_slice(text);
        }
        Fake {
            base: BASE,
            bytes,
            gone: Vec::new(),
        }
    }

    fn found(memory: &Fake, regions: &[Mapped], query: &str, limit: usize) -> Scanned {
        let (wanted, _) = request(&format!("{query}|1")).unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        read(memory, regions, &wanted, limit, until)
    }

    fn places(s: &Scanned) -> Vec<(u64, &str)> {
        s.texts.iter().map(|t| (t.at - BASE, t.encoding)).collect()
    }

    #[test]
    fn a_text_is_found_in_both_encodings_and_any_case() {
        let edge = WINDOW as usize;
        let list = [
            (0, MARK.as_bytes().to_vec()),
            (edge - 5, wide(MARK)),
            (2 * edge - 16, MARK.to_uppercase().into_bytes()),
        ];
        let size = 2 * edge;
        let m = memory(size, &list);
        // The text can lie in two regions that touch.
        let cut = BASE + edge as u64;
        let regions = [
            region(BASE, edge as u64, 4),
            region(cut, (size - edge) as u64, 2),
        ];
        let got = found(&m, &regions, "text harmless mark", 100);
        let expected = [
            (0, "ASCII"),
            (edge as u64 - 5, "UTF-16LE"),
            (2 * edge as u64 - 16, "ASCII"),
        ];
        assert_eq!(places(&got), expected);
        assert_eq!((got.read, got.lost, got.more), (size as u64, 0, false));
        assert!(got.texts[1].text.contains(MARK), "{}", got.texts[1].text);
        let got = found(&m, &regions, "hex 34 32", 100);
        assert_eq!(got.texts.len(), 2);
        let got = found(&m, &regions, "all 10", 100);
        assert_eq!(places(&got), expected);
        assert_eq!(got.texts[1].text, MARK);
        assert_eq!(got.texts[1].length, Some(16));
        assert!(found(&m, &regions, "all 17", 100).texts.is_empty());
    }

    #[test]
    fn unreadable_pages_and_the_limit_are_told() {
        let list: Vec<_> = (0..8)
            .map(|n| (n * PAGE, MARK.as_bytes().to_vec()))
            .collect();
        let mut m = memory(8 * PAGE, &list);
        m.gone = vec![2];
        let regions = [region(BASE, 8 * EDGE, 4)];
        let got = found(&m, &regions, "text Mark", 100);
        assert_eq!((got.texts.len(), got.lost), (7, EDGE));
        for query in ["text Mark", "all 10"] {
            let got = found(&m, &regions, query, 7);
            assert!(got.texts.len() == 7 && !got.more, "{query}");
            let got = found(&m, &regions, query, 6);
            assert!(got.texts.len() == 6 && got.more, "{query}");
        }
        let (wanted, _) = request("all|1").unwrap();
        let got = read(&m, &regions, &wanted, 100, Instant::now());
        assert!(got.late && got.texts.is_empty() && got.read == 0);
        let closed = [region(BASE, 8 * EDGE, 1), region(BASE, 8 * EDGE, 0x104)];
        assert_eq!(found(&m, &closed, "text Mark", 100).read, 0);
    }

    #[test]
    fn a_search_names_what_and_where() {
        for bad in [
            "",
            "all 10",
            "all 3|5",
            "all 257|5",
            "all x|5",
            "text |5",
            "text a|",
            "hex 4|5",
            "find a|5",
        ] {
            assert!(request(bad).is_err(), "{bad}");
        }
        let (_, who) = request("text a|b|12:34").unwrap();
        assert_eq!(who, "12:34");
        assert_eq!(question("5:6", "", "", "8").unwrap(), "all 8|5:6");
        assert_eq!(question("5:6", " a b", "", "8").unwrap(), "text  a b|5:6");
        assert_eq!(question("5", "", "4D 5A", "").unwrap(), "hex 4D 5A|5");
        assert!(question("5", "a", "4D 5A", "").is_err());
        assert!(question("5", "", "", "1").is_err());
        let own = format!("text abc|{}", std::process::id());
        assert!(search(&own).unwrap_err().to_string().contains("itself"));
        assert!(search("").is_ok());
    }
}
