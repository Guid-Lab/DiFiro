//! UI-41. The names of the environment variables of one process. A value can
//! be a password, so it is passed over, not kept and not measured.
use crate::live_details::Read;
use crate::live_memory::Space;

const PAGE: u64 = 4096;
const MAX: u64 = 4 << 20;
const INVALID_DATA: u32 = 13;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    pub names: Vec<String>,
    /// Entries without "=". Their text could be a part of a value.
    pub unnamed: usize,
}

#[derive(Default, PartialEq, Eq)]
enum At {
    #[default]
    Start,
    Name,
    Value,
    End,
}

#[derive(Default)]
struct Parser {
    out: Names,
    name: Vec<u16>,
    at: At,
}

impl Parser {
    fn feed(&mut self, unit: u16) {
        const EQUALS: u16 = b'=' as u16;
        self.at = match (&self.at, unit) {
            (At::End, _) | (At::Start, 0) => At::End,
            (At::Name, EQUALS) => {
                self.out.names.push(String::from_utf16_lossy(&self.name));
                self.name.clear();
                At::Value
            }
            (At::Name, 0) => {
                self.out.unnamed += 1;
                self.name.fill(0);
                std::hint::black_box(&self.name);
                self.name.clear();
                At::Start
            }
            (At::Value, 0) => At::Start,
            (At::Value, _) => At::Value,
            // The first unit is a part of the name, also in "=C:".
            (At::Start | At::Name, unit) => {
                self.name.push(unit);
                At::Name
            }
        };
    }
}

type Reader<'a> = dyn FnMut(u64, &mut [u8]) -> Read<()> + 'a;

fn once(start: u64, read: &mut Reader) -> Read<Names> {
    if !start.is_multiple_of(2) {
        return Err(INVALID_DATA);
    }
    let mut parser = Parser::default();
    let mut page = [0u8; PAGE as usize];
    let mut at = start;
    let mut got = Ok(());
    while got.is_ok() && parser.at != At::End {
        let part = &mut page[..(PAGE - at % PAGE) as usize];
        got = read(at, part);
        if got.is_ok() {
            for unit in part.as_chunks::<2>().0 {
                parser.feed(u16::from_le_bytes(*unit));
            }
        }
        at += part.len() as u64;
        if at - start > MAX {
            got = Err(INVALID_DATA);
        }
    }
    page.fill(0);
    std::hint::black_box(&page);
    got.map(|()| parser.out)
}

/// The process can change its variables during the reading. A half of a name
/// and a half of a value would then look like a name, so two readings must agree.
fn names(place: &mut dyn FnMut() -> Read<u64>, read: &mut Reader) -> Read<Option<Names>> {
    let mut before = None;
    let mut last = Err(INVALID_DATA);
    for _ in 0..6 {
        let start = place()?;
        if start == 0 {
            return Ok(None);
        }
        last = once(start, read);
        if last.is_ok() && before.as_ref() == last.as_ref().ok() {
            return last.map(Some);
        }
        before = last.as_ref().ok().cloned();
    }
    Err(last.err().unwrap_or(INVALID_DATA))
}

/// The creation time of the process and the names in the order of its list.
/// Some processes of Windows have no list.
pub fn environment(pid: u32) -> Read<(u64, Option<Names>)> {
    let space = Space::open(pid)?;
    let found = names(&mut || space.environment(), &mut |at, out| {
        space.read(at, out)
    })?;
    Ok((space.created, found))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(entries: &[&str]) -> Vec<u8> {
        let text = entries.join("\0") + "\0\0";
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Reads `memory` as if it began at `start`. The rest of its last page is filled.
    fn reader(start: u64, memory: Vec<u8>) -> impl FnMut(u64, &mut [u8]) -> Read<()> {
        move |at, out| {
            let from = (at - start) as usize;
            let end = (start + memory.len() as u64).next_multiple_of(PAGE);
            if at + out.len() as u64 > end {
                return Err(998);
            }
            for (n, byte) in out.iter_mut().enumerate() {
                *byte = memory.get(from + n).copied().unwrap_or(b'x');
            }
            Ok(())
        }
    }

    fn list(start: u64, entries: &[&str]) -> Read<Option<Names>> {
        names(&mut || Ok(start), &mut reader(start, block(entries)))
    }

    #[test]
    fn only_names_are_kept() {
        let got = list(
            0x1_0000,
            &[
                "=C:=C:\\Work",
                "Path=C:\\a;b=c",
                "EMPTY=",
                "TOKEN=s=e=c",
                "Zażółć=1",
            ],
        );
        let got = got.unwrap().unwrap();
        assert_eq!(got.names, ["=C:", "Path", "EMPTY", "TOKEN", "Zażółć"]);
        assert_eq!(got.unnamed, 0);
    }

    #[test]
    fn an_entry_without_a_sign_is_counted_and_not_shown() {
        let got = list(0x1_0000, &["A=1", "planted", "B=2"]).unwrap().unwrap();
        assert_eq!(got.names, ["A", "B"]);
        assert_eq!(got.unnamed, 1);
    }

    #[test]
    fn a_list_goes_on_over_pages_and_stops_at_its_end() {
        let long = format!("LONG={}", "v".repeat(5000));
        let got = list(0x1_0FF6, &["A=1", &long, "LAST=2"]).unwrap().unwrap();
        assert_eq!(got.names, ["A", "LONG", "LAST"]);
        assert_eq!(list(0x1_0000, &[""]).unwrap().unwrap(), Names::default());
    }

    #[test]
    fn a_list_that_changes_is_read_again() {
        let mut turn = 0;
        let got = names(&mut || Ok(0x1_0000), &mut |at, out| {
            turn += 1;
            let entries: &[&str] = if turn == 1 {
                &["HALFcret=x"]
            } else {
                &["HALF=1"]
            };
            reader(0x1_0000, block(entries))(at, out)
        });
        assert_eq!(got.unwrap().unwrap().names, ["HALF"]);
        assert_eq!(turn, 3);

        let got = names(&mut || Ok(0x1_0000), &mut |at, out| {
            turn += 1;
            let entry = format!("N{turn}=1");
            reader(0x1_0000, block(&[&entry]))(at, out)
        });
        assert_eq!(got, Err(INVALID_DATA));
    }

    #[test]
    fn a_missing_or_endless_list_is_told() {
        assert_eq!(names(&mut || Ok(0), &mut |_, _| Err(998)), Ok(None));
        assert_eq!(names(&mut || Ok(8), &mut |_, _| Err(998)), Err(998));
        assert_eq!(names(&mut || Ok(9), &mut |_, _| Ok(())), Err(INVALID_DATA));
        let endless = &mut |_: u64, out: &mut [u8]| {
            out.fill(b'v');
            Ok(())
        };
        assert_eq!(names(&mut || Ok(0x1_0000), endless), Err(INVALID_DATA));
    }
}
