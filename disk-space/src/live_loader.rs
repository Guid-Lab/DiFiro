//! UI-42. When, why and by which module each DLL was loaded, as the loader
//! of the process has it in memory. Read only.
use crate::live_details::Read;

/// The list changed or is damaged.
const BAD_DATA: u32 = 13;
/// The loader of Windows 7 and older does not keep these values.
pub const NOT_KEPT: u32 = 50;
const MAX_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    pub base: u64,
    /// Base of the module that asked for this one, or 0.
    pub parent: u64,
    /// FILETIME
    pub time: u64,
    pub reason: i32,
}

pub fn reason(code: i32) -> Option<&'static str> {
    Some(match code {
        0 => "Static dependency",
        1 => "Static forwarder",
        2 => "Dynamic forwarder",
        3 => "Delay load",
        4 => "Dynamic load",
        5 => "Loaded as an image",
        6 => "Loaded as data",
        7 => "Enclave",
        8 => "Enclave dependency",
        9 => "Patch image",
        _ => return None,
    })
}

/// Offsets in PEB, PEB_LDR_DATA and LDR_DATA_TABLE_ENTRY since Windows 8.
struct Layout {
    word: usize,
    loader: u64,
    head: u64,
    base: usize,
    parent: usize,
    time: usize,
    reason: usize,
}
const WIDE: Layout = Layout {
    word: 8,
    loader: 0x18,
    head: 0x10,
    base: 0x30,
    parent: 0xB8,
    time: 0x100,
    reason: 0x10C,
};
const NARROW: Layout = Layout {
    word: 4,
    loader: 0xC,
    head: 0xC,
    base: 0x18,
    parent: 0x60,
    time: 0x88,
    reason: 0x94,
};

/// InLoadOrderModuleList of the loader that this PEB belongs to.
pub fn walk(read: &dyn Fn(u64, &mut [u8]) -> Read<()>, peb: u64, wide: bool) -> Read<Vec<Loaded>> {
    let l = if wide { &WIDE } else { &NARROW };
    let word = |b: &[u8], at: usize| {
        let mut out = [0; 8];
        out[..l.word].copy_from_slice(&b[at..at + l.word]);
        u64::from_le_bytes(out)
    };
    let pointer = |at: u64| {
        let mut b = [0; 8];
        read(at, &mut b[..l.word])?;
        Ok::<_, u32>(word(&b, 0))
    };
    let mut out = Vec::new();
    let loader = pointer(peb.checked_add(l.loader).ok_or(BAD_DATA)?)?;
    // A process that has not started yet has no list.
    if loader == 0 {
        return Ok(out);
    }
    let head = loader.checked_add(l.head).ok_or(BAD_DATA)?;
    let mut at = pointer(head)?;
    let mut entry = vec![0; l.reason + 4];
    while at != head {
        if at == 0 || out.len() == MAX_ENTRIES {
            return Err(BAD_DATA);
        }
        read(at, &mut entry)?;
        let time = entry[l.time..].first_chunk().unwrap();
        let reason = entry[l.reason..].first_chunk().unwrap();
        out.push(Loaded {
            base: word(&entry, l.base),
            parent: word(&entry, l.parent),
            time: u64::from_le_bytes(*time),
            reason: i32::from_le_bytes(*reason),
        });
        at = word(&entry, 0);
    }
    Ok(out)
}

#[cfg(not(windows))]
pub fn loaded(_: u32) -> Read<(u64, Vec<Loaded>)> {
    Err(NOT_KEPT)
}

/// Creation time of the process and what its loaders keep.
#[cfg(windows)]
pub fn loaded(pid: u32) -> Read<(u64, Vec<Loaded>)> {
    let version = crate::os_version_fields();
    let part = |at: usize| u32::from_le_bytes(version[at..at + 4].try_into().unwrap());
    if (part(4), part(8)) < (6, 2) {
        return Err(NOT_KEPT);
    }
    let space = crate::live_memory::Space::open(pid)?;
    let read = |at, out: &mut [u8]| space.read(at, out);
    let [own, old] = space.blocks()?;
    let mut tries = 0;
    loop {
        let all = walk(&read, own, size_of::<usize>() == 8).and_then(|mut all| {
            if old != 0 {
                all.extend(walk(&read, old, false)?);
            }
            Ok(all)
        });
        tries += 1;
        // The loader can change the list during the walk.
        if all.is_ok() || tries == 3 {
            return Ok((space.created, all?));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory(wide: bool, chain: &[u64]) -> impl Fn(u64, &mut [u8]) -> Read<()> {
        let l = if wide { &WIDE } else { &NARROW };
        let mut all = vec![0u8; 0x4000];
        let mut put = |at: u64, value: u64, size: usize| {
            let at = at as usize - 0x1_0000;
            all[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
        };
        put(0x1_0000 + l.loader, 0x1_0400, l.word);
        let mut from = 0x1_0400 + l.head;
        for (n, at) in chain.iter().enumerate() {
            put(from, *at, l.word);
            if (0x1_1000..0x1_4000).contains(at) {
                put(
                    at + l.base as u64,
                    0x7000_0000 + n as u64 * 0x1_0000,
                    l.word,
                );
                put(at + l.parent as u64, 0x7000_0000 * (n as u64 % 2), l.word);
                put(at + l.time as u64, 1000 + n as u64, 8);
                put(at + l.reason as u64, if n == 0 { u64::MAX } else { 4 }, 4);
            }
            from = *at;
            if from >= 0x1_4000 {
                break;
            }
        }
        move |at, out| {
            let at = at.checked_sub(0x1_0000).ok_or(299u32)? as usize;
            out.copy_from_slice(all.get(at..at + out.len()).ok_or(299u32)?);
            Ok(())
        }
    }

    #[test]
    fn both_widths_are_walked_to_the_head() {
        for wide in [true, false] {
            let head = 0x1_0400 + if wide { 0x10 } else { 0xC };
            let list = [0x1_1000, 0x1_2000, head];
            let read = memory(wide, &list);
            let first = Loaded {
                base: 0x7000_0000,
                parent: 0,
                time: 1000,
                reason: -1,
            };
            let second = Loaded {
                base: 0x7001_0000,
                parent: 0x7000_0000,
                time: 1001,
                reason: 4,
            };
            assert_eq!(walk(&read, 0x1_0000, wide), Ok(vec![first, second]));
        }
        assert_eq!((reason(4), reason(-1)), (Some("Dynamic load"), None));
    }

    #[test]
    fn a_damaged_list_ends() {
        let run = |chain: &[u64]| walk(&memory(true, chain), 0x1_0000, true);
        assert_eq!(run(&[0x1_1000, 0x1_2000, 0x1_1000]), Err(BAD_DATA));
        assert_eq!(run(&[0x1_1000, 0]), Err(BAD_DATA));
        assert_eq!(run(&[0x9_0000]), Err(299));
        let empty = |_: u64, out: &mut [u8]| {
            out.fill(0);
            Ok(())
        };
        assert_eq!(walk(&empty, 0x1_0000, true), Ok(vec![]));
    }
}
