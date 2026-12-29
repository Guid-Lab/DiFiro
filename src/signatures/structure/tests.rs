use super::*;
use crate::signatures::{BUILTIN, Measured, Set, measure, read};

fn le(parts: &[(usize, u64, usize)], data: &mut [u8]) {
    for (at, value, len) in parts {
        data[*at..at + len].copy_from_slice(&value.to_le_bytes()[..*len]);
    }
}

fn png(content: &[u8]) -> Vec<u8> {
    let mut all = b"\x89PNG\r\n\x1a\n".to_vec();
    let head = [0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0];
    for (kind, data) in [(b"IHDR", &head[..]), (b"IDAT", content), (b"IEND", &[])] {
        all.extend((data.len() as u32).to_be_bytes());
        all.extend(kind);
        all.extend(data);
        all.extend(crc32(&[kind, data]).to_be_bytes());
    }
    all
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut all, mut list) = (Vec::new(), Vec::new());
    for (name, data) in files {
        let mut common = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x5C];
        common.extend(crc32(&[data]).to_le_bytes());
        common.extend((data.len() as u32).to_le_bytes());
        common.extend((data.len() as u32).to_le_bytes());
        common.extend((name.len() as u32).to_le_bytes());
        list.extend(b"PK\x01\x02\x14\0");
        list.extend(&common);
        list.extend([0; 10]);
        list.extend((all.len() as u32).to_le_bytes());
        list.extend(name.as_bytes());
        all.extend(b"PK\x03\x04");
        all.extend(&common);
        all.extend(name.as_bytes());
        all.extend(*data);
    }
    let mut end = b"PK\x05\x06\0\0\0\0".to_vec();
    end.extend([files.len() as u8, 0, files.len() as u8, 0]);
    end.extend((list.len() as u32).to_le_bytes());
    end.extend((all.len() as u32).to_le_bytes());
    end.extend([0, 0]);
    [all, list, end].concat()
}

fn gzip(content: &[u8]) -> Vec<u8> {
    let mut all = b"\x1f\x8b\x08\x08\0\0\0\0\0\x03a.txt\0\x01".to_vec();
    let len = content.len() as u16;
    all.extend(len.to_le_bytes());
    all.extend((!len).to_le_bytes());
    all.extend(content);
    all.extend(crc32(&[content]).to_le_bytes());
    all.extend(u32::from(len).to_le_bytes());
    all
}

fn pe(library: bool) -> Vec<u8> {
    let mut all = vec![0; 0x600];
    all[..2].copy_from_slice(b"MZ");
    all[0x80..0x84].copy_from_slice(b"PE\0\0");
    let flags = if library { 0x2022 } else { 0x22 };
    let sections = [
        (0x02, 0x90, 2),
        (0x04, 3, 2),
        (0x3C, 0x80, 4),
        (0x84, 0x8664, 2),
        (0x86, 1, 2),
        (0x94, 240, 2),
        (0x96, flags, 2),
        (0x98, 0x20B, 2),
        (0x98 + 60, 0x200, 4),
        (0x98 + 68, 3, 2),
        (0x98 + 108, 16, 4),
        (0x98 + 240 + 16, 0x400, 4),
        (0x98 + 240 + 20, 0x200, 4),
    ];
    le(&sections, &mut all);
    all[0x200..]
        .iter_mut()
        .zip(1u8..=250)
        .for_each(|(b, n)| *b = n);
    let mut sum: u64 = all
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u64::from(u16::from_le_bytes(*b)))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let len = all.len() as u64;
    le(&[(0x98 + 64, sum + len, 4)], &mut all);
    all
}

fn evtx(chunks: usize) -> Vec<u8> {
    let mut all = vec![0; 4096 + chunks * 65536];
    all[..8].copy_from_slice(b"ElfFile\0");
    le(&[(40, 4096, 2), (42, chunks as u64, 2)], &mut all);
    let sum = crc32(&[&all[..120]]);
    le(&[(124, sum.into(), 4)], &mut all);
    for chunk in all[4096..].as_chunks_mut::<65536>().0 {
        chunk[..8].copy_from_slice(b"ElfChnk\0");
        let sum = crc32(&[&chunk[..120], &chunk[128..512]]);
        le(&[(124, sum.into(), 4)], chunk);
    }
    all
}

fn ole(stream: &str) -> Vec<u8> {
    let mut all = vec![0xFF; 512 * 4];
    all[..76].fill(0);
    all[..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    let head = [
        (28, 0xFFFE, 2),
        (30, 9, 2),
        (44, 1, 4),
        (48, 1, 4),
        (68, 0xFFFF_FFFE, 4),
        (76, 0, 4),
    ];
    le(&head, &mut all);
    // The table, the list of streams and one stream.
    le(
        &[
            (512, 0xFFFF_FFFD, 4),
            (516, 0xFFFF_FFFE, 4),
            (520, 0xFFFF_FFFE, 4),
        ],
        &mut all,
    );
    all[1024..1536].fill(0);
    for (n, (name, kind)) in [("Root Entry", 5), (stream, 2)].into_iter().enumerate() {
        let entry = &mut all[1024 + n * 128..][..128];
        for (n, unit) in name.encode_utf16().enumerate() {
            entry[n * 2..n * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        le(&[(64, name.len() as u64 * 2 + 2, 2), (66, kind, 1)], entry);
    }
    all
}

fn regf() -> Vec<u8> {
    let mut all = vec![0; 8192];
    all[..4].copy_from_slice(b"regf");
    all[4096..4100].copy_from_slice(b"hbin");
    le(
        &[(4, 7, 4), (8, 7, 4), (40, 4096, 4), (4104, 4096, 4)],
        &mut all,
    );
    let sum = all[..508].as_chunks::<4>().0.iter();
    let sum = sum.fold(0, |s, b| s ^ u32::from_le_bytes(*b));
    le(&[(508, sum.into(), 4)], &mut all);
    all
}

fn sized(start: &[u8], fields: &[(usize, u64, usize)], len: usize) -> Vec<u8> {
    let mut all = vec![0x55; len];
    all[..start.len()].copy_from_slice(start);
    le(fields, &mut all);
    all
}

/// A whole file for every signature of the built-in set, with the extension
/// that it is given.
pub fn samples() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    use crate::prefetch::container::tests::{mam, scca};
    let jpeg =
        b"\xFF\xD8\xFF\xE0\0\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0\xFF\xC0\0\x0B\x08\0\x01\0\x01\
        \x01\x01\x11\0\xFF\xDA\0\x08\x01\x01\0\0\x3F\0\x12\x34\xFF\0\x56\xFF\xD0\x78";
    let jpeg = [&jpeg[..], &[0x33; 80], b"\xFF\xD9"].concat();
    let gif = |v: &[u8]| {
        [
            b"GIF",
            v,
            b"\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;",
        ]
        .concat()
    };
    let wave = [
        &b"RIFF\x2C\0\0\0WAVEfmt \x10\0\0\0"[..],
        &[1; 16],
        b"data\x08\0\0\0",
        &[2; 8],
    ]
    .concat();
    let avi = [&b"RIFF\x34\0\0\0AVI LIST\x28\0\0\0"[..], &[3; 40]].concat();
    let more = b"RIFF\x0C\0\0\0AVIXidx1\0\0\0\0";
    let webp = [&b"RIFF\x14\0\0\0WEBPVP8 \x07\0\0\0"[..], &[4; 8]].concat();
    let mp4 = b"\0\0\0\x14ftypqt  \0\0\0\0qt  \0\0\0\x0cmoov1234\0\0\0\x0dmdat12345".to_vec();
    let text = "%PDF-1.4\n1 0 obj\n<<>>\nendobj\nxref\n0 1\ntrailer<<>>\nstartxref\n29\n%%EOF\n";
    let mut seven = b"7z\xBC\xAF\x27\x1C\0\x04".to_vec();
    seven.resize(32, 0);
    seven.extend([5; 48]);
    let sum = crc32(&[&seven[72..]]);
    le(&[(12, 40, 8), (20, 8, 8), (28, sum.into(), 4)], &mut seven);
    let sum = crc32(&[&seven[12..32]]);
    le(&[(8, sum.into(), 4)], &mut seven);
    let cab = [
        (8, 100, 4),
        (12, 0, 4),
        (16, 44, 4),
        (24, 0x103, 2),
        (26, 1, 2),
        (30, 0, 2),
        (36, 60, 4),
    ];
    let mut lnk = b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0F".to_vec();
    lnk.resize(76, 0);
    lnk[20] = 0x81 | 8;
    lnk.extend(b"\x02\0\0\0\x03\0a\0b\0c\0\x0C\0\0\0\x03\0\0\xA0\x01\x02\x03\x04\0\0\0\0");
    let plain = scca(30, "CALC.EXE", 1, 400);
    let lite = [
        (16, 0x10, 2),
        (24, 0x0700_0000, 4),
        (28, 0x0200_0000, 4),
        (92, 0x0700_0000, 4),
        (100, 13, 1),
    ];
    let evt = b"\x30\0\0\0LfLe\x01\0\0\0\x01\0\0\0\x30\0\0\0\x30\0\0\0\x01\0\0\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\x30\0\0\0\
        \x28\0\0\0\x11\x11\x11\x11\x22\x22\x22\x22\x33\x33\x33\x33\x44\x44\x44\x44ABCDEFGHIJKLMNOP\x28\0\0\0";
    vec![
        ("jpeg", "jpg", jpeg),
        ("png", "png", png(b"picture")),
        ("gif87", "gif", gif(b"87a")),
        ("gif89", "gif", gif(b"89a")),
        (
            "bmp",
            "bmp",
            sized(
                b"BM",
                &[
                    (2, 58, 8),
                    (10, 54, 4),
                    (14, 40, 4),
                    (18, 1, 4),
                    (22, 1, 4),
                    (26, 1, 2),
                    (28, 24, 2),
                    (30, 0, 4),
                ],
                58,
            ),
        ),
        ("riff-wave", "wav", wave),
        ("riff-avi", "avi", [avi, more.to_vec()].concat()),
        ("riff-webp", "webp", webp),
        ("mp4", "mov", mp4),
        ("pdf", "pdf", text.into()),
        ("ole", "xls", ole("Workbook")),
        (
            "zip",
            "docx",
            zip(&[
                ("[Content_Types].xml", b"<a/>"),
                ("word/document.xml", b"PK\x05\x06"),
            ]),
        ),
        ("7z", "7z", seven),
        (
            "rar4",
            "rar",
            b"Rar!\x1a\x07\0content\xC4\x3D\x7B\0\x40\x07\0".to_vec(),
        ),
        (
            "rar5",
            "rar",
            b"Rar!\x1a\x07\x01\0content\x1D\x77\x56\x51\x03\x05\x04\0".to_vec(),
        ),
        ("gzip", "gz", gzip(b"packed text")),
        ("cab", "cab", sized(b"MSCF\0\0\0\0", &cab, 100)),
        ("pe", "dll", pe(true)),
        ("sqlite", "sqlite", sized(b"SQLite format 3\0", &lite, 8192)),
        ("evtx", "evtx", evtx(2)),
        ("lnk", "lnk", lnk),
        ("prefetch", "pf", scca(23, "CMD.EXE", 2, 300)),
        ("prefetch-packed", "pf", mam(&plain, None)),
        ("prefetch-packed-sum", "pf", mam(&plain, Some(9))),
        ("regf", "hive", regf()),
        (
            "pst",
            "pst",
            sized(b"!BDN\0\0\0\0SM\x17\0", &[(184, 700, 8)], 700),
        ),
        (
            "html",
            "html",
            b"<!doctype HTML><p>page</p></HTML>".to_vec(),
        ),
        ("evt", "evt", evt.to_vec()),
    ]
}

fn set() -> Set {
    read(BUILTIN.as_bytes()).unwrap()
}

fn tell(set: &Set, id: &str, data: &[u8]) -> Measured {
    let s = set.signatures.iter().find(|s| s.id == id).unwrap();
    assert!(s.begins(data), "{id}");
    measure(s, &mut &data[..], data.len() as u64)
}

#[test]
fn every_built_in_signature_finds_the_end_of_its_file() {
    let set = set();
    assert_eq!(set.refused, []);
    let samples = samples();
    let ids: Vec<_> = samples.iter().map(|s| s.0).collect();
    let all: Vec<_> = set.signatures.iter().map(|s| &s.id[..]).collect();
    assert_eq!(ids, all);
    for (id, extension, data) in samples {
        let hits: Vec<_> = set.signatures.iter().filter(|s| s.begins(&data)).collect();
        assert_eq!(hits.len(), 1, "{id}");
        for after in [&[][..], &[0; 6000], &[0xE7; 6000]] {
            let m = tell(&set, id, &[&data, after].concat());
            assert_eq!(m.size, data.len() as u64, "{id} {m:?}");
            assert_ne!(m.end, End::Unknown, "{id}");
            assert!(m.structure.is_none_or(|s| s == Ok(())), "{id}");
            assert_eq!(m.extension.unwrap_or(&hits[0].extension), extension, "{id}");
        }
    }
}

#[test]
fn a_cut_file_is_never_consistent() {
    let set = set();
    for (id, _, data) in samples() {
        for cut in [data.len() - 1, data.len() * 3 / 4, data.len() / 2] {
            let part = &data[..cut];
            let s = set.signatures.iter().find(|s| s.id == id).unwrap();
            // Content is complete without the last line break of a PDF and
            // the end mark of packed data, and the first part of a long AVI
            // file is a whole file as well.
            let last = id == "pdf" || id.starts_with("prefetch-packed");
            let whole = last && cut == data.len() - 1 || id == "riff-avi" && cut == 60;
            if !s.begins(part) || whole {
                continue;
            }
            let m = measure(s, &mut &part[..], cut as u64);
            // An MP4 file can end between two of its boxes.
            if id != "mp4" {
                assert_eq!((m.size, m.end), (cut as u64, End::Unknown), "{id} {m:?}");
            }
            assert!(m.structure.is_none_or(|s| s.is_err()), "{id} {cut}");
        }
    }
}

#[test]
fn a_changed_file_keeps_its_end_and_tells_what_is_wrong() {
    let set = set();
    let all = samples();
    let changed = |id: &str, at: usize| {
        let mut data = all.iter().find(|s| s.0 == id).unwrap().2.clone();
        data[at] ^= 1;
        let m = tell(&set, id, &data);
        (
            m.size == data.len() as u64,
            m.end,
            m.structure.unwrap().unwrap_err(),
        )
    };
    for (id, at, end, why) in [
        (
            "png",
            45,
            End::Structure,
            "the sum of the chunk IDAT at byte 33 is wrong",
        ),
        (
            "7z",
            75,
            End::Header,
            "the sum of the list of files is wrong",
        ),
        (
            "gzip",
            24,
            End::Structure,
            "the sum of the content is wrong",
        ),
        (
            "evtx",
            4096 + 65536 + 200,
            End::Structure,
            "the sum of part 2 is wrong",
        ),
        ("evtx", 20, End::Structure, "the sum of the header is wrong"),
        ("regf", 60, End::Header, "the sum of the header is wrong"),
        (
            "regf",
            4096,
            End::Header,
            "there is no block of keys at byte 4096",
        ),
        ("sqlite", 100, End::Header, "the first page is not a table"),
        (
            "pe",
            0x300,
            End::Structure,
            "the checksum does not fit, or there are data behind the last section",
        ),
        (
            "pdf",
            32,
            End::Footer,
            "there is no object table at byte 29",
        ),
        (
            "mp4",
            25,
            End::Unknown,
            "the index of the content is missing",
        ),
    ] {
        let told = changed(id, at);
        if id == "mp4" {
            assert!(!told.0, "{told:?}");
        } else {
            assert_eq!(told, (true, end, why.to_owned()), "{id}");
        }
    }
    // A wrong place in the list of a ZIP archive.
    let mut data = all.iter().find(|s| s.0 == "zip").unwrap().2.clone();
    data[32] ^= 1;
    let m = tell(&set, "zip", &data);
    assert_eq!(m.size, data.len() as u64);
    assert!(
        m.structure
            .unwrap()
            .unwrap_err()
            .contains("is not at byte 0")
    );
}

#[test]
fn an_archive_inside_of_an_archive_does_not_end_it() {
    let inner = zip(&[("a.txt", b"inner")]);
    let outer = zip(&[("inner.zip", &inner), ("b.txt", b"outer")]);
    let m = tell(&set(), "zip", &outer);
    assert_eq!((m.size, m.structure), (outer.len() as u64, Some(Ok(()))));
}

#[test]
fn a_footer_of_the_next_file_is_not_used() {
    let set = set();
    let pdf = samples().into_iter().find(|s| s.0 == "pdf").unwrap().2;
    let mut two = pdf.clone();
    two.resize(1024, 0);
    two.extend(&pdf);
    assert_eq!(tell(&set, "pdf", &two).size, pdf.len() as u64);
    // The first file has lost its end.
    two[40..1024].fill(0);
    let m = tell(&set, "pdf", &two);
    assert_eq!((m.size, m.end), (1024, End::Unknown));
}
