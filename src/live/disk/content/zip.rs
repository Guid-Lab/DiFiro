//! Facts of a ZIP archive, and of the Office, OpenDocument and Java files in it.
use super::facts::{Facts, bytes};
use super::read::{eight, u16, u32, u64};
use super::source::Source;
use super::{ole, xml};
use crate::live::inflate::inflate;

const ARCHIVE: &str = "Archive";
const DOCUMENT: &str = "Document";
const MACROS: &str = "Macros";
const LINKS: &str = "External links";

const LIST: u64 = 48 << 20;
const PART: usize = 16 << 20;
const SHOWN: usize = 1_000;

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    flags: u16,
    method: u16,
    pub crc: u32,
    packed: u64,
    pub size: u64,
    time: u32,
    at: u64,
}

/// Local time of the packing program: "2026-12-26 17:10:04".
fn dos(time: u32) -> Option<String> {
    let (d, t) = (time >> 16, time & 0xffff);
    let (month, day) = (d >> 5 & 15, d & 31);
    ((1..=12).contains(&month) && day > 0).then(|| {
        format!(
            "{:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
            1980 + (d >> 9),
            t >> 11,
            t >> 5 & 63,
            (t & 31) * 2
        )
    })
}

/// Entries of the list at the end, how many were declared, and the comment.
pub fn list(source: &mut Source) -> Result<(Vec<Entry>, u64, String), String> {
    let tail_at = source.size.saturating_sub(22 + 0xffff);
    let tail = source.at(tail_at, 22 + 0xffff)?;
    let end = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| {
            tail[i..].starts_with(b"PK\x05\x06")
                && u16(&tail, i + 20).is_some_and(|n| i + 22 + usize::from(n) <= tail.len())
        })
        .ok_or("the list of files is missing, the archive is cut or damaged")?;
    let bad = "the list of files is damaged";
    let comment = &tail[end + 22..end + 22 + usize::from(u16(&tail, end + 20).ok_or(bad)?)];
    let mut count = u64::from(u16(&tail, end + 10).ok_or(bad)?);
    let mut size = u64::from(u32(&tail, end + 12).ok_or(bad)?);
    let mut stated = u64::from(u32(&tail, end + 16).ok_or(bad)?);
    let mut list_end = tail_at + end as u64;
    let locator = end.checked_sub(20).map(|i| &tail[i..end]);
    if let Some(l) = locator.filter(|l| l.starts_with(b"PK\x06\x07")) {
        let at = u64(l, 8).ok_or(bad)?;
        let big = source
            .exact(at, 56)
            .filter(|b| b.starts_with(b"PK\x06\x06"))
            .ok_or(bad)?;
        count = u64(&big, 32).ok_or(bad)?;
        size = u64(&big, 40).ok_or(bad)?;
        stated = u64(&big, 48).ok_or(bad)?;
        list_end = at;
    }
    if size > LIST {
        return Err("the list of files is too large".into());
    }
    // Data put before the archive moves all offsets.
    let real = list_end.checked_sub(size).ok_or(bad)?;
    let shift = real.checked_sub(stated).ok_or(bad)?;
    let data = source.exact(real, size as usize).ok_or(bad)?;
    let mut out = Vec::new();
    let mut p = 0;
    while let Some(e) = data.get(p..).filter(|e| e.starts_with(b"PK\x01\x02")) {
        let get = |at| u32(e, at).ok_or(bad);
        let len = |at| u16(e, at).map(usize::from).ok_or(bad);
        let (long, extra, note) = (len(28)?, len(30)?, len(32)?);
        let raw = e.get(46..46 + long).ok_or(bad)?;
        let flags = u16(e, 8).ok_or(bad)?;
        // Bit 11 says that the name is UTF-8.
        let name = match std::str::from_utf8(raw) {
            Ok(name) if flags & 0x800 != 0 => name.to_owned(),
            _ => eight(raw, 1252),
        };
        let mut entry = Entry {
            name: name.replace('\\', "/"),
            flags,
            crc: get(16)?,
            method: u16(e, 10).ok_or(bad)?,
            time: get(12)?,
            packed: get(20)?.into(),
            size: get(24)?.into(),
            at: get(42)?.into(),
        };
        let fields = e.get(46 + long..46 + long + extra).ok_or(bad)?;
        large(fields, &mut entry);
        entry.at = entry.at.checked_add(shift).ok_or(bad)?;
        out.push(entry);
        p += 46 + long + extra + note;
    }
    Ok((out, count, eight(comment, 1252)))
}

/// 64-bit sizes from the extra field 1.
fn large(mut b: &[u8], e: &mut Entry) {
    while let (Some(id), Some(len)) = (u16(b, 0), u16(b, 2)) {
        let Some(field) = b.get(4..4 + usize::from(len)) else {
            return;
        };
        if id == 1 {
            let mut at = 0;
            for v in [&mut e.size, &mut e.packed, &mut e.at] {
                if *v == 0xffff_ffff
                    && let Some(real) = u64(field, at)
                {
                    *v = real;
                    at += 8;
                }
            }
        }
        b = &b[4 + usize::from(len)..];
    }
}

pub fn unpack(source: &mut Source, e: &Entry) -> Result<Vec<u8>, String> {
    if e.flags & 1 != 0 {
        return Err("encrypted".into());
    }
    if e.size > PART as u64 || e.packed > PART as u64 {
        return Err("too large".into());
    }
    let bad = || "damaged".to_owned();
    let head = source
        .exact(e.at, 30)
        .filter(|b| b.starts_with(b"PK\x03\x04"))
        .ok_or_else(bad)?;
    let skip = |at| u16(&head, at).map_or(0, u64::from);
    let at = e.at + 30 + skip(26) + skip(28);
    let packed = source.exact(at, e.packed as usize).ok_or_else(bad)?;
    match e.method {
        0 => Ok(packed),
        8 => inflate(&packed, e.size as usize)
            .map(|d| d.0)
            .ok_or_else(bad),
        m => Err(format!("packed with method {m}, not supported")),
    }
}

pub fn read(source: &mut Source, f: &mut Facts) {
    let (entries, declared, comment) = match list(source) {
        Ok(l) => l,
        Err(e) => return f.fail(ARCHIVE, e),
    };
    if entries.len() as u64 != declared {
        f.fail(
            ARCHIVE,
            format!("{} of {declared} files are in the list", entries.len()),
        );
    }
    let has = |name: &str| entries.iter().any(|e| e.name.eq_ignore_ascii_case(name));
    let part = |source: &mut Source, name: &str| {
        entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .map(|e| unpack(source, e))
    };
    let mimetype = part(source, "mimetype").and_then(Result::ok);
    let mimetype = mimetype.filter(|m| m.len() < 100).map(|m| eight(&m, 1252));
    let kind = if has("word/document.xml") {
        "Word document"
    } else if has("xl/workbook.xml") || has("xl/workbook.bin") {
        "Excel workbook"
    } else if has("ppt/presentation.xml") {
        "PowerPoint presentation"
    } else if has("visio/document.xml") {
        "Visio drawing"
    } else if has("AndroidManifest.xml") {
        "Android application"
    } else if has("AppxManifest.xml") {
        "Windows application package"
    } else if has("META-INF/MANIFEST.MF") {
        "Java archive"
    } else if let Some(m) = &mimetype {
        m
    } else {
        "Archive"
    };
    f.add(ARCHIVE, "Kind", kind);
    let files = entries.iter().filter(|e| !e.name.ends_with('/'));
    f.add(ARCHIVE, "Files", files.clone().count().to_string());
    let total = files
        .clone()
        .fold(0u64, |sum, e| sum.saturating_add(e.size));
    f.add(ARCHIVE, "Size of the content", bytes(total));
    let hidden = files.filter(|e| e.flags & 1 != 0).count();
    if hidden > 0 {
        f.add(ARCHIVE, "Encrypted files", hidden.to_string());
    }
    f.add(ARCHIVE, "Comment", comment);

    for name in [
        "docProps/core.xml",
        "docProps/app.xml",
        "docProps/custom.xml",
        "meta.xml",
    ] {
        match part(source, name) {
            Some(Ok(data)) => document(name, &data, f),
            Some(Err(e)) => f.fail(DOCUMENT, format!("{name}: {e}")),
            None => {}
        }
    }
    if let Some(Ok(data)) = part(source, "META-INF/MANIFEST.MF") {
        let text = eight(&data, 1252);
        let main = text.lines().take_while(|l| !l.trim().is_empty());
        for (name, value) in main.filter_map(|l| l.split_once(": ")) {
            f.add("Manifest", name, value);
        }
    }
    for e in &entries {
        let name = e.name.to_ascii_lowercase();
        if name.ends_with("vbaproject.bin") {
            f.add(
                MACROS,
                "Macro project",
                format!("{}, {}", e.name, bytes(e.size)),
            );
            match unpack(source, e) {
                Ok(data) => {
                    let mut inner = Facts::default();
                    ole::read(&data, &mut inner);
                    for r in inner.rows.iter().filter(|r| r["group"] == MACROS) {
                        f.add(MACROS, "Module", r["value"].as_str().unwrap_or_default());
                    }
                }
                Err(why) => f.fail(MACROS, format!("{}: {why}", e.name)),
            }
        } else if name.starts_with("basic/") && name.ends_with(".xml") && !name.ends_with("-lb.xml")
        {
            f.add(MACROS, "Module", &e.name);
        } else if name.ends_with(".rels") {
            match unpack(source, e) {
                Ok(data) => links(&data, f),
                Err(why) => f.fail(LINKS, format!("{}: {why}", e.name)),
            }
        } else if name.contains("/embeddings/") {
            f.add(
                DOCUMENT,
                "Embedded file",
                format!("{}, {}", e.name, bytes(e.size)),
            );
        }
    }
    for e in entries.iter().take(SHOWN) {
        let time = dos(e.time).map_or(String::new(), |t| format!(", {t} local time"));
        let lock = if e.flags & 1 != 0 { ", encrypted" } else { "" };
        f.add("Files", &e.name, format!("{}{time}{lock}", bytes(e.size)));
    }
    f.left += entries.len().saturating_sub(SHOWN);
}

fn document(name: &str, data: &[u8], f: &mut Facts) {
    let own = name.ends_with("custom.xml");
    let mut property = String::new();
    let done = xml::read(data, |i| match i.attribute {
        Some("name" | "meta:name") => property = i.value.to_owned(),
        Some(a) if i.element == "document-statistic" => {
            let a = a.rsplit(':').next().unwrap_or(a).trim_end_matches("-count");
            f.add(DOCUMENT, &capital(a), i.value);
        }
        Some(_) => {}
        None if own || i.element == "user-defined" => f.add("Own properties", &property, i.value),
        None => {
            let name = match i.element {
                "creator" if name == "meta.xml" => "Last saved by",
                "initial-creator" => "Author",
                "creator" => "Author",
                "lastModifiedBy" => "Last saved by",
                "created" | "creation-date" => "Created",
                "modified" | "date" => "Modified",
                "lastPrinted" | "print-date" => "Printed",
                "revision" | "editing-cycles" => "Revision",
                "TotalTime" | "editing-duration" => "Editing time",
                "Application" | "generator" => "Application",
                "AppVersion" => "Application version",
                "description" => "Comments",
                "keywords" | "keyword" => "Keywords",
                "HyperlinkBase" => "Base of links",
                "TitlesOfParts" | "HeadingPairs" | "lpstr" | "i4" => return,
                other => &capital(other),
            };
            let minutes = i.element == "TotalTime";
            f.add(
                DOCUMENT,
                name,
                format!("{}{}", i.value, if minutes { " min" } else { "" }),
            );
        }
    });
    if let Err(e) = done {
        f.fail(DOCUMENT, format!("{name}: {e}"));
    }
}

fn capital(name: &str) -> String {
    let mut c = name.chars();
    c.next().map_or(String::new(), |first| {
        first.to_uppercase().chain(c).collect()
    })
}

/// Targets outside of the document. A template or an object loads by itself.
fn links(data: &[u8], f: &mut Facts) {
    let (mut kind, mut target) = (String::new(), String::new());
    let mut outside = false;
    let mut last = |kind: &mut String, target: &mut String, outside: &mut bool| {
        if std::mem::take(outside) {
            let name = kind.rsplit('/').next().unwrap_or_default();
            f.add(LINKS, &capital(name), &target);
        }
        kind.clear();
        target.clear();
    };
    // Each relationship has one Id.
    let mut seen = [false; 4];
    let done = xml::read(data, |i| {
        if i.element != "Relationship" {
            return;
        }
        let n = ["Id", "Type", "Target", "TargetMode"]
            .iter()
            .position(|a| i.attribute == Some(a));
        let Some(n) = n else { return };
        if std::mem::replace(&mut seen[n], true) {
            last(&mut kind, &mut target, &mut outside);
            seen = [false; 4];
            seen[n] = true;
        }
        match n {
            1 => kind = i.value.into(),
            2 => target = i.value.into(),
            3 => outside = i.value.eq_ignore_ascii_case("External"),
            _ => {}
        }
    });
    last(&mut kind, &mut target, &mut outside);
    if let Err(e) = done {
        f.fail(LINKS, e);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Files without compression.
    pub fn archive(files: &[(&str, &[u8])], flags: u16) -> Vec<u8> {
        let (mut b, mut list) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let at = b.len() as u32;
            let mut common = flags.to_le_bytes().to_vec();
            common.extend([0, 0]);
            common
                .extend((46u32 << 25 | 12 << 21 | 26 << 16 | 17 << 11 | 10 << 5 | 2).to_le_bytes());
            common.extend(crate::evtx::crc32(&[data]).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            common.extend([0, 0]);
            b.extend(b"PK\x03\x04\x14\0");
            b.extend(&common);
            b.extend(name.as_bytes());
            b.extend(*data);
            list.extend(b"PK\x01\x02\x14\0\x14\0");
            list.extend(&common);
            list.extend([0; 10]);
            list.extend(at.to_le_bytes());
            list.extend(name.as_bytes());
        }
        let (at, count) = (b.len() as u32, files.len() as u16);
        b.extend(&list);
        b.extend(b"PK\x05\x06\0\0\0\0");
        b.extend(count.to_le_bytes());
        b.extend(count.to_le_bytes());
        b.extend((list.len() as u32).to_le_bytes());
        b.extend(at.to_le_bytes());
        b.extend([0, 0]);
        b
    }

    pub fn word() -> Vec<u8> {
        archive(
            &[
                ("word/document.xml", b"<a/>"),
                (
                    "docProps/core.xml",
                    b"<cp:coreProperties><dc:creator>Lab</dc:creator><cp:lastModifiedBy>Second</cp:lastModifiedBy><dcterms:created xsi:type=\"dcterms:W3CDTF\">2026-01-02T03:04:05Z</dcterms:created></cp:coreProperties>",
                ),
                (
                    "docProps/app.xml",
                    b"<Properties><TotalTime>7</TotalTime><Application>Microsoft Office Word</Application><Company>Lab Ltd</Company></Properties>",
                ),
                (
                    "docProps/custom.xml",
                    b"<Properties><property fmtid=\"x\" pid=\"2\" name=\"Case\"><vt:lpwstr>42</vt:lpwstr></property></Properties>",
                ),
                (
                    "word/_rels/settings.xml.rels",
                    b"<Relationships><Relationship Id=\"rId1\" Type=\"http://x/relationships/styles\" Target=\"styles.xml\"/><Relationship Id=\"rId2\" Type=\"http://x/relationships/attachedTemplate\" Target=\"http://example.test/t.dotm\" TargetMode=\"External\"/></Relationships>",
                ),
                ("word/vbaProject.bin", b"broken"),
            ],
            0,
        )
    }

    #[test]
    fn an_office_file_gives_its_authors_macros_and_outside_links() {
        let mut f = Facts::default();
        read(&mut Source::bytes(word()), &mut f);
        assert!(f.failed.is_empty(), "{:?}", f.failed);
        for (name, value) in [
            ("Kind", "Word document"),
            ("Files", "6"),
            ("Author", "Lab"),
            ("Last saved by", "Second"),
            ("Created", "2026-01-02 03:04:05 UTC"),
            ("Editing time", "7 min"),
            ("Company", "Lab Ltd"),
            ("Case", "42"),
            ("AttachedTemplate", "http://example.test/t.dotm"),
            ("Macro project", "word/vbaProject.bin, 6 bytes"),
            (
                "word/document.xml",
                "4 bytes, 2026-12-26 17:10:04 local time",
            ),
        ] {
            assert_eq!(f.get(&[name]), Some(value), "{name}");
        }
        assert_eq!(f.get(&["Styles"]), None);
    }

    #[test]
    fn a_moved_an_encrypted_and_a_damaged_archive() {
        let mut moved = vec![7; 100];
        moved.extend(word());
        let mut f = Facts::default();
        read(&mut Source::bytes(moved), &mut f);
        assert_eq!(f.get(&["Author"]), Some("Lab"));
        let mut f = Facts::default();
        read(&mut Source::bytes(archive(&[("a.txt", b"x")], 1)), &mut f);
        assert_eq!(f.get(&["Encrypted files"]), Some("1"));
        let good = word();
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] = 0xff;
            read(&mut Source::bytes(bad), &mut Facts::default());
        }
        for cut in (0..good.len()).step_by(5) {
            read(
                &mut Source::bytes(good[..cut].to_vec()),
                &mut Facts::default(),
            );
        }
    }
}
