//! Kind of a file by its first bytes.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe,
    Ole,
    Zip,
    Pdf,
    Jpeg,
    Png,
    Tiff,
    Webp,
    Mp4,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub name: &'static str,
    pub format: Format,
    /// Usual extensions of this kind, empty when there is no rule.
    pub extensions: &'static [&'static str],
}

const fn kind(
    name: &'static str,
    format: Format,
    extensions: &'static [&'static str],
) -> Option<Kind> {
    Some(Kind {
        name,
        format,
        extensions,
    })
}

const PROGRAM: &[&str] = &[
    "exe", "dll", "sys", "scr", "ocx", "cpl", "drv", "efi", "mui", "ax", "acm", "ime", "tsp",
    "com", "node", "pyd", "xll", "winmd", "rll", "tlb", "ds",
];
const OLE: &[&str] = &[
    "doc",
    "dot",
    "xls",
    "xlt",
    "xla",
    "ppt",
    "pot",
    "pps",
    "msg",
    "msi",
    "msp",
    "mst",
    "vsd",
    "pub",
    "mpp",
    "one",
    "db",
    "automaticdestinations-ms",
    "oft",
    "hwp",
    "docx",
    "xlsx",
    "pptx",
    "docm",
    "xlsm",
    "pptm",
    "xlsb",
];
const ZIP: &[&str] = &[
    "zip",
    "docx",
    "docm",
    "dotx",
    "dotm",
    "xlsx",
    "xlsm",
    "xltx",
    "xltm",
    "xlsb",
    "xlam",
    "pptx",
    "pptm",
    "potx",
    "potm",
    "ppsx",
    "ppsm",
    "odt",
    "ods",
    "odp",
    "odg",
    "ott",
    "jar",
    "war",
    "apk",
    "xpi",
    "crx",
    "epub",
    "vsdx",
    "vsix",
    "nupkg",
    "appx",
    "msix",
    "appxbundle",
    "msixbundle",
    "kmz",
    "whl",
    "xps",
    "oxps",
    "ipa",
    "aab",
    "zipx",
    "cbz",
    "thmx",
];

fn start(b: &[u8]) -> Option<Kind> {
    use Format::*;
    let rules: [(&[u8], Option<Kind>); 34] = [
        (
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            kind("Compound file (OLE2)", Ole, OLE),
        ),
        (b"PK\x03\x04", kind("ZIP archive", Zip, ZIP)),
        (b"PK\x05\x06", kind("ZIP archive, empty", Zip, ZIP)),
        (
            b"\xff\xd8\xff",
            kind("JPEG image", Jpeg, &["jpg", "jpeg", "jpe", "jfif", "thm"]),
        ),
        (
            b"\x89PNG\r\n\x1a\n",
            kind("PNG image", Png, &["png", "apng"]),
        ),
        (
            b"II*\0",
            kind(
                "TIFF image",
                Tiff,
                &["tif", "tiff", "dng", "nef", "cr2", "arw", "pef"],
            ),
        ),
        (
            b"MM\0*",
            kind(
                "TIFF image",
                Tiff,
                &["tif", "tiff", "dng", "nef", "cr2", "arw", "pef"],
            ),
        ),
        (b"GIF8", kind("GIF image", Other, &["gif"])),
        (b"Rar!\x1a\x07", kind("RAR archive", Other, &["rar", "cbr"])),
        (b"7z\xbc\xaf\x27\x1c", kind("7-Zip archive", Other, &["7z"])),
        (
            b"\x1f\x8b\x08",
            kind("GZIP archive", Other, &["gz", "tgz", "svgz"]),
        ),
        (b"BZh", kind("BZIP2 archive", Other, &["bz2", "tbz2"])),
        (b"\xfd7zXZ\0", kind("XZ archive", Other, &["xz", "txz"])),
        (
            b"\x28\xb5\x2f\xfd",
            kind("Zstandard archive", Other, &["zst"]),
        ),
        (b"MSCF", kind("Cabinet archive", Other, &["cab", "msu"])),
        (
            b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F",
            kind("Shortcut (LNK)", Other, &["lnk"]),
        ),
        (b"regf", kind("Registry hive", Other, &[])),
        (b"ElfFile\0", kind("Event log (EVTX)", Other, &["evtx"])),
        (b"SQLite format 3\0", kind("SQLite database", Other, &[])),
        (b"!BDN", kind("Outlook data file", Other, &["pst", "ost"])),
        (b"MAM\x04", kind("Prefetch, compressed", Other, &["pf"])),
        (b"\x7fELF", kind("ELF program", Other, &[])),
        (
            b"\xca\xfe\xba\xbe",
            kind("Java class or Mach-O program", Other, &["class"]),
        ),
        (b"PAGEDU", kind("Memory dump", Other, &["dmp"])),
        (b"MDMP", kind("Minidump", Other, &["dmp", "mdmp"])),
        (
            b"vhdxfile",
            kind("Virtual disk (VHDX)", Other, &["vhdx", "avhdx"]),
        ),
        (b"KDMV", kind("Virtual disk (VMDK)", Other, &["vmdk"])),
        (
            b"OggS",
            kind("Ogg media", Other, &["ogg", "oga", "ogv", "opus"]),
        ),
        (b"ID3", kind("MP3 audio", Other, &["mp3"])),
        (
            b"\x1aE\xdf\xa3",
            kind("Matroska or WebM video", Other, &["mkv", "webm", "mka"]),
        ),
        (
            b"{\\rtf",
            kind("Rich Text document", Other, &["rtf", "doc"]),
        ),
        (b"ITSF", kind("HTML Help (CHM)", Other, &["chm"])),
        (b"-----BEGIN ", kind("PEM text", Other, &[])),
        (
            b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d",
            kind("OneNote section", Other, &["one"]),
        ),
    ];
    rules.iter().find(|(magic, _)| b.starts_with(magic))?.1
}

/// `head` holds the first 4 KB or the whole file.
pub fn of(head: &[u8]) -> Kind {
    use Format::*;
    let plain = |name| Kind {
        name,
        format: Other,
        extensions: &[],
    };
    if head.is_empty() {
        return plain("Empty file");
    }
    if let Some(found) = start(head) {
        return found;
    }
    let found = if head.starts_with(b"MZ") {
        kind("Windows program (PE)", Pe, PROGRAM)
    } else if head.starts_with(b"RIFF") && head.len() >= 12 {
        match &head[8..12] {
            b"WEBP" => kind("WebP image", Webp, &["webp"]),
            b"WAVE" => kind("WAV audio", Other, &["wav"]),
            b"AVI " => kind("AVI video", Other, &["avi"]),
            _ => kind("RIFF file", Other, &[]),
        }
    } else if head.get(4..8) == Some(b"ftyp") {
        kind(
            "MP4, MOV or HEIF media",
            Mp4,
            &[
                "mp4", "m4a", "m4v", "mov", "3gp", "heic", "heif", "avif", "m4b",
            ],
        )
    } else if head.starts_with(b"BM") && head.get(6..10) == Some(&[0; 4]) {
        kind("BMP image", Other, &["bmp", "dib"])
    } else if head[..head.len().min(1024)]
        .windows(5)
        .any(|w| w == b"%PDF-")
    {
        kind("PDF document", Pdf, &["pdf", "ai"])
    } else {
        None
    };
    found.unwrap_or_else(|| plain(text(head)))
}

fn text(head: &[u8]) -> &'static str {
    match head {
        [0xff, 0xfe, ..] => return "Text, UTF-16 little-endian",
        [0xfe, 0xff, ..] => return "Text, UTF-16 big-endian",
        [0xef, 0xbb, 0xbf, ..] => return "Text, UTF-8 with BOM",
        _ => {}
    }
    if head.iter().all(|&b| b == 0) {
        return "Zeros at the start";
    }
    let control = |b: &u8| *b < 32 && !matches!(b, 9 | 10 | 12 | 13 | 27);
    if head.iter().any(control) {
        return "Unknown data";
    }
    match std::str::from_utf8(head) {
        Ok(s) if s.is_ascii() => "Text, ASCII",
        Ok(_) => "Text, UTF-8",
        // The end of the part can cut a character.
        Err(e) if e.error_len().is_none() => "Text, UTF-8",
        Err(_) => "Text, 8-bit code page",
    }
}

/// Whether the extension fits the content, when there is a rule for it.
pub fn fits(kind: &Kind, name: &str) -> Option<bool> {
    let extension = name.rsplit_once('.')?.1.to_lowercase();
    (!kind.extensions.is_empty()).then(|| kind.extensions.contains(&extension.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_wins_over_the_name() {
        let pe = of(b"MZ\x90\0\x03\0\0\0");
        assert_eq!(pe.format, Format::Pe);
        assert_eq!(fits(&pe, "invoice.pdf"), Some(false));
        assert_eq!(fits(&pe, "Setup.EXE"), Some(true));
        assert_eq!(fits(&pe, "none"), None);
        assert_eq!(of(b"\n%PDF-1.7").format, Format::Pdf);
        assert_eq!(of(b"RIFF\0\0\0\0WEBPVP8 ").format, Format::Webp);
        assert_eq!(of(b"\0\0\0\x18ftypmp42").format, Format::Mp4);
        for (data, name) in [
            (&b""[..], "Empty file"),
            (b"plain\r\n", "Text, ASCII"),
            ("zażółć".as_bytes(), "Text, UTF-8"),
            (&"zażółć".as_bytes()[..4], "Text, UTF-8"),
            (b"za\xbf\xf3", "Text, 8-bit code page"),
            (b"\xff\xfea\0", "Text, UTF-16 little-endian"),
            (b"\0\0\0\0\0\0\0\0\0\0", "Zeros at the start"),
            (b"\x01\x02\x03", "Unknown data"),
        ] {
            assert_eq!(of(data).name, name);
            assert_eq!(fits(&of(data), "a.txt"), None);
        }
    }
}
