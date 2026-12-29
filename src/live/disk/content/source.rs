//! One file, read in parts and never changed.
use crate::live::file;
use crate::live::reading::io;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// A file that Windows keeps open is read from its volume, up to this size.
const HELD: u64 = 64 << 20;
/// The largest part that is given at once.
pub const PART: usize = 64 << 20;

/// Opening one of these files would download it.
const REMOTE: u32 = 0x1000 | 0x4_0000 | 0x40_0000;

/// Files whose content is a password, a key or a password hash.
const SECRETS: [&str; 21] = [
    r"\config\sam",
    r"\config\security",
    r"\config\regback\sam",
    r"\config\regback\security",
    r"\repair\sam",
    r"\repair\security",
    r"\ntds.dit",
    r"\login data",
    r"\login data for account",
    r"\web data",
    r"\cookies",
    r"\cookies.sqlite",
    r"\logins.json",
    r"\logins-backup.json",
    r"\signons.sqlite",
    r"\key3.db",
    r"\key4.db",
    r"\local state",
    r"\unattend.xml",
    r"\id_rsa",
    r"\id_ed25519",
];
const SECRET_FOLDERS: [&str; 5] = [
    r"\microsoft\credentials\",
    r"\microsoft\vault\",
    r"\microsoft\protect\",
    r"\microsoft\crypto\",
    r"\microsoft\systemcertificates\my\keys\",
];
pub const WITHHELD: &str = "withheld, the file holds credentials";

/// Whether the content of a file is a credential, by its place.
pub fn secret(path: &Path) -> bool {
    let mut text = path.to_string_lossy().to_lowercase().replace('/', r"\");
    // A stream, such as "::$DATA", names the same file.
    let name = text.rfind('\\').map_or(0, |at| at + 1);
    if let Some(at) = text[name..].find(':').filter(|&at| name > 0 || at > 1) {
        text.truncate(name + at);
    }
    let text = text.trim_end_matches(['.', ' ']);
    let body = [
        ".log", ".log1", ".log2", ".sav", ".old", ".bak", "-journal", "-wal",
    ]
    .iter()
    .find_map(|end| text.strip_suffix(end))
    .unwrap_or(text);
    let whole = |s: &str| text.ends_with(s) || body.ends_with(s);
    SECRETS.iter().any(|s: &&str| whole(s)) || SECRET_FOLDERS.iter().any(|s| text.contains(s))
}

/// Whether the first bytes of a file show that it holds credentials. It is for
/// files whose old place is not known.
pub fn held(head: &[u8]) -> bool {
    const DPAPI: [u8; 16] = [
        0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97,
        0xeb,
    ];
    const TEXTS: [&[u8]; 9] = [
        b"CREATE TABLE logins",
        b"CREATE TABLE cookies",
        b"CREATE TABLE credit_cards",
        b"CREATE TABLE moz_cookies",
        b"CREATE TABLE moz_logins",
        b"CREATE TABLE nssPrivate",
        b"CREATE TABLE metaData",
        b"PRIVATE KEY-----",
        b"\"encryptedPassword\"",
    ];
    if head.starts_with(b"regf") {
        let name = head.get(48..112).unwrap_or(&[]);
        let name: Vec<u16> = name
            .as_chunks()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|c| *c != 0)
            .collect();
        let name = String::from_utf16_lossy(&name).to_lowercase();
        let last = name.rsplit('\\').next().unwrap_or_default();
        return matches!(last, "sam" | "security");
    }
    let has = |text: &[u8]| head.windows(text.len()).any(|w| w == text);
    has(&DPAPI) || TEXTS.iter().any(|t| has(t))
}

#[cfg(windows)]
pub(super) fn attributes(m: &Metadata) -> u32 {
    std::os::windows::fs::MetadataExt::file_attributes(m)
}
#[cfg(not(windows))]
pub(super) fn attributes(_: &Metadata) -> u32 {
    0
}

/// Why the content of this entry is not read.
pub fn refused(m: &Metadata) -> Option<&'static str> {
    if m.is_symlink() {
        Some("a link, not followed")
    } else if m.is_dir() {
        Some("a folder")
    } else if !m.is_file() {
        Some("not a regular file")
    } else if attributes(m) & REMOTE != 0 {
        Some("stored online only, not downloaded")
    } else {
        None
    }
}

enum Body {
    Open(File),
    Held(Vec<u8>),
}

pub struct Source {
    body: Body,
    pub size: u64,
}

impl Source {
    pub fn open(path: &Path) -> Result<Self, String> {
        let m = std::fs::symlink_metadata(path).map_err(|e| io(&e))?;
        if let Some(why) = refused(&m) {
            return Err(why.into());
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            const NO_RECALL: u32 = 0x10_0000;
            std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, NO_RECALL);
        }
        match options.open(path) {
            Ok(file) => {
                let size = file.metadata().map_err(|e| io(&e))?.len();
                Ok(Self {
                    body: Body::Open(file),
                    size,
                })
            }
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) && cfg!(windows) => {
                file::read(path, HELD).map(Self::bytes)
            }
            Err(e) => Err(io(&e)),
        }
    }

    pub fn bytes(data: Vec<u8>) -> Self {
        Self {
            size: data.len() as u64,
            body: Body::Held(data),
        }
    }

    /// Up to `len` bytes from `at`, fewer only at the end of the file.
    pub fn at(&mut self, at: u64, len: usize) -> Result<Vec<u8>, String> {
        let len = len.min(PART);
        match &mut self.body {
            Body::Open(file) => {
                let mut data = Vec::new();
                file.seek(SeekFrom::Start(at)).map_err(|e| io(&e))?;
                file.take(len as u64)
                    .read_to_end(&mut data)
                    .map_err(|e| io(&e))?;
                Ok(data)
            }
            Body::Held(data) => {
                let from = usize::try_from(at).unwrap_or(usize::MAX).min(data.len());
                let to = from.saturating_add(len).min(data.len());
                Ok(data[from..to].to_vec())
            }
        }
    }

    /// Exactly `len` bytes from `at`.
    pub fn exact(&mut self, at: u64, len: usize) -> Option<Vec<u8>> {
        self.at(at, len).ok().filter(|b| b.len() == len)
    }

    /// The whole file, when it is not too large for the memory.
    pub fn whole(&mut self) -> Result<Vec<u8>, String> {
        if self.size > PART as u64 {
            return Err(format!("larger than {} MB, not read", PART >> 20));
        }
        self.at(0, PART)
    }

    /// Calls `each` for all parts in order, until it returns false.
    pub fn parts(&mut self, mut each: impl FnMut(&[u8]) -> bool) -> Result<(), String> {
        let mut at = 0;
        loop {
            let part = self.at(at, 1 << 20)?;
            at += part.len() as u64;
            if part.is_empty() || !each(&part) {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_of_credentials_are_known_in_every_spelling() {
        for path in [
            r"C:\Windows\System32\config\SAM",
            r"C:\Windows\System32\config\SECURITY.LOG1",
            r"C:\Windows\System32\config\SAM::$DATA",
            r"C:\Windows\NTDS\ntds.dit",
            r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies-journal",
            r"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x\key4.db",
            r"C:\Users\a\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\k",
            "C:/Users/a/.ssh/id_rsa",
        ] {
            assert!(secret(Path::new(path)), "{path}");
        }
        for path in [
            r"C:\Windows\System32\config\SOFTWARE",
            r"C:\Users\a\Documents\sam",
            r"C:\Users\a\.ssh\id_rsa.pub",
            r"C:\cookies\notes.txt",
        ] {
            assert!(!secret(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn parts_and_ends_of_a_file() {
        let dir = std::env::temp_dir().join(format!("difiro-source-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.bin");
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(Source::open(&dir).err().unwrap(), "a folder");
        assert!(Source::open(&dir.join("none")).is_err());
        for mut s in [
            Source::open(&path).unwrap(),
            Source::bytes(b"0123456789".to_vec()),
        ] {
            assert_eq!(s.size, 10);
            assert_eq!(s.at(8, 5).unwrap(), b"89");
            assert_eq!(s.at(20, 5).unwrap(), b"");
            assert_eq!(s.exact(8, 3), None);
            let mut all = Vec::new();
            s.parts(|p| {
                all.extend_from_slice(p);
                true
            })
            .unwrap();
            assert_eq!(all, s.whole().unwrap());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
