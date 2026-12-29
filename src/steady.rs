//! QA-06: reading a file that something else may be changing.
//!
//! The bytes read are always compared with a second pass over the same handle.
//! On Windows the file is also opened without write and delete sharing, so no
//! new writer can start. That is not taken as proof: a file mapped for writing
//! earlier can keep changing after the mapping process closed its handles, and
//! refusing the open in that case is up to the file system. When Windows
//! refuses the open because of a writer, full sharing is used instead.
//! The write time is not used as evidence of a quiet file: Windows may update
//! it only after the last writing handle is closed.
//!
//! Two equal passes do not show a change that was undone between them.

use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    path::Path,
};

pub(crate) struct Steady {
    file: File,
}

/// `ERROR_SHARING_VIOLATION`
#[cfg(windows)]
const SHARING: i32 = 32;

/// Read access that, where Windows allows it, keeps new writers away.
pub(crate) fn open(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match opts.share_mode(1).open(path) {
            Ok(file) => return Ok(file),
            Err(e) if e.raw_os_error() == Some(SHARING) => {
                opts.share_mode(7);
            }
            Err(e) => return Err(e),
        }
    }
    opts.open(path)
}

impl Steady {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self { file: open(path)? })
    }

    pub(crate) fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.file.metadata()
    }

    /// Does the file still hold exactly the bytes with this size and SHA-256?
    pub(crate) fn unchanged(&mut self, size: u64, sha256: &str) -> io::Result<bool> {
        self.file.rewind()?;
        let mut sha = Sha256::new();
        // One byte more than expected already shows growth.
        let n = io::copy(&mut (&mut self.file).take(size.saturating_add(1)), &mut sha)?;
        Ok(n == size && format!("{:x}", sha.finalize()) == sha256)
    }

    /// Refuses a result made from bytes that were changing.
    pub(crate) fn confirm(&mut self, label: &str, size: u64, sha256: &str) -> Result<()> {
        if self.unchanged(size, sha256)? {
            Ok(())
        } else {
            Err(changed(label))
        }
    }
}

impl Read for Steady {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

fn changed(label: &str) -> Error {
    Error::Invalid(format!(
        "{label} [source_changed]: file content changed during the read, the result was rejected"
    ))
}

/// At most `limit` + 1 bytes, so the caller can refuse a longer file.
pub(crate) fn read(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>> {
    let mut file = Steady::open(path)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 <= limit {
        file.confirm(label, bytes.len() as u64, &crate::hash(&bytes))?;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn trial(name: &str, test: impl FnOnce(&Path)) {
        let dir = std::env::temp_dir().join(format!(
            "difiro-steady-{name}-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("źródło.bin");
        std::fs::write(&path, vec![1u8; 200_000]).unwrap();
        test(&path);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn whole(file: &mut Steady) -> (u64, String) {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        (bytes.len() as u64, crate::hash(&bytes))
    }

    /// A writer that was there first, as a browser or a service would be.
    fn writer(path: &Path) -> File {
        OpenOptions::new().write(true).open(path).unwrap()
    }

    #[test]
    fn quiet_file_is_confirmed() {
        trial("quiet", |path| {
            let mut file = Steady::open(path).unwrap();
            let (size, sha) = whole(&mut file);
            assert!(file.unchanged(size, &sha).unwrap());
            drop(file);
            assert_eq!(read(path, 200_000, "T").unwrap().len(), 200_000);
            assert_eq!(read(path, 100, "T").unwrap().len(), 101);
        });
    }

    #[test]
    fn change_of_the_same_size_under_an_open_writer_is_refused() {
        trial("same-size", |path| {
            let mut other = writer(path);
            let mut file = Steady::open(path).unwrap();
            let (size, sha) = whole(&mut file);
            assert!(file.unchanged(size, &sha).unwrap());
            other.write_all(&[2]).unwrap();
            assert!(!file.unchanged(size, &sha).unwrap());
            let e = file.confirm("LNK", size, &sha).unwrap_err().to_string();
            assert!(e.contains("LNK [source_changed]"), "{e}");
        });
    }

    #[test]
    fn growth_and_truncation_under_an_open_writer_are_refused() {
        for len in [200_001, 199_999] {
            trial("length", |path| {
                let other = writer(path);
                let mut file = Steady::open(path).unwrap();
                let (size, sha) = whole(&mut file);
                other.set_len(len).unwrap();
                assert!(!file.unchanged(size, &sha).unwrap());
            });
        }
    }

    #[cfg(windows)]
    #[test]
    fn open_file_cannot_be_written_renamed_or_deleted() {
        trial("held", |path| {
            let file = Steady::open(path).unwrap();
            let sharing = |e: io::Error| assert_eq!(e.raw_os_error(), Some(SHARING));
            sharing(OpenOptions::new().write(true).open(path).unwrap_err());
            sharing(std::fs::rename(path, path.with_extension("x")).unwrap_err());
            sharing(std::fs::remove_file(path).unwrap_err());
            drop(file);
            writer(path);
        });
    }
}
