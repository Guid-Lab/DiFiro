//! UI-46 and UI-47. What the memory of a running program holds, read only
//! when the user asks for it: its command line, and its memory as a file.
//! Neither goes into a report or into saved evidence.
use super::process::{cause, opened, same, target};
use super::reading::io;
use super::refuse;
use super::win::details::Read;
use super::win::{command_line, dump, image};
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read as _, Seek};
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct CommandLine {
    pub pid: u32,
    pub started: u64,
    pub path: Option<String>,
    pub text: String,
}

/// The command line of "PID" or "PID:START".
pub fn command(scope: &str) -> Result<CommandLine> {
    let (pid, start) = target(scope)?;
    let (started, text) = opened(pid, command_line(pid))?;
    same(pid, start, started)?;
    let path = image(pid).ok().filter(|(created, _)| *created == started);
    Ok(CommandLine {
        pid,
        started,
        path: path.and_then(|(_, path)| path.ok()),
        text,
    })
}

/// The parts of Windows that keep the credentials of signed-in users.
pub(super) fn keeps_credentials(path: &str) -> bool {
    let path = path.to_lowercase();
    [r"\system32\lsass.exe", r"\system32\lsaiso.exe"]
        .iter()
        .any(|end| path.ends_with(end))
}

/// The path of a program whose memory may be shown or saved.
pub(super) fn allowed(
    pid: u32,
    start: Option<u64>,
    got: Read<(u64, Read<String>)>,
) -> Result<(u64, String)> {
    if pid == std::process::id() {
        return Err(refuse("this is the memory of this program itself"));
    }
    let (created, path) = opened(pid, got)?;
    same(pid, start, created)?;
    let path = path.map_err(|e| {
        refuse(&format!(
            "the program of process {pid} is not known, so its memory is left alone: {}",
            cause(e)
        ))
    })?;
    if keeps_credentials(&path) {
        return Err(refuse(
            "the memory of this process keeps the credentials of signed-in users and is not read",
        ));
    }
    Ok((created, path))
}

#[derive(Debug, Serialize)]
pub struct Dumped {
    pub pid: u32,
    pub started: u64,
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    /// "full", or "basic" without the map of the memory and the thread times.
    pub extent: &'static str,
    pub saved: String,
}

/// The memory of "PID" or "PID:START" as a new minidump file.
pub fn save(scope: &str, to: &Path) -> Result<Dumped> {
    let (pid, start) = target(scope)?;
    let (started, path) = allowed(pid, start, image(pid))?;
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(to)
        .map_err(|e| Error::Invalid(io(&e)))?;
    let mut write = || {
        let (_, extent) = opened(pid, dump::write(pid, Some(started), &mut file))?;
        let (bytes, sha256) = sum(&mut file).map_err(|e| Error::Invalid(io(&e)))?;
        if bytes == 0 {
            return Err(refuse("Windows wrote an empty dump"));
        }
        Ok((extent, bytes, sha256))
    };
    match write() {
        Ok((extent, bytes, sha256)) => Ok(Dumped {
            pid,
            started,
            path,
            bytes,
            sha256,
            extent,
            saved: to.to_string_lossy().into_owned(),
        }),
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(to);
            Err(e)
        }
    }
}

/// Size and SHA-256 of what is in the file now.
fn sum(file: &mut File) -> std::io::Result<(u64, String)> {
    file.sync_all()?;
    file.rewind()?;
    let (mut hash, mut size) = (Sha256::new(), 0u64);
    let mut part = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut part)? {
            0 => return Ok((size, format!("{:x}", hash.finalize()))),
            n => {
                hash.update(&part[..n]);
                size += n as u64;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LSASS: &str = r"C:\Windows\System32\lsass.exe";

    fn asked(pid: u32, path: Read<String>) -> std::result::Result<(u64, String), String> {
        allowed(pid, Some(7), Ok((7, path))).map_err(|e| e.to_string())
    }

    fn place(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("difiro-dump-{name}-{}", std::process::id()))
    }

    #[test]
    fn memory_with_credentials_is_never_read() {
        assert!(asked(4242, Ok(r"C:\Tools\sample.exe".into())).is_ok());
        for path in [
            LSASS,
            &LSASS.to_uppercase(),
            r"\SystemRoot\system32\LsaIso.exe",
        ] {
            let why = asked(4242, Ok(path.into())).unwrap_err();
            assert!(why.contains("credentials"), "{why}");
        }
        // A program of the user can have the name.
        assert!(asked(4242, Ok(r"C:\Tools\lsass.exe".into())).is_ok());
    }

    #[test]
    fn an_unknown_program_or_this_one_is_refused() {
        let why = asked(4242, Err(5)).unwrap_err();
        assert!(why.contains("is not known"), "{why}");
        let why = asked(std::process::id(), Ok(r"C:\Tools\difiro.exe".into())).unwrap_err();
        assert!(why.contains("itself"), "{why}");
        let why = allowed(4242, Some(8), Ok((7, Ok(LSASS.into())))).unwrap_err();
        assert!(why.to_string().contains("another process"), "{why}");
        assert!(allowed(4242, None, Err(87)).is_err());
    }

    #[test]
    fn the_sum_covers_the_whole_file() {
        let path = place("sum");
        std::fs::write(&path, b"abc").unwrap();
        let mut file = File::options().read(true).write(true).open(&path).unwrap();
        file.seek(std::io::SeekFrom::End(0)).unwrap();
        let (size, hash) = sum(&mut file).unwrap();
        drop(file);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_refused_dump_leaves_no_file() {
        let path = place("refused");
        assert!(save(&std::process::id().to_string(), &path).is_err());
        assert!(!path.exists());
        assert!(save("0", &path).is_err());
        assert!(command("0").is_err());
        assert!(command("four").is_err());
    }
}
