//! Conservative DOS paths. Inspect the raw input before Path normalizes it.
//! Static checks only. The caller must control directory and drive mappings.
use crate::{Error, Result, ensure};
use std::io;

const REPARSE: u32 = 0x400;
const DIRECTORY: u32 = 0x10;
const MAX_UNITS: usize = 259;

use super::windows_component as component;

// Convert only separators and a single explicit current-directory prefix.
// Do not ask the OS to resolve an unclassified path.
fn parse(raw: &str) -> Result<(Option<u8>, String)> {
    ensure(
        !raw.is_empty() && raw.encode_utf16().count() <= MAX_UNITS,
        "Windows path is empty or too long",
    )?;
    let path = raw.replace('/', "\\");
    ensure(
        ![r"\\?\", r"\\.\", r"\??\"]
            .iter()
            .any(|s| path.starts_with(s)),
        "Windows device namespace not allowed",
    )?;
    ensure(!path.starts_with(r"\\"), "UNC network path not allowed")?;
    ensure(!path.starts_with('\\'), "No Windows drive letter")?;
    let (drive, tail) = if let [d, b':', ..] = path.as_bytes() {
        ensure(
            d.is_ascii_alphabetic() && path.as_bytes().get(2) == Some(&b'\\'),
            "Full Windows drive path required",
        )?;
        (Some(d.to_ascii_uppercase()), &path[3..])
    } else {
        (
            None,
            if path == "." {
                ""
            } else {
                path.strip_prefix(".\\").unwrap_or(&path)
            },
        )
    };
    if !tail.is_empty() {
        for name in tail.split('\\') {
            component(name)?;
        }
    }
    Ok((drive, tail.into()))
}

fn absolute(raw: &str, cwd: impl FnOnce() -> Result<String>) -> Result<(u8, String)> {
    let (drive, tail) = parse(raw)?;
    if let Some(d) = drive {
        return Ok((d, tail));
    }
    let (root, mut base) = parse(&cwd()?)?;
    let d = root.ok_or_else(|| Error::Invalid("No local working folder".into()))?;
    if !base.is_empty() && !tail.is_empty() {
        base.push('\\');
    }
    base.push_str(&tail);
    ensure(
        base.encode_utf16().count() <= MAX_UNITS - 3,
        "Windows path too long",
    )?;
    Ok((d, base))
}

fn local_volume(target: &str, kind: impl FnOnce() -> io::Result<u32>) -> Result<bool> {
    let numeric = |prefix| {
        target
            .strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let disk = numeric(r"\Device\HarddiskVolume");
    let cd = numeric(r"\Device\CdRom");
    ensure(
        disk || cd,
        "Refused network drive, alias or unknown Windows mapping",
    )?;
    let t = kind()?;
    ensure(
        (disk && matches!(t, 2 | 3)) || (cd && t == 5),
        "Local Windows drive type unconfirmed",
    )?;
    Ok(cd)
}

#[cfg(windows)]
pub(super) fn optical(drive: u8) -> Result<bool> {
    let target = difiro_disk_space::drive_target(drive)?;
    local_volume(&target, || difiro_disk_space::drive_type(drive))
}

fn inspect(
    drive: u8,
    tail: &str,
    mut attributes: impl FnMut(&str) -> io::Result<u32>,
) -> Result<String> {
    let mut current = format!("{}:\\", char::from(drive));
    let mut names = tail.split('\\').filter(|n| !n.is_empty()).peekable();
    loop {
        let last = names.peek().is_none();
        let flags = match attributes(&current) {
            Ok(flags) => flags,
            Err(e) if last && !tail.is_empty() && e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        };
        ensure(flags & REPARSE == 0, "Refused Windows reparse point")?;
        let Some(name) = names.next() else {
            break;
        };
        ensure(
            flags & DIRECTORY != 0,
            "Intermediate path element is not a folder",
        )?;
        if !current.ends_with('\\') {
            current.push('\\');
        }
        current.push_str(name);
    }
    Ok(current)
}

#[cfg(windows)]
pub(super) fn resolve(path: &std::path::Path) -> Result<(u8, String)> {
    let invalid = || Error::Invalid("Path is not valid UTF-8".into());
    absolute(path.to_str().ok_or_else(invalid)?, || {
        std::env::current_dir()?
            .into_os_string()
            .into_string()
            .map_err(|_| invalid())
    })
}

#[cfg(windows)]
pub(super) fn local(path: &std::path::Path) -> Result<std::path::PathBuf> {
    let (drive, tail) = resolve(path)?;
    optical(drive)?;
    let resolved = inspect(drive, &tail, |s| {
        // Win32 reports the link itself. In Wine, handle metadata alone
        // can instead describe the target of a host directory symlink.
        let flags = match difiro_disk_space::attributes(s) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match std::fs::symlink_metadata(s) {
                Err(other) if other.kind() == io::ErrorKind::NotFound => return Err(e),
                _ => return Err(io::Error::other("Ambiguous Windows file presence")),
            },
            result => result?,
        };
        if flags & REPARSE != 0 {
            return Ok(flags);
        }
        use std::os::windows::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(s)
            .map_err(|e| io::Error::other(format!("Windows attributes unconfirmed. {e}")))?;
        if (flags ^ meta.file_attributes()) & DIRECTORY != 0 {
            return Err(io::Error::other("Windows folder attributes do not match"));
        }
        Ok(flags | (meta.file_attributes() & REPARSE))
    })?;
    Ok(resolved.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_namespaces_and_ambiguous_drives_before_cwd() {
        for p in [
            r"\\example.invalid\test\a",
            "//example.invalid/test",
            r"\/host\a",
            r"\\?\C:\a",
            r"\\.\pipe\lab",
            r"\\?\UNC\host\dir",
            r"\??\C:\test",
            r"\dir",
            r"C:rel",
            "C:",
            "9:/dir",
            r"./D:\item",
        ] {
            assert!(
                absolute(p, || panic!("unexpected cwd query")).is_err(),
                "{p}"
            );
        }
    }

    #[test]
    fn rejects_streams_and_lossy_normalization() {
        for p in [
            "",
            "a:stream",
            "x.bin::$DATA",
            r"C:\a:b\x",
            r"C:\dir.\x",
            r"C:\a \x",
            "a/../b",
            "../a",
            r"a\.\b",
            "b//a",
            "a/",
            "a\0b",
            "a\nb",
            "bad?",
            "a*",
            "a|b",
            "a<b",
            "a>b",
            "a\"b",
        ] {
            assert!(parse(p).is_err(), "{p:?}");
        }
        assert!(parse(&"🗃".repeat(128)).is_err());
        assert!(parse(&"x".repeat(255)).is_ok());
        assert!(parse(&"a/".repeat(17000)).is_err());
    }

    #[test]
    fn reserved_stems_include_extensions_and_superscripts() {
        for stem in [
            "CoN", "prn", "aux", "NUL", "lpt0", "COM0", "com9", "LpT1", "COM¹", "LPT²", "com³",
            "CONIN$", "conout$", "CLOCK$",
        ] {
            for suffix in ["", ".txt", " .bin.bin"] {
                assert!(
                    parse(&format!(r"c:\a\{stem}{suffix}\b")).is_err(),
                    "{stem}{suffix}"
                );
            }
        }
        for p in [
            "com10",
            "auxiliary",
            "null.bin",
            "lpt",
            "COM1a",
            ".temp",
            "Źródło pliku.txt",
        ] {
            assert!(parse(p).is_ok(), "{p}");
        }
    }

    #[test]
    fn absolute_and_relative_preserve_name_and_check_cwd() {
        assert_eq!(
            absolute("c:/Badanie 1/ź.bin", || panic!()).unwrap(),
            (b'C', r"Badanie 1\ź.bin".into())
        );
        assert_eq!(
            absolute("./a/b", || Ok("d:/lab".into())).unwrap(),
            (b'D', r"lab\a\b".into())
        );
        assert_eq!(
            absolute(".", || Ok("E:/".into())).unwrap(),
            (b'E', String::new())
        );
        for cwd in [
            r"\\server\share",
            r"\\?\C:\dir",
            "C:folder",
            "C:/NUL",
            "relative",
        ] {
            assert!(absolute("a", || Ok(cwd.into())).is_err());
        }
    }

    #[test]
    fn unknown_and_remote_mappings_never_trigger_drive_probe() {
        for mapping in [
            r"\Device\Mup\host",
            r"\Device\LanmanRedirector\test",
            r"\??\C:\lab",
            r"\Device\HarddiskVolume",
            r"\Device\HarddiskVolume1\other",
            r"\Device\HarddiskVolumeShadowCopy2",
            "",
        ] {
            assert!(local_volume(mapping, || panic!("unexpected drive query")).is_err());
        }
    }

    #[test]
    fn local_volume_requires_matching_type() {
        let disk = r"\Device\HarddiskVolume23";
        let cd = r"\Device\CdRom0";
        assert!(!local_volume(disk, || Ok(3)).unwrap());
        assert!(local_volume(cd, || Ok(5)).unwrap());
        for code in 0..=7 {
            assert_eq!(
                local_volume(disk, || Ok(code)).is_ok(),
                matches!(code, 2 | 3)
            );
            assert_eq!(local_volume(cd, || Ok(code)).is_ok(), code == 5);
        }
        assert!(local_volume(disk, || Err(io::ErrorKind::PermissionDenied.into())).is_err());
    }

    #[test]
    fn stops_at_first_reparse_point_including_root_and_leaf() {
        let paths = [r"C:\", r"C:\lab", r"C:\lab\a.bin"];
        for i in 0..paths.len() {
            let mut observed = Vec::new();
            let check = inspect(b'C', r"lab\a.bin", |p| {
                observed.push(p.to_owned());
                Ok(if p == paths[i] {
                    DIRECTORY | REPARSE
                } else {
                    DIRECTORY
                })
            });
            assert!(matches!(check, Err(Error::Invalid(_))));
            assert_eq!(observed, &paths[..=i]);
        }
    }

    #[test]
    fn limit_includes_the_drive_cwd_and_utf16_surrogate_pairs() {
        let name = "🗃".repeat(126);
        assert!(absolute(&name, || Ok(r"C:\lab".into())).is_ok());
        assert!(absolute(&name, || Ok(r"C:\labs".into())).is_err());
        assert!(absolute(&format!(r"D:\lab\{name}"), || panic!()).is_ok());
        assert!(absolute(&format!(r"D:\labs\{name}"), || panic!()).is_err());
    }

    #[test]
    fn only_a_missing_leaf_can_be_a_new_target() {
        let missing = || io::Error::from(io::ErrorKind::NotFound);
        assert!(inspect(b'D', "", |_| Err(missing())).is_err());
        assert!(inspect(b'D', "dir/out", |_| Err(missing())).is_err());
        assert!(
            inspect(b'D', r"dir\out", |p| if p.ends_with("dir") {
                Err(missing())
            } else {
                Ok(DIRECTORY)
            })
            .is_err()
        );
        assert!(
            inspect(b'D', r"dir\out", |p| Ok(if p.ends_with("dir") {
                0
            } else {
                DIRECTORY
            }))
            .is_err()
        );
        assert!(
            inspect(b'D', "out", |p| if p.ends_with("out") {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(DIRECTORY)
            })
            .is_err()
        );
        let target = inspect(b'D', r"dir\out", |p| {
            if p.ends_with("out") {
                Err(missing())
            } else {
                Ok(DIRECTORY)
            }
        })
        .unwrap();
        assert_eq!(target, r"D:\dir\out");
    }
}
