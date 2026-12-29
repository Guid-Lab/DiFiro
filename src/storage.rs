use crate::{Error, Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
mod identity;
pub(crate) mod retry;
#[cfg(any(windows, test))]
mod windows;

// Pure component checks are also used for offline Windows paths.
pub(crate) fn windows_component(name: &str) -> Result<()> {
    ensure(!name.contains(':'), "Disallowed stream or colon")?;
    ensure(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.ends_with([' ', '.'])
            && name.encode_utf16().count() <= 255
            && !name
                .chars()
                .any(|c| c.is_control() || "<>\"|?*".contains(c)),
        "Ambiguous or disallowed Windows path component",
    )?;
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    ensure(
        !matches!(
            stem.as_str(),
            "CON" | "PRN" | "NUL" | "AUX" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) && !port.is_some_and(|s| {
            matches!(
                s,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        }),
        "Reserved Windows device name",
    )
}
#[cfg(all(windows, test))]
pub(crate) use identity::ALLOW_RENAME;
#[cfg(windows)]
pub(crate) use identity::Tree;
#[cfg(windows)]
use identity::{Binding, OPEN_REPARSE, Parents};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

#[cfg(not(windows))]
struct Binding(Metadata);

#[cfg(not(windows))]
impl Binding {
    fn identity(&self) -> String {
        #[cfg(unix)]
        return format!("unix:{:x}:{:x}", self.0.dev(), self.0.ino());
        #[cfg(not(unix))]
        String::new()
    }

    fn check(&self, file: &File) -> Result<()> {
        let current = file.metadata()?;
        #[cfg(unix)]
        ensure(
            (self.0.dev(), self.0.ino(), current.nlink()) == (current.dev(), current.ino(), 1),
            "Object changed or has multiple links",
        )?;
        ensure(self.0.is_file() && current.is_file(), "A file was expected")
    }
}

// Always use the checked absolute path for Windows I/O. Canonical paths
// returned by the OS are comparison keys only, never new user inputs.
pub(crate) fn local(path: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    {
        windows::local(path)
    }
    #[cfg(not(windows))]
    {
        Ok(path.to_owned())
    }
}

/// Keep every ancestor pinned while querying the leaf. Never request FILE_READ_DATA.
#[cfg(windows)]
pub(crate) fn attribute_ids(path: &Path) -> Result<(String, String)> {
    let (drive, tail) = windows::resolve(path)?;
    ensure(!windows::optical(drive)?, "A local drive is required")?;
    let absolute = PathBuf::from(format!("{}:\\{tail}", char::from(drive)));
    Parents::pin(&absolute)?.bind(&absolute)?.attribute_ids()
}

pub(crate) fn canonical(path: &Path) -> Result<PathBuf> {
    Ok(fs::canonicalize(local(path)?)?)
}

pub(crate) fn metadata(path: &Path) -> Result<Metadata> {
    Ok(fs::symlink_metadata(local(path)?)?)
}

pub(crate) fn entries(dir: &Path) -> Result<fs::ReadDir> {
    let dir = local(dir)?;
    directory(&dir)?;
    Ok(fs::read_dir(dir)?)
}

pub fn directory(path: &Path) -> Result<()> {
    let m = metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure(m.file_attributes() & 0x400 == 0, "Reparse point refused")?;
    }
    ensure(m.is_dir(), "A folder that is not a link was expected")
}
// Fail before the first write if hashing the executable is already impossible.
// Keep the later measurements for the actual manifests and session index.
#[cfg(windows)]
pub(crate) fn output_tree(dir: &Path, longest: &str) -> Result<()> {
    windows::resolve(&dir.join(longest))?;
    program_hash()?;
    Ok(())
}

pub fn new_dir(dir: &Path) -> Result<()> {
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    let dir = local(dir)?;
    #[cfg(windows)]
    let parents = Parents::pin(&dir)?;
    #[cfg(windows)]
    parents.check(&dir)?;
    builder.create(&dir)?;
    #[cfg(windows)]
    parents.check(&dir)?;
    Ok(())
}
pub fn sync_dir(_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(_dir)?.sync_all()?;
    Ok(())
}

fn create(path: &Path) -> Result<(File, Binding)> {
    let path = local(path)?;
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(windows)]
    let parents = Parents::pin(&path)?;
    #[cfg(windows)]
    {
        parents.check(&path)?;
        opts.share_mode(1).custom_flags(OPEN_REPARSE);
    }
    let file = opts.write(true).create_new(true).open(&path)?;
    #[cfg(windows)]
    let binding = parents.bind(&path)?;
    #[cfg(not(windows))]
    let binding = Binding(file.metadata()?);
    binding.check(&file)?;
    Ok((file, binding))
}
pub fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let (mut f, binding) = create(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    binding.check(&f)?;
    drop(f);
    let reopened = Input::open(path, data.len(), Some(&binding))?;
    ensure(reopened.read()? == data, "File changed after writing")
}

/// Writes a new file of any size in parts and returns its length and SHA-256.
/// A part that fails leaves no file.
pub(crate) fn write_parts(
    path: &Path,
    fill: &mut dyn FnMut(&mut dyn Write) -> Result<()>,
) -> Result<(u64, String)> {
    struct Sum(File, Sha256, u64);
    impl Write for Sum {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let n = self.0.write(data)?;
            self.1.update(&data[..n]);
            self.2 += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }
    let (file, binding) = create(path)?;
    let mut out = Sum(file, Sha256::new(), 0);
    let done = fill(&mut out)
        .and_then(|()| Ok(out.0.sync_all()?))
        .and_then(|()| binding.check(&out.0));
    let Sum(file, hash, bytes) = out;
    drop((file, binding));
    if let Err(e) = done {
        fs::remove_file(local(path)?)?;
        return Err(e);
    }
    Ok((bytes, format!("{:x}", hash.finalize())))
}

fn same(a: &Metadata, b: &Metadata) -> Result<()> {
    #[cfg(unix)]
    ensure(
        (a.dev(), a.ino(), a.ctime(), a.ctime_nsec())
            == (b.dev(), b.ino(), b.ctime(), b.ctime_nsec())
            && b.nlink() == 1,
        "Object changed or has multiple links",
    )?;
    ensure(a.is_file() && b.is_file(), "Wrong file type")?;
    ensure(
        a.len() == b.len() && a.modified()? == b.modified()?,
        CHANGED,
    )
}
// Windows Search adds a stream to .eml copies and changes their time shortly after the write.
const CHANGED: &str = "The file changed during the read. Another program, such as Windows indexing, keeps changing it. Put the copy in a folder that is not indexed and try again";
#[cfg(windows)]
const READ_SOURCE: u32 = 0x0010_0081;

pub(crate) struct Input {
    path: PathBuf,
    file: File,
    before: Metadata,
    binding: Binding,
}

impl Input {
    fn open(path: &Path, limit: usize, previous: Option<&Binding>) -> Result<Self> {
        let path = local(path)?;
        #[cfg(windows)]
        let binding = Parents::pin(&path)?.bind(&path)?;
        let before = fs::symlink_metadata(&path)?;
        ensure(
            before.is_file() && before.len() <= limit as u64,
            "Expected a regular file within the size limit",
        )?;
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        // RC-09: only FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE.
        // GENERIC_READ would also ask for READ_CONTROL and FILE_READ_EA, so
        // a DACL without the right to read itself would stop the copy.
        #[cfg(windows)]
        opts.custom_flags(OPEN_REPARSE)
            .share_mode(1)
            .access_mode(READ_SOURCE);
        let file = opts.read(true).open(&path)?;
        #[cfg(not(windows))]
        let binding = Binding(before.clone());
        binding.check(&file)?;
        if let Some(expected) = previous {
            expected.check(&file)?;
        }
        same(&before, &file.metadata()?)?;
        Ok(Self {
            path,
            file,
            before,
            binding,
        })
    }

    /// Times and attributes of the open file, before its content is read.
    pub(crate) fn times(&self) -> Result<crate::original::Times> {
        crate::original::read(&self.file)
    }

    pub(crate) fn bound_path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn canonical_path(&self) -> Result<PathBuf> {
        let path = canonical(&self.path)?;
        self.binding.check(&self.file)?;
        Ok(path)
    }

    /// RC-11: identifier of the bound object, checked against the open handle.
    pub(crate) fn identity(&self) -> Result<String> {
        self.binding.check(&self.file)?;
        Ok(self.binding.identity())
    }

    /// RC-11: SHA-256 of the first `n` bytes. The rest is not read. The
    /// object, its size and its write time must be unchanged afterwards.
    /// The size is returned first. A size other than `expected` stops before
    /// any content is read.
    pub(crate) fn prefix_sha256(mut self, n: usize, expected: usize) -> Result<(usize, String)> {
        let len = self.before.len();
        if len != expected as u64 || n as u64 > len {
            return Ok((usize::try_from(len).unwrap_or(usize::MAX), String::new()));
        }
        let digest = stream((&mut self.file).take(n as u64), std::io::sink(), n)?;
        self.binding.check(&self.file)?;
        same(&self.before, &self.file.metadata()?)?;
        same(&self.before, &metadata(&self.path)?)?;
        Ok((expected, digest))
    }

    fn check_end(&self, n: usize) -> Result<()> {
        self.binding.check(&self.file)?;
        same(&self.before, &self.file.metadata()?)?;
        same(&self.before, &metadata(&self.path)?)?;
        ensure(
            self.before.len() == n as u64,
            "Incomplete read or length change",
        )
    }

    pub(crate) fn read(mut self) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        (&mut self.file)
            .take(self.before.len().saturating_add(1))
            .read_to_end(&mut data)?;
        self.check_end(data.len())?;
        Ok(data)
    }

    /// Retain the whole copy if small enough, otherwise only its prefix.
    /// Both cases hash the entire bound stream in one pass.
    pub(crate) fn fingerprint_with_prefix(
        mut self,
        prefix_bytes: usize,
        whole_limit: usize,
    ) -> Result<(usize, String, Vec<u8>)> {
        let len = self.before.len() as usize;
        let mut prefix = vec![
            0;
            if len <= whole_limit {
                len
            } else {
                prefix_bytes.min(len)
            }
        ];
        self.file.read_exact(&mut prefix)?;
        let digest = stream(
            prefix.as_slice().chain(&mut self.file),
            std::io::sink(),
            len,
        )?;
        self.check_end(len)?;
        Ok((len, digest, prefix))
    }

    pub(crate) fn input_size(&self) -> usize {
        self.before.len() as usize
    }

    pub(crate) fn fingerprint(self) -> Result<(usize, String)> {
        self.fingerprint_into(std::io::sink())
    }

    /// The observer receives exactly the blocks used for SHA-256. Its state
    /// is provisional until the binding and final metadata checks succeed.
    pub(crate) fn fingerprint_into(mut self, observer: impl Write) -> Result<(usize, String)> {
        let len = self.before.len() as usize;
        let digest = stream(&mut self.file, observer, len)?;
        self.check_end(len)?;
        Ok((len, digest))
    }

    /// RC-10: stream with bounded repeats of transient read errors. Before a
    /// repeat the same object must still be bound, with unchanged metadata.
    fn stream_logged(
        &mut self,
        dst: impl Write,
        expected: usize,
        stop: &mut crate::batch::CheckStop<'_>,
        pass: &str,
        retries: &mut retry::Retries,
    ) -> Result<String> {
        let check = self.file.try_clone()?;
        let Self {
            path,
            file,
            before,
            binding,
        } = self;
        let mut unchanged = || -> Result<()> {
            binding.check(&check)?;
            same(before, &check.metadata()?)?;
            same(before, &metadata(path)?)
        };
        stream_until(file, dst, expected, stop, &mut |e, offset| {
            retries.after(e, offset, pass, &mut unchanged)
        })
    }
}

pub(crate) fn input(path: &Path, limit: usize) -> Result<Input> {
    Input::open(path, limit, None)
}

pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    input(path, limit)?.read()
}
pub(crate) const STREAM_BUFFER: usize = 65536;
fn stream(src: impl Read, dst: impl Write, expected: usize) -> Result<String> {
    stream_until(src, dst, expected, &mut || None, &mut |e, _| Err(e.into()))
}
/// `retry` decides about a failed read at the given offset. Ok means read
/// again from the same position; the file position does not move on error.
fn stream_until(
    mut src: impl Read,
    mut dst: impl Write,
    expected: usize,
    stop: &mut crate::batch::CheckStop<'_>,
    retry: &mut dyn FnMut(std::io::Error, usize) -> Result<()>,
) -> Result<String> {
    let mut hash = Sha256::new();
    let mut buf = [0; STREAM_BUFFER];
    let mut total = 0;
    loop {
        if total < expected
            && let Some(reason) = stop()
        {
            return Err(Error::Stopped(
                reason,
                crate::batch::Prefix {
                    expected_bytes: expected,
                    bytes: total,
                    stream_sha256: format!("{:x}", hash.finalize()),
                    source_identity: None,
                },
            ));
        }
        let n = match src.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                retry(e, total)?;
                continue;
            }
            Ok(n) => n,
        };
        if n == 0 {
            break;
        }
        total += n;
        ensure(total <= expected, "Source grew")?;
        hash.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    ensure(total == expected, "Source truncated")?;
    Ok(format!("{:x}", hash.finalize()))
}
// Count and hash bytes without allocating a file-sized buffer for raw copies.
pub fn fingerprint(path: &Path, limit: usize) -> Result<(usize, String)> {
    input(path, limit)?.fingerprint()
}
// Keep exactly the bytes acknowledged by successful write calls. write_all
// alone cannot tell us how far it got when a later call fails.
fn write_reading(mut dst: impl Write, mut bytes: &[u8], accepted: &mut Vec<u8>) -> Result<()> {
    while !bytes.is_empty() {
        let n = match dst.write(bytes) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
            other => other?,
        };
        accepted.extend_from_slice(&bytes[..n]);
        bytes = &bytes[n..];
    }
    Ok(())
}

/// Save each reading before requesting the next one. Never synthesize a
/// missing reading, even when the first one was successful.
pub(crate) fn observe<const N: usize>(
    dst: &Path,
    sample: &mut dyn FnMut() -> Result<[u8; N]>,
    count: usize,
    stop: &mut crate::batch::CheckStop<'_>,
) -> Result<(String, Input)> {
    let (mut out, binding) = create(dst)?;
    let mut raw = Vec::with_capacity(count * N);
    let mut hash = Sha256::new();
    let status: Result<()> = (|| {
        for _ in 0..count {
            if let Some(reason) = stop() {
                return Err(Error::Stopped(
                    reason,
                    crate::batch::Prefix {
                        expected_bytes: count * N,
                        bytes: raw.len(),
                        stream_sha256: crate::hash(&raw),
                        source_identity: None,
                    },
                ));
            }
            let bytes = sample()?;
            hash.update(bytes);
            write_reading(&mut out, &bytes, &mut raw)?;
        }
        Ok(())
    })();
    out.sync_all()?;
    binding.check(&out)?;
    drop(out);
    if let Err(error) = status {
        let readback = Input::open(dst, count * N, Some(&binding)).and_then(Input::read);
        let retained =
            readback.map_err(|e| Error::Invalid(format!("{error}. Fragment read failed: {e}")))?;
        return Err(retained_error(error, &raw, &retained));
    }
    Ok((
        format!("{:x}", hash.finalize()),
        Input::open(dst, raw.len(), Some(&binding))?,
    ))
}

fn retained_error(error: Error, accepted: &[u8], retained: &[u8]) -> Error {
    if accepted == retained {
        error
    } else {
        Error::Invalid(format!("{error}. Observation fragment does not match"))
    }
}

pub fn copy(
    mut source: Input,
    dst: &Path,
    expected: usize,
    stop: &mut crate::batch::CheckStop<'_>,
) -> Result<(
    String,
    u128,
    crate::original::Pair,
    crate::original::Security,
    Input,
    Vec<retry::ReadRetry>,
)> {
    let mut retries = retry::Retries::default();
    let src = &source.path.clone();
    let meta = &source.before.clone();
    ensure(
        meta.len() == expected as u64,
        "Source size does not match the plan",
    )?;
    let modified = meta
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Invalid("Source time out of range".into()))?
        .as_nanos();
    // RC-08: metadata of the original from the same handle, before any byte.
    let before = crate::original::read(&source.file)?;
    // RC-09: the descriptor of the same object, once, before the copy.
    let security = crate::original::security(&source.file)?;
    let (mut out, written) = create(dst)?;
    let mut copied = source.stream_logged(&mut out, expected, stop, "copy", &mut retries);
    out.sync_all()?;
    written.check(&out)?;
    drop(out);
    if let Err(Error::Stopped(_, prefix)) = &mut copied {
        // RC-11: a later resume must find the same object again.
        prefix.source_identity = Some(source.identity()?);
        let (len, hash) = Input::open(dst, prefix.bytes, Some(&written))?.fingerprint()?;
        ensure(
            len == prefix.bytes && hash == prefix.stream_sha256,
            "Fragment of the interrupted copy does not match",
        )?;
    }
    let first = copied?;
    source.check_end(expected)?;
    let mut second = Input::open(src, expected, Some(&source.binding))?;
    let again = second.stream_logged(
        std::io::sink(),
        expected,
        &mut || None,
        "verify",
        &mut retries,
    )?;
    second.check_end(expected)?;
    source.check_end(expected)?;
    ensure(again == first, "Source SHA-256 changed during copying")?;
    let pair = crate::original::Pair::compare(before, crate::original::read(&source.file)?)?;
    Ok((
        first,
        modified,
        pair,
        security,
        Input::open(dst, expected, Some(&written))?,
        retries.log,
    ))
}
#[cfg(windows)]
pub fn program_hash() -> Result<String> {
    program_hash_raw().map_err(|e| match e {
        Error::Io(err) => Error::Io(std::io::Error::new(
            err.kind(),
            format!("EXE SHA-256: {err}"),
        )),
        Error::Invalid(reason) => Error::Invalid(format!("EXE SHA-256: {reason}")),
        other => other,
    })
}

// VIRT needs the native error number before adding its own safe context.
#[cfg(windows)]
pub(crate) fn program_hash_raw() -> Result<String> {
    let (len, hash) = fingerprint(&std::env::current_exe()?, 128 * 1024 * 1024)?;
    ensure(len > 0, "Empty application file")?;
    Ok(hash)
}
// Cargo may hard-link its own binary on Linux. No exception for evidence.
#[cfg(not(windows))]
pub fn program_hash() -> Result<String> {
    #[cfg(target_os = "linux")]
    let exe = File::open("/proc/self/exe")?;
    #[cfg(not(target_os = "linux"))]
    let exe = File::open(local(&std::env::current_exe()?)?)?;
    let len = exe.metadata()?.len();
    ensure(
        len > 0 && len <= 128 * 1024 * 1024,
        "Application size exceeds the limit",
    )?;
    stream(exe, std::io::sink(), len as usize)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_vector() {
        assert_eq!(
            stream(&b"abc"[..], std::io::sink(), 3).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn truncated() {
        assert!(stream(&b"x"[..], std::io::sink(), 2).is_err())
    }
    #[test]
    fn grew() {
        assert!(stream(&b"xx"[..], std::io::sink(), 1).is_err())
    }
    #[test]
    fn a_new_date_with_the_same_content_is_named_as_a_change() {
        let path = std::env::temp_dir().join(format!("difiro-same-{}.eml", std::process::id()));
        write_new(&path, b"abc").unwrap();
        let before = std::fs::metadata(&path).unwrap();
        let ok = same(&before, &std::fs::metadata(&path).unwrap());
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(before.modified().unwrap() + std::time::Duration::from_secs(2))
            .unwrap();
        drop(file);
        let after = std::fs::metadata(&path).unwrap();
        let folder = std::fs::metadata(std::env::temp_dir()).unwrap();
        let changed = same(&before, &after);
        let kind = same(&folder, &folder);
        std::fs::remove_file(&path).unwrap();
        ok.unwrap();
        // On Unix ctime reports the changed time first, with a message of its own.
        #[cfg(windows)]
        assert!(changed.unwrap_err().to_string().contains(CHANGED));
        #[cfg(not(windows))]
        changed.unwrap_err();
        kind.unwrap_err();
    }
    #[test]
    fn short_write() {
        let mut buf = [0; 1];
        assert!(stream(&b"ab"[..], &mut buf[..], 2).is_err());
        assert_eq!(buf, [b'a']);
    }
    #[test]
    fn retained_response_must_match_even_after_io_error() {
        let raw: Vec<u8> = (0..464).map(|i| i as u8).collect();
        for len in 0..raw.len() {
            let mut prefix = vec![0; len];
            let mut accepted = Vec::new();
            let err = write_reading(&mut prefix[..], &raw, &mut accepted).unwrap_err();
            assert_eq!(accepted, raw[..len]);
            assert_eq!(prefix, accepted);
            let error = || Error::Io(std::io::Error::other("write failed"));
            assert!(
                matches!(retained_error(err, &accepted, &prefix), Error::Io(e) if e.kind() == std::io::ErrorKind::WriteZero)
            );
            assert!(matches!(
                retained_error(error(), &accepted, &raw[..len + 1]),
                Error::Invalid(_)
            ));
            if len > 0 {
                assert!(matches!(
                    retained_error(error(), &accepted, &prefix[..len - 1]),
                    Error::Invalid(_)
                ));
                prefix[len - 1] ^= 1;
                let message = retained_error(error(), &accepted, &prefix).to_string();
                assert!(
                    message.contains("write failed")
                        && message.contains("Observation fragment does not match")
                );
            }
        }
    }

    #[test]
    fn short_writes_resume_without_losing_previous_readings() {
        struct Short(Vec<u8>, bool);
        impl Write for Short {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let n = data.len().min(3);
                self.0.extend_from_slice(&data[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut writer = Short(Vec::new(), false);
        let mut accepted = Vec::new();
        for data in [b"12345678", b"abcdefgh"] {
            write_reading(&mut writer, data, &mut accepted).unwrap();
        }
        assert_eq!(accepted, b"12345678abcdefgh");
        assert_eq!(writer.0, accepted);
    }

    #[test]
    fn failed_read() {
        let mut buf = Vec::new();
        let err = std::io::repeat(0).take(2).chain(Broken);
        assert!(stream(err, &mut buf, 3).is_err());
        assert_eq!(buf, [0, 0]);
    }
    #[test]
    fn short_reads_and_interruption() {
        struct Short(&'static [u8], bool);
        impl Read for Short {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.1) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.0.read(&mut buf[..1])
            }
        }
        let mut out = vec![];
        let h = stream(Short(b"abc", true), &mut out, 3).unwrap();
        assert_eq!(h, crate::hash(b"abc"));
        assert_eq!(out, b"abc");
    }
    #[test]
    fn transient_read_error_is_repeated_from_the_same_offset() {
        struct Busy<'a>(&'a [u8], usize);
        impl Read for Busy<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.len() == 2 && self.1 < 2 {
                    self.1 += 1;
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                let n = 3.min(buf.len());
                self.0.read(&mut buf[..n])
            }
        }
        let mut retries = retry::Retries::without_pause();
        let mut out = vec![];
        let h = stream_until(
            Busy(b"abcde", 0),
            &mut out,
            5,
            &mut || None,
            &mut |e, at| retries.after(e, at, "copy", &mut || Ok(())),
        )
        .unwrap();
        assert_eq!((h, out.as_slice()), (crate::hash(b"abcde"), &b"abcde"[..]));
        assert_eq!(
            retries
                .log
                .iter()
                .map(|r| (r.attempt, r.offset))
                .collect::<Vec<_>>(),
            [(1, 3), (2, 3)]
        );
    }
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("test"))
        }
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    fn trial(test: impl FnOnce(&Path)) {
        let base = if cfg!(windows) && std::env::var_os("DIFIRO_WINE_SWAP").is_some() {
            std::env::current_dir().unwrap()
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!(
            "difiro-identity-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        test(&dir);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn equal_bytes_and_mtime_are_not_the_same_file() {
        trial(|dir| {
            let first = dir.join("first");
            let second = dir.join("second");
            write_new(&first, b"lab").unwrap();
            write_new(&second, b"lab").unwrap();
            let stamp = fs::metadata(&first).unwrap().modified().unwrap();
            File::options()
                .write(true)
                .open(&second)
                .unwrap()
                .set_modified(stamp)
                .unwrap();
            assert_eq!(fs::metadata(&second).unwrap().modified().unwrap(), stamp);
            let held = input(&first, 3).unwrap();
            assert!(matches!(
                Input::open(&second, 3, Some(&held.binding)),
                Err(Error::Invalid(_))
            ));
            assert_eq!(held.read().unwrap(), b"lab");
        });
    }

    #[test]
    fn readback_requires_the_newly_created_file() {
        trial(|dir| {
            let a = dir.join("a");
            let b = dir.join("b");
            let (mut output, expected) = create(&a).unwrap();
            output.write_all(b"same").unwrap();
            output.sync_all().unwrap();
            drop(output);
            fs::write(&b, b"same").unwrap();
            assert!(matches!(
                Input::open(&b, 4, Some(&expected)),
                Err(Error::Invalid(_))
            ));
            assert_eq!(
                Input::open(&a, 4, Some(&expected)).unwrap().read().unwrap(),
                b"same"
            );
        });
    }

    #[test]
    fn extra_link_before_copy_leaves_no_payload() {
        trial(|dir| {
            let a = dir.join("a");
            let dst = dir.join("copy");
            fs::write(&a, b"lab").unwrap();
            fs::hard_link(&a, dir.join("alias")).unwrap();
            assert!(matches!(
                input(&a, 3).and_then(|src| copy(src, &dst, 3, &mut || None)),
                Err(Error::Invalid(_))
            ));
            assert!(!dst.exists());
        });
    }

    #[test]
    fn handle_check_rejects_an_extra_link_after_open() {
        trial(|dir| {
            let src = dir.join("a");
            fs::write(&src, b"lab").unwrap();
            let held = input(&src, 3).unwrap();
            fs::hard_link(&src, dir.join("alias")).unwrap();
            assert!(matches!(held.read(), Err(Error::Invalid(_))));
        });
    }

    #[cfg(unix)]
    #[test]
    fn source_swap_during_copy_is_detected_before_success() {
        trial(|dir| {
            let path = dir.join("src");
            let dst = dir.join("dst");
            let bytes = vec![42; 65537];
            fs::write(&path, &bytes).unwrap();
            let src = input(&path, bytes.len()).unwrap();
            let mut calls = 0;
            let result = copy(src, &dst, bytes.len(), &mut || {
                calls += 1;
                if calls == 2 {
                    fs::rename(&path, dir.join("old")).unwrap();
                    fs::write(&path, &bytes).unwrap();
                }
                None
            });
            assert_eq!(calls, 2);
            assert!(matches!(result, Err(Error::Invalid(_))));
            assert_eq!(fs::read(dst).unwrap(), bytes);
        });
    }

    #[cfg(unix)]
    #[test]
    fn replacement_between_write_and_reopen() {
        trial(|dir| {
            let target = dir.join("copy");
            let (mut f, binding) = create(&target).unwrap();
            f.write_all(b"lab").unwrap();
            drop(f);
            fs::rename(&target, dir.join("original")).unwrap();
            fs::write(&target, b"lab").unwrap();
            assert!(matches!(
                Input::open(&target, 3, Some(&binding)),
                Err(Error::Invalid(_))
            ));
        });
    }

    #[cfg(windows)]
    #[test]
    fn directory_or_leaf_change_between_pin_and_open() {
        for name in ["file", "parent"] {
            trial(|dir| {
                let parent = dir.join("folder");
                let path = parent.join("data");
                fs::create_dir(&parent).unwrap();
                fs::write(&path, b"lab").unwrap();
                let expected = Parents::pin(&path).unwrap().bind(&path).unwrap();
                if std::env::var_os("DIFIRO_WINE_SWAP").is_some() {
                    // The host can replace a Wine path independently of Windows
                    // sharing flags. The external test driver owns this cwd.
                    fs::write(
                        format!("{name}.tmp"),
                        dir.file_name().unwrap().to_str().unwrap(),
                    )
                    .unwrap();
                    fs::rename(format!("{name}.tmp"), format!("{name}.ready")).unwrap();
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
                    while !Path::new(&format!("{name}.done")).exists() {
                        assert!(std::time::Instant::now() < deadline, "host timeout");
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                } else {
                    let old = dir.join("old");
                    let target = if name == "file" { &path } else { &parent };
                    match fs::rename(target, &old) {
                        Err(e) if matches!(e.raw_os_error(), Some(32 | 5)) => {
                            assert_eq!(fs::read(&path).unwrap(), b"lab");
                            expected.check(&File::open(&path).unwrap()).unwrap();
                            return;
                        }
                        result => result.unwrap(),
                    }
                    if name == "parent" {
                        fs::create_dir(&parent).unwrap();
                        fs::rename(old.join("data"), &path).unwrap();
                    } else {
                        fs::write(&path, b"lab").unwrap();
                    }
                }
                let actual = File::open(&path).unwrap();
                assert!(
                    matches!(expected.check(&actual),Err(Error::Invalid(s)) if s.contains("identity"))
                );
            });
        }
    }
}

/// RC-10 on Windows: a real lock held by another handle (File::lock,
/// LockFileEx over the whole file) makes ReadFile fail with
/// ERROR_LOCK_VIOLATION (33).
#[cfg(all(test, windows))]
mod lock_tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    fn trial(test: impl FnOnce(&Path)) {
        let dir = std::env::temp_dir().join(format!(
            "difiro-rc10-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        test(&dir);
        fs::remove_dir_all(dir).unwrap();
    }

    fn locked(path: &Path) -> File {
        let f = OpenOptions::new()
            .read(true)
            .share_mode(7)
            .open(path)
            .unwrap();
        f.lock().unwrap();
        f
    }

    #[test]
    fn lock_released_during_retries_completes_with_a_record() {
        trial(|dir| {
            let path = dir.join("src");
            let bytes: Vec<u8> = (0..70000u32).map(|i| i as u8).collect();
            fs::write(&path, &bytes).unwrap();
            let lock = locked(&path);
            let src = input(&path, bytes.len()).unwrap();
            let release = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(70));
                lock.unlock().unwrap();
            });
            let (digest, .., log) = copy(src, &dir.join("dst"), bytes.len(), &mut || None).unwrap();
            release.join().unwrap();
            assert_eq!(digest, crate::hash(&bytes));
            assert_eq!(fs::read(dir.join("dst")).unwrap(), bytes);
            assert!((1..=retry::LIMIT).contains(&log.len()), "{log:?}");
            for (i, r) in log.iter().enumerate() {
                assert_eq!((r.attempt, r.pass.as_str(), r.offset), (i + 1, "copy", 0));
                assert_eq!(r.os_code, Some(33), "{r:?}");
            }
        });
    }

    #[test]
    fn lock_held_ends_after_the_limit_with_every_cause() {
        trial(|dir| {
            let path = dir.join("src");
            fs::write(&path, [5u8; 4096]).unwrap();
            let lock = locked(&path);
            let src = input(&path, 4096).unwrap();
            let e = copy(src, &dir.join("dst"), 4096, &mut || None)
                .map(|_| ())
                .unwrap_err()
                .to_string();
            lock.unlock().unwrap();
            assert!(e.contains("after 3 retries"), "{e}");
            assert!(
                e.contains("1. copy byte 0 code 33") && e.contains("4. copy byte 0 code 33"),
                "{e}"
            );
        });
    }

    #[test]
    fn write_time_change_during_lock_stops_without_another_read() {
        trial(|dir| {
            let path = dir.join("src");
            fs::write(&path, [6u8; 512]).unwrap();
            let lock = locked(&path);
            let src = input(&path, 512).unwrap();
            // FILE_WRITE_ATTRIBUTES is not limited by the share mode of the copy.
            let setter = OpenOptions::new()
                .access_mode(0x100)
                .share_mode(7)
                .open(&path)
                .unwrap();
            setter
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
                .unwrap();
            drop(setter);
            let e = copy(src, &dir.join("dst"), 512, &mut || None)
                .map(|_| ())
                .unwrap_err()
                .to_string();
            lock.unlock().unwrap();
            assert!(e.starts_with("Source changed before read retry 1"), "{e}");
            assert!(!e.contains("2. copy"), "{e}");
        });
    }
}
