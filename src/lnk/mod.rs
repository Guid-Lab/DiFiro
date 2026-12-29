//! Shell links (group LNK). Every reader works on a copy taken earlier,
//! opens it only for reading and treats it as bytes: no target, share or
//! network path is opened and no argument is run.
//!
//! Format source: Microsoft [MS-SHLLINK] Shell Link (.LNK) Binary File
//! Format, sections 2.1 (ShellLinkHeader), 2.1.1 (LinkFlags), 2.1.2
//! (FileAttributesFlags), 2.1.3 (HotKeyFlags), 2.2 (LinkTargetIDList), 2.3
//! (LinkInfo), 2.3.1 (VolumeID), 2.3.2 (CommonNetworkRelativeLink), 2.4
//! (StringData) and 2.5 (ExtraData), read on learn.microsoft.com
//! on 19 December 2026. Comparison: Eric Zimmerman's Lnk library,
//! github.com/EricZimmerman/Lnk, commit
//! 520606b5f61ca44b599c6da320568bb4e40bd62f, LnkFile.cs (MIT), and LECmd,
//! commit 379f3dc2997c47c62e0454987c3d9cb158aa7686 (MIT). The code is
//! written from the specification, no code was copied.
pub mod codepage;
pub mod extradata;
pub mod header;
pub mod idlist;
pub mod linkinfo;
pub mod netlink;
pub mod paths;
pub mod strings;

use crate::{Error, Result, steady::Steady};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

/// Largest file read. [MS-SHLLINK] sets no limit; shortcuts written by
/// Windows are a few kilobytes.
pub const MAX_FILE: u64 = 16 << 20;

pub struct Loaded {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub meta: std::fs::Metadata,
}

/// Reads the whole copy, only for reading. A copy whose size or content
/// changed while being read is refused.
pub fn load(path: &Path) -> Result<Loaded> {
    let not_file = || Error::Invalid("LNK [not_file]: this is not a regular file".into());
    // Windows refuses to open a folder as a file (access denied, found in
    // the LNK batch trial in VM 112), so the kind of path is checked before
    // opening; the check after opening still covers a path swapped in
    // between.
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(not_file());
    }
    let mut f = Steady::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(not_file());
    }
    let size = meta.len();
    if size > MAX_FILE {
        return Err(Error::Invalid(format!(
            "LNK [file_over_limit]: the file is {size} B, more than the supported {MAX_FILE} B"
        )));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    f.by_ref().take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size {
        return Err(Error::Invalid(format!(
            "LNK [size_changed]: size changed during the read ({size} → {} B)",
            bytes.len()
        )));
    }
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    f.confirm("LNK", size, &sha256)?;
    Ok(Loaded {
        bytes,
        sha256,
        meta,
    })
}
