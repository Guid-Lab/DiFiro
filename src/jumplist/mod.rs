//! Jump Lists (group JL). Every reader works on a copy taken earlier, opens
//! it only for reading and treats it as bytes: no application is started,
//! no shortcut target is opened.
//!
//! Format sources:
//! - Microsoft [MS-CFB] Compound File Binary File Format, sections 2.2
//!   (Compound File Header), 2.3 (Compound File FAT Sectors), 2.4 (Compound
//!   File Mini FAT Sectors), 2.5 (Compound File DIFAT Sectors), 2.6
//!   (Compound File Directory Sectors) and 2.6.4 (Red-Black Tree), read on
//!   learn.microsoft.com on 19 December 2026. Automatic Jump Lists are
//!   compound files.
//! - Joachim Metz, "Jump lists format", libyal dtformats,
//!   github.com/libyal/dtformats, documentation/Jump lists format.asciidoc
//!   (GNU FDL 1.3), read on 19 December 2026: the DestList stream (header
//!   and entries of versions 1 to 4, see destlist.rs), the
//!   hexadecimal stream names holding shortcuts and the layout of Custom
//!   Destinations files. Documentation only; no code was copied.
//!
//! Comparison (behaviour only, not code): Eric Zimmerman's JLECmd and
//! ExtensionBlocks/Lnk libraries (MIT).
pub mod appids;
pub mod cfb;
pub mod destlist;
pub mod kind;
pub mod links;

use crate::{Error, Result, steady::Steady};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

/// Largest file read. Jump Lists written by Windows stay well below a few
/// megabytes; [MS-CFB] sets no limit of its own.
pub const MAX_FILE: u64 = 64 << 20;

pub struct Loaded {
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// Reads the whole copy, only for reading. A folder, a copy over the limit
/// and a copy whose size or content changed while being read are refused.
pub fn load(path: &Path) -> Result<Loaded> {
    let not_file = || Error::Invalid("JL [not_file]: this is not a regular file".into());
    // Windows refuses to open a folder as a file, so the kind of path is
    // checked before opening as well as after it.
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
            "JL [file_over_limit]: the file is {size} B, more than the supported {MAX_FILE} B"
        )));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    f.by_ref().take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size {
        return Err(Error::Invalid(format!(
            "JL [size_changed]: size changed during the read ({size} → {} B)",
            bytes.len()
        )));
    }
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    f.confirm("JL", size, &sha256)?;
    Ok(Loaded { bytes, sha256 })
}
