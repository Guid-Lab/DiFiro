//! Prefetch files (group PF). Every reader works on a copy taken earlier
//! and only opens it for reading.
//!
//! Format sources: the container and header layout as described by
//! Eric Zimmerman's Prefetch library, github.com/EricZimmerman/Prefetch,
//! commit 36d68bb223944b971dccc38b79a221d10af107b9, PrefetchFile.cs (MIT);
//! LZ77+Huffman from Microsoft [MS-XCA] (see `xpress`). The code is
//! written from the descriptions, no code was copied.
pub mod compat;
pub mod container;
pub mod identity;
pub mod info;
pub mod refs;
pub mod runs;
pub mod times;
pub mod volumes;
pub mod xpress;

use crate::{Error, Result, steady::Steady};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

/// Largest file read: Windows keeps Prefetch files far below this.
pub const MAX_FILE: u64 = 64 << 20;
/// Largest decompressed size a container may declare.
pub const MAX_DECOMPRESSED: u64 = 64 << 20;

pub struct Loaded {
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// Reads the whole copy, only for reading. A copy whose size or content
/// changed while being read is refused.
pub fn load(path: &Path) -> Result<Loaded> {
    let mut f = Steady::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(Error::Invalid("PF [not_file]: not a regular file".into()));
    }
    let size = meta.len();
    if size > MAX_FILE {
        return Err(Error::Invalid(format!(
            "PF [file_over_limit]: file is {size} B, more than the supported {MAX_FILE} B"
        )));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    f.by_ref().take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size {
        return Err(Error::Invalid(format!(
            "PF [size_changed]: size changed during the read ({size} → {} B)",
            bytes.len()
        )));
    }
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    f.confirm("PF", size, &sha256)?;
    Ok(Loaded { bytes, sha256 })
}
