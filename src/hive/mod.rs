//! Offline reading of registry hive copies (group REG). Every reader works
//! on a copy taken earlier and only opens it for reading.
//!
//! Format source: Maxim Suhanov, "Windows registry file format
//! specification", github.com/msuhanov/regf, commit 88e878de51bae393143b0ac8daae6c2dfc256bf7,
//! file SHA-256 6b8971bf37a9ca228bec98a48aafa60a95e7a1983268a182c0e66f66682c5fb3.
//! The code is written from the description, no code was copied.
pub mod amcache;
pub mod amdb;
pub mod apps;
pub mod cells;
pub mod deleted;
pub mod header;
pub mod keys;
pub mod logs;
pub(crate) mod lxss;
pub(crate) mod mailto;
mod named;
pub mod names;
pub(crate) mod outlook;
pub mod profiles;
pub mod queries;
pub mod replay;
pub mod search;
pub mod services;
pub mod shellbags;
pub mod usb;
pub mod values;

use crate::{Error, Result, steady::Steady};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

/// Largest copy read whole into memory: 2 GiB of hive bins data and the
/// base block. Windows refuses to load larger hives; a larger file is
/// refused here with a message, never cut.
pub const MAX_FILE: u64 = (2 << 30) + header::BASE as u64;

/// A hive copy read once, with the SHA-256 of exactly the bytes read.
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
        return Err(Error::Invalid("REGF: this is not a regular file".into()));
    }
    let size = meta.len();
    if size > MAX_FILE {
        return Err(Error::Invalid(format!(
            "REGF: the copy has {size} B, more than the supported {MAX_FILE} B"
        )));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    // One byte more than the limit shows growth during the read.
    f.by_ref().take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size {
        return Err(Error::Invalid(format!(
            "REGF: size of the copy changed during the read ({size} → {} B)",
            bytes.len()
        )));
    }
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    f.confirm("REGF", size, &sha256)?;
    Ok(Loaded { bytes, sha256 })
}
