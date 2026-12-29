//! UI-27. Files of the running system and the structures of its NTFS volumes.
//! Folders are read as every program does it. The rest reads the volume itself
//! and needs administrator rights.
pub mod carve;
pub mod content;
pub mod deleted;
pub mod files;
pub mod logfile;
pub mod mft;
pub mod recover;
mod scan;
pub mod shadow;
pub mod usn;

use super::reading::Reading;
use super::volume::{self, Volume};
use std::fs::File;

/// The drive of a scope such as "D:", the system drive when it is empty.
pub(crate) fn drive(scope: &str) -> Option<String> {
    let root = super::file::system_root();
    let system = root.to_string_lossy();
    let mut place = if scope.is_empty() { &system } else { scope }.chars();
    let letter = place.next().filter(char::is_ascii_alphabetic)?;
    (place.next() == Some(':')).then(|| format!("{}:", letter.to_ascii_uppercase()))
}

/// The scope of a drive that the user typed, such as "D:".
pub fn question(text: &str) -> Result<String, String> {
    let text = text.trim().trim_end_matches(['\\', ':']);
    let mut letters = text.chars();
    match (letters.next(), letters.next()) {
        (Some(letter), None) if letter.is_ascii_alphabetic() => {
            Ok(format!("{}:", letter.to_ascii_uppercase()))
        }
        _ => Err("Type the letter of a local drive, such as D:".into()),
    }
}

/// The drive of a scope and its volume.
fn volume(r: &mut Reading, table: &str, scope: &str) -> Option<(String, Volume<File>)> {
    let Some(drive) = drive(scope) else {
        r.unread(table, scope, "not a local drive");
        return None;
    };
    let volume = r.take(table, format!("Volume {drive}"), volume::open(&drive))?;
    Some((drive, volume))
}
