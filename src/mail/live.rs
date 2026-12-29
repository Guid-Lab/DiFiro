//! UI-27. The parsers of a single message, for the live view of mail stores.
use super::{container, words};
use crate::hash;
use serde_json::{Value, json};

pub(crate) use container::pff::PERMUTE;

/// The checksum of a block of an Outlook data file.
pub(crate) fn crc(data: &[u8]) -> u32 {
    container::header::crc(data)
}

fn value(v: &impl serde::Serialize) -> Value {
    serde_json::to_value(v).unwrap_or_default()
}

/// Header positions, parts and attachments of an Internet message.
pub(crate) fn message(data: &[u8]) -> Value {
    value(&super::parse(String::new(), data))
}

/// Subject, sender and attachments of an Outlook message file.
pub(crate) fn outlook(data: &[u8]) -> Result<(Value, Option<u64>), &'static str> {
    if data.len() < 512 {
        return Err("too_short");
    }
    let index = container::msg::inspect(data, "", &hash(data))?;
    Ok((value(&index), container::msg::submitted(data)))
}

/// UTF-16LE text without hidden characters: `text`, or `issue`.
pub(crate) fn wide(bytes: &[u8]) -> Value {
    value(&words::wide(bytes))
}

/// The same for UTF-8 text of a header, which must be unfolded.
pub(crate) fn plain(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => wide(
            &text
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        ),
        Err(_) => json!({ "issue": "unknown_encoding" }),
    }
}
