//! SVC-06. Literal synthetic configuration strings, never resolved as paths.
use super::number;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

pub(super) const WIDTH: usize = 816;
pub(super) const MAX: usize = 8; // Worst-case UTF-8 must fit the 16 KiB item manifest.

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Details {
    description_error: u32,
    description: String,
    image_error: u32,
    image: String,
}

fn literal(field: &[u8], error: u32, start: usize) -> Result<String> {
    let invalid = |why: &str, at: usize| Error::Invalid(format!("{why}, byte {at}"));
    let words = field.as_chunks::<2>().0;
    let end = words
        .iter()
        .position(|w| *w == [0, 0])
        .ok_or_else(|| invalid("End of service text missing", start))?;
    if error != 0 && end != 0 {
        return Err(invalid("Text despite a read error", start));
    }
    if let Some(i) = words[end..].iter().position(|w| *w != [0, 0]) {
        return Err(invalid("Non-zero text padding", start + 2 * (end + i)));
    }
    let mut at = start;
    let mut value = String::new();
    for scalar in char::decode_utf16(words[..end].iter().copied().map(u16::from_le_bytes)) {
        let c = scalar.map_err(|_| invalid("Invalid UTF-16 pair in service text", at))?;
        // A single display line with no directional overrides or isolates.
        if c.is_control()
            || matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        {
            return Err(invalid("Control character in service text", at));
        }
        value.push(c);
        at += 2 * c.len_utf16();
    }
    Ok(value)
}

fn display(value: &str, error: u32) -> String {
    if error != 0 {
        format!("read failed (code {error})")
    } else if value.is_empty() {
        "empty text".into()
    } else {
        format!("“{value}”")
    }
}

impl Details {
    pub(super) fn parse(row: &[u8], offset: usize) -> Result<Self> {
        let description_error = number(&row[168..172]);
        let image_error = number(&row[428..432]);
        Ok(Self {
            description_error,
            description: literal(&row[172..428], description_error, offset + 172)?,
            image_error,
            image: literal(&row[432..WIDTH], image_error, offset + 432)?,
        })
    }

    pub(super) fn labels(&self) -> [String; 2] {
        [
            display(&self.description, self.description_error),
            display(&self.image, self.image_error),
        ]
    }
}

#[test]
fn text_boundaries() {
    use super::{ServiceSample, parse};
    let mut raw = b"DFSL0006".to_vec();
    raw.extend(8u32.to_le_bytes());
    for i in 0..8u32 {
        let next = (i + 1) % 8;
        for n in [i, next, if next == 0 { 0 } else { 234 }, 1] {
            raw.extend(n.to_le_bytes());
        }
        let mut row = [0; WIDTH];
        row[0] = 16;
        row[4] = 1;
        row[24] = b'A' + i as u8;
        row[156] = 3;
        raw.extend(row);
    }
    let check = |bytes: &[u8]| parse(bytes, &ServiceSample::Text);
    assert_eq!(check(&raw).unwrap().records.len(), MAX);
    for end in 0..raw.len() {
        assert!(check(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(check(&raw).is_err());
}
