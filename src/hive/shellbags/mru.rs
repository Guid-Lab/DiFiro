//! SB-02. Format: libyal/winreg-kb @ 322f4e4f898218dda875e269ac4f00710df9bed1,
//! Most-recently-used.md, BagMRU. Order is local to one key.
pub(super) use crate::hive::named::{payload, word};
use crate::hive::{
    cells::Walk,
    named::{Read, lookup},
    values,
};
use serde::Serialize;
use std::{collections::HashSet, fmt::Write};

#[derive(Debug, Serialize)]
pub struct Order {
    pub state: &'static str,
    pub key_offset: u32,
    pub value_offset: Option<u32>,
    pub data_type: Option<u32>,
    pub size: Option<u32>,
    pub data_sha256: Option<String>,
    /// Original order including repeats, never sorted or deduplicated.
    pub indices: Vec<u32>,
    pub duplicate_positions: Vec<usize>,
    pub end_byte: Option<usize>,
    pub issues: Vec<&'static str>,
}

impl Order {
    fn decode(&mut self, data: &[u8]) {
        self.data_sha256 = Some(crate::hash(data));
        let (words, tail) = data.as_chunks::<4>();
        let mut seen = HashSet::new();
        for (i, word) in words.iter().enumerate() {
            let index = u32::from_le_bytes(*word);
            if index == u32::MAX {
                self.end_byte = Some(i * 4);
                if (i + 1) * 4 != data.len() {
                    self.issues.push("trailing_data");
                }
                break;
            }
            if !seen.insert(index) {
                self.duplicate_positions.push(i);
            }
            self.indices.push(index);
        }
        if self.end_byte.is_none() {
            self.issues.push("missing_end");
        }
        if !tail.is_empty() {
            self.issues.push("partial_word");
        }
        if !self.duplicate_positions.is_empty() {
            self.issues.push("duplicate_index");
        }
    }

    pub(super) fn read(bytes: &[u8], walk: &Walk, key: u32, reliable: bool) -> Self {
        Self::read_with(bytes, walk, key, reliable, &mut 65536, |_, _, _, _| Ok(()))
    }

    pub(super) fn read_with(
        bytes: &[u8],
        walk: &Walk,
        key: u32,
        reliable: bool,
        remaining: &mut usize,
        visit: impl FnMut(&str, u32, u16, &[u8]) -> Read<()>,
    ) -> Self {
        let mut order = Self {
            state: "incomplete",
            key_offset: key,
            value_offset: None,
            data_type: None,
            size: None,
            data_sha256: None,
            indices: vec![],
            duplicate_positions: vec![],
            end_byte: None,
            issues: vec![],
        };
        if !reliable {
            order.issues.push("unreliable_source");
        }
        match lookup("MRUListEx", bytes, walk, key, remaining, visit) {
            Ok((offset, vk)) => {
                order.value_offset = Some(offset);
                order.data_type = Some(word(vk, 12));
                order.size = Some(word(vk, 4) & !values::INLINE);
                if order.data_type != Some(3) {
                    order.issues.push("wrong_type");
                } else {
                    match payload(bytes, walk, vk) {
                        Ok(data) => order.decode(data),
                        Err(issue) => order.issues.push(issue),
                    }
                }
            }
            Err("missing") if !reliable => order.issues.push("unknown"),
            Err(issue) => order.issues.push(issue),
        }
        if order.issues.is_empty() {
            order.state = "complete";
        }
        order
    }

    pub(super) fn describe(&self, out: &mut String) {
        let _ = write!(
            out,
            "MRUListEx · {} · nk {} · vk {}\r\n",
            self.state,
            self.key_offset,
            self.value_offset
                .map_or_else(|| "?".into(), |x| x.to_string())
        );
        if let Some(sum) = &self.data_sha256 {
            let _ = write!(
                out,
                "Value SHA-256: {sum}\r\nIndexes from most recently used: {:?}\r\n",
                self.indices
            );
        }
        for issue in &self.issues {
            let why = match *issue {
                "duplicate_index" => "repeated index",
                "missing_end" => "end marker missing",
                "trailing_data" => "data after the end marker",
                "partial_word" => "incomplete four bytes",
                "wrong_type" => "expected REG_BINARY",
                "missing" => "value not found in the key",
                "ambiguous" => "more than one value with this name",
                "unreliable_source" => "uncertain state of the copy",
                "unknown" => "presence of the value not determined",
                "size_limit" => "read limit exceeded",
                "deleted" => "value deletion marker",
                _ => "damaged registry structure",
            };
            let _ = write!(out, "Note: {why} ({issue})\r\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::{
        cells,
        keys::tests::Build,
        values::tests::{attach, inline, vk_cell},
    };

    fn single(data: &[u8], change: impl FnOnce(&mut Build, u32, u32)) -> Order {
        let mut b = Build::new(16);
        let key = b.nk(cells::NONE, 0, cells::NONE);
        let value = if data.len() <= 4 {
            inline(&mut b, "MRUListEx", 3, data)
        } else {
            vk_cell(&mut b, "MRUListEx", 3, data)
        };
        attach(&mut b, key, &[value]);
        change(&mut b, key, value);
        let bytes = b.done();
        Order::read(&bytes, &cells::walk(&bytes), key, true)
    }

    #[test]
    fn inline_empty_order_is_not_missing() {
        let valid = single(&[255; 4], |_, _, _| {});
        assert_eq!(valid.state, "complete");
        assert_eq!(valid.end_byte, Some(0));
        assert!(valid.indices.is_empty());
        for len in 0..4 {
            let short = single(&[255; 4][..len], |_, _, _| {});
            assert_eq!(short.state, "incomplete");
            assert!(short.issues.contains(&"missing_end"));
            assert_eq!(short.issues.contains(&"partial_word"), len != 0);
        }
    }

    #[test]
    fn stop_at_first_marker_and_keep_repeated_indices() {
        let raw: Vec<u8> = [2, 0, 2, 2, u32::MAX, 8]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let order = single(&raw, |_, _, _| {});
        assert_eq!(order.state, "incomplete");
        assert_eq!(order.indices, [2, 0, 2, 2]);
        assert_eq!(order.duplicate_positions, [2, 3]);
        assert_eq!(order.end_byte, Some(16));
        assert_eq!(order.issues, ["trailing_data", "duplicate_index"]);
        assert_eq!(order.data_sha256, Some(crate::hash(&raw)));
        let broken = single(&raw[..15], |_, _, _| {});
        assert_eq!(broken.indices, [2, 0, 2]);
        assert_eq!(
            broken.issues,
            ["missing_end", "partial_word", "duplicate_index"]
        );
    }

    #[test]
    fn reject_invalid_storage_and_limits() {
        let raw = [255; 8];
        for (field, val, issue) in [
            (8, cells::NONE, "bad_reference"),
            (4, values::INLINE | 5, "short_data"),
            (4, values::BIG_LIMIT + 4, "size_limit"),
            (4, 128, "short_data"),
            (16, 3, "deleted"),
        ] {
            let order = single(&raw, |b, _, v| b.set(v, field, val));
            assert_eq!(order.issues, [issue]);
            assert_eq!(order.state, "incomplete");
            assert!(order.indices.is_empty() && order.data_sha256.is_none());
        }
        let repeated = single(&raw, |b, k, v| attach(b, k, &[v, v]));
        assert_eq!(repeated.issues, ["repeated_reference"]);
        let over = single(&raw, |b, k, _| b.set(k, 36, 65537));
        assert_eq!(over.issues, ["size_limit"]);
    }

    #[test]
    fn order_beyond_hex_preview() {
        let raw: Vec<u8> = (0..400)
            .rev()
            .chain([u32::MAX])
            .flat_map(u32::to_le_bytes)
            .collect();
        let order = single(&raw, |_, _, _| {});
        assert_eq!(order.state, "complete");
        assert_eq!(order.indices, (0..400).rev().collect::<Vec<_>>());
        assert_eq!(order.end_byte, Some(1600));
    }
}
