//! An intentionally bounded REGF graph. Consume each allocated cell exactly
//! once by its start offset. The parent backlink is compared, never followed.
use crate::{Error, Result, ensure, regf::word};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub subkey: String,
    pub name: String,
    pub dword: u32,
}

pub fn component(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    pub key_path: String,
    pub name: String,
    pub dword: u32,
    pub root_file_offset: usize,
    pub index_file_offset: usize,
    pub child_file_offset: usize,
    pub values_file_offset: usize,
    pub record_file_offset: usize,
}

#[derive(Default)]
pub struct Cells<'a>(Vec<(usize, &'a [u8])>);
impl<'a> Cells<'a> {
    pub fn add(&mut self, pos: usize, data: &'a [u8]) -> Result<()> {
        ensure(self.0.len() < 5, "REGF: too many allocated cells")?;
        self.0.push((pos, data));
        Ok(())
    }
    fn take(&mut self, pos: usize, minimum: usize) -> Result<&'a [u8]> {
        let i =
            self.0.iter().position(|(p, _)| *p == pos).ok_or_else(|| {
                Error::Invalid(format!("REGF: repeated or invalid reference {pos}"))
            })?;
        let cell = self.0.swap_remove(i).1;
        ensure(cell.len() >= minimum, "REGF: cell too small")?;
        Ok(cell)
    }
    pub fn inspect(
        mut self,
        root_offset: usize,
        root_name: &str,
        expected: &Control,
    ) -> Result<Trace> {
        let root = self.take(root_offset, 80)?;
        let root_name = check_key(root, root_name, 0x2c)?;
        ensure(
            word(root, 20) == u32::MAX
                && word(root, 24) == 1
                && word(root, 40) == 0
                && word(root, 44) == u32::MAX,
            "REGF: root must contain exactly one subkey",
        )?;
        let index_offset = word(root, 32) as usize;
        let index = self.take(index_offset, 12)?;
        ensure(
            index.len() == 16 && &index[4..6] == b"li" && short(index, 6) == 1,
            "REGF: expected an li list with one reference",
        )?;
        let child_offset = word(index, 8) as usize;
        let child = self.take(child_offset, 80)?;
        let subkey = check_key(child, &expected.subkey, 0x20)?;
        ensure(
            word(child, 20) as usize == root_offset
                && word(child, 24) == 0
                && word(child, 32) == u32::MAX
                && word(child, 40) == 1,
            "REGF: invalid parent, subkeys or value count",
        )?;
        let values_offset = word(child, 44) as usize;
        let values = self.take(values_offset, 8)?;
        ensure(values.len() == 8, "REGF: wrong value list size")?;
        let record_offset = word(values, 4) as usize;
        let record = self.take(record_offset, 24)?;
        ensure(
            &record[4..6] == b"vk"
                && word(record, 8) == 0x80000004
                && word(record, 16) == 4
                && short(record, 20) == 1
                && short(record, 22) == 0,
            "REGF: expected a REG_DWORD value stored in the vk record",
        )?;
        let name = checked_name(record, 24, short(record, 6), &expected.name)?;
        let dword = word(record, 12);
        ensure(dword == expected.dword, "REGF: DWORD value does not match")?;
        ensure(self.0.is_empty(), "REGF: unlinked allocated cells")?;
        Ok(Trace {
            key_path: format!("{root_name}\\{subkey}"),
            name,
            dword,
            root_file_offset: 4096 + root_offset,
            index_file_offset: 4096 + index_offset,
            child_file_offset: 4096 + child_offset,
            values_file_offset: 4096 + values_offset,
            record_file_offset: 4096 + record_offset,
        })
    }
}
fn short(b: &[u8], i: usize) -> usize {
    u16::from_le_bytes([b[i], b[i + 1]]) as usize
}
fn checked_name(cell: &[u8], start: usize, len: usize, expected: &str) -> Result<String> {
    let observed = cell
        .get(start..start + len)
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| {
            Error::Invalid("REGF: name outside the record or invalid encoding".into())
        })?;
    ensure(
        cell.len() == (start + len).next_multiple_of(8) && observed == expected,
        "REGF: name or record length does not match",
    )?;
    Ok(observed.to_owned())
}
fn check_key(cell: &[u8], name: &str, flags: usize) -> Result<String> {
    ensure(
        &cell[4..6] == b"nk"
            && short(cell, 6) == flags
            && word(cell, 28) == 0
            && short(cell, 78) == 0
            && [36, 48, 52].iter().all(|i| word(cell, *i) == u32::MAX),
        "REGF: unsupported key record",
    )?;
    checked_name(cell, 80, short(cell, 76), name)
}
