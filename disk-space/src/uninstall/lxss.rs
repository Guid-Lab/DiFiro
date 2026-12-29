//! Read only the three selected fields of HKCU64 Lxss registrations.
//! Reuse the read-only handles and Advapi32 bindings of the Uninstall reader.
use super::{Key, RegEnumKeyExW, RegQueryValueExW, null_mut, open};

pub type Field = Result<(u32, Vec<u8>), u32>;

fn field(key: &Key, label: &str) -> Field {
    let name: Vec<u16> = label.encode_utf16().chain([0]).collect();
    let mut data = [0u8; 130];
    let mut size = data.len() as u32;
    let mut kind = 0;
    // SAFETY: name is terminated. Size is in bytes and bounded by the buffer.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            null_mut(),
            &mut kind,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(rc as u32);
    }
    Ok((kind, data.get(..size as usize).ok_or(234u32)?.to_vec()))
}

pub fn visit(
    mut accept: impl FnMut(&str) -> bool,
    mut emit: impl FnMut(&str, [Field; 3]),
) -> (&'static str, u32) {
    let path: Vec<_> = r"Software\Microsoft\Windows\CurrentVersion\Lxss"
        .encode_utf16()
        .chain([0])
        .collect();
    const HKCU: isize = 0x80000001u32 as i32 as isize;
    const VIEW64: u32 = 0x100;
    let root = match open(HKCU, &path, VIEW64 | 8) {
        Ok(k) => k,
        Err(e) => return ("root", e),
    };
    for index in 0..=64 {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        // SAFETY: live handle, capacity in UTF-16 units. Optional outputs unused.
        let rc = unsafe {
            RegEnumKeyExW(
                root.0,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        match rc {
            259 => return ("end", 259),
            0 => (),
            _ => return ("enum", rc as u32),
        }
        if index == 64 {
            return ("limit", 0);
        }
        if len != 38 || buf[..38].iter().any(|c| matches!(*c, 0 | 92 | 47)) {
            return ("invalid", 0);
        }
        buf[38] = 0;
        let Ok(id) = String::from_utf16(&buf[..38]) else {
            return ("invalid", 0);
        };
        if !accept(&id) {
            return ("invalid", 0);
        }
        let child = match open(root.0, &buf, VIEW64 | 1) {
            Ok(k) => k,
            Err(e) => return ("child", e),
        };
        emit(
            &id,
            ["DistributionName", "Flags", "Version"].map(|label| field(&child, label)),
        );
    }
    unreachable!()
}

/// Bounded value of any type. Paths need more room than names.
fn wide_field(key: &Key, label: &str) -> Field {
    let name: Vec<u16> = label.encode_utf16().chain([0]).collect();
    let mut data = vec![0u8; 2048];
    let mut size = data.len() as u32;
    let mut kind = 0;
    // SAFETY: name is terminated. Size is in bytes and bounded by the buffer.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            null_mut(),
            &mut kind,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(rc as u32);
    }
    data.truncate(size as usize);
    Ok((kind, data))
}

/// Subkeys with the time of their last write and the selected values.
/// A subkey that cannot be opened keeps its error in place of every value.
pub struct Row<const N: usize> {
    pub name: String,
    pub written: u64,
    pub fields: [Field; N],
}

fn rows<const N: usize>(
    root: &Key,
    labels: [&str; N],
    limit: usize,
) -> (Vec<Row<N>>, &'static str, u32) {
    let mut out = Vec::new();
    for index in 0.. {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let mut written = 0u64;
        // SAFETY: live handle, capacity in UTF-16 units, FILETIME is 8 bytes.
        let rc = unsafe {
            RegEnumKeyExW(
                root.0,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut written,
            )
        };
        match rc {
            259 => return (out, "end", 259),
            0 => (),
            _ => return (out, "enum", rc as u32),
        }
        if out.len() == limit {
            return (out, "limit", 0);
        }
        let Some(name) = buf
            .get(..len as usize)
            .filter(|n| !n.contains(&0))
            .and_then(|n| String::from_utf16(n).ok())
        else {
            return (out, "invalid", 0);
        };
        const VIEW64: u32 = 0x100;
        let fields = match open(root.0, &buf, VIEW64 | 1) {
            Ok(child) => labels.map(|label| wide_field(&child, label)),
            Err(e) => labels.map(|_| Err(e)),
        };
        out.push(Row {
            name,
            written,
            fields,
        });
    }
    unreachable!()
}

const PROFILES: usize = 64;
const DISTRIBUTIONS: usize = 64;

/// ProfileList subkeys: SID and ProfileImagePath only.
pub fn profiles() -> (Vec<Row<1>>, &'static str, u32) {
    const HKLM: isize = 0x80000002u32 as i32 as isize;
    let path: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
        .encode_utf16()
        .chain([0])
        .collect();
    match open(HKLM, &path, 0x100 | 8) {
        Ok(root) => rows(&root, ["ProfileImagePath"], PROFILES),
        Err(e) => (Vec::new(), "root", e),
    }
}

/// Lxss registrations of one loaded user hive. Stage "hive" means that the
/// hive itself did not open (code 2: not loaded), "root" that Lxss did not.
pub fn loaded(sid: &str) -> (Vec<Row<6>>, &'static str, u32) {
    const HKU: isize = 0x80000003u32 as i32 as isize;
    let name: Vec<u16> = sid.encode_utf16().chain([0]).collect();
    let hive = match open(HKU, &name, 0x100 | 8) {
        Ok(k) => k,
        Err(e) => return (Vec::new(), "hive", e),
    };
    let path: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\Lxss"
        .encode_utf16()
        .chain([0])
        .collect();
    match open(hive.0, &path, 0x100 | 8) {
        Ok(root) => rows(
            &root,
            [
                "DistributionName",
                "Flags",
                "Version",
                "State",
                "BasePath",
                "VhdFileName",
            ],
            DISTRIBUTIONS,
        ),
        Err(e) => (Vec::new(), "root", e),
    }
}
