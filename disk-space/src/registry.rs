//! UI-27. Registry of the running system, read only. Backup rights are never
//! used, so keys that Windows refuses stay refused.
use std::ptr::null_mut;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        root: isize,
        path: *const u16,
        options: u32,
        access: u32,
        out: *mut isize,
    ) -> i32;
    fn RegEnumKeyExW(
        key: isize,
        index: u32,
        name: *mut u16,
        len: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        class_len: *mut u32,
        written: *mut u64,
    ) -> i32;
    fn RegEnumValueW(
        key: isize,
        index: u32,
        name: *mut u16,
        len: *mut u32,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegQueryValueExW(
        key: isize,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegQueryInfoKeyW(
        key: isize,
        class: *mut u16,
        class_len: *mut u32,
        reserved: *mut u32,
        subkeys: *mut u32,
        max_subkey: *mut u32,
        max_class: *mut u32,
        values: *mut u32,
        max_name: *mut u32,
        max_data: *mut u32,
        security: *mut u32,
        written: *mut u64,
    ) -> i32;
    fn RegCloseKey(key: isize) -> i32;
}

const KEY_READ: u32 = 0x20019;
const WOW64_64: u32 = 0x100;
const WOW64_32: u32 = 0x200;
const NO_MORE_ITEMS: i32 = 259;
const MAX_ITEMS: u32 = 1 << 20;
const MAX_DATA: u32 = 16 << 20;
const MORE_DATA: u32 = 234;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    ClassesRoot,
    CurrentUser,
    LocalMachine,
    Users,
}

impl Root {
    fn handle(self) -> isize {
        let n: u32 = match self {
            Self::ClassesRoot => 0x8000_0000,
            Self::CurrentUser => 0x8000_0001,
            Self::LocalMachine => 0x8000_0002,
            Self::Users => 0x8000_0003,
        };
        n as i32 as isize
    }
}

pub struct Key(isize);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: only successful opens create owned handles.
        unsafe { RegCloseKey(self.0) };
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub name: String,
    pub kind: u32,
    pub data: Vec<u8>,
    /// Size reported by Windows. Larger than `data` when the value was too big.
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subkey {
    pub name: String,
    pub written: u64,
}

fn open(parent: isize, path: &str, access: u32) -> Result<Key, u32> {
    let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut key = 0;
    // SAFETY: live parent, terminated path, valid output.
    match unsafe { RegOpenKeyExW(parent, path.as_ptr(), 0, access, &mut key) } {
        0 => Ok(Key(key)),
        code => Err(code as u32),
    }
}

impl Key {
    pub fn open(root: Root, path: &str) -> Result<Self, u32> {
        open(root.handle(), path, KEY_READ | WOW64_64)
    }
    /// The view of 32-bit programs.
    pub fn open32(root: Root, path: &str) -> Result<Self, u32> {
        open(root.handle(), path, KEY_READ | WOW64_32)
    }
    pub fn child(&self, path: &str) -> Result<Self, u32> {
        open(self.0, path, KEY_READ | WOW64_64)
    }

    /// Number of subkeys, number of values and the last write time.
    pub fn info(&self) -> Result<(u32, u32, u64), u32> {
        let (mut subkeys, mut values, mut written) = (0, 0, 0);
        // SAFETY: valid outputs. All unused pointers are null.
        let code = unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut subkeys,
                null_mut(),
                null_mut(),
                &mut values,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut written,
            )
        };
        if code == 0 {
            Ok((subkeys, values, written))
        } else {
            Err(code as u32)
        }
    }

    pub fn subkeys(&self) -> Result<Vec<Subkey>, u32> {
        let mut out = Vec::new();
        for index in 0..MAX_ITEMS {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let mut written = 0;
            // SAFETY: len is the size of name in units.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut written,
                )
            };
            match code {
                0 => out.push(Subkey {
                    name: String::from_utf16_lossy(&name[..(len as usize).min(name.len())]),
                    written,
                }),
                NO_MORE_ITEMS => return Ok(out),
                code => return Err(code as u32),
            }
        }
        Ok(out)
    }

    pub fn values(&self) -> Result<Vec<Value>, u32> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 16_384];
        let mut data = vec![0u8; 4096];
        let mut index = 0;
        while index < MAX_ITEMS {
            let mut len = name.len() as u32;
            let mut size = data.len() as u32;
            let mut kind = 0;
            // SAFETY: both buffers are writable for the sizes given.
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    null_mut(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut size,
                )
            };
            let too_big = code as u32 == MORE_DATA;
            if too_big && size <= MAX_DATA && size as usize > data.len() {
                data.resize(size as usize, 0);
                continue;
            }
            match code {
                0 => (),
                _ if too_big => size = size.max(data.len() as u32 + 1),
                NO_MORE_ITEMS => return Ok(out),
                code => return Err(code as u32),
            }
            out.push(Value {
                name: String::from_utf16_lossy(&name[..(len as usize).min(name.len())]),
                kind,
                data: if too_big {
                    Vec::new()
                } else {
                    data[..size as usize].to_vec()
                },
                size,
            });
            index += 1;
        }
        Ok(out)
    }

    /// All values, but Windows is never asked for the data of a secret one.
    pub fn values_without(&self, secret: impl Fn(&str) -> bool) -> Result<Vec<Value>, u32> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 16_384];
        for index in 0..MAX_ITEMS {
            let (mut len, mut size, mut kind) = (name.len() as u32, 0, 0);
            // SAFETY: name is writable for len units. Without a buffer only the size is returned.
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    null_mut(),
                    &mut kind,
                    null_mut(),
                    &mut size,
                )
            };
            match code {
                0 => (),
                NO_MORE_ITEMS => return Ok(out),
                code => return Err(code as u32),
            }
            let text = String::from_utf16_lossy(&name[..(len as usize).min(name.len())]);
            let mut data = Vec::new();
            if size > 0 && size <= MAX_DATA && !secret(&text) {
                data.resize(size as usize, 0);
                let mut got = size;
                // SAFETY: Windows ended the name with zero, data is writable for got bytes.
                let code = unsafe {
                    RegQueryValueExW(
                        self.0,
                        name.as_ptr(),
                        null_mut(),
                        &mut kind,
                        data.as_mut_ptr(),
                        &mut got,
                    )
                };
                if code != 0 {
                    return Err(code as u32);
                }
                data.truncate(got as usize);
            }
            out.push(Value {
                name: text,
                kind,
                data,
                size,
            });
        }
        Ok(out)
    }

    /// The value, or None when the key has no value of this name.
    pub fn value(&self, wanted: &str) -> Result<Option<Value>, u32> {
        let all = self.values()?;
        Ok(all
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(wanted)))
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ExpandEnvironmentStringsW(source: *const u16, out: *mut u16, size: u32) -> u32;
}

/// `%SystemRoot%` and the like, with the environment of this process.
pub fn expand(text: &str) -> String {
    if !text.contains('%') || text.contains('\0') {
        return text.to_owned();
    }
    let source: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: a null buffer of size 0 only asks for the length.
    let need = unsafe { ExpandEnvironmentStringsW(source.as_ptr(), null_mut(), 0) };
    if need == 0 || need > 1 << 16 {
        return text.to_owned();
    }
    let mut out = vec![0u16; need as usize];
    // SAFETY: out is writable for need units.
    let got = unsafe { ExpandEnvironmentStringsW(source.as_ptr(), out.as_mut_ptr(), need) };
    if got == 0 || got > need {
        return text.to_owned();
    }
    String::from_utf16_lossy(&out[..got as usize - 1])
}
