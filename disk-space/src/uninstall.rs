//! Local read-only Uninstall views. Never query command lines or paths.
pub mod lxss;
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
    fn RegQueryValueExW(
        key: isize,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegCloseKey(key: isize) -> i32;
}

struct Key(isize);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: only successful opens create owned handles.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn open(root: isize, name: &[u16], access: u32) -> Result<Key, u32> {
    let mut key = 0;
    // SAFETY: private callers supply a live parent and a terminated name.
    let rc = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, access, &mut key) };
    if rc != 0 {
        Err(rc as u32)
    } else {
        Ok(Key(key))
    }
}

/// Invoke the callback only for well-formed DisplayName strings. Stop at
/// the first unreadable entry so that prior matches remain a lower bound.
pub fn visit(current_user: bool, view32: bool, mut visit: impl FnMut(&str)) -> (&'static str, u32) {
    let root = if current_user {
        0x80000001u32
    } else {
        0x80000002u32
    } as i32 as isize;
    let view = if view32 { 0x200 } else { 0x100 };
    let path: Vec<_> = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
        .encode_utf16()
        .chain([0])
        .collect();
    let value: Vec<_> = "DisplayName".encode_utf16().chain([0]).collect();
    let parent = match open(root, &path, view | 8) {
        Ok(k) => k,
        Err(code) => return ("root", code),
    };
    for index in 0..=16384 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: len is in UTF-16 units. All unused output pointers are null.
        let rc = unsafe {
            RegEnumKeyExW(
                parent.0,
                index,
                name.as_mut_ptr(),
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
        if index == 16384 {
            return ("limit", 0);
        }
        if len == 0
            || len as usize >= name.len()
            || name[..len as usize].iter().any(|v| matches!(*v, 0 | 92))
        {
            return ("invalid", 0);
        }
        name[len as usize] = 0;
        let child = match open(parent.0, &name, view | 1) {
            Ok(k) => k,
            Err(code) => return ("child", code),
        };
        let mut buf = [0u16; 512];
        let mut bytes = std::mem::size_of_val(&buf) as u32;
        let mut kind = 0;
        // SAFETY: value is NUL terminated. Writable buffer sized in bytes.
        let rc = unsafe {
            RegQueryValueExW(
                child.0,
                value.as_ptr(),
                null_mut(),
                &mut kind,
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        match rc {
            2 => continue,
            0 => (),
            _ => return ("query", rc as u32),
        }
        if kind != 1 || !bytes.is_multiple_of(2) || bytes > 1024 {
            return ("invalid", 0);
        }
        let Some((&0, data)) = buf[..bytes as usize / 2].split_last() else {
            return ("invalid", 0);
        };
        if data.contains(&0) {
            return ("invalid", 0);
        }
        let Ok(label) = String::from_utf16(data) else {
            return ("invalid", 0);
        };
        visit(&label);
    }
    unreachable!()
}
