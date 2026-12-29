//! AD-04. Audit policy of this computer: which subcategories write events.
pub type Read<T> = Result<T, u32>;

/// Setting of one subcategory, in the order of the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setting {
    pub success: bool,
    pub failure: bool,
}

pub use native::settings;

#[cfg(not(windows))]
mod native {
    use super::{Read, Setting};

    pub fn settings(_: &[[u8; 16]]) -> Read<Vec<Setting>> {
        Err(50)
    }
}

#[cfg(windows)]
mod native {
    use super::{Read, Setting};
    use crate::live_details::function;
    use std::ffi::c_void;
    use std::mem::transmute;
    use std::ptr::null_mut;

    /// AUDIT_POLICY_INFORMATION
    #[repr(C)]
    struct Raw {
        subcategory: [u32; 4],
        information: u32,
        category: [u32; 4],
    }

    type Query = unsafe extern "system" fn(*const [u32; 4], u32, *mut *mut Raw) -> u8;
    type Free = unsafe extern "system" fn(*mut c_void);

    const SUCCESS: u32 = 1;
    const FAILURE: u32 = 2;

    /// Subcategories by their GUIDs in the byte order of the system.
    pub fn settings(wanted: &[[u8; 16]]) -> Read<Vec<Setting>> {
        // SAFETY: the documented signature of this export.
        let query = unsafe {
            transmute::<*const c_void, Query>(function("advapi32.dll", c"AuditQuerySystemPolicy")?)
        };
        // SAFETY: the documented signature of this export.
        let free =
            unsafe { transmute::<*const c_void, Free>(function("advapi32.dll", c"AuditFree")?) };
        let ids: Vec<[u32; 4]> = wanted
            .iter()
            .map(|g| {
                let (words, _) = g.as_chunks::<4>();
                std::array::from_fn(|i| u32::from_le_bytes(words[i]))
            })
            .collect();
        let count = u32::try_from(ids.len()).map_err(|_| 87u32)?;
        let mut found = null_mut();
        // SAFETY: `ids` holds `count` GUIDs and `found` is a writable pointer.
        if unsafe { query(ids.as_ptr(), count, &raw mut found) } == 0 {
            let code = std::io::Error::last_os_error().raw_os_error();
            return Err(code.map_or(13, i32::cast_unsigned));
        }
        if found.is_null() {
            return Err(13);
        }
        // SAFETY: on success the system returns one entry for every GUID.
        let raw = unsafe { std::slice::from_raw_parts(found, ids.len()) };
        let out = raw
            .iter()
            .map(|r| Setting {
                success: r.information & SUCCESS != 0,
                failure: r.information & FAILURE != 0,
            })
            .collect();
        // SAFETY: the buffer came from AuditQuerySystemPolicy.
        unsafe { free(found.cast()) };
        Ok(out)
    }
}
