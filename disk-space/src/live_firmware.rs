//! Tables that the firmware gives Windows and the version of the TPM.

pub type Read<T> = Result<T, u32>;

pub use native::{smbios, tpm};

#[cfg(not(windows))]
mod native {
    use super::Read;

    pub fn smbios() -> Read<Vec<u8>> {
        Err(50)
    }

    pub fn tpm() -> Read<Option<u32>> {
        Err(50)
    }
}

#[cfg(windows)]
mod native {
    use super::Read;
    use crate::live_details::function;
    use crate::live_processes::last;
    use std::ffi::c_void;
    use std::mem::transmute;

    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    const MOST: u32 = 4 << 20;
    const NO_TPM: u32 = 0x8028_400F;

    type Table = unsafe extern "system" fn(u32, u32, *mut u8, u32) -> u32;
    type Info = unsafe extern "system" fn(u32, *mut [u32; 4]) -> u32;

    /// The SMBIOS table behind its header of eight bytes.
    pub fn smbios() -> Read<Vec<u8>> {
        let get = function("kernel32.dll", c"GetSystemFirmwareTable")?;
        // SAFETY: the documented signature of this export.
        let get = unsafe { transmute::<*const c_void, Table>(get) };
        let mut data = Vec::new();
        loop {
            let room = data.len() as u32;
            // SAFETY: the buffer has `room` bytes.
            let size = unsafe { get(RSMB, 0, data.as_mut_ptr(), room) };
            match size {
                0 => return Err(last()),
                n if n > MOST => return Err(122),
                n if n > room => data.resize(n as usize, 0),
                n => {
                    data.truncate(n as usize);
                    return Ok(data);
                }
            }
        }
    }

    /// 1 for TPM 1.2, 2 for TPM 2.0 and none for a computer without a TPM.
    /// Not available before Windows 8.
    pub fn tpm() -> Read<Option<u32>> {
        let get = function("tbs.dll", c"Tbsi_GetDeviceInfo")?;
        // SAFETY: the documented signature of this export.
        let get = unsafe { transmute::<*const c_void, Info>(get) };
        let mut info = [2u32, 0, 0, 0];
        // SAFETY: the size is that of the structure of four numbers.
        match unsafe { get(16, &raw mut info) } {
            0 => Ok(Some(info[1])),
            NO_TPM => Ok(None),
            e => Err(e),
        }
    }
}
