//! UI-22. TCP and UDP endpoint tables with owner and creation time, read only.
use std::ffi::c_void;

const LIMIT: usize = 64 << 20;
const INSUFFICIENT_BUFFER: u32 = 122;

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}

/// The OWNER_MODULE class of one table. The buffer grows until all rows fit.
pub fn table(udp: bool, v6: bool) -> Result<Vec<u8>, u32> {
    let family = if v6 { 23 } else { 2 };
    let mut size = 1usize << 16;
    while size <= LIMIT {
        let mut data = vec![0u64; size / 8];
        let mut used = size as u32;
        let out = data.as_mut_ptr().cast();
        // SAFETY: the buffer is aligned, writable and has the size given in `used`.
        let code = unsafe {
            if udp {
                GetExtendedUdpTable(out, &mut used, 0, family, 2, 0)
            } else {
                GetExtendedTcpTable(out, &mut used, 0, family, 8, 0)
            }
        };
        match code {
            0 => return Ok(data.iter().flat_map(|v| v.to_le_bytes()).collect()),
            INSUFFICIENT_BUFFER => size = (used as usize).max(size).next_power_of_two() * 2,
            code => return Err(code),
        }
    }
    Err(INSUFFICIENT_BUFFER)
}
