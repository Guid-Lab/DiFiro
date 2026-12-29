//! UI-27. Device identifiers and properties of the configuration manager,
//! also of devices that are no longer connected. Read only.

use crate::registry::{Key, Root};

#[repr(C)]
struct PropKey {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
    pid: u32,
}

#[cfg_attr(
    target_arch = "x86",
    link(
        name = "cfgmgr32",
        kind = "raw-dylib",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "cfgmgr32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CM_Get_Device_ID_List_SizeW(len: *mut u32, filter: *const u16, flags: u32) -> u32;
    fn CM_Get_Device_ID_ListW(filter: *const u16, out: *mut u16, len: u32, flags: u32) -> u32;
    fn CM_Locate_DevNodeW(node: *mut u32, id: *const u16, flags: u32) -> u32;
}

unsafe extern "system" {
    fn CM_Get_DevNode_PropertyW(
        node: u32,
        key: *const PropKey,
        kind: *mut u32,
        out: *mut u8,
        size: *mut u32,
        flags: u32,
    ) -> u32;
}

const FILTER_ENUMERATOR: u32 = 1;
const LOCATE_PHANTOM: u32 = 1;
const TYPE_STRING: u32 = 0x12;
const TYPE_FILETIME: u32 = 0x10;

const fn dates(pid: u32) -> PropKey {
    PropKey {
        data1: 0x83da_6326,
        data2: 0x97a6,
        data3: 0x4088,
        data4: [0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29],
        pid,
    }
}
const fn device(pid: u32) -> PropKey {
    PropKey {
        data1: 0xa45c_254e,
        data2: 0xdf1c,
        data3: 0x4efd,
        data4: [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
        pid,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub connected: bool,
    pub description: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub service: Option<String>,
    pub class: Option<String>,
    pub location: Option<String>,
    pub installed: Option<u64>,
    pub first_installed: Option<u64>,
    pub last_arrival: Option<u64>,
    pub last_removal: Option<u64>,
}

fn property(node: u32, key: &PropKey, wanted: u32) -> Option<Vec<u8>> {
    let mut out = vec![0u8; 2048];
    let (mut kind, mut size) = (0, out.len() as u32);
    // SAFETY: out is writable for size bytes; the key lives through the call.
    let code =
        unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, out.as_mut_ptr(), &mut size, 0) };
    if code != 0 || kind != wanted || size as usize > out.len() {
        return None;
    }
    out.truncate(size as usize);
    Some(out)
}

fn text(node: u32, pid: u32) -> Option<String> {
    let bytes = property(node, &device(pid), TYPE_STRING)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units)).filter(|s| !s.is_empty())
}

fn time(node: u32, pid: u32) -> Option<u64> {
    let bytes = property(node, &dates(pid), TYPE_FILETIME)?;
    Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)).filter(|t| *t != 0)
}

/// An empty list when nothing of this kind was ever connected. Windows XP
/// names a missing enumerator CR_REGISTRY_ERROR, which can also be a failure.
fn none(enumerator: &str, code: u32) -> Result<Vec<Device>, u32> {
    const CR_REGISTRY_ERROR: u32 = 0x1D;
    let absent = || {
        let path = format!(r"SYSTEM\CurrentControlSet\Enum\{enumerator}");
        Key::open(Root::LocalMachine, &path).err() == Some(2)
    };
    match code {
        0x0D | 0x25 => Ok(Vec::new()),
        CR_REGISTRY_ERROR if absent() => Ok(Vec::new()),
        code => Err(code),
    }
}

/// Devices of one enumerator, such as USBSTOR. The error is a CONFIGRET.
pub fn devices(enumerator: &str) -> Result<Vec<Device>, u32> {
    let filter: Vec<u16> = enumerator.encode_utf16().chain([0]).collect();
    let mut len = 0;
    // SAFETY: terminated filter and a valid output.
    match unsafe { CM_Get_Device_ID_List_SizeW(&mut len, filter.as_ptr(), FILTER_ENUMERATOR) } {
        0 => (),
        code => return none(enumerator, code),
    }
    let mut out = vec![0u16; (len as usize).clamp(2, 1 << 22)];
    // SAFETY: out is writable for its length in units.
    match unsafe {
        CM_Get_Device_ID_ListW(
            filter.as_ptr(),
            out.as_mut_ptr(),
            out.len() as u32,
            FILTER_ENUMERATOR,
        )
    } {
        0 => (),
        code => return none(enumerator, code),
    }
    let mut all = Vec::new();
    for id in out.split(|u| *u == 0).filter(|id| !id.is_empty()) {
        let name: Vec<u16> = id.iter().copied().chain([0]).collect();
        let mut found = Device {
            id: String::from_utf16_lossy(id),
            ..Default::default()
        };
        let mut node = 0;
        // SAFETY: valid output and a terminated identifier.
        found.connected = unsafe { CM_Locate_DevNodeW(&mut node, name.as_ptr(), 0) } == 0;
        // SAFETY: as above.
        if found.connected
            || unsafe { CM_Locate_DevNodeW(&mut node, name.as_ptr(), LOCATE_PHANTOM) } == 0
        {
            found.description = text(node, 2);
            found.service = text(node, 6);
            found.class = text(node, 9);
            found.manufacturer = text(node, 13);
            found.friendly_name = text(node, 14);
            found.location = text(node, 15);
            found.installed = time(node, 100);
            found.first_installed = time(node, 101);
            found.last_arrival = time(node, 102);
            found.last_removal = time(node, 103);
        }
        all.push(found);
    }
    Ok(all)
}
