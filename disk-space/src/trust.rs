//! UI-27. Publisher of a program file as Windows itself judges it: the embedded
//! signature first, then the catalogs of this computer. Nothing leaves the computer.
use crate::{compat, live_processes::last};
use std::{
    ffi::c_void,
    fs, io,
    io::Seek,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr::{null, null_mut},
};

type H = *mut c_void;
type Guid = [u32; 4];
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetLastError(code: u32);
}
/// Code of CryptCATAdminEnumCatalogFromHash when no catalog holds the hash.
const ERROR_NOT_FOUND: u32 = 1168;
const BAD_LENGTH: u32 = 24;
const CERT_SIMPLE_NAME: u32 = 4;
const MAX_CATALOGS: usize = 16;
const MAX_CATALOG_UNITS: usize = 260;
const MAX_SIGNER_UNITS: usize = 512;
/// WTD_REVOCATION_CHECK_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL: no network traffic.
const PROVIDER_FLAGS: u32 = 0x1010;
/// The file has no signature, or its format cannot hold one.
const NO_SIGNATURE: [u32; 3] = [0x800B_0100, 0x800B_0003, 0x800B_0001];
/// WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11D0-8CC2-00C04FC295EE}
const GENERIC_VERIFY_V2: Guid = [0x00AA_C56B, 0x11D0_CD44, 0xC000_C28C, 0xEE95_C24F];
/// DRIVER_ACTION_VERIFY {F750E6C3-38EE-11D1-85E5-00C04FC295EE}
const DRIVER_ACTION_VERIFY: Guid = [0xF750_E6C3, 0x11D1_38EE, 0xC000_E585, 0xEE95_C24F];

/// The verdict of Windows about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// 0 when Windows trusts the signature. `None` when the file has none.
    pub verdict: Option<u32>,
    pub signer: Option<String>,
    /// The catalog that holds the signature. `None` for an embedded one.
    pub catalog: Option<String>,
}

pub struct Checker(Trust);
impl Checker {
    pub fn new() -> io::Result<Self> {
        Trust::load().map(Self)
    }
    pub fn check(&self, path: &str) -> io::Result<Signature> {
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        let mut file = fs::OpenOptions::new().read(true).share_mode(7).open(path)?;
        let wide = zero(path);
        let subject = FileInfo {
            size: size_of::<FileInfo>() as u32,
            path: wide.as_ptr(),
            file: file.as_raw_handle(),
            subject: null(),
        };
        // WTD_CHOICE_FILE
        let (verdict, signer) = self.0.judge(1, (&raw const subject).cast());
        if !NO_SIGNATURE.contains(&verdict) {
            return Ok(Signature {
                verdict: Some(verdict),
                signer,
                catalog: None,
            });
        }
        match self.0.catalog(&wide, &mut file)? {
            Catalog::Absent => Ok(Signature {
                verdict: None,
                signer: None,
                catalog: None,
            }),
            Catalog::Found((path, verdict, signer)) => Ok(Signature {
                verdict: Some(verdict),
                signer,
                catalog: Some(String::from_utf16_lossy(&path)),
            }),
            Catalog::Failed(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

fn zero(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// WINTRUST_FILE_INFO
#[repr(C)]
struct FileInfo {
    size: u32,
    path: *const u16,
    file: H,
    subject: *const Guid,
}
/// WINTRUST_CATALOG_INFO
#[repr(C)]
struct CatalogInfo {
    size: u32,
    version: u32,
    catalog: *const u16,
    tag: *const u16,
    path: *const u16,
    file: H,
    hash: *const u8,
    hash_size: u32,
    context: *const c_void,
    admin: H,
}
/// WINTRUST_DATA
#[repr(C)]
struct TrustData {
    size: u32,
    policy: H,
    sip: H,
    ui: u32,
    revocation: u32,
    choice: u32,
    subject: *const c_void,
    action: u32,
    state: H,
    url: *const u16,
    flags: u32,
    context: u32,
    settings: H,
}
/// The head of CRYPT_PROVIDER_CERT
#[repr(C)]
struct ProviderCert {
    size: u32,
    cert: *const CertContext,
}
/// CERT_CONTEXT
#[repr(C)]
struct CertContext {
    encoding: u32,
    raw: *const u8,
    size: u32,
    info: *const c_void,
    store: H,
}
/// CATALOG_INFO
#[repr(C)]
struct CatalogFile {
    size: u32,
    path: [u16; MAX_CATALOG_UNITS],
}
#[cfg(target_pointer_width = "32")]
const _: () = assert!(
    size_of::<FileInfo>() == 16
        && size_of::<CatalogInfo>() == 40
        && size_of::<TrustData>() == 52
        && size_of::<CertContext>() == 20
        && size_of::<CatalogFile>() == 524
);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(
    size_of::<FileInfo>() == 32
        && size_of::<CatalogInfo>() == 72
        && size_of::<TrustData>() == 88
        && size_of::<CertContext>() == 40
        && size_of::<CatalogFile>() == 524
);

type Verify = unsafe extern "system" fn(H, *const Guid, *mut TrustData) -> u32;
type FromState = unsafe extern "system" fn(H) -> H;
type SignerAt = unsafe extern "system" fn(H, u32, i32, u32) -> H;
type CertAt = unsafe extern "system" fn(H, u32) -> *const ProviderCert;
type Acquire =
    unsafe extern "system" fn(*mut H, *const Guid, *const u16, *const c_void, u32) -> i32;
type Release = unsafe extern "system" fn(H, u32) -> i32;
type CalcHash = unsafe extern "system" fn(H, H, *mut u32, *mut u8, u32) -> i32;
type AcquireOld = unsafe extern "system" fn(*mut H, *const Guid, u32) -> i32;
type CalcHashOld = unsafe extern "system" fn(H, *mut u32, *mut u8, u32) -> i32;
type Enum = unsafe extern "system" fn(H, *const u8, u32, u32, *mut H) -> H;
type ReleaseCatalog = unsafe extern "system" fn(H, H, u32) -> i32;
type Info = unsafe extern "system" fn(H, *mut CatalogFile, u32) -> i32;
type Name =
    unsafe extern "system" fn(*const CertContext, u32, u32, *const c_void, *mut u16, u32) -> u32;

/// How this Windows opens its catalogs and hashes a file for them.
enum Hashing {
    /// Any algorithm, Windows 8 and later.
    Named(Acquire, CalcHash),
    /// SHA-1 only.
    Sha1(AcquireOld, CalcHashOld),
}

struct Trust {
    verify: Verify,
    from_state: FromState,
    signer: SignerAt,
    cert: CertAt,
    hashing: Hashing,
    release: Release,
    find: Enum,
    release_catalog: ReleaseCatalog,
    info: Info,
    name: Name,
}
fn library(name: &str) -> io::Result<impl Fn(&std::ffi::CStr) -> io::Result<H>> {
    let module = compat::library(name);
    if module.is_null() {
        let e = io::Error::last_os_error();
        return Err(io::Error::other(format!("System32\\{name}: {e}")));
    }
    let name = name.to_owned();
    Ok(move |function: &std::ffi::CStr| {
        let at = compat::export(module, function).cast_mut();
        if at.is_null() {
            return Err(io::Error::other(format!("{name} without {function:?}")));
        }
        Ok(at)
    })
}
impl Trust {
    fn load() -> io::Result<Self> {
        let (trust, crypt) = (library("wintrust.dll")?, library("crypt32.dll")?);
        // SAFETY: the signatures follow the documentation of wintrust.h, mscat.h, wincrypt.h.
        unsafe {
            use std::mem::transmute;
            Ok(Self {
                verify: transmute::<H, Verify>(trust(c"WinVerifyTrust")?),
                from_state: transmute::<H, FromState>(trust(c"WTHelperProvDataFromStateData")?),
                signer: transmute::<H, SignerAt>(trust(c"WTHelperGetProvSignerFromChain")?),
                cert: transmute::<H, CertAt>(trust(c"WTHelperGetProvCertFromChain")?),
                hashing: match (
                    trust(c"CryptCATAdminAcquireContext2"),
                    trust(c"CryptCATAdminCalcHashFromFileHandle2"),
                ) {
                    (Ok(acquire), Ok(hash)) => Hashing::Named(
                        transmute::<H, Acquire>(acquire),
                        transmute::<H, CalcHash>(hash),
                    ),
                    _ => Hashing::Sha1(
                        transmute::<H, AcquireOld>(trust(c"CryptCATAdminAcquireContext")?),
                        transmute::<H, CalcHashOld>(trust(c"CryptCATAdminCalcHashFromFileHandle")?),
                    ),
                },
                release: transmute::<H, Release>(trust(c"CryptCATAdminReleaseContext")?),
                find: transmute::<H, Enum>(trust(c"CryptCATAdminEnumCatalogFromHash")?),
                release_catalog: transmute::<H, ReleaseCatalog>(trust(
                    c"CryptCATAdminReleaseCatalogContext",
                )?),
                info: transmute::<H, Info>(trust(c"CryptCATCatalogInfoFromContext")?),
                name: transmute::<H, Name>(crypt(c"CertGetNameStringW")?),
            })
        }
    }
    /// The size of a structure whose last pointer came with Windows 8.
    fn sized<T>(&self) -> u32 {
        let last = match self.hashing {
            Hashing::Named(..) => 0,
            Hashing::Sha1(..) => size_of::<H>(),
        };
        (size_of::<T>() - last) as u32
    }
    /// The verdict of Windows and the first signer, also of a rejected signature.
    fn judge(&self, choice: u32, subject: *const c_void) -> (u32, Option<Signer>) {
        let mut data = TrustData {
            size: self.sized::<TrustData>(),
            policy: null_mut(),
            sip: null_mut(),
            // WTD_UI_NONE, WTD_REVOKE_NONE
            ui: 2,
            revocation: 0,
            choice,
            subject,
            // WTD_STATEACTION_VERIFY
            action: 1,
            state: null_mut(),
            url: null(),
            flags: PROVIDER_FLAGS,
            context: 0,
            settings: null_mut(),
        };
        // INVALID_HANDLE_VALUE: no window may appear.
        let window = usize::MAX as H;
        // SAFETY: the structure and its subject live over both calls. The state is read
        // between them and closed once, also after a rejection.
        unsafe {
            let verdict = (self.verify)(window, &GENERIC_VERIFY_V2, &mut data);
            let signer = self.signer(data.state);
            data.action = 2;
            (self.verify)(window, &GENERIC_VERIFY_V2, &mut data);
            (verdict, signer)
        }
    }
    /// # Safety
    /// `state` is NULL or an open state of WinVerifyTrust.
    unsafe fn signer(&self, state: H) -> Option<Signer> {
        if state.is_null() {
            return None;
        }
        // SAFETY: every returned pointer belongs to the open state and is checked for NULL.
        unsafe {
            let provider = (self.from_state)(state);
            if provider.is_null() {
                return None;
            }
            let signer = (self.signer)(provider, 0, 0, 0);
            if signer.is_null() {
                return None;
            }
            let held = (self.cert)(signer, 0).as_ref()?;
            let cert = held.cert.as_ref()?;
            if cert.raw.is_null() || cert.size == 0 {
                return None;
            }
            let mut name = vec![0u16; MAX_SIGNER_UNITS + 2];
            let used = (self.name)(
                cert,
                CERT_SIMPLE_NAME,
                0,
                null(),
                name.as_mut_ptr(),
                name.len() as u32,
            ) as usize;
            // The count includes the closing NUL. A longer name, or one with NUL inside,
            // stays empty instead of being shortened in silence.
            name.truncate(used.saturating_sub(1));
            if name.len() > MAX_SIGNER_UNITS || name.contains(&0) {
                name.clear();
            }
            let name = String::from_utf16_lossy(&name);
            (!name.is_empty()).then_some(name)
        }
    }
    /// Catalogs of the station for the hash that Windows itself computes over the file.
    fn catalog(&self, path: &[u16], file: &mut fs::File) -> io::Result<Catalog> {
        let mut rejected = None;
        let mut tried = 0;
        // The second pass covers older catalogs, which hold SHA-1 only.
        let algorithms: &[&str] = match self.hashing {
            Hashing::Named(..) => &["SHA256", "SHA1"],
            Hashing::Sha1(..) => &["SHA1"],
        };
        for algorithm in algorithms {
            let mut admin = null_mut();
            let name = zero(algorithm);
            // SAFETY: a valid out pointer, a static identifier, a NUL-terminated name.
            let ok = unsafe {
                match self.hashing {
                    Hashing::Named(acquire, _) => {
                        acquire(&mut admin, &DRIVER_ACTION_VERIFY, name.as_ptr(), null(), 0)
                    }
                    Hashing::Sha1(acquire, _) => acquire(&mut admin, &DRIVER_ACTION_VERIFY, 0),
                }
            };
            if ok == 0 || admin.is_null() {
                return Ok(Catalog::Failed(last()));
            }
            let admin = Admin { api: self, admin };
            file.rewind()?;
            let (mut hash, mut size) = ([0u8; 64], 64u32);
            // SAFETY: an open context, an open file and a buffer of the given size.
            let (handle, out) = (file.as_raw_handle(), hash.as_mut_ptr());
            let ok = unsafe {
                match self.hashing {
                    Hashing::Named(_, hash) => hash(admin.admin, handle, &mut size, out, 0),
                    Hashing::Sha1(_, hash) => hash(handle, &mut size, out, 0),
                }
            };
            if ok == 0 || !matches!(size, 20 | 32) {
                return Ok(Catalog::Failed(last()));
            }
            let hash = &hash[..size as usize];
            let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
            let tag = zero(&tag);
            let mut found = Held {
                admin: &admin,
                catalog: null_mut(),
            };
            loop {
                if tried == MAX_CATALOGS {
                    return Ok(Catalog::Failed(BAD_LENGTH));
                }
                let mut previous = found.catalog;
                // SAFETY: the context and the hash are valid. The call takes over and frees
                // the previous catalog, so the guard forgets it first.
                found.catalog = null_mut();
                let next = unsafe {
                    SetLastError(0);
                    (self.find)(admin.admin, hash.as_ptr(), size, 0, &mut previous)
                };
                if next.is_null() {
                    match last() {
                        ERROR_NOT_FOUND => break,
                        code => return Ok(Catalog::Failed(code)),
                    }
                }
                found.catalog = next;
                tried += 1;
                let mut info = CatalogFile {
                    size: size_of::<CatalogFile>() as u32,
                    path: [0; MAX_CATALOG_UNITS],
                };
                // SAFETY: a held catalog and a structure with its size set.
                if unsafe { (self.info)(next, &mut info, 0) } == 0 {
                    return Ok(Catalog::Failed(last()));
                }
                let end = info.path.iter().position(|&u| u == 0);
                let Some(end @ 1..) = end else {
                    return Ok(Catalog::Failed(BAD_LENGTH));
                };
                file.rewind()?;
                let subject = CatalogInfo {
                    size: self.sized::<CatalogInfo>(),
                    version: 0,
                    catalog: info.path.as_ptr(),
                    tag: tag.as_ptr(),
                    path: path.as_ptr(),
                    file: file.as_raw_handle(),
                    hash: hash.as_ptr(),
                    hash_size: size,
                    context: null(),
                    admin: admin.admin,
                };
                // WTD_CHOICE_CATALOG
                let (verdict, signer) = self.judge(2, (&raw const subject).cast());
                let one = (info.path[..end].to_vec(), verdict, signer);
                if verdict == 0 {
                    return Ok(Catalog::Found(one));
                }
                rejected.get_or_insert(one);
            }
        }
        Ok(rejected.map_or(Catalog::Absent, Catalog::Found))
    }
}
struct Admin<'a> {
    api: &'a Trust,
    admin: H,
}
impl Drop for Admin<'_> {
    fn drop(&mut self) {
        // SAFETY: an owned context, released once and after its catalogs.
        unsafe { (self.api.release)(self.admin, 0) };
    }
}
struct Held<'a> {
    admin: &'a Admin<'a>,
    catalog: H,
}
impl Drop for Held<'_> {
    fn drop(&mut self) {
        if !self.catalog.is_null() {
            // SAFETY: an owned catalog of a context that is still open.
            unsafe {
                (self.admin.api.release_catalog)(self.admin.admin, self.catalog, 0);
            }
        }
    }
}
type Signer = String;
enum Catalog {
    Absent,
    Found((Vec<u16>, u32, Option<Signer>)),
    Failed(u32),
}
