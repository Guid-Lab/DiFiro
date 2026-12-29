//! Reading the directory of this computer when it is a domain controller:
//! LDAP to this computer only, signed in as the current user. Referrals to
//! other computers are not followed and nothing is written.

pub type Read<T> = Result<T, u32>;

/// Name and values of one attribute, as the server gave them.
pub type Attribute = (String, Vec<Vec<u8>>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub dn: String,
    pub attributes: Vec<Attribute>,
}

pub use native::Ldap;

#[cfg(not(windows))]
mod native {
    use super::{Entry, Read};

    pub struct Ldap(());

    impl Ldap {
        pub fn local() -> Read<Self> {
            Err(50)
        }
        pub fn one(&self, _: &str, _: &[&str]) -> Read<Option<Entry>> {
            Err(50)
        }
        pub fn each(
            &self,
            _: &str,
            _: &str,
            _: &[&str],
            _: &mut dyn FnMut(Entry) -> bool,
        ) -> Read<()> {
            Err(50)
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{Attribute, Entry, Read};
    use crate::live_details::function;
    use std::ffi::{CStr, c_void};
    use std::mem::transmute;
    use std::ptr::{null, null_mut};

    type H = *mut c_void;
    type Wide = *const u16;

    const LIBRARY: &str = "wldap32.dll";
    const PORT: u32 = 389;
    const NEGOTIATE: u32 = 0x0486;
    const BASE: u32 = 0;
    const SUBTREE: u32 = 2;
    const PAGE: u32 = 500;
    const SECONDS: i32 = 120;
    const NO_SUCH_OBJECT: u32 = 0x20;
    const NO_RESULTS: u32 = 0x5e;
    const INVALID_DATA: u32 = 13;
    /// Deleted objects, and values removed from linked attributes.
    const CONTROLS: [&str; 2] = ["1.2.840.113556.1.4.417", "1.2.840.113556.1.4.2065"];

    #[repr(C)]
    struct Bytes {
        length: u32,
        data: *const u8,
    }

    /// LDAPControlW
    #[repr(C)]
    struct Control {
        oid: Wide,
        value: Bytes,
        critical: u8,
    }

    /// l_timeval
    #[repr(C)]
    struct Time {
        seconds: i32,
        micro: i32,
    }

    type Free = unsafe extern "C" fn(H) -> u32;
    type Next = unsafe extern "C" fn(H, H) -> H;
    type NextName = unsafe extern "C" fn(H, H, H) -> *mut u16;

    struct Calls {
        unbind: Free,
        message: Free,
        text: unsafe extern "C" fn(*mut u16),
        first: Next,
        next: Next,
        dn: unsafe extern "C" fn(H, H) -> *mut u16,
        first_name: unsafe extern "C" fn(H, H, *mut H) -> *mut u16,
        next_name: NextName,
        element: unsafe extern "C" fn(H, i32),
        values: unsafe extern "C" fn(H, H, Wide) -> *mut *mut Bytes,
        free_values: Free,
        search: unsafe extern "C" fn(
            H,
            Wide,
            u32,
            Wide,
            *const Wide,
            u32,
            *const *const Control,
            H,
            *const Time,
            u32,
            *mut H,
        ) -> u32,
        pages: unsafe extern "C" fn(
            H,
            Wide,
            u32,
            Wide,
            *const Wide,
            u32,
            *const *const Control,
            H,
            u32,
            u32,
            H,
        ) -> H,
        page: unsafe extern "C" fn(H, H, *const Time, u32, *mut u32, *mut H) -> u32,
        end_pages: unsafe extern "C" fn(H, H) -> u32,
        last: unsafe extern "C" fn() -> u32,
        windows: unsafe extern "C" fn(u32) -> u32,
    }

    pub struct Ldap {
        connection: H,
        call: Calls,
    }

    impl Drop for Ldap {
        fn drop(&mut self) {
            // SAFETY: opened by `local`, closed once.
            unsafe { (self.call.unbind)(self.connection) };
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// # Safety
    /// `F` is the documented signature of this export.
    unsafe fn load<F: Copy>(name: &CStr) -> Read<F> {
        const { assert!(size_of::<F>() == size_of::<*const c_void>()) };
        let found = function(LIBRARY, name)?;
        // SAFETY: a function pointer of the same size, stated by the caller.
        Ok(unsafe { std::mem::transmute_copy::<*const c_void, F>(&found) })
    }

    fn calls() -> Read<Calls> {
        // SAFETY: the signatures documented in winldap.h, all __cdecl.
        unsafe {
            Ok(Calls {
                unbind: load(c"ldap_unbind")?,
                message: load(c"ldap_msgfree")?,
                text: load(c"ldap_memfreeW")?,
                first: load(c"ldap_first_entry")?,
                next: load(c"ldap_next_entry")?,
                dn: load(c"ldap_get_dnW")?,
                first_name: load(c"ldap_first_attributeW")?,
                next_name: load(c"ldap_next_attributeW")?,
                element: load(c"ber_free")?,
                values: load(c"ldap_get_values_lenW")?,
                free_values: load(c"ldap_value_free_len")?,
                search: load(c"ldap_search_ext_sW")?,
                pages: load(c"ldap_search_init_pageW")?,
                page: load(c"ldap_get_next_page_s")?,
                end_pages: load(c"ldap_search_abandon_page")?,
                last: load(c"LdapGetLastError")?,
                windows: load(c"LdapMapErrorToWin32")?,
            })
        }
    }

    /// Attribute names as the array of pointers that LDAP reads.
    struct Names {
        _texts: Vec<Vec<u16>>,
        list: Vec<Wide>,
    }

    fn names(all: &[&str]) -> Names {
        let texts: Vec<Vec<u16>> = all.iter().map(|n| wide(n)).collect();
        let list = texts.iter().map(|t| t.as_ptr()).chain([null()]).collect();
        Names {
            _texts: texts,
            list,
        }
    }

    impl Ldap {
        /// Signed in to the directory service of this computer.
        pub fn local() -> Read<Self> {
            type Open = unsafe extern "C" fn(Wide, u32) -> H;
            type Set = unsafe extern "C" fn(H, i32, *const c_void) -> u32;
            type Bind = unsafe extern "C" fn(H, Wide, Wide, u32) -> u32;
            let call = calls()?;
            // SAFETY: the documented signatures of these exports.
            let (open, set, bind) = unsafe {
                (
                    transmute::<*const c_void, Open>(function(LIBRARY, c"ldap_initW")?),
                    transmute::<*const c_void, Set>(function(LIBRARY, c"ldap_set_optionW")?),
                    transmute::<*const c_void, Bind>(function(LIBRARY, c"ldap_bind_sW")?),
                )
            };
            let host = wide("localhost");
            // SAFETY: a text with its zero.
            let connection = unsafe { open(host.as_ptr(), PORT) };
            if connection.is_null() {
                // SAFETY: takes nothing.
                return Err(unsafe { (call.windows)((call.last)()) });
            }
            let ldap = Self { connection, call };
            let (version, on, seconds) = (
                3u32,
                std::ptr::without_provenance::<c_void>(1),
                SECONDS as u32,
            );
            // Protocol 3, exact host name, no referrals, a time limit, and
            // signed and sealed messages.
            let options: [(i32, *const c_void); 6] = [
                (0x11, (&raw const version).cast()),
                (0x98, on),
                (0x08, null()),
                (0x04, (&raw const seconds).cast()),
                (0x95, on),
                (0x96, on),
            ];
            for (option, value) in options {
                // SAFETY: numbers are given by address and switches by value,
                // as documented for each option.
                ldap.check(unsafe { set(connection, option, value) })?;
            }
            // SAFETY: no name and no password mean the current user.
            ldap.check(unsafe { bind(connection, null(), null(), NEGOTIATE) })?;
            Ok(ldap)
        }

        fn check(&self, code: u32) -> Read<()> {
            match code {
                0 => Ok(()),
                // SAFETY: takes a number.
                code => Err(match unsafe { (self.call.windows)(code) } {
                    0 => INVALID_DATA,
                    known => known,
                }),
            }
        }

        fn controls<T>(run: impl FnOnce(*const *const Control) -> T) -> T {
            let oids = CONTROLS.map(wide);
            let controls = oids.each_ref().map(|oid| Control {
                oid: oid.as_ptr(),
                value: Bytes {
                    length: 0,
                    data: null(),
                },
                critical: 0,
            });
            run([&raw const controls[0], &raw const controls[1], null()].as_ptr())
        }

        /// The values of one attribute of `entry`, copied.
        fn values(&self, entry: H, name: Wide) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            // SAFETY: an entry of a live message and the name LDAP gave. The
            // answer is null or a list that ends with a null pointer.
            unsafe {
                let list = (self.call.values)(self.connection, entry, name);
                if list.is_null() {
                    return out;
                }
                let mut at = list;
                while let Some(v) = (*at).as_ref() {
                    out.push(match v.data.is_null() {
                        true => Vec::new(),
                        false => std::slice::from_raw_parts(v.data, v.length as usize).to_vec(),
                    });
                    at = at.add(1);
                }
                (self.call.free_values)(list.cast());
            }
            out
        }

        /// Copies and frees a text that LDAP returned.
        fn text(&self, at: *mut u16) -> String {
            if at.is_null() {
                return String::new();
            }
            // SAFETY: a text with its zero, freed once after it is copied.
            unsafe {
                let mut length = 0;
                while *at.add(length) != 0 {
                    length += 1;
                }
                let out = String::from_utf16_lossy(std::slice::from_raw_parts(at, length));
                (self.call.text)(at);
                out
            }
        }

        fn entry(&self, entry: H) -> Entry {
            let mut attributes: Vec<Attribute> = Vec::new();
            let mut element = null_mut();
            // SAFETY: an entry of a live message; `element` is the place of
            // LDAP in it and is freed without its buffer, as documented.
            unsafe {
                let dn = self.text((self.call.dn)(self.connection, entry));
                let mut name = (self.call.first_name)(self.connection, entry, &mut element);
                while !name.is_null() {
                    let values = self.values(entry, name);
                    attributes.push((self.text(name), values));
                    name = (self.call.next_name)(self.connection, entry, element);
                }
                if !element.is_null() {
                    (self.call.element)(element, 0);
                }
                Entry { dn, attributes }
            }
        }

        /// Gives every entry of `message` to `row` and frees the message.
        fn entries(&self, message: H, row: &mut dyn FnMut(Entry) -> bool) -> bool {
            let mut more = true;
            // SAFETY: a message of this connection, freed once at the end.
            unsafe {
                let mut entry = (self.call.first)(self.connection, message);
                while more && !entry.is_null() {
                    more = row(self.entry(entry));
                    entry = (self.call.next)(self.connection, entry);
                }
                (self.call.message)(message);
            }
            more
        }

        /// One object by its name. None when there is no such object.
        pub fn one(&self, dn: &str, attributes: &[&str]) -> Read<Option<Entry>> {
            let (dn, filter) = (wide(dn), wide("(objectClass=*)"));
            let names = names(attributes);
            let limit = Time {
                seconds: SECONDS,
                micro: 0,
            };
            let mut message = null_mut();
            let code = Self::controls(|controls| {
                // SAFETY: texts with their zeros, lists that end with a null
                // pointer, and a writable pointer.
                unsafe {
                    (self.call.search)(
                        self.connection,
                        dn.as_ptr(),
                        BASE,
                        filter.as_ptr(),
                        names.list.as_ptr(),
                        0,
                        controls,
                        null_mut(),
                        &limit,
                        0,
                        &mut message,
                    )
                }
            });
            let mut out = None;
            if !message.is_null() {
                self.entries(message, &mut |e| {
                    out = Some(e);
                    false
                });
            }
            match code {
                NO_SUCH_OBJECT => Ok(None),
                code => self.check(code).map(|()| out),
            }
        }

        /// Every object below `base` that fits `filter`, page by page, until
        /// `row` returns false.
        pub fn each(
            &self,
            base: &str,
            filter: &str,
            attributes: &[&str],
            row: &mut dyn FnMut(Entry) -> bool,
        ) -> Read<()> {
            let (base, filter) = (wide(base), wide(filter));
            let names = names(attributes);
            Self::controls(|controls| {
                // SAFETY: as in `one`; the texts, names and controls live
                // until the search is closed below.
                let search = unsafe {
                    (self.call.pages)(
                        self.connection,
                        base.as_ptr(),
                        SUBTREE,
                        filter.as_ptr(),
                        names.list.as_ptr(),
                        0,
                        controls,
                        null_mut(),
                        0,
                        0,
                        null_mut(),
                    )
                };
                if search.is_null() {
                    // SAFETY: takes nothing.
                    let code = unsafe { (self.call.last)() };
                    return self.check(code).and(Err(INVALID_DATA));
                }
                let limit = Time {
                    seconds: SECONDS,
                    micro: 0,
                };
                let result = loop {
                    let (mut total, mut message) = (0, null_mut());
                    // SAFETY: a live search and writable places.
                    let code = unsafe {
                        (self.call.page)(
                            self.connection,
                            search,
                            &limit,
                            PAGE,
                            &mut total,
                            &mut message,
                        )
                    };
                    let more = message.is_null() || self.entries(message, row);
                    match code {
                        0 if more => {}
                        0 | NO_RESULTS => break Ok(()),
                        code => break self.check(code),
                    }
                };
                // SAFETY: the search opened above, closed once.
                unsafe { (self.call.end_pages)(self.connection, search) };
                result
            })
        }
    }
}
