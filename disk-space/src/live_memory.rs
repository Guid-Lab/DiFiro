//! UI-39. The memory of one process, read for a comparison with its files.
//! Nothing is written to the process.
pub use native::{Space, command_line};

#[cfg(not(windows))]
mod native {
    use crate::live_details::Read;

    pub fn command_line(_: u32) -> Read<(u64, String)> {
        Err(50)
    }

    pub struct Space {
        pub created: u64,
    }
    impl Space {
        pub fn open(_: u32) -> Read<Self> {
            Err(50)
        }
        pub fn read(&self, _: u64, _: &mut [u8]) -> Read<()> {
            Err(50)
        }
        pub fn own(&self, _: u64, _: usize) -> Read<Vec<bool>> {
            Err(50)
        }
        pub fn main_image(&self) -> Read<u64> {
            Err(50)
        }
        pub fn environment(&self) -> Read<u64> {
            Err(50)
        }
        pub fn blocks(&self) -> Read<[u64; 2]> {
            Err(50)
        }
    }
}

#[cfg(windows)]
mod native {
    use crate::live_details::{
        NtQueryVirtualMemory, Read, error, information, open, same_width, wow,
    };
    use crate::live_processes::{Handle, last};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    const WORD: usize = size_of::<usize>();
    const PARTIAL: u32 = 299;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReadProcessMemory(
            process: *mut c_void,
            at: *const c_void,
            out: *mut c_void,
            size: usize,
            read: *mut usize,
        ) -> i32;
    }

    /// The start time and the command line of one process. It can hold
    /// passwords, so a caller asks for it only when the user does.
    pub fn command_line(pid: u32) -> Read<(u64, String)> {
        match crate::process_names::command_line(pid) {
            // Windows before 8.1 does not know the question.
            (_, Err(1 | 50 | 87)) => {
                let space = Space::open(pid)?;
                Ok((space.created, space.command_line()?))
            }
            (created, text) => Ok((created, text?)),
        }
    }

    pub struct Space {
        process: Handle,
        pub created: u64,
    }

    impl Space {
        /// Opened with the rights to query and to read, not to write.
        pub fn open(pid: u32) -> Read<Self> {
            let (process, created) = open(pid, 0x410)?;
            same_width(&process)?;
            Ok(Self { process, created })
        }

        /// Fills `out` or fails.
        pub fn read(&self, at: u64, out: &mut [u8]) -> Read<()> {
            let at = usize::try_from(at).map_err(|_| 87u32)?;
            let mut got = 0;
            // SAFETY: a live handle and a writable buffer of this size.
            let ok = unsafe {
                ReadProcessMemory(
                    self.process.0,
                    at as _,
                    out.as_mut_ptr().cast(),
                    out.len(),
                    &mut got,
                )
            };
            match ok {
                0 => Err(last()),
                _ if got != out.len() => Err(PARTIAL),
                _ => Ok(()),
            }
        }

        /// Which pages of a mapped file can differ from it: those that the
        /// process does not share. Older systems do not tell.
        pub fn own(&self, at: u64, pages: usize) -> Read<Vec<bool>> {
            let at = usize::try_from(at).map_err(|_| 87u32)?;
            // PSAPI_WORKING_SET_EX_INFORMATION
            let mut list: Vec<[usize; 2]> = (0..pages).map(|n| [at + n * 4096, 0]).collect();
            // SAFETY: MemoryWorkingSetExInformation fills the pairs in place.
            let status = unsafe {
                NtQueryVirtualMemory(
                    self.process.0,
                    null(),
                    4,
                    list.as_mut_ptr().cast(),
                    size_of_val(&list[..]),
                    null_mut(),
                )
            };
            if status < 0 {
                return Err(error(status));
            }
            // The Shared bit has the same place in valid and other pages.
            Ok(list.iter().map(|[_, flags]| flags & 0x8000 == 0).collect())
        }

        /// The address that the process has for its main program.
        pub fn main_image(&self) -> Read<u64> {
            // PROCESS_BASIC_INFORMATION and the ImageBaseAddress of the PEB.
            let peb = information(self.process.0, 0, 6 * WORD)?
                .word(WORD)
                .filter(|at| *at != 0)
                .ok_or(50u32)?;
            let mut at = [0u8; WORD];
            self.read((peb + 2 * WORD) as u64, &mut at)?;
            Ok(usize::from_le_bytes(at) as u64)
        }

        /// The PEB, and the 32-bit PEB of a 32-bit process on 64-bit
        /// Windows or 0.
        pub fn blocks(&self) -> Read<[u64; 2]> {
            let block = |class, size, at| {
                let found = information(self.process.0, class, size)?.word(at);
                found.map(|at| at as u64).ok_or(50u32)
            };
            let old = match WORD {
                8 if wow(self.process.0)? => block(26, WORD, 0)?,
                _ => 0,
            };
            Ok([block(0, 6 * WORD, WORD)?, old])
        }

        /// The address of the start parameters or 0, with the size of an
        /// address in them. A 32-bit program on 64-bit Windows uses its
        /// 32-bit blocks.
        fn parameters(&self) -> Read<(u64, usize)> {
            let (peb, size, step) = match self.blocks()? {
                [own, 0] if WORD == 8 => (own, 8, 0x20),
                [own, 0] => (own, 4, 0x10),
                [_, old] => (old, 4, 0x10),
            };
            Ok((
                if peb == 0 {
                    0
                } else {
                    self.address(peb + step, size)?
                },
                size,
            ))
        }

        fn address(&self, at: u64, size: usize) -> Read<u64> {
            let mut next = [0u8; 8];
            self.read(at, &mut next[..size])?;
            Ok(u64::from_le_bytes(next))
        }

        /// The address of the environment variables, or 0 without them.
        pub fn environment(&self) -> Read<u64> {
            match self.parameters()? {
                (0, _) => Ok(0),
                (at, size) => self.address(at + if size == 8 { 0x80 } else { 0x48 }, size),
            }
        }

        /// The command line as the start parameters hold it now.
        fn command_line(&self) -> Read<String> {
            let (at, size) = self.parameters()?;
            if at == 0 {
                return Err(13);
            }
            // UNICODE_STRING: the length in bytes, then the address.
            let at = at + if size == 8 { 0x70 } else { 0x40 };
            let mut length = [0u8; 2];
            self.read(at, &mut length)?;
            let mut text = vec![0u8; usize::from(u16::from_le_bytes(length))];
            if text.is_empty() {
                return Ok(String::new());
            }
            self.read(self.address(at + size as u64, size)?, &mut text)?;
            let units: Vec<u16> = text
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Ok(String::from_utf16_lossy(&units))
        }
    }
}
