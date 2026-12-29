//! UI-42. The registers of a waiting thread, read without stopping it.
use crate::live_details::Read;

/// General registers in the order of the processor: 4 is the stack pointer
/// and 5 the frame pointer. A 32-bit thread has the first eight.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Registers {
    pub ip: u64,
    pub general: [u64; 16],
}

impl Registers {
    /// Whether a thread is still at the same place. The other registers mean
    /// nothing in a thread that waits.
    pub fn same_place(&self, other: &Self) -> bool {
        let kept = [3, 4, 5, 6, 7, 12, 13, 14, 15];
        self.ip == other.ip && kept.iter().all(|r| self.general[*r] == other.general[*r])
    }
}

/// CONTEXT of the two processors: where the flags, ESP or RSP and so on are.
#[cfg_attr(not(windows), allow(dead_code))]
fn registers(context: &[u8], wide: bool) -> Registers {
    let word = |at: usize| {
        let mut out = [0; 8];
        let size = if wide { 8 } else { 4 };
        out[..size].copy_from_slice(&context[at..at + size]);
        u64::from_le_bytes(out)
    };
    let mut out = Registers::default();
    if wide {
        out.ip = word(0xF8);
        for (n, r) in out.general.iter_mut().enumerate() {
            *r = word(0x78 + 8 * n);
        }
    } else {
        out.ip = word(0xB8);
        // EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI
        let places = [0xB0, 0xAC, 0xA8, 0xA4, 0xC4, 0xB4, 0xA0, 0x9C];
        for (r, at) in out.general.iter_mut().zip(places) {
            *r = word(at);
        }
    }
    out
}

pub use native::{Process, Thread};

#[cfg(not(windows))]
mod native {
    use super::{Read, Registers};

    pub struct Process {
        pub created: u64,
        pub wide: bool,
    }
    pub struct Thread(());
    impl Process {
        pub fn open(_: u32) -> Read<Self> {
            Err(50)
        }
        pub fn thread(&self, _: u32) -> Read<Thread> {
            Err(50)
        }
    }
    impl Thread {
        pub fn registers(&self) -> Read<Registers> {
            Err(50)
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{Read, Registers};
    use crate::live_details::{OpenThread, function, machine, open, owner, same_width, wow};
    use crate::live_processes::{Handle, last};
    use std::ffi::c_void;
    use std::mem::transmute;

    const WORD: usize = size_of::<usize>();
    const NOT_SUPPORTED: u32 = 50;
    const ARM64: u16 = 0xAA64;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetThreadContext(thread: *mut c_void, context: *mut c_void) -> i32;
    }

    pub struct Process {
        pid: u32,
        pub created: u64,
        /// 64-bit code. Of a 32-bit process only its 32-bit stacks are read.
        pub wide: bool,
        other: bool,
    }

    pub struct Thread {
        handle: Handle,
        wide: bool,
        other: bool,
    }

    /// CONTEXT is 1232 bytes on x64 and 716 bytes on x86.
    #[repr(C, align(16))]
    struct Context([u8; 1232]);

    impl Process {
        pub fn open(pid: u32) -> Read<Self> {
            let (process, created) = open(pid, 0x400)?;
            same_width(&process)?;
            if machine(process.0)?.1 == ARM64 {
                return Err(NOT_SUPPORTED);
            }
            let other = WORD == 8 && wow(process.0)?;
            Ok(Self {
                pid,
                created,
                wide: WORD == 8 && !other,
                other,
            })
        }

        /// Opened to read the registers. Without the right to suspend.
        pub fn thread(&self, tid: u32) -> Read<Thread> {
            // SAFETY: THREAD_GET_CONTEXT and THREAD_QUERY_INFORMATION.
            let raw = unsafe { OpenThread(0x48, 0, tid) };
            if raw.is_null() {
                return Err(last());
            }
            let handle = Handle(raw);
            // A thread ID can be used again.
            if owner(&handle)?.0 != self.pid {
                return Err(87);
            }
            Ok(Thread {
                handle,
                wide: self.wide,
                other: self.other,
            })
        }
    }

    impl Thread {
        pub fn registers(&self) -> Read<Registers> {
            let mut context = Context([0; 1232]);
            // CONTEXT_CONTROL and CONTEXT_INTEGER of the processor.
            let (at, flags) = if self.wide {
                (0x30, 0x10_0003u32)
            } else {
                (0, 0x1_0003)
            };
            context.0[at..at + 4].copy_from_slice(&flags.to_le_bytes());
            let out = context.0.as_mut_ptr().cast();
            let ok = if self.other {
                let call = function("kernel32.dll", c"Wow64GetThreadContext")?;
                // SAFETY: the documented signature of this export.
                let call: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                    unsafe { transmute(call) };
                // SAFETY: a live thread and a buffer larger than WOW64_CONTEXT.
                unsafe { call(self.handle.0, out) }
            } else {
                // SAFETY: a live thread and an aligned buffer of CONTEXT size.
                unsafe { GetThreadContext(self.handle.0, out) }
            };
            match ok {
                0 => Err(last()),
                _ => Ok(super::registers(&context.0, self.wide)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_contexts_give_the_same_order() {
        let mut b = vec![0u8; 1232];
        for (at, value) in [(0xF8usize, 1u64), (0x98, 2), (0xA0, 3), (0xF0, 4)] {
            b[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let r = registers(&b, true);
        assert_eq!(
            (r.ip, r.general[4], r.general[5], r.general[15]),
            (1, 2, 3, 4)
        );

        let mut b = vec![0u8; 716];
        for (at, value) in [(0xB8usize, 1u32), (0xC4, 2), (0xB4, 3), (0x9C, 4)] {
            b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let r = registers(&b, false);
        assert_eq!(
            (r.ip, r.general[4], r.general[5], r.general[7]),
            (1, 2, 3, 4)
        );
        let mut moved = r;
        moved.general[0] = 9;
        assert!(r.same_place(&moved));
        moved.general[4] = 9;
        assert!(!r.same_place(&moved));
    }
}
