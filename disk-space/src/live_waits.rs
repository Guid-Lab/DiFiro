//! UI-44. What a thread waits for and who holds it, as Windows traces it.
//! The threads are neither stopped nor changed.
use crate::live_details::Read;

/// WAITCHAIN_NODE_INFO: type, state and either an object or a thread.
#[cfg_attr(not(windows), allow(dead_code))]
const NODE: usize = 280;
/// WCT_MAX_NODE_COUNT
#[cfg_attr(not(windows), allow(dead_code))]
const MOST: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// WCT_OBJECT_TYPE other than a thread, WCT_OBJECT_STATUS, name.
    Object { kind: u32, state: u32, name: String },
    /// The thread ID is 0 where Windows knows only the process.
    Thread { state: u32, pid: u32, tid: u32 },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chain {
    pub nodes: Vec<Node>,
    pub deadlock: bool,
    /// Longer than Windows tells.
    pub cut: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn nodes(data: &[u8], count: usize) -> Vec<Node> {
    let word = |at: &[u8], n: usize| {
        u32::from_le_bytes(at[4 * n..4 * n + 4].try_into().unwrap_or_default())
    };
    data.as_chunks::<NODE>()
        .0
        .iter()
        .take(count.min(MOST))
        .map(|node| match (word(node, 0), word(node, 1)) {
            (8, state) => Node::Thread {
                state,
                pid: word(node, 2),
                tid: word(node, 3),
            },
            (kind, state) => {
                let name = node[8..264].as_chunks::<2>().0;
                let name = name.iter().map(|c| u16::from_le_bytes(*c));
                let name: Vec<u16> = name.take_while(|c| *c != 0).collect();
                Node::Object {
                    kind,
                    state,
                    name: String::from_utf16_lossy(&name),
                }
            }
        })
        .collect()
}

pub use native::Tracer;

#[cfg(not(windows))]
mod native {
    use super::{Chain, Read};

    pub struct Tracer(());
    impl Tracer {
        pub fn open() -> Read<Self> {
            Err(50)
        }
        pub fn chain(&self, _: u32) -> Read<Chain> {
            Err(50)
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{Chain, MOST, NODE, Read, nodes};
    use crate::live_details::function;
    use crate::live_processes::last;
    use std::ffi::c_void;
    use std::mem::transmute;
    use std::ptr::null;

    const INVALID_PARAMETER: u32 = 87;
    const MORE_DATA: u32 = 234;
    const TOO_MANY_THREADS: u32 = 565;
    /// Other processes too, also through COM and critical sections.
    const ALL: u32 = 7;

    type Open = unsafe extern "system" fn(u32, *const c_void) -> *mut c_void;
    type Ask = unsafe extern "system" fn(
        *mut c_void,
        usize,
        u32,
        u32,
        *mut u32,
        *mut c_void,
        *mut i32,
    ) -> i32;
    type Close = unsafe extern "system" fn(*mut c_void);

    pub struct Tracer {
        session: *mut c_void,
        ask: Ask,
        close: Close,
    }

    impl Tracer {
        /// Not available before Windows Vista.
        pub fn open() -> Read<Self> {
            let open = function("advapi32.dll", c"OpenThreadWaitChainSession")?;
            let ask = function("advapi32.dll", c"GetThreadWaitChain")?;
            let close = function("advapi32.dll", c"CloseThreadWaitChainSession")?;
            // SAFETY: the documented signatures of these exports.
            let (open, ask, close) = unsafe {
                (
                    transmute::<*const c_void, Open>(open),
                    transmute::<*const c_void, Ask>(ask),
                    transmute::<*const c_void, Close>(close),
                )
            };
            Self::know_com();
            // SAFETY: a session that answers at once needs no callback.
            let session = unsafe { open(0, null()) };
            if session.is_null() {
                return Err(last());
            }
            Ok(Self {
                session,
                ask,
                close,
            })
        }

        /// Without these two functions Windows does not tell who a COM call waits for.
        fn know_com() {
            let found = (
                function("advapi32.dll", c"RegisterWaitChainCOMCallback"),
                function("ole32.dll", c"CoGetCallState"),
                function("ole32.dll", c"CoGetActivationState"),
            );
            if let (Ok(register), Ok(call), Ok(activation)) = found {
                // SAFETY: the documented signature, given the documented functions.
                unsafe {
                    transmute::<
                        *const c_void,
                        unsafe extern "system" fn(*const c_void, *const c_void),
                    >(register)(call, activation);
                }
            }
        }

        pub fn chain(&self, tid: u32) -> Read<Chain> {
            let mut data = [0u64; MOST * NODE / 8];
            let (mut count, mut cycle) = (MOST as u32, 0);
            // SAFETY: a live session and a writable array of `count` nodes.
            let done = unsafe {
                (self.ask)(
                    self.session,
                    0,
                    ALL,
                    tid,
                    &mut count,
                    data.as_mut_ptr().cast(),
                    &mut cycle,
                )
            };
            let cut = match (done, if done == 0 { last() } else { 0 }) {
                (0, MORE_DATA | TOO_MANY_THREADS) => true,
                (0, 0) => return Err(INVALID_PARAMETER),
                (0, code) => return Err(code),
                _ => false,
            };
            let data: Vec<u8> = data.iter().flat_map(|w| w.to_le_bytes()).collect();
            Ok(Chain {
                nodes: nodes(&data, count as usize),
                deadlock: cycle != 0,
                cut,
            })
        }
    }

    impl Drop for Tracer {
        fn drop(&mut self) {
            // SAFETY: closed once, no question is open.
            unsafe { (self.close)(self.session) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_are_read_at_their_places_and_never_beyond_the_array() {
        let mut data = vec![0; 3 * NODE];
        let mut put = |at: usize, v: u32| data[at..at + 4].copy_from_slice(&v.to_le_bytes());
        for (at, v) in [(0, 8), (4, 3), (8, 700), (12, 704)] {
            put(at, v);
        }
        put(NODE, 3);
        put(NODE + 4, 6);
        for n in 0..128 {
            put(NODE + 8 + 2 * (n / 2 * 2), 0x0041_0041);
        }
        put(NODE + 264, u32::MAX);
        let all = nodes(&data, 99);
        assert_eq!(all.len(), 3);
        assert_eq!(
            all[0],
            Node::Thread {
                state: 3,
                pid: 700,
                tid: 704
            }
        );
        let Node::Object { kind, state, name } = &all[1] else {
            panic!("{all:?}");
        };
        assert_eq!((*kind, *state, name.as_str()), (3, 6, &*"A".repeat(128)));
        assert_eq!(nodes(&data, 1).len(), 1);
    }
}
