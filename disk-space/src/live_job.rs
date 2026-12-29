//! UI-41. The jobs that a process is in, found through the handles that
//! processes have to them. Nothing in a job is changed.
use crate::live_details::Read;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    pub flags: u32,
    pub process_time: i64,
    pub job_time: i64,
    pub min_working_set: u64,
    pub max_working_set: u64,
    pub processes: u32,
    pub affinity: u64,
    pub priority: u32,
    pub scheduling: u32,
    pub process_memory: u64,
    pub job_memory: u64,
    pub peak_process_memory: u64,
    pub peak_job_memory: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub user: i64,
    pub kernel: i64,
    pub total: u32,
    pub active: u32,
    pub ended_by_limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub name: Read<String>,
    /// PID and handle value.
    pub holders: Vec<(u32, u64)>,
    pub limits: Read<Limits>,
    pub interface: Read<u32>,
    /// Flags and the value that they describe.
    pub rate: Read<(u32, u32)>,
    pub usage: Read<Usage>,
    pub processes: Read<Vec<u32>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Jobs {
    pub created: u64,
    pub inside: bool,
    pub jobs: Vec<Job>,
    /// Processes with job handles that could not be examined.
    pub closed: Vec<(u32, u32)>,
}

pub use native::jobs;

#[cfg(not(windows))]
mod native {
    use super::*;

    pub fn jobs(_: u32) -> Read<Jobs> {
        Err(50)
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::compat::query_right;
    use crate::live_details::{
        Data, IsProcessInJob, NAME, all_kinds, duplicate, entries, function, object, open, table,
    };
    use crate::live_processes::{Handle, last};
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::mem::transmute;
    use std::ptr::null_mut;

    type H = *mut c_void;
    const QUERY: u32 = 4;
    const MORE_DATA: u32 = 234;
    const GONE: u32 = 87;
    const NO_HANDLE: u32 = 6;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryInformationJobObject(
            job: H,
            class: u32,
            out: *mut c_void,
            size: u32,
            used: *mut u32,
        ) -> i32;
    }

    /// JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    #[repr(C)]
    #[derive(Default)]
    struct Extended {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
        io: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }
    const _: () = assert!(size_of::<Extended>() == if size_of::<usize>() == 8 { 144 } else { 112 });

    /// JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    #[repr(C)]
    #[derive(Default)]
    struct Accounting {
        user: i64,
        kernel: i64,
        period: [i64; 2],
        faults: u32,
        total: u32,
        active: u32,
        ended: u32,
    }

    fn ask<T: Default>(job: &Handle, class: u32) -> Read<T> {
        let mut out = T::default();
        // SAFETY: a live handle and a writable structure of this class.
        let ok = unsafe {
            let at = (&raw mut out).cast();
            QueryInformationJobObject(job.0, class, at, size_of::<T>() as u32, null_mut())
        };
        if ok == 0 { Err(last()) } else { Ok(out) }
    }

    fn members(job: &Handle) -> Read<Vec<u32>> {
        let mut room = 256;
        loop {
            // Two DWORD counts, then the IDs.
            let head = 8 / size_of::<usize>();
            let mut list = vec![0usize; head + room];
            // SAFETY: a live handle and a writable buffer of this size.
            let ok = unsafe {
                let size = size_of_val(&list[..]) as u32;
                QueryInformationJobObject(job.0, 3, list.as_mut_ptr().cast(), size, null_mut())
            };
            if ok != 0 {
                let count = match head {
                    1 => (list[0] as u64 >> 32) as usize,
                    _ => list[1],
                };
                let ids = list[head..].iter().take(count);
                return Ok(ids.map(|pid| *pid as u32).collect());
            }
            match last() {
                MORE_DATA if room < 1 << 20 => room *= 8,
                code => return Err(code),
            }
        }
    }

    fn inside(process: &Handle, job: H) -> Read<bool> {
        let mut out = 0;
        // SAFETY: live handles. A null job asks about any job.
        match unsafe { IsProcessInJob(process.0, job, &mut out) } {
            0 => Err(last()),
            _ => Ok(out != 0),
        }
    }

    fn describe(job: &Handle, data: &mut Data) -> Job {
        Job {
            name: object(job, 1, data).map(|n| String::from_utf16_lossy(&n)),
            holders: Vec::new(),
            limits: ask::<Extended>(job, 9).map(|e| Limits {
                flags: e.flags,
                process_time: e.process_time,
                job_time: e.job_time,
                min_working_set: e.min_working_set as u64,
                max_working_set: e.max_working_set as u64,
                processes: e.processes,
                affinity: e.affinity as u64,
                priority: e.priority,
                scheduling: e.scheduling,
                process_memory: e.process_memory as u64,
                job_memory: e.job_memory as u64,
                peak_process_memory: e.peak_process_memory as u64,
                peak_job_memory: e.peak_job_memory as u64,
            }),
            interface: ask(job, 4),
            rate: ask::<[u32; 2]>(job, 15).map(|[flags, value]| (flags, value)),
            usage: ask::<Accounting>(job, 1).map(|a| Usage {
                user: a.user,
                kernel: a.kernel,
                total: a.total,
                active: a.active,
                ended_by_limit: a.ended,
            }),
            processes: members(job),
        }
    }

    type Compare = unsafe extern "system" fn(H, H) -> i32;

    /// Whether two handles are to one job. Before Windows 10 jobs with the
    /// same name, limits and processes are taken for one.
    fn same(compare: Option<Compare>, a: (&Handle, &Job), b: (&Handle, &Job)) -> bool {
        match compare {
            // SAFETY: two live handles.
            Some(compare) => unsafe { compare(a.0.0, b.0.0) != 0 },
            None => {
                let total = |j: &Job| j.usage.as_ref().ok().map(|u| u.total);
                let limits = |j: &Job| {
                    let mut l = j.limits.clone().ok()?;
                    (l.peak_job_memory, l.peak_process_memory) = (0, 0);
                    Some(l)
                };
                a.1.name == b.1.name
                    && a.1.processes == b.1.processes
                    && a.1.interface == b.1.interface
                    && total(a.1) == total(b.1)
                    && limits(a.1) == limits(b.1)
            }
        }
    }

    pub fn jobs(pid: u32) -> Read<Jobs> {
        let (process, created) = open(pid, query_right())?;
        let mut out = Jobs {
            created,
            inside: inside(&process, null_mut())?,
            ..Jobs::default()
        };
        if !out.inside {
            return Ok(out);
        }
        let kinds = all_kinds().ok_or(50u32)?;
        let kind = kinds.iter().find(|(_, name)| *name == "Job");
        let kind = *kind.ok_or(50u32)?.0;
        let mut owners = BTreeMap::<u32, Vec<u64>>::new();
        let all = entries(table()?.bytes(), size_of::<usize>()).ok_or(GONE)?;
        for (owner, entry) in all.into_iter().filter(|(_, e)| e.kind == kind) {
            owners.entry(owner as u32).or_default().push(entry.value);
        }
        let compare = function("kernelbase.dll", c"CompareObjectHandles").ok();
        // SAFETY: the documented signature of this export.
        let compare = compare.map(|f| unsafe { transmute::<*const c_void, Compare>(f) });
        let mut data = Data::new(NAME);
        // The copies stay open until all are compared.
        let mut found = Vec::<(Handle, Job)>::new();
        for (owner, values) in owners {
            let source = match open(owner, 0x40) {
                Ok((source, _)) => source,
                Err(GONE) => continue,
                Err(code) => {
                    out.closed.push((owner, code));
                    continue;
                }
            };
            let mut refused = None;
            for value in values {
                let copy = match duplicate(&source, value, QUERY) {
                    Ok(copy) => copy,
                    // Closed since the list was made.
                    Err(NO_HANDLE) => continue,
                    Err(code) => {
                        refused = Some(code);
                        continue;
                    }
                };
                match inside(&process, copy.0) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(code) => {
                        refused = Some(code);
                        continue;
                    }
                }
                let job = describe(&copy, &mut data);
                match found
                    .iter_mut()
                    .find(|(h, j)| same(compare, (h, j), (&copy, &job)))
                {
                    Some((_, known)) => known.holders.push((owner, value)),
                    None => {
                        let holders = vec![(owner, value)];
                        found.push((copy, Job { holders, ..job }));
                    }
                }
            }
            if let Some(code) = refused {
                out.closed.push((owner, code));
            }
        }
        open(pid, query_right()).and_then(|(_, now)| match now {
            now if now == created => Ok(()),
            _ => Err(GONE),
        })?;
        out.jobs = found.into_iter().map(|(_, job)| job).collect();
        Ok(out)
    }
}
