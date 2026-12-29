//! UI-41. The jobs that one process is in: their limits, processes and the
//! programs that hold them.
use super::cpu_time;
use super::page::{Tab, tab};
use super::process::{Rows, grouped, kilobytes, opened, priority, same, target};
use super::reading::{Reading, windows as reason};
use super::win::details::Read;
use super::win::job::{self as api, Job, Jobs, Limits, Usage};
use crate::Result;
use crate::grid::spec::{self, Spec};
use serde_json::Value;

pub const JOB: &[Tab] = &[tab(Spec {
    id: "job",
    title: "Job",
    rows: "/tables/job",
    key: &["/number"],
    fields: &[
        spec::text("Group", 130, "/group"),
        spec::text("Name", 210, "/name"),
        spec::text("Value", 620, "/value"),
    ],
    sort: None,
})];

const T: &str = "job";

fn limits(out: &mut Rows, group: &str, l: &Limits) {
    let has = |bit: u32| l.flags & bit != 0;
    let before = out.len();
    if has(0x2000) {
        out.add(group, "When the job is closed", "Its processes are ended");
    }
    if has(8) {
        out.add(group, "Processes at most", grouped(l.processes.into()));
    }
    for (bit, name, size) in [
        (0x100, "Memory of one process at most", l.process_memory),
        (0x200, "Memory of the job at most", l.job_memory),
    ] {
        if has(bit) {
            out.add(group, name, kilobytes(size));
        }
    }
    if has(1) {
        let text = format!(
            "{} to {}",
            kilobytes(l.min_working_set),
            kilobytes(l.max_working_set)
        );
        out.add(group, "Working set of one process", text);
    }
    for (bit, name, time) in [
        (2, "User time of one process at most", l.process_time),
        (4, "User time of the job at most", l.job_time),
    ] {
        if has(bit) {
            out.add(group, name, cpu_time(time.max(0) as u64));
        }
    }
    if has(0x10) {
        out.add(group, "Processors", format!("Mask 0x{:X}", l.affinity));
    }
    if has(0x20) {
        out.add(group, "Priority", priority(l.priority));
    }
    if has(0x80) {
        out.add(group, "Scheduling class", l.scheduling.to_string());
    }
    if has(0x400) {
        let text = "A process with an error ends without a message";
        out.add(group, "Errors", text);
    }
    match (has(0x1000), has(0x800)) {
        (true, _) => out.add(group, "New processes", "Start outside the job"),
        (_, true) => out.add(group, "New processes", "Can start outside the job if asked"),
        _ => out.add(group, "New processes", "Stay in the job"),
    }
    let other = l.flags & !0x3FBF;
    if other != 0 {
        out.add(group, "Other limits", format!("0x{other:X}"));
    }
    if out.len() == before + 1 && other == 0 {
        out.add(group, "Limits", "None");
    }
}

fn interface(flags: u32) -> String {
    const NAMES: [&str; 8] = [
        "Windows of other programs",
        "Reading the clipboard",
        "Writing the clipboard",
        "System settings",
        "Display settings",
        "Global atoms",
        "Desktops",
        "Logging off and shutting down",
    ];
    let mut out: Vec<String> = NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| flags & 1 << bit != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect();
    if flags > 0xFF {
        out.push(format!("0x{:X}", flags & !0xFF));
    }
    if out.is_empty() {
        "Nothing".to_owned()
    } else {
        out.join(", ")
    }
}

fn rate(flags: u32, value: u32) -> String {
    let percent = |n: u32| format!("{}.{:02}%", n / 100, n % 100);
    match flags {
        f if f & 1 == 0 => "No limit".to_owned(),
        f if f & 2 != 0 => format!("Weight {value}"),
        f if f & 0x10 != 0 => {
            format!("{} to {}", percent(value & 0xFFFF), percent(value >> 16))
        }
        f if f & 4 != 0 => format!("At most {}", percent(value)),
        _ => format!("{}, more when the processor is free", percent(value)),
    }
}

fn usage(out: &mut Rows, group: &str, u: &Usage) {
    let text = format!(
        "{} now, {} since its start, {} ended by a limit",
        grouped(u.active.into()),
        grouped(u.total.into()),
        grouped(u.ended_by_limit.into())
    );
    out.add(group, "Number of processes", text);
    out.add(
        group,
        "CPU time",
        cpu_time((u.user.max(0) + u.kernel.max(0)) as u64),
    );
}

type Names<'a> = &'a dyn Fn(u32) -> String;

fn describe(out: &mut Rows, group: &str, job: &Job, named: Names) {
    out.read(group, "Name", &job.name, |name| match name.as_str() {
        "" => "None".to_owned(),
        name => name.to_owned(),
    });
    for (pid, handle) in &job.holders {
        let text = format!("{}, handle 0x{handle:X}", named(*pid));
        out.add(group, "Held by", text);
    }
    match &job.limits {
        Ok(l) => {
            limits(out, group, l);
            out.add(
                group,
                "Peak memory",
                format!(
                    "{} in the job, {} in one process",
                    kilobytes(l.peak_job_memory),
                    kilobytes(l.peak_process_memory)
                ),
            );
        }
        Err(_) => out.read(group, "Limits", &job.limits, |_| String::new()),
    }
    out.read(group, "CPU rate", &job.rate, |(flags, value)| {
        rate(*flags, *value)
    });
    out.read(group, "Blocked in the interface", &job.interface, |f| {
        interface(*f)
    });
    match &job.usage {
        Ok(u) => usage(out, group, u),
        Err(_) => out.read(group, "Number of processes", &job.usage, |_| String::new()),
    }
    match &job.processes {
        Ok(list) => {
            for pid in list {
                out.add(group, "Process", named(*pid));
            }
        }
        Err(_) => out.read(group, "Process", &job.processes, |_| String::new()),
    }
}

fn found(r: &mut Reading, out: &mut Rows, all: &Jobs, named: Names) {
    if !all.inside {
        out.add("Job", "In a job", "No");
        return;
    }
    out.add("Job", "In a job", "Yes");
    for (n, job) in all.jobs.iter().enumerate() {
        let group = match all.jobs.len() {
            1 => "Job".to_owned(),
            _ => format!("Job {}", n + 1),
        };
        describe(out, &group, job, named);
    }
    if all.jobs.len() > 1 {
        r.note(
            T,
            "The process is in more than one job. The limits of all of them apply.",
        );
    }
    let closed: Vec<String> = all
        .closed
        .iter()
        .map(|(pid, code)| format!("{} ({})", named(*pid), reason(*code)))
        .collect();
    let closed = closed.join(", ");
    match (all.jobs.is_empty(), closed.is_empty()) {
        (true, true) => {
            out.add("Job", "Details", "No process has an open handle to the job");
            r.note(
                T,
                "A job without handles stays until its last process ends.",
            );
        }
        (true, false) => {
            out.add("Job", "Details", "Not read: the job was not found");
            let why =
                format!("its handle can be in a process that could not be examined: {closed}");
            r.unread(T, "Job", why);
        }
        (false, false) => r.note(
            T,
            format!(
                "Handles to jobs could not be examined in: {closed}. Another job can be missing."
            ),
        ),
        (false, true) => {}
    }
}

pub fn job(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let all: Read<Jobs> = api::jobs(pid);
    let all = opened(pid, all)?;
    same(pid, start, all.created)?;
    let mut r = Reading::new(T);
    let list = r
        .take(T, "Process list", super::table())
        .unwrap_or_default();
    let named = |pid: u32| match list.iter().find(|p| p.pid == pid) {
        Some(p) => format!("{} (PID {pid})", p.name),
        None => format!("PID {pid}"),
    };
    let mut out = Rows::default();
    found(&mut r, &mut out, &all, &named);
    let (rows, unread) = out.parts();
    for (name, why) in unread {
        r.unread(T, name, why);
    }
    r.table(T, rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_job() -> Job {
        Job {
            name: Ok(r"\BaseNamedObjects\Lab".into()),
            holders: vec![(8, 0x44)],
            limits: Ok(Limits {
                flags: 0x2008,
                processes: 4,
                ..Limits::default()
            }),
            interface: Ok(0x82),
            rate: Err(87),
            usage: Ok(Usage {
                user: 10_000_000,
                total: 3,
                active: 1,
                ..Usage::default()
            }),
            processes: Ok(vec![700]),
        }
    }

    fn page(all: &Jobs) -> (Vec<Value>, Value) {
        let (mut r, mut out) = (Reading::new(T), Rows::default());
        found(&mut r, &mut out, all, &|pid| format!("p{pid}"));
        (out.parts().0, r.finish().unwrap())
    }

    fn value<'a>(rows: &'a [Value], name: &str) -> &'a str {
        let row = rows.iter().find(|r| r["name"] == name);
        row.unwrap_or_else(|| panic!("{name}"))["value"]
            .as_str()
            .unwrap()
    }

    #[test]
    fn a_job_is_told_in_words() {
        let (rows, read) = page(&Jobs {
            inside: true,
            jobs: vec![a_job()],
            ..Jobs::default()
        });
        assert_eq!(value(&rows, "Name"), r"\BaseNamedObjects\Lab");
        assert_eq!(value(&rows, "Held by"), "p8, handle 0x44");
        assert_eq!(
            value(&rows, "When the job is closed"),
            "Its processes are ended"
        );
        assert_eq!(value(&rows, "Processes at most"), "4");
        assert_eq!(value(&rows, "New processes"), "Stay in the job");
        assert_eq!(
            value(&rows, "Blocked in the interface"),
            "Reading the clipboard, Logging off and shutting down"
        );
        assert_eq!(value(&rows, "CPU time"), "0:00:01.000");
        assert_eq!(value(&rows, "Process"), "p700");
        assert!(value(&rows, "CPU rate").starts_with("Not available"));
        assert_eq!(read["state"], "ok");
    }

    #[test]
    fn a_job_that_was_not_found_is_told() {
        let mut all = Jobs::default();
        assert_eq!(value(&page(&all).0, "In a job"), "No");
        all.inside = true;
        let (rows, read) = page(&all);
        assert!(value(&rows, "Details").starts_with("No process"));
        assert_eq!(read["state"], "ok");
        all.closed = vec![(4, 5)];
        let (rows, read) = page(&all);
        assert!(value(&rows, "Details").starts_with("Not read"));
        assert_eq!(read["state"], "partial");
        all.jobs = vec![a_job(), a_job()];
        let (rows, read) = page(&all);
        assert!(rows.iter().any(|r| r["group"] == "Job 2"));
        assert_eq!(read["state"], "ok");
        assert_eq!(read["notes"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn limits_and_rates_have_words() {
        assert_eq!(rate(0, 5), "No limit");
        assert_eq!(rate(5, 2050), "At most 20.50%");
        assert_eq!(rate(3, 5), "Weight 5");
        assert_eq!(rate(0x11, 5000 << 16 | 1000), "10.00% to 50.00%");
        assert_eq!(interface(0), "Nothing");
        assert_eq!(interface(0x101), "Windows of other programs, 0x100");
        let text = |l: &Limits| {
            let mut out = Rows::default();
            limits(&mut out, "Job", l);
            out.parts().0
        };
        assert_eq!(value(&text(&Limits::default()), "Limits"), "None");
        let all = text(&Limits {
            flags: 0xFFFF,
            priority: 0x20,
            job_memory: 1 << 20,
            ..Limits::default()
        });
        assert_eq!(value(&all, "Memory of the job at most"), "1,024 KB");
        assert_eq!(value(&all, "Priority"), "Normal");
        assert_eq!(value(&all, "New processes"), "Start outside the job");
        assert_eq!(value(&all, "Other limits"), "0xC040");
        assert!(!all.iter().any(|r| r["name"] == "Limits"));
    }
}
