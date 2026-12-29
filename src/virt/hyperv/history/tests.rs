use super::*;
use crate::evtx::sample::{dir, write};
use lab::src;
use vmcx::tests::{ONE, TWO, object};

const FILES: &str = include_str!("../../../../rules/virt/vmcx.tsv");
const LOG: &str = include_str!("../../../../rules/virt/worker.tsv");
/// The first machine of the shared Worker sample.
const ALFA: &str = "35339B4C-CB22-4E19-9E92-6718C0F4CBD8";
const QUIET: &str = "99999999-9999-4999-8999-999999999999";

fn review(name: &str, copies: &[Vec<u8>], scope: &str) -> Result<Report> {
    let root = dir(&format!("virt-history-{name}"));
    let files = copies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let path = write(&root, &format!("{i}.bin"), b).display().to_string();
            (path, hash(b))
        })
        .collect::<Vec<_>>();
    let refs = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect::<Vec<_>>();
    read(&refs, src(scope), src(LOG))
}

#[test]
fn the_machine_joins_its_records_and_the_checkpoint_keeps_its_own_time() {
    let copies = [
        worker::tests::sample(false),
        object(ALFA, Some(ONE), Some(&[ONE, TWO]), &[]),
        object(ONE, None, None, &[]),
    ];
    let r = review("join", &copies, FILES).unwrap();
    assert_eq!(r.state, "incomplete");
    assert_eq!(r.vm_execution, "not_established");
    assert_eq!(r.checkpoint_records, "not_recorded_in_channel");
    assert_eq!(r.checkpoint_order, "not_derived");
    let [m] = &r.machines[..] else { panic!() };
    assert_eq!((m.vm_id.as_str(), m.state), (ALFA, "events_recorded"));
    let actions = m.journal[0]
        .rows
        .iter()
        .map(|&i| r.journal.rows[i - 1].action)
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        ["start", "pause", "resume", "save", "restore", "stop"]
    );
    let [one, two] = &m.checkpoints[..] else {
        panic!()
    };
    assert_eq!((one.id.as_str(), one.config), (ONE, Some(2)));
    assert_eq!(
        one.time_source,
        match one.file_created_utc {
            Some(_) => "file_creation_time_of_the_copy",
            None => "not_available",
        }
    );
    // Listed by the machine, its file was not given: nothing is filled in.
    assert_eq!((two.config, two.time_source), (None, "not_available"));
    assert_eq!(two.file_created_utc, None);
    assert_eq!(r.journal_only.len(), 1);
    assert!(r.summary().contains("Machine only in the log"));
}

#[test]
fn a_machine_without_records_is_not_called_unused() {
    let copies = [
        object(QUIET, None, Some(&[]), &[]),
        object(TWO, None, None, &[]),
        worker::tests::sample(true),
    ];
    let r = review("quiet", &copies, FILES).unwrap();
    assert_eq!(r.machines[0].state, "no_event_in_copies");
    assert!(r.machines[0].journal.is_empty());
    assert_eq!(r.unplaced_checkpoints, [2]);
    assert_eq!(r.journal_only.len(), 3);
}

#[test]
fn incomplete_sets_are_refused() {
    let machine = object(ALFA, None, Some(&[]), &[]);
    let log = worker::tests::sample(false);
    assert!(review("no-log", std::slice::from_ref(&machine), FILES).is_err());
    assert!(review("no-file", std::slice::from_ref(&log), FILES).is_err());
    let narrow = "difiro.virt-vmcx-scope/1\t1\nvm\n";
    assert!(review("scope", &[machine, log], narrow).is_err());
}
