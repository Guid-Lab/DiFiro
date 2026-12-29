use super::*;
use crate::{
    evtx::sample::{dir, write},
    interface::virt_inventory,
};
use sandbox::tests::XML;
use worker::tests::sample;

const SCOPE: &str = include_str!("../../../../rules/virt/sandbox.tsv");
const LOG: &str = include_str!("../../../../rules/virt/worker.tsv");

fn arguments(root: &Path, log: &[u8], rule: &str) -> Vec<String> {
    let put = |name: &str, bytes: &[u8]| {
        let path = root.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.display().to_string()
    };
    let pair = |a: &[u8], b: &[u8]| format!("{}|{}", hash(a), hash(b));
    vec![
        "virt-inventory".into(),
        format!(
            "{}|{}",
            put("lab.wsb", XML.as_bytes()),
            put("log.evtx", log)
        ),
        pair(XML.as_bytes(), log),
        format!(
            "{}|{}",
            put("s.tsv", SCOPE.as_bytes()),
            put("w.tsv", rule.as_bytes())
        ),
        pair(SCOPE.as_bytes(), rule.as_bytes()),
    ]
}

#[test]
fn launch_states_stay_separate() {
    let root = dir("virt-launch");
    let part = LOG.replace("restore\n", "");
    for (log, rule, launch, starts) in [
        (sample(true), LOG, "compute_machine_start_recorded", 1),
        (sample(false), LOG, "not_recorded_in_copies", 0),
        (sample(true), part.as_str(), "outside_scope", 0),
    ] {
        let r = virt_inventory(&arguments(&root.0, &log, rule));
        assert_eq!(r.code, 6, "{launch}");
        let v = serde_json::to_value(r.result.as_ref().unwrap()).unwrap();
        assert_eq!(v["configuration_file"], "present");
        assert_eq!(v["launch"], launch);
        assert_eq!(v["starts"].as_array().unwrap().len(), starts);
        assert_eq!(v["configuration_link"], "not_established");
        assert_eq!(v["configuration"]["vm_execution"], "not_established");
        assert_eq!(v["configuration"]["networking"], "Disable");
        assert!(!v.to_string().contains("OMIT_SENTINEL"));
    }
}

#[test]
fn launch_page_and_inputs() {
    let root = dir("virt-launch-page");
    let log = sample(true);
    let mut args = arguments(&root.0, &log, LOG);
    let page = root.0.join("page.html");
    args.extend(["--html".into(), page.display().to_string()]);
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6);
    let text = std::fs::read_to_string(&page).unwrap();
    for hidden in ["OMIT_SENTINEL", "LabA", "LabB", "LAB-VIRT"] {
        assert!(!text.contains(hidden), "{hidden}");
    }
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for (from, to) in [
        ("not_established", "established"),
        ("compute_machine_start_recorded", "not_recorded_in_copies"),
    ] {
        let fake = text.replace(from, to);
        assert_ne!(text, fake);
        std::fs::write(&page, &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).status, "report_error");
    }
    // The configuration comes first and each input keeps its own scope.
    args.truncate(5);
    for swap in [[1, 2], [3, 4]] {
        let mut bad = args.clone();
        for i in swap {
            let (a, b) = args[i].split_once('|').unwrap();
            bad[i] = format!("{b}|{a}");
        }
        assert_eq!(virt_inventory(&bad).status, "rejected");
    }
    for (name, bytes) in [("lab.wsb", "<Configuration>"), ("log.evtx", "ElfFile")] {
        let mut bad = args.clone();
        let path = write(&root, name, bytes.as_bytes()).display().to_string();
        let index = usize::from(name == "log.evtx");
        let mut pins = args[2].split('|').map(str::to_owned).collect::<Vec<_>>();
        pins[index] = hash(bytes.as_bytes());
        bad[2] = pins.join("|");
        assert!(bad[1].contains(&path));
        assert_eq!(virt_inventory(&bad).status, "rejected");
        let good = if index == 0 { XML.as_bytes() } else { &log[..] };
        std::fs::write(path, good).unwrap();
    }
}
