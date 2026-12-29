//! TIME-06. Compare volume names only. Do not infer access, a user or an order.
use super::{Check, LIMIT, Manifest, Names, Source, Target};
use crate::jumplist::{self, links};
use serde::Serialize;
use std::{collections::HashMap, fmt::Write, path::Path};

#[derive(Debug, Serialize)]
pub struct Timeline {
    basis: &'static str,
    jl: Source,
    lnk: Source,
    matches: Vec<Match>,
}

#[derive(Debug, Serialize)]
struct Match {
    guid: String,
    system_value_offset: u32,
    profile_key_offset: u32,
    jl_record: u32,
    jl_reference: String,
    jl_variant: usize,
    jl_source: &'static str,
    jl_origin: String,
    lnk_variant: usize,
    lnk_source: &'static str,
    lnk_origin: String,
}

// Only GUIDs present in both hives reach the shortcut comparisons.
// Keep each embedded shortcut separate, including identical copies.
fn join(
    jl: &links::Links,
    names: &Names,
    profile: &HashMap<String, u32>,
    standalone: &[Target],
) -> Result<Vec<Match>, &'static str> {
    if jl.state != "complete" || jl.destlist_state.is_some_and(|s| s != "complete") {
        return Err("unreliable_jump_list");
    }
    let mut rows = vec![];
    let mut embedded = Source::default();
    for record in &jl.records {
        if record.pairing != "custom_entry"
            && !(record.pairing == "destlist_and_stream"
                && matches!(record.path_check, Some("agree" | "case_only")))
        {
            return Err("unreliable_pair");
        }
        let info = record.lnk.as_ref().ok_or("missing_shortcut")?;
        let reference = record.reference.as_ref().ok_or("missing_reference")?;
        let mut variants = vec![];
        embedded.compare(info, names, &mut variants)?;
        for v in variants {
            let guid = &v.volume.guid;
            let Some(&profile_key_offset) = profile.get(guid) else {
                continue;
            };
            for s in standalone.iter().filter(|s| s.volume.guid == *guid) {
                if rows.len() >= LIMIT {
                    return Err("match_limit");
                }
                rows.push(Match {
                    guid: guid.clone(),
                    system_value_offset: v.volume.system_value_offset,
                    profile_key_offset,
                    jl_record: record.index,
                    jl_reference: reference.clone(),
                    jl_variant: v.variant_index,
                    jl_source: v.source,
                    jl_origin: v.origin.clone(),
                    lnk_variant: s.variant_index,
                    lnk_source: s.source,
                    lnk_origin: s.origin.clone(),
                });
            }
        }
    }
    Ok(rows)
}

impl Timeline {
    fn scan(&mut self, names: &Names, profile: &HashMap<String, u32>, targets: &[Target]) -> Check {
        let path = Path::new(&self.jl.path);
        let file = jumplist::load(path).map_err(|_| "jl_read_error")?;
        self.jl.sha256 = Some(file.sha256.clone());
        self.jl.bytes = Some(file.bytes.len() as u64);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let data = links::from_bytes(&file.bytes, name, self.jl.path.clone(), file.sha256)
            .map_err(|_| "invalid_jump_list")?;
        self.jl.inspected = data.records.len();
        self.matches = join(&data, names, profile, targets)?;
        Ok(())
    }

    pub(in crate::hive::usb) fn anchored(&self) -> bool {
        self.jl.sha256.is_some() && self.lnk.sha256.is_some()
    }

    pub(in crate::hive::usb) fn render(&self, out: &mut String) {
        out.push_str("\r\nFull GUID in SYSTEM, NTUSER.DAT, Jump List, and LNK\r\n");
        for (label, src) in [("JL", &self.jl), ("LNK", &self.lnk)] {
            let _ = write!(
                out,
                "{label} · {} · SHA-256: {} · {}\r\n",
                src.path,
                src.sha256.as_deref().unwrap_or("none"),
                src.issue.unwrap_or("read")
            );
        }
        let _ = write!(
            out,
            "JL records: {} · local LNK variants: {} · matching pairs: {}\r\n",
            self.jl.inspected,
            self.lnk.inspected,
            self.matches.len()
        );
        for r in &self.matches {
            let _ = write!(
                out,
                "{} · SYSTEM vk {} B · profile nk {} B\r\nJL [{}] · {} · variant [{}] {} {}\r\nLNK · variant [{}] {} {}\r\n",
                r.guid,
                r.system_value_offset,
                r.profile_key_offset,
                r.jl_record,
                r.jl_reference,
                r.jl_variant,
                r.jl_source,
                r.jl_origin,
                r.lnk_variant,
                r.lnk_source,
                r.lnk_origin
            );
        }
        out.push_str("Indexes start at zero. A drive letter alone is not enough. A shared volume name does not confirm a USB device, a person, that a file was opened, or the order of events.\r\n");
    }
}

impl Manifest {
    pub(crate) fn timeline(&mut self, ntuser: &str, list: &str, link: &str) {
        self.compare_profile(ntuser);
        self.schema = "difiro.usb-timeline/1";
        let mut names = Names::new();
        let mut profile = HashMap::new();
        if self.state == "complete"
            && let Some(p) = &self.profile
        {
            for r in &p.rows {
                if let (Some(system), Some(key)) = (r.system_value_offset, r.profile_key_offset) {
                    names.insert(r.guid.clone(), system);
                    profile.insert(r.guid.clone(), key);
                }
            }
        }
        let mut t = Timeline {
            basis: "MountedDevices + MountPoints2 + JL and LNK local path roots: exact volume GUID",
            jl: Source::new(list),
            lnk: Source::new(link),
            matches: vec![],
        };
        let mut targets = vec![];
        t.lnk.issue = t.lnk.targets(&names, &mut targets).err();
        t.jl.issue = t.scan(&names, &profile, &targets).err();
        for (label, src) in [("JL", &t.jl), ("LNK", &t.lnk)] {
            if let Some(issue) = src.issue {
                self.state = "incomplete";
                self.issues.push(format!("{label}: {issue}"));
            }
        }
        if self.state != "complete" {
            t.matches.clear();
        }
        self.timeline = Some(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jumplist::{
        cfb::build::{Stream, file},
        destlist::build::{E, stream},
        links::build::{Cat, custom, lnk},
    };
    const ID: &str = "{00000001-1234-5678-abcd-000000000001}";
    const ROOT: &str = r"\\?\Volume{00000001-1234-5678-ABCD-000000000001}\CANARY";
    const DRIVE: &str = r"F:\CANARY";

    fn read(b: &[u8], name: &str) -> links::Links {
        links::from_bytes(b, name, name.into(), crate::hash(b)).unwrap()
    }
    fn auto(dest: &str) -> links::Links {
        let entry = E {
            number: 1,
            time: 133_000_000_000_000_000,
            pin: -1,
            count: 1,
            host: b"lab",
            path: dest,
        };
        read(
            &file(
                3,
                &[
                    Stream {
                        name: "DestList",
                        data: stream(3, &[entry], None),
                    },
                    Stream {
                        name: "1",
                        data: lnk(ROOT),
                    },
                ],
            ),
            "a.automaticDestinations-ms",
        )
    }
    fn tasks(paths: &[&str]) -> links::Links {
        read(
            &custom(&[Cat::Tasks(paths.iter().map(|p| lnk(p)).collect())]),
            "a.customDestinations-ms",
        )
    }
    fn compare(list: &links::Links, link: &str, profile: &str) -> Result<Vec<Match>, &'static str> {
        let names = Names::from([(ID.into(), 96)]);
        let mut targets = vec![];
        let data = lnk(link);
        let info = crate::lnk::header::parse(
            &data,
            "sample.lnk".into(),
            crate::hash(&data),
            crate::lnk::header::LinkFile::unknown(),
        )
        .unwrap();
        Source::default().compare(&info, &names, &mut targets)?;
        join(
            list,
            &names,
            &HashMap::from([(profile.into(), 128)]),
            &targets,
        )
    }
    #[test]
    fn automatic_link_has_stream_and_both_registry_offsets() {
        let list = auto(&ROOT.to_ascii_lowercase());
        let rows = compare(&list, &ROOT.replace("CANARY", "other"), ID).unwrap();
        assert_eq!(rows.len(), 1);
        let m = &rows[0];
        assert_eq!((m.system_value_offset, m.profile_key_offset), (96, 128));
        assert!(m.jl_reference.contains(":stream/"));
        assert_eq!(m.guid, ID);
        assert!(!serde_json::to_string(&rows).unwrap().contains("CANARY"));
    }
    #[test]
    fn duplicate_shortcuts_retain_distinct_locations() {
        let list = tasks(&[ROOT, DRIVE, ROOT]);
        let rows = compare(&list, ROOT, ID).unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0].jl_reference, rows[1].jl_reference);
        assert_eq!((rows[0].jl_record, rows[1].jl_record), (0, 2));
    }
    #[test]
    fn same_letter_or_serial_does_not_identify_volume() {
        for (embedded, standalone) in [(DRIVE, DRIVE), (DRIVE, ROOT), (ROOT, DRIVE)] {
            assert!(
                compare(&tasks(&[embedded]), standalone, ID)
                    .unwrap()
                    .is_empty()
            );
        }
        let other = ROOT.replace("ABCD", "ABCE");
        assert!(compare(&tasks(&[&other]), ROOT, ID).unwrap().is_empty());
        assert!(
            compare(&tasks(&[ROOT]), ROOT, &ID.replace("abcd", "abce"))
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn conflict_or_missing_reference_invalidates_whole_join() {
        assert_eq!(
            compare(&auto(DRIVE), ROOT, ID).unwrap_err(),
            "unreliable_pair"
        );
        let mut list = tasks(&[ROOT, ROOT]);
        list.records[1].reference = None;
        assert_eq!(compare(&list, ROOT, ID).unwrap_err(), "missing_reference");
        list.state = "incomplete";
        assert_eq!(
            compare(&list, ROOT, ID).unwrap_err(),
            "unreliable_jump_list"
        );
    }
    #[test]
    fn four_inputs_required_and_missing_hash_blocks_export() {
        let run = |jl: &str| {
            crate::interface::usb::instances(
                &[
                    "usb-timeline",
                    "absent-system.hiv",
                    "absent-ntuser.hiv",
                    jl,
                    "absent.lnk",
                ]
                .map(String::from),
            )
        };
        for bad in ["-", "", "--html", "a\nb"] {
            assert_eq!(run(bad).code, 64);
        }
        let r = run("absent.customDestinations-ms");
        assert_eq!(r.code, 6);
        let t = r.result.unwrap().timeline.unwrap();
        assert!(!t.anchored());
        assert!(t.matches.is_empty());
    }
}
