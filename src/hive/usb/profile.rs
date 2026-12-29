//! USB-04. Compare names from two supplied copies, never assign activity to a person.
use super::{Manifest, Read, cells, child, header, keys, load, volumes};
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write, path::Path};

const BRANCH: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2";

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub source: String,
    pub sha256: Option<String>,
    pub bytes: Option<usize>,
    pub header_state: Option<&'static str>,
    pub tree_state: Option<&'static str>,
    pub branch: &'static str,
    pub branch_offset: Option<u32>,
    pub outside_scope: usize,
    pub issue: Option<String>,
    pub basis: &'static str,
    pub user_attribution: &'static str,
    pub rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub guid: String,
    pub system_value_offset: Option<u32>,
    pub profile_key_offset: Option<u32>,
    pub profile_name: Option<String>,
    pub presence: &'static str,
}

impl Manifest {
    pub(crate) fn compare_profile(&mut self, source: &str) {
        let input = load(Path::new(source)).map_err(|e| e.to_string());
        self.compare(source, input);
    }

    fn compare(&mut self, source: &str, input: Result<crate::hive::Loaded, String>) {
        self.schema = "difiro.usb-profile/1";
        let mut p = Comparison {
            source: source.into(),
            sha256: None,
            bytes: None,
            header_state: None,
            tree_state: None,
            branch: BRANCH,
            branch_offset: None,
            outside_scope: 0,
            issue: None,
            basis: "volume_guid_ascii_case_insensitive",
            user_attribution: "not_established",
            rows: vec![],
        };
        if let Err(e) = input.and_then(|l| p.inspect(self, l)) {
            p.issue = Some(e);
            self.state = "incomplete";
        }
        self.profile = Some(p);
    }
}

impl Comparison {
    fn inspect(&mut self, m: &Manifest, l: crate::hive::Loaded) -> Result<(), String> {
        self.sha256 = Some(l.sha256.clone());
        self.bytes = Some(l.bytes.len());
        if m.sha256.as_ref() == Some(&l.sha256) {
            return Err("identical_sources".into());
        }
        let h = header::parse(&l.bytes, l.bytes.len() as u64, &self.source, &l.sha256)
            .map_err(|e| e.to_string())?;
        let walk = cells::walk(&l.bytes);
        let tree = keys::tree(&l.bytes, h.state, &walk, &self.source, &l.sha256, true);
        self.header_state = Some(tree.header_state);
        self.tree_state = Some(tree.state);
        if tree.header_state != "clean" || tree.state != "complete" || tree.nk_unreached != 0 {
            return Err("unreliable_profile_tree".into());
        }
        self.join(m, &tree).map_err(String::from)
    }

    fn join(&mut self, m: &Manifest, tree: &keys::Keys) -> Read<()> {
        let nodes = tree.key_list.as_deref().ok_or("missing_tree")?;
        let mut root = tree.root;
        for part in BRANCH.split('\\') {
            root = child(nodes, root, part).map_err(|_| "missing_or_ambiguous_profile_path")?;
        }
        self.branch_offset = Some(root);
        // Never label a name as one-sided when either enumeration is incomplete.
        if m.state != "complete" {
            return Err("incomplete_system");
        }
        let mut rows = BTreeMap::new();
        for link in m
            .mounts
            .as_ref()
            .ok_or("missing_mounts")?
            .groups
            .iter()
            .flat_map(|g| &g.volumes)
        {
            // Only validated MountedDevices volume names reach this list.
            let guid = link.name[volumes::VOLUME_PREFIX.len()..].to_ascii_lowercase();
            rows.insert(
                guid.clone(),
                Row {
                    guid,
                    system_value_offset: Some(link.value_offset),
                    profile_key_offset: None,
                    profile_name: None,
                    presence: "system_only",
                },
            );
        }
        let mut found = 0;
        for (i, node) in nodes.iter().filter(|n| n.parent == Some(root)).enumerate() {
            if i >= 4096 {
                return Err("profile_limit");
            }
            let name = node.name.text.as_deref().ok_or("invalid_profile_name")?;
            if !name.starts_with('{') {
                self.outside_scope += 1;
                continue;
            }
            volumes::validate_guid(name).map_err(|_| "invalid_profile_guid")?;
            let guid = name.to_ascii_lowercase();
            let row = rows.entry(guid.clone()).or_insert_with(|| Row {
                guid,
                system_value_offset: None,
                profile_key_offset: None,
                profile_name: None,
                presence: "profile_only",
            });
            if row.profile_key_offset.is_some() {
                return Err("duplicate_profile_guid");
            }
            row.profile_key_offset = Some(node.offset);
            row.profile_name = Some(name.into());
            if row.system_value_offset.is_some() {
                row.presence = "both";
            }
            found += 1;
        }
        if found == 0 {
            return Err("no_profile_guids");
        }
        self.rows = rows.into_values().collect();
        Ok(())
    }

    pub(super) fn render(&self, out: &mut String) {
        let _ = write!(
            out,
            "\r\n\r\nNTUSER.DAT · {}\r\nSHA-256: {}\r\n{} · out of scope: {}\r\n",
            self.source,
            self.sha256.as_deref().unwrap_or("none"),
            self.branch,
            self.outside_scope
        );
        if let Some(e) = &self.issue {
            let _ = write!(out, "The copies cannot be compared ({e}).\r\n");
        }
        for r in &self.rows {
            let label = match r.presence {
                "both" => "both copies",
                "system_only" => "SYSTEM only",
                _ => "profile only",
            };
            let _ = write!(out, "{} · {label}", r.guid);
            if let Some(v) = r.system_value_offset {
                let _ = write!(out, " · vk {v} B");
            }
            if let Some(k) = r.profile_key_offset {
                let _ = write!(out, " · nk {k} B");
            }
            out.push_str("\r\n");
        }
        out.push_str("\r\nComparison of the full volume GUID, case-insensitive. A shared name does not indicate the user, connection time, or file operations. A missing entry does not rule out activity.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hash,
        hive::{
            Loaded,
            keys::tests::Build,
            usb::{View, tests::children},
            values::tests::{attach, inline},
        },
    };

    const A: &str = "{00000001-1234-5678-abcd-000000000001}";
    const B: &str = "{00000001-1234-5678-abcd-000000000002}";
    const C: &str = "{00000001-1234-5678-abcd-000000000003}";

    fn system() -> Manifest {
        let mut b = Build::new(4);
        let root = b.nk(cells::NONE, 0, cells::NONE);
        let k = children(&mut b, root, &["MountedDevices"])[0];
        let mut values = vec![];
        for (guid, letter, data) in [(A, "F", b"1234"), (B, "G", b"1235")] {
            values.push(inline(&mut b, &format!(r"\??\Volume{guid}"), 3, data));
            values.push(inline(&mut b, &format!(r"\DosDevices\{letter}:"), 3, data));
        }
        attach(&mut b, k, &values);
        let data = b.done();
        let mut m = Manifest::new("SYSTEM", View::Volumes);
        m.inspect(&data, &hash(&data));
        assert_eq!(m.state, "complete", "{m:?}");
        m
    }

    fn profile(names: &[&str]) -> Loaded {
        let mut b = Build::new(4);
        let mut k = b.nk(cells::NONE, 0, cells::NONE);
        for part in BRANCH.split('\\') {
            k = children(&mut b, k, &[part])[0];
        }
        let items = children(&mut b, k, names);
        children(&mut b, items[0], &[B]);
        let unrelated = inline(&mut b, "CANARY", 3, b"1234");
        attach(&mut b, items[0], &[unrelated]);
        let bytes = b.done();
        Loaded {
            sha256: hash(&bytes),
            bytes,
        }
    }

    #[test]
    fn exact_guid_union_excludes_nested_keys_letters_and_unrelated_data() {
        let mut m = system();
        m.compare(
            "NTUSER.DAT",
            Ok(profile(&[&A.to_ascii_uppercase(), C, "G:", "##CANARY"])),
        );
        assert_eq!(m.state, "complete", "{m:?}");
        let p = m.profile.as_ref().unwrap();
        assert_eq!(p.outside_scope, 2);
        assert_eq!(p.rows.len(), 3);
        assert_eq!(
            p.rows[0].profile_name.as_deref(),
            Some(A.to_ascii_uppercase().as_str())
        );
        assert_eq!(p.rows[0].presence, "both");
        assert!(p.rows[0].profile_key_offset.is_some() && p.rows[0].system_value_offset.is_some());
        assert_eq!(p.rows[1].presence, "system_only");
        assert!(p.rows[1].profile_key_offset.is_none());
        assert_eq!(p.rows[2].presence, "profile_only");
        assert!(p.rows[2].system_value_offset.is_none());
        assert!(!serde_json::to_string(&m).unwrap().contains("CANARY"));
        assert!(m.text().contains("does not indicate the user"));
    }

    #[test]
    fn disjoint_names_are_not_a_match() {
        let mut m = system();
        m.compare("NTUSER.DAT", Ok(profile(&[C])));
        assert_eq!(m.state, "complete");
        assert!(m.profile.unwrap().rows.iter().all(|r| r.presence != "both"));
    }

    #[test]
    fn invalid_or_duplicate_guid_discards_all_links() {
        for names in [
            vec![A, "{bad}"],
            vec![A, "{00000000-0000-0000-0000-000000000000}"],
            vec![A, A],
            vec!["F:"],
        ] {
            let mut m = system();
            m.compare("NTUSER.DAT", Ok(profile(&names)));
            assert_eq!(m.state, "incomplete");
            let p = m.profile.unwrap();
            assert!(p.issue.is_some() && p.rows.is_empty());
        }
    }

    #[test]
    fn missing_corrupt_or_same_copy_does_not_make_system_only_claims() {
        for input in [
            Err("missing".into()),
            Ok(Loaded {
                bytes: vec![0; 100],
                sha256: hash(&[0; 100]),
            }),
            Ok(Loaded {
                bytes: vec![],
                sha256: system().sha256.unwrap(),
            }),
        ] {
            let mut m = system();
            m.compare("NTUSER.DAT", input);
            assert_eq!(m.state, "incomplete");
            assert!(m.profile.unwrap().rows.is_empty());
        }
        let mut m = Manifest::new("missing", View::Volumes);
        m.compare("NTUSER.DAT", Ok(profile(&[A])));
        assert_eq!(m.state, "incomplete");
        assert!(m.profile.unwrap().rows.is_empty());
    }

    #[test]
    fn profile_path_required_only_for_profile_command() {
        use crate::interface::usb::instances;
        for args in [
            vec!["usb-profile", "SYSTEM"],
            vec!["usb-profile", "SYSTEM", "--html", "x.html"],
            vec!["usb-profile", "SYSTEM", "\n"],
            vec!["usb-volumes", "SYSTEM", "NTUSER"],
        ] {
            assert_eq!(
                instances(&args.into_iter().map(String::from).collect::<Vec<_>>()).code,
                64
            );
        }
    }
}
