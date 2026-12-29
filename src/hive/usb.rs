//! USB-01. Read only the active control set of an offline SYSTEM copy.
//! Instance IDs are local to the system, not hardware serial numbers.
//! https://learn.microsoft.com/windows-hardware/drivers/install/device-instance-ids
mod profile;
mod times;
mod traces;
mod volumes;

#[derive(Clone, Copy)]
pub(crate) enum View {
    Instances,
    Times,
    Volumes,
}
use super::{
    cells, header, keys, load,
    named::{self, Read, child, label, word},
};
use crate::{VERSION, ensure, hash, report::escape, storage};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    path::Path,
};

#[derive(Debug, Serialize)]
pub struct Instance {
    pub device: String,
    pub instance: String,
    pub id: String,
    pub device_offset: u32,
    pub key_offset: u32,
    pub friendly_name: Option<String>,
    pub friendly_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub times: Option<[times::Property; 4]>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Manifest {
    pub schema: &'static str,
    pub version: &'static str,
    pub source: String,
    pub bytes: Option<usize>,
    pub sha256: Option<String>,
    pub state: &'static str,
    pub header_state: Option<&'static str>,
    pub tree_state: Option<&'static str>,
    pub current_offset: Option<u32>,
    pub branch: Option<String>,
    pub branch_offset: Option<u32>,
    pub instances: Vec<Instance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mounts: Option<volumes::Mounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<profile::Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traces: Option<traces::Traces>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline: Option<traces::timeline::Timeline>,
    pub issues: Vec<String>,
}

struct Registry<'a> {
    bytes: &'a [u8],
    walk: &'a cells::Walk,
    budget: usize,
}

impl<'a> Registry<'a> {
    fn value(&mut self, key: u32, name: &str, ty: u32) -> Read<(u32, &'a [u8])> {
        let (offset, vk) = named::lookup(
            name,
            self.bytes,
            self.walk,
            key,
            &mut self.budget,
            |_, _, _, _| Ok(()),
        )?;
        if word(vk, 12) != ty {
            return Err("wrong_type");
        }
        Ok((offset, named::payload(self.bytes, self.walk, vk)?))
    }
}

fn component(node: &keys::Key) -> Read<&str> {
    node.name
        .text
        .as_deref()
        .filter(|s| {
            !s.is_empty() && s.len() <= 255 && s.bytes().all(|c| c.is_ascii_graphic() && c != b'\\')
        })
        .ok_or("invalid_id")
}

impl Manifest {
    fn new(source: &str, view: View) -> Self {
        Self {
            schema: match view {
                View::Instances => "difiro.usb-instances/1",
                View::Times => times::SCHEMA,
                View::Volumes => volumes::SCHEMA,
            },
            profile: None,
            traces: None,
            timeline: None,
            mounts: matches!(view, View::Volumes).then(volumes::Mounts::default),
            version: VERSION,
            source: source.into(),
            bytes: None,
            sha256: None,
            state: "incomplete",
            header_state: None,
            tree_state: None,
            current_offset: None,
            branch: None,
            branch_offset: None,
            instances: vec![],
            issues: vec![],
        }
    }

    pub(crate) fn with_times(&self) -> bool {
        self.schema == times::SCHEMA
    }

    fn inspect(&mut self, data: &[u8], digest: &str) {
        self.bytes = Some(data.len());
        self.sha256 = Some(digest.into());
        let header = match header::parse(data, data.len() as u64, &self.source, digest) {
            Ok(h) => h,
            Err(e) => {
                self.issues.push(e.to_string());
                return;
            }
        };
        let walk = cells::walk(data);
        let tree = keys::tree(data, header.state, &walk, &self.source, digest, true);
        self.header_state = Some(tree.header_state);
        self.tree_state = Some(tree.state);
        if tree.header_state != "clean" || tree.state != "complete" || tree.nk_unreached != 0 {
            self.issues.push("unreliable_tree".into());
            return;
        }
        let mut registry = Registry {
            bytes: data,
            walk: &walk,
            budget: 65536,
        };
        if let Err(issue) = self.enumerate(&tree, &mut registry) {
            self.issues.push(issue.into());
        }
        if self.issues.is_empty()
            && self.instances.iter().all(|r| {
                r.issue.is_none()
                    && r.times
                        .as_ref()
                        .is_none_or(|fields| fields.iter().all(|f| f.issue.is_none()))
            })
        {
            self.state = "complete";
        }
    }

    fn enumerate(&mut self, tree: &keys::Keys, reg: &mut Registry) -> Read<()> {
        let nodes = tree.key_list.as_deref().ok_or("missing_tree")?;
        if let Some(mounts) = &mut self.mounts {
            let key = child(nodes, tree.root, "MountedDevices")?;
            self.branch = Some("MountedDevices".into());
            self.branch_offset = Some(key);
            return mounts.collect(key, reg, &mut self.issues);
        }
        let select =
            child(nodes, tree.root, "Select").map_err(|_| "missing_or_ambiguous_select")?;
        let (vk, raw) = reg
            .value(select, "Current", 4)
            .map_err(|_| "invalid_current")?;
        self.current_offset = Some(vk);
        let current = u32::from_le_bytes(raw.try_into().map_err(|_| "invalid_current")?);
        if !(1..=999).contains(&current) {
            return Err("invalid_current");
        }
        let branch = format!(r"ControlSet{current:03}\Enum\USBSTOR");
        self.branch = Some(branch.clone());
        let mut root = tree.root;
        for part in branch.split('\\') {
            root = child(nodes, root, part)?;
        }
        self.branch_offset = Some(root);
        // Two passes over the key list regardless of the number of devices.
        let mut devices = HashMap::new();
        let mut names = HashSet::new();
        for n in nodes.iter().filter(|n| n.parent == Some(root)) {
            if devices.len() >= 4096 {
                return Err("device_limit");
            }
            let name = component(n)?;
            if !names.insert(name.to_ascii_uppercase()) {
                return Err("ambiguous_device");
            }
            if n.found == 0 {
                self.issues.push(format!("empty_device@{}", n.offset));
            }
            devices.insert(n.offset, name);
        }
        if devices.is_empty() {
            return Err("no_devices");
        }
        let mut ids = HashSet::new();
        for n in nodes {
            let Some(parent) = n.parent else { continue };
            let Some(&device) = devices.get(&parent) else {
                continue;
            };
            if self.instances.len() >= 4096 {
                return Err("instance_limit");
            }
            let instance = component(n)?;
            let id = format!(r"USBSTOR\{device}\{instance}");
            let mut row = Instance {
                device: device.into(),
                instance: instance.into(),
                id,
                device_offset: parent,
                key_offset: n.offset,
                friendly_name: None,
                friendly_offset: None,
                times: None,
                issue: None,
            };
            if !ids.insert(row.id.to_ascii_uppercase()) {
                self.issues.push(format!("ambiguous_id@{}", n.offset));
            }
            match reg.value(n.offset, "FriendlyName", 1) {
                Ok((offset, data)) => {
                    row.friendly_offset = Some(offset);
                    match label(data) {
                        Ok(name) => row.friendly_name = Some(name),
                        Err(e) => row.issue = Some(e),
                    }
                }
                Err(e) => row.issue = Some(e),
            }
            self.instances.push(row);
        }
        if self.with_times() {
            times::collect(&mut self.instances, nodes, reg);
        }
        Ok(())
    }

    pub fn text(&self) -> String {
        if let Some(mounts) = &self.mounts {
            let mut out = mounts.render(self);
            if let Some(t) = &self.traces {
                t.render(&mut out);
            }
            if let Some(p) = &self.profile {
                p.render(&mut out);
            }
            if let Some(t) = &self.timeline {
                t.render(&mut out);
            }
            return out;
        }
        let mut out = format!(
            "SYSTEM · {} · {}\r\nSHA-256: {}\r\n{} · instances: {}\r\n",
            self.source,
            self.state,
            self.sha256.as_deref().unwrap_or("none"),
            self.branch
                .as_deref()
                .unwrap_or("ControlSet not determined"),
            self.instances.len()
        );
        for issue in &self.issues {
            let _ = write!(out, "Note: {issue}\r\n");
        }
        for row in &self.instances {
            let _ = write!(
                out,
                "\r\n{} · nk {} B\r\nFriendlyName: {}\r\n",
                row.id,
                row.key_offset,
                row.friendly_name.as_deref().unwrap_or("none")
            );
            if let Some(fields) = &row.times {
                times::render(fields, &mut out);
            }
            if let Some(issue) = row.issue {
                let _ = write!(out, "Note: {issue}\r\n");
            }
        }
        if self.with_times() {
            out.push_str("\r\nUTC times are separate properties. They do not define a single session. No removal does not mean that the device is still connected.\r\n");
        }
        out.push_str("\r\nThe identifier applies to the instance on this system. The entry does not confirm a current connection or file copying.");
        out
    }
    // The exact UTF-8 manifest is embedded as escaped text. A single
    // create-new write avoids publishing a page with a missing sidecar.
    pub(crate) fn report(
        &self,
        path: &Path,
        anchor: Option<&str>,
    ) -> crate::Result<(String, String)> {
        ensure(
            path.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("html")),
            "An .html file is required",
        )?;
        ensure(
            self.sha256.is_some()
                && self.timeline.as_ref().is_none_or(|t| t.anchored())
                && self.traces.as_ref().is_none_or(traces::Traces::anchored)
                && self.profile.as_ref().is_none_or(|p| p.sha256.is_some()),
            "Source checksum is missing. The report was not saved or confirmed.",
        )?;
        let json = serde_json::to_string(self)?;
        let digest = hash(json.as_bytes());
        let html = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DiFiro | USB</title>
<style>body{{margin:3em auto;max-width:65rem;padding:0 1em;color:#173345;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}}summary{{cursor:pointer}}</style>
<h1>USB · {}</h1><p>DiFiro {} · {}</p><pre>{}</pre>
<details><summary>Source manifest · SHA-256 {digest}</summary><pre id="manifest">{}</pre></details></html>"#,
            if self.timeline.is_some() {
                "Volumes in the profile, Jump List, and LNK"
            } else if self.traces.is_some() {
                "Volumes in EVTX and LNK"
            } else if self.profile.is_some() {
                "Volumes in the system and profile"
            } else if self.mounts.is_some() {
                "Volumes and drive letters"
            } else if self.with_times() {
                "USB device times"
            } else {
                "USB storage instances"
            },
            VERSION,
            self.state,
            escape(&self.text()),
            escape(&json)
        );
        let bytes = html.as_bytes();
        let sum = hash(bytes);
        if let Some(expected) = anchor {
            ensure(
                sum.eq_ignore_ascii_case(expected),
                "SHA-256 of the reconstructed report differs from the provided one",
            )?;
            ensure(
                storage::read(path, bytes.len())? == bytes,
                "The report does not match the reconstructed one",
            )?;
        } else {
            storage::write_new(path, bytes)?;
        }
        Ok((sum, digest))
    }
}

pub(crate) fn read(source: &str, view: View) -> Manifest {
    let mut m = Manifest::new(source, view);
    match load(Path::new(source)) {
        Ok(l) => m.inspect(&l.bytes, &l.sha256),
        Err(e) => m.issues.push(e.to_string()),
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::{
        keys::tests::Build,
        values::tests::{attach, inline, utf16, vk_cell},
    };
    pub(super) fn children(b: &mut Build, parent: u32, names: &[&str]) -> Vec<u32> {
        let keys: Vec<_> = names
            .iter()
            .map(|name| b.nk_named(parent, 0, cells::NONE, name.as_bytes(), true))
            .collect();
        let list = b.list(b"li", &keys);
        b.set(parent, 20, keys.len() as u32);
        b.set(parent, 28, list);
        keys
    }
    fn sample(current: u32, instances: &[&str], ty: u32) -> Manifest {
        generated(current, instances, ty, false, |_, _, _| {})
    }
    fn generated(
        current: u32,
        instances: &[&str],
        ty: u32,
        with_times: bool,
        mut fill: impl FnMut(&mut Build, u32, usize),
    ) -> Manifest {
        let mut b = Build::new(4);
        let root = b.nk(cells::NONE, 0, cells::NONE);
        let base = children(&mut b, root, &["Select", "ControlSet001", "ControlSet002"]);
        let vk = inline(&mut b, "Current", 4, &current.to_le_bytes());
        attach(&mut b, base[0], &[vk]);
        let mut parent = base[2];
        for name in ["Enum", "usbstor", "Disk&Ven_Lab"] {
            parent = children(&mut b, parent, &[name])[0];
        }
        for (i, key) in children(&mut b, parent, instances).into_iter().enumerate() {
            let unrelated = vk_cell(&mut b, "Unrelated", 1, &utf16("CANARY\0"));
            let mut list = vec![unrelated];
            if ty != 0 {
                list.push(vk_cell(&mut b, "FriendlyName", ty, &utf16("Żółć <A>\0")));
            }
            attach(&mut b, key, &list);
            let props = children(&mut b, key, &["Properties"])[0];
            fill(&mut b, props, i);
        }
        let bytes = b.done();
        let mut m = Manifest::new(
            "SYSTEM",
            if with_times {
                View::Times
            } else {
                View::Instances
            },
        );
        m.inspect(&bytes, &hash(&bytes));
        m
    }
    #[test]
    fn separate_identical_labels_and_exclude_nested_keys() {
        let m = sample(2, &["ABC&0", "ABC&1"], 1);
        assert_eq!(m.state, "complete", "{m:?}");
        assert_eq!(m.instances.len(), 2);
        let a = &m.instances[0];
        let b = &m.instances[1];
        assert_eq!(a.friendly_name.as_deref(), Some("Żółć <A>"));
        assert_eq!(a.friendly_name, b.friendly_name);
        assert_ne!(a.key_offset, b.key_offset);
        assert_ne!(a.friendly_offset, b.friendly_offset);
        assert_ne!(a.id, b.id);
        assert!(m.text().contains(r"USBSTOR\Disk&Ven_Lab\ABC&1"));
        assert!(!serde_json::to_string(&m).unwrap().contains("CANARY"));
    }
    #[test]
    fn no_fallback_to_another_control_set() {
        for n in [0, 1, 3, 1000] {
            let m = sample(n, &["ABC"], 1);
            assert_eq!(m.state, "incomplete");
            assert!(m.instances.is_empty());
            assert!(!m.issues.is_empty());
        }
    }
    #[test]
    fn missing_or_mistyped_label_preserves_id() {
        for ty in [0, 3] {
            let m = sample(2, &["ABC"], ty);
            assert_eq!(m.state, "incomplete");
            assert_eq!(m.instances[0].instance, "ABC");
            assert!(m.instances[0].friendly_name.is_none());
            assert!(m.instances[0].issue.is_some());
        }
    }
    #[test]
    fn malformed_label_and_identity_are_never_complete() {
        for data in [
            vec![],
            vec![0],
            utf16(""),
            utf16("x"),
            utf16("x\0y\0"),
            vec![0, 216, 0, 0],
        ] {
            assert!(label(&data).is_err());
        }
        for names in [vec!["abc", "ABC"], vec![r"A\B"], vec!["A\nB"]] {
            assert_eq!(sample(2, &names, 1).state, "incomplete");
        }
    }

    const KIND: u32 = 0xffff0010;
    const BASE: u64 = 116444736000000000;
    fn dates(b: &mut Build, props: u32, names: &[&str]) -> Vec<u32> {
        let group = children(b, props, &["{83DA6326-97A6-4088-9453-A1923F573B29}"])[0];
        children(b, group, names)
    }
    fn valid(b: &mut Build, keys: &[u32]) {
        for (i, key) in keys.iter().enumerate() {
            let v = vk_cell(b, "", KIND, &(BASE + [2, 1, 3, 4][i]).to_le_bytes());
            attach(b, *key, &[v]);
        }
    }
    #[test]
    fn exact_property_codes_and_subsecond_precision() {
        let m = generated(2, &["A"], 1, true, |b, p, _| {
            let keys = dates(b, p, &["0064", "0065", "0066", "0067"]);
            valid(b, &keys);
        });
        assert_eq!(m.state, "complete", "{m:?}");
        let fields = m.instances[0].times.as_ref().unwrap();
        for (i, name) in [
            "InstallDate",
            "FirstInstallDate",
            "LastArrivalDate",
            "LastRemovalDate",
        ]
        .iter()
        .enumerate()
        {
            let f = &fields[i];
            assert_eq!(f.name, *name);
            let n = [2, 1, 3, 4][i];
            let t = f.time.as_ref().unwrap();
            assert_eq!(t.raw, (BASE + n).to_string());
            assert_eq!(
                t.utc.as_ref().unwrap(),
                &format!("1970-01-01T00:00:00.000000{n}Z")
            );
            assert!(f.key_offset.is_some() && f.value_offset.is_some());
        }
    }
    #[test]
    fn missing_removal_never_inherits_a_neighbour_or_named_value() {
        let m = generated(2, &["A", "B", "C"], 1, true, |b, p, i| {
            let keys = dates(
                b,
                p,
                &["0064", "0065", "0066", "0067"][..if i == 1 { 3 } else { 4 }],
            );
            if i == 2 {
                valid(b, &keys[..3]);
                let v = vk_cell(b, "Data", KIND, &BASE.to_le_bytes());
                attach(b, keys[3], &[v]);
            } else {
                valid(b, &keys);
            }
        });
        assert_eq!(m.state, "incomplete");
        assert_eq!(m.instances.len(), 3);
        for row in &m.instances {
            let fields = row.times.as_ref().unwrap();
            assert!(fields[2].time.is_some());
            let last = &fields[3];
            assert_eq!(last.time.is_some(), row.instance == "A");
            assert_eq!(last.issue, (row.instance != "A").then_some("missing"));
        }
        assert_eq!(
            m.text()
                .matches("Last removal: no UTC date (missing)")
                .count(),
            2
        );
    }
    #[test]
    fn invalid_filetimes_retain_raw_only_for_typed_eight_bytes() {
        let m = generated(2, &["A"], 1, true, |b, p, _| {
            let keys = dates(b, p, &["0064", "0065", "0066", "0067"]);
            for (key, (ty, n, len)) in keys.into_iter().zip([
                (3, BASE, 8),
                (KIND, BASE, 7),
                (KIND, 0, 8),
                (KIND, u64::MAX, 8),
            ]) {
                let v = vk_cell(b, "", ty, &n.to_le_bytes()[..len]);
                attach(b, key, &[v]);
            }
        });
        assert_eq!(m.state, "incomplete");
        let fields = m.instances[0].times.as_ref().unwrap();
        for (i, issue) in ["wrong_type", "wrong_length", "zero_time", "out_of_range"]
            .iter()
            .enumerate()
        {
            let f = &fields[i];
            assert_eq!(f.issue, Some(*issue));
            assert_eq!(f.time.is_some(), i >= 2);
            assert!(f.time.as_ref().is_none_or(|t| t.utc.is_none()));
        }
        assert!(!m.text().contains("1601-"));
    }
    #[test]
    fn ambiguous_property_or_default_value_is_not_selected() {
        let m = generated(2, &["A"], 1, true, |b, p, _| {
            let keys = dates(b, p, &["0066", "0066", "0067"]);
            let a = vk_cell(b, "", KIND, &BASE.to_le_bytes());
            let c = vk_cell(b, "", KIND, &BASE.to_le_bytes());
            attach(b, keys[2], &[a, c]);
        });
        assert_eq!(m.state, "incomplete");
        for f in &m.instances[0].times.as_ref().unwrap()[2..] {
            assert_eq!(f.issue, Some("ambiguous"));
            assert!(f.time.is_none());
        }
    }
    #[test]
    fn absent_group_is_explicit_only_in_times_view() {
        let m = generated(2, &["A"], 1, true, |_, _, _| {});
        assert_eq!(m.state, "incomplete");
        assert!(
            m.instances[0]
                .times
                .as_ref()
                .unwrap()
                .iter()
                .all(|f| f.issue == Some("missing_group"))
        );
        let plain = sample(2, &["A"], 1);
        assert_eq!(plain.state, "complete");
        assert!(!serde_json::to_string(&plain).unwrap().contains("times"));
    }
}
