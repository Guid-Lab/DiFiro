//! USB-03. One MountedDevices snapshot. Compare the opaque identifiers
//! byte for byte within this hive only. The digest is for provenance.
use super::{Manifest, Read, Registry, hash, named, word};
use crate::hive::values::VALUE_TOMBSTONE;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
};

pub(super) const SCHEMA: &str = "difiro.usb-volumes/1";

#[derive(Debug, Default, Serialize)]
pub struct Mounts {
    pub groups: Vec<Group>,
    pub outside_scope: usize,
}

#[derive(Debug, Serialize)]
pub struct Group {
    pub id_sha256: String,
    pub id_bytes: usize,
    pub volumes: Vec<Link>,
    pub letters: Vec<Link>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Link {
    pub name: String,
    pub value_offset: u32,
}

enum Kind {
    Letter,
    Volume,
}

pub(super) const VOLUME_PREFIX: &str = r"\??\Volume";

fn classify(name: &str) -> Read<Option<Kind>> {
    let prefix = |p: &str| {
        name.get(..p.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(p))
    };
    const DOS: &str = r"\DosDevices\";
    const VOL: &str = VOLUME_PREFIX;
    if prefix(DOS) {
        return match &name.as_bytes()[DOS.len()..] {
            [c, b':'] if c.is_ascii_alphabetic() => Ok(Some(Kind::Letter)),
            [c, b':', b'\\', ..] if c.is_ascii_alphabetic() => Ok(None),
            _ => Err("invalid_letter"),
        };
    }
    if !prefix(VOL) {
        return Ok(None);
    }
    validate_guid(&name[VOL.len()..])?;
    Ok(Some(Kind::Volume))
}

pub(super) fn validate_guid(name: &str) -> Read<()> {
    let guid = name.as_bytes();
    if guid.len() != 38
        || !guid.iter().enumerate().all(|(i, b)| match i {
            0 => *b == b'{',
            37 => *b == b'}',
            9 | 14 | 19 | 24 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        || !guid.iter().any(|b| b.is_ascii_hexdigit() && *b != b'0')
    {
        return Err("invalid_volume");
    }
    Ok(())
}

impl Mounts {
    pub(super) fn collect(
        &mut self,
        key: u32,
        reg: &mut Registry,
        issues: &mut Vec<String>,
    ) -> Read<()> {
        let mut names = HashSet::new();
        let mut ids = HashMap::new();
        // Stage records until the entire list has been checked. A duplicate
        // drive name invalidates the association even if seen last.
        let mut groups = Vec::new();
        reg.budget = reg.budget.min(4096);
        named::visit_values(
            reg.bytes,
            reg.walk,
            key,
            &mut reg.budget,
            |name, offset, flags, vk| {
                let kind = match classify(name) {
                    Ok(Some(k)) => k,
                    Ok(None) => {
                        self.outside_scope += 1;
                        return Ok(());
                    }
                    Err(e) => {
                        issues.push(format!("{e}@{offset}"));
                        return Ok(());
                    }
                };
                if !names.insert(name.to_ascii_uppercase()) {
                    return Err("duplicate_mount_name");
                }
                let payload = if flags & VALUE_TOMBSTONE != 0 {
                    Err("deleted")
                } else if word(vk, 12) != 3 {
                    Err("wrong_type")
                } else {
                    named::payload(reg.bytes, reg.walk, vk).and_then(|id| {
                        if id.is_empty() || id.iter().all(|b| *b == 0) {
                            Err("invalid_id")
                        } else {
                            Ok(id)
                        }
                    })
                };
                let id = match payload {
                    Ok(id) => id,
                    Err(e) => {
                        issues.push(format!("{e}@{offset}"));
                        return Ok(());
                    }
                };
                let index = *ids.entry(id).or_insert_with(|| {
                    groups.push(Group {
                        id_sha256: hash(id),
                        id_bytes: id.len(),
                        volumes: vec![],
                        letters: vec![],
                        issue: None,
                    });
                    groups.len() - 1
                });
                let row = &mut groups[index];
                let entry = Link {
                    name: name.into(),
                    value_offset: offset,
                };
                match kind {
                    Kind::Volume => row.volumes.push(entry),
                    Kind::Letter => row.letters.push(entry),
                }
                Ok(())
            },
        )?;
        if groups.is_empty() {
            return Err("no_mounts");
        }
        for g in &mut groups {
            g.issue = match (g.volumes.len(), g.letters.len()) {
                (0, _) => Some("missing_volume"),
                (1, 0) => Some("missing_letter"),
                (1, _) => None,
                _ => Some("multiple_volume_names"),
            };
            if let Some(issue) = g.issue {
                issues.push(format!("{issue}@{}", g.id_sha256));
            }
        }
        self.groups = groups;
        Ok(())
    }

    pub(super) fn render(&self, m: &Manifest) -> String {
        let mut out = format!(
            "SYSTEM · {} · {}\r\nSHA-256: {}\r\nMountedDevices · groups: {} · out of scope: {}\r\n",
            m.source,
            m.state,
            m.sha256.as_deref().unwrap_or("none"),
            self.groups.len(),
            self.outside_scope
        );
        for issue in &m.issues {
            let _ = write!(out, "Note: {issue}\r\n");
        }
        for g in &self.groups {
            let _ = write!(
                out,
                "\r\nIdentifier · {} B · SHA-256: {}\r\n",
                g.id_bytes, g.id_sha256
            );
            for item in g.volumes.iter().chain(&g.letters) {
                let _ = write!(out, "{} · vk {} B\r\n", item.name, item.value_offset);
            }
            if let Some(issue) = g.issue {
                let _ = write!(out, "No unambiguous assignment determined ({issue}).\r\n");
            }
        }
        out.push_str("\r\nNames in a group have identical binary data in this SYSTEM copy. A letter may be reused. The entry does not confirm a USB connection or the presence of the device.");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::{
        cells,
        keys::tests::Build,
        values::tests::{attach, inline, vk_cell},
    };
    const A: &str = r"\??\Volume{00000001-1234-5678-abcd-000000000001}";
    const B: &str = r"\??\Volume{00000001-1234-5678-abcd-000000000002}";
    const F: &str = r"\DosDevices\F:";
    const G: &str = r"\DosDevices\G:";
    const X: &[u8] = b"12345678901X";
    const Y: &[u8] = b"12345678901Y";

    fn sample(items: &[(&str, u32, &[u8])]) -> Manifest {
        let mut b = Build::new(4);
        let root = b.nk(cells::NONE, 0, cells::NONE);
        let key = super::super::tests::children(&mut b, root, &["MountedDevices"])[0];
        let entries: Vec<_> = items
            .iter()
            .map(|&(n, t, d)| {
                if d.len() <= 4 {
                    inline(&mut b, n, t, d)
                } else {
                    vk_cell(&mut b, n, t, d)
                }
            })
            .collect();
        attach(&mut b, key, &entries);
        let bytes = b.done();
        let mut m = Manifest::new("SYSTEM", super::super::View::Volumes);
        m.inspect(&bytes, &hash(&bytes));
        m
    }

    #[test]
    fn same_letter_different_snapshots_no_merge() {
        for (f, g, expected) in [(X, Y, A), (Y, X, B)] {
            let m = sample(&[
                (F, 3, f),
                (A, 3, X),
                (B, 3, Y),
                (G, 3, g),
                (r"\DosDevices\F:\dir", 1, b"CANARY"),
            ]);
            assert_eq!(m.state, "complete", "{m:?}");
            let mounts = m.mounts.as_ref().unwrap();
            assert_eq!(mounts.outside_scope, 1);
            assert_eq!(mounts.groups.len(), 2);
            let row = mounts
                .groups
                .iter()
                .find(|r| r.letters[0].name == F)
                .unwrap();
            assert_eq!(row.volumes[0].name, expected);
            assert_eq!(row.id_sha256, hash(f));
            assert_ne!(row.volumes[0].value_offset, row.letters[0].value_offset);
            assert!(m.text().contains(expected));
            let json = serde_json::to_string(&m).unwrap();
            assert!(!json.contains("CANARY") && !json.contains("12345678901X"));
        }
    }

    #[test]
    fn aliases_retained_but_multiple_volume_names_flagged() {
        let m = sample(&[(A, 3, X), (F, 3, X), (G, 3, X)]);
        assert_eq!(m.state, "complete");
        assert_eq!(m.mounts.unwrap().groups[0].letters.len(), 2);
        let m = sample(&[(A, 3, X), (F, 3, X), (B, 3, X)]);
        assert_eq!(m.state, "incomplete");
        assert_eq!(
            m.mounts.unwrap().groups[0].issue,
            Some("multiple_volume_names")
        );
    }

    #[test]
    fn no_partial_association_on_duplicate() {
        for (name, data) in [(r"\dosdevices\f:", Y), (A, X)] {
            let m = sample(&[(A, 3, X), (F, 3, X), (name, 3, data)]);
            assert_eq!(m.state, "incomplete");
            assert!(m.mounts.unwrap().groups.is_empty());
            assert_eq!(m.issues, ["duplicate_mount_name"]);
        }
    }

    #[test]
    fn no_pair_by_prefix_or_unusable_data() {
        for (ty, bytes) in [(1, X), (3, &X[..11]), (3, &[][..]), (3, &[0; 12][..])] {
            let m = sample(&[(A, 3, X), (F, ty, bytes)]);
            assert_eq!(m.state, "incomplete");
            let groups = m.mounts.unwrap().groups;
            assert!(groups.iter().all(|g| g.issue.is_some()));
            assert!(groups.iter().any(|g| g.issue == Some("missing_letter")));
        }
    }

    #[test]
    fn reject_invalid_names_and_empty_scope() {
        for name in [
            r"\??\Volume{00000000-0000-0000-0000-000000000000}",
            r"\??\Volume{bad}",
            r"\DosDevices\7:",
            r"\DosDevices\Ż:",
            r"\DosDevices\F:extra",
        ] {
            let m = sample(&[(A, 3, X), (F, 3, X), (name, 3, Y)]);
            assert_eq!(m.state, "incomplete");
            assert_eq!(m.mounts.unwrap().groups.len(), 1);
        }
        assert_eq!(sample(&[("unrelated", 3, X)]).state, "incomplete");
    }
}
