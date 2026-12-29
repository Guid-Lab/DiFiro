//! VSS-01..04. DiFiro synthetic catalog, not a Windows on-disk format.
//! Field semantics: https://learn.microsoft.com/windows/win32/api/vss/ns-vss-vss_snapshot_prop
//! No device paths, live queries or changes to shadow copies.
use crate::{Result, ensure, hash, lnk::header::guid};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const HEADER: usize = 16;
const ROW: usize = 40;
const LIMIT: usize = 128;

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub offset_in_range: usize,
    pub sha256: String,
    pub snapshot_id: String,
    pub volume_id: String,
    pub created_filetime: String,
    pub created_utc: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Catalog {
    Listed {
        snapshots: Vec<Snapshot>,
    },
    AccessDenied,
    Missing {
        snapshots: Vec<Snapshot>,
        paths: Vec<PathGroup>,
        missing_snapshot_ids: Vec<String>,
    },
    Compared {
        snapshots: Vec<Snapshot>,
        paths: Vec<PathGroup>,
    },
    Bound {
        snapshots: Vec<Snapshot>,
        paths: Vec<PathGroup>,
    },
}

#[derive(Debug, Serialize)]
pub struct PathGroup {
    pub volume_id: String,
    pub relative_path: String,
    pub sources: Vec<PathSource>,
}

#[derive(Debug, Serialize)]
pub struct PathSource {
    pub snapshot_id: String,
    pub offset_in_range: usize,
    pub length_bytes: usize,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<Version>,
}

#[derive(Debug, Serialize)]
pub struct Version {
    pub offset_in_range: usize,
    pub length_bytes: usize,
    pub sha256: String,
    // None marks the reference observation, never infer a timeline from record order.
    pub matches_first: Option<bool>,
}

// Lab labels only. Never resolve a path on the host or infer NTFS case rules.
fn path_label(bytes: &[u8]) -> Result<&str> {
    ensure(
        (1..=160).contains(&bytes.len())
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b)),
        "VSS [path] Disallowed path length or character",
    )?;
    let label = std::str::from_utf8(bytes).expect("ASCII");
    ensure(
        label
            .split('/')
            .all(|part| !part.is_empty() && !part.ends_with('.')),
        "VSS [path] Ambiguous path component",
    )?;
    Ok(label)
}

impl Catalog {
    pub(super) fn read(bytes: &[u8]) -> Result<Self> {
        ensure(
            bytes.len() >= HEADER && bytes.starts_with(b"DFVSS001"),
            "VSS [format] Unknown or truncated model header",
        )?;
        let status = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        ensure(
            count <= LIMIT && bytes.len() == HEADER + count * ROW,
            "VSS [size] Size does not match or more than 128 shadow copies",
        )?;
        match status {
            0 => (),
            5 if count == 0 => return Ok(Self::AccessDenied),
            _ => {
                return Err(crate::Error::Invalid(
                    "VSS [status] Inconsistent or unknown catalog state".into(),
                ));
            }
        }
        let mut seen = BTreeSet::new();
        let mut snapshots = Vec::with_capacity(count);
        for (i, row) in bytes[HEADER..].as_chunks::<ROW>().0.iter().enumerate() {
            ensure(
                row[..16] != [0; 16] && row[16..32] != [0; 16],
                "VSS [id] Shadow copy or volume identifier missing",
            )?;
            ensure(
                seen.insert(&row[..16]),
                "VSS [duplicate] Repeated shadow copy identifier",
            )?;
            let ticks = u64::from_le_bytes(row[32..].try_into().unwrap());
            ensure(ticks != 0, "VSS [time] Creation time missing")?;
            snapshots.push(Snapshot {
                offset_in_range: HEADER + i * ROW,
                sha256: hash(row),
                snapshot_id: guid(&row[..16]),
                volume_id: guid(&row[16..32]),
                created_filetime: ticks.to_string(),
                created_utc: crate::clock::utc(ticks)?,
            });
        }
        Ok(Self::Listed { snapshots })
    }

    // DFVSS002 embeds one complete DFVSS001 catalog followed by path records.
    pub(super) fn bind(bytes: &[u8]) -> Result<Self> {
        ensure(
            bytes.len() >= HEADER && bytes.starts_with(b"DFVSS002"),
            "VSS [format] Unknown or truncated path header",
        )?;
        let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        ensure(
            size <= bytes.len() - HEADER && (1..=LIMIT).contains(&count),
            "VSS [size] Invalid catalog range or path count",
        )?;
        let mut at = HEADER + size;
        let Self::Listed { mut snapshots } = Self::read(&bytes[HEADER..at])? else {
            return Err(crate::Error::Invalid(
                "VSS [catalog] No access to the path catalog".into(),
            ));
        };
        for s in &mut snapshots {
            s.offset_in_range += HEADER;
        }
        let mut groups = BTreeMap::<(String, String), Vec<PathSource>>::new();
        for _ in 0..count {
            let start = at;
            ensure(bytes.len() - at >= 34, "VSS [size] Truncated path entry")?;
            let id = guid(&bytes[at..at + 16]);
            let volume = guid(&bytes[at + 16..at + 32]);
            let len = u16::from_le_bytes(bytes[at + 32..at + 34].try_into().unwrap()) as usize;
            at += 34;
            ensure(len <= bytes.len() - at, "VSS [size] Truncated path")?;
            let path = path_label(&bytes[at..at + len])?;
            at += len;
            ensure(
                snapshots
                    .iter()
                    .any(|s| s.snapshot_id == id && s.volume_id == volume),
                "VSS [binding] Unknown shadow copy or volume does not match",
            )?;
            let sources = groups.entry((volume, path.to_owned())).or_default();
            ensure(
                !sources.iter().any(|s| s.snapshot_id == id),
                "VSS [duplicate] Repeated path in one shadow copy",
            )?;
            sources.push(PathSource {
                snapshot_id: id,
                version: None,
                offset_in_range: start,
                length_bytes: at - start,
                sha256: hash(&bytes[start..at]),
            });
        }
        ensure(at == bytes.len(), "VSS [size] Extra data after paths")?;
        let paths = groups
            .into_iter()
            .map(|((volume_id, relative_path), sources)| PathGroup {
                volume_id,
                relative_path,
                sources,
            })
            .collect();
        Ok(Self::Bound { snapshots, paths })
    }

    // DFVSS004 records an interrupted read. Only accept loss markers for
    // requested snapshots. No payload, even for the other paths, may follow.
    fn interrupted(bytes: &[u8]) -> Result<Self> {
        ensure(
            bytes.len() >= HEADER,
            "VSS [size] Truncated shadow copy loss header",
        )?;
        let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        ensure(
            (1..=LIMIT).contains(&count)
                && size <= bytes.len() - HEADER
                && bytes.len() - HEADER - size == count * 16,
            "VSS [size] Missing shadow copy list size does not match",
        )?;
        let (index, lost) = bytes[HEADER..].split_at(size);
        let Self::Bound {
            mut snapshots,
            mut paths,
        } = Self::bind(index)?
        else {
            unreachable!("bind returns only Bound on success")
        };
        let mut missing_snapshot_ids = Vec::with_capacity(count);
        for raw in lost.as_chunks::<16>().0 {
            let id = guid(raw);
            ensure(
                paths
                    .iter()
                    .flat_map(|p| &p.sources)
                    .any(|s| s.snapshot_id == id),
                "VSS [binding] No reference to the specified shadow copy",
            )?;
            ensure(
                !missing_snapshot_ids.contains(&id),
                "VSS [duplicate] Repeated missing shadow copy",
            )?;
            missing_snapshot_ids.push(id);
        }
        for snapshot in &mut snapshots {
            snapshot.offset_in_range += HEADER;
        }
        for source in paths.iter_mut().flat_map(|p| &mut p.sources) {
            source.offset_in_range += HEADER;
        }
        Ok(Self::Missing {
            snapshots,
            paths,
            missing_snapshot_ids,
        })
    }

    // DFVSS003 stores DFVSS002 followed by one keyed payload per path observation.
    // The key is a byte offset within DFVSS002, independent of grouping or payload order.
    pub(super) fn compare(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(b"DFVSS004") {
            return Self::interrupted(bytes);
        }
        ensure(
            bytes.len() >= HEADER && bytes.starts_with(b"DFVSS003"),
            "VSS [format] Unknown or truncated version header",
        )?;
        let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        ensure(
            size <= bytes.len() - HEADER && (2..=LIMIT).contains(&count),
            "VSS [size] Invalid catalog or version count",
        )?;
        let mut at = HEADER + size;
        let Self::Bound {
            mut snapshots,
            mut paths,
        } = Self::bind(&bytes[HEADER..at])?
        else {
            unreachable!("bind returns only Bound on success")
        };
        ensure(
            paths.iter().any(|p| p.sources.len() > 1)
                && paths.iter().map(|p| p.sources.len()).sum::<usize>() == count,
            "VSS [versions] No comparable pair or version count does not match",
        )?;
        let mut payloads = BTreeMap::new();
        for _ in 0..count {
            ensure(bytes.len() - at >= 8, "VSS [size] Truncated version header")?;
            let key = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let len = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
            at += 8;
            ensure(
                len <= bytes.len() - at,
                "VSS [size] Truncated version content",
            )?;
            ensure(
                payloads.insert(key, (at, &bytes[at..at + len])).is_none(),
                "VSS [duplicate] Two versions for one entry",
            )?;
            at += len;
        }
        ensure(at == bytes.len(), "VSS [size] Extra data after versions")?;
        for s in &mut snapshots {
            s.offset_in_range += HEADER;
        }
        for group in &mut paths {
            let mut first = None;
            for source in &mut group.sources {
                let (offset_in_range, data) =
                    payloads.remove(&source.offset_in_range).ok_or_else(|| {
                        crate::Error::Invalid("VSS [binding] No version for the path".into())
                    })?;
                source.offset_in_range += HEADER;
                source.version = Some(Version {
                    offset_in_range,
                    length_bytes: data.len(),
                    sha256: hash(data),
                    matches_first: first.map(|reference| reference == data),
                });
                first.get_or_insert(data);
            }
        }
        Ok(Self::Compared { snapshots, paths })
    }

    pub(crate) fn status(&self) -> (&'static str, u8) {
        match self {
            Self::Missing { .. } => ("snapshot_missing", 4),
            Self::Compared { .. } => ("snapshot_versions_compared", 0),
            Self::Bound { .. } => ("snapshot_paths_bound", 0),
            Self::AccessDenied => ("snapshot_access_denied", 4),
            Self::Listed { snapshots } if snapshots.is_empty() => ("no_snapshots", 0),
            Self::Listed { .. } => ("snapshots_listed", 0),
        }
    }

    pub(super) fn text(&self) -> String {
        let mut out = String::from("\r\nVSS · lab model. The live system was not read.");
        match self {
            Self::AccessDenied => out.push_str("\r\nAccess denied. Shadow copy count unknown."),
            Self::Listed { snapshots }
            | Self::Missing { snapshots, .. }
            | Self::Compared { snapshots, .. }
            | Self::Bound { snapshots, .. } => {
                out.push_str(&format!(
                    "\r\nShadow copies in the catalog: {}",
                    snapshots.len()
                ));
                for s in snapshots {
                    out.push_str(&format!("\r\n+{} B · shadow copy {} · volume {}\r\n{} · FILETIME {}\r\nEntry SHA-256 {}",
                        s.offset_in_range, s.snapshot_id, s.volume_id, s.created_utc, s.created_filetime, s.sha256));
                }
            }
        }
        if let Self::Missing {
            missing_snapshot_ids,
            ..
        } = self
        {
            out.push_str(
                "\r\nComparison stopped. Neither the current file nor another version was used.",
            );
            for id in missing_snapshot_ids {
                out.push_str(&format!("\r\nShadow copy missing during analysis: {id}"));
            }
        }
        if let Self::Compared { .. } = self {
            out.push_str("\r\nByte comparison with the first entry of a given path on the volume. Entry order does not imply chronology.");
        }
        if let Self::Missing { paths, .. }
        | Self::Bound { paths, .. }
        | Self::Compared { paths, .. } = self
        {
            out.push_str(&format!(
                "\r\nVolume and path pairs: {}. A matching name does not confirm file identity.",
                paths.len()
            ));
            for p in paths {
                out.push_str(&format!("\r\nVolume {} · {}", p.volume_id, p.relative_path));
                for s in &p.sources {
                    out.push_str(&format!(
                        "\r\n+{} B · {} B · shadow copy {} · entry SHA-256 {}",
                        s.offset_in_range, s.length_bytes, s.snapshot_id, s.sha256
                    ));
                    if let Some(v) = &s.version {
                        let relation = match v.matches_first {
                            None if p.sources.len() == 1 => "no second version",
                            None => "reference version",
                            Some(true) => "identical content",
                            Some(false) => "different content",
                        };
                        out.push_str(&format!(
                            "\r\n+{} B · {} B · {} · content SHA-256 {}",
                            v.offset_in_range, v.length_bytes, relation, v.sha256
                        ));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(count: u32) -> Vec<u8> {
        let mut data = b"DFVSS001\0\0\0\0".to_vec();
        data.extend(count.to_le_bytes());
        for i in 0..count {
            data.extend((0x12345678u128 + i as u128).to_le_bytes());
            data.extend([0xab; 16]);
            data.extend((116444736000000001u64 + i as u64).to_le_bytes());
        }
        data
    }

    #[test]
    fn denial_is_not_an_empty_list() {
        let mut bytes = fixture(0);
        let empty = Catalog::read(&bytes).unwrap();
        assert_eq!(empty.status(), ("no_snapshots", 0));
        assert!(empty.text().contains("in the catalog: 0"));
        bytes[8] = 5;
        let denied = Catalog::read(&bytes).unwrap();
        assert_eq!(denied.status(), ("snapshot_access_denied", 4));
        assert!(denied.text().contains("unknown"));
        assert!(
            serde_json::to_value(denied)
                .unwrap()
                .get("snapshots")
                .is_none()
        );
        bytes[8] = 1;
        assert!(Catalog::read(&bytes).is_err());
    }
    #[test]
    fn ids_order_ticks_and_row_hashes_are_preserved() {
        let bytes = fixture(2);
        let catalog = Catalog::read(&bytes).unwrap();
        assert_eq!(catalog.status(), ("snapshots_listed", 0));
        let Catalog::Listed { snapshots: s } = catalog else {
            panic!()
        };
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].snapshot_id, "12345678-0000-0000-0000-000000000000");
        assert_eq!(s[0].volume_id, "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB");
        assert_eq!(s[1].volume_id, s[0].volume_id);
        assert_eq!(s[1].offset_in_range, 56);
        assert_eq!(s[1].created_utc, "1970-01-01T00:00:00.0000002Z");
        assert_eq!(s[1].sha256, hash(&bytes[56..]));
        assert_eq!(s[0].created_filetime, "116444736000000001");
    }
    #[test]
    fn never_present_a_partial_or_inconsistent_list() {
        let mut bytes = fixture(2);
        for n in 0..bytes.len() {
            assert!(Catalog::read(&bytes[..n]).is_err());
        }
        bytes.push(0);
        assert!(Catalog::read(&bytes).is_err());
        for (at, value) in [(0, 0), (8, 5), (12, 1), (56, 0x78)] {
            let mut bad = fixture(2);
            bad[at] = value;
            assert!(Catalog::read(&bad).is_err());
        }
        for range in [56..72, 72..88, 88..96] {
            let mut bad = fixture(2);
            bad[range].fill(0);
            assert!(Catalog::read(&bad).is_err());
        }
        bytes = fixture(2);
        bytes[88..].fill(255);
        assert!(Catalog::read(&bytes).is_err());
        assert!(Catalog::read(&fixture(128)).is_ok());
        assert!(Catalog::read(&fixture(129)).is_err());
    }

    fn bindings(entries: &[(usize, &str)]) -> Vec<u8> {
        let mut catalog = fixture(3);
        catalog[72..88].fill(0xcd);
        let mut data = b"DFVSS002".to_vec();
        data.extend((catalog.len() as u32).to_le_bytes());
        data.extend((entries.len() as u32).to_le_bytes());
        data.extend(&catalog);
        for &(index, path) in entries {
            let at = HEADER + ROW * index;
            data.extend(&catalog[at..at + 32]);
            data.extend((path.len() as u16).to_le_bytes());
            data.extend(path.as_bytes());
        }
        data
    }

    #[test]
    fn only_same_volume_and_exact_path_share_a_group() {
        let bytes = bindings(&[(1, "a/b"), (2, "a/b"), (0, "a/b"), (0, "A/b")]);
        let catalog = Catalog::bind(&bytes).unwrap();
        assert_eq!(catalog.status(), ("snapshot_paths_bound", 0));
        assert!(catalog.text().contains("Volume and path pairs: 3"));
        let Catalog::Bound { snapshots, paths } = catalog else {
            panic!()
        };
        assert_eq!(paths.len(), 3);
        assert_eq!(paths[0].relative_path, "A/b");
        assert_eq!(paths[1].relative_path, paths[2].relative_path);
        assert_ne!(paths[1].volume_id, paths[2].volume_id);
        assert_eq!(paths[1].sources.len(), 2);
        assert_eq!(paths[1].sources[0].snapshot_id, snapshots[2].snapshot_id);
        assert_eq!(paths[1].sources[1].snapshot_id, snapshots[0].snapshot_id);
        assert_eq!(snapshots[1].offset_in_range, 72);
        assert_eq!(snapshots[1].sha256, hash(&bytes[72..112]));
        assert_eq!(paths[2].sources.len(), 1);
        assert_eq!(paths[2].sources[0].offset_in_range, 152);
        assert_eq!(paths[2].sources[0].length_bytes, 37);
        assert_eq!(paths[2].sources[0].sha256, hash(&bytes[152..189]));
    }

    #[test]
    fn reject_unbound_duplicate_or_incomplete_paths() {
        let bytes = bindings(&[(0, "a"), (1, "a")]);
        for n in 0..bytes.len() {
            assert!(Catalog::bind(&bytes[..n]).is_err());
        }
        for at in [0, 8, 12, 16, 24, 187, 203, 219, 221] {
            let mut bad = bytes.clone();
            bad[at] ^= 0x80;
            assert!(Catalog::bind(&bad).is_err(), "{at}");
        }
        let mut swapped = bytes.clone();
        swapped.copy_within(48..64, 203);
        assert!(Catalog::bind(&swapped).is_err());
        assert!(Catalog::bind(&bindings(&[(1, "a"), (1, "a")])).is_err());
        assert!(Catalog::bind(&bindings(&[])).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(Catalog::bind(&extra).is_err());
        assert!(Catalog::read(&extra).is_err());
    }

    #[test]
    fn bounded_ordinal_labels_only() {
        for label in [
            "",
            ".",
            "..",
            "a//b",
            "a/../b",
            "/a",
            "a/",
            "a.",
            "C:/a",
            "a:b",
            "a\\b",
            "a\0",
            "a\nb",
            "a b",
            "ą",
            &"a".repeat(161),
        ] {
            assert!(
                Catalog::bind(&bindings(&[(0, label)])).is_err(),
                "{label:?}"
            );
        }
        assert!(Catalog::bind(&bindings(&[(0, &"a".repeat(160))])).is_ok());
        let names = (0..129).map(|i| i.to_string()).collect::<Vec<_>>();
        let entries = names.iter().map(|n| (0, n.as_str())).collect::<Vec<_>>();
        assert!(Catalog::bind(&bindings(&entries[..128])).is_ok());
        assert!(Catalog::bind(&bindings(&entries)).is_err());
    }

    fn versions(rows: &[(usize, &str, &[u8])]) -> Vec<u8> {
        let paths = bindings(&rows.iter().map(|&(i, p, _)| (i, p)).collect::<Vec<_>>());
        let mut out = b"DFVSS003".to_vec();
        out.extend((paths.len() as u32).to_le_bytes());
        out.extend((rows.len() as u32).to_le_bytes());
        out.extend(&paths);
        let mut key = paths.len();
        for &(_, path, data) in rows.iter().rev() {
            key -= 34 + path.len();
            out.extend((key as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend(data);
        }
        out
    }

    #[test]
    fn version_bytes_bound_by_record_not_order_or_name() {
        let bytes = versions(&[
            (2, "a", b"xyz"),
            (1, "a", b"xyz"),
            (0, "a", b"xyZ"),
            (0, "A", b""),
            (2, "A", b""),
        ]);
        let catalog = Catalog::compare(&bytes).unwrap();
        assert_eq!(catalog.status(), ("snapshot_versions_compared", 0));
        for label in [
            "reference version",
            "different content",
            "identical content",
            "no second version",
        ] {
            assert!(catalog.text().contains(label));
        }
        assert!(!catalog.text().contains("xyz"));
        let Catalog::Compared { snapshots, paths } = catalog else {
            panic!()
        };
        assert_eq!(snapshots[0].offset_in_range, 48);
        assert_eq!(snapshots[0].sha256, hash(&bytes[48..88]));
        assert_eq!(paths.len(), 3);
        for (group, index, record, data, equal) in [
            (0, 0, 3, &b""[..], None),
            (0, 1, 4, b"", Some(true)),
            (1, 0, 0, b"xyz", None),
            (1, 1, 2, b"xyZ", Some(false)),
            (2, 0, 1, b"xyz", None),
        ] {
            let source = &paths[group].sources[index];
            let at = 168 + 35 * record;
            assert_eq!(source.offset_in_range, at);
            assert_eq!(source.sha256, hash(&bytes[at..at + 35]));
            let v = source.version.as_ref().unwrap();
            assert_eq!(v.matches_first, equal);
            assert_eq!(v.sha256, hash(data));
            assert_eq!(
                &bytes[v.offset_in_range..v.offset_in_range + v.length_bytes],
                data
            );
        }
    }

    #[test]
    fn comparison_needs_a_complete_pair_and_unique_payloads() {
        assert!(Catalog::compare(&versions(&[(0, "a", b""), (1, "a", b"")])).is_err());
        assert!(Catalog::compare(&versions(&[(0, "a", b""), (2, "A", b"")])).is_err());
        let bytes = versions(&[(0, "a", b"x"), (2, "a", b"y")]);
        for n in 0..bytes.len() {
            assert!(Catalog::compare(&bytes[..n]).is_err());
        }
        for at in [0, 8, 12, 16, 238, 242, 247, 251] {
            let mut bad = bytes.clone();
            bad[at..at + 4].fill(255);
            assert!(Catalog::compare(&bad).is_err(), "{at}");
        }
        let mut duplicate = bytes.clone();
        duplicate.copy_within(238..242, 247);
        assert!(Catalog::compare(&duplicate).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(Catalog::compare(&extra).is_err());
    }

    #[test]
    fn changed_byte_affects_only_its_version_and_comparison() {
        let mut bytes = versions(&[(0, "a", b"same"), (2, "a", b"same")]);
        let inspect = |b: &[u8]| serde_json::to_value(Catalog::compare(b).unwrap()).unwrap();
        let before = inspect(&bytes);
        bytes[246] ^= 1;
        let after = inspect(&bytes);
        let a = &before["paths"][0]["sources"];
        let b = &after["paths"][0]["sources"];
        assert_eq!(a[0], b[0]);
        assert_eq!(a[1]["sha256"], b[1]["sha256"]);
        assert_ne!(a[1]["version"]["sha256"], b[1]["version"]["sha256"]);
        assert_eq!(a[1]["version"]["matches_first"], true);
        assert_eq!(b[1]["version"]["matches_first"], false);
    }

    fn interrupted(ids: &[usize]) -> Vec<u8> {
        let paths = bindings(&[(0, "a"), (2, "a"), (0, "b")]);
        let mut out = b"DFVSS004".to_vec();
        out.extend((paths.len() as u32).to_le_bytes());
        out.extend((ids.len() as u32).to_le_bytes());
        out.extend(&paths);
        for i in ids {
            let at = 32 + ROW * i;
            out.extend(&paths[at..at + 16]);
        }
        out
    }

    #[test]
    fn missing_snapshot_never_substitutes_a_version() {
        let bytes = interrupted(&[2, 0]);
        let result = Catalog::compare(&bytes).unwrap();
        assert_eq!(result.status(), ("snapshot_missing", 4));
        assert_eq!(
            result
                .text()
                .matches("Shadow copy missing during analysis")
                .count(),
            2
        );
        assert!(!result.text().contains("content SHA-256"));
        let Catalog::Missing {
            snapshots,
            paths,
            missing_snapshot_ids,
        } = result
        else {
            panic!()
        };
        assert_eq!(
            missing_snapshot_ids,
            [&snapshots[2].snapshot_id, &snapshots[0].snapshot_id].map(Clone::clone)
        );
        assert_eq!(snapshots[0].offset_in_range, 48);
        assert_eq!(paths[0].sources[0].offset_in_range, 168);
        assert!(
            paths
                .iter()
                .flat_map(|p| &p.sources)
                .all(|s| s.version.is_none())
        );
    }

    #[test]
    fn loss_requires_exact_requested_ids_and_no_payload() {
        for ids in [vec![], vec![0, 0], vec![1]] {
            assert!(Catalog::compare(&interrupted(&ids)).is_err());
        }
        let mut b = interrupted(&[0]);
        for n in 0..b.len() {
            assert!(Catalog::compare(&b[..n]).is_err());
        }
        assert!(Catalog::compare(&b).is_ok());
        b.extend(b"current");
        assert!(Catalog::compare(&b).is_err());
        let mut unknown = interrupted(&[0]);
        *unknown.last_mut().unwrap() ^= 1;
        assert!(Catalog::compare(&unknown).is_err());
    }
}
