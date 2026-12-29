//! MAIL-11. Per-user Outlook registrations in a bounded offline REGF copy.
//! Microsoft Learn, Registry entries for VSTO Add-ins (see MAIL-11).
//! MAIL-12 additionally checks the Manifest value of just the selected registration.
mod vsto;
use super::{cells, header, keys, named, values};
use crate::{Error, Result, VERSION, digest, ensure, hash, storage};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt::Write, path::Path};

const PATH: [&str; 5] = ["Software", "Microsoft", "Office", "Outlook", "Addins"];

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Context {
    schema: String,
    client: String,
    version: String,
    profile_sha256: String,
    hive_sha256: String,
    #[serde(
        default,
        deserialize_with = "vsto::request",
        skip_serializing_if = "Option::is_none"
    )]
    deployment: Option<vsto::Request>,
}

#[derive(Debug, Serialize)]
pub struct Index {
    schema: &'static str,
    version: &'static str,
    pub(crate) state: &'static str,
    source: String,
    sha256: String,
    observation_source: String,
    observation_sha256: String,
    observation: Context,
    branch: &'static str,
    branch_offset: Option<u32>,
    rows: Vec<Row>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deployment: Option<vsto::Comparison>,
}

#[derive(Debug, Serialize)]
struct Row {
    key_offset: u32,
    key_last_write: header::Filetime,
    id_sha256: String,
    // These are REG_SZ descriptors, not validated strings or resolved paths.
    description_offset: Option<u32>,
    friendly_name_offset: Option<u32>,
    manifest_offset: Option<u32>,
    load_offset: Option<u32>,
    load_behavior: Option<u32>,
    result: &'static str,
}

impl Index {
    pub(crate) fn summary(&self) -> String {
        let o = &self.observation;
        let mut s = format!(
            "Classic Outlook · declared version {}\nWindows profile · {}\nCopy SHA-256 · {}\nObservation SHA-256 · {}\n{} · entries {}\n",
            o.version,
            o.profile_sha256,
            self.sha256,
            self.observation_sha256,
            self.branch,
            self.rows.len()
        );
        if self.branch_offset.is_none() {
            s.push_str("Hive key not found in the copy.\n");
        }
        for r in &self.rows {
            let _ = writeln!(
                s,
                "nk {} · ID SHA-256 {} · {} · LoadBehavior {} · key write {}",
                r.key_offset,
                r.id_sha256,
                r.result,
                r.load_behavior
                    .map_or_else(|| "none".into(), |x| x.to_string()),
                r.key_last_write
                    .utc
                    .as_deref()
                    .unwrap_or("time not determined")
            );
        }
        if let Some(copy) = &self.deployment {
            copy.describe(&mut s);
        }
        s.push_str("User registration. Origin, add-in version, package presence, and use remain unconfirmed.");
        s
    }
}

fn row(
    bytes: &[u8],
    walk: &cells::Walk,
    key: u32,
    id_sha256: String,
    budget: &mut usize,
) -> named::Read<Row> {
    let nk = keys::key_node(bytes, walk, key).map_err(|_| "key")?;
    let time = u64::from_le_bytes(nk[4..12].try_into().unwrap());
    let mut strings = [None; 3];
    let mut load = None;
    let mut load_offset = None;
    if named::word(nk, 36) != 0 {
        named::visit_values(bytes, walk, key, budget, |name, offset, flags, vk| {
            let kind = named::word(vk, 12);
            let deleted = flags & values::VALUE_TOMBSTONE != 0;
            if name.eq_ignore_ascii_case("LoadBehavior") {
                if deleted
                    || kind != 4
                    || load.is_some()
                    || named::word(vk, 4) & !values::INLINE != 4
                {
                    return Err("load");
                }
                load = Some(named::word(named::payload(bytes, walk, vk)?, 0));
                load_offset = Some(offset);
            } else if let Some(i) = ["Description", "FriendlyName", "Manifest"]
                .iter()
                .position(|v| name.eq_ignore_ascii_case(v))
            {
                let n = named::word(vk, 4) & !values::INLINE;
                if deleted
                    || kind != 1
                    || n < 4
                    || !n.is_multiple_of(2)
                    || strings[i].replace(offset).is_some()
                {
                    return Err("descriptor");
                }
            }
            Ok(())
        })?;
    }
    let result = match load {
        None => "key_only_or_partial",
        Some(0 | 1 | 2 | 3 | 8 | 9 | 16) if strings.iter().all(Option::is_some) => {
            "vsto_descriptors"
        }
        Some(0 | 1 | 2 | 3 | 8 | 9 | 16) => "other_or_partial_registration",
        _ => "unknown_load_behavior",
    };
    Ok(Row {
        key_offset: key,
        key_last_write: header::Filetime::new(time),
        id_sha256,
        description_offset: strings[0],
        friendly_name_offset: strings[1],
        manifest_offset: strings[2],
        load_offset,
        load_behavior: load,
        result,
    })
}

fn scan(bytes: &[u8]) -> Result<(Option<u32>, Vec<Row>)> {
    let invalid = || Error::Invalid("Ambiguous or damaged add-in registration copy".into());
    let h = header::parse(bytes, bytes.len() as u64, "", "").map_err(|_| invalid())?;
    ensure(h.state == "clean", "A consistent registry copy is required")?;
    let walk = cells::walk(bytes);
    let tree = keys::tree(bytes, h.state, &walk, "", "", true);
    ensure(tree.state == "complete", "Incomplete key tree")?;
    let keys = tree.key_list.ok_or_else(invalid)?;
    let mut parent = tree.root;
    for name in PATH {
        let mut matches = keys.iter().filter(|k| {
            k.parent == Some(parent)
                && k.name
                    .text
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
        });
        let Some(k) = matches.next() else {
            return Ok((None, vec![]));
        };
        if matches.next().is_some() {
            return Err(invalid());
        }
        parent = k.offset;
    }
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    let mut budget = 8192;
    for k in keys.iter().filter(|k| k.parent == Some(parent)) {
        let id = k.name.text.as_deref().ok_or_else(invalid)?;
        ensure(
            rows.len() < 256
                && (1..=255).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
                && seen.insert(id.to_ascii_lowercase()),
            "Unsupported, repeated, or too many add-in IDs",
        )?;
        rows.push(
            row(bytes, &walk, k.offset, hash(id.as_bytes()), &mut budget).map_err(|_| invalid())?,
        );
    }
    Ok((Some(parent), rows))
}

pub(crate) fn read(path: &Path, anchor: &str, record: &Path, sum: &str) -> Result<Index> {
    let input = storage::input(record, 8192)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "Add-in observation checksum does not match",
    )?;
    let o: Context = serde_json::from_slice(&data)
        .map_err(|_| Error::Invalid("Invalid add-in observation".into()))?;
    ensure(
        matches!(
            (o.schema.as_str(), &o.deployment),
            ("difiro.outlook-user/1", None) | ("difiro.outlook-user/2", Some(_))
        ) && o.client == "Outlook classic"
            && o.hive_sha256 == anchor
            && digest(&o.profile_sha256)
            && o.profile_sha256 != hash(b"")
            && (2..=4).contains(&o.version.split('.').count())
            && o.version
                .split('.')
                .all(|v| v.parse::<u16>().is_ok_and(|n| n.to_string() == v)),
        "Invalid Windows profile description or a different copy",
    )?;
    let input = storage::input(path, 8 * 1024 * 1024)?;
    let source = input.canonical_path()?.display().to_string();
    let bytes = input.read()?;
    ensure(
        hash(&bytes) == anchor,
        "User hive copy checksum does not match",
    )?;
    let (branch_offset, rows) = scan(&bytes)?;
    let deployment = o
        .deployment
        .as_ref()
        .map(|request| request.compare(path, &bytes, &rows))
        .transpose()?;
    Ok(Index {
        schema: if deployment.is_some() {
            "difiro.outlook-addins/2"
        } else {
            "difiro.outlook-addins/1"
        },
        deployment,
        version: VERSION,
        state: "incomplete",
        source,
        sha256: anchor.into(),
        observation_source,
        observation_sha256: sum.into(),
        observation: o,
        branch: r"HKCU\Software\Microsoft\Office\Outlook\Addins",
        branch_offset,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        hive::apps::tests::{K, build, k, ntuser, sz},
        interface::mail_headers,
    };
    use serde_json::json;
    use std::fs;

    fn sample(kids: Vec<K>) -> Vec<u8> {
        let mut branch = k("ADDINS", kids);
        for n in ["Outlook", "Office", "Microsoft", "Software", "Root"] {
            branch = k(n, vec![branch]);
        }
        build(branch)
    }

    fn item(name: &'static str, load: u32) -> K {
        K {
            name,
            vals: vec![
                ("Description", 1, sz("HIDDEN")),
                ("FriendlyName", 1, sz("HIDDEN")),
                ("Manifest", 1, sz("HIDDEN")),
                ("loadbehavior", 4, load.to_le_bytes().to_vec()),
            ],
            kids: vec![k("Nested", vec![])],
        }
    }

    #[test]
    fn registration_is_not_execution() {
        let bytes = sample(vec![
            item("First.HIDDEN", 3),
            item("Second", 16),
            item("Other", 7),
            k("Empty", vec![]),
        ]);
        let (branch, rows) = scan(&bytes).unwrap();
        assert!(branch.is_some());
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].id_sha256, hash(b"First.HIDDEN"));
        assert_eq!(rows[0].result, "vsto_descriptors");
        assert_eq!(rows[1].load_behavior, Some(16));
        assert_eq!(rows[2].result, "unknown_load_behavior");
        assert_eq!(rows[3].result, "key_only_or_partial");
        assert!(!serde_json::to_string(&rows).unwrap().contains("HIDDEN"));
        for mode in [0, 1, 2, 3, 8, 9, 16] {
            let mut k = item("Alternate", mode);
            k.vals.remove(2);
            let (_, rows) = scan(&sample(vec![k])).unwrap();
            assert_eq!(rows[0].result, "other_or_partial_registration");
            assert_eq!(rows[0].load_behavior, Some(mode));
        }
        assert!(scan(&ntuser()).unwrap().0.is_none());
        assert!(scan(&sample(vec![])).unwrap().0.is_some());
    }

    #[test]
    fn reject_ambiguous_or_damaged_records() {
        let a = item("Lab", 3);
        assert!(scan(&sample(vec![a, item("LAB", 2)])).is_err());
        for v in [
            ("LoadBehavior", 4, vec![0; 4]),
            ("Manifest", 1, sz("other")),
        ] {
            let mut k = item("Lab", 0);
            k.vals.push(v);
            assert!(scan(&sample(vec![k])).is_err());
        }
        for (i, t, data) in [(0, 4, vec![1; 4]), (3, 1, sz("3")), (3, 4, vec![2; 2])] {
            let mut k = item("Lab", 0);
            k.vals[i].1 = t;
            k.vals[i].2 = data;
            assert!(scan(&sample(vec![k])).is_err());
        }
        assert!(scan(b"From: attachment").is_err());
        let mut data = sample(vec![item("Lab", 9)]);
        data[4] ^= 1;
        assert!(scan(&data).is_err());
    }

    #[test]
    fn report_binds_hive_and_windows_profile() {
        let d = dir("mail11-outlook");
        let (file, record, page) = (
            d.0.join("copy.NTUSER"),
            d.0.join("p.json"),
            d.0.join("p.html"),
        );
        let data = sample(vec![item("HIDDEN", 2)]);
        fs::write(&file, &data).unwrap();
        let anchor = hash(&data);
        let mut ctx = json!({"schema":"difiro.outlook-user/1","client":"Outlook classic","version":"16.0","profile_sha256":hash(b"A"),"hive_sha256":anchor});
        let run = |v: &serde_json::Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&record, &bytes).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(&bytes),
            ])
        };
        let r = run(&ctx);
        assert_eq!(r.code, 6);
        let (sha, _) = r.result.unwrap().report(&page, None, None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        ctx["profile_sha256"] = json!(hash(b"B"));
        assert!(
            run(&ctx)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        for (key, value) in [
            ("extra", json!("HIDDEN")),
            ("client", json!("Outlook")),
            ("version", json!("01.0")),
            ("hive_sha256", json!(hash(b"x"))),
            ("profile_sha256", json!(null)),
        ] {
            let mut bad = ctx.clone();
            bad[key] = value;
            assert_eq!(run(&bad).code, 4);
        }
        fs::write(&file, sample(vec![item("HIDDEN", 3)])).unwrap();
        assert_eq!(run(&ctx).code, 4);
    }

    #[test]
    fn vsto_copy_binds_registration_and_report() {
        let d = dir("mail12-vsto");
        let file = d.0.join("copy.ntuser");
        let record = d.0.join("profile.json");
        let copy = d.0.join("deployment.vsto");
        let page = d.0.join("out.html");
        let uri = "file:///C:/HIDDEN/A.vsto|vstolocal";
        let mut selected = item("Selected.HIDDEN", 3);
        selected.vals[2].2 = sz(uri);
        let data = sample(vec![item("Other", 2), selected]);
        let anchor = hash(&data);
        fs::write(&file, data).unwrap();
        let xml = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity name="A.vsto" version="1.2.3.4"/></assembly>"#;
        let mut ctx = json!({"schema":"difiro.outlook-user/2","client":"Outlook classic","version":"16.0","profile_sha256":hash(b"A"),"hive_sha256":anchor,"deployment":{"id_sha256":hash(b"Selected.HIDDEN"),"location_sha256":hash(uri.as_bytes()),"copy_sha256":hash(xml.as_bytes())}});
        let run = |v: &serde_json::Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&record, &bytes).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(&bytes),
            ])
        };
        assert_eq!(run(&ctx).code, 3);
        fs::write(&copy, xml).unwrap();
        let r = run(&ctx);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let j = serde_json::to_value(&result).unwrap();
        assert_eq!(j["deployment"]["file_name_matches"], true);
        assert_eq!(
            j["deployment"]["manifest_offset"],
            j["rows"][1]["manifest_offset"]
        );
        assert_eq!(j["deployment"]["use_confirmed"], false);
        let (sha, _) = result.report(&page, None, None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        for key in ["id_sha256", "location_sha256", "copy_sha256"] {
            let mut bad = ctx.clone();
            bad["deployment"][key] = json!(hash(b"Other"));
            assert_eq!(run(&bad).code, 4);
        }
        let mut bad = ctx.clone();
        bad["schema"] = json!("difiro.outlook-user/1");
        assert_eq!(run(&bad).code, 4);
        bad["deployment"] = json!(null);
        assert_eq!(run(&bad).code, 4);
        bad.as_object_mut().unwrap().remove("deployment");
        assert_eq!(run(&bad).code, 6);
        bad["schema"] = ctx["schema"].clone();
        assert_eq!(run(&bad).code, 4);
        let changed = xml.replace("A.vsto", "B.vsto");
        fs::write(&copy, &changed).unwrap();
        assert_eq!(run(&ctx).code, 4);
        ctx["deployment"]["copy_sha256"] = json!(hash(changed.as_bytes()));
        let r = run(&ctx).result.unwrap();
        assert_eq!(
            serde_json::to_value(&r).unwrap()["deployment"]["file_name_matches"],
            false
        );
        assert!(r.report(&page, Some(&sha), None).is_err());
    }
}
