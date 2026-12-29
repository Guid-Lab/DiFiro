//! Two operator-supplied synthetic copies and an independently pinned catalog.
//! No path resolution from metadata, no native configuration parser.
use super::*;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    common: Common,
    catalog: Source,
    rows: [Measurement; 2],
    both_match: bool,
}

#[derive(Debug, Serialize)]
struct Measurement {
    role: &'static str,
    catalog_line: usize,
    root: String,
    name: String,
    bytes: usize,
    source: Source,
    reason: &'static str,
    link: Option<Binding>,
}

#[derive(Debug, Serialize)]
struct Binding {
    configuration: String,
    settings_line: usize,
    mapping_line: usize,
}

struct Entry<'a> {
    line: usize,
    id: &'a str,
    root: &'a str,
    name: &'a str,
    sha: &'a str,
}

fn entries(source: &Source) -> Result<BTreeMap<&str, Entry<'_>>> {
    let mut entries = BTreeMap::new();
    let mut ids = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for (line, text) in lab::rows(source, "difiro.virt-config-catalog/1")? {
        let [role, id, root, name, size, sha] = text.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        ensure(
            matches!(role, "current" | "checkpoint")
                && profile::guid(id)
                && ids.insert(id.to_ascii_lowercase())
                && wsl::identifier(root)
                && wsl::identifier(name)
                && name.ends_with(".vmcx")
                && size == "36"
                && crate::digest(sha)
                && hashes.insert(sha.to_ascii_lowercase())
                && entries
                    .insert(
                        role,
                        Entry {
                            line,
                            id,
                            root,
                            name,
                            sha,
                        },
                    )
                    .is_none(),
            "Invalid or repeated entry in the lab copy inventory",
        )?;
    }
    ensure(entries.len() == 2, "Two configuration roles are required")?;
    Ok(entries)
}

fn measure(
    common: &Common,
    role: &'static str,
    entry: &Entry<'_>,
    (path, pin): (&str, &str),
) -> Result<Measurement> {
    let file = Path::new(path);
    let label = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .filter(|s| wsl::identifier(s))
            .map(String::from)
            .ok_or_else(invalid)
    };
    let root = label(file.parent().ok_or_else(invalid)?)?;
    let name = label(file)?;
    ensure(name.ends_with(".vmcx"), "A .vmcx lab copy is required")?;
    let source = Source::bounded(path, pin, 36)?;
    // Store only closed fixture bytes. The marker is not a source of identity.
    ensure(
        ["active", "checkpoint", "foreign"]
            .iter()
            .any(|tag| source.tsv == format!("DIFIRO-FIXTURE-ONLY-{tag:.<16}")),
        "Synthetic configuration copies only",
    )?;
    let mut link = None;
    let reason = if !entry.sha.eq_ignore_ascii_case(&source.sha256) {
        "different_copy_digest"
    } else if root != entry.root || name != entry.name {
        "different_copy_location"
    } else if let Some(pair) = &common.link {
        let (settings_line, mapping_line) = if role == "current" {
            (pair.current_line, pair.current_mapping_line)
        } else {
            (pair.point_line, pair.point_mapping_line)
        };
        let row = common
            .settings
            .rows
            .iter()
            .find(|r| r.line == settings_line)
            .ok_or_else(invalid)?;
        if row.file != name
            || !row.configuration.eq_ignore_ascii_case(entry.id)
            || row.kind != role
            || row.mapping_line != Some(mapping_line)
        {
            "different_copy_settings"
        } else {
            link = Some(Binding {
                configuration: row.configuration.clone(),
                settings_line,
                mapping_line,
            });
            "matching_lab_copy"
        }
    } else {
        "unresolved_inventory"
    };
    Ok(Measurement {
        role,
        catalog_line: entry.line,
        root,
        name,
        bytes: source.tsv.len(),
        source,
        reason,
        link,
    })
}

pub(in crate::virt) fn compare(
    common: Common,
    catalog: Source,
    inputs: [(&str, &str); 2],
) -> Result<Report> {
    let map = entries(&catalog)?;
    let rows = [
        measure(&common, "current", &map["current"], inputs[0])?,
        measure(&common, "checkpoint", &map["checkpoint"], inputs[1])?,
    ];
    Ok(Report {
        schema: "difiro.virt-config-copies/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        common,
        catalog,
        both_match: rows.iter().all(|r| r.link.is_some()),
        rows,
    })
}

impl Report {
    #[cfg(test)]
    pub(in crate::virt) fn pin_lab_paths(&mut self, version: &'static str, root: &str) {
        self.version = version;
        for row in &mut self.rows {
            row.source.path = format!(r"{root}\{}\{}", row.root, row.name);
        }
    }

    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = String::from("Hyper-V · lab copies · VMCX format not read\n");
        for r in &self.rows {
            s.push_str(&format!(
                "{} · {} · {}/{} · {} B · SHA-256 {}",
                r.role, r.reason, r.root, r.name, r.bytes, r.source.sha256
            ));
            if let Some(b) = &r.link {
                s.push_str(&format!(
                    " · settings {} · ID map {}",
                    b.settings_line, b.mapping_line
                ));
            }
            s.push('\n');
        }
        s.push_str(&self.common.summary());
        s
    }
}
