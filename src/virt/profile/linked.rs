//! A lab reference is not proof of workstation identity or an independent observation.
use super::*;
use std::collections::BTreeSet;

const LIST: &str = "difiro.virt-wsl-lab/1";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    station_link: &'static str,
    listing_independence: &'static str,
    vm_execution: &'static str,
    capture: super::Report,
    listing: Source,
    listing_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hive: Option<regf::Copy>,
    rows: Vec<Row>,
    uncertain: usize,
}

#[derive(Debug, Serialize)]
struct Row {
    registration: String,
    pass_lines: [Option<usize>; 2],
    listed: Option<Listed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hive_status: Option<&'static str>,
    decision: &'static str,
    reason: &'static str,
}

#[derive(Debug, Serialize)]
struct Listed {
    source_line: usize,
    name: String,
    version: String,
}

fn parse(listing: &Source) -> Result<(String, BTreeMap<String, Listed>)> {
    let mut lines = listing.tsv.lines();
    let sid = header(&mut lines, LIST)?;
    validate_sid(sid)?;
    let mut entries = BTreeMap::new();
    for (i, s) in lines.enumerate() {
        let fields = s.split('\t').collect::<Vec<_>>();
        let [id, name, v] = fields[..] else {
            return Err(invalid());
        };
        ensure(
            i < 64
                && guid(id)
                && id == id.to_ascii_lowercase()
                && wsl::identifier(name)
                && (matches!(v, "-" | "denied" | "wrong-type") || number::<u32>(v).is_ok()),
            "Invalid row in the WSL lab list",
        )?;
        let row = Listed {
            source_line: i + 2,
            name: name.into(),
            version: v.into(),
        };
        ensure(
            entries.insert(id.to_owned(), row).is_none(),
            "Repeated GUID in the WSL list",
        )?;
    }
    Ok((sid.into(), entries))
}

pub(in crate::virt) fn compare(capture: super::Report, listing: Source) -> Result<Report> {
    compare_inner(capture, listing, None)
}

pub(in crate::virt) fn with_hive(
    capture: super::Report,
    listing: Source,
    path: &str,
    pin: &str,
) -> Result<Report> {
    compare_inner(capture, listing, Some(regf::Copy::read(path, pin, None)?))
}

pub(in crate::virt) fn with_import(
    capture: super::Report,
    listing: Source,
    path: &str,
    pin: &str,
    reference: Source,
) -> Result<Report> {
    compare_inner(
        capture,
        listing,
        Some(regf::Copy::read(path, pin, Some(reference))?),
    )
}

fn compare_inner(
    capture: super::Report,
    listing: Source,
    hive: Option<regf::Copy>,
) -> Result<Report> {
    let (listing_profile, mut entries) = parse(&listing)?;
    let (_, modes) = wsl::parse(&capture.scope)?;
    let [first, second] = &capture.passes;
    let ids: BTreeSet<_> = first
        .rows
        .iter()
        .chain(&second.rows)
        .map(|r| r.registration.clone())
        .chain(entries.keys().cloned())
        .chain(hive.iter().flat_map(|h| h.registrations.keys().cloned()))
        .collect();
    // Distinct GUIDs sharing a name cannot disambiguate each other, even across files.
    let mut names = BTreeMap::<String, BTreeSet<&str>>::new();
    for (name, id) in first
        .rows
        .iter()
        .chain(&second.rows)
        .map(|r| (&r.name, &r.registration))
        .chain(entries.iter().map(|(id, r)| (&r.name, id)))
        .chain(
            hive.iter()
                .flat_map(|h| h.registrations.iter().map(|(id, r)| (&r.name.value, id))),
        )
    {
        names
            .entry(name.to_ascii_lowercase())
            .or_default()
            .insert(id);
    }
    let ambiguous: BTreeSet<_> = names
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(name, _)| name)
        .collect();
    let mut rows = Vec::new();
    for registration in ids {
        let pair = [first, second].map(|p| p.rows.iter().find(|r| r.registration == registration));
        let listed = entries.remove(&registration);
        let hive_status =
            hive.as_ref()
                .map(|h| match (h.registrations.get(&registration), pair[0]) {
                    (None, _) => "hive_missing_registration",
                    (Some(_), None) => "missing_registration",
                    (Some(_), Some(_)) if capture.comparison != "matching_projection" => {
                        "passes_unconfirmed"
                    }
                    (Some(r), Some(a)) => r.status(a),
                });
        let (decision, reason) = if capture.comparison != "matching_projection" {
            ("uncertain", capture.comparison)
        } else if listing_profile != capture.profile {
            ("uncertain", "profile_mismatch")
        } else if let Some(a) = pair[0] {
            match &listed {
                None => ("uncertain", "missing_listing"),
                Some(b) if a.name != b.name => ("uncertain", "name_mismatch"),
                Some(_) if ambiguous.contains(&a.name.to_ascii_lowercase()) => {
                    ("uncertain", "ambiguous_name")
                }
                Some(b) => wsl::mode(&a.flags, &b.version, &a.filesystem_version, &modes),
            }
        } else {
            ("uncertain", "missing_registration")
        };
        let (decision, reason) = match hive_status {
            Some(status) if status != "matching_hive" && decision != "uncertain" => {
                ("uncertain", status)
            }
            _ => (decision, reason),
        };
        rows.push(Row {
            hive_status,
            registration,
            pass_lines: pair.map(|r| r.map(|e| e.source_line)),
            listed,
            decision,
            reason,
        });
    }
    let uncertain = rows.iter().filter(|r| r.decision == "uncertain").count();
    Ok(Report {
        schema: if hive.is_some() {
            "difiro.virt-wsl-linked/2"
        } else {
            "difiro.virt-wsl-linked/1"
        },
        hive,
        version: VERSION,
        state: "incomplete",
        station_link: "not_established",
        // Matching passes, REGF and file IDs cannot establish how the list was made.
        listing_independence: "not_established",
        vm_execution: "not_established",
        capture,
        listing,
        listing_profile,
        rows,
        uncertain,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let c = &self.capture;
        let mut lines = vec![
            format!(
                "WSL · lab comparison · {} · uncertain {} of {}",
                c.comparison,
                self.uncertain,
                self.rows.len()
            ),
            "A common computer, independence of the list and a start are not confirmed.".into(),
            format!("WSL list independence · {}", self.listing_independence),
            format!(
                "HKCU64 · {} · {} · UTC {} to {}",
                c.profile, c.account, c.origin.started_utc, c.origin.ended_utc
            ),
            format!("List SID · {}", self.listing_profile),
        ];
        for (role, s) in [
            ("Inventory", &c.inventory),
            ("List", &self.listing),
            ("Range", &c.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        for (i, p) in c.passes.iter().enumerate() {
            lines.push(format!(
                "Read {} · {} {} · entries {}",
                i + 1,
                p.stage,
                p.code,
                p.rows.len()
            ));
        }
        if let Some(h) = &self.hive {
            lines.push(format!(
                "REGF · {} · {} B · SHA-256 {} · lab copy, profile unconfirmed",
                h.path, h.bytes, h.sha256
            ));
            if let Some(i) = &h.import {
                lines.push(format!(
                    "WSL import · {} · SHA-256 {} · row 2 · {} · BasePath {} · VhdFileName {}",
                    i.source.path, i.source.sha256, i.registration, i.base.status, i.name.status
                ));
            }
        }
        for r in &self.rows {
            let [a, b] = c.passes.each_ref().map(|p| {
                p.rows
                    .iter()
                    .find(|e| e.registration == r.registration)
                    .map_or_else(
                        || "-".into(),
                        |e| {
                            format!(
                                "{} · {} · Flags {} · FS {}",
                                e.source_line, e.name, e.flags, e.filesystem_version
                            )
                        },
                    )
            });
            let lab = r.listed.as_ref().map_or_else(
                || "-".into(),
                |e| format!("{} · {} · version {}", e.source_line, e.name, e.version),
            );
            lines.push(format!(
                "{} · {} · {} · read 1 · {a} · read 2 · {b} · list {lab}",
                r.registration, r.decision, r.reason
            ));
            if let Some(status) = r.hive_status {
                lines.push(format!("REGF · {status}"));
                if let Some(rec) = self
                    .hive
                    .as_ref()
                    .and_then(|h| h.registrations.get(&r.registration))
                {
                    lines.push(format!(
                        "Lxss · NK {} · positions relative to the first HBIN block",
                        rec.key_offset
                    ));
                    for (label, f) in [
                        ("DistributionName", &rec.name),
                        ("Flags", &rec.flags),
                        ("Version", &rec.filesystem_version),
                    ] {
                        if let (Some(offset), Some(kind)) = (f.value_offset, f.kind) {
                            lines
                                .push(format!("{label} · VK {offset} · type {kind} · {}", f.value));
                        } else {
                            lines.push(format!("{label} · none"));
                        }
                    }
                }
            }
        }
        lines.join("\n")
    }
}

#[derive(Debug, Serialize)]
pub(in crate::virt) struct Evidence {
    pub(in crate::virt) pass_lines: [usize; 2],
    pub(in crate::virt) listing_line: usize,
    pub(in crate::virt) decision: &'static str,
    pub(in crate::virt) reason: &'static str,
}

impl Report {
    pub(in crate::virt) fn disk_reason(
        &self,
        sid: &str,
        guid: &str,
        volume: &str,
        folder: &str,
        name: &str,
        file: &str,
    ) -> &'static str {
        let Some(i) = self.hive.as_ref().and_then(|h| h.import.as_ref()) else {
            return "matching_lab_location";
        };
        if i.sid != sid || !i.registration.eq_ignore_ascii_case(guid) {
            "import_registration_conflict"
        } else if i.base.status != "equal" || i.name.status != "equal" {
            "import_fields_unconfirmed"
        } else if i.volume != volume || i.folder != folder || i.filename != name || i.file != file {
            "import_identity_conflict"
        } else {
            "matching_lab_location"
        }
    }

    pub(in crate::virt) fn evidence(&self, sid: &str, guid: &str, name: &str) -> Evidence {
        let missing = |reason| Evidence {
            pass_lines: [0; 2],
            listing_line: 0,
            decision: "uncertain",
            reason,
        };
        if sid != self.capture.profile || sid != self.listing_profile {
            return missing("profile_mismatch");
        }
        let Some(row) = self
            .rows
            .iter()
            .find(|r| r.registration.eq_ignore_ascii_case(guid))
        else {
            return missing("unknown_registration");
        };
        let mut evidence = Evidence {
            pass_lines: row.pass_lines.map(Option::unwrap_or_default),
            listing_line: row.listed.as_ref().map_or(0, |v| v.source_line),
            decision: row.decision,
            reason: row.reason,
        };
        if row.decision != "uncertain" && row.listed.as_ref().is_none_or(|v| v.name != name) {
            evidence.decision = "uncertain";
            evidence.reason = "name_mismatch";
        }
        evidence
    }

    pub(in crate::virt) fn registrations(&self) -> impl Iterator<Item = (&str, &str)> {
        self.rows.iter().flat_map(|row| {
            let capture = row.pass_lines.iter().any(Option::is_some);
            let listing =
                row.listed.is_some() && (!capture || self.listing_profile != self.capture.profile);
            [
                capture.then_some(self.capture.profile.as_str()),
                listing.then_some(self.listing_profile.as_str()),
            ]
            .into_iter()
            .flatten()
            .map(|sid| (sid, row.registration.as_str()))
        })
    }
}
