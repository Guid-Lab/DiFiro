//! Re-evaluate the synthetic location claim against both HKCU projections and the lab list.
use super::*;
use profile::linked::{Evidence, Report as Profile};

#[derive(Debug, Serialize)]
pub struct Joined {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    station_link: &'static str,
    vm_execution: &'static str,
    profile: Profile,
    scope_version: u32,
    scope: Source,
    registrations: Source,
    disks: Source,
    rows: Vec<Checked>,
    without_location: Vec<Missing>,
    matches: usize,
}

#[derive(Debug, Serialize)]
struct Checked {
    #[serde(flatten)]
    association: Association,
    evidence: Option<Evidence>,
}

#[derive(Debug, Serialize)]
struct Missing {
    profile: String,
    registration: String,
}

impl Joined {
    pub(in crate::virt) fn new(profile: Profile, sample: Report) -> Self {
        let mut remaining: BTreeSet<_> = profile
            .registrations()
            .map(|(s, g)| (s.to_owned(), g.to_owned()))
            .collect();
        let mut rows = Vec::new();
        for mut a in sample.rows {
            let evidence = (a.registration_line != 0).then(|| {
                let key = a.registration.to_ascii_lowercase();
                remaining.remove(&(a.profile.clone(), key.clone()));
                let e = profile.evidence(&a.profile, &key, &a.name);
                // Keep absence/exclusion of a disk independent of any registration gaps.
                if a.disk_line != 0 {
                    a.reason = match (e.decision, a.mode.as_str()) {
                        ("uncertain", _) => e.reason,
                        ("wsl2", "wsl2") => profile.disk_reason(
                            &a.profile,
                            &key,
                            &a.location.volume,
                            &a.location.folder_id,
                            &a.location.filename,
                            &a.file_id,
                        ),
                        ("wsl2", "uncertain") => "uncertain_mode",
                        _ => "mode_conflict",
                    };
                }
                e
            });
            rows.push(Checked {
                association: a,
                evidence,
            });
        }
        let without_location = remaining
            .into_iter()
            .map(|(sid, id)| Missing {
                profile: sid,
                registration: id,
            })
            .collect();
        let matches = rows
            .iter()
            .filter(|r| r.association.reason == "matching_lab_location")
            .count();
        Self {
            schema: "difiro.virt-wsl-profile-disks/1",
            version: VERSION,
            state: "incomplete",
            station_link: "not_established",
            vm_execution: "not_established",
            profile,
            scope_version: sample.scope_version,
            scope: sample.scope,
            registrations: sample.registrations,
            disks: sample.disks,
            rows,
            without_location,
            matches,
        }
    }

    pub(in crate::virt) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "WSL disks · matching WSL 2 lab locations · {} · scope v{}",
                self.matches, self.scope_version
            ),
            "Synthetic labels. Files on the computer not checked. Row 0 means no link.".into(),
            self.profile.summary(),
        ];
        for (role, s) in [
            ("Locations", &self.registrations),
            ("Disks", &self.disks),
            ("Disk scope", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        for item in &self.rows {
            let r = &item.association;
            let l = &r.location;
            let sources = item.evidence.as_ref().map_or_else(
                || "-".into(),
                |e| {
                    format!(
                        "{} · {} · reads {} and {} · list {}",
                        e.decision, e.reason, e.pass_lines[0], e.pass_lines[1], e.listing_line
                    )
                },
            );
            lines.push(format!("{} ↔ {} · {} · {} · {} · {} · declared {} · {} / {} / {} · ID {} · profile {sources}",
                r.registration_line, r.disk_line, r.reason, r.profile, r.registration, r.name, r.mode,
                l.volume, l.folder_id, l.filename, r.file_id));
        }
        for r in &self.without_location {
            lines.push(format!("No location · {} · {}", r.profile, r.registration));
        }
        lines.join("\n")
    }
}
