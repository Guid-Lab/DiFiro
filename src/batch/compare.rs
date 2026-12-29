//! RUN-11. View `compare=` of a checked session: two autostart readings side by side.
//! The session, both readings and their manifests stay unchanged.
use super::{Session, hash, storage};
use crate::run_list::{Comparison, STATE_KINDS, STATE_LIMIT, Side, State};
use crate::{Error, Result, ensure};
use std::path::Path;

pub(super) const PREFIX: &str = "compare=";

impl Session {
    /// Every view of a session. Only the comparison reads the preserved sources again.
    pub(crate) fn viewed(self, dir: &Path, query: &str) -> Result<Self> {
        if query.starts_with(PREFIX) {
            self.compared(dir, query)
        } else {
            self.filtered(query)
        }
    }

    pub(super) fn compared(mut self, dir: &Path, query: &str) -> Result<Self> {
        for (a, b) in self.pairs(query)? {
            let kind = self.index.items[a].profile.clone();
            let (x, first) = self.state(dir, a)?;
            let (y, second) = self.state(dir, b)?;
            self.comparisons
                .push(Comparison::new(&kind, [x, y], &first, &second)?);
        }
        self.compare = Some(query.to_owned());
        Ok(self)
    }

    fn pairs(&self, query: &str) -> Result<Vec<(usize, usize)>> {
        let ids = query.strip_prefix(PREFIX).unwrap_or_default();
        let items = &self.index.items;
        if ids == "*" {
            let mut out = Vec::new();
            for kind in STATE_KINDS {
                let found: Vec<usize> = (0..items.len())
                    .filter(|&i| items[i].profile == kind)
                    .collect();
                match found[..] {
                    [] | [_] => (),
                    [a, b] => out.push((a, b)),
                    _ => {
                        return Err(Error::Invalid(
                            "More than two reads of the same kind. Specify two items: compare=BEFORE,AFTER"
                                .into(),
                        ));
                    }
                }
            }
            ensure(
                !out.is_empty(),
                "The session does not have two autostart reads of the same kind",
            )?;
            return Ok(out);
        }
        let (a, b) = ids
            .split_once(',')
            .filter(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains(','))
            .ok_or_else(|| {
                Error::Invalid(
                    "Comparison requires two items: compare=BEFORE,AFTER or compare=*".into(),
                )
            })?;
        let find = |id: &str| {
            items
                .iter()
                .position(|r| r.id == id)
                .ok_or_else(|| Error::Invalid(format!("No item to compare: {id:?}")))
        };
        let (a, b) = (find(a)?, find(b)?);
        ensure(a != b, "Comparison requires two different items")?;
        ensure(
            items[a].profile == items[b].profile,
            "The compared items have different read types",
        )?;
        ensure(
            STATE_KINDS.contains(&items[a].profile.as_str()),
            "This read type has no autostart state comparison",
        )?;
        Ok(vec![(a, b)])
    }

    /// A failed item is a state that nobody read. It never turns into an empty list.
    fn state(&self, dir: &Path, i: usize) -> Result<(Side, State)> {
        let row = &self.index.items[i];
        let mut side = Side {
            source_id: row.id.clone(),
            folder: row.folder.clone(),
            source_sha256: None,
            interval: None,
        };
        if let Some(error) = &row.error {
            let state = State::unread(format!("Item ended with an error · {error} · gap"));
            return Ok((side, state));
        }
        if self.observations[i].run_list.is_none() {
            return Ok((
                side,
                State::unread("Item without a checked read · gap".into()),
            ));
        }
        let source = row
            .files
            .iter()
            .find(|f| f.name == "source.bin")
            .ok_or_else(|| Error::Invalid("No comparison source".into()))?;
        let raw = storage::read(&dir.join(&row.folder).join("source.bin"), STATE_LIMIT)?;
        ensure(
            hash(&raw) == source.sha256,
            "The comparison source changed after the session check",
        )?;
        side.source_sha256 = Some(source.sha256.clone());
        Ok((side, State::read(&row.profile, &raw)?))
    }

    pub fn comparison_summaries(&self) -> impl Iterator<Item = (&str, String)> {
        self.comparisons.iter().map(|c| (c.folders(), c.summary()))
    }
}
