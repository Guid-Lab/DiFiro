//! Reproduce HTML and its sidecar from a freshly validated, bounded snapshot.
use super::*;
use provenance::{Format, Hashes, parent};

pub(super) fn measure(name: &str, data: &[u8]) -> Stored {
    Stored {
        name: name.into(),
        bytes: data.len(),
        sha256: hash(data),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Generator {
    version: String,
    program_sha256: String,
    generated_unix_ns: u128,
}

#[derive(Serialize)]
struct Receipt<'a, T> {
    schema: &'static str,
    generator: Generator,
    inputs: &'a T,
    output: Stored,
}

/// Older formats of the same report are refused by name, never as damaged data.
fn supported(version: &str, first: usize) -> Result<()> {
    let revision = crate::lab_revision(version)?;
    ensure(
        revision >= first,
        &format!(
            "Unsupported report version: lab.{revision}. This program reproduces reports from lab.{first}; check an older one with the release that created it"
        ),
    )
}

pub(crate) trait SnapshotReport: Serialize + Sized {
    const TITLE: &'static str;
    const SCHEMA: &'static str;
    const FIRST: usize;
    fn summary(&self) -> String;

    fn report(&self, dir: &Path, path: &Path, reference: Option<&str>) -> Result<Hashes> {
        #[cfg(windows)]
        let (session, location) = {
            let session = storage::Tree::hold(dir)?;
            let location = storage::Tree::parent(path)?;
            location.require_outside(&session)?;
            (session, location)
        };
        let (sidecar, name) = Format::Html.paths(dir, path)?;
        let (generator, kept) = if let Some(sha) = reference {
            ensure(digest(sha), "Report record SHA-256 required")?;
            let bytes = storage::read(&sidecar, LIMIT)?;
            ensure(hash(&bytes) == sha, "Report record checksum does not match")?;
            #[derive(Deserialize)]
            struct Header {
                generator: Generator,
                output: Stored,
            }
            let header: Header = serde_json::from_slice(&bytes)?;
            (header.generator, Some((header.output, bytes)))
        } else {
            match storage::metadata(&sidecar) {
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
                Ok(_) => return Err(Error::Invalid("The report record already exists".into())),
            }
            (
                Generator {
                    version: VERSION.into(),
                    program_sha256: storage::program_hash()?,
                    generated_unix_ns: now()?,
                },
                None,
            )
        };
        supported(&generator.version, Self::FIRST)?;
        ensure(
            digest(&generator.program_sha256) && generator.generated_unix_ns > 0,
            "Invalid generator data",
        )?;
        let older = crate::lab_revision(&generator.version)? < crate::CURRENT_PAGES;
        let kept = kept.filter(|_| older);
        let page = if let Some((output, _)) = &kept {
            let page = storage::read(path, LIMIT)?;
            ensure(
                measure(&name, &page) == *output,
                "The report page was changed",
            )?;
            String::from_utf8(page)
                .map_err(|_| Error::Invalid("The report page is not UTF-8".into()))?
        } else {
            format!(
                "<!doctype html><html lang=en><meta charset=utf-8><title>DiFiro · {title}</title><style>body{{max-width:70rem;margin:3rem auto;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}h1{{color:#923900}}</style><h1>{title}</h1><pre>{}</pre><details><summary>Files and SHA-256 checksums</summary><pre>{}</pre></details></html>",
                crate::report::escape(&self.summary()),
                crate::report::escape(&serde_json::to_string_pretty(self)?),
                title = Self::TITLE
            )
        };
        let output = measure(&name, page.as_bytes());
        let mut receipt = serde_json::to_vec_pretty(&Receipt {
            schema: Self::SCHEMA,
            generator,
            inputs: self,
            output,
        })?;
        ensure(receipt.len() <= LIMIT, "Report record too large")?;
        if let Some((_, saved)) = kept
            && crate::legacy::plain(&saved) == crate::legacy::plain(&receipt)
        {
            receipt = saved;
        }
        let hashes = Hashes {
            output: hash(page.as_bytes()),
            receipt: hash(&receipt),
            note: older.then_some(crate::PAGE_NOTE),
        };
        if let Some(sha) = reference {
            ensure(
                hashes.receipt == sha,
                "The report record does not match the reproduced state",
            )?;
        } else {
            storage::write_new(path, page.as_bytes())?;
            storage::write_new(&sidecar, &receipt)?;
            storage::sync_dir(parent(path))?;
        }
        ensure(
            storage::read(path, page.len())? == page.as_bytes()
                && storage::read(&sidecar, LIMIT)? == receipt,
            "Report and report record not confirmed",
        )?;
        #[cfg(windows)]
        {
            session.check()?;
            location.check()?;
        }
        Ok(hashes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_report_formats_are_refused_by_name() {
        for first in [
            <chain::History as SnapshotReport>::FIRST,
            <recovery::Snapshot as SnapshotReport>::FIRST,
        ] {
            assert!(supported(&format!("0.1.0-lab.{first}"), first).is_ok());
            assert!(supported(VERSION, first).is_ok());
            let old = supported(&format!("0.1.0-lab.{}", first - 1), first).unwrap_err();
            let old = old.to_string();
            assert!(old.contains(&format!("Unsupported report version: lab.{}", first - 1)));
            assert!(old.contains(&format!("from lab.{first}")));
            let unknown = supported("0.1.0-lab.999", first).unwrap_err();
            assert!(unknown.to_string().contains("Unsupported DiFiro version"));
        }
    }
}
