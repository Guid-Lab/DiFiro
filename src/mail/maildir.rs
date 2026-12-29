//! MAIL-08. Explicit, offline copy of a cur/tmp folder. Each EML stands alone.
//! A writer layout is not a client signature. Never parse new or temporary data.
use super::{
    Report, Result, Serialize, VERSION, container::mbox, ensure, hash, parse, storage, stored,
};
use std::path::{Path, PathBuf};

const LIMIT: usize = 8 * 1024 * 1024;
/// Thunderbird and Betterbird, one `*.eml` per message, optional client lines first.
pub(super) const RAW: &str = "maildir-cur/1";
/// SeaMonkey, digits only, one MBOX record per file.
pub(super) const FRAMED: &str = "maildir-seamonkey/1";
const FILES: usize = 256;
const ITEMS: usize = 8192;

#[derive(Debug, Serialize)]
pub struct Index {
    schema: &'static str,
    version: &'static str,
    pub(super) state: &'static str,
    limitation: &'static str,
    variant: &'static str,
    #[serde(skip)]
    pub(super) root: PathBuf,
    source: String,
    bytes: usize,
    inventory_sha256: String,
    entries: Vec<Entry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<super::store::Comparison>,
}

#[derive(Debug, Serialize)]
struct Entry {
    name_sha256: String,
    bytes: usize,
    sha256: String,
    #[serde(flatten)]
    body: Body,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Body {
    Raw {
        client_fields: Option<stored::ClientFields>,
        message: Box<Report>,
    },
    Record(Box<mbox::Entry>),
}

impl Entry {
    fn message(&self) -> &Report {
        match &self.body {
            Body::Raw { message, .. } => message,
            Body::Record(entry) => &entry.message,
        }
    }
}

/// Every name follows one client. A mixed folder has no single observed writer.
fn layout(names: &[String]) -> Result<&'static str> {
    let eml = |name: &String| {
        Path::new(name)
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("eml"))
    };
    let digits = |name: &String| name.len() <= 20 && name.bytes().all(|c| c.is_ascii_digit());
    if names.iter().all(eml) {
        Ok(RAW)
    } else if names.iter().all(digits) {
        Ok(FRAMED)
    } else {
        Err(crate::Error::Invalid(
            "cur requires either only EML files or only numeric names".into(),
        ))
    }
}

fn body(variant: &str, name_sha256: &str, data: &[u8]) -> Result<Body> {
    if variant == FRAMED {
        return mbox::inspect(data, mbox::STORED)
            .ok()
            .and_then(mbox::Index::single)
            .map(|entry| Body::Record(Box::new(entry)))
            .ok_or_else(|| {
                crate::Error::Invalid("One full entry in a SeaMonkey file is required".into())
            });
    }
    let client_fields = stored::client_fields(data, 0);
    let start = client_fields.as_ref().map_or(0, |f| f.end);
    let source = format!("cur · name SHA-256 {name_sha256}");
    Ok(Body::Raw {
        message: Box::new(parse(source, &data[start..])),
        client_fields,
    })
}

fn names(dir: &Path, limit: usize) -> Result<Vec<String>> {
    let mut list = Vec::new();
    for entry in storage::entries(dir)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| crate::Error::Invalid("Ambiguous name in the Maildir copy".into()))?;
        storage::windows_component(&name)?;
        ensure(list.len() < limit, "Too many entries in the Maildir copy")?;
        list.push(name);
    }
    list.sort_unstable();
    Ok(list)
}

fn inventory(root: &Path) -> Result<Vec<String>> {
    ensure(
        names(root, 2)? == ["cur", "tmp"],
        "The Maildir copy must contain only cur and tmp",
    )?;
    let tmp = root.join("tmp");
    if let Some(item) = storage::entries(&tmp)?.next() {
        item?;
        return Err(crate::Error::Invalid(
            "tmp is not empty in the Maildir copy".into(),
        ));
    }
    let files = names(&root.join("cur"), FILES)?;
    ensure(!files.is_empty(), "cur is empty in the Maildir copy")?;
    let mut seen = std::collections::BTreeSet::new();
    for name in &files {
        ensure(name.is_ascii(), "File names in cur must be ASCII")?;
        ensure(
            seen.insert(name.to_ascii_lowercase()),
            "Ambiguous EML names",
        )?;
    }
    Ok(files)
}

pub(super) fn inspect(root: &Path) -> Result<Index> {
    let root = storage::local(root)?;
    #[cfg(windows)]
    let held = storage::Tree::hold(&root)?;
    let names = inventory(&root)?;
    let variant = layout(&names)?;
    let cur = root.join("cur");
    #[cfg(windows)]
    let held_cur = storage::Tree::hold(&cur)?;
    let source = storage::canonical(&root)?.display().to_string();
    let mut entries = Vec::new();
    let mut bytes = 0;
    let mut budget = ITEMS;
    let mut inventory_bytes = Vec::new();
    for name in &names {
        let data = storage::read(&cur.join(name), LIMIT - bytes)?;
        bytes += data.len();
        let name_sha256 = hash(name.as_bytes());
        let body = body(variant, &name_sha256, &data)?;
        let entry = Entry {
            bytes: data.len(),
            sha256: hash(&data),
            name_sha256,
            body,
        };
        let message = entry.message();
        ensure(message.state == "ok", "Incomplete EML or MIME in cur")?;
        let cost = message.parts.len()
            + message
                .fields
                .iter()
                .map(|f| f.line_starts.len() + f.identifiers.len())
                .sum::<usize>();
        ensure(cost <= budget, "Maildir item limit exceeded")?;
        budget -= cost;
        // Fixed-width lowercase hex pairs, sorted by original ASCII leaf name.
        inventory_bytes.extend_from_slice(entry.name_sha256.as_bytes());
        inventory_bytes.extend_from_slice(entry.sha256.as_bytes());
        entries.push(entry);
    }
    for (name, entry) in names.iter().zip(&entries) {
        let (size, sum) = storage::fingerprint(&cur.join(name), entry.bytes)?;
        ensure(
            size == entry.bytes && sum == entry.sha256,
            "Changed file in cur",
        )?;
    }
    ensure(inventory(&root)? == names, "Maildir file list changed")?;
    #[cfg(windows)]
    {
        held_cur.check()?;
        held.check()?;
    }
    Ok(Index {
        schema: "difiro.maildir-cur/3",
        version: VERSION,
        state: "incomplete",
        variant,
        limitation: "client_and_completeness_unknown",
        root,
        source,
        bytes,
        inventory_sha256: hash(&inventory_bytes),
        entries,
        profile: None,
    })
}

impl Index {
    pub(super) fn bind(&mut self, anchor: &str, record: &Path, sum: &str) -> Result<()> {
        let declared = super::store::declared(&self.inventory_sha256, anchor, record, sum)?;
        self.profile = Some(declared.compare(
            self.variant,
            &self.inventory_sha256,
            self.entries.iter().map(Entry::message),
        ));
        self.schema = "difiro.maildir-cur/4";
        Ok(())
    }

    pub(super) fn summary(&self) -> String {
        let mut s = format!(
            "Maildir · {} · layout {} · files in cur · {} · {} B\nList SHA-256 · {}\nClient, version and mailbox completeness not determined. Positions are within each file.\n",
            self.source,
            self.variant,
            self.entries.len(),
            self.bytes,
            self.inventory_sha256
        );
        if let Some(profile) = &self.profile {
            s.push_str(&profile.summary());
        }
        for entry in &self.entries {
            match &entry.body {
                Body::Raw {
                    client_fields: Some(fields),
                    ..
                } => s.push_str(&fields.summary()),
                Body::Raw { .. } => (),
                Body::Record(record) => record.framing(&mut s),
            }
            s.push_str(&entry.message().summary());
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::{Dir, dir};
    use std::fs;

    const HEAD: &str = "From: lab@example.invalid\r\nTo: HIDDEN@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\n";
    const BODY: &str = "\r\nFrom - Mon Jan 01 00:01:00 2024\r\n>From sample\r\n";
    fn setup(tag: &str) -> (Dir, PathBuf, PathBuf) {
        let d = dir(tag);
        let root = d.0.join("archive.MAILDIR");
        let cur = root.join("cur");
        fs::create_dir_all(&cur).unwrap();
        fs::create_dir(root.join("tmp")).unwrap();
        (d, root, cur)
    }
    #[test]
    fn separate_files_and_mime() {
        let (_d, root, cur) = setup("maildir-mime");
        let plain = format!("{HEAD}{BODY}");
        let other = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=Z\r\n\r\n--Z\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nAQI=\r\n--Z--\r\n"
        );
        fs::write(cur.join("z.EML"), &other).unwrap();
        fs::write(cur.join("HIDDEN.eml"), &plain).unwrap();
        let index = inspect(&root).unwrap();
        let [a, b] = &index.entries[..] else { panic!() };
        assert_eq!(a.message().sha256, hash(plain.as_bytes()));
        assert_eq!(b.message().sha256, hash(other.as_bytes()));
        assert_eq!(b.message().parts.len(), 1);
        assert!(index.summary().contains(&hash(&[1, 2])));
        assert!(!index.summary().contains("HIDDEN"));
        assert!(!serde_json::to_string(&index).unwrap().contains("HIDDEN"));
        fs::write(cur.join("z.EML"), other.replace("--Z--", "--X--")).unwrap();
        assert!(inspect(&root).is_err());
    }
    #[test]
    fn reject_partial_layouts_and_limits() {
        let (_d, root, cur) = setup("maildir-limit");
        assert!(inspect(&root).is_err());
        let ok = format!("{HEAD}{BODY}");
        fs::write(cur.join("a.eml"), &ok).unwrap();
        for path in [
            root.join("tmp/x.eml"),
            root.join("unknown"),
            cur.join("bad.txt"),
        ] {
            fs::write(&path, &ok).unwrap();
            assert!(inspect(&root).is_err());
            fs::remove_file(path).unwrap();
        }
        let excess = cur.join("extra.eml");
        fs::create_dir(&excess).unwrap();
        assert!(inspect(&root).is_err());
        fs::remove_dir(&excess).unwrap();
        fs::File::create(&excess)
            .unwrap()
            .set_len(LIMIT as u64)
            .unwrap();
        assert!(inspect(&root).is_err());
        fs::remove_file(excess).unwrap();
        for i in 0..FILES {
            fs::write(cur.join(format!("{i}.eml")), &ok).unwrap();
        }
        assert!(inspect(&root).is_err());
    }
    #[test]
    fn replay_binds_names_and_duplicate_copies() {
        let (d, root, cur) = setup("maildir-replay");
        let page = d.0.join("report.html");
        let data = format!("{HEAD}{BODY}");
        for name in ["a.eml", "b.eml"] {
            fs::write(cur.join(name), &data).unwrap();
        }
        assert_eq!(inspect(&root).unwrap().entries.len(), 2);
        let read = || crate::mail::inspect(&root).unwrap();
        assert!(read().report(&cur.join("bad.html"), None, None).is_err());
        let (sum, _) = read().report(&page, None, None).unwrap();
        read().report(&page, Some(&sum), None).unwrap();
        fs::rename(cur.join("a.eml"), cur.join("c.eml")).unwrap();
        assert!(read().report(&page, Some(&sum), None).is_err());
    }
    #[test]
    fn client_layouts_are_not_mixed() {
        let (_d, root, cur) = setup("maildir-clients");
        let fields =
            "X-Mozilla-Status: 0001\r\nX-Mozilla-Status2: 00000000\r\nX-Mozilla-Keys:   \r\n";
        let mail = format!("{HEAD}\r\n>From sample\r\n");
        let raw = format!("{fields}{mail}");
        fs::write(cur.join("1.M2P3Q4.HIDDEN.eml"), &raw).unwrap();
        let index = inspect(&root).unwrap();
        let [e] = &index.entries[..] else { panic!() };
        assert_eq!((index.variant, e.bytes), (RAW, raw.len()));
        assert_eq!(e.sha256, hash(raw.as_bytes()));
        assert_eq!(e.message().sha256, hash(mail.as_bytes()));
        let name = hash(b"1.M2P3Q4.HIDDEN.eml");
        assert_eq!(
            index.inventory_sha256,
            hash(format!("{name}{}", hash(raw.as_bytes())).as_bytes())
        );
        assert!(index.summary().contains("X-Mozilla-Status 0001"));
        assert!(!index.summary().contains("HIDDEN"));

        let digits = cur.join("1797953282409000");
        let framed = format!("From - Mon Jan 01 00:01:00 2024\r\n{raw}\r\n");
        fs::write(&digits, &framed).unwrap();
        assert!(inspect(&root).is_err());
        fs::remove_file(cur.join("1.M2P3Q4.HIDDEN.eml")).unwrap();
        let index = inspect(&root).unwrap();
        let [e] = &index.entries[..] else { panic!() };
        assert_eq!((index.variant, e.bytes), (FRAMED, framed.len()));
        assert_eq!(e.message().sha256, hash(mail.as_bytes()));
        let json = serde_json::to_value(&index).unwrap();
        let entry = &json["entries"][0];
        assert_eq!(entry["ambiguous_quotes"], 1);
        assert_eq!(entry["client_fields"]["status"], "0001");
        assert_eq!(entry["message"]["sha256"], hash(mail.as_bytes()));
        for bad in [raw.clone(), framed.repeat(2), framed.replace("\r\n", "\n")] {
            fs::write(&digits, bad).unwrap();
            assert!(inspect(&root).is_err());
        }
        fs::write(&digits, &framed).unwrap();
        fs::rename(&digits, cur.join("1797953282409000x")).unwrap();
        assert!(inspect(&root).is_err());
    }
}
