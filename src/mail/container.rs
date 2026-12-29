//! MAIL-05–06, MAIL-08. Inventory and selected MSG streams and PFF properties. Neither an extension nor MS-PST §2.2.2.6
//! dwMagic at offset zero establishes type, validity, client or message count.
pub(super) mod header;
pub(super) mod mbox;
pub(super) mod msg;
pub(super) mod outlook;
pub(super) mod pff;

fn unicode_headers(data: &[u8]) -> bool {
    let (pairs, rest) = data.as_chunks::<2>();
    !pairs.is_empty()
        && rest.is_empty()
        && char::decode_utf16(pairs.iter().copied().map(u16::from_le_bytes))
            .all(|c| matches!(c, Ok(v) if v != '\0'))
}
use super::{Result, Serialize, VERSION, ensure, storage};
use std::path::Path;

const LIMIT: usize = crate::modules::limit(64 << 30);
const MAGIC: &[u8; 4] = b"!BDN";

#[derive(Serialize, Debug)]
pub struct Container {
    schema: &'static str,
    version: &'static str,
    pub(super) state: &'static str,
    source: String,
    extension_hint: &'static str,
    bytes: usize,
    sha256: String,
    pst_magic_at_zero: Option<bool>,
    header: Option<header::Header>,
    msg: Option<msg::Index>,
    pff: Option<pff::Index>,
    limitation: &'static str,
    message_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outlook: Option<outlook::Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mbox: Option<mbox::Index>,
    /// The same records without unquoting, used only when an observation declares it.
    #[serde(skip)]
    stored: Option<mbox::Index>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<super::store::Comparison>,
}

pub(super) fn inspect(path: &Path) -> Result<Container> {
    inspect_as(path, path)
}

fn inspect_as(path: &Path, original: &Path) -> Result<Container> {
    let extension_hint = ["pst", "ost", "msg", "mbox"]
        .into_iter()
        .find(|ext| {
            original
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case(ext))
        })
        .ok_or_else(|| {
            crate::Error::Invalid("An EML, PST, OST, MSG, or MBOX copy is required".into())
        })?;
    let input = storage::input(path, LIMIT)?;
    let source = input.canonical_path()?.display().to_string();
    let whole = if extension_hint == "msg" {
        msg::LIMIT
    } else if matches!(extension_hint, "pst" | "ost") {
        pff::LIMIT
    } else if extension_hint == "mbox" {
        mbox::LIMIT
    } else {
        0
    };
    let (bytes, sha256, prefix) = input.fingerprint_with_prefix(header::PREFIX, whole)?;
    let pst_magic_at_zero = (bytes >= MAGIC.len()).then(|| prefix.starts_with(MAGIC));
    let header = header::Header::inspect(&prefix, bytes, extension_hint);
    let limitation = match (bytes, pst_magic_at_zero) {
        (0, _) => "empty_file",
        (_, None) => "short_prefix",
        (_, _) if header.is_some() => "unsupported_container",
        _ => "unrecognized_container",
    };
    let (msg, limitation) =
        if extension_hint == "msg" && prefix.starts_with(&crate::jumplist::cfb::SIGNATURE) {
            if bytes > msg::LIMIT {
                (None, "msg_size_limit")
            } else {
                match msg::inspect(&prefix, &source, &sha256) {
                    Ok(index) => (Some(index), "msg_selected_streams_only"),
                    Err(reason) => (None, reason),
                }
            }
        } else {
            (None, limitation)
        };
    let (pff, limitation) = if header.as_ref().is_some_and(header::Header::pff23) {
        if bytes > pff::LIMIT {
            (None, "pff_size_limit")
        } else {
            match pff::inspect(&prefix) {
                Ok(index) => (Some(index), "pff_selected_properties_only"),
                Err(reason) => (None, reason),
            }
        }
    } else {
        (None, limitation)
    };
    let candidate = extension_hint == "mbox" && prefix.starts_with(b"From ");
    let (mbox, limitation) = if candidate {
        if bytes > mbox::LIMIT {
            (None, "mbox_size_limit")
        } else {
            match mbox::inspect(&prefix, mbox::QUOTED) {
                Ok(index) => (Some(index), "mbox_candidates_only"),
                Err(reason) => (None, reason),
            }
        }
    } else {
        (None, limitation)
    };
    let stored = mbox
        .is_some()
        .then(|| mbox::inspect(&prefix, mbox::STORED).ok())
        .flatten();
    Ok(Container {
        schema: if candidate {
            "difiro.mail-container/12"
        } else {
            "difiro.mail-container/8"
        },
        version: VERSION,
        state: "incomplete",
        source,
        extension_hint,
        bytes,
        sha256,
        pst_magic_at_zero,
        header,
        msg,
        pff,
        limitation,
        message_count: None,
        outlook: None,
        mbox,
        stored,
        profile: None,
    })
}

impl Container {
    pub(super) fn bind(&mut self, anchor: &str, record: &Path, sum: &str) -> Result<()> {
        ensure(self.mbox.is_some(), "MBOX index missing")?;
        let declared = super::store::declared(&self.sha256, anchor, record, sum)?;
        if declared.variant() == mbox::STORED && self.stored.is_some() {
            self.mbox = self.stored.take();
        }
        self.profile = self
            .mbox
            .as_ref()
            .map(|index| declared.compare(index.variant, &self.sha256, index.messages()));
        self.schema = "difiro.mail-container/13";
        Ok(())
    }

    pub(super) fn summary(&self) -> String {
        let marker = match self.pst_magic_at_zero {
            Some(true) => "present, does not confirm the format by itself",
            Some(false) => "none",
            None if self.bytes == 0 => "the file is zero bytes",
            None => "too few bytes to compare",
        };
        let info = self
            .header
            .as_ref()
            .map(|h| h.summary())
            .unwrap_or_else(|| "No recognized signature".into());
        let content = self
            .msg
            .as_ref()
            .map(msg::Index::summary)
            .or_else(|| self.pff.as_ref().map(pff::Index::summary))
            .or_else(|| self.mbox.as_ref().map(mbox::Index::summary))
            .unwrap_or_else(|| "Container content not read.".into());
        let origin = self
            .outlook
            .as_ref()
            .map(outlook::Comparison::summary)
            .or_else(|| self.profile.as_ref().map(super::store::Comparison::summary))
            .unwrap_or_default();
        format!(
            "{} · {} B · SHA-256 {}\nExtension · .{}   PST marker [0..4) · {marker}\n{info}{origin}\nLimitation · {}\n{content}\nNumber of messages not determined. It cannot be stated whether the mailbox is empty.",
            self.source, self.bytes, self.sha256, self.extension_hint, self.limitation,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, hash, interface::mail_headers};
    use std::fs;

    #[test]
    fn stream_boundaries_preserve_the_entire_copy() {
        let root = dir("mail-05-block");
        let p = root.0.join("boundary.pst");
        for n in [1, 2, 3, 4, 5, 65_535, 65_536, 65_537, 65_540, 65_541] {
            let bytes: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
            fs::write(&p, &bytes).unwrap();
            let c = inspect(&p).unwrap();
            assert_eq!(c.bytes, n);
            assert_eq!(c.sha256, hash(&bytes));
            assert_eq!(c.pst_magic_at_zero, (n >= 4).then_some(false));
        }
    }

    #[test]
    fn hints_never_count_messages() {
        let root = dir("mail-05-hints");
        for (name, data, magic, reason) in [
            ("a.PsT", &b""[..], None, "empty_file"),
            ("b.OST", b"!BD", None, "short_prefix"),
            ("c.pst", b"!BDN", Some(true), "unsupported_container"),
            ("d.msg", b"x!BDN", Some(false), "unrecognized_container"),
            ("e.mbox", b"!BDNhidden", Some(true), "unsupported_container"),
            (
                "f.ost",
                b"From: hidden\r\n\r\n",
                Some(false),
                "unrecognized_container",
            ),
        ] {
            let path = root.0.join(name);
            fs::write(&path, data).unwrap();
            let c = inspect(&path).unwrap();
            assert_eq!(c.pst_magic_at_zero, magic);
            assert_eq!(c.limitation, reason);
            assert_eq!(c.message_count, None);
            assert_eq!(c.sha256, hash(data));
            assert_eq!(c.bytes, data.len());
            assert_eq!(c.state, "incomplete");
            assert!(c.summary().contains("Number of messages not determined"));
            assert!(!serde_json::to_string(&c).unwrap().contains("hidden"));
        }
    }

    #[test]
    fn missing_copy_is_not_an_empty_file() {
        let root = dir("mail-05-absent");
        let p = root.0.join("absent.ost");
        let page = root.0.join("missing.html");
        let mut args = [
            "mail-headers".into(),
            p.display().to_string(),
            "--html".into(),
            page.display().to_string(),
        ];
        let r = mail_headers(&args);
        assert_eq!(r.code, 3);
        assert_eq!(r.status, "missing_copy");
        assert!(r.result.is_none() && !page.exists());
        args[1] = p.with_extension("pst.exe").display().to_string();
        assert_eq!(mail_headers(&args).code, 4);
        assert!(!page.exists());
    }

    #[test]
    fn report_binds_unparsed_tail_and_extension() {
        let root = dir("mail-05-check");
        let p = root.0.join("A&B.OST");
        let page = root.0.join("report.html");
        let mut data = vec![0; 131_079];
        data[..10].copy_from_slice(b"!BDNHIDDEN");
        fs::write(&p, &data).unwrap();
        let mut args = vec![
            "mail-headers".into(),
            p.display().to_string(),
            "--html".into(),
            page.display().to_string(),
        ];
        let saved = mail_headers(&args);
        assert_eq!(saved.code, 6);
        let raw = fs::read_to_string(&page).unwrap();
        assert!(raw.contains(&hash(&data)) && raw.contains("A&amp;B"));
        assert!(!raw.contains("HIDDEN") && !raw.contains("EML headers"));
        assert_eq!(mail_headers(&args).code, 4);
        args[2] = "--check".into();
        args.push(saved.report_sha256.unwrap());
        assert_eq!(mail_headers(&args).code, 6);
        let bad = raw.replace("unsupported_container", "empty_file");
        fs::write(&page, &bad).unwrap();
        let mut forged = args.clone();
        forged[4] = hash(bad.as_bytes());
        assert_eq!(mail_headers(&forged).code, 4);
        assert_eq!(mail_headers(&args).code, 4);
        fs::write(&page, raw).unwrap();
        let other = p.with_extension("pst");
        fs::write(&other, &data).unwrap();
        let mut swapped = args.clone();
        swapped[1] = other.display().to_string();
        assert_eq!(mail_headers(&swapped).code, 4);
        *data.last_mut().unwrap() = 1;
        fs::write(&p, &data).unwrap();
        assert_eq!(mail_headers(&args).code, 4);
    }
}
