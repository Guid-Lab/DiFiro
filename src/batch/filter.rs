//! NET-23. Apply only to a freshly reconstructed offline session.
use super::Session;
use crate::{Error, Result, ensure, hash};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(super) struct View {
    schema: &'static str,
    filter_sha256: String,
    source_sha256: String,
    pub total: usize,
    pub shown: usize,
}

impl View {
    pub fn summary(&self, query: &str) -> String {
        format!(
            "IP filter {query} · showing {} of {} · source SHA-256 {}",
            self.shown, self.total, self.source_sha256
        )
    }
    pub fn hidden_all(&self) -> bool {
        self.total > 0 && self.shown == 0
    }
}

pub(crate) struct Filter<'a> {
    family: &'a str,
    protocol: &'a str,
    port: Option<u16>,
    pid: Option<u32>,
}

fn invalid() -> Error {
    Error::Invalid(
        "The IP filter requires four fields, e.g. 6,tcp,443,42. Use * for any value.".into(),
    )
}

fn number<T: std::str::FromStr>(s: &str) -> Result<Option<T>> {
    if s == "*" {
        return Ok(None);
    }
    if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    s.parse().map(Some).map_err(|_| invalid())
}

impl<'a> Filter<'a> {
    fn parse(query: &'a str) -> Result<Self> {
        if query.len() > 22 {
            return Err(invalid());
        }
        let mut fields = query.split(',');
        let (
            Some(family @ ("4" | "6" | "*")),
            Some(protocol @ ("tcp" | "udp" | "*")),
            Some(port),
            Some(pid),
            None,
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err(invalid());
        };
        Ok(Self {
            family,
            protocol,
            port: number(port)?,
            pid: number(pid)?,
        })
    }

    pub(crate) fn matches(
        &self,
        family: &str,
        protocol: &str,
        local: &str,
        remote: Option<&str>,
        pid: Option<u32>,
    ) -> bool {
        // Decoders emit canonical IPv4:port or [IPv6]:port, with scope stored separately.
        let port = |endpoint: &str| {
            endpoint
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
        };
        (self.family == "*" || self.family == family)
            && (self.protocol == "*" || self.protocol == protocol)
            && (self.pid.is_none() || self.pid == pid)
            && (self.port.is_none()
                || self.port == port(local)
                || self.port == remote.and_then(port))
    }
}

impl Session {
    pub(crate) fn filtered(self, query: &str) -> Result<Self> {
        if query.starts_with(PUBLISHER_PREFIX) {
            self.publisher_filtered(query)
        } else if query.contains('=') {
            self.process_filtered(query)
        } else {
            self.ip_filtered(query)
        }
    }

    pub(super) fn ip_filtered(mut self, query: &str) -> Result<Self> {
        let filter = Filter::parse(query)?;
        let mut found = false;
        for (row, obs) in self.index.items.iter().zip(&mut self.observations) {
            let (total, shown) = if let Some(s) = &mut obs.tcp4_list {
                s.select(&filter)
            } else if let Some(s) = &mut obs.tcp6_list {
                s.select(&filter)
            } else if let Some(s) = &mut obs.udp4_list {
                s.select(&filter)
            } else if let Some(s) = &mut obs.udp6_list {
                s.select(&filter)
            } else {
                continue;
            };
            let source = row
                .files
                .iter()
                .find(|f| f.name == "source.bin")
                .ok_or_else(|| Error::Invalid("No IP table source".into()))?;
            obs.ip_view = Some(View {
                schema: "difiro.ip_view/1",
                filter_sha256: hash(query.as_bytes()),
                source_sha256: source.sha256.clone(),
                total,
                shown,
            });
            found = true;
        }
        ensure(found, "No complete TCP or UDP tables to filter")?;
        self.ip_filter = Some(query.to_owned());
        Ok(self)
    }
}

// PROC-08. Keep the source positions even when a row's parent is outside the view.
#[derive(Debug, Serialize)]
pub(super) struct ProcessView {
    schema: &'static str,
    filter_sha256: String,
    source_sha256: String,
    total: usize,
    shown: usize,
    record_indices: Vec<usize>,
}

impl ProcessView {
    /// Records of the list before the filter.
    pub(crate) fn total(&self) -> usize {
        self.total
    }

    pub fn summary(&self, query: &str) -> String {
        format!(
            "Process filter {query} · showing {} of {} · PPID assessed against the full list · source SHA-256 {}",
            self.shown, self.total, self.source_sha256
        )
    }
}

struct ProcessFilter<'a> {
    pid: Option<u32>,
    name: Option<&'a str>,
    prefix: bool,
}

impl<'a> ProcessFilter<'a> {
    fn parse(query: &'a str) -> Result<Self> {
        let invalid = || {
            Error::Invalid("Use pid=88, name=Lab.exe or prefix=Lab. You can combine conditions, e.g. pid=88,prefix=Lab.".into())
        };
        let (pid, rest) = if let Some(fields) = query.strip_prefix("pid=") {
            let (s, rest) = fields
                .split_once(',')
                .map_or((fields, None), |(n, r)| (n, Some(r)));
            let id = s.parse::<u32>().map_err(|_| invalid())?;
            if s != id.to_string() {
                return Err(invalid());
            }
            (Some(id), rest)
        } else {
            (None, Some(query))
        };
        let mut prefix = false;
        let name = if let Some(field) = rest {
            let (mode, value) = field.split_once('=').ok_or_else(invalid)?;
            prefix = mode == "prefix";
            if (!prefix && mode != "name")
                || value.is_empty()
                || value.trim() != value
                || value.encode_utf16().count() > 63
                || (!prefix && value.ends_with('.'))
                || !value.chars().all(crate::process_list::image_char)
            {
                return Err(invalid());
            }
            Some(value)
        } else {
            None
        };
        Ok(Self { pid, name, prefix })
    }

    fn matches(&self, pid: u32, image: &str) -> bool {
        self.pid.is_none_or(|id| id == pid)
            && self.name.is_none_or(|name| {
                if self.prefix {
                    image
                        .get(..name.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(name))
                } else {
                    image.eq_ignore_ascii_case(name)
                }
            })
    }
}

impl Session {
    pub(super) fn process_filtered(mut self, query: &str) -> Result<Self> {
        let filter = ProcessFilter::parse(query)?;
        let mut found = false;
        for (row, obs) in self.index.items.iter().zip(&mut self.observations) {
            let Some(list) = &mut obs.process_list else {
                continue;
            };
            let source = row
                .files
                .iter()
                .find(|f| f.name == "source.bin")
                .ok_or_else(|| Error::Invalid("No process list source".into()))?;
            let (total, record_indices) = list.select(|pid, image| filter.matches(pid, image));
            // Rebuilding a tree from a subset would change the meaning of PPID.
            obs.process_tree = None;
            obs.process_view = Some(ProcessView {
                schema: "difiro.process_view/1",
                filter_sha256: hash(query.as_bytes()),
                source_sha256: source.sha256.clone(),
                total,
                shown: record_indices.len(),
                record_indices,
            });
            found = true;
        }
        ensure(found, "No correctly read process lists to filter")?;
        self.process_filter = Some(query.to_owned());
        Ok(self)
    }
}

// RUN-10. Hiding is a view. The snapshot, the source and the report keep every entry.
const PUBLISHER_PREFIX: &str = "hide-publisher=";
const PUBLISHER_NAMES: usize = 8;
const PUBLISHER_NAME_CHARS: usize = 128;

#[derive(Debug, Serialize)]
pub(super) struct PublisherView {
    schema: &'static str,
    filter_sha256: String,
    source_sha256: String,
    total: usize,
    shown: usize,
    hidden_indices: Vec<usize>,
}

impl PublisherView {
    pub fn summary(&self, query: &str) -> String {
        format!(
            "Publisher filter {query} · showing {} of {} · hidden ones remain in the report · source SHA-256 {}",
            self.shown, self.total, self.source_sha256
        )
    }
    pub fn hidden(&self) -> &[usize] {
        &self.hidden_indices
    }
}

/// `None` hides every confirmed publisher, a list hides exact names only.
struct PublisherFilter<'a>(Option<Vec<&'a str>>);

impl<'a> PublisherFilter<'a> {
    fn parse(query: &'a str) -> Result<Self> {
        let invalid = || {
            Error::Invalid(
                "Use hide-publisher=* or hide-publisher=Publisher name. Separate several names with |. The name must be exact and is case-sensitive.".into(),
            )
        };
        let names = query.strip_prefix(PUBLISHER_PREFIX).ok_or_else(invalid)?;
        if names == "*" {
            return Ok(Self(None));
        }
        let list: Vec<&str> = names.split('|').collect();
        if list.len() > PUBLISHER_NAMES {
            return Err(invalid());
        }
        for (i, name) in list.iter().enumerate() {
            if name.is_empty()
                || *name == "*"
                || name.trim() != *name
                || name.chars().count() > PUBLISHER_NAME_CHARS
                || name.chars().any(char::is_control)
                || list[..i].contains(name)
            {
                return Err(invalid());
            }
        }
        Ok(Self(Some(list)))
    }

    fn matches(&self, signer: &str) -> bool {
        self.0.as_ref().is_none_or(|list| list.contains(&signer))
    }
}

impl Session {
    pub(super) fn publisher_filtered(mut self, query: &str) -> Result<Self> {
        let filter = PublisherFilter::parse(query)?;
        let mut found = false;
        for (row, obs) in self.index.items.iter().zip(&mut self.observations) {
            let Some((total, hidden_indices)) = obs
                .run_list
                .as_ref()
                .and_then(|list| list.publisher_hidden(|signer| filter.matches(signer)))
            else {
                continue;
            };
            let source = row
                .files
                .iter()
                .find(|f| f.name == "source.bin")
                .ok_or_else(|| Error::Invalid("No publisher check source".into()))?;
            obs.publisher_view = Some(PublisherView {
                schema: "difiro.publisher_view/1",
                filter_sha256: hash(query.as_bytes()),
                source_sha256: source.sha256.clone(),
                total,
                shown: total - hidden_indices.len(),
                hidden_indices,
            });
            found = true;
        }
        ensure(found, "No correctly read publisher checks to filter")?;
        self.publisher_filter = Some(query.to_owned());
        Ok(self)
    }
}

#[test]
fn publisher_filter_checks_boundaries() {
    let long = "x".repeat(PUBLISHER_NAME_CHARS + 1);
    let many = ["a", "b", "c", "d", "e", "f", "g", "h", "i"].join("|");
    for s in [
        "hide-publisher=",
        "hide-publisher=*|Microsoft Corporation",
        "hide-publisher=Microsoft Corporation|*",
        "hide-publisher= Microsoft Corporation",
        "hide-publisher=Microsoft Corporation ",
        "hide-publisher=A||B",
        "hide-publisher=A|A",
        "hide-publisher=A\tB",
        "hide-publisher=A\u{0}",
        "publisher=*",
        "HIDE-PUBLISHER=*",
        &format!("hide-publisher={long}"),
        &format!("hide-publisher={many}"),
    ] {
        assert!(PublisherFilter::parse(s).is_err(), "{s:?}");
    }
    assert!(PublisherFilter::parse(&format!("hide-publisher={}", &long[1..])).is_ok());
    assert!(PublisherFilter::parse(&format!("hide-publisher={}", &many[..15])).is_ok());
    let all = PublisherFilter::parse("hide-publisher=*").unwrap();
    assert!(all.matches("Microsoft Windows") && all.matches("Łódź Lab"));
    let f =
        PublisherFilter::parse("hide-publisher=Microsoft Windows|Łódź Lab, sp. z o.o.").unwrap();
    assert!(f.matches("Microsoft Windows") && f.matches("Łódź Lab, sp. z o.o."));
    for other in [
        "microsoft windows",
        "Microsoft Windows ",
        "Microsoft",
        "Microsoft Windows Publisher",
        "",
    ] {
        assert!(!f.matches(other), "{other:?}");
    }
}

#[test]
fn process_filter_checks_boundaries() {
    for s in [
        "pid=+1",
        "pid=01",
        "pid=4294967296",
        "pid=1,",
        "name=.",
        "name= a",
        "prefix=*",
        "pid=1,pid=1",
        "name=x,prefix=x",
    ] {
        assert!(ProcessFilter::parse(s).is_err());
    }
    let f = ProcessFilter::parse("pid=0,prefix=Łab.").unwrap();
    assert!(f.matches(0, "ŁAB.exe"));
    assert!(!f.matches(1, "ŁAB.exe"));
    assert!(!f.matches(0, "łab.exe"));
    assert!(!ProcessFilter::parse("prefix=A").unwrap().matches(0, "Ł"));
}
