//! WEB-22. Opt-in projection from the very same pager as the profile.
//! Never persist visited URL strings, titles, referrers or other hosts.
use super::{cell, chromium_utc, firefox, int, packages::Object, prtime_utc, visits};
use crate::{
    Error, Result, ensure, hash,
    sqlite::{self, Value},
    storage,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const INVALID: &str = "Invalid webmail host map.";
const SERVICES: [&str; 7] = [
    "Gmail",
    "Outlook.com",
    "Proton Mail",
    "WP",
    "Onet",
    "Interia",
    "o2",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    schema: String,
    version: u32,
    hosts: Object<Hosts>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hosts {
    #[serde(rename = "Gmail")]
    gmail: String,
    #[serde(rename = "Outlook.com")]
    outlook: String,
    #[serde(rename = "Proton Mail")]
    proton: String,
    #[serde(rename = "WP")]
    wp: String,
    #[serde(rename = "Onet")]
    onet: String,
    #[serde(rename = "Interia")]
    interia: String,
    o2: String,
}

#[derive(Debug, Serialize)]
pub struct Rules {
    pub version: u32,
    pub sha256: String,
    text: String,
    #[serde(skip)]
    lookup: BTreeMap<String, &'static str>,
}

fn dns(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

impl Rules {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let text = String::from_utf8(storage::read(path, 8192)?)
            .map_err(|_| Error::Invalid(INVALID.into()))?;
        let Object(s) = serde_json::from_str::<Object<Spec>>(&text)
            .map_err(|_| Error::Invalid(INVALID.into()))?;
        ensure(s.schema == "difiro.webmail/1" && s.version > 0, INVALID)?;
        let h = s.hosts.0;
        let mut lookup = BTreeMap::new();
        for (host, service) in [h.gmail, h.outlook, h.proton, h.wp, h.onet, h.interia, h.o2]
            .into_iter()
            .zip(SERVICES)
        {
            ensure(
                dns(&host)
                    && host
                        .rsplit('.')
                        .next()
                        .unwrap()
                        .bytes()
                        .all(|b| b.is_ascii_lowercase())
                    && lookup.insert(host, service).is_none(),
                INVALID,
            )?;
        }
        Ok(Self {
            version: s.version,
            sha256: hash(text.as_bytes()),
            text,
            lookup,
        })
    }

    // Deliberately narrow subset of stored URLs. No userinfo, escapes in
    // authority, backslashes, non-default ports or suffix matching.
    fn service(&self, url: &str) -> Option<&'static str> {
        if url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return None;
        }
        let (scheme, rest) = url.split_once("://")?;
        let port = if scheme.eq_ignore_ascii_case("https") {
            ":443"
        } else if scheme.eq_ignore_ascii_case("http") {
            ":80"
        } else {
            return None;
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        let host = authority.strip_suffix(port).unwrap_or(authority);
        if !host.is_ascii() || host.len() > 254 {
            return None;
        }
        self.lookup
            .get(&host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase())
            .copied()
    }
}

#[derive(Debug, Serialize, Clone)]
pub struct Trace {
    pub service: &'static str,
    pub visit: String,
    pub address: String,
    pub time_utc: String,
    pub transition: i64,
    pub redirect: bool,
    pub blocked: bool,
}
#[derive(Debug, Serialize, Clone)]
pub struct Review {
    pub examined: usize,
    pub incomplete: usize,
    pub traces: Vec<Trace>,
}

impl Rules {
    pub(super) fn scan(
        &self,
        id: &str,
        chrome: bool,
        p: &sqlite::Pager<'_>,
        enc: &str,
        entries: &[sqlite::SchemaEntry],
    ) -> Option<Review> {
        let (db, urls, rows, fk, time, kind) = if chrome {
            (
                "history",
                "urls",
                "visits",
                "url",
                "visit_time",
                "transition",
            )
        } else {
            (
                "places",
                "moz_places",
                "moz_historyvisits",
                "place_id",
                "visit_date",
                "visit_type",
            )
        };
        let read = |name| sqlite::read_table(p, enc, entries, name).filter(|t| t.errors.is_empty());
        let addresses = read(urls)?;
        let mut index = BTreeMap::new();
        for (key, row) in &addresses.rows {
            let item = cell(&addresses, row, "url")
                .and_then(Value::as_text)
                .filter(|s| !s.is_empty())
                .map(|s| self.service(s));
            if index.insert(*key, item).is_some() {
                return None;
            }
        }
        drop(addresses);
        let visits = read(rows)?;
        let mut seen = BTreeSet::new();
        let mut out = Review {
            examined: visits.rows.len(),
            incomplete: 0,
            traces: vec![],
        };
        for (key, row) in &visits.rows {
            if !seen.insert(*key) {
                return None;
            }
            let Some((url, service)) =
                int(&visits, row, fk).and_then(|k| Some((k, (*index.get(&k)?)?)))
            else {
                out.incomplete += 1;
                continue;
            };
            let Some(service) = service else { continue };
            let utc =
                int(&visits, row, time).and_then(if chrome { chromium_utc } else { prtime_utc });
            let Some((transition, time_utc)) = int(&visits, row, kind).zip(utc) else {
                out.incomplete += 1;
                continue;
            };
            let (core, redirect, blocked) = if chrome {
                if !(i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(&transition) {
                    out.incomplete += 1;
                    continue;
                }
                let (core, flags, redirect) = visits::transition(transition);
                (core, redirect, flags.contains(&"blocked"))
            } else {
                let (core, redirect) = firefox::visit_type(transition);
                (core, redirect, false)
            };
            if core == "unknown" {
                out.incomplete += 1;
                continue;
            }
            out.traces.push(Trace {
                service,
                visit: format!("{id}/{db}/{rows}/{key}"),
                address: format!("{id}/{db}/{urls}/{url}"),
                time_utc,
                transition,
                redirect,
                blocked,
            });
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        interface::web_profile,
        sqlite::synth::Db,
        web::{
            profile::tests::{folder, history},
            visits::tests::{T0, url, visit},
        },
    };
    use std::fs;
    const MAP: &str = include_str!("webmail.json");

    #[test]
    fn exact_authority_only() {
        let d = dir("webmail-hosts");
        let file = d.0.join("hosts.json");
        fs::write(&file, MAP).unwrap();
        let rules = Rules::load(&file).unwrap();
        for (host, service) in &rules.lookup {
            assert_eq!(
                rules.service(&format!(
                    "HTTPS://{}.:443/path?x=y",
                    host.to_ascii_uppercase()
                )),
                Some(*service)
            );
            assert_eq!(
                rules.service(&format!("http://{host}:80#x")),
                Some(*service)
            );
            for bad in [
                format!("https://{host}.example/"),
                format!("https://extra.{host}/"),
                format!("https://x{host}/"),
                format!("https://{host}@example.org"),
                format!("https://x@{host}"),
                format!("https://example.org/?next=https://{host}"),
                format!("https://{host}:123"),
                format!("https://{host}\\example"),
                format!("https://{host}\n"),
                format!("file://{host}"),
                format!("https://{host}.."),
            ] {
                assert_eq!(rules.service(&bad), None);
            }
        }
        fs::write(&file, MAP.replace("mail.google.com", "custom.example")).unwrap();
        let edited = Rules::load(&file).unwrap();
        assert_eq!(edited.service("https://custom.example/"), Some("Gmail"));
        assert_eq!(edited.service("https://mail.google.com/"), None);
    }

    #[test]
    fn bad_maps_rejected() {
        let d = dir("webmail-invalid");
        let file = d.0.join("hosts.json");
        for bad in [
            MAP.replace("mail.google.com", "poczta.wp.pl"),
            MAP.replace("mail.google.com", "*.google.com"),
            MAP.replace("Gmail", "unknown"),
            MAP.replace("\"WP\":", "\"WP\":\"a.b\",\"WP\":"),
            MAP.replace("1,\"hosts", "0,\"hosts"),
            MAP.replace("/1", "/2"),
            MAP.replace("mail.google.com", "LAB-OMIT"),
            " ".repeat(8193),
        ] {
            fs::write(&file, bad).unwrap();
            assert!(Rules::load(&file).is_err());
        }
    }

    #[test]
    fn both_engines_and_manifest() {
        let root = dir("webmail-read");
        let a = folder(&root, "Google/Chrome/User Data/Default");
        let b = folder(&root, "Mozilla/Firefox/Profiles/lab");
        let file = root.0.join("hosts.json");
        let page = root.0.join("page.html");
        fs::write(&file, MAP).unwrap();
        let mut data = history(
            70,
            vec![
                visit(1, 9, T0, 1, 0),
                visit(2, 9, T0, -2147483648, 1),
                visit(3, 10, T0, 0, 2),
                visit(4, 9, T0, 0x40800001, 1),
                visit(5, 9, T0, 1_i64 << 32, 0),
                visit(6, 9, 0, 1, 0),
                visit(7, 404, T0, 1, 0),
            ],
        );
        *data.rows("urls") = vec![
            url(9, "https://mail.google.com/LAB-OMIT?q=LAB-OMIT", "LAB-OMIT"),
            url(10, "https://mail.google.com.example/", "LAB-OMIT"),
        ];
        fs::write(a.join("History"), data.bytes()).unwrap();
        let mut fx = Db::new(4096);
        fx.user_version = 89;
        use Value::{Int, Null, Text};
        fx.table(
            "moz_places",
            "CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT)",
            vec![(9, vec![Null, Text("https://poczta.wp.pl/#LAB-OMIT".into())])],
        );
        fx.table("moz_historyvisits","CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER,visit_type INTEGER)",
          [5,6,1,99].into_iter().enumerate().map(|(i,t)|(1+i as i64,vec![Null,Int(9),Int(T0-11_644_473_600_000_000),Int(t)])).collect());
        fs::write(b.join("places.sqlite"), fx.bytes()).unwrap();
        let mut args = vec![
            "web-profile".into(),
            "--mail".into(),
            file.display().to_string(),
            a.display().to_string(),
            b.display().to_string(),
        ];
        let legacy = web_profile(&[args[0].clone(), args[3].clone()]);
        assert!(
            legacy.result.unwrap().profiles[0].databases[0]
                .webmail
                .is_none()
        );
        let mut write = args.clone();
        write.extend(["--html".into(), page.display().to_string()]);
        let reply = web_profile(&write);
        assert_eq!(reply.code, 6);
        let r = reply.result.unwrap();
        let c = r.profiles[0].databases[0].webmail.as_ref().unwrap();
        let f = r.profiles[1].databases[0].webmail.as_ref().unwrap();
        assert_eq!((c.examined, c.incomplete, c.traces.len()), (7, 3, 3));
        assert_eq!((f.examined, f.incomplete, f.traces.len()), (4, 1, 3));
        assert_eq!(c.traces[0].service, "Gmail");
        assert_eq!(f.traces[0].service, "WP");
        assert_eq!(c.traces[0].time_utc, f.traces[0].time_utc);
        assert_eq!(f.traces[1].visit, "P2/places/moz_historyvisits/2");
        assert_eq!(c.traces[2].address, "P1/history/urls/9");
        assert!(
            !c.traces[0].redirect
                && c.traces[1].redirect
                && c.traces[2].redirect
                && c.traces[2].blocked
        );
        assert!(f.traces[0].redirect && f.traces[1].redirect && !f.traces[2].redirect);
        for text in [
            fs::read_to_string(&page).unwrap(),
            serde_json::to_string(&r).unwrap(),
            r.summary(),
        ] {
            assert!(!text.contains("LAB-OMIT") && !text.contains("google.com.example"));
        }
        args.extend([
            "--check".into(),
            page.display().to_string(),
            reply.report_sha256.unwrap(),
        ]);
        assert_eq!(web_profile(&args).code, 6);
        fs::write(&file, format!("{MAP} ")).unwrap();
        assert_eq!(web_profile(&args).status, "report_error");
        fs::write(&file, "{}").unwrap();
        assert_eq!(web_profile(&args).status, "rejected");
    }
}
