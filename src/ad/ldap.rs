//! The directory as the domain controller itself gives it. Asks only for
//! `WANTED`, the plain links and the replication metadata.
use super::{CLASSES, Change, LINKS, Link, Object, PROTECTION, WANTED, guid};
use difiro_disk_space::live_ldap::{Entry, Ldap, Read};
use std::collections::BTreeSet;

const MAX_OBJECTS: usize = 500_000;
/// Answers for one attribute that is longer than one answer may be.
const MAX_PARTS: usize = 10_000;
const CHANGES: &str = "msDS-ReplAttributeMetaData";
const VALUES: &str = "msDS-ReplValueMetaData";
/// Its values hold a public key, so only the metadata is asked for.
const PRESENCE: &str = "msDS-KeyCredentialLink";
const DATA: u32 = 13;

pub trait Directory {
    fn one(&self, dn: &str, attributes: &[&str]) -> Read<Option<Entry>>;
    fn each(
        &self,
        base: &str,
        filter: &str,
        attributes: &[&str],
        row: &mut dyn FnMut(Entry) -> bool,
    ) -> Read<()>;
}

impl Directory for Ldap {
    fn one(&self, dn: &str, attributes: &[&str]) -> Read<Option<Entry>> {
        Ldap::one(self, dn, attributes)
    }
    fn each(
        &self,
        base: &str,
        filter: &str,
        attributes: &[&str],
        row: &mut dyn FnMut(Entry) -> bool,
    ) -> Read<()> {
        Ldap::each(self, base, filter, attributes, row)
    }
}

#[derive(Debug, Default)]
pub struct Found {
    /// The root of the domain this computer serves.
    pub domain: String,
    pub host: String,
    pub objects: Vec<Object>,
    /// What could not be read, and the Windows error.
    pub unread: Vec<(String, u32)>,
    pub cut: bool,
}

fn filter() -> String {
    let classes: String = CLASSES
        .iter()
        .map(|c| format!("(objectClass={c})"))
        .collect();
    format!("(|(isDeleted=TRUE){classes}(&(objectClass=container)(cn={PROTECTION})))")
}

fn attributes() -> Vec<String> {
    let links = LINKS.iter().filter(|l| **l != PRESENCE);
    let mut all: Vec<String> = WANTED
        .iter()
        .chain(links)
        .map(|n| (*n).to_string())
        .collect();
    all.extend([CHANGES, VALUES].map(|n| format!("{n};binary")));
    all
}

/// `name;option;range=0-1499` as the name, its other options, and where the
/// next part starts when there is one.
fn part(name: &str) -> (&str, Vec<&str>, Option<u64>) {
    let mut parts = name.split(';');
    let base = parts.next().unwrap_or_default();
    let (mut options, mut next) = (Vec::new(), None);
    for option in parts {
        match option.get(..6).filter(|p| p.eq_ignore_ascii_case("range=")) {
            Some(_) => {
                let end = option[6..].split_once('-').map_or("*", |r| r.1);
                next = end.parse::<u64>().ok().and_then(|n| n.checked_add(1));
            }
            None => options.push(option),
        }
    }
    (base, options, next)
}

/// Values of an attribute that came in parts.
fn rest(
    d: &dyn Directory,
    dn: &str,
    name: &str,
    options: &[&str],
    mut from: u64,
    values: &mut Vec<Vec<u8>>,
) -> Read<()> {
    let asked: String = [name]
        .iter()
        .chain(options)
        .map(|p| format!("{p};"))
        .collect();
    for _ in 0..MAX_PARTS {
        let ask = format!("{asked}range={from}-*");
        let Some(entry) = d.one(dn, &[&ask])? else {
            return Err(DATA);
        };
        let found = entry
            .attributes
            .into_iter()
            .find(|(n, v)| !v.is_empty() && part(n).0.eq_ignore_ascii_case(name));
        // The list became shorter while it was read.
        let Some((got, more)) = found else {
            return Ok(());
        };
        let next = part(&got).2;
        values.extend(more);
        match next {
            Some(n) if n > from => from = n,
            Some(_) => return Err(DATA),
            None => return Ok(()),
        }
    }
    Err(DATA)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The UTF-16 text whose offset is stored at `at`.
fn text_at(b: &[u8], at: usize) -> Option<String> {
    let from = u32_at(b, at)? as usize;
    if from == 0 {
        return None;
    }
    let units = b.get(from..)?.as_chunks::<2>().0;
    let end = units.iter().position(|u| *u == [0, 0])?;
    let units: Vec<u16> = units[..end]
        .iter()
        .map(|u| u16::from_le_bytes(*u))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// DS_REPL_ATTR_META_DATA_BLOB
fn change(b: &[u8]) -> Option<Change> {
    Some(Change {
        attribute: text_at(b, 0)?,
        version: u32_at(b, 4)?,
        time: u64_at(b, 8)?,
        origin: guid(b.get(16..32)?)?,
        usn: u64_at(b, 32)? as i64,
    })
}

/// DS_REPL_VALUE_META_DATA_BLOB, without the data a value may carry.
fn link(b: &[u8]) -> Option<Link> {
    Some(Link {
        attribute: text_at(b, 0)?,
        target: text_at(b, 4)?,
        removed: u64_at(b, 16)?,
        created: u64_at(b, 24)?,
        version: u32_at(b, 32)?,
        changed: u64_at(b, 36)?,
    })
}

fn object(d: &dyn Directory, entry: Entry, unread: &mut Vec<(String, u32)>) -> Object {
    let mut o = Object {
        dn: entry.dn,
        ..Object::default()
    };
    let mut plain = Vec::new();
    for (name, mut values) in entry.attributes {
        let (base, options, next) = part(&name);
        if let Some(from) = next
            && let Err(code) = rest(d, &o.dn, base, &options, from, &mut values)
        {
            unread.push((format!("{base} of {}", o.dn), code));
        }
        if values.is_empty() {
            continue;
        }
        let mut take = |all: usize, read: usize| {
            if read < all {
                unread.push((format!("{base} of {}", o.dn), DATA));
            }
        };
        if base.eq_ignore_ascii_case(CHANGES) {
            o.changes = values.iter().filter_map(|v| change(v)).collect();
            take(values.len(), o.changes.len());
        } else if base.eq_ignore_ascii_case(VALUES) {
            let links: Vec<Link> = values.iter().filter_map(|v| link(v)).collect();
            take(values.len(), links.len());
            let known = |l: &Link| LINKS.iter().any(|n| n.eq_ignore_ascii_case(&l.attribute));
            o.links = links.into_iter().filter(known).collect();
        } else if let Some(name) = LINKS.iter().find(|l| l.eq_ignore_ascii_case(base)) {
            plain.extend(values.into_iter().map(|v| Link {
                attribute: (*name).into(),
                target: String::from_utf8_lossy(&v).into_owned(),
                ..Link::default()
            }));
        } else if WANTED.iter().any(|w| w.eq_ignore_ascii_case(base)) {
            o.attributes.insert(base.to_ascii_lowercase(), values);
        }
    }
    // Links made before their times were kept have no metadata.
    let key = |l: &Link| (l.attribute.to_lowercase(), l.target.to_lowercase());
    let timed: BTreeSet<_> = o.links.iter().filter(|l| l.removed == 0).map(key).collect();
    o.links
        .extend(plain.into_iter().filter(|l| !timed.contains(&key(l))));
    o.classes = o.texts("objectClass");
    o
}

pub fn read(d: &dyn Directory) -> Read<Found> {
    let names = [
        "namingContexts",
        "schemaNamingContext",
        "defaultNamingContext",
        "dnsHostName",
    ];
    let root = d.one("", &names)?.ok_or(DATA)?;
    let of = |name: &str| -> Vec<String> {
        root.attributes
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.iter().map(|b| String::from_utf8_lossy(b).into_owned()))
            .collect()
    };
    let first = |name: &str| of(name).into_iter().next().unwrap_or_default();
    let schema = first("schemaNamingContext");
    let mut out = Found {
        domain: first("defaultNamingContext"),
        host: first("dnsHostName"),
        ..Found::default()
    };
    let (filter, asked) = (filter(), attributes());
    let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
    for base in of("namingContexts") {
        if base.eq_ignore_ascii_case(&schema) {
            continue;
        }
        let Found {
            objects,
            unread,
            cut,
            ..
        } = &mut out;
        let got = d.each(&base, &filter, &asked, &mut |entry| {
            if objects.len() >= MAX_OBJECTS {
                *cut = true;
                return false;
            }
            objects.push(object(d, entry, unread));
            true
        });
        if let Err(code) = got {
            out.unread.push((base, code));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::SECRET;
    use super::*;
    use std::cell::RefCell;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn change_blob(name: &str, version: u32, time: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(56u32.to_le_bytes());
        b.extend(version.to_le_bytes());
        b.extend(time.to_le_bytes());
        b.extend([7; 16]);
        b.extend(900u64.to_le_bytes());
        b.extend(901u64.to_le_bytes());
        b.extend([0; 8]);
        b.extend(wide(name));
        b
    }

    fn link_blob(name: &str, target: &str, data: &[u8], removed: u64) -> Vec<u8> {
        let (name, target) = (wide(name), wide(target));
        let at = 88 + name.len() as u32;
        let mut b = Vec::new();
        b.extend(88u32.to_le_bytes());
        b.extend(at.to_le_bytes());
        b.extend((data.len() as u32).to_le_bytes());
        b.extend((at + target.len() as u32).to_le_bytes());
        b.extend(removed.to_le_bytes());
        b.extend(11u64.to_le_bytes());
        b.extend(3u32.to_le_bytes());
        b.extend(12u64.to_le_bytes());
        b.resize(88, 0);
        b.extend(name);
        b.extend(target);
        b.extend(data);
        b
    }

    fn entry(dn: &str, all: &[(&str, &[&[u8]])]) -> Entry {
        let attributes = all
            .iter()
            .map(|(n, v)| ((*n).into(), v.iter().map(|b| b.to_vec()).collect()));
        Entry {
            dn: dn.into(),
            attributes: attributes.collect(),
        }
    }

    #[derive(Default)]
    struct Lab {
        asked: RefCell<Vec<String>>,
        endless: bool,
    }

    impl Directory for Lab {
        fn one(&self, dn: &str, attributes: &[&str]) -> Read<Option<Entry>> {
            let mut asked = self.asked.borrow_mut();
            asked.extend(attributes.iter().map(|a| (*a).to_string()));
            if dn.is_empty() {
                return Ok(Some(entry(
                    "",
                    &[
                        (
                            "namingContexts",
                            &[b"DC=lab,DC=test", b"CN=Schema,CN=C", b"DC=Zones"],
                        ),
                        ("schemaNamingContext", &[b"CN=Schema,CN=C"]),
                        ("defaultNamingContext", &[b"DC=lab,DC=test"]),
                    ],
                )));
            }
            let name = match (attributes[0], self.endless) {
                ("member;range=2-*", true) => "member;range=0-1",
                ("member;range=2-*", _) => "member;range=2-2",
                ("member;range=3-*", _) => "member;range=3-*",
                _ => return Ok(None),
            };
            Ok(Some(entry(dn, &[(name, &[name.as_bytes()])])))
        }
        fn each(
            &self,
            base: &str,
            filter: &str,
            attributes: &[&str],
            row: &mut dyn FnMut(Entry) -> bool,
        ) -> Read<()> {
            assert!(filter.starts_with("(|(isDeleted=TRUE)(objectClass="));
            assert!(filter.ends_with("(&(objectClass=container)(cn=AdminSDHolder)))"));
            let mut asked = self.asked.borrow_mut();
            asked.extend(attributes.iter().map(|a| (*a).to_string()));
            drop(asked);
            if base == "DC=Zones" {
                return Err(5);
            }
            assert_eq!(base, "DC=lab,DC=test");
            row(entry(
                "CN=G,DC=lab,DC=test",
                &[
                    ("objectClass", &[b"top", b"group"]),
                    ("sAMAccountName", &[b"G"]),
                    ("unicodePwd", &[b"never kept"]),
                    ("member", &[]),
                    ("member;range=0-1", &[b"CN=Old", b"CN=A"]),
                    (
                        "msDS-ReplAttributeMetaData;binary",
                        &[&change_blob("unicodePwd", 4, 77), b"short"],
                    ),
                    (
                        "msDS-ReplValueMetaData;binary",
                        &[
                            &link_blob("member", "cn=a", b"", 0),
                            &link_blob("member", "CN=Gone", b"", 99),
                            &link_blob("msDS-KeyCredentialLink", "CN=G", b"planted key", 0),
                            &link_blob("msDS-Other", "CN=G", b"", 0),
                        ],
                    ),
                ],
            ));
            Ok(())
        }
    }

    #[test]
    fn objects_come_with_all_links_and_times() {
        let lab = Lab::default();
        let f = read(&lab).unwrap();
        assert_eq!(f.domain, "DC=lab,DC=test");
        assert_eq!(f.unread.len(), 2);
        assert_eq!(f.unread[1], ("DC=Zones".into(), 5));
        let g = &f.objects[0];
        assert!(g.is("group") && g.class() == "group");
        assert_eq!(g.text("samaccountname").as_deref(), Some("G"));
        assert!(!format!("{f:?}").contains("planted key"));
        assert!(g.values("unicodePwd").is_empty());
        let c = g.changed("unicodePwd").unwrap();
        assert_eq!((c.version, c.time, c.usn), (4, 77, 900));
        let now: Vec<&str> = g.linked("member").map(|l| l.target.as_str()).collect();
        assert_eq!(
            now,
            ["cn=a", "CN=Old", "member;range=2-2", "member;range=3-*"]
        );
        let gone = g.links.iter().find(|l| l.removed != 0).unwrap();
        assert_eq!((gone.created, gone.removed, gone.changed), (11, 99, 12));
        assert_eq!(g.linked("msDS-KeyCredentialLink").count(), 1);
        assert_eq!(g.links.len(), 6);
        for asked in lab.asked.borrow().iter() {
            let name = part(asked).0;
            assert!(!SECRET.iter().any(|s| s.eq_ignore_ascii_case(name)));
            assert_ne!(name, PRESENCE);
        }
    }

    #[test]
    fn a_list_that_does_not_go_on_is_reported() {
        let lab = Lab {
            endless: true,
            ..Lab::default()
        };
        let f = read(&lab).unwrap();
        assert_eq!(f.unread[0].0, "member of CN=G,DC=lab,DC=test");
        assert_eq!(part("a;binary;Range=0-9"), ("a", vec!["binary"], Some(10)));
        assert_eq!(part("a;range=10-*"), ("a", vec![], None));
        assert_eq!(part("a"), ("a", vec![], None));
    }
}
