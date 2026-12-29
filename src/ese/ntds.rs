//! AD-08. The directory in a copy of `ntds.dit`. Only the columns of the
//! attributes named in `crate::ad` are read, never those with password
//! hashes or keys. No log replay.
//!
//! Layout: MS-ADTS and MS-DRSR (attribute identifiers, replication
//! metadata) and the schema objects in the database itself, which map
//! every attribute to its column.
use super::{
    header, logs, page,
    record::{self, ColumnDef, Field},
    tables::{self, Catalog, Object as Entry},
    u32_at, u64_at,
};
use crate::{
    Result,
    ad::{self, Change, Link, Object, SECOND},
    evtx::Finding,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
};

/// Names of all rows are kept to build distinguished names.
const MAX_NAMES: usize = 4_000_000;
const MAX_OBJECTS: usize = 500_000;
const MAX_LINKS: usize = 2_000_000;
/// Longest value read from the long-value tree.
const MAX_VALUE: usize = 1 << 20;
/// The row every distinguished name ends at.
const ROOT: u32 = 2;

// Attribute identifiers needed before the schema is known.
const NAME: u32 = 589_825;
const OBJECT_CLASS: u32 = 0;
const ATTRIBUTE_ID: u32 = 131_102;
const GOVERNS_ID: u32 = 131_094;
const DISPLAY_NAME: u32 = 131_532;
const INT_ID: u32 = 591_540;
const LINK_ID: u32 = 131_122;
const IS_DELETED: u32 = 131_120;
const META_DATA: u32 = 589_827;

#[derive(Debug, Default)]
pub struct Loaded {
    pub size: u64,
    pub sha256: String,
    pub unchanged: bool,
    pub page_size: u32,
    pub format: String,
    /// How the database was closed, from its header.
    pub database_state: String,
    /// `read`, `partial`, or why nothing was read.
    pub state: &'static str,
    pub objects: Vec<Object>,
    /// What could not be read, why, and how many times.
    pub unread: BTreeMap<(String, &'static str), u64>,
}

struct Name {
    parent: u32,
    kind: u32,
    text: Box<str>,
}

#[derive(Default)]
struct Schema {
    /// Attribute name by identifier, also by `msDS-IntId`.
    attributes: HashMap<u32, String>,
    /// Column identifier by lower-case attribute name.
    columns: HashMap<String, u32>,
    classes: HashMap<u32, String>,
    /// Attribute name by link base (half of an even link ID).
    links: HashMap<i64, String>,
}

struct Table {
    id: u32,
    root: u32,
    columns: Vec<ColumnDef>,
}

impl Table {
    fn find(objects: &[Entry], name: &str) -> Option<Table> {
        let mut found = objects
            .iter()
            .filter(|o| o.kind == 1 && o.name.eq_ignore_ascii_case(name));
        let t = found.next()?;
        found.next().is_none().then(|| Table {
            id: t.id,
            root: t.coltyp_or_fdp,
            columns: tables::column_defs(objects, t.id),
        })
    }

    fn column(&self, name: &str) -> Option<&ColumnDef> {
        self.columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Attribute columns: identifier to syntax letter and column.
    fn attributes(&self) -> HashMap<u32, (u8, &ColumnDef)> {
        self.columns
            .iter()
            .filter_map(|c| {
                let rest = c.name.strip_prefix("ATT")?;
                let syntax = *rest.as_bytes().first()?;
                let id: i64 = rest.get(1..)?.parse().ok()?;
                Some((id as u32, (syntax, c)))
            })
            .collect()
    }
}

fn integer(b: &[u8]) -> Option<i64> {
    Some(match b.len() {
        1 => i64::from(b[0]),
        2 => i64::from(i16::from_le_bytes([b[0], b[1]])),
        4 => i64::from(u32_at(b, 0) as i32),
        8 => u64_at(b, 0) as i64,
        _ => return None,
    })
}

fn number(row: &[u8], col: Option<&ColumnDef>, large: bool) -> Option<i64> {
    match record::field(row, col?, large) {
        Field::Value(b) => integer(&b),
        _ => None,
    }
}

fn wide(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .into()
}

fn text(row: &[u8], col: Option<&ColumnDef>, large: bool) -> Option<String> {
    match record::field(row, col?, large) {
        Field::Value(b) => Some(wide(&b)),
        _ => None,
    }
}

/// Seconds since 1601 as FILETIME; 0 for none.
fn filetime(seconds: u64) -> u64 {
    seconds.checked_mul(SECOND).unwrap_or(0)
}

/// The database keeps the last sub-authority with its bytes reversed.
fn sid(mut b: Vec<u8>) -> Vec<u8> {
    if b.len() >= 12 {
        let at = b.len() - 4;
        b[at..].reverse();
    }
    b
}

fn dn(names: &HashMap<u32, Name>, schema: &Schema, dnt: u32) -> Option<String> {
    let mut out = String::new();
    let mut at = dnt;
    for _ in 0..256 {
        if at == ROOT {
            return Some(out);
        }
        let n = names.get(&at)?;
        if !out.is_empty() {
            out.push(',');
        }
        match schema.attributes.get(&n.kind) {
            Some(k) => out.push_str(&k.to_ascii_uppercase()),
            None => out.push_str(match n.kind {
                3 => "CN",
                11 => "OU",
                1_376_281 => "DC",
                _ => "?",
            }),
        }
        out.push('=');
        out.push_str(&ad::escape(&n.text));
        at = n.parent;
    }
    None
}

/// A value still to be completed after the walk.
enum Pending {
    Long(Vec<u8>),
    Descriptor(u64),
    Target(u32),
}

struct Reader<'a> {
    c: &'a mut Catalog,
    large: bool,
    findings: &'a mut Vec<Finding>,
    out: &'a mut Loaded,
    whole: bool,
}

impl Reader<'_> {
    fn miss(&mut self, what: &str, why: &'static str) {
        *self.out.unread.entry((what.into(), why)).or_default() += 1;
    }

    fn walk(&mut self, what: &str, t: &Table, row: &mut dyn FnMut(&[u8])) -> Result<()> {
        let tree = tables::walk(&mut self.c.db, what, t.root, t.id, self.findings, row)?;
        if !tree.complete {
            self.whole = false;
            self.miss(what, "damaged_pages");
        }
        Ok(())
    }

    fn names(&mut self, t: &Table) -> Result<(HashMap<u32, Name>, Schema)> {
        let large = self.large;
        let att = t.attributes();
        let col = |id: u32| att.get(&id).map(|(_, c)| *c);
        let mut names = HashMap::new();
        let mut schema = Schema::default();
        let mut cut = false;
        let (dnt, pdnt, kind) = (
            t.column("DNT_col"),
            t.column("PDNT_col"),
            t.column("RDNtyp_col"),
        );
        self.walk("datatable", t, &mut |row| {
            let get = |c| number(row, c, large);
            let Some(id) = get(dnt) else { return };
            if names.len() >= MAX_NAMES {
                cut = true;
                return;
            }
            names.insert(
                id as u32,
                Name {
                    parent: get(pdnt).unwrap_or(0) as u32,
                    kind: get(kind).unwrap_or(0) as u32,
                    text: text(row, col(NAME), large).unwrap_or_default().into(),
                },
            );
            let attribute = get(col(ATTRIBUTE_ID));
            let class = get(col(GOVERNS_ID));
            if attribute.is_none() && class.is_none() || get(col(IS_DELETED)) == Some(1) {
                return;
            }
            let Some(name) = text(row, col(DISPLAY_NAME), large) else {
                return;
            };
            if let Some(a) = attribute {
                let own = get(col(INT_ID));
                let ids = [Some(a), own];
                let place = ids
                    .iter()
                    .rev()
                    .flatten()
                    .map(|i| *i as u32)
                    .find(|i| att.contains_key(i));
                if let Some(place) = place {
                    schema.columns.insert(name.to_ascii_lowercase(), place);
                }
                if let Some(l) = get(col(LINK_ID)).filter(|l| l & 1 == 0) {
                    schema.links.insert(l >> 1, name.clone());
                }
                for i in ids.into_iter().flatten() {
                    schema.attributes.insert(i as u32, name.clone());
                }
            } else if let Some(c) = class {
                schema.classes.insert(c as u32, name);
            }
        })?;
        if cut {
            self.whole = false;
            self.miss("datatable", "too_many_rows");
        }
        Ok((names, schema))
    }

    fn objects(
        &mut self,
        t: &Table,
        names: &HashMap<u32, Name>,
        schema: &Schema,
    ) -> Result<HashMap<u32, usize>> {
        let large = self.large;
        let att = t.attributes();
        let wanted: Vec<(&str, u8, &ColumnDef)> = ad::WANTED
            .iter()
            .filter_map(|name| {
                let id = schema.columns.get(&name.to_ascii_lowercase())?;
                let (syntax, col) = att.get(id)?;
                Some((*name, *syntax, *col))
            })
            .collect();
        let class_col = att.get(&OBJECT_CLASS).map(|(_, c)| *c);
        let deleted_col = att.get(&IS_DELETED).map(|(_, c)| *c);
        let meta_col = att.get(&META_DATA).map(|(_, c)| *c);
        let (dnt, obj) = (t.column("DNT_col"), t.column("OBJ_col"));
        let mut objects: Vec<Object> = Vec::new();
        let mut index = HashMap::new();
        let mut pending: Vec<(usize, &str, usize, Pending)> = Vec::new();
        let mut metadata: Vec<(usize, Pending)> = Vec::new();
        let mut bad: Vec<(&str, &'static str)> = Vec::new();
        let mut cut = false;
        self.walk("datatable", t, &mut |row| {
            let Some(id) = number(row, dnt, large).map(|i| i as u32) else {
                return;
            };
            if number(row, obj, large).unwrap_or(0) == 0 {
                return;
            }
            let mut classes: Vec<String> = class_col
                .map(|c| record::values(row, c, large))
                .unwrap_or_default()
                .iter()
                .filter_map(|f| match f {
                    Field::Value(b) => integer(b),
                    _ => None,
                })
                .map(|c| {
                    schema
                        .classes
                        .get(&(c as u32))
                        .cloned()
                        .unwrap_or_else(|| format!("class {}", c as u32))
                })
                .collect();
            if classes.last().is_some_and(|c| c == "top") {
                classes.reverse();
            }
            let deleted = number(row, deleted_col, large) == Some(1);
            let kept = classes
                .iter()
                .any(|c| ad::CLASSES.iter().any(|k| k.eq_ignore_ascii_case(c)))
                || classes.last().is_some_and(|c| c == "container")
                    && names
                        .get(&id)
                        .is_some_and(|n| n.text.eq_ignore_ascii_case(ad::PROTECTION));
            if !deleted && !kept {
                return;
            }
            if objects.len() >= MAX_OBJECTS {
                cut = true;
                return;
            }
            let at = objects.len();
            let mut o = Object {
                classes,
                ..Object::default()
            };
            if let Some(name) = dn(names, schema, id) {
                o.dn = name;
            } else {
                bad.push(("Distinguished name", "parent_missing"));
            }
            for (name, syntax, col) in &wanted {
                let mut values = Vec::new();
                for field in record::values(row, col, large) {
                    let raw = match field {
                        Field::Value(b) => b,
                        Field::Separated(lid) => {
                            pending.push((at, name, values.len(), Pending::Long(lid)));
                            values.push(Vec::new());
                            continue;
                        }
                        f => {
                            bad.push((name, f.state()));
                            continue;
                        }
                    };
                    match syntax {
                        b'p' if raw.len() == 8 => {
                            let id = u64_at(&raw, 0);
                            pending.push((at, name, values.len(), Pending::Descriptor(id)));
                            values.push(Vec::new());
                        }
                        b'b' if raw.len() == 4 => {
                            let id = u32_at(&raw, 0);
                            pending.push((at, name, values.len(), Pending::Target(id)));
                            values.push(Vec::new());
                        }
                        _ => match plain(*syntax, raw) {
                            Some(v) => values.push(v),
                            None => bad.push((name, "value_type")),
                        },
                    }
                }
                if !values.is_empty() {
                    o.attributes.insert(name.to_ascii_lowercase(), values);
                }
            }
            if !o.classes.is_empty() {
                let list = o.classes.iter().map(|c| c.clone().into_bytes()).collect();
                o.attributes.insert("objectclass".into(), list);
            }
            match meta_col.map(|c| record::field(row, c, large)) {
                Some(Field::Value(b)) => match changes(&b, schema) {
                    Some(c) => o.changes = c,
                    None => bad.push(("replPropertyMetaData", "metadata_format")),
                },
                Some(Field::Separated(lid)) => metadata.push((at, Pending::Long(lid))),
                None | Some(Field::Absent | Field::Null) => {}
                Some(f) => bad.push(("replPropertyMetaData", f.state())),
            }
            index.insert(id, at);
            objects.push(o);
        })?;
        if cut {
            self.whole = false;
            self.miss("datatable", "too_many_rows");
        }
        for (what, why) in bad {
            self.miss(what, why);
        }

        let long = tables::long_values(&self.c.objects, t.id);
        let ids: HashSet<u64> = pending
            .iter()
            .filter_map(|p| match p.3 {
                Pending::Descriptor(id) => Some(id),
                _ => None,
            })
            .collect();
        let descriptors = self.descriptors(&ids)?;
        // From the last to the first, so that a removed value does not move
        // the ones still to be filled in.
        for (at, name, i, what) in pending.into_iter().rev() {
            let syntax = wanted.iter().find(|w| w.0 == name).map_or(b'k', |w| w.1);
            let value = match what {
                Pending::Long(lid) => self
                    .long(long.as_ref(), &lid)?
                    .and_then(|b| plain(syntax, b).ok_or("value_type")),
                Pending::Descriptor(id) => {
                    descriptors.get(&id).cloned().ok_or("descriptor_missing")
                }
                Pending::Target(id) => dn(names, schema, id)
                    .map(String::into_bytes)
                    .ok_or("target_missing"),
            };
            let key = name.to_ascii_lowercase();
            let Some(values) = objects[at].attributes.get_mut(&key) else {
                continue;
            };
            match value {
                Ok(v) => values[i] = v,
                Err(why) => {
                    values.remove(i);
                    if values.is_empty() {
                        objects[at].attributes.remove(&key);
                    }
                    self.miss(name, why);
                }
            }
        }
        for (at, what) in metadata {
            let Pending::Long(lid) = what else { continue };
            let list = self
                .long(long.as_ref(), &lid)?
                .and_then(|b| changes(&b, schema).ok_or("metadata_format"));
            match list {
                Ok(c) => objects[at].changes = c,
                Err(why) => self.miss("replPropertyMetaData", why),
            }
        }
        self.out.objects = objects;
        Ok(index)
    }

    fn long(
        &mut self,
        tree: Option<&tables::LongValues>,
        lid: &[u8],
    ) -> Result<std::result::Result<Vec<u8>, &'static str>> {
        Ok(match tree {
            Some(t) => t.read(&mut self.c.db, lid, MAX_VALUE)?,
            None => Err("long_value_missing"),
        })
    }

    fn descriptors(&mut self, ids: &HashSet<u64>) -> Result<HashMap<u64, Vec<u8>>> {
        let mut found = HashMap::new();
        if ids.is_empty() {
            return Ok(found);
        }
        let Some(t) = Table::find(&self.c.objects, "sd_table") else {
            return Ok(found);
        };
        let large = self.large;
        let (id, value) = (t.column("sd_id"), t.column("sd_value"));
        let mut later = Vec::new();
        self.walk("sd_table", &t, &mut |row| {
            let Some(n) = number(row, id, large).map(|n| n as u64) else {
                return;
            };
            if !ids.contains(&n) {
                return;
            }
            match value.map(|c| record::field(row, c, large)) {
                Some(Field::Value(b)) => {
                    found.insert(n, b);
                }
                Some(Field::Separated(lid)) => later.push((n, lid)),
                _ => {}
            }
        })?;
        let long = tables::long_values(&self.c.objects, t.id);
        for (n, lid) in later {
            if let Ok(b) = self.long(long.as_ref(), &lid)? {
                found.insert(n, b);
            }
        }
        Ok(found)
    }

    fn links(
        &mut self,
        names: &HashMap<u32, Name>,
        schema: &Schema,
        index: &HashMap<u32, usize>,
    ) -> Result<()> {
        let Some(t) = Table::find(&self.c.objects, "link_table") else {
            self.whole = false;
            self.miss("link_table", "table_missing");
            return Ok(());
        };
        let large = self.large;
        let bases: HashMap<i64, &str> = schema
            .links
            .iter()
            .filter(|(_, n)| ad::LINKS.iter().any(|l| l.eq_ignore_ascii_case(n)))
            .map(|(b, n)| (*b, n.as_str()))
            .collect();
        let [from, to, base, deleted, meta] = [
            "link_DNT",
            "backlink_DNT",
            "link_base",
            "link_deltime",
            "link_metadata",
        ]
        .map(|n| t.column(n));
        let mut found = Vec::new();
        let mut lost = 0u64;
        let mut cut = false;
        self.walk("link_table", &t, &mut |row| {
            let get = |c| number(row, c, large);
            let Some(name) = get(base).and_then(|b| bases.get(&b)) else {
                return;
            };
            let Some(at) = get(from).and_then(|d| index.get(&(d as u32))) else {
                return;
            };
            if found.len() >= MAX_LINKS {
                cut = true;
                return;
            }
            let Some(target) = get(to).and_then(|d| dn(names, schema, d as u32)) else {
                lost += 1;
                return;
            };
            let mut l = Link {
                attribute: (*name).into(),
                target,
                removed: filetime(get(deleted).unwrap_or(0) as u64),
                ..Link::default()
            };
            if let Some(Field::Value(b)) = meta.map(|c| record::field(row, c, large))
                && b.len() >= 24
            {
                // Creation time, then the metadata of the last change.
                l.created = filetime(u64_at(&b, 0));
                l.version = u32_at(&b, 8);
                l.changed = filetime(u64_at(&b, 16));
            }
            found.push((*at, l));
        })?;
        if cut {
            self.whole = false;
            self.miss("link_table", "too_many_rows");
        }
        for _ in 0..lost {
            self.miss("link_table", "target_missing");
        }
        for (at, l) in found {
            self.out.objects[at].links.push(l);
        }
        Ok(())
    }

    fn read(&mut self) -> Result<()> {
        let Some(t) = Table::find(&self.c.objects, "datatable") else {
            self.out.state = "not_a_directory";
            return Ok(());
        };
        let (names, schema) = self.names(&t)?;
        if !schema.columns.contains_key("samaccountname") {
            self.out.state = "schema_unreadable";
            return Ok(());
        }
        let index = self.objects(&t, &names, &schema)?;
        self.links(&names, &schema, &index)?;
        self.out.state = if self.whole { "read" } else { "partial" };
        Ok(())
    }
}

/// A stored value in the form LDAP gives it, by syntax letter.
fn plain(syntax: u8, raw: Vec<u8>) -> Option<Vec<u8>> {
    Some(match syntax {
        b'i' => if integer(&raw)? != 0 { "TRUE" } else { "FALSE" }.into(),
        b'c' => (integer(&raw)? as u32).to_string().into_bytes(),
        b'j' | b'q' => integer(&raw)?.to_string().into_bytes(),
        b'l' => {
            let seconds = u64::try_from(integer(&raw)?).ok()?;
            let digits: String = crate::original::utc(seconds.checked_mul(SECOND)?)
                .chars()
                .filter(char::is_ascii_digit)
                .take(14)
                .collect();
            format!("{digits}.0Z").into_bytes()
        }
        b'm' => wide(&raw).into_bytes(),
        b'r' => sid(raw),
        _ => raw,
    })
}

/// PROPERTY_META_DATA_VECTOR: version 1, then 48 bytes per attribute.
fn changes(b: &[u8], schema: &Schema) -> Option<Vec<Change>> {
    if b.len() < 16 || u32_at(b, 0) != 1 {
        return None;
    }
    let rows = b[16..].as_chunks::<48>().0;
    if rows.len() < u32_at(b, 8) as usize {
        return None;
    }
    Some(
        rows.iter()
            .take(u32_at(b, 8) as usize)
            .map(|r| {
                let id = u32_at(r, 0);
                Change {
                    attribute: schema
                        .attributes
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| format!("attribute {id}")),
                    version: u32_at(r, 4),
                    time: filetime(u64_at(r, 8)),
                    origin: ad::guid(&r[16..32]).unwrap_or_default(),
                    usn: u64_at(r, 32) as i64,
                }
            })
            .collect(),
    )
}

pub fn read(path: &Path, findings: &mut Vec<Finding>) -> Result<Loaded> {
    let (sha256, size, head) = logs::hash_file(path, 2 * header::PAGE_MAX)?;
    let h = header::parse(&head);
    let mut out = Loaded {
        size,
        sha256,
        page_size: h.page_size,
        format: h.format_version.clone(),
        database_state: h.state.to_string(),
        state: "invalid_header",
        ..Loaded::default()
    };
    if h.state_read == "ok" && h.page_size != 0 && size.is_multiple_of(h.page_size as u64) {
        let mut c = tables::read_catalog(path, &h, size, findings)?;
        let whole = c.tree.complete;
        if !whole {
            out.unread.insert(("Catalog".into(), "damaged_pages"), 1);
        }
        Reader {
            large: h.page_size as usize > page::SMALL_MAX,
            c: &mut c,
            findings,
            out: &mut out,
            whole,
        }
        .read()?;
    }
    let (after, len, _) = logs::hash_file(path, 0)?;
    out.unchanged = len == size && after == out.sha256;
    if !out.unchanged {
        out.state = "source_changed";
        out.objects.clear();
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod build {
    //! A small synthetic directory: lab.test with one user, one group, a
    //! deleted account and a schema that names a password hash column.
    use super::super::{
        record::build::{Tag, record},
        sample::PAGE,
        tables::build::{catalog_row, file, leaf},
    };

    pub const PLANTED: &[u8] = b"LabPlantedHash00";
    pub const SECONDS: u64 = 13_442_814_633;

    const COLUMNS: &[(u32, u32, u32, &str)] = &[
        (1, 4, 4, "DNT_col"),
        (2, 4, 4, "PDNT_col"),
        (3, 4, 4, "RDNtyp_col"),
        (4, 2, 1, "OBJ_col"),
        (256, 4, 0, "ATTc0"),
        (257, 12, 0, "ATTm589825"),
        (258, 4, 0, "ATTc131102"),
        (259, 4, 0, "ATTc131094"),
        (260, 12, 0, "ATTm131532"),
        (261, 4, 0, "ATTj591540"),
        (262, 4, 0, "ATTj131122"),
        (263, 12, 0, "ATTm590045"),
        (264, 11, 0, "ATTr589970"),
        (265, 11, 0, "ATTk589827"),
        (266, 11, 0, "ATTk589914"),
        (267, 11, 0, "ATTp-2147483000"),
        (268, 4, 0, "ATTi131120"),
        (269, 15, 0, "ATTl131074"),
        (270, 4, 0, "ATTb131534"),
        (271, 15, 0, "ATTq589920"),
    ];

    fn n(v: i64) -> Vec<u8> {
        (v as i32).to_le_bytes().to_vec()
    }

    fn w(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A row of `datatable`; columns with several values get the header
    /// and offsets of a multi-valued column.
    fn row(
        dnt: i64,
        parent: i64,
        kind: i64,
        object: u8,
        tagged: &[(u16, Vec<Vec<u8>>)],
    ) -> Vec<u8> {
        let tags: Vec<Tag> = tagged
            .iter()
            .map(|(fid, values)| {
                if let [one] = &values[..] {
                    return Tag {
                        fid: *fid,
                        flags: 0,
                        data: one.clone(),
                    };
                }
                let mut at = 2 * values.len();
                let mut data = vec![0x08];
                for v in values {
                    data.extend((at as u16).to_le_bytes());
                    at += v.len();
                }
                data.extend(values.concat());
                Tag {
                    fid: *fid,
                    flags: 0x4000,
                    data,
                }
            })
            .collect();
        record(
            &[
                (n(dnt), false),
                (n(parent), false),
                (n(kind), false),
                (vec![object], false),
            ],
            &[],
            &tags,
        )
    }

    fn one(fid: u16, v: Vec<u8>) -> (u16, Vec<Vec<u8>>) {
        (fid, vec![v])
    }

    pub fn sid(last: u32) -> Vec<u8> {
        let mut b = vec![1, 2, 0, 0, 0, 0, 0, 5];
        b.extend(21u32.to_le_bytes());
        b.extend(last.to_be_bytes());
        b
    }

    fn metadata(entries: &[(u32, u32)]) -> Vec<u8> {
        let mut b = [1u32, 0, entries.len() as u32, 0]
            .map(u32::to_le_bytes)
            .concat();
        for (attribute, version) in entries {
            b.extend(attribute.to_le_bytes());
            b.extend(version.to_le_bytes());
            b.extend(SECONDS.to_le_bytes());
            b.extend([7; 16]);
            b.extend(4100i64.to_le_bytes());
            b.extend(4200i64.to_le_bytes());
        }
        b
    }

    pub fn pages() -> Vec<Vec<u8>> {
        let mut cat = Vec::new();
        for (id, root, name, columns) in [
            (10, 5, "datatable", COLUMNS),
            (
                20,
                6,
                "link_table",
                &[
                    (1, 4, 4, "link_DNT"),
                    (2, 4, 4, "backlink_DNT"),
                    (3, 4, 4, "link_base"),
                    (4, 15, 8, "link_deltime"),
                    (256, 11, 0, "link_metadata"),
                ],
            ),
            (
                30,
                7,
                "sd_table",
                &[(1, 15, 8, "sd_id"), (256, 11, 0, "sd_value")],
            ),
        ] {
            cat.push((catalog_row(id, 1, id, root, 0, name.as_bytes()), 0));
            for (fid, coltyp, size, name) in columns {
                cat.push((catalog_row(id, 2, *fid, *coltyp, *size, name.as_bytes()), 0));
            }
        }
        let attribute = |dnt: i64, id: i64, name: &str, more: Vec<(u16, Vec<Vec<u8>>)>| {
            let mut t = vec![one(257, w(name)), one(258, n(id)), one(260, w(name))];
            t.extend(more);
            row(dnt, 3, 3, 1, &t)
        };
        let class = |dnt: i64, id: i64, name: &str| {
            row(
                dnt,
                3,
                3,
                1,
                &[one(257, w(name)), one(259, n(id)), one(260, w(name))],
            )
        };
        let container = |dnt: i64, name: &str, changes: Vec<u8>| {
            row(
                dnt,
                5,
                3,
                1,
                &[
                    (256, vec![n(196_631), n(65_536)]),
                    one(257, w(name)),
                    one(265, changes),
                ],
            )
        };
        let rows = [
            row(2, 0, 0, 0, &[one(257, w("$ROOT_OBJECT$\0"))]),
            row(3, 5, 3, 1, &[one(257, w("Schema"))]),
            row(4, 2, 1_376_281, 0, &[one(257, w("test"))]),
            row(
                5,
                4,
                1_376_281,
                1,
                &[
                    (256, vec![n(100), n(65536)]),
                    one(257, w("lab")),
                    one(264, sid(1000)),
                ],
            ),
            attribute(10, 3, "cn", vec![]),
            attribute(11, 1_376_281, "dc", vec![]),
            attribute(12, 590_045, "sAMAccountName", vec![]),
            attribute(13, 589_970, "objectSid", vec![]),
            attribute(14, 589_914, "unicodePwd", vec![]),
            attribute(
                15,
                9_999_999,
                "msDS-AllowedToActOnBehalfOfOtherIdentity",
                vec![one(261, n(-2_147_483_000))],
            ),
            attribute(16, 131_120, "isDeleted", vec![]),
            attribute(17, 131_074, "whenCreated", vec![]),
            attribute(18, 131_534, "lastKnownParent", vec![]),
            attribute(19, 589_920, "pwdLastSet", vec![]),
            attribute(20, 31, "member", vec![one(262, n(2))]),
            class(30, 65_536, "top"),
            class(31, 655_369, "user"),
            class(32, 655_368, "group"),
            class(33, 100, "domainDNS"),
            class(34, 196_631, "container"),
            row(
                40,
                5,
                3,
                1,
                &[
                    (256, vec![n(655_369), n(65_536)]),
                    one(257, w("Doe, Jane")),
                    one(263, w("jdoe")),
                    one(264, sid(1105)),
                    one(
                        265,
                        metadata(&[(589_914, 3), (-2_147_483_000i32 as u32, 1)]),
                    ),
                    one(266, PLANTED.to_vec()),
                    one(267, 77i64.to_le_bytes().to_vec()),
                    one(269, SECONDS.to_le_bytes().to_vec()),
                    one(271, 134_428_146_330_000_000i64.to_le_bytes().to_vec()),
                ],
            ),
            row(
                41,
                5,
                3,
                1,
                &[
                    (256, vec![n(655_368), n(65_536)]),
                    one(257, w("Operators")),
                    one(263, w("Operators")),
                ],
            ),
            row(
                42,
                5,
                3,
                1,
                &[
                    (256, vec![n(655_369), n(65_536)]),
                    one(257, w("gone\nDEL:1")),
                    one(268, n(1)),
                    one(270, n(5)),
                ],
            ),
            container(43, "Program Data", vec![]),
            container(44, "AdminSDHolder", metadata(&[(131_353, 2)])),
        ];
        let link = |to: i64, removed: u64| {
            let mut meta = SECONDS.to_le_bytes().to_vec();
            meta.extend(2u64.to_le_bytes());
            meta.extend((SECONDS + 60).to_le_bytes());
            meta.extend([7; 16]);
            meta.extend([0; 16]);
            record(
                &[
                    (n(41), false),
                    (n(to), false),
                    (n(1), false),
                    (removed.to_le_bytes().to_vec(), false),
                ],
                &[],
                &[Tag {
                    fid: 256,
                    flags: 0,
                    data: meta,
                }],
            )
        };
        let descriptor = record(
            &[(77i64.to_le_bytes().to_vec(), false)],
            &[],
            &[Tag {
                fid: 256,
                flags: 0,
                data: b"descriptor".to_vec(),
            }],
        );
        let mut pages = vec![Vec::new(); 8];
        pages[4] = leaf(4, 2, true, &cat);
        pages[5] = leaf(5, 10, true, &rows.map(|r| (r, 0)));
        pages[6] = leaf(6, 20, true, &[(link(40, 0), 0), (link(42, SECONDS), 0)]);
        pages[7] = leaf(7, 30, true, &[(descriptor, 0)]);
        pages
    }

    pub fn database() -> Vec<u8> {
        file(&pages())
    }

    /// The same with one byte of the page with the links changed.
    pub fn damaged() -> Vec<u8> {
        let mut f = database();
        f[7 * PAGE + 200] ^= 0xff;
        f
    }
}

#[cfg(test)]
mod tests {
    use super::super::sample;
    use super::*;

    fn load(tag: &str, bytes: &[u8]) -> (Loaded, Vec<Finding>) {
        let d = sample::dir(tag);
        let path = sample::write(&d, "ntds.dit", bytes);
        let mut findings = Vec::new();
        let l = read(&path, &mut findings).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        (l, findings)
    }

    fn named<'a>(l: &'a Loaded, name: &str) -> &'a Object {
        l.objects.iter().find(|o| o.dn.contains(name)).unwrap()
    }

    #[test]
    fn a_directory_is_read_without_its_hashes() {
        let (l, findings) = load("ntds", &build::database());
        assert_eq!((l.state, l.unchanged), ("read", true), "{findings:?}");
        assert!(l.unread.is_empty(), "{:?}", l.unread);
        assert_eq!(l.objects.len(), 5);
        assert_eq!(named(&l, "AdminSDHolder").changes[0].version, 2);
        assert_eq!(named(&l, "DC=lab,DC=test").class(), "domainDNS");
        let user = named(&l, "Jane");
        assert_eq!(user.dn, "CN=Doe\\, Jane,DC=lab,DC=test");
        assert_eq!(user.classes, ["top", "user"]);
        assert_eq!(user.text("sAMAccountName").as_deref(), Some("jdoe"));
        assert_eq!(user.sid("objectSid").as_deref(), Some("S-1-5-21-1105"));
        assert_eq!(user.number("pwdLastSet"), Some(134_428_146_330_000_000));
        assert_eq!(user.time("whenCreated"), Some(build::SECONDS * SECOND));
        assert_eq!(
            user.bytes("msDS-AllowedToActOnBehalfOfOtherIdentity"),
            Some(&b"descriptor"[..])
        );
        let change = user.changed("unicodePwd").unwrap();
        assert_eq!((change.version, change.usn), (3, 4100));
        assert_eq!(change.time, build::SECONDS * SECOND);
        assert!(
            user.changed("msDS-AllowedToActOnBehalfOfOtherIdentity")
                .is_some()
        );
        let planted = std::str::from_utf8(build::PLANTED).unwrap();
        let all = format!("{:?}", l.objects);
        assert!(!all.contains(planted) && !all.contains(&format!("{:?}", build::PLANTED)));

        let gone = named(&l, "gone");
        assert_eq!(gone.dn, "CN=gone\\0ADEL:1,DC=lab,DC=test");
        assert!(gone.flag("isDeleted"));
        assert_eq!(
            gone.text("lastKnownParent").as_deref(),
            Some("DC=lab,DC=test")
        );
        let group = named(&l, "Operators");
        assert_eq!(group.links.len(), 2);
        let current: Vec<_> = group.linked("member").collect();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].target, user.dn);
        assert_eq!(current[0].version, 2);
        assert_eq!(current[0].changed, (build::SECONDS + 60) * SECOND);
    }

    #[test]
    fn a_damaged_page_is_reported() {
        let (l, findings) = load("ntds-bad", &build::damaged());
        assert_eq!(l.state, "partial");
        assert_eq!(l.unread[&("link_table".to_string(), "damaged_pages")], 1);
        assert!(crate::ese::has_anomaly(&findings));
        assert_eq!(l.objects.len(), 5);
        assert!(l.objects.iter().all(|o| o.links.is_empty()));
    }

    #[test]
    fn other_files_are_not_a_directory() {
        let (l, _) = load("ntds-none", &vec![0; 3 * sample::PAGE]);
        assert_eq!(l.state, "invalid_header");
        let (l, _) = load(
            "ntds-other",
            &tables::build::file(&tables::build::database()),
        );
        assert_eq!(l.state, "not_a_directory");
    }
}
