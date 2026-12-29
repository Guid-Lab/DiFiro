//! SB-01 to SB-07. Locate ShellBag keys in two *offline* profile copies.
//! Never decode unrelated value data.
//! Paths relative to each hive root, see artefacts.help/windows_registry_shellbags.html.
pub(crate) mod items;
mod mru;
mod paths;
mod slots;
pub(crate) mod times;
mod tree;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Sources,
    Mru,
    Tree,
    Items,
    Slots,
    Paths,
    Times,
}

use super::{cells, header, keys, load};
use crate::{Result, VERSION, ensure, hash, report::escape, storage};
use serde::Serialize;
use std::{fmt::Write, path::Path};

const NT: &str = r"Software\Microsoft\Windows\Shell";
const UC: &str = r"Local Settings\Software\Microsoft\Windows\Shell";

#[derive(Debug, Serialize)]
pub struct Location {
    pub path: String,
    /// found, missing, ambiguous or unknown (not enough evidence for absence).
    pub state: &'static str,
    /// Offset of the nk cell relative to the first hive bin.
    pub offset: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct Source {
    pub role: &'static str,
    pub source: String,
    pub bytes: Option<usize>,
    pub sha256: Option<String>,
    pub header_state: Option<&'static str>,
    pub tree_state: Option<&'static str>,
    pub state: &'static str,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mru: Option<mru::Order>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bag_tree: Option<tree::BagTree>,
    pub locations: [Location; 2],
}

#[derive(Debug, Serialize)]
pub struct Manifest {
    pub schema: &'static str,
    pub version: &'static str,
    /// Supplied by the operator. Never inferred from a path or a root name.
    pub declared_profile: String,
    pub sources: [Source; 2],
    pub duplicate_content: bool,
    pub state: &'static str,
}

impl Location {
    fn new(base: &str, name: &str) -> Self {
        Self {
            path: format!("{base}\\{name}"),
            state: "unknown",
            offset: None,
        }
    }

    // Match by parent, never by suffix or a joined untrusted name. There
    // are at most six passes per location, regardless of the depth of the hive.
    fn locate(&mut self, tree: &keys::Keys, reliable: bool) {
        let Some(nodes) = tree.key_list.as_ref() else {
            return;
        };
        let mut parent = tree.root;
        for part in self.path.split('\\') {
            let mut candidates = nodes.iter().filter(|n| {
                n.parent == Some(parent)
                    && n.name
                        .text
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(part))
            });
            let Some(node) = candidates.next() else {
                if reliable {
                    self.state = "missing";
                }
                return;
            };
            if candidates.next().is_some() {
                self.state = "ambiguous";
                return;
            }
            parent = node.offset;
        }
        self.state = "found";
        self.offset = Some(parent);
    }
}

fn source(role: &'static str, path: &str, base: &str, mode: Mode) -> Source {
    let mut s = Source {
        role,
        source: path.into(),
        bytes: None,
        sha256: None,
        header_state: None,
        tree_state: None,
        state: "rejected",
        error: None,
        mru: None,
        bag_tree: None,
        locations: [Location::new(base, "BagMRU"), Location::new(base, "Bags")],
    };
    let loaded = match load(Path::new(path)) {
        Ok(l) => l,
        Err(e) => {
            if matches!(e, crate::Error::Io(_)) {
                s.state = "io_error";
            }
            s.error = Some(e.to_string());
            return s;
        }
    };
    s.bytes = Some(loaded.bytes.len());
    let header = header::parse(
        &loaded.bytes,
        loaded.bytes.len() as u64,
        path,
        &loaded.sha256,
    );
    s.sha256 = Some(loaded.sha256.clone());
    let header = match header {
        Ok(t) => t,
        Err(e) => {
            s.error = Some(e.to_string());
            return s;
        }
    };
    let walk = cells::walk(&loaded.bytes);
    let tree = keys::tree(
        &loaded.bytes,
        header.state,
        &walk,
        path,
        &loaded.sha256,
        true,
    );
    s.header_state = Some(tree.header_state);
    s.tree_state = Some(tree.state);
    let reliable =
        tree.header_state == "clean" && tree.state == "complete" && tree.nk_unreached == 0;
    for loc in &mut s.locations {
        loc.locate(&tree, reliable);
    }
    if mode == Mode::Mru
        && let Some(key) = s.locations[0].offset
    {
        s.mru = Some(mru::Order::read(&loaded.bytes, &walk, key, reliable));
    }
    let with_tree = matches!(
        mode,
        Mode::Tree | Mode::Items | Mode::Slots | Mode::Paths | Mode::Times
    );
    if with_tree && let Some(key) = s.locations[0].offset {
        s.bag_tree = Some(tree::read(
            &loaded.bytes,
            &walk,
            &tree,
            key,
            reliable,
            mode,
            &s.locations[1],
        ));
    }
    s.state = if reliable
        && (!with_tree || s.bag_tree.as_ref().is_some_and(|t| t.state == "complete"))
        && (mode != Mode::Mru || s.mru.as_ref().is_some_and(|m| m.state == "complete"))
        && s.locations.iter().all(|l| l.state == "found")
    {
        "complete"
    } else {
        "incomplete"
    };
    if tree.nk_unreached != 0 {
        s.error = Some(format!(
            "Keys outside the tree from the root: {}",
            tree.nk_unreached
        ));
    }
    s
}

pub(crate) fn read(profile: &str, nt: &str, uc: &str, mode: Mode) -> Manifest {
    let sources = [
        source("NTUSER.DAT", nt, NT, mode),
        source("UsrClass.dat", uc, UC, mode),
    ];
    let duplicate_content = sources[0].sha256.is_some() && sources[0].sha256 == sources[1].sha256;
    let state = if !duplicate_content && sources.iter().all(|s| s.state == "complete") {
        "complete"
    } else {
        "incomplete"
    };
    Manifest {
        schema: if mode == Mode::Times {
            "difiro.sb-times/1"
        } else if mode == Mode::Paths {
            "difiro.sb-paths/1"
        } else if mode == Mode::Slots {
            "difiro.sb-slots/1"
        } else if mode == Mode::Items {
            "difiro.sb-items/1"
        } else if mode == Mode::Tree {
            "difiro.sb-tree/1"
        } else if mode == Mode::Mru {
            "difiro.sb-mru/1"
        } else {
            "difiro.sb-sources/1"
        },
        version: VERSION,
        declared_profile: profile.into(),
        sources,
        duplicate_content,
        state,
    }
}

impl Manifest {
    pub fn text(&self) -> String {
        let mut out = format!(
            "Profile provided by the operator: {}\r\n",
            self.declared_profile
        );
        if self.duplicate_content {
            out.push_str("Warning: both copies have identical content.\r\n");
        }
        for s in &self.sources {
            let _ = write!(
                out,
                "\r\n{} · {}\r\n{}\r\nSHA-256: {}\r\nHeader: {} · tree: {}\r\n",
                s.role,
                s.state,
                s.source,
                s.sha256.as_deref().unwrap_or("none"),
                s.header_state.unwrap_or("none"),
                s.tree_state.unwrap_or("none")
            );
            if let Some(err) = &s.error {
                let _ = write!(out, "{err}\r\n");
            }
            for l in &s.locations {
                let desc = match (l.state, l.offset) {
                    ("found", Some(x)) => format!("found · nk offset {x} B"),
                    ("missing", _) => "key not found".into(),
                    ("ambiguous", _) => "ambiguous path".into(),
                    _ => "cannot be determined".into(),
                };
                let _ = write!(out, "{} · {desc}\r\n", l.path);
            }
            if let Some(order) = &s.mru {
                order.describe(&mut out);
            }
            if let Some(tree) = &s.bag_tree {
                tree.describe(&mut out);
            }
        }
        if self.schema == "difiro.sb-times/1" {
            out.push_str("\r\nThe last write applies to the whole key (FILETIME, 100 ns unit). Directory times come from the item (FAT, 2 s step, UTC according to the format description, no recorded time zone). They do not indicate the time of a visit. ");
        } else if self.schema == "difiro.sb-paths/1" {
            out.push_str("\r\nPaths were reconstructed from BagMRU items. After a gap only the known fragment is shown. Existence of folders and identity of media were not checked. ");
        } else if self.schema == "difiro.sb-slots/1" {
            out.push_str("\r\nNodeSlot points to view settings in the same copy. A missing pair does not mean the folder was deleted. ");
        } else if self.schema == "difiro.sb-items/1" {
            out.push_str("\r\nNames come from BagMRU items. A volume letter does not identify the media. Existence of the directory was not checked. ");
        } else if self.schema == "difiro.sb-tree/1" {
            out.push_str("\r\nIndexes are local to the parent. Gaps in links do not establish that a folder was deleted. ");
        } else if self.schema == "difiro.sb-mru/1" {
            out.push_str("\r\nOrder applies only to the main BagMRU key of each copy. It does not indicate the time of a visit. ");
        } else {
            out.push_str("\r\nOnly the location of the keys was checked. ");
        }
        out.push_str("Assigning the copy to a profile requires separate confirmation. A folder view is not evidence that a document was opened.");
        out
    }

    // The exact UTF-8 manifest is embedded as escaped text. A single
    // create-new write avoids publishing a page with a missing sidecar.
    pub(crate) fn report(&self, path: &Path, anchor: Option<&str>) -> Result<(String, String)> {
        ensure(
            path.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("html")),
            "An .html file is required",
        )?;
        ensure(
            self.sources.iter().all(|s| s.sha256.is_some()),
            "Source checksum is missing. The report was not saved or confirmed.",
        )?;
        let json = serde_json::to_string(self)?;
        let digest = hash(json.as_bytes());
        let html = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DiFiro | ShellBags</title>
<style>body{{margin:3em auto;max-width:65rem;padding:0 1em;color:#173345;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}}summary{{cursor:pointer}}</style>
<h1>ShellBags · {}</h1><p>DiFiro {} · {}</p><pre>{}</pre>
<details><summary>Source manifest · SHA-256 {digest}</summary><pre id="manifest">{}</pre></details></html>"#,
            if self.schema == "difiro.sb-times/1" {
                "BagMRU key and item times"
            } else if self.schema == "difiro.sb-paths/1" {
                "paths from BagMRU items"
            } else if self.schema == "difiro.sb-slots/1" {
                "NodeSlot links to Bags"
            } else if self.schema == "difiro.sb-items/1" {
                "directory and volume items"
            } else if self.schema == "difiro.sb-tree/1" {
                "BagMRU tree"
            } else if self.schema == "difiro.sb-mru/1" {
                "MRUListEx order"
            } else {
                "key location"
            },
            VERSION,
            self.state,
            escape(&self.text()),
            escape(&json)
        );
        let bytes = html.as_bytes();
        let sum = hash(bytes);
        if let Some(expected) = anchor {
            ensure(
                sum.eq_ignore_ascii_case(expected),
                "SHA-256 of the reconstructed report differs from the provided one",
            )?;
            ensure(
                storage::read(path, bytes.len())? == bytes,
                "The report does not match the reconstructed one",
            )?;
        } else {
            storage::write_new(path, bytes)?;
        }
        Ok((sum, digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::apps::tests::{build, k};
    use crate::interface::sb;
    use std::{fs, path::PathBuf};

    fn sample(base: &'static str, names: &[&'static str]) -> Vec<u8> {
        let mut kids = names.iter().map(|name| k(name, vec![])).collect();
        for part in base.rsplit('\\') {
            kids = vec![k(part, kids)]
        }
        // A decoy directly below the root must never count.
        kids.push(k("Bags", vec![]));
        build(k("Lab", kids))
    }

    pub(super) struct Lab(PathBuf);
    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    impl Lab {
        pub(super) fn new(case: &str) -> Self {
            let d = std::env::temp_dir().join(format!("difiro-sb01-{}-{case}", std::process::id()));
            fs::create_dir(&d).unwrap();
            let lab = Self(d);
            for (file, base) in [("a", NT), ("b", UC)] {
                fs::write(lab.path(file), sample(base, &["bAgMrU", "Bags"])).unwrap();
            }
            lab
        }
        pub(super) fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().into()
        }
        pub(super) fn run(
            &self,
            nt: &str,
            uc: &str,
            opts: &[&str],
        ) -> crate::interface::Reply<Manifest> {
            let mut a = vec![
                "sb-sources".into(),
                "Łąka <lab>&".into(),
                self.path(nt),
                self.path(uc),
            ];
            a.extend(opts.iter().map(|x| x.to_string()));
            sb::sources(&a)
        }
    }

    #[test]
    fn separate_roots_and_offsets() {
        let l = Lab::new("roots");
        let r = l.run("a", "b", &[]);
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        let m = r.result.unwrap();
        assert_eq!(m.declared_profile, "Łąka <lab>&");
        for (s, file) in m.sources.iter().zip(["a", "b"]) {
            let b = fs::read(l.path(file)).unwrap();
            assert_eq!(s.source, l.path(file));
            assert_eq!(s.sha256, Some(hash(&b)));
            for (loc, name) in s.locations.iter().zip(["bAgMrU", "Bags"]) {
                let at =
                    super::super::header::BASE + loc.offset.unwrap() as usize + 4 + keys::NK_FIXED;
                assert_eq!(&b[at..at + name.len()], name.as_bytes());
            }
        }
        let swapped = l.run("b", "a", &[]);
        assert_eq!(swapped.code, 6);
        assert!(
            swapped
                .result
                .unwrap()
                .sources
                .iter()
                .flat_map(|s| &s.locations)
                .all(|x| x.state == "missing")
        );
        let dup = l.run("a", "a", &[]);
        assert_eq!(dup.code, 6);
        assert!(dup.result.unwrap().duplicate_content);
    }

    #[test]
    fn incomplete_is_not_absence() {
        let l = Lab::new("gaps");
        let check = |bytes: Vec<u8>, state: &str, first: &str, second: &str| {
            fs::write(l.path("a"), bytes).unwrap();
            let r = l.run("a", "b", &[]);
            assert_eq!(r.code, 6);
            let [a, b] = r.result.unwrap().sources;
            assert_eq!(a.state, state);
            assert_eq!(a.locations[0].state, first);
            assert_eq!(a.locations[1].state, second);
            assert_eq!(b.state, "complete");
        };
        check(sample(NT, &["BagMRU"]), "incomplete", "found", "missing");
        check(
            sample(NT, &["BagMRU", "bagmru", "Bags"]),
            "incomplete",
            "ambiguous",
            "found",
        );
        let mut dirty = sample(NT, &["Bags"]);
        dirty[4] ^= 1;
        check(dirty, "incomplete", "unknown", "found");
        let mut damaged = sample(NT, &["BagMRU", "Bags"]);
        damaged[4096 + 32..4096 + 36].fill(0);
        check(damaged, "incomplete", "unknown", "unknown");
        check(b"bad".to_vec(), "rejected", "unknown", "unknown");
        let r = l.run("absent", "b", &[]);
        assert_eq!(r.code, 6);
        assert_eq!(r.result.unwrap().sources[0].state, "io_error");
    }

    #[test]
    fn html_round_trip_and_refusals() {
        let l = Lab::new("report");
        let html = l.path("wynik.html");
        let save = || l.run("a", "b", &["--html", &html]);
        let r = save();
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        let bytes = fs::read(&html).unwrap();
        let sum = hash(&bytes);
        assert_eq!(r.report_sha256, Some(sum.clone()));
        let json = serde_json::to_vec(&r.result.unwrap()).unwrap();
        assert_eq!(r.report_manifest_sha256, Some(hash(&json)));
        let page = std::str::from_utf8(&bytes).unwrap();
        assert!(page.contains("Łąka &lt;lab&gt;&amp;") && !page.contains("<lab>"));
        assert_eq!(save().code, 4);
        assert_eq!(fs::read(&html).unwrap(), bytes);
        let check = |h: &str| l.run("a", "b", &["--check", &html, h]).code;
        assert_eq!(check(&sum), 0);
        assert_eq!(check("bad"), 64);
        assert_eq!(check(&"0".repeat(64)), 4);
        fs::write(&html, b"altered").unwrap();
        assert_eq!(check(&sum), 4);
        fs::write(&html, bytes).unwrap();
        fs::write(l.path("a"), sample(NT, &["Bags", "BagMRU"])).unwrap();
        assert_eq!(check(&sum), 4);
        assert_eq!(l.run("a", "b", &["--html", &l.path("x.exe")]).code, 4);
        assert_eq!(l.run("a", "b", &["--html"]).code, 64);
        assert_eq!(l.run("a", "b", &["--unknown"]).code, 64);
        assert_eq!(sb::sources(&[]).code, 64);
        assert_eq!(
            l.run("missing", "b", &["--html", &l.path("missing.html")])
                .code,
            4
        );
        assert!(!Path::new(&l.path("missing.html")).exists());
    }

    fn with_order(base: &'static str, vals: Vec<(&'static str, u32, Vec<u8>)>) -> Vec<u8> {
        let mut mru = k("BagMRU", vec![]);
        mru.vals = vals;
        let mut decoy = k("Bags", vec![]);
        decoy.vals.push(("MRUListEx", 3, vec![7; 8]));
        let mut kids = vec![mru, decoy];
        for part in base.rsplit('\\') {
            kids = vec![k(part, kids)];
        }
        build(k("Lab", kids))
    }

    fn orders(l: &Lab, opts: &[&str]) -> crate::interface::Reply<Manifest> {
        let mut args = vec!["sb-mru".into(), "Lab-SB".into(), l.path("a"), l.path("b")];
        args.extend(opts.iter().map(|x| x.to_string()));
        sb::sources(&args)
    }

    #[test]
    fn mru_report_and_source_binding() {
        let l = Lab::new("order");
        let raw = vec![1, 2, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255];
        fs::write(
            l.path("a"),
            with_order(
                NT,
                vec![
                    ("other", 3, b"hidden".to_vec()),
                    ("mruLISTex", 3, raw.clone()),
                ],
            ),
        )
        .unwrap();
        fs::write(
            l.path("b"),
            with_order(UC, vec![("MRUListEx", 3, vec![255; 4])]),
        )
        .unwrap();
        let html = l.path("mru.html");
        let r = orders(&l, &["--html", &html]);
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        let m = r.result.unwrap();
        assert_eq!(m.schema, "difiro.sb-mru/1");
        let a = m.sources[0].mru.as_ref().unwrap();
        assert_eq!(a.indices, [513, 0]);
        assert_eq!(a.data_sha256, Some(hash(&raw)));
        assert_eq!(Some(a.key_offset), m.sources[0].locations[0].offset);
        assert!(m.sources[1].mru.as_ref().unwrap().indices.is_empty());
        let page = fs::read_to_string(&html).unwrap();
        assert!(page.contains("[513, 0]") && !page.contains("hidden"));
        let sum = hash(page.as_bytes());
        assert_eq!(r.report_sha256.as_ref(), Some(&sum));
        let check = || orders(&l, &["--check", &html, &sum]).code;
        assert_eq!(check(), 0);
        fs::write(&html, page.replace("[513, 0]", "[0, 513]")).unwrap();
        assert_eq!(check(), 4);
        fs::write(&html, page).unwrap();
        fs::write(
            l.path("a"),
            with_order(NT, vec![("MRUListEx", 3, vec![255; 4])]),
        )
        .unwrap();
        assert_eq!(check(), 4);
    }

    #[test]
    fn mru_failures_leave_locations_and_other_copy_intact() {
        let l = Lab::new("mru-gaps");
        fs::write(
            l.path("b"),
            with_order(UC, vec![("MRUListEx", 3, vec![255; 4])]),
        )
        .unwrap();
        let valid = ("MRUListEx", 3, vec![255; 4]);
        for (vals, issue) in [
            (vec![], "missing"),
            (vec![("MRUListEx", 4, vec![255; 4])], "wrong_type"),
            (vec![valid, ("mrulistex", 3, vec![255; 4])], "ambiguous"),
            (vec![("MRUListEx", 3, vec![0; 4])], "missing_end"),
        ] {
            fs::write(l.path("a"), with_order(NT, vals)).unwrap();
            let r = orders(&l, &[]);
            assert_eq!(r.code, 6);
            assert!(sb::text(&r).contains(issue));
            let [a, b] = r.result.unwrap().sources;
            assert_eq!(a.mru.unwrap().issues, [issue]);
            assert_eq!(b.state, "complete");
            assert_eq!(l.run("a", "b", &[]).code, 0);
        }
        let mut dirty = with_order(NT, vec![]);
        dirty[4] ^= 1;
        fs::write(l.path("a"), dirty).unwrap();
        let html = l.path("partial.html");
        let r = orders(&l, &["--html", &html]);
        assert_eq!(r.code, 6);
        assert_eq!(
            r.result.unwrap().sources[0].mru.as_ref().unwrap().issues,
            ["unreliable_source", "unknown"]
        );
        assert_eq!(
            orders(&l, &["--check", &html, &r.report_sha256.unwrap()]).code,
            6
        );
    }
}

#[cfg(test)]
mod tree_tests {
    use super::{tests::Lab, *};
    use crate::hive::apps::tests::{K, build, k};
    use crate::interface::{Reply, sb};
    use std::fs;

    fn node(name: &'static str, order: &[u32], names: &[&'static str], kids: Vec<K>) -> K {
        let mut key = k(name, kids);
        key.vals.push((
            "MRUListEx",
            3,
            order
                .iter()
                .copied()
                .chain([u32::MAX])
                .flat_map(u32::to_le_bytes)
                .collect(),
        ));
        for v in names {
            key.vals.push((v, 3, v.as_bytes().to_vec()));
        }
        key
    }
    fn leaf(name: &'static str) -> K {
        node(name, &[], &[], vec![])
    }
    fn sample(base: &'static str, root: K) -> Vec<u8> {
        let mut children = vec![root, k("Bags", vec![k("8", vec![])])];
        for part in base.rsplit('\\') {
            children = vec![k(part, children)];
        }
        build(k("Lab", children))
    }
    fn lab(id: &str, root: K) -> Lab {
        let l = Lab::new(id);
        fs::write(l.path("a"), sample(NT, root)).unwrap();
        fs::write(l.path("b"), sample(UC, leaf("BagMRU"))).unwrap();
        l
    }
    fn run(l: &Lab, opts: &[&str]) -> Reply<Manifest> {
        let mut args = vec!["sb-tree".into(), "Lab-SB".into(), l.path("a"), l.path("b")];
        args.extend(opts.iter().map(|s| s.to_string()));
        sb::sources(&args)
    }
    fn tree(l: &Lab, code: i32) -> tree::BagTree {
        let r = run(l, &[]);
        assert_eq!(r.code as i32, code, "{}", sb::text(&r));
        let [a, b] = r.result.unwrap().sources;
        assert_eq!(b.state, "complete");
        assert_eq!(b.bag_tree.unwrap().nodes.len(), 1);
        a.bag_tree.unwrap()
    }
    #[test]
    fn local_indices_ignore_other_branches_and_sparse_numbers() {
        let mut root = node(
            "BagMRU",
            &[4294967294, 0],
            &["0", "4294967294"],
            vec![
                leaf("4294967294"),
                node("0", &[0], &["0"], vec![leaf("0")]),
                k("Other", vec![k("4", vec![])]),
            ],
        );
        root.vals.push(("Other", 3, b"hidden".to_vec()));
        let l = lab("local", root);
        let t = tree(&l, 0);
        assert_eq!(t.nodes.len(), 4);
        let first = &t.nodes[0];
        let last = &t.nodes[3];
        assert_eq!(first.entries[0].positions, [1]);
        assert_eq!(first.entries[1].positions, [0]);
        assert_eq!(first.entries[1].index, u32::MAX - 1);
        assert_eq!(first.entries[0].values[0].data_sha256, Some(hash(b"0")));
        assert_eq!(last.depth, 2);
        assert_eq!(last.parent_offset, Some(first.entries[0].child_offsets[0]));
        assert!(
            !serde_json::to_string(&t)
                .unwrap()
                .contains(&hash(b"hidden"))
        );
    }
    #[test]
    fn orphan_does_not_hide_descendants_or_siblings() {
        let l = lab(
            "orphans",
            node(
                "BagMRU",
                &[1, 2, 3],
                &["2", "4"],
                vec![node("1", &[9], &["9"], vec![leaf("9")]), leaf("4")],
            ),
        );
        let t = tree(&l, 6);
        let e = &t.nodes[0].entries;
        assert_eq!(e[0].issues, ["orphan_key"]);
        assert_eq!(e[1].issues, ["orphan_value"]);
        assert_eq!(e[2].issues, ["dangling_mru"]);
        assert_eq!(e[3].issues, ["unlisted_value"]);
        assert_eq!(t.nodes.len(), 4);
        assert_eq!(t.nodes[3].depth, 2);
        assert_eq!(l.run("a", "b", &[]).code, 0);
    }
    #[test]
    fn bound_depth_at_numeric_root() {
        for n in [32, 33] {
            let mut child = leaf("0");
            for _ in 1..n {
                child = node("0", &[0], &["0"], vec![child]);
            }
            let l = lab("depth", node("BagMRU", &[0], &["0"], vec![child]));
            let t = tree(&l, if n == 32 { 0 } else { 6 });
            assert_eq!(t.nodes.len(), 33);
            let edge = &t.nodes[32];
            assert_eq!(edge.depth, 32);
            if n == 33 {
                assert_eq!(edge.entries[0].issues, ["depth_limit"]);
                assert_eq!(edge.entries[0].child_offsets.len(), 1);
            } else {
                assert!(edge.entries.is_empty());
            }
        }
    }
    #[test]
    fn reject_ambiguous_names_and_wrong_type() {
        let mut root = node(
            "BagMRU",
            &[1, 1],
            &["1", "1", "01", "4294967295", "4294967296"],
            vec![leaf("1"), leaf("1"), leaf("01")],
        );
        root.vals.push(("2", 4, vec![1; 4]));
        let l = lab("ambiguous", root);
        let t = tree(&l, 6);
        let n = &t.nodes[0];
        assert_eq!(n.issues, ["invalid_index"]);
        assert_eq!(n.order.duplicate_positions, [1]);
        assert_eq!(n.entries.len(), 2);
        assert_eq!(n.entries[0].issues, ["ambiguous_value", "ambiguous_key"]);
        assert_eq!(n.entries[0].positions, [0, 1]);
        assert_eq!(n.entries[1].values[0].issue, Some("wrong_type"));
        assert_eq!(n.entries[1].issues, ["unknown_child", "unknown_order"]);
    }
    #[test]
    fn incomplete_tree_is_bound_to_both_copies_and_report() {
        let l = lab("tree-html", node("BagMRU", &[1], &[], vec![leaf("1")]));
        let file = l.path("tree.html");
        let r = run(&l, &["--html", &file]);
        assert_eq!(r.code, 6);
        let page = fs::read_to_string(&file).unwrap();
        assert!(page.contains("orphan_key") && page.contains("difiro.sb-tree/1"));
        let sum = hash(page.as_bytes());
        let check = || run(&l, &["--check", &file, &sum]).code;
        assert_eq!(check(), 6);
        fs::write(&file, page.replace("orphan_key", "complete")).unwrap();
        assert_eq!(check(), 4);
        fs::write(&file, page).unwrap();
        fs::write(
            l.path("b"),
            sample(UC, node("BagMRU", &[2], &["2"], vec![leaf("2")])),
        )
        .unwrap();
        assert_eq!(check(), 4);
    }

    fn items(l: &Lab, opts: &[&str]) -> Reply<Manifest> {
        let mut args = vec!["sb-items".into(), "Lab-SB".into(), l.path("a"), l.path("b")];
        args.extend(opts.iter().map(|s| s.to_string()));
        sb::sources(&args)
    }
    fn single(raw: Vec<u8>) -> K {
        let mut root = node("BagMRU", &[1], &[], vec![leaf("1")]);
        root.vals.push(("1", 3, raw));
        root
    }
    #[test]
    fn items_bind_both_sources_and_escape_html() {
        let mut volume = vec![0; 25];
        volume[..6].copy_from_slice(b"\x19\0\x2fQ:\\");
        let l = lab("items", single(volume));
        let mut dir = vec![0; 14];
        dir[2] = 0x35;
        dir[12] = 16;
        dir.extend("Ł&X\0".encode_utf16().flat_map(u16::to_le_bytes));
        dir[0] = dir.len() as u8;
        fs::write(l.path("b"), sample(UC, single(dir.clone()))).unwrap();
        let html = l.path("items.html");
        let r = items(&l, &["--html", &html]);
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        assert!(sb::text(&r).contains("Volume · Q:\\"));
        let [_, b] = r.result.unwrap().sources;
        let t = b.bag_tree.unwrap();
        let v = &t.nodes[0].entries[0].values[0];
        assert_eq!(v.data_sha256, Some(hash(&dir)));
        assert_eq!(v.shell_item.as_ref().unwrap().name.as_deref(), Some("Ł&X"));
        let page = fs::read_to_string(&html).unwrap();
        assert!(page.contains("Ł&amp;X") && page.contains("difiro.sb-items/1"));
        let sum = hash(page.as_bytes());
        let opts = ["--check", &html, &sum];
        assert_eq!(items(&l, &opts).code, 0);
        assert_eq!(run(&l, &opts).code, 4);
        fs::write(&html, page.replace("Ł", "L")).unwrap();
        assert_eq!(items(&l, &opts).code, 4);
        fs::write(&html, page).unwrap();
        dir[14..16].copy_from_slice(&u16::from(b'L').to_le_bytes());
        fs::write(l.path("b"), sample(UC, single(dir))).unwrap();
        assert_eq!(items(&l, &opts).code, 4);
    }
    #[test]
    fn unsupported_item_keeps_every_byte_without_changing_tree_only_mode() {
        let l = lab("items-unknown", single(b"\x07\0\xffABC\0\0\0".to_vec()));
        let t = tree(&l, 0);
        assert!(t.nodes[0].entries[0].values[0].shell_item.is_none());
        let html = l.path("partial.html");
        let r = items(&l, &["--html", &html]);
        assert_eq!(r.code, 6);
        assert!(sb::text(&r).contains("HEX 0700FF414243000000"));
        assert!(!sb::text(&r).contains("ABC"));
        assert_eq!(
            items(&l, &["--check", &html, &r.report_sha256.unwrap()]).code,
            6
        );
        let [a, b] = r.result.unwrap().sources;
        assert_eq!(b.state, "complete");
        let t = a.bag_tree.unwrap();
        assert_eq!(t.state, "incomplete");
        let s = t.nodes[0].entries[0].values[0].shell_item.as_ref().unwrap();
        assert_eq!(s.issue, Some("unsupported_class"));
        assert!(s.name.is_none());
    }
    fn drive(letter: u8) -> Vec<u8> {
        let mut v = vec![0; 25];
        v[..6].copy_from_slice(&[25, 0, 0x2f, letter, b':', b'\\']);
        v
    }
    fn directory(name: &str) -> Vec<u8> {
        let mut v = vec![0; 14];
        v[2] = 0x35;
        v[12] = 16;
        v.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        v[0] = v.len() as u8;
        v
    }
    fn chain(parts: Vec<Option<Vec<u8>>>) -> K {
        let mut key = leaf("1");
        for (i, part) in parts.into_iter().enumerate().rev() {
            key = node(if i == 0 { "BagMRU" } else { "1" }, &[1], &[], vec![key]);
            if let Some(raw) = part {
                key.vals.push(("1", 3, raw));
            }
        }
        key
    }
    fn times(l: &Lab, opts: &[&str]) -> Reply<Manifest> {
        let mut args = vec!["sb-times".into(), "Lab-SB".into(), l.path("a"), l.path("b")];
        args.extend(opts.iter().map(|s| s.to_string()));
        sb::sources(&args)
    }
    fn stamped_lab(id: &str, raw: Vec<u8>, ticks: u64) -> Lab {
        let l = lab(id, single(raw));
        let result = run(&l, &[]).result.unwrap();
        for (src, file) in result.sources.iter().zip(["a", "b"]) {
            let path = l.path(file);
            let mut bytes = fs::read(&path).unwrap();
            for node in &src.bag_tree.as_ref().unwrap().nodes {
                let at = 4096 + 8 + node.order.key_offset as usize;
                bytes[at..at + 8]
                    .copy_from_slice(&ticks.saturating_add(u64::from(node.depth)).to_le_bytes());
            }
            fs::write(path, bytes).unwrap();
        }
        l
    }
    fn timed_directory() -> Vec<u8> {
        let mut v = directory("AB");
        assert_eq!(v.len(), 20);
        v[8..12].copy_from_slice(&[0x5d, 0x58, 0x83, 0x18]);
        v.extend([
            26, 0, 3, 0, 4, 0, 0xef, 0xbe, 0x21, 0x58, 0, 0, 0x61, 0x58, 1, 0, 20, 0, 0, 0, 65, 0,
            0, 0, 20, 0,
        ]);
        v[0] = 46;
        v
    }
    const EPOCH: u64 = 116444736000000000;
    #[test]
    fn times_separate_keys_and_item_and_bind_html() {
        let l = stamped_lab("times", timed_directory(), EPOCH);
        let html = l.path("times.html");
        let r = times(&l, &["--html", &html]);
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        let text = sb::text(&r);
        for stamp in [
            "1970-01-01T00:00:00.0000000Z",
            "1970-01-01T00:00:00.0000001Z",
            "2024-02-29T03:04:06Z",
            "2024-01-01T00:00:00Z",
            "2024-03-01T00:00:02Z",
            "A folder view is not evidence that a document was opened",
        ] {
            assert!(text.contains(stamp), "{text}");
        }
        let page = fs::read_to_string(&html).unwrap();
        assert!(page.contains("2024-02-29T03:04:06Z"));
        let verify = ["--check", &html, &r.report_sha256.unwrap()];
        assert_eq!(times(&l, &verify).code, 0);
        assert_eq!(items(&l, &verify).code, 4);
        fs::write(&html, page.replace("2024-02-29", "2024-02-28")).unwrap();
        assert_eq!(times(&l, &verify).code, 4);
        let old = serde_json::to_string(&items(&l, &[]).result.unwrap()).unwrap();
        assert!(!old.contains("key_last_write") && !old.contains("modified"));
    }
    #[test]
    fn times_invalid_extension_keeps_other_fields() {
        let mut v = timed_directory();
        v[29] = 0x5a;
        v[28] = 0x5f;
        let l = stamped_lab("times-invalid", v, EPOCH);
        let r = times(&l, &[]);
        assert_eq!(r.code, 6);
        let [a, b] = r.result.unwrap().sources;
        assert_eq!(b.state, "complete");
        let t = a.bag_tree.unwrap();
        let it = t.nodes[0].entries[0].values[0].shell_item.as_ref().unwrap();
        assert_eq!(it.issue, Some("fat_time_invalid"));
        let times = it.times.as_ref().unwrap();
        assert_eq!(times.modified.state, "set");
        let ext = &times.extensions[0];
        assert_eq!(ext.offset, 20);
        assert_eq!(ext.created.state, "invalid");
        assert!(ext.created.utc.is_none());
        assert_eq!(ext.accessed.state, "set");
    }
    #[test]
    fn times_key_zero_or_overflow_never_uses_directory_time() {
        for ticks in [0, u64::MAX] {
            let l = stamped_lab("times-key", timed_directory(), ticks);
            let r = times(&l, &[]);
            assert_eq!(r.code, 6);
            let text = sb::text(&r);
            assert!(text.contains("2024-02-29T03:04:06Z"));
            let [a, _] = r.result.unwrap().sources;
            let tree = a.bag_tree.unwrap();
            let key = tree.nodes[0].key_last_write.as_ref().unwrap();
            assert!(key.utc.is_none());
            assert_eq!(key.raw, ticks.to_string());
        }
    }
    #[test]
    fn times_no_substitution_for_absent_fat_or_volume() {
        let l = stamped_lab("times-zero", directory("Lab"), EPOCH);
        let r = times(&l, &[]);
        assert_eq!(r.code, 6);
        assert!(sb::text(&r).contains("fat_time_missing"));
        assert_eq!(items(&l, &[]).code, 0);
        let l = stamped_lab("times-drive", drive(b'Q'), EPOCH);
        let r = times(&l, &[]);
        assert_eq!(r.code, 0);
        assert!(!sb::text(&r).contains("Element ·"));
    }
    fn paths(l: &Lab, opts: &[&str]) -> Reply<Manifest> {
        let mut args = vec!["sb-paths".into(), "Lab-SB".into(), l.path("a"), l.path("b")];
        args.extend(opts.iter().map(|s| s.to_string()));
        sb::sources(&args)
    }
    #[test]
    fn paths_bind_local_parents_and_report() {
        let mut pc = vec![20, 0, 31, 80];
        pc.extend([
            0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 8, 0, 0x2b, 0x30, 0x30,
            0x9d,
        ]);
        let l = lab(
            "paths",
            chain(vec![
                Some(pc),
                Some(drive(b'Q')),
                Some(directory("Ł&A")),
                Some(directory("B")),
            ]),
        );
        fs::write(
            l.path("b"),
            sample(UC, chain(vec![Some(drive(b'Z')), Some(directory("B"))])),
        )
        .unwrap();
        let html = l.path("paths.html");
        let r = paths(&l, &["--html", &html]);
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        let m = r.result.unwrap();
        let nodes = &m.sources[0].bag_tree.as_ref().unwrap().nodes;
        let t = nodes[3].entries[0].path.as_ref().unwrap();
        assert_eq!(t.parent.unwrap().key_offset, nodes[2].order.key_offset);
        assert!(matches!(&t.path,paths::Label::Absolute{absolute} if absolute==r"Q:\Ł&A\B"));
        assert!(m.text().contains(r"Z:\B"));
        let page = fs::read_to_string(&html).unwrap();
        assert!(page.contains(r"Q:\Ł&amp;A\B"));
        let sum = r.report_sha256.unwrap();
        let verify = ["--check", &html, &sum];
        assert_eq!(paths(&l, &verify).code, 0);
        assert_eq!(items(&l, &verify).code, 4);
        assert!(
            items(&l, &[]).result.unwrap().sources[0]
                .bag_tree
                .as_ref()
                .unwrap()
                .nodes[0]
                .entries[0]
                .path
                .is_none()
        );
        fs::write(&html, page.replace("Ł", "L")).unwrap();
        assert_eq!(paths(&l, &verify).code, 4);
        fs::write(&html, page).unwrap();
        fs::write(l.path("b"), sample(UC, single(drive(b'R')))).unwrap();
        assert_eq!(paths(&l, &verify).code, 4);
    }
    #[test]
    fn paths_gap_survives_descendants_and_report_check() {
        let l = lab(
            "path-gap",
            chain(vec![
                Some(drive(b'Q')),
                None,
                Some(directory("A")),
                Some(directory("B")),
            ]),
        );
        let html = l.path("gap.html");
        let r = paths(&l, &["--html", &html]);
        assert_eq!(r.code, 6);
        let m = r.result.unwrap();
        assert!(!m.text().contains(r"Q:\A"));
        assert_eq!(m.sources[1].state, "complete");
        let nodes = &m.sources[0].bag_tree.as_ref().unwrap().nodes;
        let v = serde_json::to_value(&nodes[3].entries[0].path).unwrap();
        assert!(v.get("absolute").is_none());
        assert_eq!(v["gap"]["key_offset"], nodes[1].order.key_offset);
        assert_eq!(v["reason"], "orphan_key");
        assert_eq!(v["suffix"], r"A\B");
        assert_eq!(
            paths(&l, &["--check", &html, &r.report_sha256.unwrap()]).code,
            6
        );
    }
    #[test]
    fn paths_never_restart_at_a_nested_volume_or_guess_a_drive() {
        let l = Lab::new("paths-reject");
        for (prefix, reason) in [
            (vec![], "missing_volume"),
            (vec![Some(drive(b'7'))], "unknown_drive"),
            (
                vec![Some(drive(b'Q')), Some(directory("NUL"))],
                "unsafe_component",
            ),
            (vec![None, Some(drive(b'R'))], "unexpected_volume"),
            (vec![Some(vec![4, 0, 255, 0])], "unsupported_class"),
        ] {
            let mut parts = prefix;
            let depth = parts.len();
            parts.push(Some(directory("Tail")));
            fs::write(l.path("a"), sample(NT, chain(parts))).unwrap();
            fs::write(l.path("b"), sample(UC, leaf("BagMRU"))).unwrap();
            let r = paths(&l, &[]);
            assert_eq!(r.code, 6);
            let m = r.result.unwrap();
            let t = m.sources[0].bag_tree.as_ref().unwrap().nodes[depth].entries[0]
                .path
                .as_ref()
                .unwrap();
            assert!(
                matches!(&t.path,paths::Label::Partial {reason:r,suffix,..} if *r==reason && suffix=="Tail"),
                "{t:?}"
            );
        }
    }
}

#[cfg(test)]
mod slot_tests {
    use super::{tests::Lab, *};
    use crate::hive::apps::tests::{K, build, k};
    use crate::interface::{Reply, sb};
    use std::fs;

    fn sample(
        base: &'static str,
        names: Option<&[&'static str]>,
        change: impl FnOnce(&mut K),
    ) -> Vec<u8> {
        let mut child = k("0", vec![]);
        child.vals.push(("MRUListEx", 3, vec![255; 4]));
        child
            .vals
            .push(("nOdesLot", 4, 513u32.to_le_bytes().to_vec()));
        let mut root = k("BagMRU", vec![child]);
        root.vals.push(("NodeSlot", 4, 8u32.to_le_bytes().to_vec()));
        root.vals
            .push(("MRUListEx", 3, vec![0, 0, 0, 0, 255, 255, 255, 255]));
        let mut volume = vec![0; 25];
        volume[..6].copy_from_slice(b"\x19\0\x2fQ:\\");
        root.vals.push(("0", 3, volume));
        change(&mut root);
        let mut children = vec![root];
        if let Some(names) = names {
            let mut bags: Vec<_> = names.iter().map(|name| k(name, vec![])).collect();
            bags.push(k("Other", vec![k("513", vec![])]));
            children.push(k("Bags", bags));
        }
        for part in base.rsplit('\\') {
            children = vec![k(part, children)];
        }
        build(k("Lab", children))
    }
    fn lab(id: &str) -> Lab {
        let l = Lab::new(id);
        for (f, b) in [("a", NT), ("b", UC)] {
            fs::write(l.path(f), sample(b, Some(&["8", "513"]), |_| {})).unwrap();
        }
        l
    }
    fn run(l: &Lab, opts: &[&str]) -> Reply<Manifest> {
        let mut args = vec!["sb-slots".into(), "Lab-SB".into(), l.path("a"), l.path("b")];
        args.extend(opts.iter().map(|s| s.to_string()));
        sb::sources(&args)
    }
    fn partial(l: &Lab, bytes: Vec<u8>, state: &str) -> slots::Link {
        fs::write(l.path("a"), bytes).unwrap();
        let r = run(l, &[]);
        assert_eq!(r.code, 6, "{}", sb::text(&r));
        let [a, b] = r.result.unwrap().sources;
        assert_eq!(b.state, "complete");
        let mut t = a.bag_tree.unwrap();
        assert_eq!(t.state, "incomplete");
        assert_eq!(t.nodes[0].order.indices, [0]);
        assert_eq!(
            t.nodes[0].entries[0].values[0]
                .shell_item
                .as_ref()
                .unwrap()
                .name
                .as_deref(),
            Some("Q:\\")
        );
        let link = t.nodes.pop().unwrap().node_slot.unwrap();
        assert_eq!(link.state, state);
        assert!(link.bag_offset.is_none());
        link
    }

    #[test]
    fn local_dword_offsets_and_report() {
        let l = lab("slots");
        let path = l.path("slots.html");
        let r = run(&l, &["--html", &path]);
        assert_eq!(r.code, 0, "{}", sb::text(&r));
        let m = r.result.unwrap();
        assert_eq!(m.schema, "difiro.sb-slots/1");
        assert_eq!(
            r.report_manifest_sha256,
            Some(hash(&serde_json::to_vec(&m).unwrap()))
        );
        for s in m.sources {
            let data = fs::read(s.source).unwrap();
            let t = s.bag_tree.unwrap();
            for (node, num) in t.nodes.into_iter().zip([8u32, 513]) {
                let link = node.node_slot.unwrap();
                assert_eq!(link.state, "matched");
                let v = &link.values[0];
                assert_eq!(v.number, Some(num));
                assert_eq!(v.data_sha256, Some(hash(&num.to_le_bytes())));
                let at = header::BASE + link.bag_offset.unwrap() as usize + 4;
                assert_eq!(mru::word(&data, at + 16), s.locations[1].offset.unwrap());
                let name = num.to_string();
                let p = at + keys::NK_FIXED;
                assert_eq!(&data[p..p + name.len()], name.as_bytes());
            }
        }
        let page = fs::read_to_string(&path).unwrap();
        assert!(page.contains("Bags\\513"));
        let sum = hash(page.as_bytes());
        let check = || run(&l, &["--check", &path, &sum]).code;
        assert_eq!(check(), 0);
        fs::write(&path, page.replace("Bags\\513", "Bags\\514")).unwrap();
        assert_eq!(check(), 4);
        fs::write(&path, page).unwrap();
        partial(&l, sample(NT, Some(&["8", "0513"]), |_| {}), "missing_bag");
        assert_eq!(check(), 4);
    }

    #[test]
    fn no_cross_hive_or_nested_fallback() {
        let l = lab("slots-targets");
        for (names, state) in [
            (None, "missing_bags"),
            (Some(&["8"][..]), "missing_bag"),
            (Some(&["8", "513", "513"][..]), "ambiguous_bag"),
        ] {
            partial(&l, sample(NT, names, |_| {}), state);
        }
        let path = l.path("partial.html");
        let r = run(&l, &["--html", &path]);
        assert_eq!(r.code, 6);
        assert_eq!(
            run(&l, &["--check", &path, &r.report_sha256.unwrap()]).code,
            6
        );
        let old = read("Lab-SB", &l.path("a"), &l.path("b"), Mode::Items);
        assert_eq!(old.state, "complete");
        assert!(!serde_json::to_string(&old).unwrap().contains("node_slot"));
    }

    #[test]
    fn missing_invalid_and_repeated_values_keep_mru() {
        let l = lab("slots-values");
        let make = |values: Vec<_>| {
            sample(NT, Some(&["8", "513"]), |root| {
                root.kids[0].vals.truncate(1);
                root.kids[0].vals.extend(values);
            })
        };
        partial(&l, make(vec![]), "missing_slot");
        for (ty, bytes, why) in [
            (3, vec![1, 2, 0, 0], "wrong_type"),
            (4, vec![1, 2], "wrong_size"),
        ] {
            let link = partial(&l, make(vec![("NodeSlot", ty, bytes)]), "invalid_slot");
            assert_eq!(link.values[0].issue, Some(why));
            assert!(link.values[0].number.is_none());
        }
        let a = ("NodeSlot", 4, vec![1, 2, 0, 0]);
        let b = ("nodeslot", 4, vec![8, 0, 0, 0]);
        assert_eq!(
            partial(&l, make(vec![a, b.clone()]), "ambiguous_slot")
                .values
                .len(),
            2
        );
        partial(&l, make(vec![b]), "shared_slot");
    }

    #[test]
    fn dirty_or_interrupted_enumeration_is_not_absence() {
        let l = lab("slots-unreliable");
        let mut data = fs::read(l.path("a")).unwrap();
        data[4] ^= 1;
        partial(&l, data, "unknown");
        partial(
            &l,
            sample(NT, Some(&["8", "513"]), |r| {
                r.kids[0].vals.push(("mrulistex", 3, vec![255; 4]))
            }),
            "unknown",
        );
    }
}
