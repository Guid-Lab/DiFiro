//! Target path variants of one shortcut and their comparison (LNK-08).
//!
//! A shortcut can name its target several times: the LinkTargetIDList
//! (shell items), LinkInfo (LocalBasePath + CommonPathSuffix, or a share)
//! and the EnvironmentVariableDataBlock. Each readable path becomes a
//! variant with the fields it was built from. Local paths from the IDList
//! and LinkInfo are compared the way Windows compares names (case does not
//! matter); a difference keeps both variants and names the sources, and no
//! variant is chosen as the right one. Network paths and unexpanded
//! environment paths are listed but not compared: they name the target in
//! another way. Variants built with the code page named by the examiner
//! (`--strona-kodowa`) say so, because a wrong page alone makes the paths
//! differ.
use super::extradata::Fields;
use super::header::{Finding, Info};
use super::idlist::{Item, Name, anomaly, entry_name, info};
use serde::Serialize;

#[derive(Serialize, PartialEq, Debug)]
pub struct Variant {
    /// LinkTargetIDList, LinkInfo or EnvironmentVariableDataBlock.
    pub source: &'static str,
    /// "local", "network" or "unexpanded".
    pub kind: &'static str,
    pub path: String,
    /// The fields the path was built from, in order.
    pub origin: String,
    /// Code page named by the examiner, when a part of the path was read
    /// in it; None means only Unicode and ASCII bytes were used.
    pub codepage: Option<u16>,
    /// Whether the variant takes part in the comparison.
    pub compared: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Paths {
    pub variants: Vec<Variant>,
    /// "agree", "case_only", "conflict", "single" or "none".
    pub verdict: &'static str,
    pub findings: Vec<Finding>,
}

/// Text of a name: Unicode or ASCII as read, else the examiner's code page.
fn text(n: &Name, cp: &mut Option<u16>) -> Option<String> {
    if let Some(t) = &n.text {
        return Some(t.clone());
    }
    let t = n.codepage_text.clone()?;
    *cp = n.codepage;
    Some(t)
}

/// The IDList path from the last volume item and the file entries after
/// it, with each element's source. Same rule as `idlist::path`, plus the
/// examiner's code page for ANSI names.
fn idlist_variant(items: &[Item]) -> Option<(String, String, Option<u16>, bool)> {
    let v = items.iter().rposition(|i| i.kind == "volume")?;
    let mut cp = None;
    let mut out = text(items[v].volume_name.as_ref()?, &mut cp)?;
    let mut origin = vec![format!("[{}] volume", items[v].index)];
    let mut short = false;
    for (k, it) in items[v + 1..].iter().enumerate() {
        if it.kind != "file_entry" {
            return None;
        }
        let (name, what) = match entry_name(it) {
            Some(n) => {
                let long = it
                    .extensions
                    .iter()
                    .any(|e| e.long_name.as_ref().and_then(|n| n.text.as_deref()) == Some(n));
                (n.to_string(), if long { "long name" } else { "name" })
            }
            None => (text(it.primary_name.as_ref()?, &mut cp)?, "name"),
        };
        short |= what == "name" && name.contains('~');
        if k > 0 || !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(&name);
        origin.push(format!("[{}] {what}", it.index));
    }
    Some((out, origin.join(", "), cp, short))
}

/// LocalBasePath + CommonPathSuffix with the examiner's code page, when
/// LinkInfo could not build the path from Unicode or ASCII alone.
fn link_info_cp(l: &super::linkinfo::LinkInfo) -> Option<(String, String, Option<u16>)> {
    if !l.flags.contains(&"VolumeIDAndLocalBasePath") {
        return None;
    }
    let mut cp = None;
    let part = |u: &Option<Name>, a: &Option<Name>, nu: &str, na: &str, cp: &mut Option<u16>| {
        if let Some(Name { text: Some(t), .. }) = u {
            return Some((t.clone(), nu.to_string()));
        }
        let mut own = None;
        let t = text(a.as_ref()?, &mut own)?;
        let what = match own {
            Some(c) => {
                *cp = Some(c);
                format!("{na} (code page {c})")
            }
            None => na.to_string(),
        };
        Some((t, what))
    };
    let (b, bo) = part(
        &l.local_base_path_unicode,
        &l.local_base_path,
        "LocalBasePathUnicode",
        "LocalBasePath",
        &mut cp,
    )?;
    let (s, so) = part(
        &l.common_path_suffix_unicode,
        &l.common_path_suffix,
        "CommonPathSuffixUnicode",
        "CommonPathSuffix",
        &mut cp,
    )?;
    Some((format!("{b}{s}"), format!("{bo} + {so}"), cp))
}

/// Windows compares file names without regard to case; trailing
/// separators other than the root's do not change the path.
fn key(p: &str) -> String {
    let t = p.trim_end_matches('\\');
    let t = if t.len() == 2 && t.ends_with(':') {
        p
    } else {
        t
    };
    t.chars().flat_map(char::to_uppercase).collect()
}

fn describe(v: &Variant) -> String {
    let page = v
        .codepage
        .map(|c| format!(", code page {c} chosen by the examiner"))
        .unwrap_or_default();
    format!("{} “{}” ({}{page})", v.source, v.path, v.origin)
}

pub fn build(i: &Info) -> Paths {
    let mut variants = Vec::new();
    let mut findings = Vec::new();
    if let Some(l) = &i.target_id_list
        && let Some((path, origin, codepage, short)) = idlist_variant(&l.items)
    {
        if short {
            findings.push(info(
                "path_short_name",
                "IDList: an item without a long name has a name with “~” (probably 8.3); the difference from LinkInfo may be due to this alone".into(),
            ));
        }
        variants.push(Variant {
            source: "LinkTargetIDList",
            kind: "local",
            path,
            origin,
            codepage,
            compared: true,
        });
    }
    if let Some(l) = &i.link_info {
        let local = match (&l.local_path, &l.local_path_origin) {
            (Some(p), Some(o)) => Some((p.clone(), o.clone(), None)),
            _ => link_info_cp(l),
        };
        if let Some((path, origin, codepage)) = local {
            variants.push(Variant {
                source: "LinkInfo",
                kind: "local",
                path,
                origin,
                codepage,
                compared: true,
            });
        }
        if let (Some(p), Some(o)) = (&l.network_path, &l.network_path_origin) {
            variants.push(Variant {
                source: "LinkInfo",
                kind: "network",
                path: p.clone(),
                origin: o.clone(),
                codepage: None,
                compared: false,
            });
        }
    }
    if let Some(e) = &i.extra_data {
        for b in &e.blocks {
            if let Some(Fields::EnvironmentVariable(t)) = &b.fields {
                let mut cp = None;
                let (path, origin) = match (&t.unicode.text, text(&t.ansi, &mut cp)) {
                    (Some(u), _) if !u.is_empty() => (u.clone(), "TargetUnicode"),
                    (_, Some(a)) if !a.is_empty() => (a, "TargetAnsi"),
                    _ => continue,
                };
                variants.push(Variant {
                    source: "EnvironmentVariableDataBlock",
                    kind: "unexpanded",
                    path,
                    origin: format!("block [{}] {origin}; variables not expanded", b.index),
                    codepage: if origin == "TargetAnsi" { cp } else { None },
                    compared: false,
                });
            }
        }
    }

    let compared: Vec<&Variant> = variants.iter().filter(|v| v.compared).collect();
    let verdict = match compared.as_slice() {
        [] => "none",
        [_] => "single",
        [first, rest @ ..] => {
            if let Some(other) = rest.iter().find(|v| key(&v.path) != key(&first.path)) {
                let page = [first, other].iter().any(|v| v.codepage.is_some());
                findings.push(anomaly(
                    "path_conflict",
                    format!(
                        "target paths differ: {} and {}; both variants kept, neither treated as the correct one{}",
                        describe(first),
                        describe(other),
                        if page {
                            "; a variant read in the code page chosen by the examiner may differ only because of a wrong page"
                        } else {
                            ""
                        }
                    ),
                ));
                "conflict"
            } else if let Some(other) = rest.iter().find(|v| v.path != first.path) {
                findings.push(info(
                    "path_case_differs",
                    format!(
                        "target paths differ only in letter case (Windows does not distinguish it): {} and {}",
                        describe(first),
                        describe(other)
                    ),
                ));
                "case_only"
            } else {
                "agree"
            }
        }
    };
    if verdict == "single" && i.target_id_list.is_some() && i.link_info.is_some() {
        findings.push(info(
            "path_variant_missing",
            "IDList and LinkInfo are in the file, but only one gave a readable local path; not compared"
                .into(),
        ));
    }
    Paths {
        variants,
        verdict,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lnk::header::{LinkFile, parse};
    use crate::lnk::idlist::tests::sample;

    fn run(b: &[u8], cp: Option<u16>) -> Info {
        let mut i = parse(b, "t.lnk".into(), "00".into(), LinkFile::unknown()).unwrap();
        if let Some(c) = cp {
            crate::lnk::codepage::apply(&mut i, c).unwrap();
        }
        i
    }

    fn codes(p: &Paths) -> Vec<&str> {
        p.findings.iter().map(|f| f.code).collect()
    }

    /// Offset of `pat` in `b[from..to]`, absolute.
    fn find(b: &[u8], pat: &[u8], from: usize, to: usize) -> usize {
        from + b[from..to]
            .windows(pat.len())
            .position(|w| w == pat)
            .unwrap()
    }

    #[test]
    fn ms_sample_paths_agree() {
        let i = run(&sample(), None);
        let p = &i.target_paths;
        assert_eq!(p.verdict, "agree", "{:?}", p.findings);
        assert!(p.findings.is_empty());
        let got: Vec<(&str, &str, &str)> = p
            .variants
            .iter()
            .map(|v| (v.source, v.path.as_str(), v.origin.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "LinkTargetIDList",
                    "C:\\test\\a.txt",
                    "[1] volume, [2] long name, [3] long name"
                ),
                (
                    "LinkInfo",
                    "C:\\test\\a.txt",
                    "LocalBasePath + CommonPathSuffix"
                ),
            ]
        );
    }

    #[test]
    fn different_paths_keep_both_variants() {
        let mut b = sample();
        // LocalBasePath "C:\test\a.txt" -> "C:\tesx\a.txt".
        let at = find(&b, b"C:\\test\\a.txt", 0x10b, 0x147);
        b[at + 6] = b'x';
        let p = run(&b, None).target_paths;
        assert_eq!(p.verdict, "conflict");
        assert_eq!(codes(&p), ["path_conflict"]);
        let t = &p.findings[0].text;
        assert!(t.contains("LinkTargetIDList “C:\\test\\a.txt”"), "{t}");
        assert!(
            t.contains("LinkInfo “C:\\tesx\\a.txt” (LocalBasePath"),
            "{t}"
        );
        assert!(!t.contains("strona kodowa"), "{t}");
        assert_eq!(p.variants.len(), 2);
        assert_eq!(p.findings[0].kind, "anomaly");

        // Only the case differs: information, not a conflict.
        let mut b = sample();
        let at = find(&b, b"C:\\test\\a.txt", 0x10b, 0x147);
        b[at + 3..at + 7].copy_from_slice(b"TEST");
        let p = run(&b, None).target_paths;
        assert_eq!(p.verdict, "case_only");
        assert_eq!(codes(&p), ["path_case_differs"]);
    }

    /// "ż" in the file name: UTF-16 in the IDList long name, Windows-1250
    /// byte 0xBF in the ANSI names.
    fn polish() -> Vec<u8> {
        let mut b = sample();
        let at = find(&b, b"a.txt\0", 0x4c, 0x109);
        b[at] = 0xbf;
        let at = find(&b, &[0x61, 0, 0x2e, 0], 0x4c, 0x109);
        b[at..at + 2].copy_from_slice(&[0x7c, 0x01]);
        let at = find(&b, b"C:\\test\\a.txt", 0x10b, 0x147);
        b[at + 8] = 0xbf;
        b
    }

    #[test]
    fn code_page_variant_of_a_polish_path() {
        // Without a page LinkInfo has no readable path: one variant.
        let p = run(&polish(), None).target_paths;
        assert_eq!(p.verdict, "single");
        assert_eq!(codes(&p), ["path_variant_missing"]);
        assert_eq!(p.variants[0].path, "C:\\test\\ż.txt");

        // The examiner's 1250 gives the same path, marked with the page.
        let p = run(&polish(), Some(1250)).target_paths;
        assert_eq!(p.verdict, "agree", "{:?}", p.findings);
        let l = &p.variants[1];
        assert_eq!(l.path, "C:\\test\\ż.txt");
        assert_eq!(
            l.origin,
            "LocalBasePath (code page 1250) + CommonPathSuffix"
        );
        assert_eq!(l.codepage, Some(1250));
        assert_eq!(p.variants[0].codepage, None);

        // A wrong page makes them differ; the finding says the page may be
        // the reason.
        let p = run(&polish(), Some(1252)).target_paths;
        assert_eq!(p.verdict, "conflict");
        assert_eq!(p.variants[1].path, "C:\\test\\¿.txt");
        let t = &p.findings[0].text;
        assert!(t.contains("code page 1252 chosen by the examiner"), "{t}");
        assert!(t.contains("wrong page"), "{t}");
    }

    #[test]
    fn network_and_environment_paths_are_not_compared() {
        use crate::lnk::{extradata::tests::block, header::tests::header, netlink};
        let li = netlink::tests::link_info(
            &netlink::tests::net("\\\\srv\\dane", Some("Z:"), false, None),
            "raport.txt",
        );
        let mut env = vec![0u8; 0x30c];
        env[..14].copy_from_slice(b"%HOME%\\a.txt\0\0");
        let mut tail = li;
        tail.extend(block(0xA000_0001, &env));
        tail.extend([0; 4]);
        let i = run(&header(0x2 | 0x200, &tail), None);
        let p = &i.target_paths;
        assert_eq!(p.verdict, "none", "{:?}", p.findings);
        let got: Vec<(&str, &str, bool)> = p
            .variants
            .iter()
            .map(|v| (v.kind, v.path.as_str(), v.compared))
            .collect();
        assert_eq!(
            got,
            [
                ("network", "\\\\srv\\dane\\raport.txt", false),
                ("unexpanded", "%HOME%\\a.txt", false),
            ]
        );
        assert!(p.variants[1].origin.contains("not expanded"));
    }

    #[test]
    fn keys_ignore_case_and_trailing_separator() {
        assert_eq!(key("C:\\Dane\\"), key("c:\\dane"));
        assert_eq!(key("C:\\"), "C:\\");
        assert_eq!(key("ż"), key("Ż"));
        assert_ne!(key("C:\\a"), key("C:\\b"));
    }
}
