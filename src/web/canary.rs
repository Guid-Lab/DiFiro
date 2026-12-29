//! WEB-08. Canary scan: known synthetic secret values ("canaries") planted
//! in test cookie and login stores must not reach any session, report,
//! log or temporary file. The scan looks for every canary in the files of
//! the given targets in the forms an output could carry it: UTF-8,
//! UTF-16 LE and BE, hexadecimal (lower and upper case), Base64 and
//! Base64url at the three byte alignments, percent-encoding and JSON
//! escapes. File names are checked too.
//!
//! The result never holds a canary: hits name the canary by its number and
//! a SHA-256 prefix, and a file name that contains one is given with the
//! canary masked.
use super::MASK;
use crate::evtx::Finding;
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-canary/1";
pub const CANARY_MIN: usize = 8;
pub const CANARY_MAX: usize = 256;
pub const CANARIES_MAX: usize = 64;
const FILE_BYTES_MAX: u64 = 64 * 1024;
/// Hits listed; further hits are only counted.
pub const HITS_MAX: usize = 1000;
/// Files scanned before the scan stops as incomplete.
pub const FILES_MAX: u64 = 200_000;
const CHUNK: usize = 1 << 20;

/// One search form of one canary.
struct Pattern {
    canary: usize,
    form: &'static str,
    bytes: Vec<u8>,
}

#[derive(Serialize, Debug, Clone)]
pub struct CanaryInfo {
    /// K1, K2, … in file order.
    pub id: String,
    /// First 12 hex digits of the canary's SHA-256.
    pub sha256_prefix: String,
    pub bytes: usize,
    pub forms: Vec<&'static str>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Hit {
    pub canary: String,
    pub form: &'static str,
    /// Path with any canary in it masked.
    pub path: String,
    /// "content" or "name".
    pub place: &'static str,
    /// Offset of the first occurrence in the file (content hits).
    pub offset: Option<u64>,
    pub count: u64,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok" (no canary found, everything read), "leak" or "incomplete".
    pub state: &'static str,
    pub canary_file_sha256: String,
    pub canaries: Vec<CanaryInfo>,
    pub targets: Vec<String>,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub hits: Vec<Hit>,
    pub hits_total: u64,
    pub findings: Vec<Finding>,
}

fn invalid(text: String) -> Error {
    Error::Invalid(format!("WEB [canary_invalid]: {text}"))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 without padding.
fn base64(b: &[u8], alpha: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        let chars = c.len() + 1;
        for i in 0..chars {
            out.push(alpha[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// Base64 characters fully determined by `b` when it starts `shift` bytes
/// into a longer encoded stream.
fn base64_inner(b: &[u8], shift: usize, alpha: &[u8; 64]) -> Vec<u8> {
    let mut v = vec![0u8; shift];
    v.extend_from_slice(b);
    let enc = base64(&v, alpha);
    let skip = (shift * 8).div_ceil(6);
    let full = (v.len() * 8) / 6;
    enc[skip..full.min(enc.len())].to_vec()
}

fn hex(b: &[u8], upper: bool) -> Vec<u8> {
    let d: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    b.iter()
        .flat_map(|x| [d[usize::from(x >> 4)], d[usize::from(x & 15)]])
        .collect()
}

fn percent(b: &[u8]) -> Vec<u8> {
    let d = b"0123456789ABCDEF";
    let mut out = Vec::new();
    for &x in b {
        if x.is_ascii_alphanumeric() || b"-._~".contains(&x) {
            out.push(x);
        } else {
            out.extend_from_slice(&[b'%', d[usize::from(x >> 4)], d[usize::from(x & 15)]]);
        }
    }
    out
}

/// JSON text of the canary as `pipe_json` writes it: non-ASCII UTF-16
/// units as `\uXXXX`.
fn json_ascii(s: &str) -> Vec<u8> {
    let quoted = serde_json::to_string(s).unwrap_or_default();
    let inner = &quoted[1..quoted.len().saturating_sub(1).max(1)];
    let mut out = String::new();
    for u in inner.encode_utf16() {
        if u < 128 {
            out.push(char::from(u as u8));
        } else {
            out.push_str(&format!("\\u{u:04x}"));
        }
    }
    out.into_bytes()
}

fn patterns(i: usize, s: &str) -> Vec<Pattern> {
    let b = s.as_bytes();
    let mut v: Vec<(&'static str, Vec<u8>)> = vec![
        ("utf8", b.to_vec()),
        (
            "utf16le",
            s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ),
        (
            "utf16be",
            s.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        ),
        ("hex", hex(b, false)),
        ("hex_upper", hex(b, true)),
        ("percent", percent(b)),
        ("json", json_ascii(s)),
    ];
    for shift in 0..3 {
        v.push(("base64", base64_inner(b, shift, B64)));
        v.push(("base64url", base64_inner(b, shift, B64URL)));
    }
    let mut out: Vec<Pattern> = Vec::new();
    for (form, bytes) in v {
        if bytes.len() >= CANARY_MIN && !out.iter().any(|p| p.bytes == bytes) {
            out.push(Pattern {
                canary: i,
                form,
                bytes,
            });
        }
    }
    out
}

/// Canaries of a file: one per line, `#` starts a comment line, blank
/// lines skipped, surrounding white space trimmed.
pub fn read_canaries(path: &Path) -> Result<(Vec<String>, String)> {
    let m = std::fs::metadata(path)?;
    if !m.is_file() || m.len() > FILE_BYTES_MAX {
        return Err(invalid(format!(
            "the canary file must be a regular file of up to {FILE_BYTES_MAX} B"
        )));
    }
    let bytes = crate::steady::read(path, FILE_BYTES_MAX, "WEB")?;
    let sha = format!("{:x}", Sha256::digest(&bytes));
    let text =
        String::from_utf8(bytes).map_err(|_| invalid("the canary file is not UTF-8".into()))?;
    let mut out: Vec<String> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let l = line.trim().trim_start_matches('\u{feff}');
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.len() < CANARY_MIN || l.len() > CANARY_MAX {
            return Err(invalid(format!(
                "line {}: a canary must be {CANARY_MIN}..{CANARY_MAX} bytes",
                n + 1
            )));
        }
        if out.iter().any(|x| x == l) {
            return Err(invalid(format!("line {}: repeated canary", n + 1)));
        }
        out.push(l.to_owned());
    }
    if out.is_empty() || out.len() > CANARIES_MAX {
        return Err(invalid(format!(
            "the file has {} canaries, 1..{CANARIES_MAX} allowed",
            out.len()
        )));
    }
    Ok((out, sha))
}

/// Counts matches of every pattern starting below `limit`.
fn search(buf: &[u8], limit: usize, base: u64, pats: &[Pattern], found: &mut [(u64, u64)]) {
    for (k, pat) in pats.iter().enumerate() {
        let m = pat.bytes.len();
        for at in 0..limit {
            if at + m > buf.len() {
                break;
            }
            if buf[at] == pat.bytes[0] && buf[at..at + m] == pat.bytes[..] {
                if found[k].1 == 0 {
                    found[k].0 = base + at as u64;
                }
                found[k].1 += 1;
            }
        }
    }
}

struct Scan<'a> {
    canaries: &'a [String],
    pats: Vec<Pattern>,
    longest: usize,
    skip: Option<PathBuf>,
    r: Report,
}

impl Scan<'_> {
    fn mask(&self, p: &Path) -> String {
        let mut s = p.display().to_string();
        for c in self.canaries {
            s = s.replace(c.as_str(), MASK);
        }
        s
    }

    fn hit(&mut self, h: Hit) {
        self.r.hits_total += h.count;
        if self.r.hits.len() < HITS_MAX {
            self.r.hits.push(h);
        }
    }

    fn name_check(&mut self, p: &Path) {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for (i, c) in self.canaries.iter().enumerate() {
            if name.contains(c.as_str()) {
                let path = self.mask(p);
                self.hit(Hit {
                    canary: format!("K{}", i + 1),
                    form: "utf8",
                    path,
                    place: "name",
                    offset: None,
                    count: 1,
                });
            }
        }
    }

    fn file(&mut self, p: &Path) {
        if self.r.files_scanned >= FILES_MAX {
            if !self.r.findings.iter().any(|f| f.code == "files_limit") {
                self.r.findings.push(Finding::anomaly(
                    "files_limit",
                    format!("stopped after {FILES_MAX} files"),
                ));
            }
            return;
        }
        let f = std::fs::File::open(p);
        let Ok(mut f) = f else {
            let path = self.mask(p);
            self.r.findings.push(Finding::anomaly(
                "unreadable",
                format!("{path}: cannot be opened"),
            ));
            return;
        };
        self.r.files_scanned += 1;
        let mut found: Vec<(u64, u64)> = vec![(0, 0); self.pats.len()];
        let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + self.longest);
        let mut base = 0u64;
        let mut chunk = vec![0u8; CHUNK];
        loop {
            let n = match f.read(&mut chunk) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let path = self.mask(p);
                    self.r.findings.push(Finding::anomaly(
                        "unreadable",
                        format!("{path}: read failed after {} B", base + buf.len() as u64),
                    ));
                    break;
                }
            };
            let eof = n == 0;
            self.r.bytes_scanned += n as u64;
            buf.extend_from_slice(&chunk[..n]);
            // Starts below `limit` fit every pattern, so each start is
            // checked once; the tail waits for the next chunk.
            let limit = if eof {
                buf.len()
            } else {
                buf.len().saturating_sub(self.longest - 1)
            };
            search(&buf, limit, base, &self.pats, &mut found);
            if eof {
                break;
            }
            buf.drain(..limit);
            base += limit as u64;
        }
        let path = self.mask(p);
        for (k, (off, count)) in found.into_iter().enumerate() {
            if count > 0 {
                let pat = &self.pats[k];
                let h = Hit {
                    canary: format!("K{}", pat.canary + 1),
                    form: pat.form,
                    path: path.clone(),
                    place: "content",
                    offset: Some(off),
                    count,
                };
                self.hit(h);
            }
        }
    }

    fn walk(&mut self, p: &Path) {
        let Ok(m) = std::fs::symlink_metadata(p) else {
            let path = self.mask(p);
            self.r.findings.push(Finding::anomaly(
                "unreadable",
                format!("{path}: access denied"),
            ));
            return;
        };
        self.name_check(p);
        if m.file_type().is_symlink() {
            let path = self.mask(p);
            self.r.findings.push(Finding::info(
                "link_skipped",
                format!("{path}: link skipped"),
            ));
            return;
        }
        if m.is_dir() {
            let Ok(rd) = std::fs::read_dir(p) else {
                let path = self.mask(p);
                self.r.findings.push(Finding::anomaly(
                    "unreadable",
                    format!("{path}: the folder cannot be listed"),
                ));
                return;
            };
            let mut items: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            items.sort();
            for i in items {
                self.walk(&i);
            }
        } else if m.is_file() {
            if let Some(s) = &self.skip
                && p.canonicalize().is_ok_and(|c| &c == s)
            {
                self.r.findings.push(Finding::info(
                    "canary_file_skipped",
                    "the canary file is inside the target and was skipped".into(),
                ));
                return;
            }
            self.file(p);
        }
    }
}

/// Scans the targets (files or folders) for the canaries of `canary_file`.
pub fn scan(canary_file: &Path, targets: &[PathBuf]) -> Result<Report> {
    let (canaries, sha) = read_canaries(canary_file)?;
    let mut pats = Vec::new();
    let mut infos = Vec::new();
    for (i, c) in canaries.iter().enumerate() {
        let p = patterns(i, c);
        let digest = format!("{:x}", Sha256::digest(c.as_bytes()));
        infos.push(CanaryInfo {
            id: format!("K{}", i + 1),
            sha256_prefix: digest[..12].to_owned(),
            bytes: c.len(),
            forms: p.iter().map(|x| x.form).collect(),
        });
        pats.extend(p);
    }
    let longest = pats.iter().map(|p| p.bytes.len()).max().unwrap_or(1);
    let mut s = Scan {
        canaries: &canaries,
        pats,
        longest,
        skip: canary_file.canonicalize().ok(),
        r: Report {
            schema: SCHEMA,
            state: "ok",
            canary_file_sha256: sha,
            canaries: infos,
            targets: Vec::new(),
            files_scanned: 0,
            bytes_scanned: 0,
            hits: Vec::new(),
            hits_total: 0,
            findings: Vec::new(),
        },
    };
    for t in targets {
        let m = s.mask(t);
        s.r.targets.push(m);
        s.walk(t);
    }
    let incomplete = s.r.findings.iter().any(|f| f.kind == "anomaly");
    s.r.state = if s.r.hits_total > 0 {
        "leak"
    } else if incomplete {
        "incomplete"
    } else {
        "ok"
    };
    Ok(s.r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::web::columns::tests::{CANARIES, canary_profiles};

    pub(crate) fn canary_file(d: &Path) -> PathBuf {
        let p = d.join("kanarki.txt");
        let mut s = String::from("# kanarki syntetyczne WEB-08\n\n");
        for c in CANARIES {
            s.push_str(c);
            s.push_str("\r\n");
        }
        std::fs::write(&p, s).unwrap();
        p
    }

    #[test]
    fn base64_inner_parts_match_every_alignment() {
        let c = CANARIES[0].as_bytes();
        for shift in 0..3 {
            let inner = base64_inner(c, shift, B64);
            for pre in 0..3 {
                let mut v = b"xyz"[..pre].to_vec();
                v.extend_from_slice(c);
                v.extend_from_slice(b"!!");
                let enc = base64(&v, B64);
                let found = enc.windows(inner.len()).any(|w| w == inner.as_slice());
                assert_eq!(found, pre == shift, "shift {shift} pre {pre}");
            }
        }
        assert_eq!(base64(b"Man", B64), b"TWFu");
        assert_eq!(base64(b"Ma", B64), b"TWE");
    }

    #[test]
    fn every_form_is_found_and_reports_hold_no_canary() {
        let d = dir("web-canary-forms");
        let kf = canary_file(&d.0);
        let c = CANARIES[3];
        let enc_std = base64(format!("ab{c}cd").as_bytes(), B64);
        let enc_url = base64(format!("a{c}").as_bytes(), B64URL);
        let forms: Vec<(&str, Vec<u8>)> = vec![
            ("utf8", format!("x{c}y").into_bytes()),
            (
                "utf16le",
                c.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            ),
            (
                "utf16be",
                c.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            ),
            ("hex", hex(c.as_bytes(), false)),
            ("hex_upper", hex(c.as_bytes(), true)),
            ("base64", enc_std),
            ("base64url", enc_url),
        ];
        for (form, bytes) in forms {
            let t = d.0.join(format!("t-{form}"));
            std::fs::create_dir_all(&t).unwrap();
            std::fs::write(t.join("plik.bin"), &bytes).unwrap();
            let r = scan(&kf, &[t]).unwrap();
            assert_eq!(r.state, "leak", "{form}");
            assert!(
                // Identical Base64 and Base64url patterns are kept once,
                // under the first form.
                r.hits.iter().any(|h| h.canary == "K4"
                    && (h.form == form || form == "base64url" && h.form == "base64")),
                "{form}: {:?}",
                r.hits
            );
            let json = serde_json::to_string(&r).unwrap();
            for k in CANARIES {
                assert!(!json.contains(k));
            }
        }
        let t = d.0.join("t-percent");
        std::fs::create_dir_all(&t).unwrap();
        let k = "KANAREK z/odstepem+&";
        std::fs::write(d.0.join("k2.txt"), k).unwrap();
        std::fs::write(t.join("a"), b"q=KANAREK%20z%2Fodstepem%2B%26").unwrap();
        let r = scan(&d.0.join("k2.txt"), &[t]).unwrap();
        assert!(r.hits.iter().any(|h| h.form == "percent"), "{:?}", r.hits);
        let t = d.0.join("t-json");
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(d.0.join("k3.txt"), "KANAREK-źdźbło-1234").unwrap();
        std::fs::write(
            t.join("a.json"),
            br#"{"v":"KANAREK-\u017ad\u017ab\u0142o-1234"}"#,
        )
        .unwrap();
        let r = scan(&d.0.join("k3.txt"), &[t]).unwrap();
        assert!(r.hits.iter().any(|h| h.form == "json"), "{:?}", r.hits);
    }

    #[test]
    fn chunk_borders_names_and_skips() {
        let d = dir("web-canary-chunks");
        let kf = canary_file(&d.0);
        let t = d.0.join("cel");
        std::fs::create_dir_all(&t).unwrap();
        let c = CANARIES[1].as_bytes();
        let mut big = vec![b'.'; CHUNK - 5];
        big.extend_from_slice(c);
        big.extend(vec![b'.'; CHUNK]);
        big.extend_from_slice(c);
        std::fs::write(t.join("duzy.bin"), &big).unwrap();
        std::fs::write(t.join("czysty.txt"), b"nic tu nie ma").unwrap();
        std::fs::write(t.join(format!("raport-{}.txt", CANARIES[2])), b"").unwrap();
        std::fs::copy(&kf, t.join("kopia.txt")).unwrap();
        let r = scan(&kf, &[t.clone(), kf.clone()]).unwrap();
        let big_hit = r
            .hits
            .iter()
            .find(|h| h.path.ends_with("duzy.bin") && h.form == "utf8")
            .unwrap();
        assert_eq!(
            (big_hit.offset, big_hit.count),
            (Some((CHUNK - 5) as u64), 2)
        );
        let name = r.hits.iter().find(|h| h.place == "name").unwrap();
        assert!(name.path.contains(MASK) && name.canary == "K3");
        assert!(r.hits.iter().any(|h| h.path.ends_with("kopia.txt")));
        assert!(r.findings.iter().any(|f| f.code == "canary_file_skipped"));
        let json = serde_json::to_string(&r).unwrap();
        for k in CANARIES {
            assert!(!json.contains(k));
        }
        let clean = d.0.join("czysty");
        std::fs::create_dir_all(&clean).unwrap();
        std::fs::write(clean.join("a.txt"), b"KANAREK- bez reszty").unwrap();
        let r = scan(&kf, &[clean]).unwrap();
        assert_eq!((r.state, r.hits_total, r.files_scanned), ("ok", 0, 1));
        let r = scan(&kf, &[d.0.join("none")]).unwrap();
        assert_eq!(r.state, "incomplete");
    }

    #[test]
    fn bad_canary_files_are_rejected() {
        let d = dir("web-canary-bad");
        for (name, body) in [
            ("krotki", "krotki\n".to_string()),
            ("pusty", "# tylko komentarz\n".to_string()),
            ("powt", "KANAREK-1234\nKANAREK-1234\n".to_string()),
            ("dlugi", "K".repeat(CANARY_MAX + 1)),
            (
                "duzo",
                (0..=CANARIES_MAX)
                    .map(|i| format!("KANAREK-{i:04}\n"))
                    .collect(),
            ),
        ] {
            let p = d.0.join(name);
            std::fs::write(&p, body).unwrap();
            let e = scan(&p, std::slice::from_ref(&d.0)).unwrap_err();
            assert!(e.to_string().contains("canary_invalid"), "{name}: {e}");
        }
        assert!(scan(&d.0, std::slice::from_ref(&d.0)).is_err());
    }

    #[test]
    fn raw_stores_hold_the_canaries() {
        // Control: the planted stores do hold every canary, so a clean scan
        // of the outputs means the outputs dropped them.
        let (d, c, fx) = canary_profiles("web-canary-raw");
        let kf = canary_file(&d.0);
        let r = scan(&kf, &[c, fx]).unwrap();
        assert_eq!(r.state, "leak");
        for i in 1..=CANARIES.len() {
            assert!(
                r.hits.iter().any(|h| h.canary == format!("K{i}")),
                "K{i}: {:?}",
                r.hits
            );
        }
    }
}
