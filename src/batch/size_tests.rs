// RC-12: empty files, block boundaries and the size limits of bytes-only
// copies. Synthetic files only. Files over 4 GiB are tried in Windows 11 by
// the batch trial, not here.
use super::*;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

struct Lab(PathBuf);
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn lab(tag: &str) -> Lab {
    let tmp = std::env::temp_dir().join(format!(
        "difiro-size-{tag}-{}-{}",
        std::process::id(),
        now().unwrap()
    ));
    storage::new_dir(&tmp).unwrap();
    Lab(tmp)
}

fn plan(name: &str, size: u64) -> serde_json::Value {
    json!({"case_id":"lab","session":"s","operator":"test","host":"lab",
        "authority":"lab","source_id":name,"source_name":name,"size":size,
        "profile":modules::RAW})
}

fn request(plans: Vec<serde_json::Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"schema":SCHEMA,"plans":plans})).unwrap()
}

// Bytes differ per position and per file, so a shifted block is visible.
fn content(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 12) as u8)
        .collect()
}

const SIZES: [usize; 10] = [0, 1, 4095, 4096, 4097, 65535, 65536, 65537, 131072, 131073];

#[test]
fn empty_file_and_block_boundaries_are_copied_and_reviewed() {
    let lab = lab("edges");
    let (base, out, file) = (lab.0.join("in"), lab.0.join("out"), lab.0.join("r.json"));
    storage::new_dir(&base).unwrap();
    let mut plans = Vec::new();
    for (k, size) in SIZES.into_iter().enumerate() {
        let name = format!("f{k:02}");
        fs::write(base.join(&name), content(size, k as u8)).unwrap();
        plans.push(plan(&name, size as u64));
    }
    fs::write(&file, request(plans)).unwrap();
    let r = collect(&base, &file, &out).unwrap();
    assert_eq!((r.bytes_only, r.failed), (SIZES.len(), 0));
    let checked = review(&out, &r.manifest_sha256).unwrap();
    assert_eq!(checked.failed, 0);
    for (k, size) in SIZES.into_iter().enumerate() {
        let item = out.join(format!("item-{:04}", k + 1));
        let copy = fs::read(item.join("source.bin")).unwrap();
        assert_eq!(copy, content(size, k as u8), "pozycja {k}");
    }
    // The empty copy has the SHA-256 of zero bytes.
    assert_eq!(
        crate::hash(&[]),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn empty_source_that_grows_is_rejected() {
    let lab = lab("grow");
    let (base, out, file) = (lab.0.join("in"), lab.0.join("out"), lab.0.join("r.json"));
    storage::new_dir(&base).unwrap();
    fs::write(base.join("e"), b"x").unwrap();
    fs::write(&file, request(vec![plan("e", 0)])).unwrap();
    let r = collect(&base, &file, &out).unwrap();
    assert_eq!((r.bytes_only, r.failed), (0, 1));
}

#[test]
fn limits_of_one_file_and_of_the_session() {
    let max = modules::RAW_MAX as u64;
    let four = (4u64 << 30) + 1;
    // A 32-bit program takes files below 4 GiB, so two of them fit a session.
    let wide = usize::BITS == 64;
    for (plans, ok) in [
        (vec![plan("a", 0)], true),
        (vec![plan("a", four)], wide),
        (vec![plan("a", max)], true),
        (vec![plan("a", max + 1)], false),
        (vec![plan("a", max), plan("b", 0)], true),
        (vec![plan("a", max), plan("b", 1)], !wide),
        (vec![plan("a", max / 2), plan("b", max / 2)], true),
        (vec![plan("a", max / 2 + 1), plan("b", max / 2)], !wide),
    ] {
        let raw = request(plans.clone());
        assert_eq!(Request::parse(&raw).is_ok(), ok, "{plans:?}");
    }
    // Sizes far above the limit stop at parsing, without overflow.
    let raw = request(vec![plan("a", u64::MAX)]);
    assert!(Request::parse(&raw).is_err());
}

#[test]
fn new_sizes_need_revision_105() {
    for (size, old) in [
        (0, false),
        (1, true),
        (16 * 1024 * 1024, true),
        (16 * 1024 * 1024 + 1, false),
        (modules::RAW_MAX, false),
    ] {
        let p: Plan = serde_json::from_value(plan("a", size as u64)).unwrap();
        assert_eq!(p.supports_version("0.1.0-lab.104"), old, "{size}");
        assert!(p.supports_version("0.1.0-lab.105"), "{size}");
    }
}
