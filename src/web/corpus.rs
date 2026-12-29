//! Synthetic corpus for the Windows trial of the WEB batch (test only).
//!
//! `write_trial_corpus` writes every sample the trial scripts compare
//! against an independent Windows reader (`winsqlite3.dll`, PowerShell) to
//! the new folder named by `DIFIRO_WEB_PROBA`:
//!
//! - `wal/`: SQLite base copies with WAL, journal and damage cases (WEB-02);
//! - `p/Users/lab/AppData/…`: Chrome profiles `Default` (visits, cookies,
//!   logins, WEB-12 sources) and `Profile 1` (downloads) sharing one
//!   `Local State`, an Edge profile (same visit ID, other key) and a Firefox
//!   profile (visits, downloads, cookies, logins, extensions, sessions);
//! - `bledy/`: a newer schema, missing tables and a folder without browser
//!   files (WEB-01);
//! - `link/`: files to collect in Windows under `C:\DiFiroWebLab\in` and a
//!   Chrome `History` that names them by hash, path, size and name (WEB-07);
//! - `kanarki.txt`: the canary list (WEB-08).
//!
//! Every secret column and file holds a canary; no real data.
use super::canary::tests::canary_file;
use super::columns::tests::{CANARIES, cookies_db, logins_db, logins_json, moz_db};
use super::downloads::tests::profile as downloads_profile;
use super::firefox_dl::tests::fx_downloads;
use super::link::tests::chromium;
use super::profile::tests::{META, VISITS, folder, history, meta};
use super::sources::tests::{chrome_profile, fox_profile};
use super::visits::tests::{profile_a, profile_b};
use crate::evtx::sample::Dir;
use crate::sqlite::set::tests::{
    case_broken, case_overflow, case_rollback, case_stale, case_visits,
};
use crate::sqlite::synth::Db;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Files collected in Windows from `C:\DiFiroWebLab\in` and the way the
/// `History` records each of them: (file, content, recorded path, hash
/// recorded, size recorded).
pub(crate) const LINK_ROOT: &str = r"C:\DiFiroWebLab";

fn put(p: &Path, b: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, b).unwrap();
}

fn link(at: &Path) {
    let files: [(&str, &[u8]); 6] = [
        ("pobrany.exe", b"MZ pobrany program WEB-07"),
        ("przeniesiony.bin", b"przeniesiony plik WEB-07"),
        ("zgodny.txt", b"zgodny rozmiar WEB-07"),
        ("raport.pdf", b"%PDF raport WEB-07"),
        ("podmieniony.zip", b"PK podmieniona tresc WEB-07"),
        ("bezrozmiaru.dat", b"bez rozmiaru WEB-07"),
    ];
    for (n, b) in files {
        put(&at.join("in").join(n), b);
    }
    let sha = |b: &[u8]| Sha256::digest(b).to_vec();
    let len = |i: usize| files[i].1.len() as i64;
    let r = LINK_ROOT;
    let rows = [
        (format!(r"\\?\{r}\in\pobrany.exe"), sha(files[0].1), len(0)),
        (
            format!(r"{r}\pobrane\przeniesiony.bin"),
            sha(files[1].1),
            len(1),
        ),
        (r"c:\difiroweblab\in\zgodny.txt".to_string(), vec![], len(2)),
        (format!(r"{r}\inny\raport.pdf"), vec![], len(3)),
        (format!(r"{r}\in\podmieniony.zip"), vec![0xee; 32], len(4)),
        (format!(r"{r}\in\bezrozmiaru.dat"), vec![], -1),
    ];
    let rows: Vec<_> = rows
        .iter()
        .map(|(p, h, s)| (p.as_str(), h.clone(), *s))
        .collect();
    put(
        &at.join("Users/jan/AppData/Local/Google/Chrome/User Data/Default/History"),
        &chromium(&rows).bytes(),
    );
}

pub(crate) fn write(at: &Path) {
    let w = at.join("wal");
    for (name, file, (db, wal)) in [
        ("visits", "History", case_visits()),
        ("overflow", "History", case_overflow()),
        ("broken", "places.sqlite", case_broken()),
        ("rollback", "Login Data", case_rollback()),
    ] {
        put(&w.join(name).join(file), &db);
        put(&w.join(name).join(format!("{file}-wal")), &wal);
    }
    let (db, wal, j) = case_stale();
    put(&w.join("stale/Cookies"), &db);
    put(&w.join("stale/Cookies-wal"), &wal);
    put(&w.join("stale/Cookies-journal"), &j);
    put(&w.join("junk/junk"), &[7u8; 4096]);

    // Profiles: Chrome Default with sources (WEB-12) from the shared
    // fixture, then visits, cookies and logins added next to them.
    let p = Dir(at.join("p"));
    let def = chrome_profile(&p);
    let fx = fox_profile(&p);
    std::mem::forget(p);
    let ud = def.parent().unwrap().to_path_buf();
    put(
        &ud.join("Local State"),
        format!("{{\"os_crypt\":{{\"encrypted_key\":\"{}\"}}}}", CANARIES[0]).as_bytes(),
    );
    put(&def.join("History"), &profile_a().bytes());
    put(&def.join("Network/Cookies"), &cookies_db().bytes());
    put(&def.join("Login Data"), &logins_db().bytes());
    put(&def.join("Login Data-journal"), b"");
    let p1 = ud.join("Profile 1");
    let mut h = downloads_profile();
    h.table("visits", VISITS, vec![]);
    put(&p1.join("History"), &h.bytes());
    put(&p1.join("Preferences"), b"{}");
    let edge = at.join("p/Users/lab/AppData/Local/Microsoft/Edge/User Data/Default");
    put(&edge.join("History"), &profile_b().bytes());
    put(&fx.join("places.sqlite"), &fx_downloads().bytes());
    put(&fx.join("cookies.sqlite"), &moz_db().bytes());
    put(&fx.join("logins.json"), logins_json().as_bytes());
    put(&fx.join("key4.db"), CANARIES[3].as_bytes());

    // WEB-01 states.
    let b = Dir(at.join("bledy"));
    put(
        &folder(&b, "nowszy").join("History"),
        &history(99, vec![]).bytes(),
    );
    let mut only_meta = Db::new(4096);
    only_meta.table("meta", META, meta(70));
    put(&folder(&b, "bez-tabel").join("History"), &only_meta.bytes());
    put(
        &folder(&b, "pusty").join("notatka.txt"),
        b"nie przegladarka",
    );
    std::mem::forget(b);

    link(&at.join("link"));
    canary_file(at);
}

#[test]
#[ignore = "only for preparing the trial media"]
fn write_trial_corpus() {
    let at = std::path::PathBuf::from(std::env::var("DIFIRO_WEB_PROBA").unwrap());
    assert!(!at.exists(), "the corpus folder must be new");
    std::fs::create_dir_all(&at).unwrap();
    write(&at);
}
