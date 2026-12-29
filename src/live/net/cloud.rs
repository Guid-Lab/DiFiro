//! UI-27. Folders that a cloud program keeps in step and what of their files is
//! on this computer. Only lists of folders are read, so nothing is downloaded.
use super::{REMOTE, exists, homes, profiles, remote, unread};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::folders::personal;
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading, io, time, windows};
use crate::live::win::{Key, Root, number, text};
use crate::tree_plan::{self, Raw};
use crate::web;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CLOUD: &[Tab] = &[
    tab(Spec {
        id: "cloud",
        title: "Cloud files",
        rows: "/tables/files",
        key: &["/file"],
        fields: &[
            spec::text("File", 392, "/file"),
            spec::text("Availability", 150, "/availability"),
            spec::size("Size", 110, "/size"),
            spec::size("Local Size", 110, "/local").or(Missing::NotChecked),
            spec::size("Missing Bytes", 118, "/missing").or(Missing::NotChecked),
            spec::text("Recall", 120, "/recall").or(Missing::None),
            spec::text("Attributes", 100, "/attributes").hidden(),
            spec::text("Tag", 100, "/tag").hidden().or(Missing::None),
            spec::text("Pinned", 130, "/pinned")
                .hidden()
                .or(Missing::None),
            spec::utc("Modified", "/modified").hidden(),
            spec::hash("Metadata SHA-256", "/metadata_sha256"),
            spec::text("Client", 140, "/client").hidden(),
            spec::text("Account", 110, "/user").hidden(),
        ],
        sort: Some("Availability"),
    }),
    tab(Spec {
        id: "cloud-folders",
        title: "Cloud folders",
        rows: "/tables/folders",
        key: &["/key"],
        fields: &[
            spec::text("Client", 150, "/client"),
            spec::text("Account", 110, "/user"),
            spec::text("Cloud Account", 210, "/cloud").or(Missing::None),
            spec::text("Folder", 380, "/folder").or(Missing::NotCollected),
            spec::text("State", 200, "/state"),
            spec::number("Files", 80, "/files").or(Missing::NotChecked),
            spec::number("Cloud Only", 90, "/cloud_only").or(Missing::NotChecked),
            spec::list("Found In", 260, "/found"),
            spec::utc("First Sign-in", "/first")
                .hidden()
                .or(Missing::None),
        ],
        sort: Some("Client"),
    }),
];

const NOTE: &str = "Only the lists of the folders are read. No file is opened, so no cloud \
    program is asked to download it. Local Size is the space on the disk and never more than Size.";
const CLIENTS: &str = "Folders are found through the sync folders registered in Windows, the \
    settings of OneDrive in the registry of signed-in accounts, info.json of Dropbox and the \
    folder of Google Drive. The virtual drive of Google Drive is named and not listed. A program \
    that registers no folder in Windows is not found.";
const MANAGER: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
const COMPRESSED: u32 = 0x800;
const SPARSE: u32 = 0x200;

#[derive(Default)]
struct Folder {
    client: String,
    user: String,
    cloud: Option<String>,
    path: Option<PathBuf>,
    /// A drive that the program makes up. Listing it may use the network.
    virtual_drive: bool,
    found: Vec<&'static str>,
    first: Option<String>,
}

#[derive(Default)]
struct Folders(BTreeMap<String, Folder>);

impl Folders {
    /// One folder may be named by Windows and by its program.
    fn add(&mut self, f: Folder) {
        let place = f.path.as_ref().map_or_else(
            || format!("{}\n{:?}", f.client, f.cloud),
            |p| lower(p).trim_end_matches(['\\', '/']).to_owned(),
        );
        let one = self
            .0
            .entry(format!("{}\n{place}", f.user))
            .or_insert_with(|| Folder {
                client: f.client,
                user: f.user,
                path: f.path,
                ..Folder::default()
            });
        one.cloud = one.cloud.take().or(f.cloud);
        one.first = one.first.take().or(f.first);
        one.virtual_drive |= f.virtual_drive;
        one.found.extend(f.found);
    }
}

fn lower(p: &Path) -> String {
    p.display().to_string().to_lowercase()
}

/// `Microsoft OneDrive!S-1-5-21-…!Personal` of the registered sync folders.
fn registered(r: &mut Reading, names: &BTreeMap<String, String>, out: &mut Folders) {
    let place = format!(r"HKLM\{MANAGER}");
    let key = match Key::open(Root::LocalMachine, MANAGER) {
        Err(2) => return,
        got => r.take("folders", &place, got.map_err(windows)),
    };
    let Some(key) = key else { return };
    let all = r.take("folders", &place, key.subkeys().map_err(windows));
    for k in all.into_iter().flatten() {
        let roots = key
            .child(&k.name)
            .and_then(|k| k.child("UserSyncRoots")?.values());
        let roots = match roots {
            Err(2) => continue,
            got => r.take(
                "folders",
                format!(r"{place}\{}", k.name),
                got.map_err(windows),
            ),
        };
        let mut parts = k.name.splitn(3, '!');
        let client = parts.next().unwrap_or_default();
        let cloud = parts.nth(1).map(|a| a.split('|').next().unwrap_or(a));
        for v in roots.into_iter().flatten() {
            let user = names.get(&v.name).unwrap_or(&v.name);
            out.add(Folder {
                client: client_name(client),
                user: user.clone(),
                cloud: cloud.filter(|c| !c.is_empty()).map(str::to_owned),
                path: Some(crate::live::win::shown(&v).into()),
                found: vec!["Windows"],
                ..Folder::default()
            });
        }
    }
}

fn client_name(id: &str) -> String {
    let small = id.to_lowercase();
    let known = [
        ("onedrive", "OneDrive"),
        ("dropbox", "Dropbox"),
        ("googledrive", "Google Drive"),
        ("drivefs", "Google Drive"),
        ("icloud", "iCloud Drive"),
    ];
    let name = known.iter().find(|(part, _)| small.contains(part));
    name.map_or(id, |(_, name)| name).to_owned()
}

/// The accounts of OneDrive of one signed-in user.
fn onedrive(user: &str, root: &Key, out: &mut Folders) -> std::result::Result<(), u32> {
    let all = match root.child(r"Software\Microsoft\OneDrive\Accounts") {
        Err(2) => return Ok(()),
        got => got?,
    };
    for k in all.subkeys()? {
        let account = all.child(&k.name)?;
        let folder = text(&account, "UserFolder");
        let first = number(&account, "ClientFirstSignInTimestamp")
            .and_then(|s| i64::try_from(s).ok()?.checked_mul(1_000_000))
            .filter(|us| *us > 0);
        let one = |path: Option<PathBuf>| Folder {
            client: "OneDrive".into(),
            user: user.into(),
            cloud: text(&account, "UserEmail"),
            path,
            found: vec!["OneDrive settings"],
            first: first.and_then(web::prtime_utc),
            ..Folder::default()
        };
        // Windows creates empty keys for accounts that were never set up.
        if folder.is_some() || text(&account, "UserEmail").is_some() {
            out.add(one(folder.map(PathBuf::from)));
        }
        let Ok(tenants) = account.child("Tenants") else {
            continue;
        };
        for t in tenants.subkeys()? {
            for v in tenants.child(&t.name)?.values()? {
                let path = PathBuf::from(&v.name);
                if v.name.contains(['\\', '/']) {
                    out.add(one(Some(path)));
                }
            }
        }
    }
    Ok(())
}

fn dropbox(raw: &[u8]) -> Option<Vec<(String, PathBuf)>> {
    let v: Value = serde_json::from_slice(raw).ok()?;
    let one = |(kind, a): (&String, &Value)| Some((kind.clone(), a["path"].as_str()?.into()));
    Some(v.as_object()?.iter().filter_map(one).collect())
}

/// `{"per_account_preferences":[{"key":"123","value":{"mount_point_path":"G"}}]}`
fn drives(settings: &str) -> Vec<(String, PathBuf)> {
    let v: Value = serde_json::from_str(settings).unwrap_or_default();
    let all = v["per_account_preferences"]
        .as_array()
        .into_iter()
        .flatten();
    all.filter_map(|a| {
        let at = a["value"]["mount_point_path"].as_str()?;
        let path = match at.as_bytes() {
            [letter] if letter.is_ascii_alphabetic() => format!(r"{at}:\"),
            _ => at.to_owned(),
        };
        Some((a["key"].as_str()?.to_owned(), path.into()))
    })
    .collect()
}

/// Folders of this computer that Google Drive copies to the cloud.
fn mirrored(base: &Path) -> std::result::Result<Vec<(Option<String>, PathBuf)>, String> {
    const DB: &str = "root_preference_sqlite.db";
    let Some(db) = profiles::database(&base.join(DB))? else {
        return Ok(Vec::new());
    };
    let h = web::open_db(&db, DB, &mut Vec::new()).ok_or("damaged or of an unknown version")?;
    let Some(t) = h.table("roots") else {
        return Ok(Vec::new());
    };
    let one = |(_, row): &(i64, Vec<_>)| {
        let path = ["last_seen_absolute_path", "root_path"]
            .iter()
            .find_map(|c| web::text(&t, row, c).filter(|p| !p.is_empty()))?;
        Some((web::text(&t, row, "account_token"), PathBuf::from(path)))
    };
    Ok(t.rows.iter().filter_map(one).collect())
}

/// Dropbox and Google Drive keep their settings in the folder of the user.
fn programs(r: &mut Reading, u: &file::User, out: &mut Folders) {
    let one = |client: &str, cloud, path, found| Folder {
        client: client.into(),
        user: u.name.clone(),
        cloud,
        path,
        found: vec![found],
        ..Folder::default()
    };
    for place in ["AppData/Local", "AppData/Roaming"] {
        let path = personal(&u.path, &format!("{place}/Dropbox/info.json"));
        let got = profiles::bytes(&path, 1 << 20).and_then(|raw| {
            raw.map_or(Ok(Vec::new()), |raw| {
                dropbox(&raw).ok_or_else(|| "damaged".into())
            })
        });
        let got = r.take("folders", path.display().to_string(), got);
        for (kind, path) in got.into_iter().flatten() {
            out.add(one("Dropbox", Some(kind), Some(path), "info.json"));
        }
    }
    let base = personal(&u.path, "AppData/Local/Google/DriveFS");
    let source = base.display().to_string();
    let got = r.take("folders", &source, mirrored(&base));
    for (cloud, path) in got.into_iter().flatten() {
        out.add(one("Google Drive", cloud, Some(path), "Google Drive roots"));
    }
    let got = r.take("folders", &source, file::list(&base));
    for e in got.into_iter().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let account = name.len() > 9 && name.bytes().all(|b| b.is_ascii_digit());
        let known = |f: &Folder| f.user == u.name && f.cloud.as_ref() == Some(&name);
        if account && !out.0.values().any(known) {
            out.add(one("Google Drive", Some(name), None, "Google Drive folder"));
        }
    }
}

fn placeholder(e: &Raw) -> bool {
    e.attributes & REPARSE != 0 && e.tag & !0xf000 == 0x9000_001a
}

/// Bytes on the disk are whole clusters. Of a compressed or sparse file they do
/// not say how much of the content is there.
fn local(e: &Raw) -> Option<u64> {
    let unclear = e.attributes & COMPRESSED != 0 || (e.attributes & SPARSE != 0 && !placeholder(e));
    (!unclear).then(|| e.allocated.min(e.bytes))
}

fn row(e: &Raw, file: &Path) -> Value {
    let link = e.attributes & REPARSE != 0;
    let tag = if link { e.tag } else { 0 };
    let local = local(e).map_or_else(|| "-".into(), |n| n.to_string());
    let seen = format!("{:08x}:{tag:08x}:{}:{local}", e.attributes, e.bytes);
    let mut out = json!({
        "file": file.display().to_string(),
        "size": e.bytes,
        "attributes": format!("0x{:08X}", e.attributes),
        "tag": link.then(|| format!("0x{tag:08X}")),
        "modified": time(e.written),
        "pinned": match e.attributes & 0x18_0000 {
            0x8_0000 => Some("Always keep"),
            0x10_0000 => Some("Free up space"),
            _ => None,
        },
    });
    let Some(got) = crate::cloud::inspect(&seen)
        .ok()
        .and_then(|got| serde_json::to_value(got).ok())
    else {
        for name in ["availability", "local", "missing", "recall"] {
            out[name] = unread("attributes that exclude each other");
        }
        return out;
    };
    let o = &got["observations"][0];
    out["availability"] = match o["availability"].as_str().unwrap_or_default() {
        "unavailable" => "Cloud only",
        "not_fully_local" => "Not fully local",
        "partial" => "Partly local",
        "empty_declared" => "Empty",
        "full_declared" => "On this computer",
        _ if o["kind"] == "ordinary" && local == "-" => "On this computer",
        _ => "Unknown",
    }
    .into();
    out["recall"] = match o["recall"].as_str().unwrap_or_default() {
        "open_and_data" => "On open and read".into(),
        "open" => "On open".into(),
        "data" => "On read".into(),
        "offline" => "Offline".into(),
        "no_flag" => Value::Null,
        _ => json!({ "state": "not_checked" }),
    };
    out["local"] = o["local_bytes"].clone();
    out["missing"] = o["missing_bytes"].clone();
    out["metadata_sha256"] = o["metadata_sha256"].clone();
    out
}

/// What was seen of one cloud folder.
#[derive(Default)]
struct Seen {
    files: usize,
    cloud_only: usize,
    /// Folders whose list itself is only in the cloud.
    unlisted: usize,
    complete: bool,
    limited: bool,
}

/// `others` are cloud folders of their own.
fn walk(
    r: &mut Reading,
    root: &Path,
    others: &[String],
    (client, user): (&str, &str),
    rows: &mut Vec<Value>,
    limit: usize,
) -> Seen {
    let mut seen = Seen {
        complete: true,
        ..Seen::default()
    };
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let got = tree_plan::listing(&folder).map_err(|e| io(&e));
        let Some(entries) = r.take("files", folder.display().to_string(), got) else {
            seen.complete = false;
            continue;
        };
        for e in entries {
            let (name, whole) = match &e.name {
                Ok(name) => (name, true),
                Err(name) => (name, false),
            };
            let path = folder.join(name);
            if e.attributes & DIRECTORY != 0 {
                if others.contains(&lower(&path))
                    || !whole
                    || (e.attributes & REPARSE != 0 && !placeholder(&e))
                {
                    continue;
                }
                if super::cloud_only(e.attributes) {
                    seen.unlisted += 1;
                } else {
                    folders.push(path);
                }
                continue;
            }
            if rows.len() == limit {
                seen.limited = true;
                seen.complete = false;
                return seen;
            }
            let mut row = row(&e, &path);
            row["client"] = client.into();
            row["user"] = user.into();
            seen.files += 1;
            seen.cloud_only += usize::from(row["availability"] == "Cloud only");
            rows.push(row);
        }
    }
    seen
}

fn report(r: &mut Reading, all: Folders, limit: usize) {
    let paths = all.0.values().filter_map(|f| f.path.as_deref());
    let others: Vec<_> = paths.map(lower).collect();
    let (mut files, mut folders) = (Vec::new(), Vec::new());
    let mut read: Vec<String> = Vec::new();
    let mut unlisted = 0;
    let mut limited = 0;
    for (key, f) in all.0 {
        let mut seen = None;
        let state = match &f.path {
            None => "Folder not known",
            Some(_) if f.virtual_drive => "Virtual drive, not listed",
            Some(p) if remote(p) => REMOTE,
            Some(p) if read.contains(&lower(p)) => "Listed for another account",
            Some(p) => match exists(p) {
                Ok(Some(m)) if m.is_dir() => {
                    read.push(lower(p));
                    let who = (f.client.as_str(), f.user.as_str());
                    let found = walk(r, p, &others, who, &mut files, limit);
                    let state = if found.limited {
                        limited += 1;
                        "Present, file list truncated"
                    } else {
                        "Present"
                    };
                    seen = Some(found);
                    state
                }
                Ok(Some(_)) => "Not a folder",
                Ok(None) => "Missing",
                Err(e) => {
                    r.unread("files", p.display().to_string(), e);
                    "Read failed"
                }
            },
        };
        unlisted += seen.as_ref().map_or(0, |s| s.unlisted);
        let whole = seen.filter(|s| s.complete && s.unlisted == 0);
        folders.push(json!({
            "key": key, "client": f.client, "user": f.user, "cloud": f.cloud,
            "folder": f.path.map(|p| p.display().to_string()), "state": super::label(state),
            "files": whole.as_ref().map(|s| s.files),
            "cloud_only": whole.as_ref().map(|s| s.cloud_only),
            "found": f.found, "first": f.first,
        }));
    }
    if limited > 0 {
        r.row_limit(
            "files",
            format!("File limit across all sync folders: {limit}. Incomplete lists due to this limit: {limited}."),
        );
    }
    r.table("files", files);
    r.table("folders", folders);
    if unlisted > 0 {
        r.note(
            "files",
            format!("{unlisted} folders have their list only in the cloud. They were not opened."),
        );
    }
}

pub fn cloud(_: &str) -> Result<Value> {
    let mut r = Reading::new("cloud");
    let mut all = Folders::default();
    let names = file::users(&mut r, "folders");
    let names = names.into_iter().map(|u| (u.sid, u.name)).collect();
    registered(&mut r, &names, &mut all);
    for (user, root) in super::signed_in(&mut r, "folders") {
        let got = onedrive(&user.name, &root, &mut all).map_err(windows);
        let place = format!(r"HKEY_USERS\{}\Software\Microsoft\OneDrive", user.sid);
        r.take("folders", place, got);
        let settings = root.child(r"Software\Google\DriveFS");
        let settings = settings
            .ok()
            .and_then(|k| text(&k, "PerAccountPreferences"));
        for (cloud, path) in drives(&settings.unwrap_or_default()) {
            all.add(Folder {
                client: "Google Drive".into(),
                user: user.name.clone(),
                cloud: Some(cloud),
                path: Some(path),
                virtual_drive: true,
                found: vec!["Google Drive settings"],
                ..Folder::default()
            });
        }
    }
    for u in homes(&mut r, "folders") {
        programs(&mut r, &u, &mut all);
    }
    report(&mut r, all, MAX_ROWS);
    r.note("files", NOTE);
    r.note("folders", CLIENTS);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::live::net::profiles::tests::user;
    use crate::live::net::under;
    use std::fs;

    fn entry(attributes: u32, tag: u32, bytes: u64, allocated: u64) -> Raw {
        Raw {
            name: Ok("a.docx".into()),
            attributes,
            bytes,
            file_id: 0,
            tag,
            allocated,
            written: 0,
        }
    }

    #[test]
    fn attributes_tell_where_the_content_is() {
        let of = |e: Raw| row(&e, Path::new("a.docx"));
        let far = of(entry(0x0050_1620, 0x9000_601a, 9000, 0));
        assert_eq!(far["availability"], "Cloud only");
        assert_eq!(far["recall"], "On read");
        assert_eq!(far["missing"], 9000);
        assert_eq!(far["pinned"], "Free up space");
        let part = of(entry(0x0040_0620, 0x9000_601a, 9000, 4096));
        assert_eq!(part["availability"], "Partly local");
        let here = of(entry(0x0008_0420, 0x9000_601a, 9000, 12288));
        assert_eq!(here["availability"], "On this computer");
        assert_eq!(
            (&here["local"], &here["missing"]),
            (&9000.into(), &0.into())
        );
        assert_eq!(here["recall"], Value::Null);
        let packed = of(entry(0x0820, 0, 9000, 4096));
        assert_eq!(packed["availability"], "On this computer");
        assert_eq!(packed["local"], Value::Null);
        let odd = of(entry(0x0018_0420, 0x9000_601a, 9000, 0));
        assert_eq!(odd["availability"]["state"], "failed");
    }

    #[test]
    fn file_limit_is_shared_and_only_incomplete_folders_lose_counts() {
        let d = dir("live-cloud-limit");
        let mut all = Folders::default();
        for name in ["a", "b", "c", "empty"] {
            let path = d.0.join(name);
            fs::create_dir(&path).unwrap();
            if name != "empty" {
                fs::write(path.join("item"), b"a").unwrap();
            }
            all.add(Folder {
                client: "Dropbox".into(),
                user: "Test".into(),
                path: Some(path),
                ..Folder::default()
            });
        }
        let mut r = Reading::new("cloud");
        report(&mut r, all, 1);
        let v = r.finish().unwrap();
        let folders = v["tables"]["folders"].as_array().unwrap();
        assert_eq!(v["tables"]["files"].as_array().unwrap().len(), 1);
        assert_eq!(folders[0]["files"], 1);
        assert_eq!(folders[0]["cloud_only"], 0);
        for f in &folders[1..3] {
            assert_eq!(f["state"], "Present, file list truncated");
            assert!(f["files"].is_null() && f["cloud_only"].is_null());
        }
        assert_eq!(folders[3]["files"], 0);
        assert_eq!(v["state"], "partial");
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
        let gap = &v["unread"][0];
        assert_eq!(gap["table"], "files");
        assert_eq!(gap["limit"], true);
        assert_eq!(gap["source"], "Row limit");
        assert!(gap["error"].as_str().unwrap().contains("across all"));
    }

    #[test]
    fn exact_fit_and_first_omission_keep_read_errors_separate() {
        let d = dir("live-cloud-exact");
        let mut r = Reading::new("cloud");
        let mut all = Folders::default();
        for name in ["a", "b"] {
            let path = d.0.join(name);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("item"), b"a").unwrap();
            all.add(Folder {
                path: Some(path),
                ..Folder::default()
            });
        }
        report(&mut r, all, 2);
        let v = r.finish().unwrap();
        assert_eq!(v["state"], "ok");
        assert_eq!(v["tables"]["files"].as_array().unwrap().len(), 2);
        assert_eq!(v["tables"]["folders"][1]["files"], 1);
        let mut r = Reading::new("cloud");
        let missing = d.0.join("missing");
        let mut files = Vec::new();
        let first = walk(
            &mut r,
            &d.0.join("a"),
            &[],
            ("Dropbox", "Test"),
            &mut files,
            2,
        );
        assert!(first.complete && !first.limited);
        fs::write(d.0.join("b").join("extra"), b"b").unwrap();
        let second = walk(
            &mut r,
            &d.0.join("b"),
            &[],
            ("Dropbox", "Test"),
            &mut files,
            2,
        );
        assert!(second.limited && !second.complete);
        assert_eq!(second.files, 1);
        assert_eq!(files.len(), 2);
        let failed = walk(&mut r, &missing, &[], ("Dropbox", "Test"), &mut files, 2);
        assert!(!failed.complete && !failed.limited);
        let gap = &r.finish().unwrap()["unread"][0];
        assert_eq!(gap["source"], missing.display().to_string());
        assert!(gap.get("limit").is_none());
    }

    #[test]
    fn settings_of_the_programs_name_their_folders() {
        let info = br#"{"personal":{"path":"C:\\Users\\anna\\Dropbox","host":1},"x":{}}"#;
        let got = dropbox(info).unwrap();
        assert_eq!(got, [("personal".into(), r"C:\Users\anna\Dropbox".into())]);
        assert!(dropbox(b"{").is_none());
        let set = r#"{"per_account_preferences":[{"key":"1","value":{"mount_point_path":"G"}}]}"#;
        assert_eq!(drives(set), [("1".into(), r"G:\".into())]);
        assert!(drives("broken").is_empty());
    }

    #[test]
    fn folders_are_listed_once_and_a_broken_setting_is_named() {
        let d = dir("live-cloud");
        let home = user(d.0.clone());
        let root = d.0.join("Dropbox");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/a.txt"), "abc").unwrap();
        for (place, body) in [
            (
                "AppData/Local/Dropbox",
                json!({"personal": {"path": root}}).to_string(),
            ),
            ("AppData/Roaming/Dropbox", "{".into()),
        ] {
            let p = under(&d.0, place);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("info.json"), body).unwrap();
        }
        fs::create_dir_all(under(&d.0, "AppData/Local/Google/DriveFS/1234567890123")).unwrap();
        let mut r = Reading::new("cloud");
        let mut all = Folders::default();
        all.add(Folder {
            client: "Dropbox".into(),
            user: home.name.clone(),
            path: Some(root.clone()),
            found: vec!["Windows"],
            ..Folder::default()
        });
        programs(&mut r, &home, &mut all);
        report(&mut r, all, MAX_ROWS);
        let v = r.finish().unwrap();
        let files = v["tables"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["size"], 3);
        let folders = v["tables"]["folders"].as_array().unwrap();
        assert_eq!(folders.len(), 2);
        let find = |client: &str| folders.iter().find(|f| f["client"] == client).unwrap();
        assert_eq!(find("Dropbox")["files"], 1);
        assert_eq!(find("Dropbox")["found"], json!(["Windows", "info.json"]));
        assert_eq!(find("Dropbox")["cloud"], "personal");
        assert_eq!(find("Google Drive")["state"], "Folder not known");
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
    }
}
