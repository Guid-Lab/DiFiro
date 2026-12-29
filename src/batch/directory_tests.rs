// CORE-07. Only synthetic directories inside a fresh Windows test tree.
use super::*;
use serde_json::json;
use std::path::PathBuf;

struct Lab(PathBuf, bool);
impl Drop for Lab {
    fn drop(&mut self) {
        storage::ALLOW_RENAME.set(false);
        if !self.1 {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

fn duplicate(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for file in fs::read_dir(from).unwrap() {
        let file = file.unwrap();
        let dst = to.join(file.file_name());
        if file.file_type().unwrap().is_dir() {
            duplicate(&file.path(), &dst);
        } else {
            fs::copy(file.path(), dst).unwrap();
        }
    }
}

#[test]
fn core07_same_bytes_in_other_directory_abort_before_index() {
    // When run by the lab harness, keep the generated trees for .NET readback.
    let export = std::env::var_os("DIFIRO_CORE07");
    let path = export.as_ref().map(PathBuf::from).unwrap_or_else(|| {
        std::env::temp_dir().join(format!(
            "df-core07-{}-{}",
            std::process::id(),
            now().unwrap()
        ))
    });
    fs::create_dir(&path).unwrap();
    let lab = Lab(path, export.is_some());
    for name in ["source", "session", "item", "stop", "final"] {
        let root = lab.0.join(name);
        let base = root.join("in");
        let out = root.join("out");
        let first = out.join("item-0001");
        let saved = root.join("saved");
        let plan = root.join("plan.json");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&base).unwrap();
        let plans: Vec<_> = ["a","b"].into_iter().map(|id| {
            fs::write(base.join(id),[0,255,1,128]).unwrap();
            json!({"case_id":"lab","session":"s","operator":"test","host":"lab","authority":"lab",
                "source_id":id,"source_name":id,"size":4,"profile":modules::RAW})
        }).collect();
        fs::write(
            &plan,
            serde_json::to_vec(&json!({"schema":SCHEMA,"plans":plans})).unwrap(),
        )
        .unwrap();
        let victim = match name {
            "source" => &base,
            "session" | "stop" => &out,
            _ => &first,
        };
        let trigger = if name == "final" {
            out.join("item-0002")
        } else {
            first.clone()
        };
        let mut changed = false;
        storage::ALLOW_RENAME.set(true);
        let result = collect_until(&base, &plan, &out, None, None, &mut || {
            if !changed && trigger.join("manifest.json").is_file() {
                // Move the open child out first so renaming the parent
                // does not require support for moving open descendants.
                if matches!(name, "session" | "stop") {
                    let child = root.join("child");
                    fs::rename(&first, &child).unwrap();
                    fs::rename(victim, &saved).unwrap();
                    fs::rename(&child, saved.join("item-0001")).unwrap();
                } else {
                    fs::rename(victim, &saved).unwrap();
                }
                duplicate(&saved, victim);
                changed = true;
                if name == "stop" {
                    return Some(StopReason::WindowRequest);
                }
            }
            None
        });
        storage::ALLOW_RENAME.set(false);
        assert!(changed);
        let Err(Error::Invalid(reason)) = result else {
            panic!("expected refusal: {name}")
        };
        assert!(reason.contains("session folder identity"), "{reason}");
        println!("REFUSED {name} {reason}");
        assert!(!out.join("index.json").exists());
        assert!(!out.join("originals.json").exists());
        assert_eq!(out.join("item-0002").exists(), name == "final");
        let original = match name {
            "source" => first,
            "session" | "stop" => saved.join("item-0001"),
            _ => saved,
        };
        assert_eq!(
            fs::read(original.join("source.bin")).unwrap(),
            [0, 255, 1, 128]
        );
        let anchor = hash(&fs::read(original.join("manifest.json")).unwrap());
        verify(&original, &anchor).unwrap();
    }
}
