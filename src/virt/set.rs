//! VIRT-11. Rebuild each report from bounded local inputs. Never parse an
//! untrusted page or use a filename supplied in an index or manifest.
use super::*;

pub(super) const SCOPE: &str = "difiro.virt-set-scope/1";
const INDEX: &str = "difiro.virt-set-index/1";

struct Item {
    name: &'static str,
    schema: &'static str,
    files: &'static [&'static str],
    rules: &'static [&'static str],
}

const ITEMS: [Item; 10] = [
    Item {
        name: "virt01-combined-ok",
        schema: "combined",
        files: &[
            "virt01-process.tsv",
            "virt01-service.tsv",
            "virt01-programs.tsv",
            "virt01-features.tsv",
            "replay/History",
        ],
        rules: &["scope", "clients"],
    },
    Item {
        name: "virt02",
        schema: "wsl",
        files: &["virt02-registration.tsv", "virt02-list.tsv"],
        rules: &["wsl"],
    },
    Item {
        name: "virt03",
        schema: "wsl-disk-links",
        files: &["virt03-locations.tsv", "virt03-disks.tsv"],
        rules: &["disks"],
    },
    Item {
        name: "virt04",
        schema: "hyperv",
        files: &["virt04-objects.tsv", "virt04-files.tsv"],
        rules: &["hyperv"],
    },
    Item {
        name: "virt05",
        schema: "vmware",
        files: &["virt05-configs.tsv", "virt05-history.tsv"],
        rules: &["vmware"],
    },
    Item {
        name: "virt06",
        schema: "virtualbox",
        files: &["VirtualBox.xml", "Lab.vbox", "virt06-vdi.tsv"],
        rules: &["virtualbox"],
    },
    Item {
        name: "virt07",
        schema: "qemu",
        files: &[
            "virt07-processes.tsv",
            "virt07-bindings.tsv",
            "virt07-images.tsv",
        ],
        rules: &["qemu"],
    },
    Item {
        name: "virt08",
        schema: "sandbox",
        files: &["replay/sample.wsb"],
        rules: &["sandbox"],
    },
    Item {
        name: "virt09",
        schema: "network",
        files: &["virt09-config.tsv", "virt09-events.tsv"],
        rules: &["network"],
    },
    Item {
        name: "virt10",
        schema: "timeline",
        files: &["virt10-archive.tsv", "virt10-current.tsv"],
        rules: &["timeline"],
    },
];

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    index: Source,
    scope: Source,
    scope_version: u32,
    rows: Vec<Entry>,
}

#[derive(Debug, Serialize)]
struct Entry {
    name: &'static str,
    schema: String,
    page_sha256: String,
    manifest_sha256: String,
    sources: Vec<InputRef>,
    scopes: Vec<ScopeRef>,
}

#[derive(Debug, Serialize)]
struct InputRef {
    path: String,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct ScopeRef {
    path: String,
    sha256: String,
    version: u32,
}

fn sibling(index: &Source, name: &str) -> Result<String> {
    let mut path = Path::new(&index.path)
        .parent()
        .ok_or_else(invalid)?
        .to_owned();
    for component in name.split('/') {
        path.push(component);
    }
    path.into_os_string().into_string().map_err(|_| invalid())
}

fn pins(s: &str, n: usize) -> bool {
    s.split('|').count() == n && s.split('|').all(crate::digest)
}

fn clean(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    !["CANARY", "LAB_SECRET", "OMIT_SENTINEL"]
        .iter()
        .any(|marker| upper.contains(marker))
}

impl Item {
    fn replay(&self, index: &Source, scope: &Source, line: &str, sums: &str) -> Result<Entry> {
        let (pin, inputs) = line.split_once('\t').ok_or_else(invalid)?;
        ensure(
            crate::digest(pin) && pins(inputs, self.files.len()) && pins(sums, self.rules.len()),
            "Invalid set checksums",
        )?;
        let sources = self
            .files
            .iter()
            .map(|n| sibling(index, n))
            .collect::<Result<Vec<_>>>()?;
        let scopes = self
            .rules
            .iter()
            .map(|n| sibling(scope, &format!("virt-{n}.tsv")))
            .collect::<Result<Vec<_>>>()?;
        let files = sources.join("|");
        let rules = scopes.join("|");
        ensure(
            Review::valid(&files, inputs, &rules, sums),
            "Invalid set paths",
        )?;
        let review = Review::read_item(&files, inputs, &rules, sums, false)?;
        let model = serde_json::to_value(&review)?;
        let schema = format!("difiro.virt-{}/1", self.schema);
        let scope_version = serde_json::from_value::<u32>(model["scope_version"].clone())?;
        let scope_sha256 = sums.split('|').next().ok_or_else(invalid)?;
        ensure(
            model["schema"] == schema
                && model["version"] == VERSION
                && model["state"] == "incomplete"
                && model["vm_execution"] == "not_established"
                && scope_version > 0
                && model["scope"]["sha256"] == scope_sha256,
            "Report kind or state does not match",
        )?;
        let mut scope_versions = vec![scope_version];
        if self.rules.len() == 2 {
            let history = &model["separate_history"];
            let v = serde_json::from_value::<u32>(history["scope_version"].clone())?;
            ensure(
                v > 0 && history["scope"]["sha256"] == sums.split_once('|').ok_or_else(invalid)?.1,
                "Client scope does not match",
            )?;
            scope_versions.push(v);
        }
        let (page, manifest_sha256) = crate::report::derived_page(
            &review,
            "Virtualization and WSL",
            review.state(),
            &review.summary(),
            VERSION,
        )?;
        ensure(
            page.len() <= 1_048_576 && clean(&page),
            "Report content not allowed",
        )?;
        let page_sha256 = hash(page.as_bytes());
        let name = self.name;
        let anchor = Source::bounded(&sibling(index, &format!("{name}.anchor.tsv"))?, pin, 256)?;
        ensure(
            anchor.tsv
                == format!("difiro.virt-anchor/1\t{name}\t{page_sha256}\t{manifest_sha256}\r\n"),
            "Report reference does not match",
        )?;
        let path = sibling(index, &format!("{name}.html"))?;
        ensure(
            storage::read(Path::new(&path), page.len())? == page.as_bytes(),
            "Set page changed",
        )?;
        Ok(Entry {
            name,
            schema,
            page_sha256,
            manifest_sha256,
            // The lengths and digests were checked before replay. Keep the
            // verified pairs together, without reopening any input.
            sources: sources
                .into_iter()
                .zip(inputs.split('|'))
                .map(|(path, sum)| InputRef {
                    path,
                    sha256: sum.to_owned(),
                })
                .collect(),
            scopes: scopes
                .into_iter()
                .zip(sums.split('|'))
                .zip(scope_versions)
                .map(|((path, sum), version)| ScopeRef {
                    path,
                    sha256: sum.to_owned(),
                    version,
                })
                .collect(),
        })
    }
}

pub(super) fn compare(index: Source, scope: Source) -> Result<Report> {
    let mut data = index.tsv.lines();
    let mut rules = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut rules, SCOPE)?)?;
    ensure(
        scope_version > 0
            && header(&mut data, INDEX)? == VERSION
            && clean(&index.path)
            && clean(&scope.path),
        "Set index does not match",
    )?;
    let mut rows = Vec::new();
    let mut failures = Vec::new();
    for item in &ITEMS {
        let line = header(&mut data, item.name)?;
        let sums = header(&mut rules, item.name)?;
        match item.replay(&index, &scope, line, sums) {
            Ok(row) => rows.push(row),
            Err(_) => failures.push(item.name),
        }
    }
    ensure(
        data.next().is_none() && rules.next().is_none(),
        "Excess set items",
    )?;
    if !failures.is_empty() {
        return Err(Error::Invalid(format!(
            "VIRT reports not reproduced: {}",
            failures.join(", ")
        )));
    }
    Ok(Report {
        schema: "difiro.virt-set/2",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        index,
        scope,
        scope_version,
        rows,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![format!(
            "VIRT set · {} reports reproduced · scope v{}\nA match with the samples does not confirm data completeness or a machine start.",
            self.rows.len(),
            self.scope_version
        )];
        for r in &self.rows {
            lines.push(format!(
                "{} · {} · scope v{}\nHTML SHA-256 · {}\nManifest SHA-256 · {}",
                r.name, r.schema, r.scopes[0].version, r.page_sha256, r.manifest_sha256
            ));
            for source in &r.sources {
                lines.push(format!(
                    "Source · {} · SHA-256 {}",
                    source.path, source.sha256
                ));
            }
            for rule in &r.scopes {
                lines.push(format!(
                    "Scope v{} · {} · SHA-256 {}",
                    rule.version, rule.path, rule.sha256
                ));
            }
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::{Dir, dir, write},
        interface::virt_inventory,
    };
    use std::fs;

    const RULES: [&str; 11] = [
        include_str!("../../rules/virt/scope.tsv"),
        include_str!("../../rules/virt/clients.tsv"),
        include_str!("../../rules/virt/wsl.tsv"),
        include_str!("../../rules/virt/disks.tsv"),
        include_str!("../../rules/virt/hyperv.tsv"),
        include_str!("../../rules/virt/vmware.tsv"),
        include_str!("../../rules/virt/virtualbox.tsv"),
        include_str!("../../rules/virt/qemu.tsv"),
        include_str!("../../rules/virt/sandbox.tsv"),
        include_str!("../../rules/virt/network.tsv"),
        include_str!("../../rules/virt/timeline.tsv"),
    ];

    // PowerShell set-sample.ps1 supplies eight abbreviated child manifests and
    // two full WSL reports. Exercise the real typed serializer, not a JSON map.
    #[test]
    fn set_batch_page() {
        const ROOT: &str = r"C:\Users\labtest\lab-virt-12-34";
        const PRODUCER: &str = "0.1.0-lab.370";
        let source = |path: String, tsv: String| Source {
            path,
            sha256: hash(tsv.as_bytes()),
            tsv,
        };
        let mut index = format!("{INDEX}\t{PRODUCER}\r\n");
        let mut scope = format!("{SCOPE}\t1\n");
        let mut rules = RULES.into_iter();
        let mut lines = include_str!("set-sample.tsv").lines();
        let mut rows = Vec::new();
        for item in &ITEMS {
            let name = item.name;
            let fields: Vec<_> = lines.next().unwrap().split('\t').collect();
            let [stem, page, manifest, inputs] = fields.as_slice() else {
                panic!()
            };
            assert_eq!(*stem, name);
            assert!(pins(inputs, item.files.len()));
            let anchor = format!("difiro.virt-anchor/1\t{name}\t{page}\t{manifest}\r\n");
            index.push_str(&format!(
                "{name}\t{}\t{inputs}\r\n",
                hash(anchor.as_bytes())
            ));
            let sources: Vec<_> = item
                .files
                .iter()
                .zip(inputs.split('|'))
                .map(|(file, pin)| InputRef {
                    path: format!(r"{ROOT}\{}", file.replace('/', r"\")),
                    sha256: pin.into(),
                })
                .collect();
            let scopes: Vec<_> = item
                .rules
                .iter()
                .map(|key| {
                    let text = rules.next().unwrap();
                    ScopeRef {
                        path: format!(r"D:\virt-{key}.tsv"),
                        sha256: hash(text.as_bytes()),
                        version: text
                            .lines()
                            .next()
                            .unwrap()
                            .split_once('\t')
                            .unwrap()
                            .1
                            .parse()
                            .unwrap(),
                    }
                })
                .collect();
            let sums = scopes
                .iter()
                .map(|s| s.sha256.as_str())
                .collect::<Vec<_>>()
                .join("|");
            scope.push_str(&format!("{name}\t{sums}\n"));
            let child = match name {
                "virt02" => Some(wsl::tests::batch_page(ROOT, PRODUCER)),
                "virt03" => Some(disks::tests::batch_page(ROOT, PRODUCER)),
                _ => None,
            };
            if let Some((actual, digest)) = child {
                assert_eq!(hash(actual.as_bytes()), *page);
                assert_eq!(digest, *manifest);
            }
            rows.push(Entry {
                name,
                schema: format!("difiro.virt-{}/1", item.schema),
                page_sha256: (*page).into(),
                manifest_sha256: (*manifest).into(),
                sources,
                scopes,
            });
        }
        assert!(lines.next().is_none() && rules.next().is_none());
        let report = Report {
            schema: "difiro.virt-set/2",
            version: PRODUCER,
            state: "incomplete",
            vm_execution: "not_established",
            index: source(format!(r"{ROOT}\virt11-index.tsv"), index),
            scope: source(r"D:\virt-set.tsv".into(), scope),
            scope_version: 1,
            rows,
        };
        assert_eq!(report.index.tsv.len(), 2341);
        assert_eq!(
            report.index.sha256,
            "1e45dcbe1facbceee87974708f5fba368e624aff0807c766cac87136ac12de48"
        );
        assert_eq!(
            report.scope.sha256,
            "e300a48c4ea21dd3c8e1106d58d90fc2a910b17f3122e9c618f33cd222865628"
        );
        assert_eq!(report.summary().lines().count(), 67);
        let (page, manifest) = crate::report::derived_page(
            &report,
            "Virtualization and WSL",
            report.state,
            &report.summary(),
            PRODUCER,
        )
        .unwrap();
        assert_eq!(
            manifest,
            "d5652e9cd99754fb31d6f372a8074769749826d5299fd81512608aba508b7ed1"
        );
        assert_eq!(page.len(), 20798);
        assert_eq!(
            hash(page.as_bytes()),
            "080a127d9556dacb3ad5671772eb028fdbdf9a9f7443f163f818e6e8b83d10b0"
        );
    }
    fn fixture(tag: &str) -> (Dir, Vec<String>) {
        let root = dir(tag);
        fs::create_dir(root.0.join("replay")).unwrap();
        let data = |v: &[&str]| v.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        let mut local = combined::tests::local().map(String::into_bytes).to_vec();
        local.push(clients::tests::fixture("ok"));
        let samples = [
            local,
            data(&[wsl::tests::A, wsl::tests::B]),
            data(&[disks::tests::A, disks::tests::B]),
            data(&[&hyperv::tests::objects(), &hyperv::tests::files()]),
            data(&[vmware::tests::C, vmware::tests::H]),
            data(&[
                virtualbox::tests::I,
                virtualbox::tests::M,
                virtualbox::tests::V,
            ]),
            data(&[qemu::tests::P, qemu::tests::B, &qemu::tests::images()]),
            data(&[sandbox::tests::XML]),
            data(&[network::tests::C, network::tests::E]),
            data(&[timeline::tests::A, timeline::tests::B]),
        ];
        let rules = RULES;
        let mut it = rules.iter();
        let mut index = format!("{INDEX}\t{VERSION}\r\n");
        let mut scope = format!("{SCOPE}\t1\n");
        for (item, bytes) in ITEMS.iter().zip(samples) {
            let name = item.name;
            let store = |names: &[&str], values: Vec<Vec<u8>>| {
                assert_eq!(names.len(), values.len());
                let (paths, pins): (Vec<_>, Vec<_>) = names
                    .iter()
                    .zip(values)
                    .map(|(n, v)| {
                        let path = write(&root, n, &v);
                        (
                            path.components()
                                .collect::<std::path::PathBuf>()
                                .display()
                                .to_string(),
                            hash(&v),
                        )
                    })
                    .unzip();
                (paths.join("|"), pins.join("|"))
            };
            let (files, pins) = store(item.files, bytes);
            let names = item
                .rules
                .iter()
                .map(|n| format!("virt-{n}.tsv"))
                .collect::<Vec<_>>();
            let (paths, sums) = store(
                &names.iter().map(String::as_str).collect::<Vec<_>>(),
                item.rules
                    .iter()
                    .map(|_| it.next().unwrap().as_bytes().to_vec())
                    .collect(),
            );
            let reply = virt_inventory(&[
                "virt-inventory".into(),
                files,
                pins.clone(),
                paths,
                sums.clone(),
                "--html".into(),
                root.0.join(format!("{name}.html")).display().to_string(),
            ]);
            assert_eq!(reply.code, 6, "{name} {:?}", reply.error);
            let anchor = format!(
                "difiro.virt-anchor/1\t{name}\t{}\t{}\r\n",
                reply.report_sha256.unwrap(),
                reply.report_manifest_sha256.unwrap()
            );
            write(&root, &format!("{name}.anchor.tsv"), anchor.as_bytes());
            index.push_str(&format!("{name}\t{}\t{pins}\r\n", hash(anchor.as_bytes())));
            scope.push_str(&format!("{name}\t{sums}\n"));
        }
        let args = vec![
            "virt-inventory".into(),
            write(&root, "index.tsv", index.as_bytes())
                .display()
                .to_string(),
            hash(index.as_bytes()),
            write(&root, "virt-set.tsv", scope.as_bytes())
                .display()
                .to_string(),
            hash(scope.as_bytes()),
        ];
        (root, args)
    }

    #[test]
    fn set_replay() {
        let (root, mut args) = fixture("virt-set");
        let out = root.0.join("set.html");
        args.extend(["--html".into(), out.display().to_string()]);
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6, "{:?}", r.error);
        let Review::Set(set) = r.result.unwrap() else {
            panic!()
        };
        let page = fs::read_to_string(root.0.join("virt09.html")).unwrap();
        assert!(page.contains("Configuration 9 · use [12, 14]"));
        let fake = page.replace("use [12, 14]", "use [12]");
        fs::write(root.0.join("virt09.html"), fake).unwrap();
        assert_eq!(virt_inventory(&args[..5]).code, 4);
        fs::write(root.0.join("virt09.html"), page).unwrap();
        assert_eq!(set.rows.len(), 10);
        assert_eq!(set.rows.iter().map(|e| e.sources.len()).sum::<usize>(), 24);
        assert!(clean(&fs::read_to_string(&out).unwrap()));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        let fake = fs::read_to_string(&out)
            .unwrap()
            .replace("incomplete", "verified");
        fs::write(&out, &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).status, "report_error");
    }

    #[test]
    fn set_file_pairs() {
        let (root, args) = fixture("virt-set-pairs");
        let Review::Set(set) = virt_inventory(&args).result.unwrap() else {
            panic!()
        };
        assert_eq!(set.schema, "difiro.virt-set/2");
        let summary = set.summary();
        assert_eq!(summary.matches("Source · ").count(), 24);
        assert_eq!(summary.matches("Scope v").count(), 11);
        for (row, item) in set.rows.iter().zip(&ITEMS) {
            assert_eq!(row.name, item.name);
            assert_eq!(row.sources.len(), item.files.len());
            assert_eq!(row.scopes.len(), item.rules.len());
            for (file, name) in row.sources.iter().zip(item.files) {
                let path = root.0.join(name);
                assert_eq!(Path::new(&file.path), path);
                assert_eq!(file.sha256, hash(&fs::read(path).unwrap()));
                assert!(
                    summary.contains(&format!("Source · {} · SHA-256 {}", file.path, file.sha256))
                );
            }
            for (rule, name) in row.scopes.iter().zip(item.rules) {
                let path = root.0.join(format!("virt-{name}.tsv"));
                let text = fs::read_to_string(&path).unwrap();
                assert_eq!(Path::new(&rule.path), path);
                assert_eq!(rule.sha256, hash(text.as_bytes()));
                assert_eq!(
                    rule.version.to_string(),
                    text.lines().next().unwrap().split_once('\t').unwrap().1
                );
                assert!(summary.contains(&format!(
                    "Scope v{} · {} · SHA-256 {}",
                    rule.version, rule.path, rule.sha256
                )));
            }
        }
    }

    #[test]
    fn set_forged_pairs() {
        let (root, mut args) = fixture("virt-set-pair-forgery");
        let path = root.0.join("forged.html");
        args.extend(["--check".into(), path.display().to_string(), String::new()]);
        // Preserve the index, field order and visible summary. Recompute
        // both digests for each altered manifest, including scope two.
        for change in 0..=11 {
            let mut review = virt_inventory(&args[..5]).result.unwrap();
            let summary = review.summary();
            let Review::Set(set) = &mut review else {
                panic!()
            };
            let row = &mut set.rows[0];
            match change {
                0 => (),
                1 => row.sources.swap(0, 1),
                2 => row.scopes.swap(0, 1),
                3 => {
                    row.sources.pop();
                }
                4 => {
                    row.scopes.pop();
                }
                5 => row.sources[4].sha256 = "0".repeat(64),
                6 => row.scopes[1].sha256 = "0".repeat(64),
                7 => row.sources[1].sha256.clear(),
                8 => row.scopes[1].sha256.clear(),
                9 => row.sources[1].path = row.sources[0].path.clone(),
                10 => row.scopes[1].path = row.scopes[0].path.clone(),
                _ => row.scopes[1].version += 1,
            }
            let (html, _) = crate::report::derived_page(
                &review,
                "Virtualization and WSL",
                review.state(),
                &summary,
                VERSION,
            )
            .unwrap();
            fs::write(&path, &html).unwrap();
            args[7] = hash(html.as_bytes());
            let result = virt_inventory(&args);
            if change == 0 {
                assert_eq!(result.code, 6);
            } else {
                assert_eq!(result.status, "report_error", "change {change}");
            }
        }
    }

    #[test]
    fn set_rejections() {
        let (root, args) = fixture("virt-set-reject");
        for file in [
            "virt02.html",
            "virt02.anchor.tsv",
            "virt02-list.tsv",
            "virt-wsl.tsv",
            "virt-clients.tsv",
            "replay/History",
            "replay/sample.wsb",
        ] {
            let path = root.0.join(file);
            let mut bytes = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            assert_eq!(virt_inventory(&args).code, 4, "{file}");
            bytes.push(b'!');
            fs::write(&path, &bytes).unwrap();
            assert_eq!(virt_inventory(&args).code, 4, "{file}");
            bytes.pop();
            fs::write(&path, bytes).unwrap();
        }
        for i in [1, 3] {
            let original = fs::read_to_string(&args[i]).unwrap();
            for variant in [
                original.replace("virt02", "virt03"),
                original.replace("virt02", "../x"),
                original.replace("virt02\t", "virt02\tCANARY\t"),
                format!("{original}extra\n"),
                original.lines().take(10).collect::<Vec<_>>().join("\n"),
            ] {
                let mut changed = args.clone();
                fs::write(&args[i], &variant).unwrap();
                changed[i + 1] = hash(variant.as_bytes());
                assert_eq!(virt_inventory(&changed).code, 4);
            }
            fs::write(&args[i], original).unwrap();
        }
        assert_eq!(virt_inventory(&args).code, 6);
    }

    #[test]
    fn set_replaced_inputs() {
        let (root, args) = fixture("virt-set-pins");
        for (i, file) in [
            (1, "virt02-list.tsv"),
            (3, "virt-wsl.tsv"),
            (3, "virt-clients.tsv"),
        ] {
            let original = fs::read_to_string(&args[i]).unwrap();
            let text = fs::read_to_string(root.0.join(file)).unwrap();
            let alt = text.replace('\n', "\r\n");
            let index = original.replace(&hash(text.as_bytes()), &hash(alt.as_bytes()));
            assert_ne!(original, index);
            write(&root, file, alt.as_bytes());
            fs::write(&args[i], &index).unwrap();
            let mut changed = args.clone();
            changed[i + 1] = hash(index.as_bytes());
            assert_eq!(virt_inventory(&changed).code, 4);
            write(&root, file, text.as_bytes());
            fs::write(&args[i], original).unwrap();
        }
        let scope = fs::read_to_string(&args[3]).unwrap();
        write(&root, "virt-sandbox.tsv", scope.as_bytes());
        let index = scope.replace(
            &hash(include_bytes!("../../rules/virt/sandbox.tsv")),
            &args[4],
        );
        let mut changed = args.clone();
        fs::write(&args[3], &index).unwrap();
        changed[4] = hash(index.as_bytes());
        assert_eq!(virt_inventory(&changed).code, 4);
    }

    #[test]
    fn set_repinned_clock_witness() {
        reject_repinned_summary(
            "virt-set-clock",
            "virt10",
            "1 × 100 ns relative to archive 3",
            &[
                "2 × 100 ns relative to archive 3",
                "1 × 100 ns relative to current 3",
                "1 × 100 ns relative to archive 2",
            ],
        );
    }

    #[test]
    fn set_repinned_rotation_pair() {
        reject_repinned_summary(
            "virt-set-rotation",
            "virt10",
            "Pair · archive 2 · current 2 · action matches · moment matches",
            &[
                "Pair · archive 2 · current 3 · action matches · moment matches",
                "Pair · archive 4 · current 2 · action matches · moment matches",
                "Pair · archive 2 · current 2 · action differs · moment matches",
                "Pair · archive 2 · current 2 · action matches · moment differs",
                "",
            ],
        );
    }

    #[test]
    fn set_repinned_network_balance() {
        reject_repinned_summary(
            "virt-set-balance",
            "virt09",
            "Matched · ok · 4 · [4, 7, 12, 14]",
            &[
                "Matched · ok · 4 · [4, 7, 12, 13]",
                "Matched · ok · 4 · [4, 7, 12, 12]",
                "Matched · ok · 3 · [4, 7, 12]",
            ],
        );
    }

    fn reject_repinned_summary(label: &str, name: &str, marker: &str, replacements: &[&str]) {
        let (root, mut args) = fixture(label);
        let original = fs::read_to_string(&args[1]).unwrap();
        let file = format!("{name}.html");
        let pin = format!("{name}.anchor.tsv");
        let page = fs::read_to_string(root.0.join(&file)).unwrap();
        let anchor = fs::read_to_string(root.0.join(&pin)).unwrap();
        for replacement in replacements {
            let fake = page.replace(marker, replacement);
            assert_ne!(page, fake);
            write(&root, &file, fake.as_bytes());
            let a = anchor.replace(&hash(page.as_bytes()), &hash(fake.as_bytes()));
            assert_ne!(anchor, a);
            write(&root, &pin, a.as_bytes());
            let index = original.replace(&hash(anchor.as_bytes()), &hash(a.as_bytes()));
            assert_ne!(original, index);
            write(&root, "index.tsv", index.as_bytes());
            args[2] = hash(index.as_bytes());
            let result = virt_inventory(&args);
            assert_eq!(result.code, 4);
            assert!(result.error.unwrap().contains(name));
        }
    }

    #[test]
    fn set_repinned_forgery() {
        let (root, mut args) = fixture("virt-set-forge");
        let original = fs::read_to_string(&args[1]).unwrap();
        let page = fs::read_to_string(root.0.join("virt02.html")).unwrap();
        let anchor = fs::read_to_string(root.0.join("virt02.anchor.tsv")).unwrap();
        let old = anchor.trim().split('\t').nth(3).unwrap();
        let modified = anchor.replace(old, &"0".repeat(64));
        write(&root, "virt02.anchor.tsv", modified.as_bytes());
        let index = original.replace(&hash(anchor.as_bytes()), &hash(modified.as_bytes()));
        write(&root, "index.tsv", index.as_bytes());
        args[2] = hash(index.as_bytes());
        assert_eq!(virt_inventory(&args).code, 4);
        for fake in [
            page.replace("incomplete", "verified"),
            page.replace("not_established", "confirmed"),
            page.replace(old, &"0".repeat(64)),
            format!("{page}OMIT_SENTINEL"),
        ] {
            assert_ne!(page, fake);
            write(&root, "virt02.html", fake.as_bytes());
            let a = anchor.replace(&hash(page.as_bytes()), &hash(fake.as_bytes()));
            write(&root, "virt02.anchor.tsv", a.as_bytes());
            let index = original.replace(&hash(anchor.as_bytes()), &hash(a.as_bytes()));
            write(&root, "index.tsv", index.as_bytes());
            args[2] = hash(index.as_bytes());
            let r = virt_inventory(&args);
            assert_eq!(r.code, 4);
            assert!(clean(&r.error.unwrap()));
        }
        assert!(!clean("lab_SECRET"));
        assert!(!clean("CaNaRy"));
    }
}
