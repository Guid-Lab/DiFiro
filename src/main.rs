#![forbid(unsafe_code)]
use difiro::interface::{Reply, preflight, session};
use difiro::{Error, Outcome, capture, custody, impact, report, verify};
use std::{fmt::Write, io::IsTerminal, path::Path, process::ExitCode};

fn run(a: &[String]) -> Reply<Outcome> {
    let mut report_sha256 = None;
    let report_manifest_sha256 = None;
    let mut report_error = None;
    const USAGE: &str = "difiro capture FILE PLAN NEW_FOLDER | copy-report PACKAGE MANIFEST_SHA256 (--html NEW.html | --check REPORT.html RECORD_SHA256) | verify FOLDER MANIFEST_SHA256 [REPORT.html] | record PACKAGE REGISTER SHA256 ENTRY.json | audit PACKAGE REGISTER SHA256 [REPORT.html] | modules | preflight SOURCE_DIR BATCH.json OUT [--limit-bytes N] [--only-module ID] | collect SOURCE_DIR BATCH.json OUT [--plan-sha256 HASH] [--limit-bytes N] [--stop-file PATH] | resume PREV_DIR PREV_SHA256 SOURCE_DIR OUT [--limit-bytes N] [--stop-file PATH] | check-resume DIR SHA256 PREV_DIR PREV_SHA256 | chain-issue DIR SHA DECLARATION.json NEW.chain.json | (chain-respond | chain-retry) DIR SHA ENTRY.chain.json ENTRY_SHA DECLARATION.json | chain-audit DIR SHA ENTRY.chain.json ENTRY_SHA [--response RESPONSE_SHA] [--roles ROLE.json ROLES_SHA] [--time TIME.json TIME_SHA] [--html NEW.html | --check REPORT.html RECORD_SHA] | recover DIR PLAN_SHA256 [--html NEW.html | --check REPORT.html RECORD_SHA256] | register DIR SHA256 NEW.ref.json | review DIR SHA256_OR_SHA256@FILE.ref.json [REPORT.html] [--filter 6,tcp,443,*|pid=88|name=Lab.exe|prefix=Lab|hide-publisher=*|compare=BEFORE,AFTER] | check-report DIR SHA256_OR_SHA256@FILE.ref.json REPORT.html RECORD_SHA256 | export-case DIR SHA256 REPORT.jsonld | check-case DIR SHA256 REPORT.jsonld RECORD_SHA256 | view DIR SHA256 [connections|processes [NEW.tsv] [--filter 6,tcp,443,*|pid=88|name=Lab.exe|prefix=Lab]] | control DIR SHA256 | tree-plan FOLDER NEW_PLAN.json [--include MASKS] [--exclude-file PATTERNS] [--exclude-dir PATTERNS] | ((raw-bounds | del-compare | del-pairs | del-metadata | img-layout | hib-inspect | vss-list | vss-paths | vss-versions | mft-file | mft-times | mft-names | mft-i30 | mft-usn | mft-changes | mft-logfile | mft-transactions) IMAGE.img START_B LENGTH_B | del-fragment IMAGE.img 0 6656 OVERWRITE_MASK_0_7 | img-fault IMAGE.img 0 LENGTH_B SECTOR_FROM_ZERO | img-plan IMAGE.img 0 LENGTH_B SEGMENT_B RESERVE_B AVAILABLE_B | img-stop IMAGE.img 0 LENGTH_B SEGMENT_B RESERVE_B AVAILABLE_B PART_COUNT (requires --html or --check) | img-split IMAGE.img 0 LENGTH_B SEGMENT_B RESERVE_B AVAILABLE_B (requires --html or --check) | mft-export IMAGE.img START_B LENGTH_B RECORD_SIZE_B | mft-rename IMAGE.img FILE_START_B FILE_LENGTH_B USN_START_B USN_LENGTH_B | mft-sds IMAGE.img START_B LENGTH_B SDS_START_B SDS_LENGTH_B | time-download IMAGE.img START_B LENGTH_B RECORD_SIZE_B RECORD SEQUENCE HISTORY PF_OR_- | mft-paths IMAGE.img START_B LENGTH_B RECORD_SIZE_B RECORD SEQUENCE | raw-regf IMAGE.img START_B LENGTH_B RANGE_SHA256 | (raw-geometry | mft-boot) IMAGE.img START_B LENGTH_B SECTOR_B CLUSTER_B | raw-path IMAGE.img START_B LENGTH_B SECTOR_B CLUSTER_B FOLDER/FILE | (raw-reference | raw-resident | raw-runs | raw-list | raw-streams | mft-sizes) IMAGE.img START_B LENGTH_B SECTOR_B CLUSTER_B FOLDER/FILE RECORD SEQUENCE) [--html NEW.html | --check REPORT.html REPORT_SHA256] | hive-header HIVE_COPY | hive-cells HIVE_COPY [--cells] | hive-keys HIVE_COPY [--keys] | hive-values HIVE_COPY [--values] | hive-logs HIVE_COPY [LOG ...] | hive-replay HIVE_COPY NEW_DERIVATIVE [LOG ...] | hive-deleted HIVE_COPY [--records] | hive-search [--key|--value] [--path PATTERN] PATTERN HIVE_COPY [HIVE_COPY ...] | hive-query RULES.json HIVE_COPY [HIVE_COPY ...] | hive-query-check RULES.json | hive-services SYSTEM_COPY [DFRN0010_FRAME] | hive-apps HIVE_COPY [HIVE_COPY ...] | am-layout AMCACHE_COPY | am-old-files AMCACHE_COPY | am-apps AMCACHE_COPY | am-files AMCACHE_COPY | am-links AMCACHE_COPY | am-drivers AMCACHE_COPY | am-times AMCACHE_COPY | am-databases COPIES_FOLDER | lnk-info LNK_FILE [--code-page 1250|1252] | ((usb-instances | usb-times | usb-volumes) SYSTEM_COPY | usb-profile SYSTEM_COPY NTUSER_COPY | usb-traces SYSTEM_COPY EVTX_OR_- LNK_OR_- | usb-timeline SYSTEM_COPY NTUSER_COPY JL_FILE LNK_FILE) [--html NEW.html | --check REPORT.html REPORT_SHA256] | (sb-sources | sb-mru | sb-tree | sb-items | sb-slots | sb-paths | sb-times) PROFILE NTUSER_COPY USRCLASS_COPY [--html NEW.html | --check REPORT.html REPORT_SHA256] | jl-kind JUMP_LIST_FILE | jl-streams JUMP_LIST_FILE [--sectors] | jl-destlist JUMP_LIST_FILE | jl-links JUMP_LIST_FILE | jl-ref JUMP_LIST_FILE REFERENCE | jl-app JUMP_LIST_FILE [--map MAP.json] | jl-appids [--map MAP.json] | pf-open PREFETCH_FILE | pf-info PREFETCH_FILE | pf-info --layouts | pf-info --compat | pf-list FILE_OR_FOLDER [...] | ev-header EVTX_FILE | ev-chunks EVTX_FILE [--chunks] | ev-records EVTX_FILE [--records] | ev-xml EVTX_FILE [--records] | ev-events EVTX_FILE [--records] | ev-scriptblocks EVTX_FILE [--parts] [--redact RULES.json] | ev-accounts EVTX_FILE [--all] | indicator-account PACKAGE MANIFEST_SHA256 LIST.json --at-unix SECONDS [--buffer-bytes N] [--html NEW.html | --check REPORT.html SHA256] | indicator-score PACKAGE MANIFEST_SHA256 COPY [--at-unix SECONDS] [--buffer-bytes N] [--html NEW.html | --check REPORT.html SHA256] | indicator-text PACKAGE MANIFEST_SHA256 COPY RULE_ID [--buffer-bytes N] [--html NEW.html | --check REPORT.html SHA256] | indicator-compare PACKAGE MANIFEST_SHA256 COPY [--html NEW.html | --check REPORT.html SHA256] | indicator-save RULES.json EXCEPTIONS.json NEW_FOLDER | indicator-restore FOLDER MANIFEST_SHA256 | indicator-edit RULES.json SHA256 VERSION RULE_ID VALUE NEW.json | indicator-check RULES.json [--html NEW.html | --check REPORT.html SHA256] | ev-rules RULES.json | ev-match EVTX_FILE RULES.json [--all] | ev-window EVTX_FILE FROM TO [--records] | ev-report EVTX_FILE RULES.json NEW_REPORT.html | ev-plan FROM TO CHANNEL [CHANNEL ...] | ev-pair ORIGINAL_COPY EXPORT [--all] | acc-live | acc-profiles SOFTWARE_COPY [--live-accounts] | acc-state SECURITY_EVTX_COPY (--live-accounts | --accounts ACC_LIVE.json) | ese-header DATABASE_COPY [COMPANION_FOLDER] | ese-tables DATABASE_COPY [EXPECTED.json] | srum-ids DATABASE_COPY | srum-net DATABASE_COPY [--rows] | srum-app DATABASE_COPY [--rows] | srum-energy DATABASE_COPY [--rows] | srum-agg DATABASE_COPY [--per record|hour|day] | srum-iface DATABASE_COPY [--system SYSTEM_COPY] [--software SOFTWARE_COPY] | scope PROFILE.json [quick|incident|full] [--html NEW.html | --check REPORT.html SHA256 | --bind PROFILES_SHA256 PLAN PLAN_SHA256 NEW_PLAN] | timeline PACKAGE MANIFEST_SHA256 [--with PACKAGE MANIFEST_SHA256] [--chain SESSION INDEX_SHA ENTRY.chain.json ENTRY_SHA [--response RESPONSE_SHA]] [--filter stream=NAME,role=ROLE] [--html NEW.html | --check REPORT.html REPORT_SHA256] | virt-disk-id FILE.vhdx NEW.tsv RANGE.tsv RANGE_SHA256 | (virt-service | virt-features | virt-programs | virt-process | virt-wsl-profile) NEW.tsv RANGE.tsv RANGE_SHA256 | virt-inventory (LIST.tsv|History|FILE_LIST|REGISTRATIONS.tsv|RECORD.tsv|PROFILE.tsv|LAB_RECORD.tsv|LOCATIONS.tsv|DISKS.tsv) SUMS RANGES RANGES_SUMS (list separator in quotes: |, History and client range at the end, WSL: measurement or measurement|measurement from disk-id.tsv, all profiles from wsl-native.tsv, profile|record|locations|disks from wsl.tsv|disks.tsv, Hyper-V: objects|files from hyperv.tsv or base.vhdx|child.vhdx from vhdx.tsv or 1–8 copies of VMCX and VHDX/AVHDX from vmcx.tsv or 1–4 Worker-Admin EVTX copies from worker.tsv or VMCX copies|Worker-Admin EVTX copies from vmcx.tsv|worker.tsv or objects|files|map|base|child from hyperv.tsv|vhdx.tsv, Sandbox: a .wsb copy or left.wsb|right.wsb from sandbox.tsv or copy.wsb|1–4 Worker-Admin EVTX copies from sandbox.tsv|worker.tsv, VMware: configurations|history from vmware.tsv or configurations|history|VMX excerpt from vmware.tsv|vmx.tsv, VirtualBox: VirtualBox.xml|Lab.vbox|VDI.tsv[|VDI prefix 472 B] from virtualbox.tsv or 1–8 copies of VirtualBox.xml, .vbox and VDI from vbox-native.tsv, QEMU: processes|links|QCOW2 v2/v3 fragments[|observation.tsv] from qemu.tsv or 1–8 QCOW2 copies and a process list from qcow-native.tsv, network configurations|events from network.tsv or VMCX and EVTX System copies from vmswitch.tsv, archive|current chronology from timeline.tsv, set index.tsv from virt-set.tsv) [--html NEW.html | --check REPORT.html REPORT_SHA256] | cloud-state ATTRIBUTES:TAG:SIZE:LOCAL[,SECOND_OBSERVATION] [--compare COPY.eml FILE_COPY_OR_-] [--html NEW.html | --check REPORT.html REPORT_SHA256] | mail-headers (COPY.{eml,pst,ost,msg,mbox} | FOLDER.maildir | (COPY.{mbox,maildir,ntuser,software,tbp,bav} | addon-rules.json | extensions.json | manifest.json | AppxManifest.xml | emclient.appinstaller) --store COPY_OR_LIST_SHA256 PROFILE.json PROFILE_SHA256 | PACKAGE (--outlook|--profile) MANIFEST_SHA256 PROFILE.json PROFILE_SHA256) [--html NEW.html | --check REPORT.html REPORT_SHA256] | web-db DATABASE_COPY | web-profile [--rules RULES.json] [--mail HOSTS.json] PROFILE_FOLDER [PROFILE_FOLDER ...] [--html NEW.html | --check REPORT.html REPORT_SHA256] | web-visits PROFILE_FOLDER [PROFILE_FOLDER ...] | web-downloads PROFILE_FOLDER [PROFILE_FOLDER ...] | web-link SESSION INDEX_SHA256 PROFILE_FOLDER [PROFILE_FOLDER ...] | web-columns [--rules RULES.json] [--rows] PROFILE_FOLDER [PROFILE_FOLDER ...] | web-canary CANARIES.txt TARGET [TARGET ...] | web-cookies [--rules RULES.json] PROFILE_FOLDER [PROFILE_FOLDER ...] | web-logins [--rules RULES.json] PROFILE_FOLDER [PROFILE_FOLDER ...] | web-secret-sums PROFILE_FOLDER [PROFILE_FOLDER ...] NEW_MANIFEST.json | web-secret-check MANIFEST.json MANIFEST_SHA256 | web-sources PROFILE_FOLDER [PROFILE_FOLDER ...] | ps-history HISTORY_FILE [--lines] [--redact RULES.json] | ps-link HISTORY_FILE EVTX_FILE [EVTX_FILE ...] [--redact RULES.json] | mem-modules MODEL.json | mem-map IMAGE.json | mem-view IMAGE.json PHYSICAL_ADDRESS LENGTH | mem-profile IMAGE.json PROFILE.json | mem-procs IMAGE.json PROFILE.json | mem-times IMAGE.json PROFILE.json | mem-export IMAGE.json PROFILE.json NEW_FOLDER | vol-symbols IMAGE.json SYMBOLS.json | vol-dtb IMAGE.json | vol-translate IMAGE.json ADDRESS [ADDRESS ...] [--dtb ADDRESS] | vol-procs IMAGE.json SYMBOLS.json [--pid N ...] | vol-compare IMAGE.json PROFILE.json SYMBOLS.json | mem-report IMAGE.json PROFILE.json NEW_REPORT.html [--symbols SYMBOLS.json] | hh-scan MODEL.json [--images FOLDER] [--pid N ...] | hh-compare MODEL.json --images FOLDER [--pid N ...] | hh-report MODEL.json NEW_REPORT.html --images FOLDER [--pid N ...] | hh-eval MODEL.json LABELS.json --images FOLDER [--pid N ...] [--report NEW_REPORT.html] | evidence plan | evidence collect [--profile ID] [--categories ID,ID] [--case TEXT] [--operator TEXT] [--folder DIR] [--originals on|off] | evidence check SESSION_DIR SHA256 | live (CATEGORY | modules PID) | table (live | SESSION_DIR SHA256) CATEGORY[/TABLE] [--sort COLUMN[:desc]] [--filter TEXT] [--tsv] | bytes-save FILE OFFSET LENGTH NEW_FILE | deleted-save DRIVE ENTRY-SEQUENCE NEW_FILE [--stream NAME] | recycled-save ITEM NEW_FILE | carved-save PLACE OFFSET SIGNATURE NEW_FILE [--set FILE|FOLDER] [--sha256 SHA256] | signatures-save NEW_FILE | ruleset add FILE|FOLDER|ZIP [--name NAME] [--version VERSION] [--source TEXT] [--sha256 SHA256] [--store FOLDER] | ruleset use ID VERSION [--store FOLDER] | ruleset update [--automatic on|off] [--store FOLDER] | station | notices";
    let result = match a {
        [cmd, src, plan, dir] if cmd == "capture" => {
            capture(Path::new(src), Path::new(plan), Path::new(dir))
        }
        [cmd, package, dir, head, input] if cmd == "record" => {
            custody::record(Path::new(package), Path::new(dir), head, Path::new(input))
        }
        [cmd, package, dir, tail @ ..] if cmd == "audit" && tail.len() <= 2 => {
            let head = tail.first().map_or("", String::as_str);
            let dir = Path::new(dir);
            let r = custody::audit(Path::new(package), dir, head);
            if let Some(out) = tail.get(1) {
                match report::save(Path::new(out), dir, &r, head, Some(Path::new(package))) {
                    Ok(h) => report_sha256 = Some(h),
                    Err(e) => report_error = Some(e.to_string()),
                }
            }
            r
        }
        [cmd, dir, tail @ ..] if cmd == "verify" && tail.len() <= 2 => {
            let anchor = tail.first().map_or("", String::as_str);
            let dir = Path::new(dir);
            let r = verify(dir, anchor);
            if let Some(out) = tail.get(1) {
                match report::save(Path::new(out), dir, &r, anchor, None) {
                    Ok(h) => report_sha256 = Some(h),
                    Err(e) => report_error = Some(e.to_string()),
                }
            }
            r
        }
        _ => {
            return Reply {
                status: "usage",
                code: 64,
                error: Some(USAGE.into()),
                result: None,
                report_sha256,
                report_manifest_sha256,
                report_note: None,
                report_error,
            };
        }
    };
    let (status, code) = match &result {
        Ok(_) if report_error.is_some() => ("report_error", 3),
        Ok(x) if matches!(x.scope, "copied_unanchored" | "bytes_unanchored") => (x.scope, 2),
        Ok(x) if x.scope == "ledger_updated_unanchored" => (x.scope, 2),
        Ok(x)
            if matches!(
                x.scope,
                "ledger_matches_reference_only" | "matches_reference_only"
            ) =>
        {
            (x.scope, 0)
        }
        Ok(x) => (x.scope, 6),
        Err(Error::SpaceUnknown(_)) => ("space_unknown", 9),
        Err(Error::NoSpace(_)) => ("insufficient_space", 8),
        Err(Error::MissingAnchor) => ("missing_reference", 2),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(Error::Invalid(_) | Error::Stopped(..)) => ("rejected", 4),
    };
    let error = result.as_ref().err().map(ToString::to_string);
    Reply {
        status,
        code,
        result: result.ok(),
        error,
        report_sha256,
        report_manifest_sha256,
        report_note: None,
        report_error,
    }
}

// Only transform serialized replies. Non-ASCII characters in JSON occur
// inside strings. RFC 8259 §7 uses UTF-16 pairs for supplementary scalars.
fn pipe_json(json: String) -> String {
    if json.is_ascii() {
        return json;
    }
    let mut out = String::with_capacity(json.len());
    for unit in json.encode_utf16() {
        if unit < 128 {
            out.push(unit as u8 as char);
        } else {
            write!(out, "\\u{unit:04x}").expect("write to String");
        }
    }
    out
}

fn emit<T: serde::Serialize>(reply: Reply<T>) -> ExitCode {
    let json = serde_json::to_string(&reply).expect("serializable fields");
    if std::io::stdout().is_terminal() {
        println!("{json}");
    } else {
        println!("{}", pipe_json(json));
    }
    ExitCode::from(reply.code)
}

fn main() -> ExitCode {
    let Ok(a) = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<std::result::Result<Vec<_>, _>>()
    else {
        eprintln!("Arguments must be UTF-8");
        return ExitCode::from(64);
    };
    #[cfg(target_os = "linux")]
    if let Err(e) = difiro_disk_space::report_file_limit_errors() {
        let reply = Reply::<()> {
            status: "io_error",
            code: 3,
            result: None,
            error: Some(e.to_string()),
            report_sha256: None,
            report_manifest_sha256: None,
            report_note: None,
            report_error: None,
        };
        return emit(reply);
    }
    if cfg!(windows)
        && matches!(
            a.first().map(String::as_str),
            Some("preflight" | "collect" | "resume" | "capture")
        )
        && let Some(warning) = difiro::rights::Rights::current().warning()
    {
        // JSON on stdout keeps its form. A closed stderr must not stop the work.
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "WARNING. {warning} To avoid this, run the terminal as administrator."
        );
    }
    if a.first().is_some_and(|s| s == "preflight") {
        let r = preflight(&a);
        return emit(r);
    }
    if a.first().is_some_and(|s| {
        matches!(
            s.as_str(),
            "chain-issue" | "chain-audit" | "chain-retry" | "chain-respond"
        )
    }) {
        return emit(difiro::interface::chain(&a));
    }
    if a.first().is_some_and(|s| s == "recover") {
        return emit(difiro::interface::recover(&a));
    }
    if a == ["modules"] {
        let reply = Reply {
            status: "modules",
            code: 0,
            result: Some(impact::catalog()),
            error: None,
            report_sha256: None,
            report_manifest_sha256: None,
            report_note: None,
            report_error: None,
        };
        return emit(reply);
    }
    if matches!(
        a.first().map(String::as_str),
        Some(
            "collect"
                | "resume"
                | "check-resume"
                | "register"
                | "review"
                | "check-report"
                | "export-case"
                | "check-case",
        )
    ) {
        let reply = session(&a);
        return emit(reply);
    }
    if a.first().is_some_and(|s| s == "view") && a.len() == 3 {
        return emit(difiro::interface::catalog(&a));
    }
    if a.first().is_some_and(|s| s == "view") {
        return emit(difiro::interface::view(&a));
    }
    if a.first().is_some_and(|s| s == "control") {
        return emit(difiro::interface::control(&a));
    }
    if a.first().is_some_and(|s| s == "tree-plan") {
        return emit(difiro::interface::tree_plan(&a));
    }
    if a.first().is_some_and(|s| s == "hive-header") {
        return emit(difiro::interface::hive_header(&a));
    }
    if a.first().is_some_and(|s| s == "hive-cells") {
        return emit(difiro::interface::hive_cells(&a));
    }
    if a.first().is_some_and(|s| {
        matches!(
            s.as_str(),
            "sb-sources" | "sb-mru" | "sb-tree" | "sb-items" | "sb-slots" | "sb-paths" | "sb-times"
        )
    }) {
        return emit(difiro::interface::sb::sources(&a));
    }
    if a.first().is_some_and(|s| {
        matches!(
            s.as_str(),
            "usb-instances"
                | "usb-times"
                | "usb-volumes"
                | "usb-profile"
                | "usb-traces"
                | "usb-timeline"
        )
    }) {
        return emit(difiro::interface::usb::instances(&a));
    }
    if a.first().is_some_and(|s| {
        matches!(
            s.as_str(),
            "raw-bounds"
                | "img-layout"
                | "img-plan"
                | "img-split"
                | "img-stop"
                | "del-compare"
                | "del-pairs"
                | "del-metadata"
                | "del-fragment"
                | "img-fault"
                | "hib-inspect"
                | "vss-list"
                | "vss-paths"
                | "vss-versions"
                | "raw-regf"
                | "mft-file"
                | "mft-times"
                | "mft-names"
                | "mft-rename"
                | "mft-sds"
                | "mft-i30"
                | "mft-usn"
                | "mft-logfile"
                | "mft-export"
                | "mft-transactions"
                | "mft-changes"
                | "time-download"
                | "mft-paths"
                | "mft-boot"
                | "raw-geometry"
                | "raw-path"
                | "raw-reference"
                | "raw-resident"
                | "mft-sizes"
                | "raw-runs"
                | "raw-list"
                | "raw-streams"
        )
    }) {
        return emit(difiro::interface::raw::inspect(&a));
    }
    if a.first().is_some_and(|s| s == "hive-keys") {
        return emit(difiro::interface::hive_keys(&a));
    }
    if a.first().is_some_and(|s| s == "hive-values") {
        return emit(difiro::interface::hive_values(&a));
    }
    if a.first().is_some_and(|s| s == "hive-logs") {
        return emit(difiro::interface::hive_logs(&a));
    }
    if a.first().is_some_and(|s| s == "hive-replay") {
        return emit(difiro::interface::hive_replay(&a));
    }
    if a.first().is_some_and(|s| s == "hive-deleted") {
        return emit(difiro::interface::hive_deleted(&a));
    }
    if a.first().is_some_and(|s| s == "hive-search") {
        return emit(difiro::interface::hive_search(&a));
    }
    if a.first().is_some_and(|s| s == "hive-query") {
        return emit(difiro::interface::hive_query(&a));
    }
    if a.first().is_some_and(|s| s == "hive-query-check") {
        return emit(difiro::interface::hive_query_check(&a));
    }
    if a.first().is_some_and(|s| s == "hive-services") {
        return emit(difiro::interface::hive_services(&a));
    }
    if a.first().is_some_and(|s| s == "hive-apps") {
        return emit(difiro::interface::hive_apps(&a));
    }
    if a.first().is_some_and(|s| s == "am-layout") {
        return emit(difiro::interface::am_layout(&a));
    }
    if a.first().is_some_and(|s| s == "am-old-files") {
        return emit(difiro::interface::am_old_files(&a));
    }
    if a.first().is_some_and(|s| s == "am-apps") {
        return emit(difiro::interface::am_apps(&a));
    }
    if a.first().is_some_and(|s| s == "am-files") {
        return emit(difiro::interface::am_files(&a));
    }
    if a.first().is_some_and(|s| s == "am-links") {
        return emit(difiro::interface::am_links(&a));
    }
    if a.first().is_some_and(|s| s == "am-drivers") {
        return emit(difiro::interface::am_drivers(&a));
    }
    if a.first().is_some_and(|s| s == "am-times") {
        return emit(difiro::interface::am_times(&a));
    }
    if a.first().is_some_and(|s| s == "lnk-info") {
        return emit(difiro::interface::lnk_info(&a));
    }
    if a.first().is_some_and(|s| s == "jl-links") {
        return emit(difiro::interface::jl_links(&a));
    }
    if a.first().is_some_and(|s| s == "jl-app") {
        return emit(difiro::interface::jl_app(&a));
    }
    if a.first().is_some_and(|s| s == "jl-appids") {
        return emit(difiro::interface::jl_appids(&a));
    }
    if a.first().is_some_and(|s| s == "jl-ref") {
        return emit(difiro::interface::jl_ref(&a));
    }
    if a.first().is_some_and(|s| s == "jl-destlist") {
        return emit(difiro::interface::jl_destlist(&a));
    }
    if a.first().is_some_and(|s| s == "jl-kind") {
        return emit(difiro::interface::jl_kind(&a));
    }
    if a.first().is_some_and(|s| s == "jl-streams") {
        return emit(difiro::interface::jl_streams(&a));
    }
    if a.first().is_some_and(|s| s == "am-databases") {
        return emit(difiro::interface::am_databases(&a));
    }
    if a.first().is_some_and(|s| s == "pf-open") {
        return emit(difiro::interface::pf_open(&a));
    }
    if a.first().is_some_and(|s| s == "pf-info") {
        return emit(difiro::interface::pf_info(&a));
    }
    if a.first().is_some_and(|s| s == "pf-list") {
        return emit(difiro::interface::pf_list(&a));
    }
    if a.first().is_some_and(|s| s == "ese-header") {
        return emit(difiro::interface::ese_header(&a));
    }
    if a.first().is_some_and(|s| s == "ese-tables") {
        return emit(difiro::interface::ese_tables(&a));
    }
    if a.first().is_some_and(|s| s == "web-db") {
        return emit(difiro::interface::web_db(&a));
    }
    if a.first().is_some_and(|s| s == "copy-report") {
        return emit(difiro::interface::copy_report(&a));
    }
    if a.first().is_some_and(|s| s == "scope") {
        return emit(difiro::interface::scope(&a));
    }
    if a.first().is_some_and(|s| s == "timeline") {
        return emit(difiro::interface::chronology(&a));
    }
    if a.first().is_some_and(|s| {
        matches!(
            s.as_str(),
            "virt-disk-id"
                | "virt-service"
                | "virt-features"
                | "virt-programs"
                | "virt-process"
                | "virt-wsl-profile"
        )
    }) {
        return emit(difiro::interface::virt_service(&a));
    }
    if a.first().is_some_and(|s| s == "virt-inventory") {
        return emit(difiro::interface::virt_inventory(&a));
    }
    if a.first().is_some_and(|s| s == "cloud-state") {
        return emit(difiro::interface::cloud_state(&a));
    }
    if a.first().is_some_and(|s| s == "mail-headers") {
        return emit(difiro::interface::mail_headers(&a));
    }
    if a.first().is_some_and(|s| s == "web-profile") {
        return emit(difiro::interface::web_profile(&a));
    }
    if a.first().is_some_and(|s| s == "web-visits") {
        return emit(difiro::interface::web_visits(&a));
    }
    if a.first().is_some_and(|s| s == "web-downloads") {
        return emit(difiro::interface::web_downloads(&a));
    }
    if a.first().is_some_and(|s| s == "web-columns") {
        return emit(difiro::interface::web_columns(&a));
    }
    if a.first().is_some_and(|s| s == "web-canary") {
        return emit(difiro::interface::web_canary(&a));
    }
    if a.first().is_some_and(|s| s == "web-cookies") {
        return emit(difiro::interface::web_cookies(&a));
    }
    if a.first().is_some_and(|s| s == "web-logins") {
        return emit(difiro::interface::web_logins(&a));
    }
    if a.first().is_some_and(|s| s == "web-secret-sums") {
        return emit(difiro::interface::web_secret_sums(&a));
    }
    if a.first().is_some_and(|s| s == "web-secret-check") {
        return emit(difiro::interface::web_secret_check(&a));
    }
    if a.first().is_some_and(|s| s == "ps-history") {
        return emit(difiro::interface::ps_history(&a));
    }
    if a.first().is_some_and(|s| s == "ps-link") {
        return emit(difiro::interface::ps_link(&a));
    }
    if a.first().is_some_and(|s| s == "web-sources") {
        return emit(difiro::interface::web_sources(&a));
    }
    if a.first().is_some_and(|s| s == "web-link") {
        return emit(difiro::interface::web_link(&a));
    }
    if a.first().is_some_and(|s| s == "srum-ids") {
        return emit(difiro::interface::srum_ids(&a));
    }
    if a.first().is_some_and(|s| s == "srum-net") {
        return emit(difiro::interface::srum_net(&a));
    }
    if a.first().is_some_and(|s| s == "srum-app") {
        return emit(difiro::interface::srum_app(&a));
    }
    if a.first().is_some_and(|s| s == "srum-energy") {
        return emit(difiro::interface::srum_energy(&a));
    }
    if a.first().is_some_and(|s| s == "srum-agg") {
        return emit(difiro::interface::srum_agg(&a));
    }
    if a.first().is_some_and(|s| s == "srum-iface") {
        return emit(difiro::interface::srum_iface(&a));
    }
    if a.first().is_some_and(|s| s == "ev-header") {
        return emit(difiro::interface::ev_header(&a));
    }
    if a.first().is_some_and(|s| s == "ev-chunks") {
        return emit(difiro::interface::ev_chunks(&a));
    }
    if a.first().is_some_and(|s| s == "ev-records") {
        return emit(difiro::interface::ev_records(&a));
    }
    if a.first().is_some_and(|s| s == "ev-xml") {
        return emit(difiro::interface::ev_xml(&a));
    }
    if a.first().is_some_and(|s| s == "ev-events") {
        return emit(difiro::interface::ev_events(&a));
    }
    if a.first().is_some_and(|s| s == "ev-scriptblocks") {
        return emit(difiro::interface::ev_scriptblocks(&a));
    }
    if a.first().is_some_and(|s| s == "ev-accounts") {
        return emit(difiro::interface::ev_accounts(&a));
    }
    if matches!(
        a.first().map(String::as_str),
        Some("indicator-save" | "indicator-restore")
    ) {
        return emit(difiro::interface::indicator_archive(&a));
    }
    if a.first().is_some_and(|s| s == "indicator-account") {
        return emit(difiro::interface::indicator_account(&a));
    }
    if a.first().is_some_and(|s| s == "indicator-score") {
        return emit(difiro::interface::indicator_score(&a));
    }
    if a.first().is_some_and(|s| s == "indicator-text") {
        return emit(difiro::interface::indicator_text(&a));
    }
    if a.first().is_some_and(|s| s == "indicator-compare") {
        return emit(difiro::interface::indicator_compare(&a));
    }
    if a.first().is_some_and(|s| s == "indicator-edit") {
        return emit(difiro::interface::indicator_edit(&a));
    }
    if a.first().is_some_and(|s| s == "indicator-check") {
        return emit(difiro::interface::indicator_check(&a));
    }
    if a.first().is_some_and(|s| s == "ev-rules") {
        return emit(difiro::interface::ev_rules(&a));
    }
    if a.first().is_some_and(|s| s == "ev-match") {
        return emit(difiro::interface::ev_match(&a));
    }
    if a.first().is_some_and(|s| s == "ev-window") {
        return emit(difiro::interface::ev_window(&a));
    }
    if a.first().is_some_and(|s| s == "ev-report") {
        return emit(difiro::interface::ev_report(&a));
    }
    if a.first().is_some_and(|s| s == "ev-plan") {
        return emit(difiro::interface::ev_plan(&a));
    }
    if a.first().is_some_and(|s| s == "acc-live") {
        return emit(difiro::interface::acc_live(&a));
    }
    if a.first().is_some_and(|s| s == "cred-files") {
        return emit(difiro::interface::cred_files(&a));
    }
    if a.first().is_some_and(|s| s == "cred-header") {
        return emit(difiro::interface::cred_header(&a));
    }
    if a.first().is_some_and(|s| s == "live") {
        return emit(difiro::interface::live(&a));
    }
    if a.first().is_some_and(|s| s == "evidence") {
        return emit(difiro::interface::evidence(&a));
    }
    if a.first().is_some_and(|s| s == "table") {
        let reply = difiro::interface::table(&a);
        if let Some(text) = reply.result.as_ref().and_then(|t| t.tsv.as_deref()) {
            print!("{text}");
            return std::process::ExitCode::from(reply.code);
        }
        return emit(reply);
    }
    if a.first().is_some_and(|s| s == "ruleset") {
        return emit(difiro::interface::ruleset(&a));
    }
    if a.first().is_some_and(|s| s == "bytes-save") {
        return emit(difiro::interface::bytes_save(&a));
    }
    if a.first().is_some_and(|s| s == "command-line") {
        return emit(difiro::interface::command_line(&a));
    }
    if a.first().is_some_and(|s| s == "hash-lookup") {
        return emit(difiro::interface::hash_lookup(&a));
    }
    if a.first().is_some_and(|s| s == "memory-dump") {
        return emit(difiro::interface::memory_dump(&a));
    }
    if a.first()
        .is_some_and(|s| s == "deleted-save" || s == "recycled-save")
    {
        return emit(difiro::interface::deleted_save(&a));
    }
    if a.first()
        .is_some_and(|s| s == "carved-save" || s == "signatures-save")
    {
        return emit(difiro::interface::carved_save(&a));
    }
    if a.first().is_some_and(|s| s == "cred-live") {
        return emit(difiro::interface::cred_live(&a));
    }
    if a.first().is_some_and(|s| s == "cred-window") {
        return emit(difiro::interface::cred_window(&a));
    }
    if a.first()
        .is_some_and(|s| s == "cred-decrypt" || s == "cred-export")
    {
        return emit(difiro::interface::cred_refuse(&a));
    }
    if a.first().is_some_and(|s| s == "acc-profiles") {
        return emit(difiro::interface::acc_profiles(&a));
    }
    if a.first().is_some_and(|s| s == "mem-map") {
        return emit(difiro::interface::mem_map(&a));
    }
    if a.first().is_some_and(|s| s == "mem-view") {
        return emit(difiro::interface::mem_view(&a));
    }
    if a.first().is_some_and(|s| s == "mem-profile") {
        return emit(difiro::interface::mem_profile(&a));
    }
    if a.first().is_some_and(|s| s == "mem-procs") {
        return emit(difiro::interface::mem_procs(&a));
    }
    if a.first().is_some_and(|s| s == "mem-times") {
        return emit(difiro::interface::mem_times(&a));
    }
    if a.first().is_some_and(|s| s == "mem-export") {
        return emit(difiro::interface::mem_export(&a));
    }
    if a.first().is_some_and(|s| s == "vol-symbols") {
        return emit(difiro::interface::vol_symbols(&a));
    }
    if a.first().is_some_and(|s| s == "vol-dtb") {
        return emit(difiro::interface::vol_dtb(&a));
    }
    if a.first().is_some_and(|s| s == "vol-translate") {
        return emit(difiro::interface::vol_translate(&a));
    }
    if a.first().is_some_and(|s| s == "vol-procs") {
        return emit(difiro::interface::vol_procs(&a));
    }
    if a.first().is_some_and(|s| s == "vol-compare") {
        return emit(difiro::interface::vol_compare(&a));
    }
    if a.first().is_some_and(|s| s == "mem-report") {
        return emit(difiro::interface::mem_report(&a));
    }
    if a.first().is_some_and(|s| s == "mem-modules") {
        return emit(difiro::interface::mem_modules(&a));
    }
    if a.first().is_some_and(|s| s == "hh-scan") {
        return emit(difiro::interface::hh_scan(&a));
    }
    if a.first().is_some_and(|s| s == "hh-compare") {
        return emit(difiro::interface::hh_compare(&a));
    }
    if a.first().is_some_and(|s| s == "hh-report") {
        return emit(difiro::interface::hh_report(&a));
    }
    if a.first().is_some_and(|s| s == "hh-eval") {
        return emit(difiro::interface::hh_eval(&a));
    }
    if a.first().is_some_and(|s| s == "acc-state") {
        return emit(difiro::interface::acc_state(&a));
    }
    if a.first().is_some_and(|s| s == "ev-pair") {
        return emit(difiro::interface::ev_pair(&a));
    }
    if a.first().is_some_and(|s| s == "station") {
        return emit(difiro::interface::station(&a));
    }
    if a == ["notices"] {
        println!("{}", include_str!("../docs/biblioteki.md"));
        return ExitCode::SUCCESS;
    }
    emit(run(&a))
}

#[test]
fn redirected_json_preserves_unicode_escapes_and_integers() {
    let value = serde_json::json!({
        "Source": ["Zażółć gęślą jaźń", "👣", "o\u{301}", "\\u00f3 \"\n\t", "\u{2028}"],
        "clock": 1797382288980668801_u64,
        "max": u64::MAX,
        "missing": null
    });
    let text = pipe_json(value.to_string());
    assert!(text.is_ascii());
    assert!(text.contains(r"\ud83d\udc63"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text).unwrap(),
        value
    );
    assert_eq!(pipe_json(text.clone()), text);
}
