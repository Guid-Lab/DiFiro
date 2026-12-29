//! CLI and Win32 dialog share argument validation, errors and report checks.
use super::{Reply, usage_reply};
use crate::raw::{Analysis, BinMetadata, BinPairs, FileReference, Manifest, Mode, Reference, read};
use std::path::Path;

pub const USAGE: &str = "((raw-bounds | del-compare | del-pairs | del-metadata | img-layout | hib-inspect | vss-list | vss-paths | vss-versions | mft-file | mft-times | mft-names | mft-i30 | mft-usn | mft-changes | mft-logfile | mft-transactions) IMAGE.img START_B LENGTH_B | del-fragment IMAGE.img 0 6656 OVERWRITE_MASK_0_7 | img-fault IMAGE.img 0 LENGTH_B SECTOR_FROM_ZERO | img-plan IMAGE.img 0 LENGTH_B SEGMENT_B RESERVE_B AVAILABLE_B | img-stop IMAGE.img 0 LENGTH_B SEGMENT_B RESERVE_B AVAILABLE_B PART_COUNT (requires --html or --check) | img-split IMAGE.img 0 LENGTH_B SEGMENT_B RESERVE_B AVAILABLE_B (requires --html or --check) | mft-export IMAGE.img START_B LENGTH_B RECORD_SIZE_B | mft-rename IMAGE.img FILE_START_B FILE_LENGTH_B USN_START_B USN_LENGTH_B | mft-sds IMAGE.img START_B LENGTH_B SDS_START_B SDS_LENGTH_B | time-download IMAGE.img START_B LENGTH_B RECORD_SIZE_B RECORD SEQUENCE HISTORY PF_OR_- | mft-paths IMAGE.img START_B LENGTH_B RECORD_SIZE_B RECORD SEQUENCE | raw-regf IMAGE.img START_B LENGTH_B RANGE_SHA256 | (raw-geometry | mft-boot) IMAGE.img START_B LENGTH_B SECTOR_B CLUSTER_B | raw-path IMAGE.img START_B LENGTH_B SECTOR_B CLUSTER_B FOLDER/FILE | (raw-reference | raw-resident | raw-runs | raw-list | raw-streams | mft-sizes) IMAGE.img START_B LENGTH_B SECTOR_B CLUSTER_B FOLDER/FILE RECORD SEQUENCE) [--html NEW.html | --check REPORT.html REPORT_SHA256]";

fn number(s: &str) -> Option<u64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub fn inspect(args: &[String]) -> Reply<Manifest> {
    let mut reply = usage_reply(USAGE);
    let [cmd, image, offset, length, tail @ ..] = args else {
        return reply;
    };
    let valid =
        |s: &str| !s.trim().is_empty() && !s.starts_with("--") && !s.chars().any(char::is_control);
    if !valid(image) {
        return reply;
    }
    let (Some(offset), Some(length)) = (number(offset), number(length)) else {
        return reply;
    };
    let (reference, tail) = match (cmd.as_str(), tail) {
        (
            "raw-bounds" | "img-layout" | "img-plan" | "img-split" | "img-stop" | "del-compare"
            | "del-pairs" | "del-metadata" | "del-fragment" | "img-fault" | "hib-inspect"
            | "vss-list" | "vss-paths" | "vss-versions" | "mft-file" | "mft-times" | "mft-names"
            | "mft-rename" | "mft-sds" | "mft-i30" | "mft-usn" | "mft-logfile" | "mft-transactions"
            | "mft-changes" | "mft-export" | "time-download" | "mft-paths" | "raw-regf",
            tail,
        ) => (None, tail),
        (
            "mft-boot" | "raw-geometry" | "raw-path" | "raw-reference" | "raw-resident"
            | "raw-runs" | "raw-list" | "raw-streams" | "mft-sizes",
            [sector, cluster, rest @ ..],
        ) => {
            let (Some(sector_bytes), Some(cluster_bytes)) = (number(sector), number(cluster))
            else {
                return reply;
            };
            (
                Some(Reference {
                    sector_bytes,
                    cluster_bytes,
                }),
                rest,
            )
        }
        _ => return reply,
    };
    let (mut analysis, tail) = if matches!(
        cmd.as_str(),
        "raw-path"
            | "raw-reference"
            | "raw-resident"
            | "raw-runs"
            | "raw-list"
            | "raw-streams"
            | "mft-sizes"
    ) {
        let [target, rest @ ..] = tail else {
            return reply;
        };
        if !valid(target) {
            return reply;
        }
        let (expected, rest) = if cmd != "raw-path" {
            let [record, sequence, options @ ..] = rest else {
                return reply;
            };
            let Some(record) = number(record).filter(|&n| n < (1 << 48)) else {
                return reply;
            };
            let Some(sequence) = number(sequence)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&n| n != 0)
            else {
                return reply;
            };
            let r = FileReference { record, sequence };
            (
                if cmd == "mft-sizes" {
                    Mode::Sizes(r)
                } else if cmd == "raw-streams" {
                    Mode::Streams(r)
                } else if cmd == "raw-list" {
                    Mode::List(r)
                } else if cmd == "raw-runs" {
                    Mode::Runs(r)
                } else if cmd == "raw-resident" {
                    Mode::Resident(r)
                } else {
                    Mode::Reference(r)
                },
                options,
            )
        } else {
            (Mode::Path, rest)
        };
        (Analysis::Lookup(target, expected), rest)
    } else if cmd == "raw-regf" {
        let [sha, rest @ ..] = tail else { return reply };
        if !crate::digest(&sha.to_ascii_lowercase()) {
            return reply;
        }
        (Analysis::Regf(sha), rest)
    } else if cmd == "mft-export" {
        let [size, rest @ ..] = tail else {
            return reply;
        };
        let Some(n @ (1024 | 4096)) = number(size) else {
            return reply;
        };
        (Analysis::Export(n as usize), rest)
    } else if matches!(cmd.as_str(), "time-download" | "mft-paths") {
        let [size, record, sequence, rest @ ..] = tail else {
            return reply;
        };
        let (Some(size @ (1024 | 4096)), Some(record), Some(sequence)) = (
            number(size),
            number(record).filter(|&n| n < (1 << 48)),
            number(sequence)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&n| n != 0),
        ) else {
            return reply;
        };
        let target = FileReference { record, sequence };
        if cmd == "time-download" {
            let [history, pf, options @ ..] = rest else {
                return reply;
            };
            if !valid(history) || !valid(pf) {
                return reply;
            }
            (
                Analysis::Download(size as usize, target, history, pf),
                options,
            )
        } else {
            (Analysis::Paths(size as usize, target), rest)
        }
    } else if matches!(cmd.as_str(), "mft-sds" | "mft-rename") {
        let [start, len, rest @ ..] = tail else {
            return reply;
        };
        let (Some(start), Some(len)) = (number(start), number(len)) else {
            return reply;
        };
        (
            if cmd == "mft-rename" {
                Analysis::Rename(start, len)
            } else {
                Analysis::Sds(start, len)
            },
            rest,
        )
    } else if cmd == "mft-transactions" {
        (Analysis::Transactions, tail)
    } else if cmd == "mft-logfile" {
        (Analysis::LogFile, tail)
    } else if cmd == "mft-changes" {
        (Analysis::Changes, tail)
    } else if cmd == "mft-usn" {
        (Analysis::Usn, tail)
    } else if cmd == "mft-i30" {
        (Analysis::Index, tail)
    } else if cmd == "mft-names" {
        (Analysis::Names, tail)
    } else if cmd == "mft-times" {
        (Analysis::Times, tail)
    } else if matches!(cmd.as_str(), "img-plan" | "img-split" | "img-stop") {
        let [size, margin, budget, rest @ ..] = tail else {
            return reply;
        };
        let (Some(segment), Some(reserve), Some(available)) =
            (number(size), number(margin), number(budget))
        else {
            return reply;
        };
        let (stop_after, rest) = if cmd == "img-stop" {
            let [count, rest @ ..] = rest else {
                return reply;
            };
            let Some(n) = number(count) else { return reply };
            (Some(n), rest)
        } else {
            (None, rest)
        };
        (
            Analysis::ImgPlan {
                stop_after,
                segment,
                reserve,
                available,
                split: None,
            },
            rest,
        )
    } else if cmd == "del-compare" {
        (Analysis::DelCompare, tail)
    } else if cmd == "del-pairs" {
        (Analysis::DelPairs, tail)
    } else if cmd == "del-metadata" {
        (Analysis::DelMetadata, tail)
    } else if cmd == "del-fragment" {
        let [mask, rest @ ..] = tail else {
            return reply;
        };
        let Some(mask) = number(mask) else {
            return reply;
        };
        (Analysis::DelFragment(mask), rest)
    } else if cmd == "img-fault" {
        let [lba, rest @ ..] = tail else { return reply };
        let Some(lba) = number(lba) else { return reply };
        (Analysis::ImgFault(lba), rest)
    } else if cmd == "img-layout" {
        (Analysis::ImgLayout, tail)
    } else if cmd == "hib-inspect" {
        (Analysis::HibInspect, tail)
    } else if cmd == "vss-versions" {
        (Analysis::VssVersions, tail)
    } else if cmd == "vss-paths" {
        (Analysis::VssPaths, tail)
    } else if cmd == "vss-list" {
        (Analysis::VssList, tail)
    } else if cmd == "mft-file" {
        (Analysis::File, tail)
    } else if cmd == "mft-boot" {
        (Analysis::Boot, tail)
    } else {
        (Analysis::Range, tail)
    };
    let report = match tail {
        [] => None,
        [flag, path] if flag == "--html" && valid(path) => Some((path, None)),
        [flag, path, sha]
            if flag == "--check"
                && valid(path)
                && sha.len() == 64
                && sha.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Some((path, Some(sha.as_str())))
        }
        _ => return reply,
    };
    if matches!(cmd.as_str(), "img-split" | "img-stop") {
        let (Analysis::ImgPlan { split, .. }, Some((path, anchor))) = (&mut analysis, report)
        else {
            return reply;
        };
        *split = Some((Path::new(path), anchor.is_some()));
    }
    let result = match read(image, offset, length, reference, analysis) {
        Ok(m) => m,
        Err(e) => {
            (reply.status, reply.code) = if matches!(e, crate::Error::Io(_)) {
                ("io_error", 3)
            } else {
                ("rejected", 4)
            };
            reply.error = Some(e.to_string());
            return reply;
        }
    };
    reply.code = 0;
    reply.status = if let Some(c) = &result.recovery {
        if c.matches() {
            "recovery_matches"
        } else {
            reply.code = 4;
            "recovery_not_confirmed"
        }
    } else if let Some(pairs) = &result.bin_pairs {
        match pairs {
            BinPairs::Directory { paired, groups } if *paired == groups.len() => "bin_paired",
            BinPairs::Directory { .. } => {
                reply.code = 4;
                "unresolved_bin_entries"
            }
            BinPairs::Invalid { .. } => {
                reply.code = 4;
                "invalid_bin_directory"
            }
        }
    } else if let Some(bin) = &result.bin_metadata {
        match bin {
            BinMetadata::Decoded { .. } => "bin_metadata",
            BinMetadata::UnknownVersion { .. } => {
                reply.code = 4;
                "unknown_bin_version"
            }
            BinMetadata::Invalid { .. } => {
                reply.code = 4;
                "invalid_bin_metadata"
            }
        }
    } else if let Some(f) = &result.fragment {
        if f.missing_bytes == 0 {
            "fixture_fragment"
        } else {
            reply.code = 4;
            "incomplete_fragment"
        }
    } else if result.fault.is_some() {
        reply.code = 4;
        "incomplete_image"
    } else if result.segments.as_ref().is_some_and(|s| s.interrupted()) {
        reply.code = 4;
        "split_interrupted"
    } else if result.segments.is_some() {
        "segments_matched"
    } else if let Some(plan) = &result.plan {
        if plan.shortfall_bytes > 0 {
            reply.code = 4;
            "insufficient_budget"
        } else {
            "segments_planned"
        }
    } else if result.layout.is_some() {
        "layout_decoded"
    } else if result.hib.is_some() {
        "fixture_recognized"
    } else if let Some(vss) = &result.vss {
        let (status, code) = vss.status();
        reply.code = code;
        status
    } else if let Some(t) = &result.download {
        if t.issue.is_some() {
            reply.code = 4;
            "incomplete_comparison"
        } else {
            "compared"
        }
    } else if let Some(e) = &result.export {
        if e.unreadable == 0 {
            "headers_exported"
        } else {
            reply.code = 4;
            "incomplete_export"
        }
    } else if let Some(log) = &result.logfile {
        if let Some(tx) = &log.transactions {
            if tx.issue.is_none() {
                "transaction_links_checked"
            } else {
                reply.code = 4;
                "uncertain_transactions"
            }
        } else if log.complete() {
            "log_pages_checked"
        } else {
            reply.code = 4;
            "uncertain_log"
        }
    } else if let Some(r) = &result.rename {
        if r.issue.is_none() && r.matched_instance.is_some() {
            "rename_matched"
        } else {
            reply.code = 4;
            "unresolved_rename"
        }
    } else if let Some(j) = &result.journal {
        if result.schema == "difiro.mft-changes/1" {
            if j.changes_complete() {
                "usn_changes_decoded"
            } else {
                reply.code = 4;
                "incomplete_changes"
            }
        } else if j.complete() {
            "usn_layout_checked"
        } else {
            reply.code = 4;
            "incomplete_usn"
        }
    } else if let Some(paths) = &result.paths {
        if paths.complete() {
            "paths_decoded"
        } else {
            reply.code = 4;
            "uncertain_paths"
        }
    } else if let Some(segment) = &result.file_segment {
        if segment.issue.is_some() {
            reply.code = 4;
            "uncertain_record"
        } else if let Some(p) = &segment.protection {
            if p.matched_entry.is_some() && p.issue.is_none() {
                "security_id_matched"
            } else {
                reply.code = 4;
                "unresolved_security_id"
            }
        } else if let Some(index) = &segment.index {
            if index.issue.is_some() {
                reply.code = 4;
                "uncertain_index"
            } else {
                "index_decoded"
            }
        } else if let Some(names) = &segment.names {
            if names.issue.is_some() {
                reply.code = 4;
                "uncertain_names"
            } else {
                "names_decoded"
            }
        } else if let Some(times) = &segment.standard {
            if times.issue.is_some() {
                reply.code = 4;
                "uncertain_times"
            } else {
                "times_decoded"
            }
        } else {
            "header_decoded"
        }
    } else if result.record_size.is_some() {
        "record_size_decoded"
    } else if result.regf.is_some() {
        "regf_layout_matched"
    } else if result.has_sizes() {
        "sizes_checked"
    } else if result.has_streams() {
        "streams_checked"
    } else if let Some(list) = result.list() {
        if list.complete() {
            "list_checked"
        } else {
            reply.code = 4;
            "incomplete"
        }
    } else if result.compressed() {
        "compressed_checked"
    } else if result.sparse() {
        "sparse_checked"
    } else if result.has_runs() {
        "runs_checked"
    } else if result.has_resident() {
        "resident_extracted"
    } else if result.reference_matched() {
        "reference_matched"
    } else if result.lookup.is_some() {
        "path_matched"
    } else if result.geometry.is_some() {
        "geometry_matches"
    } else {
        "in_bounds"
    };
    reply.error = None;
    if let Some((path, anchor)) = report {
        match result.report(Path::new(path), anchor) {
            Ok((page, manifest)) => {
                reply.report_sha256 = Some(page);
                reply.report_manifest_sha256 = Some(manifest);
            }
            Err(e) => {
                reply.status = "report_error";
                reply.code = 4;
                reply.report_error = Some(e.to_string());
            }
        }
    }
    reply.result = Some(result);
    reply
}
pub fn headline(r: &Reply<Manifest>) -> &'static str {
    match r.status {
        "recovery_matches" => "DEL · full match in the mockup.",
        "recovery_not_confirmed" => "DEL · full match with the original not confirmed.",
        "bin_paired" => "DEL · Recycle Bin entries paired by names and sizes.",
        "unresolved_bin_entries" => "DEL · not all entries have an unambiguous pair.",
        "invalid_bin_directory" => "DEL · invalid Recycle Bin folder mockup.",
        "bin_metadata" => "DEL · Recycle Bin metadata read.",
        "unknown_bin_version" => "DEL · unknown Recycle Bin entry version.",
        "invalid_bin_metadata" => "DEL · invalid or incomplete Recycle Bin metadata.",
        "fixture_fragment" => "DEL · all sectors of the mockup reconstructed.",
        "incomplete_fragment" => "DEL · Partial result. Overwritten sectors are marked as gaps.",
        "incomplete_image" => "IMG · incomplete read simulation. Check the map of missing areas.",
        "split_interrupted" => "IMG · write interrupted. Only the written parts were checked.",
        "segments_matched" => "IMG · parts and reassembled checksum match the image.",
        "segments_planned" => "IMG · plan fits within the given limit. No segments written.",
        "insufficient_budget" => {
            "IMG · not enough space within the given limit for the image and reserve."
        }
        "layout_decoded" => "IMG · partitions and gaps of the MBR mockup read.",
        "fixture_recognized" => "HIB · mockup type identified without memory pages.",
        "snapshot_missing" => "VSS · shadow copy lost. Comparison stopped.",
        "snapshot_access_denied" => {
            "VSS · access denied in the model. Number of shadow copies unknown."
        }
        "no_snapshots" => "VSS · the test folder is empty.",
        "snapshot_versions_compared" => "VSS · file versions compared in the model.",
        "snapshot_paths_bound" => "VSS · paths linked to shadow copy volumes.",
        "snapshots_listed" => "VSS · list of test shadow copies read.",
        "transaction_links_checked" => "Transaction entry links checked.",
        "uncertain_transactions" => "Not all transaction links can be confirmed.",
        "log_pages_checked" => "$LogFile page boundaries and entry numbers checked.",
        "uncertain_log" => "The $LogFile page layout cannot be confirmed.",
        "rename_matched" => "USN name pair matches the FILE record.",
        "unresolved_rename" => "No reliable link between the rename and FILE.",
        "usn_changes_decoded" => "Reasons and times of USN entries read.",
        "incomplete_changes" => {
            "Incomplete read of USN changes. Check boundaries, masks, and time."
        }
        "usn_layout_checked" => "USN record versions and boundaries identified.",
        "incomplete_usn" => "Incomplete USN read. Check versions and boundaries.",
        "compared" => "Download traces compared. Content identity remains undetermined.",
        "incomplete_comparison" => "Comparison incomplete. Check the limitations in the result.",
        "paths_decoded" => "Paths to the root folder reconstructed.",
        "uncertain_paths" => "Not all paths can be confirmed.",
        "security_id_matched" => "Matching identifier in FILE and $SDS. Permissions not assessed.",
        "unresolved_security_id" => "No reliable link between FILE and the $SDS entry.",
        "index_decoded" => "Small $I30 index read. Remnants are only leads.",
        "uncertain_index" => "The $I30 index structure cannot be confirmed.",
        "names_decoded" => "Names and parent references read.",
        "uncertain_names" => "A complete set of names and times cannot be confirmed.",
        "uncertain_record" => "Uncertain record. Do not use it to identify the file.",
        "times_decoded" => "Four STANDARD_INFORMATION times read.",
        "uncertain_times" => "A complete set of four times cannot be confirmed.",
        "headers_exported" => "FILE headers exported without comparison with another reader.",
        "incomplete_export" => "Incomplete export. Check the unreadable items.",
        "header_decoded" => "Fixups checked and FILE header read.",
        "record_size_decoded" => "MFT record size calculated from the boot sector.",
        "sizes_checked" => "Data length and cluster allocation compared with the RAW map.",
        "streams_checked" => "Names checked and separate stream checksums calculated.",
        "list_checked" => "Attribute list checked and data checksum calculated.",
        "incomplete" => "Partial result. An extension record is missing.",
        "regf_layout_matched" => "Checksum and layout match the empty lab hive LAB-ROOT.",
        "compressed_checked" => "Size and checksum of LZNT1-decompressed data checked.",
        "sparse_checked" => "Sparse file map checked and data checksum calculated.",
        "io_error" => "Image read error. No result.",
        "runs_checked" => "Cluster runs checked and data checksum calculated.",
        "resident_extracted" => "Data extracted from the file record.",
        "reference_matched" => "Record number and sequence match the reference.",
        "path_matched" => "Path matched to the file record.",
        "geometry_matches" => "Geometry matches the reference and the sector copy.",
        "in_bounds" => "The range fits within the image.",
        "report_error" => "Could not save or confirm the report.",
        "usage" => "Provide an image and decimal numbers in bytes. Check the report fields.",
        _ => "Result not confirmed. Check the details.",
    }
}
pub fn text(r: &Reply<Manifest>) -> String {
    let Some(m) = &r.result else {
        return r.error.clone().unwrap_or_default();
    };
    let mut out = m.text();
    if let Some(e) = &r.report_error {
        out.push_str(&format!("\r\nReport error: {e}"));
    }
    if let (Some(p), Some(j)) = (&r.report_sha256, &r.report_manifest_sha256) {
        out.push_str(&format!("\r\nReport SHA-256: {p}\r\nManifest SHA-256: {j}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragment_requires_one_unsigned_mask() {
        for tail in [
            "",
            "-1",
            "+1",
            "1 2",
            "18446744073709551616",
            "--html x.html",
        ] {
            let args = format!("del-fragment a.img 0 6656 {tail}")
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }

    #[test]
    fn fault_requires_one_unsigned_sector_number() {
        for tail in [
            "",
            "-1",
            "+2",
            "1 2",
            "18446744073709551616",
            "--html x.html",
        ] {
            let args = format!("img-fault a.img 0 6656 {tail}")
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }

    #[test]
    fn stop_requires_a_count_and_report() {
        for tail in [
            "",
            "2",
            "--html x.html",
            "-1 --html x.html",
            "2 --check x.html abc",
            "1 2 --html x.html",
        ] {
            let args = "img-stop a.img 0 6656 2048 1024 7680"
                .split_whitespace()
                .chain(tail.split_whitespace())
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }

    #[test]
    fn split_requires_report_and_valid_check_anchor() {
        for tail in ["", "--check a.html", "--html", "--check a.html abc"] {
            let args = "img-split a.img 0 6656 2048 1024 7680"
                .split_whitespace()
                .chain(tail.split_whitespace())
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }

    #[test]
    fn plan_requires_three_unsigned_decimal_fields_before_options() {
        for tail in [
            "512 1",
            "512 -1 8000",
            "+512 1 8000",
            "512 1 18446744073709551616",
            "512 1 8000 2",
            "512 1 --html x.html",
        ] {
            let args = ["img-plan", "a.img", "0", "6656"]
                .into_iter()
                .chain(tail.split_whitespace())
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }
    #[test]
    fn reference_requires_two_bounded_decimal_fields_before_options() {
        for tail in [
            vec![],
            vec!["18"],
            vec!["18", "0"],
            vec!["18", "65536"],
            vec!["281474976710656", "1"],
            vec!["-18", "1"],
            vec!["18", "+1"],
            vec!["18", "1", "2"],
            vec!["--html", "file.html"],
        ] {
            let mut args = [
                "raw-reference",
                "a.img",
                "0",
                "4096",
                "512",
                "1024",
                "A/file",
            ]
            .into_iter()
            .chain(tail)
            .map(String::from)
            .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
            args[0] = "mft-sizes".into();
            assert_eq!(inspect(&args).code, 64);
            args[0] = "raw-streams".into();
            assert_eq!(inspect(&args).code, 64);
            args[0] = "raw-list".into();
            assert_eq!(inspect(&args).code, 64);
            args[0] = "raw-runs".into();
            assert_eq!(inspect(&args).code, 64);
            args[0] = "raw-resident".into();
            assert_eq!(inspect(&args).code, 64);
        }
    }

    #[test]
    fn geometry_requires_both_decimal_sizes() {
        for tail in [
            vec![],
            vec!["512"],
            vec!["512", "-1"],
            vec!["512", "4096", "extra"],
            vec!["0x200", "4096"],
            vec!["--html", "a.html"],
        ] {
            let args = ["raw-geometry", "a.img", "0", "4096"]
                .into_iter()
                .chain(tail)
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }
    #[test]
    fn reject_ambiguous_values_and_incomplete_checks() {
        for s in [
            "",
            "+1",
            "-1",
            "1.5",
            " 1",
            "1 ",
            "0xF",
            "18446744073709551616",
        ] {
            assert_eq!(number(s), None);
        }
        assert_eq!(number("18446744073709551615"), Some(u64::MAX));
        for tail in [
            vec!["--check", "a.html"],
            vec!["--html", ""],
            vec!["--check", "a.html", "xx"],
            vec!["--extra"],
        ] {
            let args = ["raw-bounds", "a.img", "0", "1"]
                .into_iter()
                .chain(tail)
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }
    #[test]
    fn paths_require_record_size_slot_and_nonzero_sequence() {
        for tail in [
            "1024 18",
            "1024 18 0",
            "1024 18 65536",
            "512 18 20",
            "4096 281474976710656 1",
            "1024 18 20 unused",
        ] {
            let args = ["mft-paths", "a.img", "0", "20480"]
                .into_iter()
                .chain(tail.split_whitespace())
                .map(String::from)
                .collect::<Vec<_>>();
            assert_eq!(inspect(&args).code, 64);
        }
    }
}
