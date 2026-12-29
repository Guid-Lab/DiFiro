//! VIRT-07. Synthetic, fixed-layout QCOW2 v2/v3 fragments. Labels are never paths.
pub(super) mod native;

use super::*;
use std::collections::BTreeSet;

pub(super) const SCOPE: &str = "difiro.virt-qemu-scope/1";
const ROWS: usize = 64;
pub(super) const MAX_BYTES: usize = 64 + ROWS * (64 + 1 + 1024 + 2);

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    disk_attachment: &'static str,
    scope_version: u32,
    scope: Source,
    processes: Source,
    bindings: Source,
    images: Source,
    headers: Vec<Header>,
    rows: Vec<Binding>,
    unassigned: Vec<Chain>,
    unbound: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation: Option<Observation>,
}

#[derive(Debug, Serialize)]
struct Observation {
    source: Source,
    process_line: usize,
    binding_line: usize,
    image_line: usize,
    digest_state: &'static str,
    agreement: bool,
}

type ProcessId = (u32, u64);
type Declarations = BTreeMap<(ProcessId, String), usize>;

fn observe(
    source: Source,
    ids: &BTreeMap<ProcessId, usize>,
    declarations: &Declarations,
    images: &Images,
    headers: &[Header],
) -> Result<Observation> {
    let rows = records(&source, "difiro.virt-qemu-observation/1")?;
    let [row] = rows.as_slice() else {
        return Err(invalid());
    };
    let (id, rest) = identity(row)?;
    let (label, digest) = rest.split_once('\t').ok_or_else(invalid)?;
    ensure(crate::digest(digest), "Invalid QEMU observation checksum")?;
    let key = label_key(label)?;
    // A matching declaration may exist even when the process inventory is incomplete.
    let process_line = ids.get(&id).copied().unwrap_or(0);
    let image_line = images.get(&key).map_or(0, |entry| entry.0);
    let binding_line = declarations.get(&(id, key)).copied().unwrap_or(0);
    let digest_state = match headers.iter().find(|h| h.image_line == image_line) {
        None => "missing",
        Some(h) if h.cluster_sha256 == digest => "match",
        Some(_) => "different",
    };
    Ok(Observation {
        source,
        process_line,
        binding_line,
        image_line,
        digest_state,
        agreement: process_line != 0 && binding_line != 0 && digest_state == "match",
    })
}

impl Observation {
    fn summary(&self) -> String {
        let digest = match self.digest_state {
            "match" => "matches",
            "different" => "different",
            _ => "no measurement",
        };
        let agreement = if self.agreement { "yes" } else { "no" };
        format!(
            "Observation · {} · SHA-256 {}\nRow 2 · process {} · declaration {} · image {} (0 = no entry) · 512 B checksum {} · data match {}",
            self.source.path,
            self.source.sha256,
            self.process_line,
            self.binding_line,
            self.image_line,
            digest,
            agreement
        )
    }
}

#[derive(Debug, Serialize)]
struct Binding {
    binding_line: usize,
    process_line: usize,
    chain: Chain,
}
#[derive(Debug, Serialize)]
struct Chain {
    image_lines: Vec<usize>,
    outcome: &'static str,
    // Source line at which the chain would repeat, if cyclic.
    repeat_line: Option<usize>,
}
fn label_key(s: &str) -> Result<String> {
    ensure(
        s.len() <= 64
            && s.strip_suffix(".qcow2").is_some_and(|stem| {
                !stem.is_empty()
                    && stem
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            }),
        "Invalid QCOW2 label",
    )?;
    Ok(s.to_ascii_lowercase())
}

#[derive(Debug, Serialize)]
struct Header {
    image_line: usize,
    qcow_version: u32,
    header_bytes: usize,
    parent_offset: u64,
    parent_bytes: usize,
    cluster_sha256: String,
}

fn parse_cluster(hex: &str, image_line: usize) -> Result<(Header, Option<String>)> {
    ensure(
        hex.len() == 1024 && hex.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')),
        "Invalid QCOW2 fragment record",
    )?;
    let mut b = [0u8; 512];
    for (i, dst) in b.iter_mut().enumerate() {
        *dst = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
    }
    let qcow_version = u32::from_be_bytes(b[4..8].try_into().unwrap());
    // Only the two fixture layouts. No optional features or extension records.
    let header_bytes = match qcow_version {
        2 => 72,
        3 if b[72..96].iter().all(|&x| x == 0)
            && b[96..100] == 4u32.to_be_bytes()
            && b[100..104] == 104u32.to_be_bytes() =>
        {
            104
        }
        _ => return Err(invalid()),
    };
    let start = header_bytes + 8;
    ensure(
        &b[..4] == b"QFI\xfb"
            && b[20..24] == 9u32.to_be_bytes()
            && b[24..32] == 1048576u64.to_be_bytes()
            && b[32..72].iter().all(|&x| x == 0)
            && b[header_bytes..start].iter().all(|&x| x == 0),
        "Header outside the QCOW2 sample range",
    )?;
    let offset = u64::from_be_bytes(b[8..16].try_into().unwrap());
    let len = u32::from_be_bytes(b[16..20].try_into().unwrap()) as usize;
    ensure(
        (offset == 0 && len == 0 || offset == start as u64 && (7..=64).contains(&len))
            && b[start + len..].iter().all(|&x| x == 0),
        "QCOW2 reference range does not match",
    )?;
    let parent = if len == 0 {
        None
    } else {
        Some(label_key(
            std::str::from_utf8(&b[start..start + len]).map_err(|_| invalid())?,
        )?)
    };
    Ok((
        Header {
            image_line,
            qcow_version,
            header_bytes,
            parent_offset: offset,
            parent_bytes: len,
            cluster_sha256: hash(&b),
        },
        parent,
    ))
}

fn records<'a>(s: &'a Source, schema: &str) -> Result<Vec<&'a str>> {
    let mut lines = s.tsv.lines();
    ensure(
        header(&mut lines, schema)? == "synthetic",
        "A synthetic QEMU list is required",
    )?;
    let data: Vec<_> = lines.take(ROWS + 1).collect();
    ensure(
        (1..=ROWS).contains(&data.len()),
        "The QEMU list requires 1–64 entries",
    )?;
    Ok(data)
}
fn identity(row: &str) -> Result<((u32, u64), &str)> {
    let (pid, rest) = row.split_once('\t').ok_or_else(invalid)?;
    let (time, value) = rest.split_once('\t').ok_or_else(invalid)?;
    let id = (number(pid)?, number(time)?);
    ensure(id.0 > 0 && id.1 > 0, "No QEMU process identity")?;
    Ok((id, value))
}
type Images = BTreeMap<String, (usize, Option<String>)>;
fn walk<'a>(images: &'a Images, mut key: &'a str) -> Chain {
    let mut chain = Chain {
        image_lines: vec![],
        outcome: "matching_lab_chain",
        repeat_line: None,
    };
    // Visited lines belong to this walk only. Multiple layers can share a base.
    loop {
        let Some((line, next)) = images.get(key) else {
            chain.outcome = if chain.image_lines.is_empty() {
                "missing_image"
            } else {
                "missing_parent"
            };
            break;
        };
        if chain.image_lines.contains(line) {
            chain.repeat_line = Some(*line);
            chain.outcome = "cycle";
            break;
        }
        chain.image_lines.push(*line);
        let Some(parent) = next else { break };
        key = parent;
    }
    chain
}

pub(super) fn compare(
    processes: Source,
    bindings: Source,
    images: Source,
    observation: Option<Source>,
    scope: Source,
) -> Result<Report> {
    let mut lines = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mut architectures = BTreeSet::new();
    for a in lines {
        ensure(
            matches!(a, "x86_64" | "aarch64") && architectures.insert(a),
            "Invalid architecture in the QEMU scope",
        )?;
    }
    ensure(
        scope_version > 0 && !architectures.is_empty(),
        "Invalid QEMU scope",
    )?;
    let mut ids = BTreeMap::new();
    for (i, row) in records(&processes, "difiro.virt-qemu-processes/1")?
        .into_iter()
        .enumerate()
    {
        let (id, arch) = identity(row)?;
        ensure(
            architectures.contains(arch) && ids.insert(id, i + 2).is_none(),
            "Process out of scope or repeated",
        )?;
    }
    let mut index = Images::new();
    let mut headers = Vec::new();
    for (i, row) in records(&images, "difiro.virt-qcow2-clusters/1")?
        .into_iter()
        .enumerate()
    {
        let (label, data) = row.split_once('\t').ok_or_else(invalid)?;
        let (header, parent) = parse_cluster(data, i + 2)?;
        headers.push(header);
        ensure(
            index.insert(label_key(label)?, (i + 2, parent)).is_none(),
            "Repeated QCOW2 label",
        )?;
    }
    let mut declarations = Declarations::new();
    let mut active = BTreeSet::new();
    let mut reached = BTreeSet::<usize>::new();
    let mut rows = vec![];
    for (i, row) in records(&bindings, "difiro.virt-qemu-bindings/1")?
        .into_iter()
        .enumerate()
    {
        let (id, name) = identity(row)?;
        let key = label_key(name)?;
        ensure(
            declarations.insert((id, key.clone()), i + 2).is_none(),
            "Repeated QEMU link",
        )?;
        let process_line = ids.get(&id).copied().unwrap_or(0);
        let chain = if process_line != 0 {
            active.insert(process_line);
            let chain = walk(&index, &key);
            reached.extend(&chain.image_lines);
            chain
        } else {
            let outcome = if ids.keys().any(|k| k.0 == id.0) {
                "process_time_conflict"
            } else {
                "missing_process"
            };
            Chain {
                image_lines: vec![],
                outcome,
                repeat_line: None,
            }
        };
        rows.push(Binding {
            binding_line: i + 2,
            process_line,
            chain,
        });
    }
    let mut unassigned = vec![];
    for (key, (line, _)) in &index {
        if !reached.contains(line) {
            let mut chain = walk(&index, key);
            if chain.outcome == "matching_lab_chain" {
                chain.outcome = "unassigned_chain"
            }
            unassigned.push(chain);
        }
    }
    unassigned.sort_by_key(|c| c.image_lines[0]);
    let mut unbound: Vec<_> = ids
        .values()
        .copied()
        .filter(|n| !active.contains(n))
        .collect();
    unbound.sort_unstable();
    let observation = observation
        .map(|s| observe(s, &ids, &declarations, &index, &headers))
        .transpose()?;
    Ok(Report {
        schema: if observation.is_some() {
            "difiro.virt-qemu/2"
        } else {
            "difiro.virt-qemu/1"
        },
        observation,
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        disk_attachment: "not_established",
        scope_version,
        scope,
        processes,
        bindings,
        images,
        headers,
        rows,
        unassigned,
        unbound,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "QEMU · synthetic sample · scope v{} · QCOW2",
                self.scope_version
            ),
            "Start and disk attachment not confirmed. Numbers refer to list rows.".into(),
        ];
        for (role, s) in [
            ("Processes", &self.processes),
            ("Links", &self.bindings),
            ("Fragments", &self.images),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256))
        }
        if let Some(obs) = &self.observation {
            lines.push(obs.summary());
        }
        for h in &self.headers {
            let label = if h.parent_bytes == 0 {
                "no parent label".into()
            } else {
                format!(
                    "parent label from byte {} ({} B)",
                    h.parent_offset, h.parent_bytes
                )
            };
            lines.push(format!(
                "Row {} · QCOW2 v{} · header {} B · {} · fragment SHA-256 {}",
                h.image_line, h.qcow_version, h.header_bytes, label, h.cluster_sha256
            ));
        }
        for r in &self.rows {
            let p = if r.process_line == 0 {
                "no match".into()
            } else {
                r.process_line.to_string()
            };
            lines.push(format!(
                "Link {} · process {} · {}",
                r.binding_line,
                p,
                r.chain.summary()
            ));
        }
        for c in &self.unassigned {
            lines.push(format!("Unassigned · {}", c.summary()))
        }
        for n in &self.unbound {
            lines.push(format!("Process without a link · {n}"))
        }
        lines.join("\n")
    }
}
impl Chain {
    fn summary(&self) -> String {
        let state = match self.outcome {
            "matching_lab_chain" => "matching trial chain",
            "missing_image" => "no image",
            "missing_parent" => "no parent",
            "cycle" => "cycle",
            "missing_process" => "no process",
            "process_time_conflict" => "process time conflict",
            _ => "chain without a process",
        };
        let mut path = self
            .image_lines
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>();
        if let Some(n) = self.repeat_line {
            path.push(format!("({n})"))
        }
        if path.is_empty() {
            state.into()
        } else {
            format!("{state} · {}", path.join(" → "))
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };

    const S: &str = include_str!("../../rules/virt/qemu.tsv");
    pub(in crate::virt) const P: &str = "difiro.virt-qemu-processes/1\tsynthetic\n24\t100\tx86_64\n28\t101\taarch64\n32\t102\tx86_64\n36\t103\tx86_64\n40\t104\taarch64\n";
    pub(in crate::virt) const B: &str = "difiro.virt-qemu-bindings/1\tsynthetic\n24\t100\tLeaf.qcow2\n28\t101\tLost.qcow2\n32\t102\tCycle.qcow2\n40\t99\tAlone.qcow2\n44\t105\tBase.qcow2\n36\t103\tAbsent.qcow2\n";
    fn fragment(name: &str) -> String {
        sample(name, 2)
    }
    fn sample(name: &str, version: u8) -> String {
        let mut b = [0u8; 512];
        b[..4].copy_from_slice(b"QFI\xfb");
        b[7] = version;
        let pos = if version == 3 {
            b[99] = 4;
            b[103] = 104;
            112
        } else {
            80
        };
        b[23] = 9;
        b[29] = 0x10;
        if !name.is_empty() {
            b[15] = pos as u8;
            b[19] = name.len() as u8;
            b[pos..pos + name.len()].copy_from_slice(name.as_bytes());
        }
        b.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub(in crate::virt) fn images() -> String {
        let mut s = "difiro.virt-qcow2-clusters/1\tsynthetic\n".to_string();
        for (name, p) in [
            ("Base", ""),
            ("Mid", "Base.qcow2"),
            ("Leaf", "Mid.qcow2"),
            ("Lost", "Gone.qcow2"),
            ("Cycle", "Back.qcow2"),
            ("Back", "Cycle.qcow2"),
            ("Alone", ""),
        ] {
            s.push_str(&format!("{name}.qcow2\t{}\n", fragment(p)));
        }
        s
    }
    fn source(t: &str) -> Source {
        Source {
            path: "sample".into(),
            tsv: t.into(),
            sha256: hash(t.as_bytes()),
        }
    }
    fn run(p: &str, b: &str, i: &str, s: &str) -> Result<Report> {
        compare(source(p), source(b), source(i), None, source(s))
    }
    #[test]
    fn qemu_links() {
        let r = run(P, B, &images(), S).unwrap();
        let wanted = [
            (2, vec![4, 3, 2], "matching_lab_chain"),
            (3, vec![5], "missing_parent"),
            (4, vec![6, 7], "cycle"),
            (0, vec![], "process_time_conflict"),
            (0, vec![], "missing_process"),
            (5, vec![], "missing_image"),
        ];
        assert_eq!(r.rows.len(), wanted.len());
        for (i, (line, trace, status)) in wanted.into_iter().enumerate() {
            let row = &r.rows[i];
            assert_eq!((row.binding_line, row.process_line), (i + 2, line));
            assert_eq!(row.chain.image_lines, trace);
            assert_eq!(row.chain.outcome, status);
        }
        assert_eq!(r.rows[2].chain.repeat_line, Some(6));
        assert_eq!(r.unbound, [6]);
        assert_eq!(r.unassigned.len(), 1);
        assert_eq!(r.unassigned[0].image_lines, [8]);
        assert_eq!(r.unassigned[0].outcome, "unassigned_chain");
        assert!(r.summary().contains("cycle · 6 → 7 → (6)"));
    }
    #[test]
    fn qemu_shared_and_orphans() {
        let extra = format!(
            "{}Twin.qcow2\t{}\nX.qcow2\t{}\nY.qcow2\t{}\n",
            images(),
            fragment("BASE.qcow2"),
            fragment("Y.qcow2"),
            fragment("x.qcow2")
        );
        let r = run(P, &format!("{B}24\t100\ttwin.qcow2\n"), &extra, S).unwrap();
        assert_eq!(r.rows[6].chain.image_lines, [9, 2]);
        assert_eq!(r.rows[6].chain.outcome, "matching_lab_chain");
        assert_eq!(r.unassigned.len(), 3);
        for (i, path) in [(1, [10, 11]), (2, [11, 10])] {
            let c = &r.unassigned[i];
            assert_eq!(c.image_lines, path);
            assert_eq!(c.repeat_line, Some(path[0]));
            assert_eq!(c.outcome, "cycle");
        }
        let r = run(&format!("{P}40\t99\tx86_64\n"), B, &images(), S).unwrap();
        assert_eq!(r.rows[3].process_line, 7);
        assert_eq!(r.unbound, [6]);
        assert!(r.unassigned.is_empty());
    }
    #[test]
    fn qcow_fragment_rejections() {
        let h = fragment("Base.qcow2");
        assert_eq!(
            parse_cluster(&h, 2).unwrap().1.as_deref(),
            Some("base.qcow2")
        );
        for i in 0..512 {
            if (80..90).contains(&i) {
                continue;
            }
            let mut bad = h.clone();
            bad.replace_range(i * 2..i * 2 + 2, "ff");
            assert!(parse_cluster(&bad, 2).is_err(), "byte {i}");
        }
        for bad in [
            h[2..].to_string(),
            format!("{h}00"),
            h.to_uppercase(),
            fragment("../Base.qcow2"),
            fragment("Z:\\a.qcow2"),
            fragment("a\0.qcow2"),
            fragment(".qcow2"),
            fragment("a.qcow2?x"),
            fragment(&format!("{}.qcow2", "a".repeat(59))),
        ] {
            assert!(parse_cluster(&bad, 2).is_err());
        }
        for n in [1, 58] {
            assert!(parse_cluster(&fragment(&format!("{}.qcow2", "a".repeat(n))), 2).is_ok())
        }
    }
    #[test]
    fn qcow_v3_bounds() {
        for n in [1, 58] {
            let name = format!("{}.qcow2", "z".repeat(n));
            let (h, parent) = parse_cluster(&sample(&name, 3), 9).unwrap();
            assert_eq!(parent, Some(name));
            assert_eq!((h.parent_offset, h.parent_bytes), (112, n + 6));
        }
        let h = sample("Base.qcow2", 3);
        for i in 0..512 {
            let mut bad = h.clone();
            bad.replace_range(i * 2..i * 2 + 2, "ff");
            assert!(parse_cluster(&bad, 2).is_err(), "byte {i}");
        }
        for (i, value) in [
            (7, "02"),
            (15, "50"),
            (19, "41"),
            (99, "07"),
            (103, "67"),
            (103, "70"),
        ] {
            let mut bad = h.clone();
            bad.replace_range(i * 2..i * 2 + 2, value);
            assert!(parse_cluster(&bad, 2).is_err());
        }
        let mut bad = sample("", 3);
        bad.replace_range(30..32, "70");
        for bad in [
            bad,
            h[2..].to_string(),
            format!("{h}00"),
            sample("../Bad.qcow2", 3),
        ] {
            assert!(parse_cluster(&bad, 2).is_err());
        }
    }

    fn mixed() -> String {
        let mut data = images();
        for name in ["Mid.qcow2", "Gone.qcow2", "Back.qcow2"] {
            data = data.replace(&fragment(name), &sample(name, 3));
        }
        data = data.replacen(&fragment(""), &sample("", 3), 1);
        format!(
            "{data}Twin.qcow2\t{}\nX.qcow2\t{}\nY.qcow2\t{}\n",
            fragment("BASE.qcow2"),
            sample("Y.qcow2", 3),
            fragment("x.qcow2")
        )
    }
    const OBS: &str = "difiro.virt-qemu-observation/1\tsynthetic\n";
    const LEAF: &str = "f0ce782cbd7df0b512032210365e620e8ae94530d28ccc7a47bee289fef1c3c8";
    fn observed(data: &str) -> Result<Report> {
        compare(
            source(P),
            source(&format!("{B}24\t100\ttwin.qcow2\n")),
            source(&mixed()),
            Some(source(data)),
            source(S),
        )
    }

    // Independent PowerShell fixture Get-QemuLabPages, fixed Windows labels.
    // Pin the producer for this format regression, independently of the current build.
    fn lab_page_pin(input: &str, n: usize) -> String {
        const VERSION_LABEL: &str = "0.1.0-lab.367";
        let table = |role: &str, text: &str| Source {
            path: format!(r"C:\Users\labtest\lab-virt-123-456\virt07-{role}.tsv"),
            ..source(&text.replace('\n', "\r\n"))
        };
        let mut report = compare(
            table("mixed-processes", P),
            table("mixed-bindings", &format!("{B}24\t100\ttwin.qcow2\n")),
            table("mixed-images", &mixed()),
            Some(table(&format!("observation-{n}"), input)),
            Source {
                path: r"D:\virt-qemu.tsv".into(),
                ..source(S)
            },
        )
        .unwrap();
        report.version = VERSION_LABEL;
        let review = Review::Qemu(Box::new(report));
        let (page, _) = crate::report::derived_page(
            &review,
            "Virtualization and WSL",
            review.state(),
            &review.summary(),
            VERSION_LABEL,
        )
        .unwrap();
        hash(page.as_bytes())
    }

    #[test]
    fn qemu_observation_cases() {
        let baseline = run(P, &format!("{B}24\t100\ttwin.qcow2\n"), &mixed(), S).unwrap();
        let original = serde_json::to_value(&baseline).unwrap();
        assert!(original.get("observation").is_none());
        let digest = |line: usize| baseline.headers[line - 2].cluster_sha256.as_str();
        let old = "4cbf69fd620e3dba2401e1466b7a4d93825ae41069946587a040411f63dce54d";
        let mut pages = String::new();
        for (index, (row, sha, expected)) in [
            ("24\t100\tLEAF", LEAF, (2, 2, 4, "match", true)),
            ("24\t100\tLeaf", old, (2, 2, 4, "different", false)),
            ("24\t100\tTwin", digest(9), (2, 8, 9, "match", true)),
            ("24\t100\tBase", digest(2), (2, 0, 2, "match", false)),
            ("24\t101\tLeaf", LEAF, (0, 0, 4, "match", false)),
            ("40\t99\tAlone", digest(8), (0, 5, 8, "match", false)),
            ("40\t104\tAlone", digest(8), (6, 0, 8, "match", false)),
            ("44\t105\tBase", digest(2), (0, 6, 2, "match", false)),
            ("36\t103\tAbsent", LEAF, (5, 7, 0, "missing", false)),
        ]
        .into_iter()
        .enumerate()
        {
            let input = format!("{OBS}{row}.qcow2\t{sha}\n");
            pages.push_str(&lab_page_pin(&input, index + 1));
            let r = observed(&input).unwrap();
            let o = r.observation.as_ref().unwrap();
            assert_eq!(o.source.tsv, input);
            assert_eq!(
                (
                    o.process_line,
                    o.binding_line,
                    o.image_line,
                    o.digest_state,
                    o.agreement
                ),
                expected
            );
            let mut json = serde_json::to_value(&r).unwrap();
            assert_eq!(json["schema"], "difiro.virt-qemu/2");
            json.as_object_mut().unwrap().remove("observation");
            json["schema"] = original["schema"].clone();
            assert_eq!(json, original);
        }
        assert_eq!(
            hash(pages.as_bytes()),
            "98bf23c9b42ef9cb3fd4c40879b2db08d67596588eff1bc6c90e4d80525e4370"
        );
    }

    #[test]
    fn qemu_observation_errors() {
        let good = format!("{OBS}24\t100\tLeaf.qcow2\t{LEAF}");
        for bad in [
            good.replace("24\t", "0\t"),
            good.replace("24\t", "4294967296\t"),
            good.replace("100\t", "18446744073709551616\t"),
            good.replace("100\t", "0100\t"),
            good.replace("Leaf", "../Leaf"),
            good.replace("Leaf", &"a".repeat(59)),
            good[..good.len() - 1].to_owned(),
            format!("{good}\textra"),
            good.replace(LEAF, &LEAF.to_uppercase()),
            good.replace("synthetic", "live"),
            good.replace("/1", "/2"),
            OBS.to_owned(),
            format!("{good}\n{good}"),
            format!("{good}\n24\t100\tLeaf.qcow2\t{LEAF}"),
        ] {
            assert!(observed(&bad).is_err());
        }
        let limit = format!(
            "{OBS}4294967295\t18446744073709551615\t{}.qcow2\t{LEAF}\r\n",
            "a".repeat(58)
        );
        assert!(observed(&limit).is_ok());
    }

    #[test]
    fn qemu_observation_replay() {
        let root = dir("virt-qemu-observation");
        let data = format!("{OBS}24\t100\tLeaf.qcow2\t{LEAF}\n");
        let images = mixed();
        let files = [P, B, &images, &data];
        let paths = files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                write(&root, &format!("s{i}.tsv"), f.as_bytes())
                    .display()
                    .to_string()
            })
            .collect::<Vec<_>>();
        let mut args = vec![
            "virt-inventory".into(),
            paths.join("|"),
            files.map(|t| hash(t.as_bytes())).join("|"),
            write(&root, "scope.tsv", S.as_bytes())
                .display()
                .to_string(),
            hash(S.as_bytes()),
            "--html".into(),
            root.0.join("obs.html").display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("512 B checksum matches · data match yes"));
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        let changed = data.replace("Leaf", "Base");
        std::fs::write(&paths[3], &changed).unwrap();
        assert_eq!(virt_inventory(&args[..5]).code, 4);
        let mut alt = args.clone();
        alt[2] = alt[2].replace(&hash(data.as_bytes()), &hash(changed.as_bytes()));
        assert_eq!(virt_inventory(&alt[..5]).code, 6);
        assert!(virt_inventory(&alt).report_error.is_some());
        std::fs::write(&paths[3], &data).unwrap();
        for forged in [
            html.replace("data match yes", "data match no"),
            html.replace(LEAF, &"0".repeat(64)),
        ] {
            assert_ne!(html, forged);
            std::fs::write(&args[6], &forged).unwrap();
            args[7] = hash(forged.as_bytes());
            assert!(virt_inventory(&args).report_error.is_some());
        }
    }

    #[test]
    fn qcow_mixed_headers() {
        let r = run(P, &format!("{B}24\t100\ttwin.qcow2\n"), &mixed(), S).unwrap();
        assert_eq!(r.headers.len(), 10);
        for (i, h) in r.headers.iter().enumerate() {
            let line = i + 2;
            let v3 = matches!(line, 2 | 4 | 5 | 6 | 10);
            assert_eq!(h.image_line, line);
            assert_eq!(
                (h.qcow_version, h.header_bytes),
                if v3 { (3, 104) } else { (2, 72) }
            );
            assert_eq!(
                h.parent_offset,
                if matches!(line, 2 | 8) {
                    0
                } else if v3 {
                    112
                } else {
                    80
                }
            );
            assert_eq!(h.parent_bytes, [0, 10, 9, 10, 10, 11, 0, 10, 7, 7][i]);
        }
        assert_eq!(r.rows[0].chain.image_lines, [4, 3, 2]);
        assert_eq!(r.rows[6].chain.image_lines, [9, 2]);
        assert_eq!(r.rows[2].chain.repeat_line, Some(6));
        assert_eq!(r.unassigned[1].repeat_line, Some(10));
        assert!(
            r.summary()
                .contains("Row 4 · QCOW2 v3 · header 104 B · parent label from byte 112 (9 B)")
        );
        assert_ne!(r.headers[0].cluster_sha256, r.headers[6].cluster_sha256);
    }
    #[test]
    fn qemu_input_rejections() {
        let i = images();
        for p in [
            P.replace("24", "0"),
            P.replace("100", "0100"),
            P.replace("101", "18446744073709551616"),
            P.replace("x86_64", "other"),
            format!("{P}24\t100\taarch64\n"),
            P.lines().next().unwrap().into(),
            P.replace("synthetic", "live"),
        ] {
            assert!(run(&p, B, &i, S).is_err());
        }
        for b in [
            B.replace("Alone", "..\\Alone"),
            format!("{B}24\t100\tLEAF.qcow2\n"),
            B.replace("Base", "Base\textra"),
            B.replace("99", "0"),
        ] {
            assert!(run(P, &b, &i, S).is_err());
        }
        for bad in [
            i.replace("Alone", "BASE"),
            i.replace("Base", "/Base"),
            i.replace("/1", "/2"),
            format!("{i}\n"),
        ] {
            assert!(run(P, B, &bad, S).is_err());
        }
        for bad in [
            S.replace("aarch64\n", ""),
            S.replace("aarch64", "x86_64"),
            S.replace("\t1", "\t0"),
            format!("{S}extra\n"),
        ] {
            assert!(run(P, B, &i, &bad).is_err());
        }
    }
    #[test]
    fn qemu_limits() {
        let mut i = "difiro.virt-qcow2-clusters/1\tsynthetic\n".to_string();
        for n in 0..64 {
            i.push_str(&format!(
                "{n}.qcow2\t{}\n",
                fragment(&format!("{}.qcow2", (n + 1) % 64))
            ));
        }
        let r = run(P, B, &i, S).unwrap();
        assert_eq!(r.unassigned.len(), 64);
        assert!(
            r.unassigned
                .iter()
                .all(|c| c.image_lines.len() == 64 && c.repeat_line == Some(c.image_lines[0]))
        );
        i.push_str(&format!("extra.qcow2\t{}\n", fragment("")));
        assert!(run(P, B, &i, S).is_err());
    }
    #[test]
    fn qemu_pins_and_report() {
        check_pins("virt-qemu", images());
    }
    #[test]
    fn qemu_mixed_pins() {
        check_pins("virt-qemu-mixed", mixed());
    }
    fn check_pins(tag: &str, i: String) {
        let root = dir(tag);
        let paths = [
            ("p.tsv", P),
            ("b.tsv", B),
            ("i.tsv", i.as_str()),
            ("scope.tsv", S),
        ]
        .map(|(name, data)| write(&root, name, data.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            paths[..3].join("|"),
            [P, B, i.as_str()].map(|t| hash(t.as_bytes())).join("|"),
            paths[3].clone(),
            hash(S.as_bytes()),
            "--html".into(),
            root.0.join("report.html").display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("difiro.virt-qemu/1") && html.contains("matching_lab_chain"));
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for (path, t) in paths.iter().zip([P, B, i.as_str(), S]) {
            let changed = t.replace('\n', "\r\n");
            std::fs::write(path, &changed).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut alt = args.clone();
            for n in [2, 4] {
                alt[n] = alt[n].replace(&hash(t.as_bytes()), &hash(changed.as_bytes()))
            }
            assert_eq!(virt_inventory(&alt[..5]).code, 6);
            assert!(virt_inventory(&alt).report_error.is_some());
            std::fs::write(path, t).unwrap();
        }
        for bad in [
            S.replace("aarch64", "other"),
            S.replace("\t1", "\t0"),
            format!("{S}x86_64\n"),
        ] {
            std::fs::write(&paths[3], &bad).unwrap();
            let mut alt = args.clone();
            alt[4] = hash(bad.as_bytes());
            assert_eq!(virt_inventory(&alt[..5]).code, 4);
        }
        std::fs::write(&paths[3], S).unwrap();
        let forged = html.replace("header 104 B", "header 112 B");
        if i.contains(&sample("", 3)) {
            let swapped = i.replacen(&sample("", 3), &fragment(""), 1);
            std::fs::write(&paths[2], &swapped).unwrap();
            let mut alt = args.clone();
            alt[2] = alt[2].replace(&hash(i.as_bytes()), &hash(swapped.as_bytes()));
            assert_eq!(virt_inventory(&alt[..5]).code, 6);
            assert!(virt_inventory(&alt).report_error.is_some());
            std::fs::write(&paths[2], &i).unwrap();
            assert_ne!(forged, html);
            std::fs::write(&args[6], &forged).unwrap();
            let mut alt = args.clone();
            alt[7] = hash(forged.as_bytes());
            assert!(virt_inventory(&alt).report_error.is_some());
        }
        let fake = html.replace("matching_lab_chain", "unassigned_chain");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
