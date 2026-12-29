use super::*;

const SCOPE_TEXT: &str = include_str!("../../../../rules/virt/qcow-native.tsv");
const SECRET: &str = "COMMAND-CANARY-7731";

fn source(tsv: String) -> Source {
    Source {
        path: "x".into(),
        sha256: hash(tsv.as_bytes()),
        tsv,
    }
}

type Seen = (u32, u64, String, std::result::Result<String, u32>);

fn seen(pid: u32, line: &str) -> Seen {
    (
        pid,
        133_000_000_000_000_000,
        "QEMU-system-x86_64.exe".into(),
        Ok(line.into()),
    )
}

pub(in crate::virt::qemu::native) fn tsv(first: &[Seen], second: &[Seen]) -> String {
    let scope = source(SCOPE_TEXT.into());
    format!(
        "{HEADER}\televated\n{}\t{}\t{}\t132999999999999999\t133000000000000001\n{}{}",
        env!("CARGO_PKG_VERSION"),
        hash(b"program"),
        scope.sha256,
        write_pass(1, ("next", 18), first),
        write_pass(2, ("next", 18), second),
    )
}

pub(in crate::virt::qemu::native) fn one(line: &str) -> String {
    tsv(&[seen(7, line)], &[seen(7, line)])
}

fn decode(tsv: String) -> Result<Capture> {
    Capture::decode(source(tsv), &source(SCOPE_TEXT.into()))
}

#[test]
fn splits_like_windows() {
    for (line, want) in [
        (
            r#""C:\Program Files\q.exe" a  "b c""#,
            vec![r"C:\Program Files\q.exe", "a", "b c"],
        ),
        (
            r#"q.exe "a\\" b\\c "d\"e" ""#,
            vec!["q.exe", r"a\", r"b\\c", "d\"e", ""],
        ),
        (r#"q "a""b" x"y z"w"#, vec!["q", "a\"b", "xy zw"]),
        ("q", vec!["q"]),
        ("", vec![""]),
    ] {
        assert_eq!(split(line), want, "{line}");
    }
}

#[test]
fn keeps_only_names_and_formats() {
    let line = format!(
        "q.exe -name guest=lab,debug-threads=on -m 512 -object secret,id=s,data={SECRET} \
         -vnc :0,password={SECRET} -drive \"file=C:\\Vm dir\\{SECRET}\\a,,b.qcow2,format=qcow2,if=ide\" \
         --hda D:/x/{SECRET}/old.qcow2 -drive file=https://u:{SECRET}@h/x.qcow2 \
         -blockdev driver=qcow2,node-name=n,file.driver=file,file.filename=c.qcow2 \
         -blockdev {{\"driver\":\"file\",\"filename\":\"{SECRET}\"}} -drive if=none,file=nbd:{SECRET}:1"
    );
    let (name, disks) = select(&line);
    assert_eq!(name, "lab");
    let rows = disks
        .iter()
        .map(|d| {
            (
                d.option.as_str(),
                d.kind.as_str(),
                d.format.as_str(),
                d.name.as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [
            ("drive", "file_name", "qcow2", "a,b.qcow2"),
            ("hda", "file_name", "", "old.qcow2"),
            ("drive", "other", "", ""),
            ("blockdev", "file_name", "qcow2", "c.qcow2"),
            ("blockdev", "other", "", ""),
            ("drive", "other", "", ""),
        ]
    );
    let tsv = one(&line);
    assert!(!tsv.contains(SECRET));
    let capture = decode(tsv).unwrap();
    assert_eq!(capture.comparison, "same");
    assert_eq!((capture.stable(), capture.disks().count()), (1, 6));
}

#[test]
fn only_emulators_match() {
    for (name, want) in [
        ("qemu-system-x86_64.exe", true),
        ("QEMU-SYSTEM-aarch64w.EXE", true),
        ("qemu-ga.exe", false),
        ("qemu-img.exe", false),
        ("qemu-system-.exe", false),
        ("qemu-system-a b.exe", false),
        ("xqemu-system-x86_64.exe", false),
    ] {
        assert_eq!(emulator(name), want, "{name}");
    }
}

#[test]
fn unstable_and_denied_passes_stay_uncertain() {
    let a = seen(7, "q -hda a.qcow2");
    let b = seen(8, "q -hda b.qcow2");
    let changed = decode(tsv(&[a.clone(), b], std::slice::from_ref(&a))).unwrap();
    assert_eq!((changed.comparison, changed.stable()), ("changed", 1));
    let hidden = (9, 0, "qemu-system-x86_64.exe".to_owned(), Err(5));
    let denied = decode(tsv(
        std::slice::from_ref(&hidden),
        std::slice::from_ref(&hidden),
    ))
    .unwrap();
    assert_eq!((denied.comparison, denied.disks().count()), ("denied", 0));
    let cut = one("q").replace("pass\t2\tnext\t18", "pass\t2\tlimit\t0");
    assert_eq!(decode(cut).unwrap().comparison, "partial");
}

#[test]
fn rejects_edited_rows() {
    let good = one("q -name lab -drive file=a.qcow2,format=qcow2");
    decode(good.clone()).unwrap();
    for (from, to) in [
        ("pass\t1\t", "pass\t2\t"),
        ("\tnext\t18\t1", "\tnext\t18\t2"),
        ("\tnext\t18\t", "\tnext\t0\t"),
        ("process\t7\t", "process\t0\t"),
        ("process\t7\t", "process\t07\t"),
        ("qemu-system-x86_64.exe", "cmd.exe"),
        ("qemu-system-x86_64.exe", "QEMU-system-x86_64.exe"),
        ("\t0\t1\tlab", "\t5\t1\tlab"),
        ("\ta.qcow2", "\tC:\\a.qcow2"),
        ("\ta.qcow2", "\t-"),
        ("file_name", "other"),
        ("disk\tdrive", "disk\tobject"),
        ("\tqcow2\t", "\tqc-ow2\t"),
        (HEADER, "difiro.virt-qemu-process/2"),
    ] {
        let edited = good.replacen(from, to, 1);
        assert_ne!(edited, good, "{from:?}");
        assert!(decode(edited).is_err(), "{from:?} -> {to:?}");
    }
    assert!(decode(format!("{good}extra\n")).is_err());
}
