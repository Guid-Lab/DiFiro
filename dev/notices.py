"""Generate offline attribution from the locked, locally cached source archives.

`--check` writes nothing and exits with 1 when docs/biblioteki.md is out of date.
"""
import hashlib, json, os, subprocess, sys, tarfile, tomllib, zipfile
from pathlib import Path
from io import BytesIO

root = Path(__file__).resolve().parents[1]
cache = Path(os.environ.get("CARGO_HOME",Path.home()/".cargo"))/"registry"/"cache"
deps = tomllib.loads((root/"Cargo.lock").read_text())["package"]
meta = json.loads(subprocess.check_output(
    ["cargo","metadata","--format-version","1","--locked","--offline"],cwd=root))
text = ["# DiFiro | Rust library notices", "",
        "The scope includes the dependencies of the build tools. The chosen licence is MIT, with Unicode-3.0 added for unicode-ident and the character tables of regex-syntax, and Apache-2.0 for codespan-reporting and tlsh2, which have no MIT option. Sources from crates.io are unchanged. Components that the compiler links into the program are described in Compiler and standard library.", ""]
known=['MIT','MIT/Apache-2.0','MIT OR Apache-2.0','Apache-2.0 OR MIT','Unlicense OR MIT','(MIT OR Apache-2.0) AND Unicode-3.0']
# Libraries without MIT, and licence files with another name.
other={'codespan-reporting':['Apache-2.0'],'tlsh2':['Apache-2.0 OR BSD-3-Clause']}
files={'generic-array':['LICENSE'],'nom':['LICENSE'],'regex-syntax':['LICENSE-MIT','src/unicode_tables/LICENSE-UNICODE'],'quick-xml':['LICENSE-MIT.md'],'codespan-reporting':['LICENSE'],
       'tlsh2':['LICENSE','NOTICE.txt'],'windows-link':['license-mit'],'windows-sys':['license-mit']}
terms={}
for dep in deps:
    if 'source' not in dep: continue
    n,v=dep['name'],dep['version']
    assert dep['source']=='registry+https://github.com/rust-lang/crates.io-index'
    p,=[i for i in meta['packages'] if (i['name'],i['version'])==(n,v)]
    a,=cache.glob('*/'+n+'-'+v+'.crate')
    buf=a.read_bytes()
    if hashlib.sha256(buf).hexdigest()!=dep['checksum']: raise ValueError(n)
    folder=Path(p["manifest_path"]).parent
    with tarfile.open(fileobj=BytesIO(buf),mode='r:gz') as archive:
        for entry in archive:
            if not entry.isfile(): continue
            path=entry.name.split('/',1)[1]
            if archive.extractfile(entry).read()!=(folder/path).read_bytes(): raise ValueError(entry.name)
            if '/' in path and any(z in path.lower() for z in ('license','notice','copyright')) and path not in files.get(n,[]): print('review:',entry.name)
    if p['license'] not in known+other.get(n,[]): raise ValueError(n)
    licenses=files.get(n,['LICENSE-MIT'])
    if 'Unicode' in p['license']: licenses+=['LICENSE-UNICODE']
    print(n,v,p['license'])
    text.extend([f"## {n} {v}", "", f"[crates.io](https://crates.io/crates/{n}/{v}) · {p['license']}", "", f"Archive SHA-256 `{dep['checksum']}`",""])
    for f in licenses:
        data=(folder/f).read_bytes()
        terms.setdefault(data,[]).append(n+' '+v)
        text.extend([f"{f} · `{hashlib.sha256(data).hexdigest()}`",""])
for body,names in terms.items():
    text.extend(["## "+", ".join(names),"","~~~",body.decode().replace("\r\n","\n").rstrip(),"~~~",""])
# Data in rule sets that carry a legal notice of their own (JL-07 AppID map).
shared=root/"rules"/"yara"
for rules in sorted(p for p in (root/"rules").rglob("*.json") if shared not in p.parents):
    d=json.loads(rules.read_text(encoding="utf-8"))
    if not d.get("notice"): continue
    text.extend([f"## Data: {rules.relative_to(root).as_posix()} ({d['name']} {d['version']})",""])
    for s in d["sources"]:
        text.extend([f"[{s['title']}]({s['url']}) · {s['license']} · revision `{s.get('revision','')}`",""])
    text.extend(["~~~",d["notice"].rstrip(),"~~~",""])
# The rule sets built into the program. Every package holds its own licence.
listed=json.loads((shared/"index.json").read_text(encoding="utf-8"))["sets"]
text.extend(["# Rule sets","","The packages come from [Guid-Lab/difiro-rules](https://github.com/Guid-Lab/difiro-rules) and are built into the program unchanged. A rule file that names its own licence is under that one. Newer versions that the program downloads carry their licence inside the package.",""])
terms={}
for s in listed:
    data=(shared/"packages"/(s["id"]+".zip")).read_bytes()
    if hashlib.sha256(data).hexdigest()!=s["sha256"]: raise ValueError(s["id"])
    text.extend([f"## {s['title']} {s['version']}","",f"{s['id']}.zip · SHA-256 `{s['sha256']}`",""])
    with zipfile.ZipFile(BytesIO(data)) as package:
        names=package.namelist()
        if "SOURCE.txt" in names:
            for line in package.read("SOURCE.txt").decode().splitlines():
                if line.startswith(("Source: ","Revision: ","License: ")): text.extend([line,""])
        else: text.extend(["Source: Guid-Lab, License: MIT",""])
        for f in ("LICENSE","NOTICE.txt"):
            if f in names: terms.setdefault(package.read(f),[]).append(s["title"])
            elif f=="LICENSE": raise ValueError(s["id"])
for body,names in terms.items():
    text.extend(["## Terms: "+", ".join(names),"","~~~",body.decode().replace("\r\n","\n").rstrip(),"~~~",""])
# Components the compiler links statically but Cargo.lock does not name.
# testy/PARTIA-QA/host/skladniki.sh compares this list with the linker map.
data=root/"dev"/"notices"
tool=json.loads((data/"toolchain.json").read_text(encoding="utf-8"))
text.extend(["# Compiler and standard library","",f"rustc {tool['rustc']} · `{tool['commit']}` · {tool['target']}",""])
for p in tool["packages"]:
    text.extend([f"{p['name']} · SHA-256 `{p['sha256']}`",""])
terms={}
for c in tool["components"]:
    n=c["name"]+" "+c["version"]
    text.extend([f"## {n}","",f"[Source]({c['url']}) · {c['license']}",""])
    if "archive_sha256" in c: text.extend([f"Archive SHA-256 `{c['archive_sha256']}`",""])
    if "note" in c: text.extend([c["note"],""])
    for f in c["texts"]:
        body=(data/f["file"]).read_bytes()
        if hashlib.sha256(body).hexdigest()!=f["sha256"]: raise ValueError(f["file"])
        terms.setdefault(body,[]).append(n)
        text.extend([f"{f['file']} · `{f['sha256']}`",""])
for body,names in terms.items():
    text.extend(["## "+", ".join(names),"","~~~",body.decode().replace("\r\n","\n").rstrip(),"~~~",""])
# Every data set built into the program or shipped next to it, with its origin.
text.extend(["# Data sets","","The list covers every data file in the code: built into the program, templates to edit and test data. A set without a named source is our own and falls under the terms of the project code.",""])
sets=[p for d in ("rules","src") for p in (root/d).rglob("*") if p.suffix in (".json",".tsv") and shared not in p.parents]
for path in sorted(sets):
    body=path.read_bytes()
    d=json.loads(body) if path.suffix==".json" else {}
    first=body.decode().split("\n",1)[0].split("\t")
    label=" ".join(str(d[k]) for k in ("schema","name","id","version") if k in d) or " ".join(first[:2] if first[0].startswith("difiro.") else first[:1])
    text.extend([f"{path.relative_to(root).as_posix()} · {label} · SHA-256 `{hashlib.sha256(body).hexdigest()}`",""])
    if "license_source" in d: text.extend([d["license_source"],""])
    for s in d.get("sources",[]):
        text.extend([f"[{s['title']}]({s['url']}) · {s['license']} · {s['use']}",""])
result="\n".join(text)
target=root/"docs"/"biblioteki.md"
if "--check" in sys.argv[1:]:
    if target.read_text(encoding="utf-8")!=result: sys.exit("docs/biblioteki.md is out of date")
else:
    target.parent.mkdir(exist_ok=True)
    target.write_text(result,encoding="utf-8")
