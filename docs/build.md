# Build the Windows executables

This guide covers lab.375 on an x86-64 Linux build host. Both targets produce Windows binaries. Run the programs only in an isolated Windows lab with synthetic data.

## Get the source

```sh
git clone --recurse-submodules https://github.com/Guid-Lab/DiFiro.git
cd DiFiro
git submodule status
```

The rule packages are compiled into the executables. The expected commit of `rules/yara` is `8b198c95f9c03514aa286a28f3120341abca7335`. A GitHub source ZIP alone omits these files. For an existing checkout, run `git submodule update --init`.

## Prepare the toolchain

Use Bash, Git, Python 3.11 or later, GNU tar with xz support, GNU coreutils, Rust and Cargo 1.93.1 and LLVM tools (the reference linker was LLD 23.1.4). The x86 linker wrapper also uses `llvm-objcopy`.

Obtain the four archives named in [toolchain.sha256](toolchain.sha256) from the Rust distribution for 1.93.1. Place them together in a separate directory. Set `ARCHIVES` to its absolute path. From the repository root, prepare an empty target library directory for each architecture.

```bash
set -euo pipefail
export ARCHIVES=/replace/with/archive/folder
export RUST_BIN="$(dirname "$(rustup which --toolchain 1.93.1 rustc)")"
export PATH="$RUST_BIN:$PATH"
export WIN_LLD="$(command -v ld.lld)"
export WIN_DLLTOOL="$(command -v llvm-dlltool)"
export WIN_OBJCOPY="$(command -v llvm-objcopy)"
sums="$PWD/docs/toolchain.sha256"
(cd "$ARCHIVES" && sha256sum -c "$sums")
for t in x86_64-pc-windows-gnu i686-pc-windows-gnu; do
  out="$PWD/target/sysroot/$t"
  mkdir -p "$(dirname "$out")"
  mkdir "$out"
  for part in rust-std rust-mingw; do
    tar -xJf "$ARCHIVES/$part-1.93.1-$t.tar.xz" -C "$out" \
      --strip-components=2 --wildcards '*/rust-*/lib/*'
  done
done
cargo fetch --locked
python3 dev/notices.py --check
```

## Build and compare

Use the same Bash session. The path remapping and linker flags match the reference builds. The 32-bit target needs the supplied wrapper to preserve exception handling.

```bash
for arch in x64 x86; do
  target=x86_64-pc-windows-gnu
  linker="$WIN_LLD"
  extra=""
  if [[ "$arch" = x86 ]]; then
    target=i686-pc-windows-gnu
    linker="$PWD/dev/link-x86.sh"
    extra=" -C link-arg=--major-os-version=5 -C link-arg=--minor-os-version=1"
    extra+=" -C link-arg=--major-subsystem-version=5 -C link-arg=--minor-subsystem-version=1"
  fi
  export WIN_SYSROOT="$PWD/target/sysroot/$target"
  prefix=CARGO_TARGET_$(tr a-z- A-Z_ <<< "$target")
  registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
  flags="--sysroot=$WIN_SYSROOT -C linker-flavor=ld.lld -C link-self-contained=yes"
  flags+=" -C dlltool=$WIN_DLLTOOL -C link-arg=--no-insert-timestamp"
  flags+=" --remap-path-prefix=$registry=/cargo --remap-path-prefix=$PWD=/difiro"
  export "${prefix}_LINKER=$linker" "${prefix}_RUSTFLAGS=$flags$extra"
  cargo build --target "$target" --release --locked --offline --features windows-gui --bins
  mkdir -p "target/unsigned/$arch"
  cp "target/$target/release/"difiro{,-gui}.exe "target/unsigned/$arch/"
done
(cd target/unsigned && sha256sum -c ../../docs/unsigned.sha256)
```

[Unsigned hashes](unsigned.sha256) apply to compiler output. Authenticode signing changes the file bytes. Compare a downloaded package against the checksums attached to its own release. For independent builds of the current commit with separate Cargo caches, run `WIN_TARGET="$target" bash dev/rebuild-windows.sh` with the matching `WIN_SYSROOT` exported. The script compares both copies and discards its temporary files.
