#!/bin/bash
# Linux x86_64 lab host with an independently prepared Rust sysroot.
set -euo pipefail
umask 077
: "${RUST_BIN:?Rust compiler and Cargo directory}"
: "${WIN_SYSROOT:?Rust sysroot with Windows GNU std and MinGW support}"
: "${WIN_LLD:?absolute path to ld.lld}"
# Import libraries for raw-dylib links (wevtapi), not in the MinGW sysroot.
: "${WIN_DLLTOOL:?absolute path to llvm-dlltool}"
# 32-bit programs: WIN_TARGET=i686-pc-windows-gnu with the sysroot of that target.
target=${WIN_TARGET:-x86_64-pc-windows-gnu}
flags=
linker=$WIN_LLD
case $target in
    x86_64-pc-windows-gnu) ;;
    i686-pc-windows-gnu)
        # Windows XP refuses programs that ask for a newer system in their header.
        for part in os subsystem; do
            flags+=" -C link-arg=--major-$part-version=5 -C link-arg=--minor-$part-version=1"
        done
        linker=$(cd "$(dirname "$0")" && pwd)/link-x86.sh
        export WIN_LLD ;;
    *) echo "Unknown target $target" >&2; exit 64 ;;
esac
variable=CARGO_TARGET_$(tr a-z- A-Z_ <<< "$target")
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
rev=$(git rev-parse --verify HEAD)
base=$(mktemp -d)
# Removed on every exit, also after a failed build or a signal.
# DIFIRO_KEEP_TMP=1 keeps it for inspection.
trap 'rc=$?; trap - EXIT; python3 -B "$root/dev/cleanup.py" remove - "$base" || rc=1; exit "$rc"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
echo "Temporary build directory $base"
echo "Commit $rev"
export RUSTC="$RUST_BIN/rustc"
export "${variable}_LINKER=$linker"
echo "Target $target"
"$RUSTC" -Vv
"$RUST_BIN/cargo" -V
"$WIN_LLD" --version
sha256sum "$RUSTC" "$RUST_BIN/cargo" "$WIN_LLD" "$(realpath "$WIN_DLLTOOL")"
# Every library file of the sysroot takes part in the link: one sum for all.
echo "$(cd "$WIN_SYSROOT" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)  sysroot"
git show "$rev:Cargo.lock" | sha256sum
# Each run has its own sources, target and Cargo home, so nothing unpacked or
# compiled earlier, and no path of this machine, can reach the program.
home=${CARGO_HOME:-$HOME/.cargo}
build() {
    local dir=$base/$1
    mkdir -p "$dir" "$base/$1-home/registry"
    git archive "$rev" | tar -xf - -C "$dir"
    # The rule sets are a submodule, which git archive leaves out.
    mkdir -p "$dir/rules/yara"
    git -C rules/yara archive "$(git rev-parse "$rev:rules/yara")" | tar -xf - -C "$dir/rules/yara"
    for part in index cache; do
        if [ -d "$home/registry/$part" ]; then
            cp -r --reflink=auto "$home/registry/$part" "$base/$1-home/registry/"
        fi
    done
    cd "$dir"
    export CARGO_HOME="$base/$1-home"
    export CARGO_TARGET_DIR="$dir/target"
    export "${variable}_RUSTFLAGS=--sysroot=$WIN_SYSROOT -C linker-flavor=ld.lld -C link-self-contained=yes -C dlltool=$WIN_DLLTOOL -C link-arg=--no-insert-timestamp --remap-path-prefix=$CARGO_HOME/registry/src=/cargo --remap-path-prefix=$dir=/difiro$flags"
    "$RUST_BIN/cargo" build --target "$target" --release --locked --offline --features windows-gui
    sha256sum "target/$target/release/"difiro{,-gui}.exe
}
# Both at once; the logs are printed one after the other.
pids=()
for run in first independent-second; do
    (set -e; trap - EXIT; build "$run") > "$base/$run.log" 2>&1 &
    pids+=($!)
done
rc=0
for pid in "${pids[@]}"; do
    wait "$pid" || rc=$?
done
cat "$base/first.log" "$base/independent-second.log"
[ "$rc" = 0 ] || exit "$rc"
for name in difiro difiro-gui; do
    file=target/$target/release/$name.exe
    cmp "$base/first/$file" "$base/independent-second/$file"
    echo "$name PE files identical"
done
