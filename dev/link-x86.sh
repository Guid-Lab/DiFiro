#!/bin/bash
# Linker for the 32-bit programs: ld.lld with working exception tables.
# rustc brackets the frame data with rsbegin.o and rsend.o, which ld.lld places
# in a way that leaves every panic without a handler, so the program aborts:
# - the read-only .ctors entry of rsbegin.o stays out of the constructor list,
#   and the frame data is never registered;
# - library members follow rsend.o, so the data would end before their frames.
#   Only a file named crtend.o is moved to the end.
set -euo pipefail
: "${WIN_LLD:?absolute path to ld.lld}"
objcopy=${WIN_OBJCOPY:-/usr/bin/llvm-objcopy}
dev=$(cd "$(dirname "$0")" && pwd)
parts=$(mktemp -d)
trap 'rc=$?; trap - EXIT; python3 -B "$dev/cleanup.py" remove - "$parts" || rc=1; exit "$rc"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
args=()
begin=0
end=0
for arg in "$@"; do
    case $arg in
        */rsbegin.o)
            "$objcopy" --set-section-flags .ctors.65535=data,contents \
                --set-section-flags .dtors.65535=data,contents "$arg" "$parts/crtbegin.o"
            args+=("$parts/crtbegin.o")
            begin=$((begin + 1)) ;;
        */rsend.o)
            cp -- "$arg" "$parts/crtend.o"
            args+=("$parts/crtend.o")
            end=$((end + 1)) ;;
        *) args+=("$arg") ;;
    esac
done
if [ "$begin $end" != "1 1" ]; then
    echo "link-x86.sh: expected rsbegin.o and rsend.o once, got $begin and $end" >&2
    exit 1
fi
"$WIN_LLD" "${args[@]}"
