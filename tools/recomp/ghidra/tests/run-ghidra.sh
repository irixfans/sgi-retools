#!/bin/sh
# CallArguments keeps every argument of each pointer call, also those lost by pinning another call.
#
#   python3 tools/recomp/ghidra/tests/synthetic.py DIR
#   tools/recomp/ghidra/tests/run-ghidra.sh DIR        (inside an image with analyzeHeadless)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/calls.XXXXXX")
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/scripts"
cp "$here/PointerCalls.java" "$here/../CallArguments.java" "$dir/scripts/"
check_calls() {
    cp "$1/calls.bin" "$1/calls.tsv" "$1/variadics.tsv" "$dir/scripts/"
    analyzeHeadless "$dir" p -import "$dir/scripts/calls.bin" -loader BinaryLoader -loader-baseAddr 0x88000000 \
        -processor MIPS:BE:64:default -noanalysis -scriptPath "$dir/scripts" -preScript PointerCalls.java ${3:-} \
        -postScript CallArguments.java -postScript PointerCalls.java check -deleteProject > "$dir/headless.txt" 2>&1 ||
        { tail -40 "$dir/headless.txt" >&2; exit 1; }
    if ! grep -Fq "$2" "$dir/headless.txt"; then
        grep -E '\(\*|CallArguments|SCRIPT ERROR' "$dir/headless.txt" >&2
        exit 1
    fi
}
check_calls "$1" 'param_1,auStack_30)'
check_calls "$1/signed" '((long)sVar1)'
check_calls "$1/variadic" 'CallArguments: 1 calls given the arguments their format names' print
echo ok
