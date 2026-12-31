#!/bin/sh
# IrixJumpTables reads the case count from the compare the branch tests.
#
#   python3 ghidra/scripts/tests/synthetic.py SWITCH.bin
#   ghidra/scripts/tests/run-ghidra.sh SWITCH.bin        (inside an image with analyzeHeadless)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/jumptables.XXXXXX")
trap 'rm -rf "$dir"' EXIT
cp "$1" "$dir/switch.bin"
# one directory: Ghidra reads a script path inside another as a package
mkdir "$dir/scripts"
cp "$here/MakeFunction.java" "$here/../IrixJumpTables.java" "$dir/scripts/"
analyzeHeadless "$dir" p -import "$dir/switch.bin" -loader BinaryLoader -loader-baseAddr 0x88000000 \
    -processor MIPS:BE:32:default -noanalysis -scriptPath "$dir/scripts" -preScript MakeFunction.java \
    -postScript IrixJumpTables.java -deleteProject > "$dir/headless.txt" 2>&1 || { tail -40 "$dir/headless.txt" >&2; exit 1; }
if ! grep -q 'dispatch jr at .*: 3 entries' "$dir/headless.txt"; then
    grep -E 'IrixJumpTables|SCRIPT ERROR' "$dir/headless.txt" >&2
    exit 1
fi
echo ok
