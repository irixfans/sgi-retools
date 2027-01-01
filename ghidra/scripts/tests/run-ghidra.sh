#!/bin/sh
# IrixJumpTables reads the case count from the compare the branch tests, and ReHandFunctions
# takes a jump inside a curated body, or to a tail that nothing calls, for a jump. ReDecompileExport
# names a global as the C does.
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

cp "$here/SharedReturn.java" "$here/../ReHandFunctions.java" "$dir/scripts/"
# override NAME JUMP TARGET WANT [THUNK]: what becomes of NAME.bin's jump to an automatic function, with NAME.json curated
override() {
    analyzeHeadless "$dir" p -import "$dir/$1.bin" -loader BinaryLoader -loader-baseAddr 0x88000000 \
        -processor MIPS:BE:32:default -noanalysis -scriptPath "$dir/scripts" -preScript ReHandFunctions.java "$dir/$1.json" \
        -preScript SharedReturn.java "$2" "$3" ${5:-} -postScript ReHandFunctions.java "$dir/$1.json" restore \
        -postScript SharedReturn.java check "$2" -deleteProject > "$dir/headless.txt" 2>&1 || { tail -40 "$dir/headless.txt" >&2; exit 1; }
    if ! grep -q "SharedReturn: override $4" "$dir/headless.txt"; then
        echo "$1: the jump is not $4" >&2
        grep -E 'SharedReturn|ReHandFunctions|SCRIPT ERROR' "$dir/headless.txt" >&2
        exit 1
    fi
}
# j 0x88000008; nop; jr ra; li v0,5
printf '\012\000\000\002\000\000\000\000\003\340\000\010\044\002\000\005' > "$dir/shared.bin"
printf '[{"entry":"0x88000000","end":"0x88000010","name":"outer"}]' > "$dir/shared.json"
override shared 0 8 NONE
# the same target, outside the curated body
cp "$dir/shared.bin" "$dir/tail.bin"
printf '[{"entry":"0x88000000","end":"0x88000008","name":"jumper"}]' > "$dir/tail.json"
override tail 0 8 NONE
# one that jal 0x88000008; nop also calls stays a tail call
{ cat "$dir/shared.bin"; printf '\016\000\000\002\000\000\000\000\003\340\000\010\000\000\000\000'; } > "$dir/called.bin"
printf '[{"entry":"0x88000000","end":"0x88000008","name":"jumper"},{"entry":"0x88000010","end":"0x88000020","name":"caller"}]' > "$dir/called.json"
override called 0 8 CALL_RETURN

# bnez a0,tail; nop; bnezl a1,tail; li v1,3; jr ra; li v0,1; tail: jr ra; li v0,2
printf '\024\200\000\005\000\000\000\000\124\240\000\003\044\003\000\003\003\340\000\010\044\002\000\001\003\340\000\010\044\002\000\002' > "$dir/conditional.bin"
printf '[{"entry":"0x88000000","end":"0x88000018","name":"outer"},{"entry":"0x88000018","end":"0x88000020","name":"tail"}]' > "$dir/conditional.json"
analyzeHeadless "$dir" p -import "$dir/conditional.bin" -loader BinaryLoader -loader-baseAddr 0x88000000 \
    -processor MIPS:BE:32:default -noanalysis -scriptPath "$dir/scripts" -preScript ReHandFunctions.java "$dir/conditional.json" \
    -postScript ReHandFunctions.java "$dir/conditional.json" restore \
    -postScript SharedReturn.java check 0 -postScript SharedReturn.java check 8 \
    -deleteProject > "$dir/headless.txt" 2>&1 || { tail -40 "$dir/headless.txt" >&2; exit 1; }
if [ "$(sed -n 's/.*SharedReturn: override \([A-Z_]*\).*/\1/p' "$dir/headless.txt" | paste -sd ' ' -)" != 'CALL_RETURN NONE' ]; then
    grep -E 'SharedReturn|ReHandFunctions|SCRIPT ERROR' "$dir/headless.txt" >&2
    exit 1
fi

# dropping an automatic function leaves the curated one that is its thunk
cp "$dir/called.bin" "$dir/thunk.bin"
printf '[{"entry":"0x88000010","end":"0x88000020","name":"thunk"},{"entry":"0x88000000","end":"0x88000010","name":"outer"}]' > "$dir/thunk.json"
override thunk 0 8 NONE 0x10
if ! grep -q 'SharedReturn: function thunk' "$dir/headless.txt"; then
    grep -E 'SharedReturn|ReHandFunctions|SCRIPT ERROR' "$dir/headless.txt" >&2
    exit 1
fi

# lui v0,0; sw zero,0(v0); jr ra; nop, with a label on address 0, where there is no memory
printf '\074\002\000\000\254\100\000\000\003\340\000\010\000\000\000\000' > "$dir/label.bin"
cp "$here/LabelZero.java" "$here/../ReDecompileExport.java" "$here/../ReDecompBudget.java" "$dir/scripts/"
mkdir "$dir/export"
echo '{"all": true, "names": [], "glob": [], "addresses": [], "timeout": 60}' > "$dir/export/export.json"
analyzeHeadless "$dir" p -import "$dir/label.bin" -loader BinaryLoader -loader-baseAddr 0x88000000 \
    -processor MIPS:BE:32:default -noanalysis -scriptPath "$dir/scripts" -preScript LabelZero.java \
    -postScript ReDecompileExport.java "$dir/export" -deleteProject > "$dir/headless.txt" 2>&1 || { tail -40 "$dir/headless.txt" >&2; exit 1; }
if ! grep '__gp_1 = 0' "$dir/export/functions.jsonl" | grep -q '"name": *"_gp_1"'; then
    grep 'SCRIPT ERROR' "$dir/headless.txt" >&2 || true
    cat "$dir/export/functions.jsonl" >&2
    exit 1
fi
echo ok
