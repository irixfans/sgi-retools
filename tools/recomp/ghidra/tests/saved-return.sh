#!/bin/sh
# A hand-written routine that keeps its return address in a saved register across a call returns through it.
#
#   tools/recomp/ghidra/tests/saved-return.sh DIR        DIR is scratch, outside the source tree
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
cd "$1"
sed 's/ *#.*//' <<'EOF2' | while read -r w; do
03e08025 # seven(void): move s0,ra
0c400006 # jal nothing
00000000 # nop
02000008 # jr s0
24020007 # li v0,7
00000000 # nop
03e00008 # nothing(void): jr ra
00000000 # nop
EOF2
    for byte in $(echo "$w" | sed 's/../0x& /g'); do printf "\\$(printf %03o "$byte")"; done
done > saved.bin
cat > functions.json <<'EOF2'
[{"entry": "0x81000000", "end": "0x81000018", "name": "seven"}, {"entry": "0x81000018", "end": "0x81000020", "name": "nothing"}]
EOF2
cat > types.json <<'EOF2'
{"prototypes": [{"address": "0xc000000081000000", "prototype": "long seven(void)"}, {"address": "0xc000000081000018", "prototype": "void nothing(void)"}]}
EOF2
"$here/../../../re-run" --no-prune-images --workspace "$PWD" --ghidra-export saved.bin --flat --load 0x81000000 \
    --processor MIPS:BE:64:default --hand-functions functions.json --types types.json --decompile-all > log.txt 2>&1 ||
    { tail -40 log.txt >&2; exit 1; }
c=$(python3 -c 'import json, sys; print("\n".join(f.get("c") or "" for f in json.load(open(sys.argv[1]))["functions"]))' "$(sed -n 's/.* functions to //p' log.txt)")
case $c in *'return 7;'*) ;; *) printf 'no return 7 in:\n%s\n' "$c" >&2; exit 1 ;; esac
case $c in *UNRECOVERED_JUMPTABLE* | *unaff_s0*) printf 'a jump through s0:\n%s\n' "$c" >&2; exit 1 ;; esac
echo ok
