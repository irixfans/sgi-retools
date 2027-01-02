#!/bin/sh
# A hand-written routine that keeps its return address in a saved register returns through it, also from a
# tail outside its own body.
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
03e08025 # nine(void): move s0,ra
0840000e # j the tail below, which no routine holds
00000000 # nop
03e00008 # between(void): jr ra, which the jump passes over
00000000 # nop
00000000 # nop
02000008 # jr s0
24020009 # li v0,9
00000000 # nop
00000000 # nop
03e08025 # also(void): move s0,ra
0840000e # j the same tail, which analysis then makes a function of its own
00000000 # nop
08400018 # late(void): j to code that copies ra in a delay slot on the way to the tail
00000000 # nop
00808025 # move s0,a0: no routine's code, which nothing reaches
0840000e # j the tail
03e08025 # move s0,ra
EOF2
    for byte in $(echo "$w" | sed 's/../0x& /g'); do printf "\\$(printf %03o "$byte")"; done
done > saved.bin
cat > functions.json <<'EOF2'
[{"entry": "0x81000000", "end": "0x81000018", "name": "seven"}, {"entry": "0x81000018", "end": "0x81000020", "name": "nothing"}, {"entry": "0x81000020", "end": "0x8100002c", "name": "nine"}, {"entry": "0x8100002c", "end": "0x81000034", "name": "between"}, {"entry": "0x81000048", "end": "0x81000054", "name": "also"}, {"entry": "0x81000054", "end": "0x8100005c", "name": "late"}]
EOF2
cat > types.json <<'EOF2'
{"prototypes": [{"address": "0xc000000081000000", "prototype": "long seven(void)"}, {"address": "0xc000000081000018", "prototype": "void nothing(void)"}, {"address": "0xc000000081000020", "prototype": "long nine(void)"}, {"address": "0xc00000008100002c", "prototype": "void between(void)"}, {"address": "0xc000000081000048", "prototype": "long also(void)"}, {"address": "0xc000000081000054", "prototype": "long late(void)"}]}
EOF2
"$here/../../../re-run" --no-prune-images --workspace "$PWD" --ghidra-export saved.bin --flat --load 0x81000000 \
    --processor MIPS:BE:64:default --hand-functions functions.json --types types.json --decompile-all > log.txt 2>&1 ||
    { tail -40 log.txt >&2; exit 1; }
c=$(python3 -c 'import json, sys; print("\n".join(f.get("c") or "" for f in json.load(open(sys.argv[1]))["functions"]))' "$(sed -n 's/.* functions to //p' log.txt)")
case $c in *'return 7;'*) ;; *) printf 'no return 7 in:\n%s\n' "$c" >&2; exit 1 ;; esac
case $c in *'return 9;'*) ;; *) printf 'no return 9 in:\n%s\n' "$c" >&2; exit 1 ;; esac
case $c in *UNRECOVERED_JUMPTABLE* | *unaff_s0*) printf 'a jump through s0:\n%s\n' "$c" >&2; exit 1 ;; esac
echo ok
