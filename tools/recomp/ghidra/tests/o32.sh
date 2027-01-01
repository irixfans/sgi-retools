#!/bin/sh
# Ghidra reads o32's arguments and results where hand-written routines have them, and keeps every CP0 access.
#
#   tools/recomp/ghidra/tests/o32.sh DIR        DIR is scratch, outside the source tree
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
cd "$1"
cp "$here/../CallArguments.java" .
sed 's/ *#.*//' <<'EOF' | while read -r w; do
44866000 # scale(float *a0, int a1, float a2): mtc1 a2,f12
c4800000 # lwc1 f0,0(a0)
460c0002 # mul.s f0,f0,f12
03e00008 # jr ra
e4800000 # swc1 f0,0(a0)
44851000 # high(double *a0, int a1): mtc1 a1,f2
3c0141f0 # lui at,0x41f0
44812800 # mtc1 at,f5
44802000 # mtc1 zero,f4
468010a1 # cvt.d.w f2,f2
46241082 # mul.d f2,f2,f4
03e00008 # jr ra
f4820000 # sdc1 f2,0(a0)
8c820000 # pair(int *a0): lw v0,0(a0)
03e00008 # jr ra
8c830004 # lw v1,4(a0)
27bdffe8 # negative(int *a0): addiu sp,sp,-24
afbf0014 # sw ra,20(sp)
0c40000d # jal pair
00000000 # nop
28420000 # slti v0,v0,0
8fbf0014 # lw ra,20(sp)
03e00008 # jr ra
27bd0018 # addiu sp,sp,24
27bdffe8 # show(int *a0): addiu sp,sp,-24
afbf0014 # sw ra,20(sp)
8c860000 # lw a2,0(a0)
8c870004 # lw a3,4(a0)
3c048100 # lui a0,0x8100
0c40002c # jal printf
248400b8 # addiu a0,a0,0xb8
8fbf0014 # lw ra,20(sp)
03e00008 # jr ra
27bd0018 # addiu sp,sp,24
04a00003 # wide(long long a0, int *a2): bltz a1,+3
00000000 # nop
03e00008 # jr ra
acc50000 # sw a1,0(a2)
03e00008 # jr ra
acc40000 # sw a0,0(a2)
00000000 00000000 00000000 00000000 # up to 0xb0
03e00008 00001025 # printf(char *a0, ...): jr ra, move v0,zero
256c6c78 0a000000 # "%llx\n"
40034800 # ticks(void): mfc0 v1,Count
40024800 # mfc0 v0,Count
03e00008 # jr ra
00431023 # subu v0,v0,v1
40036000 # write_entry(void): mfc0 v1,Status
40806000 # mtc0 zero,Status
42000002 # tlbwi
03e00008 # jr ra
40836000 # mtc0 v1,Status
EOF
    for word in $w; do
        for byte in $(echo "$word" | sed 's/../0x& /g'); do printf "\\$(printf %03o "$byte")"; done
    done
done > o32.bin
cat > functions.json <<'EOF'
[{"entry": "0x81000000", "end": "0x81000014", "name": "scale"}, {"entry": "0x81000014", "end": "0x81000034", "name": "high"},
 {"entry": "0x81000034", "end": "0x81000040", "name": "pair"}, {"entry": "0x81000040", "end": "0x81000060", "name": "negative"},
 {"entry": "0x81000060", "end": "0x81000088", "name": "show"}, {"entry": "0x81000088", "end": "0x810000a0", "name": "wide"},
 {"entry": "0x810000b0", "end": "0x810000b8", "name": "printf"},
 {"entry": "0x810000c0", "end": "0x810000d0", "name": "ticks"}, {"entry": "0x810000d0", "end": "0x810000e4", "name": "write_entry"}]
EOF
cat > types.json <<'EOF'
{"prototypes": [{"address": "0x81000000", "prototype": "void scale(float *a0, int a1, float a2)"},
 {"address": "0x81000014", "prototype": "void high(double *a0, int a1)"},
 {"address": "0x81000040", "prototype": "int negative(int *a0)"},
 {"address": "0x81000060", "prototype": "void show(int *a0)"},
 {"address": "0x81000088", "prototype": "void wide(long long a0, int *a2)"},
 {"address": "0x810000c0", "prototype": "int ticks(void)"}, {"address": "0x810000d0", "prototype": "void write_entry(void)"},
 {"address": "0x810000b0", "prototype": "int printf(char *a0, ...)"}]}
EOF
printf '810000b0\t1\n' > variadics.tsv
: > calls.tsv
"$here/../../../re-run" --no-prune-images --workspace "$PWD" --ghidra-export o32.bin --flat --load 0x81000000 \
    --processor "${O32_LANGUAGE:-MIPS:BE:64:64-32addr-fp32}" --hand-functions functions.json --types types.json \
    --return-pair pair --param-id --post-script CallArguments.java --decompile-all > log.txt 2>&1 || { tail -40 log.txt >&2; exit 1; }
c=$(python3 -c 'import json, sys; print("\n".join(f.get("c") or "" for f in json.load(open(sys.argv[1]))["functions"]))' "$(sed -n 's/.* functions to //p' log.txt)")
for want in '*a0 = *a0 * a2;' '(double)a1 * 4294967296.0' '(longlong)uVar1 < 0' ',*(longlong *)a0)' '*a2 = (int)a0;' '>> 0x20)' \
    'iVar2 - iVar1' 'iVar1 = Status;' 'Status = (longlong)iVar1;'; do
    case $c in *"$want"*) ;; *) printf 'no %s in:\n%s\n' "$want" "$c" >&2; exit 1 ;; esac
done
case $c in *in_* | *extraout_*) printf 'a register nothing sets:\n%s\n' "$c" >&2; exit 1 ;; esac
echo ok
