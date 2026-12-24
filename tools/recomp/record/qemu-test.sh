#!/bin/sh
# Run the plugin in a real QEMU on a few hand-assembled instructions and check what it records.
#   tools/recomp/record/qemu-test.sh QEMU libsgi_record.so|sgi-record-gdb
# PORT is the TCP port for the GDB stub.
set -eu
[ $# = 2 ] || { echo "usage: $0 qemu-system-mips64 libsgi_record.so|sgi-record-gdb" >&2; exit 2; }
dir=$(mktemp -d "${TMPDIR:-/scratch/origami/rerecomp}/record-test.XXXXXX")
trap 'rm -r "$dir"' EXIT
words() { for w; do printf "$(echo "$w" | sed 's/../\\x&/g')"; done; }
# reset code: put 5 in memory, call the routine with it, then spin. Malta overwrites the word at 0x10.
main="3c088010 24040005 ad040000 3c1d8020 00000000 0ff00010 00000000 1000ffff 00000000"
# the routine: load, call, load again
routine="3c088010 8d020000 27bdffe8 afbf0010 0ff00020 00000000 8fbf0010 8d030004 03e00008 27bd0018"
callee="03e00008 24020007"
{
    words $main
    words 00000000 00000000 00000000 00000000 00000000 00000000 00000000
    words $routine
    words 00000000 00000000 00000000 00000000 00000000 00000000
    words $callee
} >"$dir/bios"
truncate -s 4M "$dir/bios"
# run ADDRESS WANT: record the routine listed at ADDRESS
run() {
    at=$1 want=$2
    echo "$1 $(echo "$routine" | tr -d ' ')" >"$dir/routines"
    rm -f "$dir/calls"
    set -- -M malta -bios "$dir/bios" -display none -monitor none -serial null -nic none -vga none
    case $plugin in
    *.so)
        timeout --signal=INT 3 "$qemu" "$@" -plugin "$plugin,routines=$dir/routines,out=$dir/calls" || [ $? = 124 ] ;;
    *)
        timeout --signal=INT 3 "$qemu" "$@" -S -gdb "tcp:127.0.0.1:${PORT:-47123}" & stub=$!
        sleep 1
        "$plugin" --connect "127.0.0.1:${PORT:-47123}" --routines "$dir/routines" --out "$dir/calls"
        wait $stub || [ $? = 124 ] ;;
    esac
    got=$(cat "$dir/calls")
    [ "$got" = "$want" ] && echo "PASS $at" || { printf 'FAIL %s\nwant %s\ngot  %s\n' "$at" "$want" "$got"; exit 1; }
}
qemu=$1 plugin=$2
run 0xbfc00040 '{"routine":3217031232,"args":[5,0,0,0],"sp":2149580800,"ra":3217031196,"reads":[{"calls":0,"address":2148532224,"size":4,"value":5},{"calls":1,"address":2148532228,"size":4,"value":0}],"returns":[[7,0]]}'
# 16 digits: eight argument registers and whole addresses; the fifth is t0, which main set
run 0xffffffffbfc00040 '{"routine":18446744072631615552,"args":[5,0,0,0,18446744071563116544,0,0,0],"sp":18446744071564165120,"ra":18446744072631615516,"reads":[{"calls":0,"address":18446744071563116544,"size":4,"value":5},{"calls":1,"address":18446744071563116548,"size":4,"value":0}],"returns":[[7,0]]}'
