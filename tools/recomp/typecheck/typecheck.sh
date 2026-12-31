#!/bin/sh
# recomp-typecheck TARGET JOBS: type-check each /w/r_*.rs. A file that passes gets FILE.typed.
set -eu
cd /w
ls r_*.rs | T=$1 RUSTC_BOOTSTRAP=1 xargs -P"$2" -I F sh -c '
    rustc --sysroot /opt/sysroot --target "$T" --extern libc=/opt/sysroot/liblibc-$T.rlib -Zcrate-attr=no_std \
        --edition 2021 --crate-type lib --emit=metadata -A warnings -A deref_nullptr --crate-name x -o /tmp/F.rmeta F > F.rustc.log 2>&1 && : > F.typed || true'
