#!/bin/sh
# Build core for the MIPS targets, which ship without one, and a stand-in for the libc types c2rust imports.
set -eu
export RUSTC_BOOTSTRAP=1
printf '#![no_std]\n#![allow(non_camel_case_types)]\npub type intptr_t = isize;\npub type uintptr_t = usize;\n' > /tmp/libc.rs
for t in mips-unknown-linux-gnu mips64-unknown-linux-gnuabi64 mipsel-unknown-linux-gnu mips64el-unknown-linux-gnuabi64; do
    cargo new -q --lib "/tmp/$t"
    cd "/tmp/$t"
    echo '#![no_std]' > src/lib.rs
    cargo build -q --release -Zbuild-std=core --target "$t"
    lib="/opt/sysroot/lib/rustlib/$t/lib"
    mkdir -p "$lib"
    cp "target/$t/release/deps/"*.rlib "$lib/"
    rustc --sysroot /opt/sysroot --target "$t" --edition 2021 --crate-type rlib --crate-name libc -O -o "/opt/sysroot/liblibc-$t.rlib" /tmp/libc.rs
    cd /
    rm -rf "/tmp/$t"
done
