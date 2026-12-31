# record

A QEMU TCG plugin that records real calls of chosen routines, for [the checker](../check/README.md) to replay.

```sh
tools/recomp/cargo build --release -p sgi-record
tools/recomp/check/run.sh run --release -- --abi o32 --work DIR --code-map FILE --prom FILE.prom.json --routines watch.txt
qemu-system-mips64 ... -plugin libsgi_record.so,routines=watch.txt,out=calls.jsonl
tools/recomp/record/qemu-test.sh qemu-system-mips64 libsgi_record.so
```

A line of `calls.jsonl` is one call: its argument registers, what its instructions read that it did not already know
(tagged with how many callees had returned by then), and what each callee returned. Up to 16 calls with different
arguments are kept per routine. Instructions are matched by address and bytes, so an OS reusing the addresses is ignored.

An emulator without QEMU's plugins, such as iris, is recorded through its GDB stub instead. It writes the same file.
The machine must be big-endian, and FPU loads are not recorded.

```sh
sgi-record-gdb --connect 127.0.0.1:1234 --routines watch.txt --out calls.jsonl
```

It needs QEMU 9.1 or later built with plugins. A watch list with 16-digit addresses is a 64-bit image's:
eight argument registers and whole addresses are recorded.
