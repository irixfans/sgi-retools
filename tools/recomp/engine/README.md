# engine

Rewrites c2rust's unit for one routine as a [rules file](../RULES.md) directs: primitive types, plain literals and C
strings, device windows and table reads through the runtime, names for placeholders.

```sh
tools/recomp/cargo build --release -p sgi-engine
sgi-engine --rules rules.toml --out DIR r_81000000.rs ...
```

`DIR` gets one unit per input and `report.json`, which lists what still reads as machine code in each: unnamed routines,
globals left as addresses, function pointers made from numbers, state machines.

Not done yet: globals as named statics, `[[struct]]` rules, state-machine restructuring.
