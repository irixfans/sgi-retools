# rulesgen

Writes the rewrite engine's [rules file](../RULES.md) for one image, and the register constants and windows it names, from
committed facts. Nothing in the output is edited by hand: fix the facts and run it again.

| Input | From |
|---|---|
| device windows | chips `devices/address-map.toml` |
| registers | `generated/json/` of chips and of each `--registers` repository (schema `defs-flat/1`) |
| names, integer data tables | the image's chips `code.json` |
| runtime crate and module paths | `--project`, a file of the consuming project: `runtime = "..."`, `registers = "..."` |

```sh
tools/recomp/cargo build --release -p sgi-rulesgen
sgi-rulesgen --chips CHIPS@REV --registers CRIME@REV --platform ip32 \
  --image-config tools/recomp/images/o2.toml --project PROJECT.toml --out DIR
```

`DIR` gets `rules.toml` and `registers.rs`. A region or register no rule covers is printed as `skipped:` with its reason.
Only integer tables chips marks `writable: false` are read big-endian; the others are listed as skipped. For a table that is
not a string, `false` is evidence rather than proof: a store through `$gp` or a loaded pointer is not seen.

64-bit images get no windows yet: the address map has no formula for the per-node bases.

Test with `tools/recomp/cargo test -p sgi-rulesgen`.
