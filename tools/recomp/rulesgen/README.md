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

A 64-bit window's base is its region's `base_formula` at nasid 0 and widget 0. A formula with either variable also gets
`variable_shift`, the lowest shift of one, and a `NodeWindow` in `registers.rs`. A region with no formula, or with a
`base_note`, is skipped; a formula outside the map's grammar is an error.

A row that lies inside another unit's row with the same formula, where that row has `base = 0`, is not a window. Its
unit's offsets are offsets in the outer window, and its registers join the outer window and the outer unit's module in
`registers.rs`. Where two registers share an offset or a name, the outer unit's wins, then the nested units in name order.
A nested register outside its unit's rows is skipped.

Test with `tools/recomp/cargo test -p sgi-rulesgen`.
