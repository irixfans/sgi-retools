# check

Does each translated routine behave like the original? Both are run in Unicorn from the same registers and the same
memory, and compared on the result, the calls made and their arguments, the device accesses in order, and the bytes left
written. Callees are not run: each returns a made-up value, the same on both sides.

```sh
tools/recomp/check/run.sh test
tools/recomp/check/run.sh run --release -- --abi o32 --work DIR --code-map FILE --prom FILE.prom.json
```

For rewritten units, `--runtime` names the `recomp_rt` source and `--registers` the generated `registers.rs`.

`DIR` is the pipeline's work directory. Only units that type-checked are run, and verdicts go to `DIR/check/results.json`.

`--byte-order little` checks the rewrite built for and run in little-endian against the same big-endian original, into
`results-little.json`. A load gets the value the original would at that address and width, so a routine that reads the
same bytes at two widths differs.

`--calls` replays calls from [the recorder](../record/README.md) before the random ones.

A pass means no difference on the inputs tried. A routine whose original never returns on them is
reported as unchecked, as is one that needs privileged instructions. One that faults on all of them is tried again with memory that
is mostly pointers. Big-endian images of either width work; give `--abi` as the image's `images/*.toml` has it.
