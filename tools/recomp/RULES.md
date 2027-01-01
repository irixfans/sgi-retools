# Rewrite rules file, format 1

Status: draft. The engine is not built yet; anything here can still change. After the first engine commit, a change that
alters the meaning of an existing file bumps `format`.

The rewrite engine reads c2rust's Rust for one routine and writes idiomatic Rust. A rules file says what the addresses,
types and pseudo-operations in it mean. The engine takes `--rules FILE` (repeatable); tables merge, and a later file wins
on the same key. A file may also pull others in with `include`, resolved relative to itself. Included files are read
first. An unknown key is an error, so a typo cannot silently turn a rule off.

```toml
format = 1
include = ["common.toml"]

[image]
pointer_bits = 32                    # 32 (o32) or 64 (n64); 64-bit window accesses are allowed either way
# Addresses that name one place are compared by physical address: these are the segments to strip.
alias_masks = [["0xa0000000", "0xbfffffff", "0x1fffffff"], ["0x80000000", "0x9fffffff", "0x1fffffff"]]

[types]                              # C or Ghidra type name = Rust type
undefined4 = "u32"
uint = "u32"

[names]                              # address = routine name; replaces FUN_..., func_0x... and constant calls
"0x810442dc" = "printf"

[[window]]                           # a device window
path = "prom_rt::CRIME"              # the Rust value the accessors are called on
base = "0xb4000000"
size = "0x10000"
widths = [32, 64]                    # access widths (bits) the window takes; another width is reported
variable_shift = 32                  # optional: address terms shifted this far or more select the instance
registers = "prom_rt::crime"         # module of the register constants
[window.offsets]                     # offset in the window = constant in `registers`
"0x8" = "INTMASK"
"0x100" = { name = "CPU_ENABLE", stride = "0x8", count = 2 }   # a register array

[[struct]]                           # a typed struct pointer that stands for a window
type = "crime_regs"                  # type name from the image's type header
window = "prom_rt::CRIME"            # the `path` of a window; the field's offset selects the register
[struct.fields]                      # field name = offset in the window
intmask = "0x8"

[[data]]                             # SGI data tables, stored big-endian in both builds
start = "0x81048e70"
end = "0x81054100"                   # exclusive
read = "prom_rt::be_read{bits}"      # called with the address; {bits} is the access width

[[symbol]]                           # a datum; a constant inside it becomes a symbol
start = "0x81049440"
size = "0x10"

[code]                                # a routine's start; a constant equal to it names the routine
"0x8101883c" = "_exception_handler"

[privileged]                         # pseudo-operation name in c2rust's output = replacement
# {N} is argument N, which must be a constant; {aN} is argument N as an expression.
"getCopReg" = "recomp_rt::mfc0::<{0}>()"
"cacheOp" = "recomp_rt::cache::<{0}>({a1})"

[cp0]                                # CP0 registers c2rust shows as extern statics, such as `Status`
read32 = "recomp_rt::mfc0::<{0}>()"  # {0} = register number, {a1} = the value written
write32 = "recomp_rt::mtc0::<{0}>({a1})"
read64 = "recomp_rt::dmfc0::<{0}>()"
write64 = "recomp_rt::dmtc0::<{0}>({a1})"
[cp0.registers]                      # static's name = register number
Status = 12
PRId = 15

[access64]                           # 32-bit images only: the runtime's one-instruction 64-bit load and store
read = "recomp_rt::load64"           # fn(*const u64) -> u64
write = "recomp_rt::store64"         # fn(*mut u64, u64)

[device_memory]                      # structures a device reads by DMA; the runtime orders their bytes
path = "prom_rt::bus"                # read8..read64(*const uN) -> uN, write8..write64(*mut uN, uN)
types = ["ax_port"]                  # structure names as the types file declares them

[unaligned]                          # routine start = access widths (bits) it has unaligned instruction pairs for
"0xc0000000130e5e74" = [64]

[[attributes]]                       # first entry whose range holds the routine's address wins; none means no attribute
start = "0xc00000001fc00000"
end = "0xc00000001fd00000"
offset_from = "0xc00000001fc00000"
lines = ['#[link_section = ".text.fn_{offset:05x}"]', '#[export_name = "rb_fn_{offset:05x}"]']
```

## What the engine does with them

- A load or store whose address folds to a constant inside a window becomes `path.read32(registers::NAME)` or
  `path.write64(registers::NAME, v)`. An offset with no name uses the number. The fold follows casts, sums, shifts and a
  local assigned once from a constant. A device access stays exactly one access of the same width, in the same order.
- With `variable_shift`, the address parts shifted that far or more (a node number at bits 32 and up, or'ed or added
  to the base) are not part of the window match. They are passed first: `hub.read64(node << 32, REG)`.
- An offset inside a register array takes the index: `path.read64(registers::CPU_ENABLE(i))`, where `i` is the
  constant or variable term that is a multiple of `stride`.
- Every other load or store through a raw pointer becomes `core::ptr::read_volatile` or `write_volatile`, so rustc
  keeps its width and its place. On a 32-bit image rustc splits a 64-bit one in two, so with `[access64]` it
  calls the runtime instead; neither function swaps bytes.
- In a routine listed in `[unaligned]`, an access of a listed width that would be `read_volatile` or `write_volatile` goes
  through a packed struct where its address is misaligned, which rustc compiles to the unaligned instructions. `sgi-recomp translate` writes the table to
  `symbols.toml`.
- An unsigned divide by a variable uses `.max(1)` on it: MIPS `divu` does not trap on zero, where Rust panics.
- `*p = *p & mask | value`, where the mask is all ones shifted by whole bytes, is how Ghidra shows an `swl`, `swr`, `sdl` or `sdr`
  on its own. It becomes byte stores of the bytes outside the mask.
- With `[device_memory]`, an access reached through a pointer to a listed structure calls `read{bits}` or
  `write{bits}` in `path`, for the width of that access, which can differ from the field's. So does a local that is only ever
  assigned such a pointer. A pointer loaded out of such a structure does not carry the rule to what it points at. An access of unknown width is reported.
- A `[[struct]]` rule does the same for `(*p).field` when `p` has that type.
- A read or write of a static named in `[cp0.registers]` becomes the `[cp0]` call, and its `extern` declaration is
  dropped. The statics are all declared 64-bit, so the width comes from the routine's CP0 instructions, not the type.
- A global c2rust shows as a dereference of a constant address, whatever Ghidra named it (`DAT_`, `_DAT_`, `uRam` and
  so on), is that address: windows, `[[data]]` ranges and alias masks apply to it.
- A load from a `[[data]]` range becomes the `read` call. A store into one is reported.
- Any other constant inside a `[[symbol]]` datum, after windows and `read` calls are chosen by the original address,
  becomes `addr_of_mut!(g_<start>) as usize` plus its offset from `start`, with `static mut g_<start>: u8` declared.
  An uncached view of a datum is that symbol plus the difference. The link step places `g_<start>`. `sgi-recomp
  translate` writes these rules from the facts to `<work>/symbols.toml`.
- A constant equal to a `[code]` address becomes `<name> as usize`, with `fn <name>();` declared when the unit has no
  declaration of it. `sgi-recomp translate` writes these to `symbols.toml` too.
- A constant call target, `FUN_...` or `func_0x...` takes its name from `[names]`; with no entry it keeps the name and is
  reported.
- Output that still has a register name, a `fn_<hex>` identifier, `asm!`, an integer cast to a function pointer or a
  `current_block` state machine is reported per routine, so a lint can count what is left.
