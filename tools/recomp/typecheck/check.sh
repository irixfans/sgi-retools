#!/bin/sh
# Check the type-check image on a good and a bad file.  tools/recomp/typecheck/check.sh [IMAGE]
set -eu
here=$(dirname "$(readlink -f "$0")")
engine=${RE_ENGINE:-podman}
image=${1:-localhost/recomp-typecheck:check}
[ $# -gt 0 ] || "$engine" build -q -t "$image" "$here" >/dev/null
work=$(mktemp -d "${CHECK_DIR:-$here}/typecheck.XXXXXX")
trap 'rm -rf "$work"' EXIT
# A pointer is as wide as a u32 only on the 32-bit target; libc stands for c2rust's imports.
cat > "$work/r_good.rs" <<'RS'
pub unsafe fn f(x: u32) -> u32 {
    let p = ::core::mem::transmute::<::libc::intptr_t, Option<unsafe extern "C" fn()>>(x as ::libc::intptr_t);
    ::core::mem::transmute::<Option<unsafe extern "C" fn()>, u32>(p)
}
RS
echo 'pub fn f() -> u32 { missing() }' > "$work/r_bad.rs"
"$engine" run --rm --network none --userns=keep-id --security-opt label=disable -v "$work:/w" "$image" \
    recomp-typecheck mips-unknown-linux-gnu 2
[ -f "$work/r_good.rs.typed" ] || { echo "FAIL good file: $(cat "$work/r_good.rs.rustc.log")"; exit 1; }
[ ! -f "$work/r_bad.rs.typed" ] && grep -q 'error\[E0425\]' "$work/r_bad.rs.rustc.log" || { echo "FAIL bad file passed"; exit 1; }
echo "PASS type check: the good file passes for the target, the bad one is reported"
