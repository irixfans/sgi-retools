#!/bin/sh
# Run the checker, or its tests, in its container.
#   tools/recomp/check/run.sh test
#   tools/recomp/check/run.sh run --release -- --abi o32 --work DIR --code-map FILE --prom FILE
# Paths under RECOMP_ROOT are visible at the same place inside.
set -eu
here=$(dirname "$(readlink -f "$0")")
cache=${RECOMP_CACHE:-/scratch/origami/rerecomp/cargo}
# mounting more than the work tree stops other users of the disk from telling what is in use
root=${RECOMP_ROOT:-/scratch/origami/rerecomp}
engine=${RE_ENGINE:-podman}
image=localhost/recomp-check:$(cat "$here/Containerfile" "$here/../typecheck/sysroot.sh" | sha256sum | cut -c1-16)
if ! "$engine" image exists "$image"; then
    "$engine" build --label recomp.tree="$here" -t "$image" -f "$here/Containerfile" "$here/.."
    # only this tree's older recipes go: the store is shared, and other tags are other sessions'
    "$engine" images --filter label=recomp.tree="$here" --filter reference=localhost/recomp-check --format '{{.Tag}}' | grep -Ex '[0-9a-f]{16}' | while read -r tag; do
        [ "localhost/recomp-check:$tag" = "$image" ] || "$engine" rmi "localhost/recomp-check:$tag" || :
    done
fi
mkdir -p "$cache/home" "$cache/check-target"
exec "$engine" run --rm --userns=keep-id --security-opt label=disable --memory 16g --memory-swap 16g \
    -v "$here:/src" -v "$cache:/cache" -v "$root:$root" -w /src -e HOME=/tmp -e CARGO_HOME=/cache/home \
    -e CARGO_TARGET_DIR=/cache/check-target "$image" cargo "$@"
