#!/bin/sh
# Run the checker, or its tests, in its container.
#   tools/recomp/check/run.sh test
#   tools/recomp/check/run.sh run --release -- --work DIR --image FILE --code-map FILE
# Paths under /scratch are visible at the same place inside.
set -eu
here=$(dirname "$(readlink -f "$0")")
cache=${RECOMP_CACHE:-/scratch/origami/rerecomp/cargo}
engine=${RE_ENGINE:-podman}
image=localhost/recomp-check:$(cat "$here/Containerfile" "$here/../typecheck/sysroot.sh" | sha256sum | cut -c1-16)
"$engine" image exists "$image" || "$engine" build -t "$image" -f "$here/Containerfile" "$here/.."
mkdir -p "$cache/home" "$cache/check-target"
exec "$engine" run --rm --userns=keep-id --security-opt label=disable --memory 16g --memory-swap 16g \
    -v "$here:/src" -v "$cache:/cache" -v /scratch:/scratch -w /src -e HOME=/tmp -e CARGO_HOME=/cache/home \
    -e CARGO_TARGET_DIR=/cache/check-target "$image" cargo "$@"
