#!/bin/sh
# build.sh GRAKEN OUT: builds arm64_decode, goose-asm's driver of DeepMind's
# AArch64 decoder (Decode.lean), against the Graken checkout GRAKEN, into
# OUT. lake builds the model's modules in GRAKEN's .lake, so give it a
# checkout you may build in. Needs elan (the toolchain is GRAKEN's).
set -eu
G=$(cd "$1" && pwd)
OUT=$2
here=$(cd "$(dirname "$0")" && pwd)
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cp "$here/Decode.lean" "$D/"
cp "$G/lean-toolchain" "$D/"
cat > "$D/lakefile.toml" <<TOML
name = "arm64decode"

[[require]]
name = "graken"
path = "$G"

[[lean_exe]]
name = "arm64_decode"
root = "Decode"
TOML
(cd "$D" && lake build arm64_decode >&2)
cp "$D/.lake/build/bin/arm64_decode" "$OUT"
