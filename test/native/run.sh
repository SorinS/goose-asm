#!/bin/sh
# run.sh GOOSE_ASM_ARM64 [CC]: the instructions run natively. Each NAME.s
# here is assembled with goose-asm-arm64 -f macho --gprefix _, linked with
# CC (default cc) and NAME.c, which calls its functions and checks what
# they give, and run. macOS on Apple silicon. A NAME.s whose instructions
# this processor lacks is skipped (NAME.req names the hw.optional.arm
# features it needs). The exit status is 1 when one fails.
set -u
GA=$1
CC=${2:-cc}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cd "$(dirname "$0")" || exit 2
if [ "$(uname -sm)" != "Darwin arm64" ]; then
    echo "  skip  test/native: needs macOS on Apple silicon"
    exit 0
fi
fail=0
for s in *.s; do
    name=${s%.s}
    missing=""
    if [ -f "$name.req" ]; then
        for f in $(cat "$name.req"); do
            [ "$(sysctl -n "hw.optional.arm.$f" 2>/dev/null)" = "1" ] || missing="$missing $f"
        done
    fi
    if [ -n "$missing" ]; then
        echo "  skip  $name: this processor lacks$missing"
        continue
    fi
    if ! "$GA" -f macho --gprefix _ -o "$D/$name.o" "$s" 2>"$D/err"; then
        echo "  FAIL  $name: goose-asm-arm64: $(head -3 "$D/err")"
        fail=1
        continue
    fi
    if ! $CC -O1 -o "$D/$name" "$name.c" "$D/$name.o" 2>"$D/err"; then
        echo "  FAIL  $name: link: $(head -3 "$D/err")"
        fail=1
        continue
    fi
    if out=$("$D/$name" 2>&1); then
        echo "  ok    $out"
    else
        echo "  FAIL  $name:"
        echo "$out" | sed 's/^/        /'
        fail=1
    fi
done
exit $fail
