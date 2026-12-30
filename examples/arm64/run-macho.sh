#!/bin/sh
# run-macho.sh GOOSE_ASM_ARM64 [CC [FLAG...]]: assembles the examples here
# with goose-asm-arm64 -f macho --gprefix _ (Darwin's leading underscore on
# the C names), links them with CC (default cc) and the flags, and runs
# them: hello, calls and macho; and tlv, in Apple's syntax (no --gprefix).
# macOS on Apple silicon. The exit status is 1 when one fails.
set -u
GA=$1
CC=${2:-cc}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] && shift
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cd "$(dirname "$0")" || exit 2
fail=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1: $2"; fail=1; }
for f in hello calls macho; do
    "$GA" -f macho --gprefix _ -o "$D/$f.o" "$f.s" || bad "$f.s" "goose-asm-arm64 refused it"
done
"$GA" -f macho -o "$D/tlv.o" tlv.s || bad tlv.s "goose-asm-arm64 refused it"
run() {
    name=$1; want=$2; shift 2
    if $CC "$@" -o "$D/$name" 2>"$D/err"; then
        out=$("$D/$name")
        if [ "$out" = "$want" ]; then ok "$name"; else bad "$name" "printed '$out'"; fi
        if [ -s "$D/err" ]; then echo "        the linker: $(head -3 "$D/err")"; fi
    else
        bad "$name" "link: $(head -3 "$D/err")"
    fi
}
run hello "hello from goose-asm" "$@" "$D/hello.o"
run calls "calls: ok" "$@" calls.c "$D/calls.o"
# (maybe_there, a weak reference, is defined nowhere: -U lets it be.)
run macho "macho: ok" "$@" macho.c "$D/macho.o" -Wl,-U,_maybe_there
run tlv "tlv: ok" "$@" tlv.c "$D/tlv.o"
exit $fail
