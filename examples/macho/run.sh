#!/bin/sh
# run.sh GOOSE_ASM [CC [FLAG...]]: assembles the examples here with
# goose-asm -f macho64 --gprefix _ (and -g -F dwarf, and --cfi), links them
# with CC (default cc) -arch x86_64 and the flags, and runs them. macOS: on
# an Intel Mac natively, on Apple silicon under Rosetta. The exit status is
# 1 when one fails.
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
for flags in "" "-g -F dwarf" "--cfi"; do
    name=${flags:-plain}
    for f in hello calls; do
        "$GA" -f macho64 --gprefix _ $flags -o "$D/$f.o" "$f.asm" || bad "$f.asm ($name)" "goose-asm refused it"
    done
    if $CC -arch x86_64 "$@" "$D/hello.o" -o "$D/hello" 2>"$D/err"; then
        out=$("$D/hello")
        if [ "$out" = "hello from goose-asm" ]; then ok "hello ($name)"; else bad "hello ($name)" "printed '$out'"; fi
    else
        bad "hello ($name)" "link: $(head -3 "$D/err")"
    fi
    if $CC -arch x86_64 "$@" calls.c "$D/calls.o" -o "$D/calls" 2>"$D/err"; then
        out=$("$D/calls")
        if [ "$out" = "calls: ok" ]; then ok "calls ($name)"; else bad "calls ($name)" "printed '$out'"; fi
    else
        bad "calls ($name)" "link: $(head -3 "$D/err")"
    fi
    if [ -s "$D/err" ]; then echo "        the linker: $(head -3 "$D/err")"; fi
done
exit $fail
