#!/bin/sh
# run.sh GOOSE_ASM [CC [LINKFLAG...]]: assembles the examples here with
# goose-asm -f elf64, links them with CC (default cc) and the link flags
# (such as -fuse-ld=lld), and runs them: hello and calls as position-
# independent executables (-fPIE -pie) and not (-fno-PIE -no-pie), abs32
# not. Linux x86-64. The exit status is 1 when one fails.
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
for f in hello calls abs32; do
    "$GA" -f elf64 -o "$D/$f.o" "$f.asm" || bad "$f.asm" "goose-asm refused it"
done
for kind in pie no-pie; do
    pie=$(if [ $kind = pie ]; then echo "-fPIE -pie"; else echo "-fno-PIE -no-pie"; fi)
    if $CC "$@" $pie "$D/hello.o" -o "$D/hello" 2>"$D/err"; then
        out=$("$D/hello")
        if [ "$out" = "hello from goose-asm" ]; then ok "hello ($kind)"; else bad "hello ($kind)" "printed '$out'"; fi
    else
        bad "hello ($kind)" "link: $(head -3 "$D/err")"
    fi
    if $CC "$@" $pie calls.c "$D/calls.o" -o "$D/calls" 2>"$D/err"; then
        out=$("$D/calls")
        if [ "$out" = "calls: ok" ]; then ok "calls ($kind)"; else bad "calls ($kind)" "printed '$out'"; fi
    else
        bad "calls ($kind)" "link: $(head -3 "$D/err")"
    fi
done
if $CC "$@" -fno-PIE -no-pie "$D/abs32.o" -o "$D/abs32" 2>"$D/err"; then
    out=$("$D/abs32")
    want=$(printf 'abs32: a 32-bit address\nabs32: a 64-bit address')
    if [ "$out" = "$want" ]; then ok "abs32 (no-pie)"; else bad "abs32 (no-pie)" "printed '$out'"; fi
else
    bad "abs32 (no-pie)" "link: $(head -3 "$D/err")"
fi
exit $fail
