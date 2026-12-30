#!/bin/sh
# test/cfi/arm64/run-macho.sh GOOSE_ASM_ARM64 [DIR]: unwinding through
# goose-asm-arm64's Mach-O unwind information on Apple silicon (make
# unwind-arm64-macho). d.s, the function shapes with their .cfi_*
# directives, is assembled as it is ("cfi"); without the directives (u.s,
# made here) it is assembled with --cfi ("synth"), with -g --cfi ("g"), and
# with neither ("plain"), into DIR (default build/cfi-arm64), and linked
# with
#   t.c   whose callback walks the stack with _Unwind_Backtrace and checks
#         that the asm function that called it and main are on it;
#   x.cc  which throws C++ exceptions through the asm frames, and checks
#         that the values its caller keeps in callee-saved registers
#         survive them.
# Each object but the plain one must pass both; the plain one is there to
# show what fails without unwind information. CC and CXX name the
# compilers (cc, c++).
set -u
GA=$1
DIR=${2:-build/cfi-arm64}
HERE=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-cc}
CXX=${CXX:-c++}
if [ "$(uname -sm)" != "Darwin arm64" ]; then
    echo "  skip  unwind-arm64-macho: needs macOS on Apple silicon"
    exit 0
fi
mkdir -p "$DIR"
cd "$DIR" || exit 1
grep -v '^[[:space:]]*\.cfi_' "$HERE/d.s" > u.s
"$GA" -f macho --gprefix _ -o u-cfi.o "$HERE/d.s" || exit 1
"$GA" -f macho --gprefix _ --cfi -o u-synth.o u.s || exit 1
"$GA" -f macho --gprefix _ -g --cfi -o u-g.o u.s || exit 1
"$GA" -f macho --gprefix _ -o u-plain.o u.s || exit 1
fail=0
for v in cfi synth g plain; do
    $CC -O1 "$HERE/t.c" u-$v.o -o t-$v || exit 1
    $CXX -O2 "$HERE/x.cc" u-$v.o -o x-$v || exit 1
done
echo "_Unwind_Backtrace through the asm frames:"
for v in cfi synth g plain; do
    out=$(./t-$v 2>&1 | tail -1)
    printf '  %-6s %s\n' $v "$out"
    case $v:$out in plain:*) ;; *:ok*) ;; *) fail=1 ;; esac
done
echo "C++ exceptions through the asm frames:"
for v in cfi synth g plain; do
    out=$(sh -c "./x-$v" 2>&1 | tail -1)
    printf '  %-6s %s\n' $v "$out"
    case $v:$out in plain:*) ;; *:ok*) ;; *) fail=1 ;; esac
done
[ $fail -eq 0 ] && echo "unwind-arm64-macho: all passed" || echo "unwind-arm64-macho: FAILED"
exit $fail
