#!/bin/sh
# test/cfi/run-macho.sh GOOSE_ASM [DIR]: unwinding through goose-asm --cfi's
# __TEXT,__eh_frame, on macOS (make unwind-cfi-macho). u.asm, goose-goose's
# function shapes, is assembled with -f macho64 --gprefix _ and --cfi, -g
# --cfi and neither, into DIR (default build/cfi-macho), and linked for
# x86-64 (natively on an Intel Mac, under Rosetta on Apple silicon) with
#   t.c   whose callbacks walk the stack with _Unwind_Backtrace and check
#         that the asm function that called them and main are on it;
#   x.cc  which throws C++ exceptions through the asm frames, and checks
#         that the values its caller keeps in callee-saved registers
#         survive them.
# The linker makes the compact unwind information of the FDEs where it can
# and keeps the others. The --cfi objects must pass both; the object without
# --cfi is there to show what fails without it. CC and CXX name the
# compilers (cc, c++).
set -u
GA=$1
DIR=${2:-build/cfi-macho}
HERE=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-cc}
CXX=${CXX:-c++}
mkdir -p "$DIR"
cd "$DIR" || exit 1
"$GA" -f macho64 --gprefix _ --cfi "$HERE/u.asm" -o u-cfi.o || exit 1
"$GA" -f macho64 --gprefix _ -g --cfi "$HERE/u.asm" -o u-g.o || exit 1
"$GA" -f macho64 --gprefix _ "$HERE/u.asm" -o u-plain.o || exit 1
fail=0
for v in cfi g plain; do
    $CC -arch x86_64 -O1 "$HERE/t.c" u-$v.o -o t-$v 2>/dev/null || exit 1
    $CXX -arch x86_64 -O2 "$HERE/x.cc" u-$v.o -o x-$v 2>/dev/null || exit 1
done
echo "_Unwind_Backtrace through the asm frames:"
for v in cfi g plain; do
    out=$(./t-$v 2>&1 | tail -1)
    printf '  %-6s %s\n' $v "$out"
    case $v:$out in plain:*) ;; *:ok*) ;; *) fail=1 ;; esac
done
echo "C++ exceptions through the asm frames:"
for v in cfi g plain; do
    out=$(sh -c "./x-$v" 2>&1 | tail -1)
    printf '  %-6s %s\n' $v "$out"
    case $v:$out in plain:*) ;; *:ok*) ;; *) fail=1 ;; esac
done
[ $fail -eq 0 ] && echo "unwind-cfi-macho: all passed" || echo "unwind-cfi-macho: FAILED"
exit $fail
