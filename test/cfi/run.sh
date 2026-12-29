#!/bin/sh
# test/cfi/run.sh GOOSE_ASM|--objects [DIR]: unwinding through goose-asm --cfi's
# unwind information, on x86-64 Linux (make unwind-cfi). u.asm holds
# goose-goose's function shapes (a frame with a call, panic paths with and
# without a frame, two of them, a tail call, an epilogue with a move inside
# it); it is assembled with --cfi, with -g --cfi and without, into DIR
# (default build/cfi), and linked with
#   t.c   whose callbacks walk the stack with glibc's backtrace() and check
#         that the asm function that called them and main are on it;
#   x.cc  which throws C++ exceptions through the asm frames, and checks
#         that the values its caller keeps in callee-saved registers
#         survive them;
# and gdb stops at every instruction of the asm functions, where its
# backtrace must reach main. The --cfi objects must pass all three; the
# object without --cfi is there to show what fails without it. CC, CXX and
# GDB name the tools (cc, c++, gdb; no gdb, no gdb test). With --objects
# the three objects are in DIR already (goose-asm's objects are the same
# wherever it runs: assembled on another machine).
set -u
GA=$1
DIR=${2:-build/cfi}
HERE=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-cc}
CXX=${CXX:-c++}
GDB=${GDB:-gdb}
mkdir -p "$DIR"
cd "$DIR" || exit 1
if [ "$GA" != --objects ]; then
    "$GA" -f elf64 --cfi "$HERE/u.asm" -o u-cfi.o || exit 1
    "$GA" -f elf64 -g --cfi "$HERE/u.asm" -o u-g.o || exit 1
    "$GA" -f elf64 "$HERE/u.asm" -o u-plain.o || exit 1
fi
fail=0
for v in cfi g plain; do
    $CC -O1 -rdynamic "$HERE/t.c" u-$v.o -o t-$v -ldl || exit 1
    $CXX -O2 "$HERE/x.cc" u-$v.o -o x-$v || exit 1
done
echo "backtrace() through the asm frames:"
for v in cfi g plain; do
    out=$(./t-$v | tail -1)
    printf '  %-6s %s\n' $v "$out"
    case $v:$out in plain:*) ;; *:ok*) ;; *) fail=1 ;; esac
done
echo "C++ exceptions through the asm frames:"
for v in cfi g plain; do
    out=$(sh -c "./x-$v" 2>&1 | tail -1)
    printf '  %-6s %s\n' $v "$out"
    case $v:$out in plain:*) ;; *:ok*) ;; *) fail=1 ;; esac
done
if command -v "$GDB" >/dev/null 2>&1; then
    # A breakpoint at each instruction of each function (its offset from
    # the function's global symbol), and at each stop a backtrace.
    objdump -d --no-show-raw-insn u-cfi.o | awk '
        /^[0-9a-f]+ <[^>.]+>:$/ { name = substr($2, 2, length($2) - 3); base = $1; next }
        /^ *[0-9a-f]+:\t/ && name != "" { a = $1; sub(/:$/, "", a); print "break *(" name "+(0x" a "-0x" base "))"; n++ }
        END { print "commands 1-" n; print "silent"; print "bt"; print "continue"; print "end" }' > bt.gdb
    printf 'set pagination off\nset confirm off\nset print frame-arguments none\nsource bt.gdb\nrun\nquit\n' > run.gdb
    echo "gdb: a backtrace at every instruction of the asm functions:"
    for v in cfi g plain; do
        "$GDB" -batch -x run.gdb ./t-$v > gdb-$v.txt 2>&1
        stops=$(grep -c '^#0 ' gdb-$v.txt)
        good=$(awk '/^#0 /{ if (b != "") print b; b = $0; next } { b = b " " $0 } END { print b }' gdb-$v.txt | grep -c ' in main ')
        places=$(grep '^#0 ' gdb-$v.txt | awk '{ $1 = ""; print ($2 ~ /^0x/) ? $2 : $0 }' | sort -u | wc -l)
        printf '  %-6s %d stops at %d instructions, %d with main in the backtrace\n' $v $stops $places $good
        if [ $v != plain ] && { [ $stops -eq 0 ] || [ $stops -ne $good ]; }; then fail=1; fi
    done
else
    echo "gdb: not found, no gdb test"
fi
[ $fail -eq 0 ] && echo "unwind-cfi: all passed" || echo "unwind-cfi: FAILED"
exit $fail
