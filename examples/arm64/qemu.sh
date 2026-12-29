#!/bin/sh
# qemu.sh GOOSE_ASM_ARM64: assembles the examples here and qemu-rt.s (a
# runtime of puts, strcmp and exit by semihosting) with goose-asm-arm64 -f
# elf, compiles calls.c freestanding with CC (default aarch64-elf-gcc), links
# each program statically at 0x40000000 with LD (default aarch64-elf-ld, GNU
# ld) and runs it on QEMU's virt machine (QEMU, default qemu-system-aarch64)
# with semihosting: where no AArch64 Linux is at hand. The exit status is 1
# when one fails.
set -u
GA=$1
CC=${CC:-aarch64-elf-gcc}
LD=${LD:-aarch64-elf-ld}
QEMU=${QEMU:-qemu-system-aarch64}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cd "$(dirname "$0")" || exit 2
fail=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1: $2"; fail=1; }
for f in hello calls abs qemu-rt; do
    "$GA" -f elf -o "$D/$f.o" "$f.s" || bad "$f.s" "goose-asm-arm64 refused it"
done
printf 'int puts(const char *);\n' > "$D/stdio.h"
printf 'int strcmp(const char *, const char *);\n' > "$D/string.h"
$CC -O2 -ffreestanding -fno-builtin -I"$D" -c -o "$D/calls_c.o" calls.c || bad calls.c "$CC refused it"
run() {
    name=$1; want=$2; shift 2
    if $LD -static -nostdlib -Ttext=0x40000000 -e _start -o "$D/$name.elf" "$D/qemu-rt.o" "$@" 2>"$D/err"; then
        out=$($QEMU -M virt -cpu cortex-a72 -nographic -semihosting -kernel "$D/$name.elf" 2>&1)
        if [ "$out" = "$want" ]; then ok "$name (QEMU virt)"; else bad "$name (QEMU virt)" "printed '$out'"; fi
    else
        bad "$name" "link: $(head -3 "$D/err")"
    fi
}
run hello "hello from goose-asm" "$D/hello.o"
run calls "calls: ok" "$D/calls.o" "$D/calls_c.o"
run abs "$(printf 'abs: an address from movz and movk\nabs: a 64-bit address')" "$D/abs.o"
exit $fail
