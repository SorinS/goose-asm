#!/bin/sh
# build.sh GOOSE_ASM [DIR]: assembles hello64.asm (-f win64) and hello32.asm
# (-f win32) with goose-asm, makes kernel32's import libraries from the .def
# files (llvm-dlltool) and links the two into PE executables with lld-link,
# in DIR (default a new temporary directory, printed). LLD_LINK and
# DLLTOOL name the tools (default lld-link, and llvm-dlltool or Homebrew
# LLVM's). Running them needs Windows. The exit status is 1 when one fails.
set -u
GA=$1
D=${2:-$(mktemp -d)}
LLD_LINK=${LLD_LINK:-lld-link}
DLLTOOL=${DLLTOOL:-$(command -v llvm-dlltool || echo /opt/homebrew/opt/llvm/bin/llvm-dlltool)}
cd "$(dirname "$0")" || exit 2
mkdir -p "$D"
fail=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1: $2"; fail=1; }
"$DLLTOOL" -m i386:x86-64 -d kernel32.def -l "$D/kernel32-x64.lib" || bad "kernel32-x64.lib" "llvm-dlltool"
"$DLLTOOL" -m i386 -k -d kernel32-x86.def -l "$D/kernel32-x86.lib" || bad "kernel32-x86.lib" "llvm-dlltool"
if "$GA" -f win64 -o "$D/hello64.obj" hello64.asm &&
   "$LLD_LINK" /nologo "$D/hello64.obj" "$D/kernel32-x64.lib" /subsystem:console /entry:start /out:"$D/hello64.exe" 2>"$D/err"; then
    ok "hello64.exe"
else
    bad "hello64.exe" "$(head -3 "$D/err" 2>/dev/null)"
fi
if "$GA" -f win32 -o "$D/hello32.obj" hello32.asm &&
   "$LLD_LINK" /nologo "$D/hello32.obj" "$D/kernel32-x86.lib" /subsystem:console /entry:start /safeseh:no /out:"$D/hello32.exe" 2>"$D/err"; then
    ok "hello32.exe"
else
    bad "hello32.exe" "$(head -3 "$D/err" 2>/dev/null)"
fi
echo "  in $D"
exit $fail
