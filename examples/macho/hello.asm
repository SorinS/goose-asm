; hello: puts a line through the C library, from main (macOS on x86-64: an
; Intel Mac, or Rosetta on Apple silicon). C's names take a leading
; underscore on macOS, which --gprefix _ puts on every global and extern.
;
;     goose-asm -f macho64 --gprefix _ hello.asm && cc -arch x86_64 hello.o -o hello && ./hello
build_version macos, 10, 13     ; LC_BUILD_VERSION, which ld wants to see
default rel
global main
extern puts

section .text
main:
    sub rsp, 8                  ; the stack 16-byte aligned for the call
    lea rdi, [msg]              ; X86_64_RELOC_SIGNED, against msg
    call puts                   ; X86_64_RELOC_BRANCH
    xor eax, eax
    add rsp, 8
    ret

section .rodata                 ; __TEXT,__const: nothing relocates it
msg: db "hello from goose-asm", 0
