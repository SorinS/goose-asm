; hello: puts a line through the C library, from main (Linux x86-64; a
; position-independent executable, as gcc and clang link by default).
;
;     goose-asm -f elf64 hello.asm && cc hello.o -o hello && ./hello
default rel
global main:function (main.end - main)
extern puts

section .text
main:
    sub rsp, 8                  ; the stack 16-byte aligned for the call
    lea rdi, [msg]              ; R_X86_64_PC32 to .rodata
    call puts wrt ..plt         ; R_X86_64_PLT32
    xor eax, eax
    add rsp, 8
    ret
.end:

section .rodata
msg: db "hello from goose-asm", 0

section .note.GNU-stack noalloc noexec nowrite progbits
