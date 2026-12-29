; abs32: a position-dependent program (cc -no-pie): absolute 32-bit
; addresses in the code, a 64-bit one, and a plain call into the C library.
;
;     goose-asm -f elf64 abs32.asm && cc -no-pie abs32.o -o abs32 && ./abs32
default abs
global main:function
extern puts

section .text
main:
    push rbx
    mov edi, msg                ; R_X86_64_32
    call puts                   ; R_X86_64_PC32 (the linker makes it a PLT call)
    mov rbx, qword msg2         ; R_X86_64_64
    mov rdi, rbx
    call puts
    mov eax, [answer]           ; R_X86_64_32S, an absolute address
    sub eax, 42
    pop rbx
    ret

section .data
answer: dd 42

section .rodata
msg:  db "abs32: a 32-bit address", 0
msg2: db "abs32: a 64-bit address", 0

section .note.GNU-stack noalloc noexec nowrite progbits
