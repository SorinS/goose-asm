BITS 64
; hello: write a line to stdout and exit (Linux x86-64 system calls).
%define SYS_WRITE 1
%define SYS_EXIT  60
global _start
_start:
    mov eax, SYS_WRITE
    mov edi, 1                  ; stdout
    lea rsi, [rel msg]
    mov edx, msglen
    syscall
    call count                  ; rax = the length again, by a loop
    cmp rax, msglen
    jne .bad
    mov eax, SYS_EXIT
    xor edi, edi
    syscall
.bad:
    mov eax, SYS_EXIT
    mov edi, 1
    syscall
count:                          ; strlen of msg, up to its newline
    xor eax, eax
.next:
    lea rcx, [rel msg]
    cmp byte [rcx+rax], 10
    je .done
    inc rax
    jmp .next
.done:
    inc rax
    ret
msg:    db "Hello from goose-asm", 10
msglen  equ $-msg
