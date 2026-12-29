; hello64: writes a line to the console and exits (Windows x64): kernel32's
; GetStdHandle, WriteFile and ExitProcess, the Microsoft x64 calling
; convention (rcx, rdx, r8, r9, 32 bytes of shadow space).
;
;     goose-asm -f win64 hello64.asm
;     lld-link hello64.obj kernel32.lib /subsystem:console /entry:start
default rel
global start
extern GetStdHandle
extern WriteFile
extern ExitProcess

section .text
start:
    sub rsp, 56                 ; shadow space, the fifth argument, alignment
    mov ecx, -11                ; STD_OUTPUT_HANDLE
    call GetStdHandle
    mov rcx, rax                ; the handle
    lea rdx, [msg]              ; IMAGE_REL_AMD64_REL32 to .rdata
    mov r8d, msglen
    lea r9, [written]
    mov qword [rsp+32], 0       ; no OVERLAPPED
    call WriteFile
    mov ecx, [table+8]          ; 0: through a table of addresses
    sub ecx, [table+8]
    call ExitProcess

section .rdata
msg:    db "hello from goose-asm (win64)", 13, 10
msglen  equ $ - msg
table:  dq msg, msglen          ; IMAGE_REL_AMD64_ADDR64
        dd start wrt ..imagebase ; IMAGE_REL_AMD64_ADDR32NB

section .bss
written: resd 1
