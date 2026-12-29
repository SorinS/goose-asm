; hello32: writes a line to the console and exits (Windows x86): kernel32's
; GetStdHandle, WriteFile and ExitProcess, stdcall, their names decorated
; as the import library has them.
;
;     goose-asm -f win32 hello32.asm
;     lld-link hello32.obj kernel32.lib /subsystem:console /entry:start /safeseh:no
global _start
extern _GetStdHandle@4
extern _WriteFile@20
extern _ExitProcess@4

section .text
_start:
    push -11                    ; STD_OUTPUT_HANDLE
    call _GetStdHandle@4        ; IMAGE_REL_I386_REL32
    push 0                      ; no OVERLAPPED
    push written                ; IMAGE_REL_I386_DIR32
    push msglen
    push msg
    push eax                    ; the handle
    call _WriteFile@20
    mov eax, [ptr_msg]
    sub eax, msg                ; 0
    push eax
    call _ExitProcess@4

section .data
msg:     db "hello from goose-asm (win32)", 13, 10
msglen   equ $ - msg
ptr_msg: dd msg                 ; IMAGE_REL_I386_DIR32

section .bss
written: resd 1
