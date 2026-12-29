; calls: functions C calls (calls.c), which call C back and use C's data,
; their own data in .rodata, .data and .bss, a common block, a table of
; absolute addresses and a thread-local variable (Linux x86-64; position
; independent).
;
;     goose-asm -f elf64 calls.asm && cc calls.c calls.o -o calls && ./calls
default rel
global add3:function (add3.end - add3)
global sum_table:function
global bump:function
global call_back:function
global fill_scratch:function
global tls_add:function
global counter:data 8
global calls_tv:data 4          ; ..gottpoff needs a global symbol
extern c_value                  ; an int of C's
extern c_square                 ; int c_square(int)
common scratch 64:16

section .text
add3:                           ; long add3(long a, long b, long c)
    lea rax, [rdi+rsi]
    add rax, rdx
    ret
.end:

sum_table:                      ; long sum_table(void): through table_ptr
    mov rcx, [table_ptr]
    mov rax, [rcx]
    add rax, [rcx+8]
    add rax, [rcx+16]
    add rax, [rcx+24]
    ret

bump:                           ; long bump(void): ++counter
    inc qword [counter]
    mov rax, [counter]
    ret

call_back:                      ; int call_back(int x): c_square(x) + c_value
    sub rsp, 8
    call c_square wrt ..plt
    mov rcx, [c_value wrt ..got] ; R_X86_64_GOTPCREL
    add eax, [rcx]
    add rsp, 8
    ret

fill_scratch:                   ; void fill_scratch(void): "goose" in scratch
    lea rdi, [scratch]
    lea rsi, [word5]
    mov ecx, 6
    rep movsb
    ret

tls_add:                        ; int tls_add(int x): calls_tv += x, in this thread
    mov rcx, [calls_tv wrt ..gottpoff] ; R_X86_64_GOTTPOFF
    add [fs:rcx], edi
    mov eax, [fs:rcx]
    ret

section .rodata
table:  dq 1, 2, 3, 4
word5:  db "goose", 0

section .data
counter:   dq 41
table_ptr: dq table             ; R_X86_64_64 to .rodata

section .tbss
calls_tv: resd 1

section .note.GNU-stack noalloc noexec nowrite progbits
