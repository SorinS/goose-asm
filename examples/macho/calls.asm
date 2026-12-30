; calls: functions C calls (calls.c), which call C back and use C's data
; through the GOT and its thread-local variable through its descriptor;
; their own data in __DATA,__const, __DATA,__data and __DATA,__bss, a common
; block, a table of absolute addresses, a private external function (macOS
; on x86-64; position independent, as every macOS program is).
;
;     goose-asm -f macho64 --gprefix _ calls.asm && cc -arch x86_64 calls.c calls.o -o calls && ./calls
build_version macos, 10, 13
default rel
global add3
global sum_table
global bump
global call_back
global fill_scratch
global tls_add
global twice
global counter
global helper:private_extern    ; N_PEXT: seen by the static linker, not exported
extern c_value                  ; an int of C's
extern c_square                 ; int c_square(int)
extern c_tls                    ; a _Thread_local int of C's
common _scratch 64              ; a common takes no global prefix (nasm's rule): C's name

section .text
add3:                           ; long add3(long a, long b, long c)
    lea rax, [rdi+rsi]
    add rax, rdx
    ret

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
    call c_square               ; X86_64_RELOC_BRANCH
    mov rcx, [rel c_value wrt ..gotpcrel] ; X86_64_RELOC_GOT_LOAD
    add eax, [rcx]
    add rsp, 8
    ret

fill_scratch:                   ; void fill_scratch(void): "goose" in scratch
    mov rdi, [rel _scratch wrt ..gotpcrel]
    lea rsi, [word5]
    mov ecx, 6
    rep movsb
    ret

tls_add:                        ; int tls_add(int x): c_tls += x, in this thread
    push rbx
    mov ebx, edi
    mov rdi, [rel c_tls wrt ..tlvp] ; X86_64_RELOC_TLV: the variable's descriptor
    call [rdi]                  ; its address, in rax
    add [rax], ebx
    mov eax, [rax]
    pop rbx
    ret

twice:                          ; long twice(long x): helper(helper(x))
    call helper
    mov rdi, rax
    jmp helper

helper:                         ; long helper(long x): x * 2
    lea rax, [rdi+rdi]
    ret

section .rodata align=8         ; Mach-O sections are byte-aligned unless told
table:  dq 1, 2, 3, 4
word5:  db "goose", 0

section .data align=8
counter:   dq 41
table_ptr: dq table             ; X86_64_RELOC_UNSIGNED, against table

section .bss align=8
unused: resq 1
