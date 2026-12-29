; goose-goose's function shapes, for unwinding tests: a frame with calls,
; panic paths (one and two, with and without a frame), a tail call, an
; epilogue with an instruction inside it.
section .text
global gg_framed
global gg_leaf_tail
global gg_framed_tail
global gg_two_tails
global gg_tailcall
global gg_epi_mid
global gg_end
extern cb
extern cb_noreturn
extern cb_noreturn2
extern cb_tail

gg_framed:                      ; long gg_framed(long a, long b): cb(a) + b, rbx/r12/r13 live across the call
	push	rbx
	push	r12
	push	r13
	sub	rsp, 16
	mov	rbx, rdi
	mov	r12, rsi
	lea	r13, [rbx+r12]
	mov	rdi, rbx
	call	cb
	add	rax, r12
	add	rax, r13
	sub	rax, rbx
	sub	rax, rbx
.Lret:
	add	rsp, 16
	pop	r13
	pop	r12
	pop	rbx
	ret

gg_leaf_tail:                   ; long gg_leaf_tail(long i): i + 1, a panic for i >= 4
	cmp	rdi, 4
	jae	.Lbounds
	lea	rax, [rdi+1]
	ret
	mov	ecx, ecx
.Lbounds:
	sub	rsp, 8
	call	cb_noreturn

gg_framed_tail:                 ; long gg_framed_tail(long i): cb(i) for i < 4, a panic otherwise
	push	rbx
	sub	rsp, 16
	mov	rbx, rdi
	cmp	rbx, 4
	jae	.Lbounds
	call	cb
	add	rax, rbx
.Lret:
	add	rsp, 16
	pop	rbx
	ret
	mov	ecx, ecx
	mov	ecx, ecx
.Lbounds:
	call	cb_noreturn

gg_two_tails:                   ; long gg_two_tails(long i, long n): panics 1 (i > n) and 2 (i == n)
	cmp	rdi, rsi
	ja	.Lslice
	cmp	rdi, rsi
	je	.Lbounds
	mov	rax, rdi
	ret
.Lbounds:
	sub	rsp, 8
	call	cb_noreturn
.Lslice:
	sub	rsp, 8
	call	cb_noreturn2

gg_tailcall:                    ; long gg_tailcall(long a): cb_tail(a & 63), a tail call
	sub	rsp, 8
	and	rdi, 63
	add	rsp, 8
	jmp	cb_tail
.Lret:
	add	rsp, 8
	ret

gg_epi_mid:                     ; long gg_epi_mid(long a): cb(a) + 1, a move inside the epilogue
	push	rbx
	push	r12
	push	r13
	mov	rbx, rdi
	call	cb
	lea	r12, [rax+1]
	mov	rax, r12
.Lret:
	pop	r13
	pop	r12
	mov	ecx, ecx
	pop	rbx
	ret
gg_end:                         ; the end of the functions above
