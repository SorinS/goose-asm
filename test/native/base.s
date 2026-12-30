// The base instructions of the extensions, run natively (test/native):
// CRC32, the atomic operations and compare-and-swap, the exclusives,
// load-acquire and store-release, the RCpc, non-temporal and unprivileged
// loads and stores, prefetch, the structure loads and stores, pointer
// authentication's round trips, the flag manipulation, dc zva. C calls
// each through base.c, which knows what each must give.

	.text
	.p2align 2

	.globl	a64_crc32b
a64_crc32b:	crc32b	w0, w0, w1
	ret
	.globl	a64_crc32h
a64_crc32h:	crc32h	w0, w0, w1
	ret
	.globl	a64_crc32w
a64_crc32w:	crc32w	w0, w0, w1
	ret
	.globl	a64_crc32x
a64_crc32x:	crc32x	w0, w0, x1
	ret
	.globl	a64_crc32cb
a64_crc32cb:	crc32cb	w0, w0, w1
	ret
	.globl	a64_crc32ch
a64_crc32ch:	crc32ch	w0, w0, w1
	ret
	.globl	a64_crc32cw
a64_crc32cw:	crc32cw	w0, w0, w1
	ret
	.globl	a64_crc32cx
a64_crc32cx:	crc32cx	w0, w0, x1
	ret

// uint64_t a64_ldadd(uint64_t *p, uint64_t v): the old value; *p += v
	.globl	a64_ldadd
a64_ldadd:	ldaddal	x1, x0, [x0]
	ret
	.globl	a64_ldaddw
a64_ldaddw:	ldadda	w1, w0, [x0]
	ret
	.globl	a64_ldaddh
a64_ldaddh:	ldaddlh	w1, w0, [x0]
	ret
	.globl	a64_ldaddb
a64_ldaddb:	ldaddb	w1, w0, [x0]
	ret
	.globl	a64_ldclr
a64_ldclr:	ldclral	x1, x0, [x0]
	ret
	.globl	a64_ldeor
a64_ldeor:	ldeorl	x1, x0, [x0]
	ret
	.globl	a64_ldset
a64_ldset:	ldseta	x1, x0, [x0]
	ret
	.globl	a64_ldsmax
a64_ldsmax:	ldsmax	x1, x0, [x0]
	ret
	.globl	a64_ldsmin
a64_ldsmin:	ldsminal	x1, x0, [x0]
	ret
	.globl	a64_ldumax
a64_ldumax:	ldumaxl	x1, x0, [x0]
	ret
	.globl	a64_ldumin
a64_ldumin:	ldumina	x1, x0, [x0]
	ret
	.globl	a64_swp
a64_swp:	swpal	x1, x0, [x0]
	ret
	.globl	a64_swpb
a64_swpb:	swpb	w1, w0, [x0]
	ret
// void a64_stadd(uint64_t *p, uint64_t v), a64_stsmaxh(uint16_t *p, uint16_t v)
	.globl	a64_stadd
a64_stadd:	staddl	x1, [x0]
	ret
	.globl	a64_stsmaxh
a64_stsmaxh:	stsmaxh	w1, [x0]
	ret
// uint64_t a64_cas(uint64_t *p, uint64_t expected, uint64_t desired): the old value
	.globl	a64_cas
a64_cas:	casal	x1, x2, [x0]
	mov	x0, x1
	ret
	.globl	a64_casb
a64_casb:	casab	w1, w2, [x0]
	mov	w0, w1
	ret
// void a64_casp(uint64_t p[2], const uint64_t expected[2], const uint64_t desired[2], uint64_t old[2])
	.globl	a64_casp
a64_casp:	ldp	x4, x5, [x1]
	ldp	x6, x7, [x2]
	caspal	x4, x5, x6, x7, [x0]
	stp	x4, x5, [x3]
	ret
// uint64_t a64_excl_inc(uint64_t *p, uint64_t n): *p += n by ldaxr/stlxr, one at a time
	.globl	a64_excl_inc
a64_excl_inc:	cbz	x1, 2f
1:	ldaxr	x2, [x0]
	add	x2, x2, #1
	stlxr	w3, x2, [x0]
	cbnz	w3, 1b
	subs	x1, x1, #1
	b.ne	1b
2:	ldar	x0, [x0]
	ret
// uint32_t a64_excl_incb(uint8_t *p): ++*p by ldxrb/stxrb
	.globl	a64_excl_incb
a64_excl_incb:
1:	ldxrb	w2, [x0]
	add	w2, w2, #1
	stxrb	w3, w2, [x0]
	cbnz	w3, 1b
	ldarb	w0, [x0]
	ret
// void a64_excl_swap(uint64_t p[2]): swaps the two words by ldaxp/stlxp
	.globl	a64_excl_swap
a64_excl_swap:
1:	ldaxp	x1, x2, [x0]
	stlxp	w3, x2, x1, [x0]
	cbnz	w3, 1b
	clrex
	ret
// void a64_stlr(uint64_t *p, uint64_t v): v to p[0] and its low halfword to p[1]; uint64_t a64_ldapr(uint64_t *p)
	.globl	a64_stlr
a64_stlr:	stlr	x1, [x0]
	stlurh	w1, [x0, #8]
	ret
	.globl	a64_ldapr
a64_ldapr:	ldapr	x0, [x0]
	ret
// uint64_t a64_rcpc2(uint64_t *p): stlur p[1] to p[2], then ldapur of p[2] plus ldapursw of p[3]'s low word
	.globl	a64_rcpc2
a64_rcpc2:	ldapur	x1, [x0, #8]
	stlur	x1, [x0, #16]
	ldapur	x2, [x0, #16]
	ldapursw	x3, [x0, #24]
	add	x0, x2, x3
	ret
// uint64_t a64_ldnp(const uint64_t *p): p[0] + p[1]; void a64_stnp(uint64_t *p, uint64_t a, uint64_t b): p[2] = a, p[3] = b
	.globl	a64_ldnp
a64_ldnp:	ldnp	x1, x2, [x0]
	add	x0, x1, x2
	ret
	.globl	a64_stnp
a64_stnp:	stnp	x1, x2, [x0, #16]
	ret
// uint64_t a64_ldtr(const uint64_t *p): p[1], through the unprivileged forms
	.globl	a64_ldtr
a64_ldtr:	ldtr	x1, [x0, #8]
	sttr	x1, [x0, #16]
	ldtrsw	x2, [x0, #16]
	ldtr	x0, [x0, #16]
	ret
// void a64_prfm(const void *p): the prefetches run
	.globl	a64_prfm
a64_prfm:	prfm	pldl1keep, [x0]
	prfm	pstl2strm, [x0, #64]
	prfum	pldl3keep, [x0, #-1]
	prfm	plil1keep, [x0, x0, lsl #3]
	ret
// void a64_ld2(const uint32_t src[8], uint32_t even[4], uint32_t odd[4])
	.globl	a64_ld2
a64_ld2:	ld2	{v0.4s, v1.4s}, [x0]
	st1	{v0.4s}, [x1]
	st1	{v1.4s}, [x2]
	ret
// void a64_st3(const uint8_t a[16], const uint8_t b[16], const uint8_t c[16], uint8_t out[48])
	.globl	a64_st3
a64_st3:	ld1	{v4.16b}, [x0]
	ld1	{v5.16b}, [x1]
	ld1	{v6.16b}, [x2]
	st3	{v4.16b, v5.16b, v6.16b}, [x3], #48
	ret
// void a64_ld4r(const uint16_t src[4], uint16_t out[32]): each of src's in every lane of a register
	.globl	a64_ld4r
a64_ld4r:	ld4r	{v16.8h, v17.8h, v18.8h, v19.8h}, [x0]
	st1	{v16.8h, v17.8h, v18.8h, v19.8h}, [x1]
	ret
// void a64_lanes(uint32_t v[4], const uint32_t *in, uint32_t *out): v[2] = *in, *out = v[1]
	.globl	a64_lanes
a64_lanes:	ld1	{v2.4s}, [x0]
	ld1	{v2.s}[2], [x1], #4
	st1	{v2.s}[1], [x2]
	st1	{v2.4s}, [x0]
	ret
// uint64_t a64_pac(uint64_t ptr, uint64_t modifier): pacia then autia gives ptr back
	.globl	a64_pac
a64_pac:	pacia	x0, x1
	autia	x0, x1
	pacdzb	x0
	autdzb	x0
	ret
// uint64_t a64_xpac(uint64_t ptr, uint64_t modifier): pacib then xpaci gives ptr back
	.globl	a64_xpac
a64_xpac:	pacib	x0, x1
	xpaci	x0
	ret
// uint64_t a64_frame(uint64_t x): a frame with bti c, paciasp and autiasp
	.globl	a64_frame
a64_frame:	bti	c
	paciasp
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	add	x0, x0, #1
	ldp	x29, x30, [sp], #16
	autiasp
	ret
// uint64_t a64_cfinv(void): nzcv after cmp x0, x0 and cfinv (Z, not C)
	.globl	a64_cfinv
a64_cfinv:	cmp	x0, x0
	cfinv
	mrs	x0, nzcv
	ret
// uint64_t a64_rmif(uint64_t x): nzcv from x's bits 3-0 by rmif
	.globl	a64_rmif
a64_rmif:	msr	nzcv, xzr
	rmif	x0, #0, #15
	mrs	x0, nzcv
	ret
// uint64_t a64_setf8(uint32_t x): nzcv after setf8 (C clear before)
	.globl	a64_setf8
a64_setf8:	msr	nzcv, xzr
	setf8	w0
	mrs	x0, nzcv
	ret
// uint64_t a64_dczid(void); void a64_dczva(void *p): dc zva of the block at p
	.globl	a64_dczid
a64_dczid:	mrs	x0, dczid_el0
	ret
	.globl	a64_dczva
a64_dczva:	dc	zva, x0
	dc	civac, x0
	dsb	ish
	ic	ivau, x0
	dsb	ish
	isb
	csdb
	sb
	ssbb
	pssbb
	dgh
	ret
