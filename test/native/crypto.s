// The cryptographic instructions, run natively (test/native): AES-128
// encryption and decryption of a block from its round keys, the SHA-1 and
// SHA-256 compressions of a block, SHA-512's and SHA-3's instructions one
// at a time, pmull of doublewords. crypto.c knows the answers: FIPS-197's
// and FIPS 180's vectors, and the instructions' definitions.

	.text
	.p2align 2

// void a64_aes128_enc(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
	.globl	a64_aes128_enc
a64_aes128_enc:	ld1	{v0.16b}, [x1]
	ld1	{v16.16b, v17.16b, v18.16b, v19.16b}, [x0], #64
	ld1	{v20.16b, v21.16b, v22.16b, v23.16b}, [x0], #64
	ld1	{v24.16b, v25.16b, v26.16b}, [x0]
	aese	v0.16b, v16.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v17.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v18.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v19.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v20.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v21.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v22.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v23.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v24.16b
	aesmc	v0.16b, v0.16b
	aese	v0.16b, v25.16b
	eor	v0.16b, v0.16b, v26.16b
	st1	{v0.16b}, [x2]
	ret

// void a64_aes128_dec(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]): the
// encryption round keys, in reverse, the middle ones through aesimc
	.globl	a64_aes128_dec
a64_aes128_dec:	ld1	{v0.16b}, [x1]
	ld1	{v16.16b, v17.16b, v18.16b, v19.16b}, [x0], #64
	ld1	{v20.16b, v21.16b, v22.16b, v23.16b}, [x0], #64
	ld1	{v24.16b, v25.16b, v26.16b}, [x0]
	aesimc	v17.16b, v17.16b
	aesimc	v18.16b, v18.16b
	aesimc	v19.16b, v19.16b
	aesimc	v20.16b, v20.16b
	aesimc	v21.16b, v21.16b
	aesimc	v22.16b, v22.16b
	aesimc	v23.16b, v23.16b
	aesimc	v24.16b, v24.16b
	aesimc	v25.16b, v25.16b
	aesd	v0.16b, v26.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v25.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v24.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v23.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v22.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v21.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v20.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v19.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v18.16b
	aesimc	v0.16b, v0.16b
	aesd	v0.16b, v17.16b
	eor	v0.16b, v0.16b, v16.16b
	st1	{v0.16b}, [x2]
	ret

// void a64_sha256_block(uint32_t state[8], const uint8_t block[64], const uint32_t k[64])
	.globl	a64_sha256_block
a64_sha256_block:	ld1	{v0.4s, v1.4s}, [x0]
	ld1	{v4.16b, v5.16b, v6.16b, v7.16b}, [x1]
	rev32	v4.16b, v4.16b
	rev32	v5.16b, v5.16b
	rev32	v6.16b, v6.16b
	rev32	v7.16b, v7.16b
	mov	v2.16b, v0.16b
	mov	v3.16b, v1.16b
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v4.4s
	sha256su0	v4.4s, v5.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v4.4s, v6.4s, v7.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v5.4s
	sha256su0	v5.4s, v6.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v5.4s, v7.4s, v4.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v6.4s
	sha256su0	v6.4s, v7.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v6.4s, v4.4s, v5.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v7.4s
	sha256su0	v7.4s, v4.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v7.4s, v5.4s, v6.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v4.4s
	sha256su0	v4.4s, v5.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v4.4s, v6.4s, v7.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v5.4s
	sha256su0	v5.4s, v6.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v5.4s, v7.4s, v4.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v6.4s
	sha256su0	v6.4s, v7.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v6.4s, v4.4s, v5.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v7.4s
	sha256su0	v7.4s, v4.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v7.4s, v5.4s, v6.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v4.4s
	sha256su0	v4.4s, v5.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v4.4s, v6.4s, v7.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v5.4s
	sha256su0	v5.4s, v6.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v5.4s, v7.4s, v4.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v6.4s
	sha256su0	v6.4s, v7.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v6.4s, v4.4s, v5.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v7.4s
	sha256su0	v7.4s, v4.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	sha256su1	v7.4s, v5.4s, v6.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v4.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v5.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v6.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	ld1	{v16.4s}, [x2], #16
	add	v16.4s, v16.4s, v7.4s
	mov	v18.16b, v0.16b
	sha256h	q0, q1, v16.4s
	sha256h2	q1, q18, v16.4s
	add	v0.4s, v0.4s, v2.4s
	add	v1.4s, v1.4s, v3.4s
	st1	{v0.4s, v1.4s}, [x0]
	ret

// void a64_sha1_block(uint32_t state[5], const uint8_t block[64])
	.globl	a64_sha1_block
a64_sha1_block:	ld1	{v0.4s}, [x0]
	ldr	s1, [x0, #16]
	ld1	{v4.16b, v5.16b, v6.16b, v7.16b}, [x1]
	rev32	v4.16b, v4.16b
	rev32	v5.16b, v5.16b
	rev32	v6.16b, v6.16b
	rev32	v7.16b, v7.16b
	mov	v2.16b, v0.16b
	mov	v3.16b, v1.16b
	movz	w9, #0x7999
	movk	w9, #0x5a82, lsl #16
	dup	v20.4s, w9
	movz	w9, #0xeba1
	movk	w9, #0x6ed9, lsl #16
	dup	v21.4s, w9
	movz	w9, #0xbcdc
	movk	w9, #0x8f1b, lsl #16
	dup	v22.4s, w9
	movz	w9, #0xc1d6
	movk	w9, #0xca62, lsl #16
	dup	v23.4s, w9
	add	v16.4s, v4.4s, v20.4s
	sha1h	s18, s0
	sha1c	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v4.4s, v5.4s, v6.4s
	sha1su1	v4.4s, v7.4s
	add	v16.4s, v5.4s, v20.4s
	sha1h	s18, s0
	sha1c	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v5.4s, v6.4s, v7.4s
	sha1su1	v5.4s, v4.4s
	add	v16.4s, v6.4s, v20.4s
	sha1h	s18, s0
	sha1c	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v6.4s, v7.4s, v4.4s
	sha1su1	v6.4s, v5.4s
	add	v16.4s, v7.4s, v20.4s
	sha1h	s18, s0
	sha1c	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v7.4s, v4.4s, v5.4s
	sha1su1	v7.4s, v6.4s
	add	v16.4s, v4.4s, v20.4s
	sha1h	s18, s0
	sha1c	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v4.4s, v5.4s, v6.4s
	sha1su1	v4.4s, v7.4s
	add	v16.4s, v5.4s, v21.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v5.4s, v6.4s, v7.4s
	sha1su1	v5.4s, v4.4s
	add	v16.4s, v6.4s, v21.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v6.4s, v7.4s, v4.4s
	sha1su1	v6.4s, v5.4s
	add	v16.4s, v7.4s, v21.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v7.4s, v4.4s, v5.4s
	sha1su1	v7.4s, v6.4s
	add	v16.4s, v4.4s, v21.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v4.4s, v5.4s, v6.4s
	sha1su1	v4.4s, v7.4s
	add	v16.4s, v5.4s, v21.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v5.4s, v6.4s, v7.4s
	sha1su1	v5.4s, v4.4s
	add	v16.4s, v6.4s, v22.4s
	sha1h	s18, s0
	sha1m	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v6.4s, v7.4s, v4.4s
	sha1su1	v6.4s, v5.4s
	add	v16.4s, v7.4s, v22.4s
	sha1h	s18, s0
	sha1m	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v7.4s, v4.4s, v5.4s
	sha1su1	v7.4s, v6.4s
	add	v16.4s, v4.4s, v22.4s
	sha1h	s18, s0
	sha1m	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v4.4s, v5.4s, v6.4s
	sha1su1	v4.4s, v7.4s
	add	v16.4s, v5.4s, v22.4s
	sha1h	s18, s0
	sha1m	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v5.4s, v6.4s, v7.4s
	sha1su1	v5.4s, v4.4s
	add	v16.4s, v6.4s, v22.4s
	sha1h	s18, s0
	sha1m	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v6.4s, v7.4s, v4.4s
	sha1su1	v6.4s, v5.4s
	add	v16.4s, v7.4s, v23.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	sha1su0	v7.4s, v4.4s, v5.4s
	sha1su1	v7.4s, v6.4s
	add	v16.4s, v4.4s, v23.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	add	v16.4s, v5.4s, v23.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	add	v16.4s, v6.4s, v23.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	add	v16.4s, v7.4s, v23.4s
	sha1h	s18, s0
	sha1p	q0, s1, v16.4s
	fmov	s1, s18
	add	v0.4s, v0.4s, v2.4s
	add	v1.4s, v1.4s, v3.4s
	st1	{v0.4s}, [x0]
	str	s1, [x0, #16]
	ret

// void f(const uint64_t a[2], const uint64_t b[2], uint64_t d[2]): one instruction on
// v1 (a), v2 (b) and v0 (d, in and out), and for the three-source ones v3 (d too)
	.globl	a64c_sha512h
a64c_sha512h:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	sha512h	q0, q1, v2.2d
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_sha512h2
a64c_sha512h2:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	sha512h2	q0, q1, v2.2d
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_sha512su0
a64c_sha512su0:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	sha512su0	v0.2d, v1.2d
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_sha512su1
a64c_sha512su1:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	sha512su1	v0.2d, v1.2d, v2.2d
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_rax1
a64c_rax1:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	rax1	v0.2d, v1.2d, v2.2d
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_xar
a64c_xar:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	xar	v0.2d, v1.2d, v2.2d, #17
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_eor3
a64c_eor3:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	eor3	v0.16b, v1.16b, v2.16b, v3.16b
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_bcax
a64c_bcax:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	bcax	v0.16b, v1.16b, v2.16b, v3.16b
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_pmull
a64c_pmull:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	pmull	v0.1q, v1.1d, v2.1d
	st1	{v0.2d}, [x2]
	ret
	.globl	a64c_pmull2
a64c_pmull2:	ld1	{v1.2d}, [x0]
	ld1	{v2.2d}, [x1]
	ld1	{v0.2d}, [x2]
	mov	v3.16b, v0.16b
	pmull2	v0.1q, v1.2d, v2.2d
	st1	{v0.2d}, [x2]
	ret
