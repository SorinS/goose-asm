// Scalar floating point, run natively (test/native): fmov of immediates,
// the conversions with each rounding, to and from fixed point, fjcvtzs,
// the frint32 and frint64 roundings, fmov to and from a vector's top half.

	.text
	.p2align 2

// double a64_fmov_imm(int k): one of the immediates, by number
	.globl	a64_fmov_imm
a64_fmov_imm:	adr	x1, 1f
	add	x1, x1, x0, lsl #3
	br	x1
1:	fmov	d0, #1.0
	ret
	fmov	d0, #-2.5
	ret
	fmov	d0, #31.0
	ret
	fmov	d0, #0.125
	ret
	fmov	d0, #-0.1328125
	ret
	fmov	d0, #1.9375
	ret
	fmov	d0, #0.0
	ret
	fmov	d0, #-15.5
	ret
// float a64_fmov_s(void), and the half precision 0.5 through fcvt
	.globl	a64_fmov_s
a64_fmov_s:	fmov	s0, #-0.75
	ret
	.globl	a64_fmov_h
a64_fmov_h:	fmov	h1, #0.5
	fcvt	s0, h1
	ret
// int64_t a64_fcvtns(double) and the other roundings, signed and unsigned
	.globl	a64_fcvtns
a64_fcvtns:	fcvtns	x0, d0
	ret
	.globl	a64_fcvtas
a64_fcvtas:	fcvtas	x0, d0
	ret
	.globl	a64_fcvtps
a64_fcvtps:	fcvtps	x0, d0
	ret
	.globl	a64_fcvtms
a64_fcvtms:	fcvtms	x0, d0
	ret
	.globl	a64_fcvtnu
a64_fcvtnu:	fcvtnu	w0, s0
	ret
	.globl	a64_fcvtau
a64_fcvtau:	fcvtau	w0, s0
	ret
	.globl	a64_fcvtpu
a64_fcvtpu:	fcvtpu	x0, d0
	ret
	.globl	a64_fcvtmu
a64_fcvtmu:	fcvtmu	x0, d0
	ret
// double a64_scvtf_q16(int64_t): x / 65536; int32_t a64_fcvtzs_q8(float): x * 256 toward zero
	.globl	a64_scvtf_q16
a64_scvtf_q16:	scvtf	d0, x0, #16
	ret
	.globl	a64_ucvtf_q32
a64_ucvtf_q32:	ucvtf	s0, w0, #32
	ret
	.globl	a64_fcvtzs_q8
a64_fcvtzs_q8:	fcvtzs	w0, s0, #8
	ret
	.globl	a64_fcvtzu_q64
a64_fcvtzu_q64:	fcvtzu	x0, d0, #64
	ret
// int32_t a64_fjcvtzs(double)
	.globl	a64_fjcvtzs
a64_fjcvtzs:	fjcvtzs	w0, d0
	ret
// double a64_frint32x(double) and kin
	.globl	a64_frint32x
a64_frint32x:	frint32x	d0, d0
	ret
	.globl	a64_frint32z
a64_frint32z:	frint32z	d0, d0
	ret
	.globl	a64_frint64x
a64_frint64x:	frint64x	d0, d0
	ret
	.globl	a64_frint64z
a64_frint64z:	frint64z	s0, s0
	ret
// uint64_t a64_tophalf(uint64_t lo, uint64_t hi): hi through v0.d[1]
	.globl	a64_tophalf
a64_tophalf:	fmov	d0, x0
	fmov	v0.d[1], x1
	fmov	x0, v0.d[1]
	ret
