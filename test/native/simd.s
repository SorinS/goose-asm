// Advanced SIMD, run natively (test/native): each function loads its
// operands from a (x0), b (x1) and, for an accumulating one, out (x2) into
// v0, v1 and v2 (a table's registers v4 and v5 from a), applies one
// instruction, and stores v2 at out; the scalar ones return d2's bits.
// simd.c computes each result in C and compares.

	.text
	.p2align 2

	.globl	a64v_sqadd_16b
a64v_sqadd_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqadd v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_uqsub_8h
a64v_uqsub_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	uqsub v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_shadd_4s
a64v_shadd_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	shadd v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_urhadd_16b
a64v_urhadd_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	urhadd v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sabd_8h
a64v_sabd_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sabd v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_uaba_16b
a64v_uaba_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	uaba v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_mla_4s
a64v_mla_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	mla v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_mls_8h
a64v_mls_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	mls v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_pmul_16b
a64v_pmul_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	pmul v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqdmulh_8h
a64v_sqdmulh_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqdmulh v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqrdmulh_4s
a64v_sqrdmulh_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqrdmulh v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqrdmlah_8h
a64v_sqrdmlah_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqrdmlah v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sshl_4s
a64v_sshl_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sshl v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_urshl_16b
a64v_urshl_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	urshl v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqshl_2d
a64v_sqshl_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqshl v2.2d, v0.2d, v1.2d
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_cmhi_16b
a64v_cmhi_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	cmhi v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_cmtst_8h
a64v_cmtst_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	cmtst v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_bsl_16b
a64v_bsl_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	bsl v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_bif_16b
a64v_bif_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	bif v2.16b, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_smaxp_4s
a64v_smaxp_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	smaxp v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_addp_2d
a64v_addp_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	addp v2.2d, v0.2d, v1.2d
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_smull_8h
a64v_smull_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	smull v2.8h, v0.8b, v1.8b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_umlal2_4s
a64v_umlal2_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	umlal2 v2.4s, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_saddw_2d
a64v_saddw_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	saddw v2.2d, v0.2d, v1.2s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_addhn_8b
a64v_addhn_8b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	addhn v2.8b, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqdmull_4s
a64v_sqdmull_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqdmull v2.4s, v0.4h, v1.4h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_pmull_8h
a64v_pmull_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	pmull v2.8h, v0.8b, v1.8b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_uabdl2_8h
a64v_uabdl2_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	uabdl2 v2.8h, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sdot_4s
a64v_sdot_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sdot v2.4s, v0.16b, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_udot_elem
a64v_udot_elem:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	udot v2.4s, v0.16b, v1.4b[2]
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_mul_elem_8h
a64v_mul_elem_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	mul v2.8h, v0.8h, v1.h[5]
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_smlal_elem
a64v_smlal_elem:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	smlal v2.4s, v0.4h, v1.h[3]
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fmla_4s
a64v_fmla_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fmla v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fmulx_elem
a64v_fmulx_elem:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fmulx v2.2d, v0.2d, v1.d[1]
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fabd_4s
a64v_fabd_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fabd v2.4s, v0.4s, v1.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_facgt_2d
a64v_facgt_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	facgt v2.2d, v0.2d, v1.2d
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fadd_8h
a64v_fadd_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fadd v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fmlal_4s
a64v_fmlal_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fmlal v2.4s, v0.4h, v1.4h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcmla_4s
a64v_fcmla_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcmla v2.4s, v0.4s, v1.4s, #90
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcadd_4s
a64v_fcadd_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcadd v2.4s, v0.4s, v1.4s, #270
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_tbl2_16b
a64v_tbl2_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	ld1	{v4.16b, v5.16b}, [x0]
	tbl v2.16b, {v4.16b, v5.16b}, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_tbx1_16b
a64v_tbx1_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	ld1	{v4.16b, v5.16b}, [x0]
	tbx v2.16b, {v4.16b}, v1.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_zip2_8h
a64v_zip2_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	zip2 v2.8h, v0.8h, v1.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_rev64_16b
a64v_rev64_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	rev64 v2.16b, v0.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_rev32_8h
a64v_rev32_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	rev32 v2.8h, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_cls_4s
a64v_cls_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	cls v2.4s, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_clz_8h
a64v_clz_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	clz v2.8h, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_rbit_16b
a64v_rbit_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	rbit v2.16b, v0.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_saddlp_8h
a64v_saddlp_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	saddlp v2.8h, v0.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_uadalp_4s
a64v_uadalp_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	uadalp v2.4s, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqabs_16b
a64v_sqabs_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqabs v2.16b, v0.16b
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqneg_8h
a64v_sqneg_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqneg v2.8h, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_cmlt0_4s
a64v_cmlt0_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	cmlt v2.4s, v0.4s, #0
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_xtn2_16b
a64v_xtn2_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	xtn2 v2.16b, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqxtun_8b
a64v_sqxtun_8b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqxtun v2.8b, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_uqxtn2_8h
a64v_uqxtn2_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	uqxtn2 v2.8h, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_shll2_4s
a64v_shll2_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	shll2 v2.4s, v0.8h, #16
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcvtn_4h
a64v_fcvtn_4h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcvtn v2.4h, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcvtl2_2d
a64v_fcvtl2_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcvtl2 v2.2d, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_frintn_4s
a64v_frintn_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	frintn v2.4s, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_frinta_2d
a64v_frinta_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	frinta v2.2d, v0.2d
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcvtzs_4s
a64v_fcvtzs_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcvtzs v2.4s, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcvtau_2d
a64v_fcvtau_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcvtau v2.2d, v0.2d
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_scvtf_4s
a64v_scvtf_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	scvtf v2.4s, v0.4s
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fsqrt_2d
a64v_fsqrt_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fsqrt v2.2d, v0.2d
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fneg_8h
a64v_fneg_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fneg v2.8h, v0.8h
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcmge0_4s
a64v_fcmge0_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcmge v2.4s, v0.4s, #0.0
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sshr_8h
a64v_sshr_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sshr v2.8h, v0.8h, #3
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_ursra_4s
a64v_ursra_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	ursra v2.4s, v0.4s, #7
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_shl_2d
a64v_shl_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	shl v2.2d, v0.2d, #13
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sli_16b
a64v_sli_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sli v2.16b, v0.16b, #3
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sri_8h
a64v_sri_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sri v2.8h, v0.8h, #5
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqshlu_4s
a64v_sqshlu_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqshlu v2.4s, v0.4s, #4
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_rshrn_8b
a64v_rshrn_8b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	rshrn v2.8b, v0.8h, #4
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_sqrshrn2_8h
a64v_sqrshrn2_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	sqrshrn2 v2.8h, v0.4s, #9
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_ushll2_2d
a64v_ushll2_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	ushll2 v2.2d, v0.4s, #5
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_scvtf_fixed_4s
a64v_scvtf_fixed_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	scvtf v2.4s, v0.4s, #8
	st1	{v2.16b}, [x2]
	ret
	.globl	a64v_fcvtzu_fixed_2d
a64v_fcvtzu_fixed_2d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	ld1	{v2.16b}, [x2]
	fcvtzu v2.2d, v0.2d, #16
	st1	{v2.16b}, [x2]
	ret
	.globl	a64s_addv_16b
a64s_addv_16b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	addv b2, v0.16b
	fmov	x0, d2
	ret
	.globl	a64s_saddlv_8h
a64s_saddlv_8h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	saddlv s2, v0.8h
	fmov	x0, d2
	ret
	.globl	a64s_umaxv_4s
a64s_umaxv_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	umaxv s2, v0.4s
	fmov	x0, d2
	ret
	.globl	a64s_fmaxnmv_4s
a64s_fmaxnmv_4s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	fmaxnmv s2, v0.4s
	fmov	x0, d2
	ret
	.globl	a64s_addp_d
a64s_addp_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	addp d2, v0.2d
	fmov	x0, d2
	ret
	.globl	a64s_faddp_d
a64s_faddp_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	faddp d2, v0.2d
	fmov	x0, d2
	ret
	.globl	a64s_sqadd_b
a64s_sqadd_b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	sqadd b2, b0, b1
	fmov	x0, d2
	ret
	.globl	a64s_sqrdmulh_s
a64s_sqrdmulh_s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	sqrdmulh s2, s0, s1
	fmov	x0, d2
	ret
	.globl	a64s_sqdmlal_s
a64s_sqdmlal_s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	ldr	d2, [x2]
	sqdmlal d2, s0, s1
	fmov	x0, d2
	ret
	.globl	a64s_ushl_d
a64s_ushl_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	ushl d2, d0, d1
	fmov	x0, d2
	ret
	.globl	a64s_abs_d
a64s_abs_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	abs d2, d0
	fmov	x0, d2
	ret
	.globl	a64s_sqxtn_h
a64s_sqxtn_h:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	sqxtn h2, s0
	fmov	x0, d2
	ret
	.globl	a64s_fcvtzs_d
a64s_fcvtzs_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	fcvtzs d2, d0
	fmov	x0, d2
	ret
	.globl	a64s_frecpe_d
a64s_frecpe_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	frecpe d2, d0
	fmov	x0, d2
	ret
	.globl	a64s_sshr_d
a64s_sshr_d:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	sshr d2, d0, #17
	fmov	x0, d2
	ret
	.globl	a64s_uqshrn_b
a64s_uqshrn_b:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	uqshrn b2, h0, #2
	fmov	x0, d2
	ret
	.globl	a64s_dup_s
a64s_dup_s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	dup s2, v0.s[3]
	fmov	x0, d2
	ret
	.globl	a64s_fmul_elem_s
a64s_fmul_elem_s:	ld1	{v0.16b}, [x0]
	ld1	{v1.16b}, [x1]
	movi	v2.2d, #0x0
	fmul s2, s0, v1.s[2]
	fmov	x0, d2
	ret
	.globl	a64i_movi_msl
a64i_movi_msl:	movi v2.4s, #0x5a, msl #16
	st1	{v2.16b}, [x0]
	ret
	.globl	a64i_mvni_lsl
a64i_mvni_lsl:	mvni v2.8h, #0x12, lsl #8
	st1	{v2.16b}, [x0]
	ret
	.globl	a64i_movi_2d
a64i_movi_2d:	movi v2.2d, #0xff0000ff00ff00ff
	st1	{v2.16b}, [x0]
	ret
	.globl	a64i_fmov_4s
a64i_fmov_4s:	fmov v2.4s, #-3.75
	st1	{v2.16b}, [x0]
	ret
	.globl	a64i_fmov_8h
a64i_fmov_8h:	fmov v2.8h, #0.25
	st1	{v2.16b}, [x0]
	ret
	.globl	a64i_orr_4s
a64i_orr_4s:	ld1	{v2.16b}, [x0]
	orr v2.4s, #0x81, lsl #24
	st1	{v2.16b}, [x0]
	ret
	.globl	a64i_bic_8h
a64i_bic_8h:	ld1	{v2.16b}, [x0]
	bic v2.8h, #0xff
	st1	{v2.16b}, [x0]
	ret
