// The coverage sweep's lines: one concrete instruction for every
// GPR-integer form of the table, as it always was, and for every form of the
// SIMD families (SSE to SSE4.2, SSE4A, MMX, AES-NI, PCLMULQDQ, SHA, GFNI,
// CRC32, POPCNT, LZCNT, ADX; every VEX, XOP and EVEX form) a set of lines
// that each exercise one thing: low registers, high ones (8-15, or 16-31
// for EVEX), a memory operand with a SIB and an 8-bit displacement, one
// with a 32-bit displacement (for EVEX the two sides of the disp8*N
// boundary), a RIP-relative one, masking and zeroing, a broadcast, embedded
// rounding and SAE. A helper of the tests (no main): difftest.goose
// assembles the lines with nasm and with goose-asm and reports them per
// family, and regression.goose holds them to the recorded ones.

import std;
import dictionary;
import asm from "..";

// sample_operand returns a concrete source operand for an operand-type
// token, or false if the type isn't one the encoder targets yet (xmm/ymm/k/
// fpu/segment/relative/…). This drives the table-wide coverage sweep.
fn sample_operand(tok0: const u8[:]) -> const u8[:], bool {
    let tok = asm::strip_mods(tok0);
    if tok == "reg8" || tok == "rm8" { return "bl", true; }
    if tok == "reg16" || tok == "rm16" { return "cx", true; }
    if tok == "reg32" || tok == "rm32" { return "ecx", true; }
    if tok == "reg64" || tok == "rm64" { return "rdx", true; }
    if tok == "mem" { return "[rax]", true; }
    if tok == "mem8" { return "byte [rax]", true; }
    if tok == "mem16" { return "word [rax]", true; }
    if tok == "mem32" { return "dword [rax]", true; }
    if tok == "mem64" { return "qword [rax]", true; }
    if tok == "imm" || tok == "imm8" { return "7", true; }
    if tok == "imm16" { return "0x100", true; }
    if tok == "imm32" { return "0x1234", true; }
    if tok == "imm64" { return "0x123456789a", true; }
    if tok == "unity" { return "1", true; }
    if tok == "sbyteword16" || tok == "sbytedword32" || tok == "sbytedword64" { return "7", true; }
    if tok == "sdword64" { return "0x100", true; }
    if asm::has_prefix(tok, "reg_") {
        let _, ok = asm::lookup_gpr(tok[4..]);
        if ok { return tok[4..], true; } // specific GPR (al/ax/eax/rax/cl/…)
    }
    return "", false;
}

// plain_mnemonic is ^[A-Z][A-Z0-9]*$.
fn plain_mnemonic(m: const u8[:]) -> bool {
    if m.len == 0 || m[0] < 'A' || m[0] > 'Z' { return false; }
    for c in m {
        if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) { return false; }
    }
    return true;
}

// sample_source builds a concrete source line for a form, or false if it
// isn't a GPR-integer form we can sample (SIMD/FPU/pseudo/weird mnemonic).
fn sample_source(f: const asm::Form&) -> u8[>..], bool {
    var out: u8[>..] = [];
    if !plain_mnemonic(f.mnemonic) { return out, false; }
    if asm::flags_have(f.flags, "PSEUDO") { return out, false; }
    out.append(f.mnemonic);
    for tok, i in f.operands {
        let s, ok = sample_operand(tok);
        if !ok { return out, false; }
        out.append(if i == 0 { " " } else { ", " });
        out.append(s);
    }
    return out, true;
}

// has_flag reports whether a form carries a flag.
fn has_flag(f: const asm::Form&, name: const u8[:]) -> bool { asm::flags_have(f.flags, name) }

// has_mmx reports whether a form has an MMX operand.
fn has_mmx(f: const asm::Form&) -> bool {
    for o in f.operands {
        if asm::str_contains(o, "mmx") { return true; }
    }
    return false;
}

// form_family names the SIMD family a form is counted in, by its feature
// flags (and, where insns.dat tags them only as SSE, by mnemonic: AES-NI,
// PCLMULQDQ, CRC32, POPCNT, ADX), or "" for a form of no SIMD family.
fn form_family(f: const asm::Form&) -> const u8[:] {
    if asm::is_apx_form(f) { return "APX"; }
    let m = f.mnemonic;
    if asm::is_evex_form(f) {
        let tags: const u8[:][24] = ["AMXAVX512", "AVX10_2", "AVX10_VNNIINT", "AVX512FP16", "AVX512BF16", "AVX512VNNI",
            "AVX512IFMA", "AVX512VBMI2", "AVX512VBMI", "AVX512BITALG", "AVX512VPOPCNTDQ", "AVX512VP2INTERSECT",
            "AVX5124FMAPS", "AVX5124VNNIW", "AVX512CD", "AVX512ER", "AVX512PF", "AVX512BMM", "GFNI", "VAES",
            "VPCLMULQDQ", "HSM4", "AVX512BW", "AVX512DQ"];
        let names: const u8[:][24] = ["AMX-AVX512", "AVX10.2", "AVX10 VNNI-INT", "AVX512-FP16", "AVX512-BF16",
            "AVX512-VNNI", "AVX512-IFMA", "AVX512-VBMI2", "AVX512-VBMI", "AVX512-BITALG", "AVX512-VPOPCNTDQ",
            "AVX512-VP2INTERSECT", "AVX512-4FMAPS", "AVX512-4VNNIW", "AVX512-CD", "AVX512-ER", "AVX512-PF",
            "AVX512-BMM", "GFNI (EVEX)", "VAES (EVEX)", "VPCLMULQDQ (EVEX)", "SM4 (EVEX)", "AVX512-BW", "AVX512-DQ"];
        for t, k in tags {
            if has_flag(f, t) { return names[k]; }
        }
        return "AVX512-F";
    }
    if asm::is_vex_code(f.code) {
        if asm::str_contains(f.code, "xop.") {
            if has_flag(f, "TBM") { return "TBM"; }
            if m == "LLWPCB" || m == "SLWPCB" || m == "LWPINS" || m == "LWPVAL" { return "LWP"; }
            return "XOP";
        }
        if has_flag(f, "SSE5") { return "FMA4"; }
        let tags: const u8[:][19] = ["AMXTILE", "AMXBF16", "AMXINT8", "AMXFP16", "AMXCOMPLEX", "AMXFP8", "AMXTF32",
            "AMXTRANSPOSE", "BMI1", "BMI2", "FMA", "F16C", "AVXVNNIINT16", "AVXVNNIINT8", "AVXVNNI", "AVXIFMA",
            "AVXNECONVERT", "SHA512", "HSM3"];
        let names: const u8[:][19] = ["AMX", "AMX", "AMX", "AMX", "AMX", "AMX", "AMX", "AMX", "BMI1", "BMI2", "FMA",
            "F16C", "AVX-VNNI-INT16", "AVX-VNNI-INT8", "AVX-VNNI", "AVX-IFMA", "AVX-NE-CONVERT", "SHA512", "SM3"];
        for t, k in tags {
            if has_flag(f, t) { return names[k]; }
        }
        if has_flag(f, "HSM4") { return "SM4"; }
        if has_flag(f, "GFNI") { return "GFNI (VEX)"; }
        if has_flag(f, "VAES") { return "VAES"; }
        if has_flag(f, "VPCLMULQDQ") { return "VPCLMULQDQ"; }
        if has_flag(f, "CMPCCXADD") { return "CMPccXADD"; }
        if has_flag(f, "MSR_IMM") { return "MSR-IMM"; }
        if asm::has_prefix(f.flags, "AVX512") || asm::str_contains(f.flags, ",AVX512") { return "AVX512 mask"; }
        if has_flag(f, "AVX2") { return "AVX2"; }
        if has_flag(f, "AVX") { return "AVX"; }
        return "VEX, other";
    }
    if m == "AESENC" || m == "AESENCLAST" || m == "AESDEC" || m == "AESDECLAST" || m == "AESIMC" ||
       m == "AESKEYGENASSIST" {
        return "AES-NI";
    }
    if asm::has_prefix(m, "PCLMUL") { return "PCLMULQDQ"; }
    if has_flag(f, "SHA") { return "SHA"; }
    if has_flag(f, "GFNI") { return "GFNI"; }
    if m == "CRC32" { return "CRC32"; }
    if m == "POPCNT" { return "POPCNT"; }
    if has_flag(f, "LZCNT") && m == "LZCNT" { return "LZCNT"; }
    if m == "ADCX" || m == "ADOX" { return "ADX"; }
    if has_flag(f, "3DNOW") { return "3DNow!"; }
    if has_flag(f, "FPU") { return "x87"; }
    for o in f.operands {
        if asm::str_contains(o, "sreg") || asm::str_contains(o, "creg") || asm::str_contains(o, "dreg") ||
           asm::str_contains(o, "treg") || (o.len == 6 && asm::has_prefix(o, "reg_") && o[5] == 's') {
            return "Segment, control, debug";
        }
    }
    if has_mmx(f) || has_flag(f, "MMX") { return "MMX"; }
    if has_flag(f, "SSE4A") { return "SSE4A"; }
    if has_flag(f, "SSE42") { return "SSE4.2"; }
    if has_flag(f, "SSE41") { return "SSE4.1"; }
    if has_flag(f, "SSSE3") { return "SSSE3"; }
    if has_flag(f, "SSE3") { return "SSE3"; }
    if has_flag(f, "SSE2") { return "SSE2"; }
    if has_flag(f, "SSE") { return "SSE"; }
    return "";
}

// The families in the order the reports list them.
let families: const u8[:][70] = ["SSE", "SSE2", "SSE3", "SSSE3", "SSE4.1", "SSE4.2", "SSE4A", "MMX", "AES-NI",
    "PCLMULQDQ", "SHA", "GFNI", "CRC32", "POPCNT", "LZCNT", "ADX", "3DNow!", "x87", "Segment, control, debug",
    "AVX", "AVX2", "FMA", "F16C", "BMI1", "BMI2", "VAES", "VPCLMULQDQ", "GFNI (VEX)", "AVX-VNNI", "AVX-IFMA",
    "AVX-NE-CONVERT", "AVX-VNNI-INT8", "AVX-VNNI-INT16", "SHA512", "SM3", "SM4", "CMPccXADD", "MSR-IMM",
    "AVX512 mask", "AMX", "XOP", "FMA4", "TBM", "LWP", "VEX, other",
    "AVX512-F", "AVX512-BW", "AVX512-DQ", "AVX512-CD", "AVX512-ER", "AVX512-PF", "AVX512-FP16", "AVX512-BF16",
    "AVX512-VNNI", "AVX512-IFMA", "AVX512-VBMI", "AVX512-VBMI2", "AVX512-BITALG", "AVX512-VPOPCNTDQ",
    "AVX512-VP2INTERSECT", "AVX512-4FMAPS", "AVX512-4VNNIW", "AVX512-BMM", "GFNI (EVEX)", "VAES (EVEX)",
    "VPCLMULQDQ (EVEX)", "SM4 (EVEX)", "AVX10.2", "AVX10 VNNI-INT", "AMX-AVX512"];

// The GPR names by size and number.
let gpr8:  const u8[:][16] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
                              "r13b", "r14b", "r15b"];
let gpr16: const u8[:][16] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w",
                              "r13w", "r14w", "r15w"];
let gpr32: const u8[:][16] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d",
                              "r12d", "r13d", "r14d", "r15d"];
let gpr64: const u8[:][16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
                              "r13", "r14", "r15"];

fn gpr_name(size: i64, num: i64) -> const u8[:] {
    if size == 8 { return gpr8[num]; }
    if size == 16 { return gpr16[num]; }
    if size == 32 { return gpr32[num]; }
    return gpr64[num];
}

fn size_keyword(bits: i64) -> const u8[:] {
    if bits == 8 { return "byte "; }
    if bits == 16 { return "word "; }
    if bits == 32 { return "dword "; }
    if bits == 64 { return "qword "; }
    if bits == 80 { return "tword "; }
    if bits == 128 { return "oword "; }
    if bits == 256 { return "yword "; }
    if bits == 512 { return "zword "; }
    return "";
}

// The register numbers of a variant, by operand position.
let low_vec:  const i64[5] = [1, 2, 3, 4, 5];
let high_vec: const i64[5] = [9, 10, 11, 12, 13];
let evex_vec: const i64[5] = [25, 18, 29, 20, 31];
let low_gpr:  const i64[5] = [1, 2, 3, 6, 7];
let high_gpr: const i64[5] = [9, 10, 11, 12, 14];
let low_k:    const i64[5] = [1, 2, 3, 4, 5];
let high_k:   const i64[5] = [5, 6, 7, 1, 2];

// A variant: which registers, the memory operand (none, an 8-bit
// displacement, a 32-bit one, RIP-relative, a broadcast), and the
// decorations.
let V_LOW = 0;
let V_HIGH = 1;
let M_NONE = 0;
let M_DISP8 = 1;
let M_DISP32 = 2;
let M_RIP = 3;
let M_BCST = 4;

struct Variant {
    regs:  i64  = V_LOW,
    mem:   i64  = M_NONE,
    disp:  i64  = 0x40,  // for M_DISP8 and M_DISP32
    mask:  bool = false, // {k1} (and {z} where allowed) on the first operand
    rc:    i64  = 0,     // a rounding or SAE decoration where allowed
    vex:   bool = false, // a {vex} prefix
}

// vb is a size in bits as nasm's operand-size flag counts it, for the
// broadcast count.
fn size_flag(bits: i64) -> i64 {
    if bits == 8 { return 1; }
    if bits == 16 { return 2; }
    if bits == 32 { return 4; }
    if bits == 64 { return 8; }
    if bits == 128 { return 32; }
    if bits == 256 { return 64; }
    if bits == 512 { return 128; }
    return 0;
}

fn vreg_prefix(rc: i64) -> const u8[:] {
    if rc == asm::RC_XMM { return "xmm"; }
    if rc == asm::RC_YMM { return "ymm"; }
    if rc == asm::RC_ZMM { return "zmm"; }
    if rc == asm::RC_MMX { return "mm"; }
    if rc == asm::RC_TMM { return "tmm"; }
    if rc == asm::RC_FPU { return "st"; }
    if rc == asm::RC_CREG { return "cr"; }
    if rc == asm::RC_DREG { return "dr"; }
    if rc == asm::RC_TREG { return "tr"; }
    return "k";
}

// The x87, segment, control and debug registers a variant uses, by
// operand position.
let low_fpu:   const i64[5] = [1, 2, 3, 4, 5];
let high_fpu:  const i64[5] = [7, 6, 5, 4, 3];
let low_sreg:  const i64[5] = [3, 0, 2, 3, 0];
let high_sreg: const i64[5] = [4, 5, 4, 5, 4];
let low_creg:  const i64[5] = [0, 2, 3, 4, 0];
let high_creg: const i64[5] = [8, 8, 8, 8, 8];
let low_dreg:  const i64[5] = [0, 1, 2, 3, 6];
let high_dreg: const i64[5] = [7, 6, 7, 6, 7];

// variant_line writes a form's line for a variant, or reports false when
// the variant does not apply to it (a decoration it does not take, no
// memory operand, an operand type the sweep cannot write).
fn variant_line(out: u8[>..]&, f: const asm::Form&, v: const Variant&, evex: bool) -> bool {
    var specs: asm::OpSpec[5] = [asm::OpSpec { .. }; 5];
    var memi = -1;
    for o, i in f.operands {
        specs[i] = asm::parse_spec(o);
        if specs[i].kind == asm::SK_NONE { return false; }
        if specs[i].kind == asm::SK_MEM && memi < 0 { memi = i; }
    }
    if v.mem != M_NONE && memi < 0 {
        for i in f.operands.len {
            if specs[i].kind == asm::SK_RM { memi = i; break; }
        }
        if memi < 0 { return false; }
    }
    if v.mem == M_BCST && specs[memi].bsize == 0 { return false; }
    if v.mem == M_RIP && specs[memi].vsib != 0 { return false; }
    if v.mask && (f.operands.len == 0 || !specs[0].mask) { return false; }
    var rci = -1;
    if v.rc != 0 {
        for i in f.operands.len {
            if (v.rc == asm::RC_SAE && specs[i].sae) || (v.rc != asm::RC_SAE && specs[i].er) { rci = i; }
        }
        if rci < 0 || rci == memi { return false; }
    }
    let hi = v.regs == V_HIGH;
    if v.mem == M_RIP { out.append("rip_l: "); }
    if v.vex { out.append("{vex} "); }
    out.append(f.mnemonic);
    for i in f.operands.len {
        let sp = specs[i];
        out.append(if i == 0 { " " } else { ", " });
        if i == memi {
            if v.mem == M_BCST {
                let vb = size_flag(sp.size);
                let n = (vb / 8) * (64 / sp.bsize) >> (if vb > 8 { 1 } else { 0 });
                if n < 2 { return false; }
                format(out, "[rax+0x40]{1to", n, "}");
            } else if v.mem == M_RIP {
                format(out, size_keyword(sp.size), "[rel rip_l]");
            } else {
                out.append(size_keyword(sp.size));
                let base = if v.mem == M_DISP32 { if hi { "r13" } else { "rbp" } } else if hi { "r9" } else { "rax" };
                if sp.vsib != 0 {
                    let vn = if evex && hi { 21 } else if hi { 13 } else { 5 };
                    format(out, "[", base, "+", vreg_prefix(sp.vsib), vn, "*4+", v.disp, "]");
                } else if v.mem == M_DISP32 || v.mem == M_NONE {
                    format(out, "[", base, "+", v.disp, "]");
                } else {
                    format(out, "[", base, "+", if hi { "r10" } else { "rcx" }, "*4+", v.disp, "]");
                }
            }
        } else if sp.kind == asm::SK_IMM {
            if sp.fourbits { out.append("3"); }
            else if sp.size == 32 { out.append("0x12345678"); }
            else if hi { out.append("0x85"); }
            else { out.append("7"); }
        } else if sp.rc == asm::RC_GPR {
            out.append(gpr_name(sp.size, if hi { high_gpr[i] } else { low_gpr[i] }));
        } else if sp.rc == asm::RC_SREG {
            out.append(asm::seg_names[if sp.regnum >= 0 { sp.regnum } else if hi { high_sreg[i] } else { low_sreg[i] }]);
        } else if sp.rc == asm::RC_FPU || sp.rc == asm::RC_CREG || sp.rc == asm::RC_DREG || sp.rc == asm::RC_TREG {
            var n = if sp.regnum >= 0 { sp.regnum } else if sp.rc == asm::RC_FPU { if hi { high_fpu[i] } else { low_fpu[i] } }
                    else if sp.rc == asm::RC_CREG { if hi { high_creg[i] } else { low_creg[i] } }
                    else if sp.rc == asm::RC_DREG { if hi { high_dreg[i] } else { low_dreg[i] } }
                    else if hi { 7 } else { 6 };
            if sp.to { out.append("to "); }
            format(out, vreg_prefix(sp.rc), n);
        } else if sp.regnum >= 0 {
            format(out, vreg_prefix(sp.rc), sp.regnum);
        } else if sp.rc == asm::RC_KREG || sp.rc == asm::RC_MMX || sp.rc == asm::RC_TMM {
            var n = if hi { high_k[i] } else { low_k[i] };
            if sp.rs == 2 { n = 2; }
            format(out, vreg_prefix(sp.rc), n);
        } else {
            var n = if hi { if evex { evex_vec[i] } else { high_vec[i] } } else { low_vec[i] };
            if sp.rs == 4 { n = if hi && evex { 24 } else if hi { 8 } else { 4 }; }
            format(out, vreg_prefix(sp.rc), n);
        }
        if i == 0 && v.mask {
            out.append("{k1}");
            if sp.z { out.append("{z}"); }
        }
        if i == rci {
            out.append(if v.rc == asm::RC_SAE { ", {sae}" } else { ", {rz-sae}" });
        }
    }
    return true;
}

// evex_token is a form's "evex.…" code token.
fn evex_token(f: const asm::Form&) -> const u8[:] {
    for t in asm::fields(f.code) {
        if asm::has_prefix(t, "evex.") { return t; }
    }
    return "evex.";
}

// form_variants writes a form's variant lines: A(text, prog) receives each,
// prog true for a program (the RIP-relative line, whose label is rip_l).
fn form_variants<A>(f: const asm::Form&) {
    let evex = asm::is_evex_form(f);
    let latevex = has_flag(f, "LATEVEX");
    var vs: Variant[>..] = [];
    vs.push(Variant { regs: V_LOW, vex: latevex, .. });
    vs.push(Variant { regs: V_HIGH, vex: latevex, .. });
    vs.push(Variant { regs: if evex { V_HIGH } else { V_LOW }, mem: M_DISP8, vex: latevex, .. });
    if evex {
        // The two sides of the disp8*N boundary: 127*N fits, 128*N does not.
        let vx, ok = asm::parse_vex(evex_token(f));
        let shift = asm::disp8_shift(f.tuple, false, vx.w, vx.l);
        vs.push(Variant { regs: V_HIGH, mem: M_DISP8, disp: 127 << shift, .. });
        vs.push(Variant { regs: V_HIGH, mem: M_DISP32, disp: 128 << shift, .. });
        vs.push(Variant { regs: V_LOW, mask: true, .. });
        vs.push(Variant { regs: V_HIGH, mem: M_BCST, .. });
        vs.push(Variant { regs: V_HIGH, rc: 4, .. });
        vs.push(Variant { regs: V_HIGH, rc: asm::RC_SAE, .. });
    } else {
        vs.push(Variant { regs: V_HIGH, mem: M_DISP32, disp: 0x12345, vex: latevex, .. });
    }
    vs.push(Variant { regs: V_LOW, mem: M_RIP, vex: latevex, .. });
    for &v in vs {
        var line: u8[>..] = [];
        if variant_line(line, f, v, evex) { A(line, v.mem == M_RIP); }
    }
}

// A SweepEntry is one of the sweep's lines: where its text is, the form it
// samples (an index of asm::table()), whether it is a program, and whether
// it is the form's integer sample (sample_source), which the sweep has
// always had.
struct SweepEntry { form: i64, prog: bool, sample: bool, start: i64, end: i64 }

// A Sweep holds the sweep's lines, their text back to back.
root struct Sweep {
    text:    u8[>..]         = [],
    entries: SweepEntry[>..] = [],
}

// sweep_text is an entry's text.
fn sweep_text(sw: const Sweep&, e: const SweepEntry&) -> const u8[:] { sw.text[e.start..e.end] }

// build_sweep fills sw with every distinct line of the sweep, in table
// order: the integer sample of a form if it has one, then, for a form of a
// SIMD family, its variants.
fn build_sweep(sw: Sweep&) {
    var keys = dictionary<u64, i64> {};
    fn add(k: i64, text: const u8[:], prog: bool, sample: bool) {
        var h: u64 = if prog { 1469598103934665603 } else { 14695981039346656037 };
        for c in text { h = (h ^ c) * 1099511628211; }
        if keys.contains(h) { return; }
        keys.insert(h, 0);
        let start = sw.text.len;
        sw.text.append(text);
        sw.entries.push(SweepEntry { form: k, prog: prog, sample: sample, start: start, end: sw.text.len });
    }
    for &f, k in asm::table() {
        let src, ok = sample_source(f);
        if ok { add(k, src, false, true); }
        let fam = form_family(f);
        if fam.len == 0 || fam == "APX" { continue; }
        form_variants(f) { text, prog => add(k, text, prog, false); };
    }
}

// sweep_sources is every line of the sweep, in order, each followed by a
// newline, a program's line after "P ".
fn sweep_sources() -> u8[>..] {
    var sw = Sweep { .. };
    build_sweep(sw);
    var out: u8[>..] = [];
    for &e in sw.entries {
        if e.prog { out.append("P "); }
        out.append(sweep_text(sw, e));
        out.push('\n');
    }
    return out;
}

// nasm_other is why a line's bytes are another instruction's, or none a
// processor decodes, where nasm's table makes them so ("" for a line that
// must round-trip): the table's encodings the processor reads otherwise.
fn nasm_other(line0: const u8[:], b: const u8[:]) -> const u8[:] {
    let line = if asm::has_prefix(line0, "rip_l: ") { line0[7..] } else { line0 };
    var w = 0;
    while w < line.len && line[w] != ' ' { w++; }
    let m = line[..w];
    let has_ops = w < line.len;
    if (m == "UD2" || m == "UD2A") && has_ops { return "UD2 is 0F 0B alone: nasm writes a ModRM after it"; }
    if (m == "NOP" || m == "HINT_NOP") && asm::str_contains(line, ",") { return "a hinting NOP whose opcode is no hinting NOP's (0F 07 is SYSRET)"; }
    if m == "VMAXSH" && b.len > 4 && b[4] == 0x57 { return "insns.dat has a second VMAXSH, with opcode 57 (map 5's 57 is no instruction)"; }
    if m == "UMOV" { return "UMOV's 0F 10-13 are MOVUPS and MOVLPS"; }
    if m == "RDM" || m == "SMINT" || m == "BB0_RESET" { return "0F 38 and 0F 3A are the three-byte opcode maps"; }
    if m == "WRSHR" { return "0F 37 is GETSEC"; }
    if line == "POP cs" { return "0F is the two-byte opcode escape"; }
    return "";
}
