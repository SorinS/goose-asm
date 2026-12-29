// asm.vector: matching the SIMD forms — SSE, MMX, AES, SHA and the rest of
// the legacy-encoded vector instructions, and every VEX, XOP and EVEX form —
// as nasm matches them, and reading their VEX, XOP and EVEX fields.
//
// A form is a SIMD form when its code string is VEX, XOP or EVEX encoded or
// an operand is a vector, MMX, mask or tile register or a VSIB memory
// operand. Those forms are matched by match_simd, which follows nasm's
// matches() (asm/assemble.c): operand classes, sizes (with the SM, AR, SX
// and size flags), the decorations an operand may carry, the number of
// elements a broadcast repeats, and registers 16-31 only in an EVEX form.
// The integer forms keep match_operand. The first SIMD form that matches is
// the one encoded, as in nasm, which does not try the next form when the
// first cannot be encoded.

namespace asm;

import std;
import text;
import operands;

// An operand specification's kind: what an operand type of the table takes.
let SK_NONE = 0;    // a type match_simd does not know (it never matches)
let SK_REG = 1;     // a register
let SK_RM = 2;      // a register or memory
let SK_MEM = 3;     // memory
let SK_IMM = 4;     // an immediate

// An OpSpec is one operand type of a form ("xmmrm128|b32|er", "kreg|mask",
// "xmem32", "imm8") as match_simd reads it.
struct OpSpec {
    kind:     i64  = SK_NONE,
    rc:       i64  = RC_GPR, // register class (SK_REG, SK_RM)
    size:     i64  = 0,      // size in bits, 0 for none
    vsib:     i64  = 0,      // RC_XMM, RC_YMM or RC_ZMM for xmem, ymem, zmem
    regnum:   i64  = -1,     // a fixed register (xmm0), -1 for any
    fourbits: bool = false,  // imm4: -16 to 15
    mask:     bool = false,  // the decorations it takes
    z:        bool = false,
    bsize:    i64  = 0,      // broadcast element size: 16, 32, 64; 0 for none
    er:       bool = false,
    sae:      bool = false,
    rs:       i64  = 0,      // register set size
    to:       bool = false,  // nasm's "to" (fpureg|to)
}

// is_apx_form reports whether a form is one of APX's, which goose-asm does
// not encode: REX2, an EVEX form flagged APX or with an APX field (nf, nd,
// zu, scc, dfv), or a form nasm takes only with the {nf} prefix. A VEX form
// flagged APX ("vex+", VEX or for APX's registers EVEX) is not.
fn is_apx_form(f: const Form&) -> bool {
    if has_flag(f, "NF!") { return true; }
    for t in fields(f.code) {
        if has_prefix(t, "rex2") { return true; }
        if has_prefix(t, "evex") {
            if has_flag(f, "APX") { return true; }
            let v, ok = parse_vex(t);
            return !ok || v.apx;
        }
    }
    return false;
}

// is_simd_form reports whether a form is one match_simd matches. APX's
// forms are not (APX is not encoded): they keep the integer matcher, and
// fail as unsupported where they match.
fn is_simd_form(f: const Form&) -> bool { !is_apx_form(f) && simd_shaped(f) }

// simd_shaped reports whether a form that is not APX's is a SIMD one: VEX,
// XOP or EVEX encoded, or with a vector, MMX, tile or mask operand.
fn simd_shaped(f: const Form&) -> bool {
    if is_vex_code(f.code) { return true; }
    for o in f.operands {
        if str_contains(o, "xmm") || str_contains(o, "ymm") || str_contains(o, "zmm") || str_contains(o, "mmx") ||
           str_contains(o, "tmm") || str_contains(o, "kreg") || str_contains(o, "krm") || str_contains(o, "xmem") ||
           str_contains(o, "ymem") || str_contains(o, "zmem") {
            return true;
        }
    }
    return false;
}

// is_evex_form reports whether a form's code string is EVEX encoded.
fn is_evex_form(f: const Form&) -> bool {
    for t in fields(f.code) {
        if has_prefix(t, "evex") { return true; }
    }
    return false;
}

// digits_at reads the decimal number s ends with after its first n bytes:
// the size of "xmmrm128" at 5 is 128. ok is false when the rest is not all
// digits; an empty rest is 0.
fn digits_at(s: const u8[:], n: i64) -> i64, bool {
    var v = 0;
    for c in s[n..] {
        if c < '0' || c > '9' { return 0, false; }
        v = v * 10 + (c as i64 - '0');
    }
    return v, true;
}

// A SpecClass is a vector register class's prefix in an operand type.
struct SpecClass { name: const u8[:], rc: i64 }

// parse_spec reads an operand type of the table.
fn parse_spec(tok: const u8[:]) -> OpSpec {
    var sp = OpSpec { .. };
    var base = tok;
    let bar = index_byte(tok, '|');
    if bar >= 0 {
        base = tok[..bar];
        for d in split(tok[bar + 1..], '|') {
            if d == "mask" { sp.mask = true; }
            else if d == "z" { sp.z = true; }
            else if d == "b16" { sp.bsize = 16; }
            else if d == "b32" { sp.bsize = 32; }
            else if d == "b64" { sp.bsize = 64; }
            else if d == "er" { sp.er = true; }
            else if d == "sae" { sp.sae = true; }
            else if d == "rs2" { sp.rs = 2; }
            else if d == "rs4" { sp.rs = 4; }
            else if d == "to" { sp.to = true; }
            else { return OpSpec { .. }; }
        }
    }
    base = trim_right_set(base, "*?");
    let regs: const SpecClass[5] = [SpecClass { "xmm", RC_XMM }, SpecClass { "ymm", RC_YMM }, SpecClass { "zmm", RC_ZMM },
                                    SpecClass { "tmm", RC_TMM }, SpecClass { "mmx", RC_MMX }];
    for &c in regs {
        if !has_prefix(base, c.name) { continue; }
        let rest = base[c.name.len..];
        if rest == "reg" { sp.kind = SK_REG; sp.rc = c.rc; return sp; }
        if rest == "0" { sp.kind = SK_REG; sp.rc = c.rc; sp.regnum = 0; return sp; }
        if has_prefix(rest, "rm") {
            let n, ok = digits_at(rest, 2);
            if !ok { return OpSpec { .. }; }
            sp.kind = SK_RM;
            sp.rc = c.rc;
            sp.size = n;
            return sp;
        }
        return OpSpec { .. };
    }
    if has_prefix(base, "kreg") || has_prefix(base, "krm") {
        let isreg = has_prefix(base, "kreg");
        let n, ok = digits_at(base, if isreg { 4 } else { 3 });
        if !ok { return OpSpec { .. }; }
        sp.kind = if isreg { SK_REG } else { SK_RM };
        sp.rc = RC_KREG;
        sp.size = n;
        return sp;
    }
    if base.len > 4 && (base[0] == 'x' || base[0] == 'y' || base[0] == 'z') && base[1..4] == "mem" {
        let n, ok = digits_at(base, 4);
        if !ok { return OpSpec { .. }; }
        sp.kind = SK_MEM;
        sp.vsib = if base[0] == 'x' { RC_XMM } else if base[0] == 'y' { RC_YMM } else { RC_ZMM };
        sp.size = n;
        return sp;
    }
    if has_prefix(base, "mem") {
        let n, ok = digits_at(base, 3);
        if !ok { return OpSpec { .. }; }
        sp.kind = SK_MEM;
        sp.size = n;
        return sp;
    }
    // The x87, segment, control, debug and test registers.
    if base == "fpureg" || base == "fpu0" {
        sp.kind = SK_REG;
        sp.rc = RC_FPU;
        if base == "fpu0" { sp.regnum = 0; }
        return sp;
    }
    if base == "reg_sreg" || base == "reg_creg" || base == "reg_dreg" || base == "reg_treg" {
        sp.kind = SK_REG;
        sp.rc = if base == "reg_sreg" { RC_SREG } else if base == "reg_creg" { RC_CREG } else if base == "reg_dreg" { RC_DREG }
                else { RC_TREG };
        return sp;
    }
    if base.len == 6 && has_prefix(base, "reg_") && base[5] == 's' {
        for sn, i in seg_names {
            if base[4..] == sn { sp.kind = SK_REG; sp.rc = RC_SREG; sp.regnum = i; return sp; }
        }
    }
    if has_prefix(base, "reg") || has_prefix(base, "rm") {
        let isreg = has_prefix(base, "reg");
        let n, ok = digits_at(base, if isreg { 3 } else { 2 });
        if !ok || n == 0 { return OpSpec { .. }; }
        sp.kind = if isreg { SK_REG } else { SK_RM };
        sp.size = n;
        return sp;
    }
    if base == "imm4" { sp.kind = SK_IMM; sp.fourbits = true; return sp; }
    if base == "imm_known8" { sp.kind = SK_IMM; sp.size = 8; return sp; }
    if has_prefix(base, "imm") {
        let n, ok = digits_at(base, 3);
        if !ok { return OpSpec { .. }; }
        sp.kind = SK_IMM;
        sp.size = n;
        return sp;
    }
    return OpSpec { .. };
}

// size_bit is a size in bits as one bit of a set, for the size-match sets.
fn size_bit(bits: i64) -> i64 {
    if bits == 8 { return 1; }
    if bits == 16 { return 2; }
    if bits == 32 { return 4; }
    if bits == 64 { return 8; }
    if bits == 80 { return 16; }
    if bits == 128 { return 32; }
    if bits == 256 { return 64; }
    if bits == 512 { return 128; }
    return 256;
}

// has_flag reports whether a form carries a flag.
fn has_flag(f: const Form&, name: const u8[:]) -> bool { flags_have(f.flags, name) }

// spec_takes reports whether an operand is of the class an operand type
// takes, with the decorations it carries allowed there. l16 is true for a
// form that cannot encode registers 16-31 (everything but EVEX).
fn spec_takes(sp: const OpSpec&, op: const operand&, l16: bool) -> bool {
    if op.mask != 0 && !sp.mask { return false; }
    if op.zero && !sp.z { return false; }
    if op.bcst != 0 && sp.bsize == 0 { return false; }
    if op.rc_er && !sp.er { return false; }
    if op.rc_sae && !sp.sae { return false; }
    if op.regset != 0 && op.regset != sp.rs { return false; }
    if sp.kind == SK_IMM {
        if op.kind != OP_IMM { return false; }
        return !sp.fourbits || (op.imm >= -16 && op.imm <= 15);
    }
    if op.kind == OP_REG {
        if sp.kind != SK_REG && sp.kind != SK_RM { return false; }
        if op.cls != sp.rc || (sp.regnum >= 0 && op.reg != sp.regnum) { return false; }
        return !l16 || op.reg < 16;
    }
    if op.kind == OP_MEM {
        if sp.kind != SK_RM && sp.kind != SK_MEM { return false; }
        let vector_index = op.mem_index >= 0 && op.index_cls != RC_GPR;
        if sp.vsib != 0 && (!vector_index || op.index_cls != sp.vsib) { return false; }
        return !l16 || !vector_index || op.mem_index < 16;
    }
    return false;
}

// A SimdInfo is what match_simd reads of a SIMD form, read the first time
// it is asked for (simd_info; FormMore.simd_at is where): its NF!
// and LATEVEX flags, whether it is not EVEX encoded (l16), the size an
// unsized operand is taken to have (SB … SZ) and the operands that applies
// to (AR, or all of them with a size flag, SX or ANYSIZE), SX and ANYSIZE,
// the operands whose sizes must agree (SM), and its operands' specs.
struct SimdInfo {
    nf:      bool       = false,
    latevex: bool       = false,
    l16:     bool       = false,
    arsize:  i64        = 0,
    sx:      bool       = false,
    anysize: bool       = false,
    armask:  i64        = 0,
    smmask:  i64        = 0,
    specs:   OpSpec[5]  = [OpSpec { .. }; 5],
}

var simd_infos: SimdInfo[>..];

// simd_info is where SIMD form k's SimdInfo is in simd_infos, read the
// first time it is asked for.
fn simd_info(k: i64) -> i64 {
    if form_more[k].simd_at < 0 {
        form_more[k].simd_at = simd_infos.len;
        simd_infos.push(simd_info_of(table[k]));
    }
    return form_more[k].simd_at;
}

// simd_info_of reads a SIMD form's SimdInfo (for its own count of
// operands, the only count match_simd is asked about).
fn simd_info_of(f: const Form&) -> SimdInfo {
    var si = SimdInfo { .. };
    si.nf = has_flag(f, "NF!");
    si.latevex = has_flag(f, "LATEVEX");
    si.l16 = !is_evex_form(f);
    let n = f.operands.len;
    // The size flags: the size an unsized operand is taken to have, and
    // the operands that applies to (all of them unless ARn says).
    var sized = false;
    let sflags: const u8[:][8] = ["SB", "SW", "SD", "SQ", "ST", "SO", "SY", "SZ"];
    let sbits: const i64[8] = [8, 16, 32, 64, 80, 128, 256, 512];
    for sf, k in sflags {
        if has_flag(f, sf) { si.arsize = sbits[k]; sized = true; }
    }
    si.sx = has_flag(f, "SX");
    si.anysize = has_flag(f, "ANYSIZE");
    if si.sx || si.anysize { sized = true; }
    si.armask = operand_flags(f.flags, "AR");
    if si.armask == 0 && sized { si.armask = (1 << n) - 1; }
    si.smmask = operand_flags(f.flags, "SM");
    if has_flag(f, "SM") { si.smmask = (1 << n) - 1; }
    for i in n { si.specs[i] = parse_spec(f.operands[i]); }
    return si;
}

// match_simd reports whether a SIMD form (its SimdInfo) takes these
// operands (the count, the form's own, and the mode are checked already).
fn match_simd(si: const SimdInfo&, ops: const operand[:], force: i64) -> bool {
    // A LATEVEX form is nasm's only when EVEX is not to be used, which by
    // default means with {vex}.
    if si.nf || (si.latevex && force == 0) { return false; }
    let n = ops.len;
    let l16 = si.l16;
    let arsize = si.arsize;
    let sx = si.sx;
    let anysize = si.anysize;
    let armask = si.armask;
    let smmask = si.smmask;

    var isize: i64[5] = [0; 5];
    var tsize: i64[5] = [0; 5];
    var isreg: bool[5] = [false; 5];
    var specs: OpSpec[5] = [OpSpec { .. }; 5];
    for i in n {
        let sp = si.specs[i];
        if !spec_takes(sp, ops[i], l16) { return false; }
        specs[i] = sp;
        let op = ops[i];
        isreg[i] = op.kind == OP_REG;
        if op.kind == OP_MEM { isize[i] = op.mem_size; }
        else if op.kind == OP_REG && op.cls == RC_GPR { isize[i] = op.size; }
        tsize[i] = if op.bcst != 0 { sp.bsize } else { sp.size };
    }
    if !sx {
        for i in n {
            if isize[i] != 0 { continue; }
            if isreg[i] && tsize[i] != 0 { isize[i] = tsize[i]; }
            else if armask & (1 << i) != 0 { isize[i] = arsize; }
        }
    }
    var smsize = 255;
    var sm_missing = false;
    if smmask != 0 {
        var nosize = 0;
        for i in n {
            if isize[i] != 0 {
                if smmask & (1 << i) != 0 { smsize &= size_bit(isize[i]); }
            } else if tsize[i] != 0 && !isreg[i] {
                nosize |= 1 << i;
            }
        }
        sm_missing = smmask & ~nosize == 0;
    }
    for i in n {
        let ar = armask & (1 << i) != 0;
        if tsize[i] != 0 {
            if isize[i] != tsize[i] {
                var ok = false;
                if ar {
                    if anysize { ok = true; }
                    else if sx && !isreg[i] { return false; }
                }
                if !ok && isize[i] != 0 { return false; }
            }
            if smmask & (1 << i) != 0 { smsize &= size_bit(tsize[i]); }
        } else if sx && ar && isize[i] != 0 {
            return false;
        }
        if ops[i].bcst != 0 {
            // nasm's count of elements: the operand's size over the
            // element's, computed as nasm computes it (an operand of 32 bits
            // or less broadcasts nothing).
            let v = size_bit(specs[i].size);
            let count = (v / 8) * (64 / specs[i].bsize) >> (if v > 8 { 1 } else { 0 });
            if count != ops[i].bcst { return false; }
        }
    }
    if smmask != 0 {
        if smsize == 0 { return false; }
        if smsize & (smsize - 1) != 0 || (sx && sm_missing) { return false; }
    }
    return true;
}

// The encodings a code string's prefix field names.
let VX_VEX = 1;
let VX_XOP = 2;
let VX_EVEX = 3;

// A VexFields is a "vex.…", "xop.…" or "evex.…" token read.
struct VexFields {
    kind: i64  = 0,      // VX_VEX, VX_XOP, VX_EVEX
    map:  i64  = 0,      // the opcode map (VEX.mmmmm, EVEX.mmm)
    l:    i64  = 0,      // vector length: 0 (128, lz, lig), 1 (256), 2 (512)
    w:    i64  = 0,
    ww:   bool = false,  // W is REX.W, from the operand size
    pp:   i64  = 0,      // 0 none, 1 66, 2 f3, 3 f2
    lig:  bool = false,
    apx:  bool = false,  // an APX field (nf, nd, zu, scc, dfv, u, o16/o32/o64)
}

// parse_vex reads a prefix token's fields as nasm's insns.pl does. ok is
// false for a field it does not know.
fn parse_vex(tok: const u8[:]) -> VexFields, bool {
    var v = VexFields { .. };
    let parts = split(tok, '.');
    if parts[0] == "vex" { v.kind = VX_VEX; }
    else if parts[0] == "xop" { v.kind = VX_XOP; }
    else if parts[0] == "evex" { v.kind = VX_EVEX; }
    else { return v, false; }
    var p_set = false;
    var w_set = false;
    for t, i in parts {
        // nasm's own table has an empty part in some APX forms
        // ("evex.ndx..l0"); it means nothing.
        if i == 0 || t.len == 0 { continue; }
        if t == "128" || t == "l0" || t == "lz" || t == "ll0" { v.l = 0; }
        else if t == "256" || t == "l1" || t == "ll1" { v.l = 1; }
        else if t == "512" || t == "l2" || t == "ll2" { v.l = 2; }
        else if t == "lig" { v.lig = true; }
        else if t == "w0" { v.w = 0; w_set = true; }
        else if t == "w1" { v.w = 1; w_set = true; }
        else if t == "wig" { v.w = 0; w_set = true; }
        else if t == "ww" { v.ww = true; }
        else if t == "np" || t == "p0" { v.pp = 0; p_set = true; }
        else if t == "66" || t == "p1" { v.pp = 1; p_set = true; }
        else if t == "f3" || t == "p2" { v.pp = 2; p_set = true; }
        else if t == "f2" || t == "p3" { v.pp = 3; p_set = true; }
        else if t == "0f" { v.map = 1; }
        else if t == "0f38" { v.map = 2; }
        else if t == "0f3a" { v.map = 3; }
        else if (has_prefix(t, "map") && t.len > 3) || (t[0] == 'm' && t.len > 1 && t[1] >= '0' && t[1] <= '9') {
            let n, ok = digits_at(t, if has_prefix(t, "map") { 3 } else { 1 });
            if !ok { return v, false; }
            v.map = n;
        }
        else if t == "nds" || t == "ndd" || t == "dds" { }
        else if t == "ko8" || t == "ko16" || t == "ko32" || t == "ko64" {
            // The mask-register sizes: 66 for 8 and 32 bits, W for 32 and 64.
            if !p_set { v.pp = if t == "ko8" || t == "ko32" { 1 } else { 0 }; }
            if !w_set { v.w = if t == "ko32" || t == "ko64" { 1 } else { 0 }; }
        }
        else if t == "o8" || t == "o16" || t == "o32" || t == "o64" || t == "nf" || t == "nf0" || t == "nf1" ||
                t == "nd0" || t == "nd1" || t == "ndx" || t == "nd" || t == "zu" || t == "u" || t == "dfv" ||
                has_prefix(t, "scc") || (t.len > 1 && t[0] == 'v' && t[1] >= '0' && t[1] <= '9') {
            v.apx = true;
        }
        else { return v, false; }
    }
    return v, true;
}

// disp8_shift is the N of EVEX's compressed displacement, as a power of
// two, for a tuple type (nasm's get_disp8_shift): b is EVEX.b (a broadcast),
// w is EVEX.W and l the vector length. 0 for no tuple.
fn disp8_shift(tuple: const u8[:], b: bool, w: i64, l: i64) -> i64 {
    if tuple == "fv" { return if b { 2 + w } else { l + 4 }; }
    if tuple == "hv" { return if b { 2 + w } else { l + 3 }; }
    if tuple == "fvm" { return l + 4; }
    if tuple == "t1s8" { return 0; }
    if tuple == "t1s16" { return 1; }
    if tuple == "t1f32" { return 2; }
    if tuple == "t1f64" { return 3; }
    if tuple == "m128" { return 4; }
    if tuple == "t1s" { return 2 + w; }
    if tuple == "t2" { return 3 + w; }
    if tuple == "t4" { return 4 + w; }
    if tuple == "t8" { return 5 + w; }
    if tuple == "hvm" { return l + 3; }
    if tuple == "qvm" { return l + 2; }
    if tuple == "ovm" { return l + 1; }
    if tuple == "dup" { return if l == 0 { 3 } else { l + 4 }; }
    return 0;
}
