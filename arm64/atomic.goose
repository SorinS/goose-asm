// arm64.atomic: the instructions that synchronize memory, and their
// decoding: the exclusives (ldxr, stxr and their pairs, with and without
// acquire and release), load-acquire and store-release (ldar, stlr, and
// the LORegion ldlar and stllr), compare-and-swap (cas, casp), the LSE
// atomic operations (ldadd to ldumin, their st aliases, swp), and the RCpc
// load-acquire ldapr.
//
// The exclusives, acquire/release and compare-and-swap share one group:
//
//     size 001000 o2 L o1 Rs o0 Rt2 Rn Rt
//
// where a field an instruction does not use (Rs, Rt2) is all ones. The
// atomic operations are another:
//
//     size 111000 A R 1 Rs o3 opc 00 Rn Rt
//
// with A acquire, R release, o3:opc the operation. The size of a b or h
// form is in its name; a word or doubleword form takes it from Rt.

namespace arm64;

import std;

// The kinds of operands of the exclusives group.
let EX_ST = 0;     // Ws, Rt, [Xn|SP{,#0}]: stxr, stlxr and their sizes
let EX_LD = 1;     // Rt, [Xn|SP{,#0}]: ldxr, ldaxr, ldar, stlr, ldlar, stllr
let EX_STP = 2;    // Ws, Rt, Rt2, [Xn|SP{,#0}]: stxp, stlxp
let EX_LDP = 3;    // Rt, Rt2, [Xn|SP{,#0}]: ldxp, ldaxp
let EX_CAS = 4;    // Rs, Rt, [Xn|SP{,#0}]: cas and its orders and sizes
let EX_CASP = 5;   // Rs, Rs+1, Rt, Rt+1, [Xn|SP{,#0}]: casp

// An ExForm is a mnemonic of the exclusives group: its fixed fields (o2,
// L, o1, o0), its kind, and its size: 0 byte, 1 halfword, 2 W or X by Rt
// (size 1:sf), 3 a pair of W or X (casp: size 0:sf).
struct ExForm {
    name: u8[..8] = "",
    o2:   u32     = 0,
    l:    u32     = 0,
    o1:   u32     = 0,
    o0:   u32     = 0,
    kind: i64     = 0,
    size: i64     = 0,
}

// ex_forms is every mnemonic of the group, by its fields: the exclusives,
// acquire/release, compare-and-swap.
fn ex_forms(out: ExForm[>..]&) {
    fn add(base: const u8[:], sfx: const u8[:], size: i64, o2: u32, l: u32, o1: u32, o0: u32, kind: i64) {
        var n: u8[..8] = [];
        n.append(base);
        n.append(sfx);
        out.push(ExForm { name: n, o2: o2, l: l, o1: o1, o0: o0, kind: kind, size: size });
    }
    let sizes: const u8[:][3] = ["b", "h", ""];
    for sfx, size in sizes {
        add("stxr", sfx, size, 0, 0, 0, 0, EX_ST);
        add("stlxr", sfx, size, 0, 0, 0, 1, EX_ST);
        add("ldxr", sfx, size, 0, 1, 0, 0, EX_LD);
        add("ldaxr", sfx, size, 0, 1, 0, 1, EX_LD);
        add("stllr", sfx, size, 1, 0, 0, 0, EX_LD);
        add("stlr", sfx, size, 1, 0, 0, 1, EX_LD);
        add("ldlar", sfx, size, 1, 1, 0, 0, EX_LD);
        add("ldar", sfx, size, 1, 1, 0, 1, EX_LD);
        add("cas", sfx, size, 1, 0, 1, 0, EX_CAS);
        add("casl", sfx, size, 1, 0, 1, 1, EX_CAS);
        add("casa", sfx, size, 1, 1, 1, 0, EX_CAS);
        add("casal", sfx, size, 1, 1, 1, 1, EX_CAS);
    }
    out.push(ExForm { name: "stxp", o1: 1, kind: EX_STP, size: 2 });
    out.push(ExForm { name: "stlxp", o1: 1, o0: 1, kind: EX_STP, size: 2 });
    out.push(ExForm { name: "ldxp", l: 1, o1: 1, kind: EX_LDP, size: 2 });
    out.push(ExForm { name: "ldaxp", l: 1, o1: 1, o0: 1, kind: EX_LDP, size: 2 });
    out.push(ExForm { name: "casp", o1: 1, kind: EX_CASP, size: 3 });
    out.push(ExForm { name: "caspl", o1: 1, o0: 1, kind: EX_CASP, size: 3 });
    out.push(ExForm { name: "caspa", l: 1, o1: 1, kind: EX_CASP, size: 3 });
    out.push(ExForm { name: "caspal", l: 1, o1: 1, o0: 1, kind: EX_CASP, size: 3 });
}

var ex_table: ExForm[>..];

fn ex_table_built() -> ExForm[>..]& {
    if ex_table.len == 0 { ex_forms(ex_table); }
    return ex_table;
}

fn find_ex(m: const u8[:]) -> i64 {
    for f, i in ex_table_built() {
        if f.name == m { return i; }
    }
    return -1;
}

// ex_base reads an exclusive's address, [Xn|SP] or [Xn|SP, #0]: the base.
fn ex_base(s: const u8[:]) -> Reg, bool {
    let inner, ok = bracketed(s);
    if !ok { return Reg {}, false; }
    var parts: const u8[:][>..] = [];
    split_operands(inner, parts);
    if parts.len < 1 || parts.len > 2 { return Reg {}, false; }
    let base, okb = is_base(parts[0]);
    if !okb { return Reg {}, false; }
    if parts.len == 2 {
        let v, oki = parse_imm(parts[1]);
        if !oki || v != 0 { return Reg {}, false; }
    }
    return base, true;
}

// gpr_noSP reads a general register that is not the stack pointer.
fn gpr_nosp(s: const u8[:]) -> Reg, bool {
    let r, ok = parse_reg(s);
    if !ok || r.sp { return Reg {}, false; }
    return r, true;
}

fn encode_excl(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let k = find_ex(m);
    if k < 0 { return 0, str("unknown instruction ", quoted(m)); }
    let f = ex_table[k];
    let want = if f.kind == EX_LD { 2 } else if f.kind == EX_ST || f.kind == EX_CAS || f.kind == EX_LDP { 3 } else if f.kind == EX_STP { 4 } else { 5 };
    if ops.len != want { return 0, str(m, " expects ", want, " operands"); }
    let base, okb = ex_base(ops[ops.len - 1]);
    if !okb { return 0, str("bad memory operand ", quoted(ops[ops.len - 1]), ": [Xn|SP] or [Xn|SP, #0]"); }
    var rs:  u32 = 31;
    var rt:  u32 = 0;
    var rt2: u32 = 31;
    var is64 = false;
    if f.kind == EX_ST || f.kind == EX_STP {
        let s, ok1 = gpr_nosp(ops[0]);
        let t, ok2 = gpr_nosp(ops[1]);
        if !ok1 || !ok2 || s.is64 { return fail("bad register operand"); }
        rs = s.num;
        rt = t.num;
        is64 = t.is64;
        if f.kind == EX_STP {
            let t2, ok3 = gpr_nosp(ops[2]);
            if !ok3 || t2.is64 != t.is64 { return fail("bad register operand"); }
            rt2 = t2.num;
            if rs == rt2 { return fail("unpredictable: the status register is also a source"); }
        }
        // the status register may be neither the data (the zero register
        // too) nor the base (sp is another register), as llvm-mc refuses it;
        // GNU as warns
        if rs == rt || (rs == base.num && base.num != 31) { return fail("unpredictable: the status register is also a source"); }
    } else if f.kind == EX_LD || f.kind == EX_LDP {
        let t, ok = gpr_nosp(ops[0]);
        if !ok { return fail("bad register operand"); }
        rt = t.num;
        is64 = t.is64;
        if f.kind == EX_LDP {
            let t2, ok2 = gpr_nosp(ops[1]);
            if !ok2 || t2.is64 != t.is64 { return fail("bad register operand"); }
            rt2 = t2.num;
        }
    } else if f.kind == EX_CAS {
        let s, ok1 = gpr_nosp(ops[0]);
        let t, ok2 = gpr_nosp(ops[1]);
        if !ok1 || !ok2 || s.is64 != t.is64 { return fail("bad register operand"); }
        rs = s.num;
        rt = t.num;
        is64 = t.is64;
    } else {
        // casp: two pairs of consecutive registers, each starting at an even one
        var r: Reg[4] = default<Reg[4]>();
        for i in 4 {
            let x, ok = gpr_nosp(ops[i]);
            if !ok { return fail("bad register operand"); }
            r[i] = x;
        }
        for i in 4 {
            if r[i].is64 != r[0].is64 { return fail("mismatched register widths"); }
        }
        if (r[0].num & 1) != 0 || (r[2].num & 1) != 0 { return fail("a register pair must start at an even register"); }
        if r[1].num != r[0].num + 1 || r[3].num != r[2].num + 1 { return fail("a register pair must be two consecutive registers"); }
        rs = r[0].num;
        rt = r[2].num;
        is64 = r[0].is64;
    }
    var size: u32 = 0;
    if f.size == 0 || f.size == 1 {
        if is64 { return fail("bad register operand"); }
        size = f.size as u32;
    } else if f.size == 2 {
        size = if is64 { 3 } else { 2 };
    } else {
        size = if is64 { 1 } else { 0 };
    }
    return size << 30 | 0x08000000 | f.o2 << 23 | f.l << 22 | f.o1 << 21 | rs << 16 | f.o0 << 15 | rt2 << 10 | base.num << 5 | rt, err_text("");
}

// dis_excl decodes the exclusives group.
fn dis_excl(out: u8[>..]&, w: u32) -> u8[>..] {
    let size = bits(w, 30, 2);
    let o2 = bits(w, 23, 1);
    let l = bits(w, 22, 1);
    let o1 = bits(w, 21, 1);
    let o0 = bits(w, 15, 1);
    let rs = bits(w, 16, 5);
    let rt2 = bits(w, 10, 5);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    var hit = -1;
    for f, i in ex_table_built() {
        if f.o2 != o2 || f.l != l || f.o1 != o1 || f.o0 != o0 { continue; }
        let ok_size = if f.size < 2 { size == f.size as u32 } else if f.size == 2 { size >= 2 } else { size < 2 };
        if ok_size { hit = i; break; }
    }
    if hit < 0 { return unknown_word(w); }
    let f = ex_table[hit];
    let is64 = if f.size == 3 { size == 1 } else { size == 3 };
    // the fields the form does not use are all ones
    if f.kind != EX_STP && f.kind != EX_LDP && rt2 != 31 { return unknown_word(w); }
    if (f.kind == EX_LD || f.kind == EX_LDP) && rs != 31 { return unknown_word(w); }
    format(out, f.name, " ");
    if f.kind == EX_ST || f.kind == EX_STP {
        if rs == rt || (rs == rn && rn != 31) || (f.kind == EX_STP && rs == rt2) { out.clear(); return unknown_word(w); }
        put_reg(out, rs, false, false);
        out.append(", ");
    }
    if f.kind == EX_CAS {
        put_reg(out, rs, is64, false);
        out.append(", ");
    }
    if f.kind == EX_CASP {
        if (rs & 1) != 0 || (rt & 1) != 0 { out.clear(); return unknown_word(w); }
        put_reg(out, rs, is64, false);
        out.append(", ");
        put_reg(out, rs + 1, is64, false);
        out.append(", ");
        put_reg(out, rt, is64, false);
        out.append(", ");
        put_reg(out, rt + 1, is64, false);
    } else {
        put_reg(out, rt, is64, false);
    }
    if f.kind == EX_STP || f.kind == EX_LDP {
        out.append(", ");
        put_reg(out, rt2, is64, false);
    }
    out.append(", [");
    put_reg(out, rn, true, true);
    out.push(']');
    return ok();
}

// The atomic operations: ld<op> and st<op> (op add, clr, eor, set, smax,
// smin, umax, umin; o3 0 and opc 0-7), swp (o3 1, opc 0), and ldapr (o3 1,
// opc 4, A set, Rs all ones).
let LSE_OPS:    const u8[:][8] = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"];
let LSE_ORDERS: const u8[:][4] = ["", "l", "a", "al"]; // by A:R

// LseForm is what a mnemonic of the atomic operations says: o3, opc, A, R,
// the size (0 b, 1 h, 2 W or X by Rt), and whether it is a st alias (Rt the
// zero register) or ldapr (no Rs).
struct LseForm {
    o3:    u32  = 0,
    opc:   u32  = 0,
    a:     u32  = 0,
    r:     u32  = 0,
    size:  i64  = 2,
    st:    bool = false,
    ldapr: bool = false,
}

// lse_form reads an atomic operation's mnemonic.
fn lse_form(m: const u8[:]) -> LseForm, bool {
    var f = LseForm { .. };
    if m == "ldapr" || m == "ldaprb" || m == "ldaprh" {
        f.o3 = 1;
        f.opc = 4;
        f.a = 1;
        f.ldapr = true;
        f.size = if m == "ldaprb" { 0 } else if m == "ldaprh" { 1 } else { 2 };
        return f, true;
    }
    // the operation, then the order and the size suffix: m[start..end]
    var start = 0;
    var end = m.len;
    if starts_with(m, "swp") {
        f.o3 = 1;
        start = 3;
    } else if starts_with(m, "ld") || starts_with(m, "st") {
        f.st = m[0] == 's';
        var found = false;
        for op, k in LSE_OPS {
            if m.len >= 2 + op.len && m[2..2 + op.len] == op {
                f.opc = k as u32;
                start = 2 + op.len;
                found = true;
                break;
            }
        }
        if !found { return f, false; }
    } else {
        return f, false;
    }
    if end > start && (m[end - 1] == 'b' || m[end - 1] == 'h') {
        f.size = if m[end - 1] == 'b' { 0 } else { 1 };
        end -= 1;
    }
    var ord = -1;
    for o, k in LSE_ORDERS {
        if m[start..end] == o { ord = k; }
    }
    if ord < 0 { return f, false; }
    f.a = ((ord >> 1) & 1) as u32;
    f.r = (ord & 1) as u32;
    // a st alias has no acquire
    if f.st && f.a == 1 { return f, false; }
    return f, true;
}

fn is_lse_mnemonic(m: const u8[:]) -> bool {
    let f, ok = lse_form(m);
    return ok;
}

fn encode_lse(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let f, okf = lse_form(m);
    if !okf { return 0, str("unknown instruction ", quoted(m)); }
    let want = if f.st || f.ldapr { 2 } else { 3 };
    if ops.len != want { return 0, str(m, " expects ", want, " operands"); }
    let mem = ops[ops.len - 1];
    var base = Reg { .. };
    if f.ldapr {
        // ldapr takes [Xn|SP] or [Xn|SP, #0], as the exclusives
        let b, ok = ex_base(mem);
        if !ok { return 0, str("bad memory operand ", quoted(mem)); }
        base = b;
    } else {
        // the others [Xn|SP] (GNU as also takes #0, as the architecture writes it)
        let b, ok = ex_base(mem);
        if !ok { return 0, str("bad memory operand ", quoted(mem)); }
        base = b;
    }
    var rs: u32 = 31;
    var rt: u32 = 31;
    var is64 = false;
    if f.ldapr {
        let t, ok = gpr_nosp(ops[0]);
        if !ok { return fail("bad register operand"); }
        rt = t.num;
        is64 = t.is64;
    } else {
        let s, ok1 = gpr_nosp(ops[0]);
        if !ok1 { return fail("bad register operand"); }
        rs = s.num;
        is64 = s.is64;
        if !f.st {
            let t, ok2 = gpr_nosp(ops[1]);
            if !ok2 || t.is64 != s.is64 { return fail("bad register operand"); }
            rt = t.num;
        }
    }
    var size: u32 = 0;
    if f.size < 2 {
        if is64 { return fail("bad register operand"); }
        size = f.size as u32;
    } else {
        size = if is64 { 3 } else { 2 };
    }
    return size << 30 | 0x38200000 | f.a << 23 | f.r << 22 | rs << 16 | f.o3 << 15 | f.opc << 12 | base.num << 5 | rt, err_text("");
}

// dis_lse decodes the atomic operations (size 111000 A R 1 Rs o3 opc 00):
// always as ld<op> or swp, never the st alias, and ldapr.
fn dis_lse(out: u8[>..]&, w: u32) -> u8[>..] {
    let size = bits(w, 30, 2);
    let a = bits(w, 23, 1);
    let r = bits(w, 22, 1);
    let rs = bits(w, 16, 5);
    let o3 = bits(w, 15, 1);
    let opc = bits(w, 12, 3);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    let is64 = size == 3;
    let sfx = if size == 0 { "b" } else if size == 1 { "h" } else { "" };
    if o3 == 1 && opc == 4 {
        if a != 1 || r != 0 || rs != 31 { return unknown_word(w); }
        format(out, "ldapr", sfx, " ");
        put_reg(out, rt, is64, false);
    } else if o3 == 1 && opc == 0 {
        format(out, "swp", LSE_ORDERS[(a << 1 | r) as i64], sfx, " ");
        put_reg(out, rs, is64, false);
        out.append(", ");
        put_reg(out, rt, is64, false);
    } else if o3 == 0 {
        format(out, "ld", LSE_OPS[opc as i64], LSE_ORDERS[(a << 1 | r) as i64], sfx, " ");
        put_reg(out, rs, is64, false);
        out.append(", ");
        put_reg(out, rt, is64, false);
    } else {
        return unknown_word(w);
    }
    out.append(", [");
    put_reg(out, rn, true, true);
    out.push(']');
    return ok();
}
