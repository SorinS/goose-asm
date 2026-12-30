// arm64.cfi: unwind information, as GNU as writes it for AArch64: the
// .cfi_* directives' instructions per function (an FDE), and the
// .eh_frame they make (and .debug_frame, for .cfi_sections .debug_frame).
//
// The CIE of AArch64: code alignment 4, data alignment -8, the return
// address in x30, DW_CFA_def_cfa sp, 0 first (but for .cfi_startproc
// simple); "zR" with pc-relative sdata4 addresses, "zRB" for
// .cfi_b_key_frame, "zPLR" with a personality and an LSDA. In
// .debug_frame: version 1, no augmentation, absolute addresses, each entry
// padded to 8 bytes. As GNU as
// (dw2gencfi.c) chooses them: the newest CIE whose instructions begin the
// FDE's (each as they would be written, up to the FDE's first advance,
// remember_state or escape) and whose kind is the FDE's, else a new one
// holding the FDE's instructions up to there. Each CIE and FDE is padded
// with DW_CFA_nop to 4 bytes, the last FDE to 8. The fields relocations
// fill are 0 (the addend is the relocation's).
//
// Registers: x0-x30 and w0-w30 are 0-30, sp 31, the SIMD&FP registers (b, h,
// s, d, q, v) 64-95, or a number.

namespace arm64;

import std;

let DW_CFA_ADVANCE = 0x40;
let DW_CFA_OFFSET = 0x80;
let DW_CFA_RESTORE = 0xC0;

// The kinds of an FDE's instruction (CF_*) as recorded, with up to two
// operands; CF_ADVANCE is made where the address moves.
let CF_ADVANCE = 1;
let CF_DEF_CFA = 2;
let CF_DEF_CFA_REG = 3;
let CF_DEF_CFA_OFF = 4;
let CF_OFFSET = 5;
let CF_VAL_OFFSET = 6;
let CF_RESTORE = 7;
let CF_UNDEFINED = 8;
let CF_SAME_VALUE = 9;
let CF_REGISTER = 10;
let CF_REMEMBER = 11;
let CF_RESTORE_STATE = 12;
let CF_NEGATE_RA = 13;
let CF_ESCAPE = 14;

struct CfInsn {
    kind:  i64 = 0,
    a:     i64 = 0,
    b:     i64 = 0,
    esc:   i64 = 0, // an escape's bytes in CfiState.esc, from esc
    esc_n: i64 = 0,
}

// An Fde is a function's unwind information: its section and range, its
// instructions (CfiState.insns[first..first+n]), and its kind.
struct Fde {
    sect:      i64  = 0,
    start:     i64  = 0,
    end:       i64  = 0,
    first:     i64  = 0,
    n:         i64  = 0,
    simple:    bool = false,
    bkey:      bool = false,
    signal:    bool = false,
    ret_col:   i64  = 30,
    per_enc:   i64  = 0xFF,
    per_sym:   i64  = -1,   // the personality's symbol
    lsda_enc:  i64  = 0xFF,
    lsda_sym:  i64  = -1,   // the LSDA's symbol, or with lsda_sect >= 0 a place in a section
    lsda_sect: i64  = -1,
    lsda_off:  i64  = 0,
}

// A CfiReloc is a relocation of .eh_frame or .debug_frame: at off, of type
// typ, against a program symbol (sym >= 0) or a section's symbol (sect).
struct CfiReloc {
    off:    i64 = 0,
    typ:    i64 = 0,
    sym:    i64 = -1,
    sect:   i64 = -1,
    addend: i64 = 0,
}

root struct CfiState {
    fdes:     Fde[>..]    = [],
    insns:    CfInsn[>..] = [],
    esc:      u8[>..]     = [],
    open:     bool        = false,
    addr:     i64         = 0,   // the address of the last instruction recorded
    cfa_off:  i64         = 0,   // the CFA's offset, for rel_offset and adjust_cfa_offset
    saved:    i64[>..]    = [],  // remember_state's CFA offsets
    eh_frame: bool        = true,
    debug_frame: bool     = false,
    pad_at:   i64         = 0,   // where .eh_frame's first CIE's padding begins (GNU as's $d there)
}

// cfi_reg reads a register for a .cfi_* directive: its DWARF number.
fn cfi_reg(s: const u8[:]) -> i64, bool {
    let l = low(s);
    let r, ok = parse_reg(s);
    if ok { return if r.num == 31 && r.sp { 31 } else if r.num == 31 { -1 } else { r.num }, r.num != 31 || r.sp; }
    if l.len >= 2 && (l[0] == 'b' || l[0] == 'h' || l[0] == 's' || l[0] == 'd' || l[0] == 'q' || l[0] == 'v') {
        let n, okn = dec_num(l[1..]);
        if okn && n <= 31 { return 64 + n, true; }
    }
    let v, okv = parse_imm(s);
    if okv && v >= 0 { return v, true; }
    return 0, false;
}

fn cfi_add(st: CfiState&, k: i64, a: i64, b: i64, addr: i64) {
    if addr != st.addr {
        st.insns.push(CfInsn { kind: CF_ADVANCE, a: st.addr, b: addr });
        st.fdes[st.fdes.len - 1].n += 1;
        st.addr = addr;
    }
    st.insns.push(CfInsn { kind: k, a: a, b: b });
    st.fdes[st.fdes.len - 1].n += 1;
}

// cfi_directive runs one .cfi_* directive (its name without the dot and
// its operands) at an address of a section: an error, or "". Symbols the
// personality and LSDA name are looked up with intern_sym.
fn cfi_directive(st: CfiState&, name: const u8[:], ops: const u8[:][:], sect: i64, addr: i64) -> u8[>..] {
    if name == "cfi_sections" {
        st.eh_frame = false;
        st.debug_frame = false;
        for o in ops {
            let t = trim(o);
            if t == ".eh_frame" { st.eh_frame = true; }
            else if t == ".debug_frame" { st.debug_frame = true; }
            else { return str("unknown CFI section ", quoted(t)); }
        }
        return err_text("");
    }
    if name == "cfi_startproc" {
        if st.open { return err_text("a .cfi_startproc inside a function's unwind information"); }
        if ops.len > 1 || (ops.len == 1 && low(ops[0]) != "simple") { return err_text(".cfi_startproc takes only \"simple\""); }
        st.fdes.push(Fde { sect: sect, start: addr, first: st.insns.len, simple: ops.len == 1 });
        st.open = true;
        st.addr = addr;
        st.cfa_off = 0;
        st.saved.clear();
        return err_text("");
    }
    if !st.open { return str(".", name, " outside .cfi_startproc and .cfi_endproc"); }
    let fi = st.fdes.len - 1;
    if sect != st.fdes[fi].sect { return str(".", name, " in another section than its .cfi_startproc"); }
    if name == "cfi_endproc" {
        if ops.len != 0 { return err_text(".cfi_endproc takes no operands"); }
        st.fdes[fi].end = addr;
        st.open = false;
        return err_text("");
    }
    fn want(n: i64) -> u8[>..] {
        if ops.len != n { return str(".", name, " expects ", n, " operand", if n == 1 { "" } else { "s" }); }
        return err_text("");
    }
    if name == "cfi_def_cfa" {
        let e = want(2);
        if e.len > 0 { return e; }
        let r, ok = cfi_reg(ops[0]);
        let off, ok2 = parse_imm(ops[1]);
        if !ok || !ok2 { return err_text("bad .cfi_def_cfa operands"); }
        cfi_add(st, CF_DEF_CFA, r, off, addr);
        st.cfa_off = off;
        return err_text("");
    }
    if name == "cfi_def_cfa_register" {
        let e = want(1);
        if e.len > 0 { return e; }
        let r, ok = cfi_reg(ops[0]);
        if !ok { return err_text("bad register"); }
        cfi_add(st, CF_DEF_CFA_REG, r, 0, addr);
        return err_text("");
    }
    if name == "cfi_def_cfa_offset" || name == "cfi_adjust_cfa_offset" {
        let e = want(1);
        if e.len > 0 { return e; }
        let off, ok = parse_imm(ops[0]);
        if !ok { return err_text("bad offset"); }
        let v = if name == "cfi_adjust_cfa_offset" { st.cfa_off + off } else { off };
        cfi_add(st, CF_DEF_CFA_OFF, v, 0, addr);
        st.cfa_off = v;
        return err_text("");
    }
    if name == "cfi_offset" || name == "cfi_rel_offset" || name == "cfi_val_offset" {
        let e = want(2);
        if e.len > 0 { return e; }
        let r, ok = cfi_reg(ops[0]);
        let off, ok2 = parse_imm(ops[1]);
        if !ok || !ok2 { return str("bad .", name, " operands"); }
        let v = if name == "cfi_rel_offset" { off - st.cfa_off } else { off };
        cfi_add(st, if name == "cfi_val_offset" { CF_VAL_OFFSET } else { CF_OFFSET }, r, v, addr);
        return err_text("");
    }
    if name == "cfi_same_value" && ops.len != 1 { return err_text(".cfi_same_value expects 1 register"); }
    if name == "cfi_restore" || name == "cfi_undefined" || name == "cfi_same_value" {
        if ops.len < 1 { return str(".", name, " expects registers"); }
        for o in ops {
            let r, ok = cfi_reg(o);
            if !ok { return str("bad register ", quoted(o)); }
            cfi_add(st, if name == "cfi_restore" { CF_RESTORE } else if name == "cfi_undefined" { CF_UNDEFINED } else { CF_SAME_VALUE }, r, 0, addr);
        }
        return err_text("");
    }
    if name == "cfi_register" {
        let e = want(2);
        if e.len > 0 { return e; }
        let r1, ok = cfi_reg(ops[0]);
        let r2, ok2 = cfi_reg(ops[1]);
        if !ok || !ok2 { return err_text("bad .cfi_register operands"); }
        cfi_add(st, CF_REGISTER, r1, r2, addr);
        return err_text("");
    }
    if name == "cfi_remember_state" {
        cfi_add(st, CF_REMEMBER, 0, 0, addr);
        st.saved.push(st.cfa_off);
        return err_text("");
    }
    if name == "cfi_restore_state" {
        cfi_add(st, CF_RESTORE_STATE, 0, 0, addr);
        if st.saved.len > 0 {
            st.cfa_off = st.saved[st.saved.len - 1];
            st.saved.pop();
        }
        return err_text("");
    }
    if name == "cfi_negate_ra_state" || name == "cfi_window_save" {
        cfi_add(st, CF_NEGATE_RA, 0, 0, addr);
        return err_text("");
    }
    if name == "cfi_b_key_frame" {
        st.fdes[fi].bkey = true;
        return err_text("");
    }
    if name == "cfi_signal_frame" {
        st.fdes[fi].signal = true;
        return err_text("");
    }
    if name == "cfi_return_column" {
        let e = want(1);
        if e.len > 0 { return e; }
        let r, ok = cfi_reg(ops[0]);
        if !ok { return err_text("bad register"); }
        st.fdes[fi].ret_col = r;
        return err_text("");
    }
    if name == "cfi_escape" {
        let at = st.esc.len;
        for o in ops {
            let v, ok = parse_imm(o);
            if !ok || v < 0 || v > 255 { return err_text(".cfi_escape takes bytes"); }
            st.esc.push(v as u8);
        }
        cfi_add(st, CF_ESCAPE, 0, 0, addr);
        let last .= st.insns[st.insns.len - 1];
        last.esc = at;
        last.esc_n = st.esc.len - at;
        return err_text("");
    }
    if name == "cfi_personality" || name == "cfi_lsda" {
        if ops.len < 1 || ops.len > 2 { return str(".", name, " expects an encoding and a symbol"); }
        let enc, ok = parse_imm(ops[0]);
        if !ok || enc < 0 || enc > 255 { return err_text("bad encoding"); }
        if enc != 0xFF && ops.len != 2 { return str(".", name, " expects a symbol"); }
        // the pc-relative 4-byte encodings, as compilers write them (0x1b,
        // and 0x9b for an indirect personality), or 0xff for none
        if enc != 0xFF && enc != 0x9B && enc != 0x1B { return str("an encoding .", name, " takes here is 0x1b, 0x9b or 0xff"); }
        var sym: i64 = -1;
        var lsect: i64 = -1;
        var loff: i64 = 0;
        if enc != 0xFF {
            let v, err = parse_value(ops[1]);
            if err.len > 0 { return err; }
            if v.sym >= 0 && !(name == "cfi_lsda" && symtab.syms[v.sym].defined && !symtab.syms[v.sym].global && !emits_name(sym_name(v.sym))) {
                sym = v.sym;
            } else if v.sect >= 0 {
                lsect = v.sect;
                loff = v.off;
            } else {
                return str("bad symbol for .", name);
            }
        }
        let f .= st.fdes[fi];
        if name == "cfi_personality" {
            if sym < 0 && enc != 0xFF { return err_text("a personality is a symbol"); }
            f.per_enc = enc;
            f.per_sym = sym;
        } else {
            f.lsda_enc = enc;
            f.lsda_sym = sym;
            f.lsda_sect = lsect;
            f.lsda_off = loff;
        }
        return err_text("");
    }
    return str("unknown directive .", name);
}

fn put_uleb_c(out: u8[>..]&, v0: i64) {
    var v = v0 as! u64;
    loop {
        let b = (v & 127) as! u8;
        v = v >> 7;
        if v == 0 { out.push(b); return; }
        out.push(b | 128);
    }
}

fn put_sleb_c(out: u8[>..]&, v0: i64) {
    var v = v0;
    loop {
        let b = (v & 127) as! u8;
        v = v >> 7;
        if (v == 0 && (b & 64) == 0) || (v == -1 && (b & 64) != 0) { out.push(b); return; }
        out.push(b | 128);
    }
}

// cf_bytes writes one instruction as GNU as writes it.
fn cf_bytes(st: CfiState&, out: u8[>..]&, i: CfInsn) {
    let k = i.kind;
    if k == CF_ADVANCE {
        let d = (i.b - i.a) / 4;
        if d < 64 { out.push((DW_CFA_ADVANCE + d) as u8); }
        else if d < 256 { out.push(0x02); out.push(d as u8); }
        else if d < 65536 { out.push(0x03); put16(out, d as u64); }
        else { out.push(0x04); put32(out, d as u64); }
        return;
    }
    if k == CF_DEF_CFA {
        if i.b < 0 { out.push(0x12); put_uleb_c(out, i.a); put_sleb_c(out, i.b / -8); }
        else { out.push(0x0C); put_uleb_c(out, i.a); put_uleb_c(out, i.b); }
        return;
    }
    if k == CF_DEF_CFA_REG { out.push(0x0D); put_uleb_c(out, i.a); return; }
    if k == CF_DEF_CFA_OFF {
        if i.a < 0 { out.push(0x13); put_sleb_c(out, i.a / -8); }
        else { out.push(0x0E); put_uleb_c(out, i.a); }
        return;
    }
    if k == CF_OFFSET || k == CF_VAL_OFFSET {
        let off = i.b / -8;
        if k == CF_VAL_OFFSET {
            if off < 0 { out.push(0x15); put_uleb_c(out, i.a); put_sleb_c(out, off); }
            else { out.push(0x14); put_uleb_c(out, i.a); put_uleb_c(out, off); }
            return;
        }
        if off < 0 { out.push(0x11); put_uleb_c(out, i.a); put_sleb_c(out, off); }
        else if i.a <= 0x3F { out.push((DW_CFA_OFFSET + i.a) as u8); put_uleb_c(out, off); }
        else { out.push(0x05); put_uleb_c(out, i.a); put_uleb_c(out, off); }
        return;
    }
    if k == CF_RESTORE {
        if i.a <= 0x3F { out.push((DW_CFA_RESTORE + i.a) as u8); }
        else { out.push(0x06); put_uleb_c(out, i.a); }
        return;
    }
    if k == CF_UNDEFINED { out.push(0x07); put_uleb_c(out, i.a); return; }
    if k == CF_SAME_VALUE { out.push(0x08); put_uleb_c(out, i.a); return; }
    if k == CF_REGISTER { out.push(0x09); put_uleb_c(out, i.a); put_uleb_c(out, i.b); return; }
    if k == CF_REMEMBER { out.push(0x0A); return; }
    if k == CF_RESTORE_STATE { out.push(0x0B); return; }
    if k == CF_NEGATE_RA { out.push(0x2D); return; }
    if k == CF_ESCAPE { out.append(st.esc[i.esc..i.esc + i.esc_n]); return; }
}

// A Cie is one written: its kind (as an FDE's), its instructions (some of
// the first FDE's), and its place.
struct Cie {
    fde:   i64 = 0,  // the FDE it was made for
    n:     i64 = 0,  // how many of that FDE's instructions it holds
    off:   i64 = 0,
}

fn same_kind(a: Fde, b: Fde) -> bool {
    return a.simple == b.simple && a.bkey == b.bkey && a.signal == b.signal && a.ret_col == b.ret_col && a.per_enc == b.per_enc &&
           a.per_sym == b.per_sym && a.lsda_enc == b.lsda_enc;
}

fn same_insn(st: CfiState&, a: CfInsn, b: CfInsn) -> bool {
    if a.kind != b.kind { return false; }
    if a.kind == CF_ESCAPE { return st.esc[a.esc..a.esc + a.esc_n] == st.esc[b.esc..b.esc + b.esc_n]; }
    return a.a == b.a && a.b == b.b;
}

// cfi_frame writes .eh_frame (eh) or .debug_frame: its bytes and its
// relocations, the FDEs of every section in the order they began.
fn cfi_frame(st: CfiState&, eh: bool, out: u8[>..]&, rels: CfiReloc[>..]&) -> u8[>..] {
    out.clear();
    rels.clear();
    if st.open { return err_text("a .cfi_startproc without its .cfi_endproc"); }
    var cies: Cie[>..] = [];
    for f, fi in st.fdes {
        // the newest CIE of the FDE's kind whose instructions begin the FDE's
        var hit = -1;
        var skip: i64 = 0;
        var ci = cies.len - 1;
        while ci >= 0 && hit < 0 {
            let c = cies[ci];
            let cf = st.fdes[c.fde];
            if same_kind(cf, f) {
                var ok = c.n <= f.n;
                var j: i64 = 0;
                while ok && j < c.n {
                    let a = st.insns[f.first + j];
                    if a.kind == CF_ADVANCE || a.kind == CF_REMEMBER || !same_insn(st, a, st.insns[cf.first + j]) { ok = false; }
                    j += 1;
                }
                if ok { hit = ci; skip = c.n; }
            }
            ci -= 1;
        }
        if hit < 0 {
            // a new CIE: the FDE's instructions up to its first advance,
            // remember_state or escape
            var n: i64 = 0;
            while n < f.n {
                let k = st.insns[f.first + n].kind;
                if k == CF_ADVANCE || k == CF_REMEMBER || k == CF_ESCAPE { break; }
                n += 1;
            }
            let at = out.len;
            put32(out, 0);
            put32(out, if eh { 0 } else { 0xFFFFFFFF });
            out.push(1);
            if eh {
                out.push('z');
                if f.per_enc != 0xFF { out.push('P'); }
                if f.lsda_enc != 0xFF { out.push('L'); }
                out.push('R');
                if f.signal { out.push('S'); }
                if f.bkey { out.push('B'); }
            } else if f.signal {
                out.push('S');
            }
            out.push(0);
            put_uleb_c(out, 4);
            put_sleb_c(out, -8);
            put_uleb_c(out, f.ret_col);
            if eh {
                var aug: u8[>..] = [];
                if f.per_enc != 0xFF {
                    aug.push(f.per_enc as u8);
                    let po = out.len + 1 + aug.len;
                    put32(aug, 0);
                    rels.push(CfiReloc { off: po, typ: R_AARCH64_PREL32, sym: f.per_sym });
                }
                if f.lsda_enc != 0xFF { aug.push(f.lsda_enc as u8); }
                aug.push(0x1B);
                put_uleb_c(out, aug.len);
                out.append(aug);
            }
            if !f.simple { out.append([0x0C, 0x1F, 0x00]); }
            for j in n { cf_bytes(st, out, st.insns[f.first + j]); }
            if cies.len == 0 && eh { st.pad_at = out.len; }
            while (out.len - at) % (if eh { 4 } else { 8 }) != 0 { out.push(0); }
            let len = out.len - at - 4;
            for b in 4 { out[at + b] = ((len >> (8 * b)) & 0xFF) as u8; }
            cies.push(Cie { fde: fi, n: n, off: at });
            hit = cies.len - 1;
            skip = n;
        }
        // the FDE
        let at = out.len;
        put32(out, 0);
        put32(out, if eh { (at + 4 - cies[hit].off) as u64 } else { 0 });
        if eh {
            rels.push(CfiReloc { off: out.len, typ: R_AARCH64_PREL32, sect: f.sect, addend: f.start });
            put32(out, 0);
            put32(out, (f.end - f.start) as u64);
            var aug: u8[>..] = [];
            if f.lsda_enc != 0xFF {
                let lo = out.len + 1;
                if f.lsda_sym >= 0 { rels.push(CfiReloc { off: lo, typ: R_AARCH64_PREL32, sym: f.lsda_sym }); }
                else { rels.push(CfiReloc { off: lo, typ: R_AARCH64_PREL32, sect: f.lsda_sect, addend: f.lsda_off }); }
                put32(aug, 0);
            }
            put_uleb_c(out, aug.len);
            out.append(aug);
        } else {
            rels.push(CfiReloc { off: at + 4, typ: R_AARCH64_ABS32, sect: -2, addend: cies[hit].off });
            rels.push(CfiReloc { off: out.len, typ: R_AARCH64_ABS64, sect: f.sect, addend: f.start });
            put64(out, 0);
            put64(out, (f.end - f.start) as u64);
        }
        for j in skip..f.n { cf_bytes(st, out, st.insns[f.first + j]); }
        let align = if fi == st.fdes.len - 1 || !eh { 8 } else { 4 };
        while out.len % align != 0 { out.push(0); }
        let len = out.len - at - 4;
        for b in 4 { out[at + b] = ((len >> (8 * b)) & 0xFF) as u8; }
    }
    return err_text("");
}

// --cfi: unwind information for the functions whose stack use the
// assembler can follow from their words, as the .cfi_* directives a
// compiler writes for them would give. A function must keep to the frames
// GCC and clang lay out for AAPCS64:
//
//   - a prologue, each step at most once and in this order, from the
//     function's first word (after a bti, and paciasp or pacibsp, if any):
//     the frame made, by a push (stp Xa, Xb, [sp, #-N]! or str Xa, [sp,
//     #-N]!, of X or D registers) or by sub sp, sp, #N; stores of the
//     callee-saved registers (x19-x30, d8-d15) into it at [sp, #k]; the
//     frame record taken as the frame pointer, mov x29, sp or add x29, sp,
//     #K where the frame keeps x29 and x30 (with more stores after it);
//     sub sp, sp, #M for locals;
//   - a body that writes neither sp nor x29;
//   - before each ret (or a b or br out of the function) an epilogue that
//     undoes the prologue in turn: add sp, sp, #M or sub sp, x29, #K (mov sp,
//     x29), the loads of every register stored, the frame given back by the
//     pop of what was pushed (ldp Xa, Xb, [sp], #N) or by add sp, sp, #N,
//     then autiasp or autibsp for a signed return address (or retaa).
//
// A function with no prologue has its CFA at sp throughout. The
// directives: def_cfa_offset and offset after the frame is made, offset
// after each store, def_cfa x29 after the frame pointer is set,
// def_cfa_offset after the locals while the CFA is sp's; in an epilogue
// def_cfa_offset as sp comes back, restore after each load (def_cfa sp
// first when x29 itself is loaded while the CFA is x29's), def_cfa sp, 0 or
// def_cfa_offset 0 when the frame is given back; negate_ra_state after
// paciasp and autiasp; remember_state before an epilogue with code after
// its return, restore_state after that return. What keeps to none of this
// has no unwind information, and cfi_synth says why.

fn is_callee_saved(r: i64) -> bool { (r >= 19 && r <= 30) || (r >= 72 && r <= 79) }

// A Saved register: where the prologue stored it, from the frame's base
// (sp after the frame is made), and whether the epilogue loaded it back.
struct Saved {
    reg:    i64  = 0,
    k:      i64  = 0,
    loaded: bool = false,
}

fn saved_at(xs: const Saved[:], r: i64) -> i64 {
    for x, i in xs { if x.reg == r { return i; } }
    return -1;
}

// Synth is a function's frame as cfi_synth follows it.
struct Synth {
    framed:  bool = false, // a frame made
    n:       i64  = 0,     // its size
    push:    bool = false, // made by a push (else by sub sp)
    pair:    bool = false,
    ra:      i64  = 0,     // the pushed registers
    rb:      i64  = 0,
    fp:      bool = false, // x29 the CFA's register
    fp_k:    i64  = 0,     // x29 = frame base + fp_k
    fp_body: bool = false, // x29 the CFA's register in the body
    m:       i64  = 0,     // the locals
    pac:     i64  = 0,     // 1 paciasp, 2 pacibsp; negative once authenticated
    step:    i64  = 0,     // the prologue's last step: 1 pac, 2 frame, 3 stores, 4 fp, 5 over
}

fn sy_dir(st: CfiState&, name: const u8[:], a: i64, b: i64, n: i64, sect: i64, at: i64) {
    var o: const u8[:][>..] = [];
    var t1: u8[>..] = [];
    var t2: u8[>..] = [];
    format(t1, a);
    format(t2, b);
    if n > 0 { o.push(t1); }
    if n > 1 { o.push(t2); }
    let e = cfi_directive(st, name, o, sect, at);
}

// The words cfi_synth reads, by shape.
fn sy_imm12(w: u32) -> i64 { (((w >> 10) & 0xFFF) as i64) << (if (w & 0x00400000) != 0 { 12 } else { 0 }) }
fn sy_is_sub_sp(w: u32) -> bool { (w & 0xFF8003FF) == 0xD10003FF }
fn sy_is_add_sp(w: u32) -> bool { (w & 0xFF8003FF) == 0x910003FF }
fn sy_is_bti(w: u32) -> bool { w == 0xD503241F || w == 0xD503245F || w == 0xD503249F || w == 0xD50324DF }
// stp of X or D registers, or str of one, pre-indexed from sp
fn sy_is_push(w: u32) -> bool {
    return (w & 0xFFC003E0) == 0xA98003E0 || (w & 0xFFC003E0) == 0x6D8003E0 || (w & 0xFFE00FE0) == 0xF8000FE0 ||
           (w & 0xFFE00FE0) == 0xFC000FE0;
}
// ldp or ldr of them, post-indexed
fn sy_is_pop(w: u32) -> bool {
    return (w & 0xFFC003E0) == 0xA8C003E0 || (w & 0xFFC003E0) == 0x6CC003E0 || (w & 0xFFE00FE0) == 0xF84007E0 ||
           (w & 0xFFE00FE0) == 0xFC4007E0;
}
// stp, str at [sp, #k]; ldp, ldr from there
fn sy_is_store(w: u32) -> bool { (w & 0xFFC003E0) == 0xA90003E0 || (w & 0xFFC003E0) == 0x6D0003E0 || (w & 0xFFC003E0) == 0xF90003E0 || (w & 0xFFC003E0) == 0xFD0003E0 }
fn sy_is_load(w: u32) -> bool { (w & 0xFFC003E0) == 0xA94003E0 || (w & 0xFFC003E0) == 0x6D4003E0 || (w & 0xFFC003E0) == 0xF94003E0 || (w & 0xFFC003E0) == 0xFD4003E0 }
// ret, retaa, retab, b, br
fn sy_is_exit(w: u32) -> bool { w == 0xD65F03C0 || w == 0xD65F0BFF || w == 0xD65F0FFF || (w & 0xFC000000) == 0x14000000 || (w & 0xFFFFFC1F) == 0xD61F0000 }

// sy_regs is a pair access's registers (or one's, twice), DWARF numbered:
// the SIMD&FP ones (bit 26) from 64.
fn sy_regs(w: u32) -> i64, i64, bool {
    let fp = (w & 0x04000000) != 0;
    let pair = (w & 0x38000000) == 0x28000000;
    let r1 = (w & 0x1F) as i64 + (if fp { 64 } else { 0 });
    let r2 = ((w >> 10) & 0x1F) as i64 + (if fp { 64 } else { 0 });
    return r1, r2, pair;
}

// sy_offset is a pair's scaled offset, one register's scaled unsigned
// offset, or a pre- or post-index's signed one, in bytes.
fn sy_offset(w: u32) -> i64 {
    if (w & 0x38000000) == 0x28000000 { return sext((w >> 15) & 0x7F, 7) * 8; }
    if (w & 0x01000000) != 0 { return ((w >> 10) & 0xFFF) * 8; }
    return sext((w >> 12) & 0x1FF, 9);
}

// sy_writes_frame says whether a body's word may write sp or x29: data
// processing to x29 (or to sp where register 31 is sp), a load into x29, a
// write-back to sp.
fn sy_writes_frame(w: u32) -> bool {
    let rd = w & 0x1F;
    let rn = (w >> 5) & 0x1F;
    let s = (w & 0x20000000) != 0;
    let dp_imm = ((w >> 26) & 7) == 4;
    let dp_reg = ((w >> 25) & 7) == 5;
    if (dp_imm || dp_reg) && rd == 29 { return true; }
    if (w & 0x1F000000) == 0x11000000 && !s && rd == 31 { return true; }       // add, sub (immediate) to sp
    if (w & 0x1F200000) == 0x0B200000 && !s && rd == 31 { return true; }       // add, sub (extended) to sp
    if (w & 0x1F800000) == 0x12000000 && (w & 0x60000000) != 0x60000000 && rd == 31 { return true; } // and, orr, eor (immediate) to sp
    if (w & 0x3A000000) == 0x28000000 {                                         // pairs
        let idx = (w >> 23) & 3;
        if (idx == 1 || idx == 3) && rn == 31 { return true; }
        if (w & 0x00400000) != 0 && (w & 0x04000000) == 0 && (rd == 29 || ((w >> 10) & 0x1F) == 29) { return true; }
    }
    if (w & 0x3B200000) == 0x38000000 && ((w >> 10) & 1) == 1 && rn == 31 { return true; } // pre- or post-index of sp
    if (w & 0x3A000000) == 0x38000000 && (w & 0x04000000) == 0 && (w & 0x00C00000) != 0 && rd == 29 { return true; } // loads into x29
    if (w & 0xBF000000) == 0x18000000 && rd == 29 { return true; }              // ldr (literal) into x29
    return false;
}

// cfi_synth reads a function's words (from start in section sect) and,
// when they keep to the shape, records its FDE in st: an empty string, or
// why not.
fn cfi_synth(st: CfiState&, words: const u32[:], sect: i64, start: i64) -> u8[>..] {
    var sy = Synth { .. };
    let fi = st.fdes.len;
    st.fdes.push(Fde { sect: sect, start: start, end: start + 4 * words.len, first: st.insns.len });
    st.open = true;
    st.addr = start;
    st.cfa_off = 0;
    st.saved.clear();
    var saves: Saved[>..] = [];
    var i: i64 = 0;
    var in_epi = false;
    var e_step = 0;   // the epilogue's last step: 1 locals undone, 2 loads, 3 frame given back, 4 authenticated
    while i < words.len {
        let w = words[i];
        let at = start + 4 * i + 4;
        // the prologue
        if !in_epi && sy.step < 5 {
            if i == 0 && sy_is_bti(w) {
                i += 1;
                continue;
            }
            if sy.step == 0 && (w == 0xD503233F || w == 0xD503237F) {
                sy.pac = if w == 0xD503233F { 1 } else { 2 };
                if sy.pac == 2 { st.fdes[fi].bkey = true; }
                sy_dir(st, "cfi_negate_ra_state", 0, 0, 0, sect, at);
                sy.step = 1;
                i += 1;
                continue;
            }
            if sy.step <= 1 && (sy_is_push(w) || sy_is_sub_sp(w)) {
                let push = sy_is_push(w);
                let n = if push { -sy_offset(w) } else { sy_imm12(w) };
                if n <= 0 || n % 16 != 0 { return cfi_fail(st, fi, "a frame that keeps sp from being 16-byte aligned"); }
                sy.framed = true;
                sy.n = n;
                sy.push = push;
                sy_dir(st, "cfi_def_cfa_offset", n, 0, 1, sect, at);
                if push {
                    let r1, r2, pair = sy_regs(w);
                    if !is_callee_saved(r1) || (pair && (!is_callee_saved(r2) || r2 == r1)) { return cfi_fail(st, fi, "a push of a register that is not callee-saved"); }
                    sy.pair = pair;
                    sy.ra = r1;
                    sy.rb = r2;
                    saves.push(Saved { reg: r1, k: 0 });
                    sy_dir(st, "cfi_offset", r1, -n, 2, sect, at);
                    if pair {
                        saves.push(Saved { reg: r2, k: 8 });
                        sy_dir(st, "cfi_offset", r2, -n + 8, 2, sect, at);
                    }
                }
                sy.step = 2;
                i += 1;
                continue;
            }
            if sy.step >= 2 && sy.step <= 4 && sy_is_store(w) {
                let r1, r2, pair = sy_regs(w);
                let k = sy_offset(w);
                if is_callee_saved(r1) && (!pair || (is_callee_saved(r2) && r2 != r1)) && saved_at(saves[..], r1) < 0 &&
                   (!pair || saved_at(saves[..], r2) < 0) && k >= 0 && k + (if pair { 16 } else { 8 }) <= sy.n {
                    saves.push(Saved { reg: r1, k: k });
                    sy_dir(st, "cfi_offset", r1, k - sy.n, 2, sect, at);
                    if pair {
                        saves.push(Saved { reg: r2, k: k + 8 });
                        sy_dir(st, "cfi_offset", r2, k - sy.n + 8, 2, sect, at);
                    }
                    if sy.step == 2 { sy.step = 3; }
                    i += 1;
                    continue;
                }
            }
            if sy.step >= 2 && sy.step <= 3 && (w & 0xFFC003FF) == 0x910003FD {
                // the frame record at [sp, #K]: x29 there, x30 after it
                let k = sy_imm12(w);
                let p29 = saved_at(saves[..], 29);
                let p30 = saved_at(saves[..], 30);
                if p29 < 0 || p30 < 0 || saves[p29].k != k || saves[p30].k != k + 8 { return cfi_fail(st, fi, "a frame pointer that is not at the frame record"); }
                sy.fp = true;
                sy.fp_body = true;
                sy.fp_k = k;
                sy_dir(st, "cfi_def_cfa", 29, sy.n - k, 2, sect, at);
                sy.step = 4;
                i += 1;
                continue;
            }
            if sy.step >= 2 && sy.step <= 4 && sy_is_sub_sp(w) {
                sy.m = sy_imm12(w);
                if sy.m % 16 != 0 { return cfi_fail(st, fi, "locals that keep sp from being 16-byte aligned"); }
                if !sy.fp { sy_dir(st, "cfi_def_cfa_offset", sy.n + sy.m, 0, 1, sect, at); }
                sy.step = 5;
                i += 1;
                continue;
            }
            sy.step = 5;
        }
        // an epilogue, from its first word to its return
        let auth = (w == 0xD50323BF && sy.pac == 1) || (w == 0xD50323FF && sy.pac == 2);
        let undo_m = (sy.m > 0 && sy_is_add_sp(w) && sy_imm12(w) == sy.m) ||
                     (sy.fp && ((sy.fp_k == 0 && w == 0x910003BF) || ((w & 0xFFC003FF) == 0xD10003BF && sy_imm12(w) == sy.fp_k && sy.fp_k > 0)));
        var is_load = false;
        if sy_is_load(w) {
            let r1, r2, pair = sy_regs(w);
            is_load = saved_at(saves[..], r1) >= 0;
        }
        let give_back = sy.framed && ((sy.push && sy_is_pop(w)) || (!sy.push && sy_is_add_sp(w) && sy_imm12(w) == sy.n));
        if !in_epi && (undo_m || is_load || give_back || (auth && !sy.framed)) {
            // remember the state when code follows the return
            var j = i;
            while j < words.len && !sy_is_exit(words[j]) { j += 1; }
            if j + 1 < words.len { sy_dir(st, "cfi_remember_state", 0, 0, 0, sect, start + 4 * i); }
            in_epi = true;
            e_step = if sy.framed { 0 } else { 3 };
        }
        if in_epi {
            if e_step == 0 && undo_m {
                if !sy.fp { sy_dir(st, "cfi_def_cfa_offset", sy.n, 0, 1, sect, at); }
                e_step = 1;
            } else if e_step <= 2 && is_load && (sy.m == 0 || e_step >= 1) {
                let r1, r2, pair = sy_regs(w);
                let p1 = saved_at(saves[..], r1);
                let p2 = if pair { saved_at(saves[..], r2) } else { -1 };
                if p1 < 0 || saves[p1].k != sy_offset(w) || saves[p1].loaded || (pair && (p2 < 0 || saves[p2].k != sy_offset(w) + 8 || saves[p2].loaded)) {
                    return cfi_fail(st, fi, "an epilogue's load that is not of what the prologue stored there");
                }
                if sy.fp && (r1 == 29 || (pair && r2 == 29)) {
                    sy_dir(st, "cfi_def_cfa", 31, sy.n, 2, sect, at);
                    sy.fp = false;
                }
                saves[p1].loaded = true;
                sy_dir(st, "cfi_restore", r1, 0, 1, sect, at);
                if pair {
                    saves[p2].loaded = true;
                    sy_dir(st, "cfi_restore", r2, 0, 1, sect, at);
                }
                e_step = 2;
            } else if e_step <= 2 && give_back && (sy.m == 0 || e_step >= 1) {
                if sy.push {
                    let r1, r2, pair = sy_regs(w);
                    if sy_offset(w) != sy.n || r1 != sy.ra || pair != sy.pair || (pair && r2 != sy.rb) {
                        return cfi_fail(st, fi, "an epilogue that does not pop what the prologue pushed");
                    }
                    saves[0].loaded = true;
                    if pair { saves[1].loaded = true; }
                }
                for x in saves {
                    if !x.loaded { return cfi_fail(st, fi, "an epilogue that does not load back every register the prologue stored"); }
                }
                if sy.fp { sy_dir(st, "cfi_def_cfa", 31, 0, 2, sect, at); }
                else { sy_dir(st, "cfi_def_cfa_offset", 0, 0, 1, sect, at); }
                if sy.push {
                    sy_dir(st, "cfi_restore", sy.ra, 0, 1, sect, at);
                    if sy.pair { sy_dir(st, "cfi_restore", sy.rb, 0, 1, sect, at); }
                }
                e_step = 3;
            } else if e_step == 3 && auth {
                sy_dir(st, "cfi_negate_ra_state", 0, 0, 0, sect, at);
                sy.pac = -sy.pac;
                e_step = 4;
            } else if e_step >= 3 && sy_is_exit(w) {
                // with paciasp, autiasp before ret, b or br, or retaa itself
                let ra = w == 0xD65F0BFF || w == 0xD65F0FFF;
                let fits = if sy.pac > 0 { (w == 0xD65F0BFF && sy.pac == 1) || (w == 0xD65F0FFF && sy.pac == 2) } else { !ra };
                if !fits { return cfi_fail(st, fi, "a return that does not authenticate what paciasp signed"); }
                in_epi = false;
                if i + 1 < words.len {
                    sy_dir(st, "cfi_restore_state", 0, 0, 0, sect, at);
                    // the body's frame again
                    if sy.pac < 0 { sy.pac = -sy.pac; }
                    for k in saves.len { saves[k].loaded = false; }
                    sy.fp = sy.fp_body;
                }
            } else {
                return cfi_fail(st, fi, "an epilogue that does not undo the prologue in turn");
            }
            i += 1;
            continue;
        }
        // the body
        if (sy.framed || sy.pac != 0) && (w == 0xD65F03C0 || w == 0xD65F0BFF || w == 0xD65F0FFF) { return cfi_fail(st, fi, "a return without an epilogue"); }
        if w == 0xD65F0BFF || w == 0xD65F0FFF { return cfi_fail(st, fi, "a retaa or retab without paciasp or pacibsp"); }
        if sy_writes_frame(w) { return cfi_fail(st, fi, "a write to sp or x29 outside the prologue and epilogues"); }
        i += 1;
    }
    if in_epi { return cfi_fail(st, fi, "an epilogue without its return"); }
    st.open = false;
    return err_text("");
}

// cfi_fail drops the FDE being made and says why.
fn cfi_fail(st: CfiState&, fi: i64, why: const u8[:]) -> u8[>..] {
    st.insns.resize(st.fdes[fi].first);
    st.fdes.resize(fi);
    st.open = false;
    return err_text(why);
}

// Mach-O's unwind information, as llvm-mc (Apple clang's assembler) writes
// it for arm64: an entry in __LD,__compact_unwind for each function with
// unwind information, its encoding chosen as LLVM's AArch64 backend chooses
// it; and for the functions that encoding cannot describe (DWARF mode), an
// FDE in __TEXT,__eh_frame, in LLVM's layout for Mach-O (code alignment 1,
// 8-byte pc-relative addresses).

let UNWIND_ARM64_MODE_FRAMELESS: u32 = 0x02000000;
let UNWIND_ARM64_MODE_DWARF: u32 = 0x03000000;
let UNWIND_ARM64_MODE_FRAME: u32 = 0x04000000;

// cfi_compact is an FDE's compact unwind encoding (LLVM's
// generateCompactUnwindEncoding): frameless with the stack's size when it
// sets only the CFA's offset; a frame when it defines the CFA as x29 plus
// 16 with x30 and x29 stored after, then pairs of x19-x28 and d8-d15 stored
// below; else DWARF.
fn cfi_compact(st: CfiState&, fi: i64) -> u32 {
    let f = st.fdes[fi];
    // the operations, without the advances
    var ops: CfInsn[>..] = [];
    for j in f.n {
        let i = st.insns[f.first + j];
        if i.kind != CF_ADVANCE { ops.push(i); }
    }
    if ops.len == 0 { return UNWIND_ARM64_MODE_FRAMELESS; }
    if f.per_enc != 0xFF || f.simple || f.signal || f.bkey || f.ret_col != 30 { return UNWIND_ARM64_MODE_DWARF; }
    var enc: u32 = 0;
    var has_fp = false;
    var stack: i64 = 0;
    var cur: i64 = 0;
    var i: i64 = 0;
    while i < ops.len {
        let o = ops[i];
        if o.kind == CF_DEF_CFA {
            // the frame record at x29, the CFA 16 above it, as the frame
            // mode takes it (llvm-mc does not look at the offset, and gives
            // another offset the frame mode too, which unwinds wrong)
            if o.a != 29 || o.b != 16 || i + 2 >= ops.len { return UNWIND_ARM64_MODE_DWARF; }
            let lr = ops[i + 1];
            let fp = ops[i + 2];
            i += 2;
            if lr.kind != CF_OFFSET || fp.kind != CF_OFFSET || fp.b + 8 != lr.b || lr.a != 30 || fp.a != 29 { return UNWIND_ARM64_MODE_DWARF; }
            cur = fp.b;
            enc |= UNWIND_ARM64_MODE_FRAME;
            has_fp = true;
        } else if o.kind == CF_DEF_CFA_OFF {
            if stack != 0 { return UNWIND_ARM64_MODE_DWARF; }
            stack = if o.a < 0 { -o.a } else { o.a };
        } else if o.kind == CF_OFFSET {
            if i + 1 == ops.len { return UNWIND_ARM64_MODE_DWARF; }
            if cur != 0 && o.b != cur - 8 { return UNWIND_ARM64_MODE_DWARF; }
            cur = o.b;
            let o2 = ops[i + 1];
            i += 1;
            if o2.kind != CF_OFFSET || o2.b != cur - 8 { return UNWIND_ARM64_MODE_DWARF; }
            cur = o2.b;
            let r1 = o.a;
            let r2 = o2.a;
            if r1 == 19 && r2 == 20 && (enc & 0xF1E) == 0 { enc |= 0x001; }
            else if r1 == 21 && r2 == 22 && (enc & 0xF1C) == 0 { enc |= 0x002; }
            else if r1 == 23 && r2 == 24 && (enc & 0xF18) == 0 { enc |= 0x004; }
            else if r1 == 25 && r2 == 26 && (enc & 0xF10) == 0 { enc |= 0x008; }
            else if r1 == 27 && r2 == 28 && (enc & 0xF00) == 0 { enc |= 0x010; }
            else if r1 == 72 && r2 == 73 && (enc & 0xE00) == 0 { enc |= 0x100; }
            else if r1 == 74 && r2 == 75 && (enc & 0xC00) == 0 { enc |= 0x200; }
            else if r1 == 76 && r2 == 77 && (enc & 0x800) == 0 { enc |= 0x400; }
            else if r1 == 78 && r2 == 79 { enc |= 0x800; }
            else { return UNWIND_ARM64_MODE_DWARF; }
        } else {
            return UNWIND_ARM64_MODE_DWARF;
        }
        i += 1;
    }
    if !has_fp {
        if stack > 65520 { return UNWIND_ARM64_MODE_DWARF; }
        enc |= UNWIND_ARM64_MODE_FRAMELESS | (((stack / 16) & 0xFFF) as u32) << 12;
    }
    return enc;
}

// cfi_macho_frame writes __TEXT,__eh_frame for the FDEs in DWARF mode, in
// LLVM's layout for Mach-O: the FDEs sorted by their CIE's kind (stably:
// the A key's before the B key's), a CIE ("zR", or "zRB" for the B key;
// code alignment 1, data alignment -8, x30, pc-relative 8-byte addresses)
// before the first of each kind, each padded to 4 bytes; an FDE each, its
// start relocated (rels has its place and the FDE's number), its range 8
// bytes, padded to 8. which says which FDEs go in.
fn cfi_macho_frame(st: CfiState&, which: const bool[:], out: u8[>..]&, rels: CfiReloc[>..]&) {
    out.clear();
    rels.clear();
    var order: i64[>..] = [];
    for key in 2 {
        for f, fi in st.fdes { if which[fi] && f.bkey == (key == 1) { order.push(fi); } }
    }
    var cie: i64 = -1;
    var last_key = false;
    for fi in order {
        let f = st.fdes[fi];
        if cie < 0 || f.bkey != last_key {
            cie = out.len;
            last_key = f.bkey;
            put32(out, 0);
            put32(out, 0);
            out.append([1, 'z', 'R']);
            if f.bkey { out.push('B'); }
            out.push(0);
            put_uleb_c(out, 1);
            put_sleb_c(out, -8);
            put_uleb_c(out, 30);
            out.append([1, 0x10, 0x0C, 0x1F, 0x00]);
            while (out.len - cie) % 4 != 0 { out.push(0); }
            let cl = out.len - cie - 4;
            for b in 4 { out[cie + b] = ((cl >> (8 * b)) & 0xFF) as u8; }
        }
        let at = out.len;
        put32(out, 0);
        put32(out, (at + 4 - cie) as u64);
        rels.push(CfiReloc { off: out.len, typ: 0, sym: fi });
        put64(out, (0 - out.len) as! u64);
        put64(out, (f.end - f.start) as u64);
        out.push(0);
        // the instructions, their advances in bytes (code alignment 1)
        for j in f.n {
            let i = st.insns[f.first + j];
            if i.kind == CF_ADVANCE {
                let d = i.b - i.a;
                if d < 64 { out.push((DW_CFA_ADVANCE + d) as u8); }
                else if d < 256 { out.push(0x02); out.push(d as u8); }
                else if d < 65536 { out.push(0x03); put16(out, d as u64); }
                else { out.push(0x04); put32(out, d as u64); }
                continue;
            }
            cf_bytes(st, out, i);
        }
        while out.len % 8 != 0 { out.push(0); }
        let len = out.len - at - 4;
        for b in 4 { out[at + b] = ((len >> (8 * b)) & 0xFF) as u8; }
    }
}

// cfi_text writes an FDE's directives as GNU as reads them, each at its
// address: "ADDR .cfi_startproc", ..., "ADDR .cfi_endproc", a line each
// (registers by number). Assembling the function with them in their places
// gives the FDE cfi_synth made.
fn cfi_text(st: CfiState&, fi: i64, out: u8[>..]&) {
    let f = st.fdes[fi];
    var addr = f.start;
    format(out, addr, " .cfi_startproc", if f.simple { " simple" } else { "" }, "\n");
    if f.bkey { format(out, addr, " .cfi_b_key_frame\n"); }
    for j in f.n {
        let i = st.insns[f.first + j];
        let k = i.kind;
        if k == CF_ADVANCE { addr = i.b; continue; }
        format(out, addr, " ");
        if k == CF_DEF_CFA { format(out, ".cfi_def_cfa ", i.a, ", ", i.b); }
        else if k == CF_DEF_CFA_REG { format(out, ".cfi_def_cfa_register ", i.a); }
        else if k == CF_DEF_CFA_OFF { format(out, ".cfi_def_cfa_offset ", i.a); }
        else if k == CF_OFFSET { format(out, ".cfi_offset ", i.a, ", ", i.b); }
        else if k == CF_VAL_OFFSET { format(out, ".cfi_val_offset ", i.a, ", ", i.b); }
        else if k == CF_RESTORE { format(out, ".cfi_restore ", i.a); }
        else if k == CF_UNDEFINED { format(out, ".cfi_undefined ", i.a); }
        else if k == CF_SAME_VALUE { format(out, ".cfi_same_value ", i.a); }
        else if k == CF_REGISTER { format(out, ".cfi_register ", i.a, ", ", i.b); }
        else if k == CF_REMEMBER { out.append(".cfi_remember_state"); }
        else if k == CF_RESTORE_STATE { out.append(".cfi_restore_state"); }
        else if k == CF_NEGATE_RA { out.append(".cfi_negate_ra_state"); }
        else if k == CF_ESCAPE {
            out.append(".cfi_escape ");
            for b, bi in st.esc[i.esc..i.esc + i.esc_n] { format(out, if bi > 0 { ", " } else { "" }, b); }
        }
        out.push('\n');
    }
    format(out, f.end, " .cfi_endproc\n");
}

// cfi_compact_section writes __LD,__compact_unwind as llvm-mc does: an entry
// of 32 bytes for each FDE, in order: the function's address (rels says
// where: a relocation against the FDE's section), its length, its encoding
// (cfi_compact's), and no personality or LSDA.
fn cfi_compact_section(st: CfiState&, out: u8[>..]&, rels: CfiReloc[>..]&) {
    out.clear();
    rels.clear();
    for f, fi in st.fdes {
        rels.push(CfiReloc { off: out.len, typ: 0, sect: f.sect, addend: f.start });
        put64(out, f.start as u64);
        put32(out, (f.end - f.start) as u64);
        put32(out, cfi_compact(st, fi));
        put64(out, 0);
        put64(out, 0);
    }
}
