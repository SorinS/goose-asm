// The AArch64 coverage sweep: instruction forms by class, each with a few
// lines (low and high registers, the stack pointer or the zero register
// where the form takes one, the ends of each immediate's range). The
// difftest assembles them with goose-asm, llvm-mc and GNU as; the
// regression test holds goose-asm to its recorded bytes.
//
// A line is canonical when it is written as the disassembler writes it,
// so that disassembling its bytes gives the line back; an alias, a number
// in another base or an operand written otherwise is not. Forms the
// assembler does not implement are listed too (want false), one line or
// two each, so that the report says what is missing; and lines that every
// assembler must refuse, in their own class.

namespace a64sweep;

import std;

let C_DP = 0;
let C_LS = 1;
let C_BR = 2;
let C_SYS = 3;
let C_SIMD = 4;
let C_FP = 5;
let C_BAD = 6;

let CLASS_NAMES: const u8[:][7] = ["data processing", "loads and stores", "branches", "system", "SIMD", "floating point", "invalid lines"];

struct SLine {
    form:  i64  = 0,
    at:    i64  = 0,
    len:   i64  = 0,
    canon: bool = true,
}

struct SForm {
    class:    i64  = 0,
    name_at:  i64  = 0,
    name_len: i64  = 0,
    first:    i64  = 0,
    n:        i64  = 0,
    want:     bool = true, // the assembler implements it
}

root struct Sweep {
    text:  u8[>..]    = [],
    names: u8[>..]    = [],
    lines: SLine[>..] = [],
    forms: SForm[>..] = [],
}

fn line_text(s: Sweep&, i: i64) -> const u8[:] { s.text[s.lines[i].at..s.lines[i].at + s.lines[i].len] }
fn form_name(s: Sweep&, f: i64) -> const u8[:] { s.names[s.forms[f].name_at..s.forms[f].name_at + s.forms[f].name_len] }

fn form(s: Sweep&, class: i64, name: const u8[:]) {
    let at = s.names.len;
    s.names.append(name);
    s.forms.push(SForm { class: class, name_at: at, name_len: name.len, first: s.lines.len });
}

// missing starts a form the assembler does not implement.
fn missing(s: Sweep&, class: i64, name: const u8[:]) {
    form(s, class, name);
    s.forms[s.forms.len - 1].want = false;
}

fn add_line(s: Sweep&, t: const u8[:], canon: bool) {
    let at = s.text.len;
    s.text.append(t);
    s.lines.push(SLine { form: s.forms.len - 1, at: at, len: t.len, canon: canon });
    s.forms[s.forms.len - 1].n += 1;
}

// ln adds a canonical line, al one that is not.
fn ln(s: Sweep&, t: const u8[:]) { add_line(s, t, true); }
fn al(s: Sweep&, t: const u8[:]) { add_line(s, t, false); }

// one is a form of one canonical line.
fn one(s: Sweep&, class: i64, t: const u8[:]) {
    form(s, class, t);
    ln(s, t);
}

let ARR:   const u8[:][7]  = ["8b", "16b", "4h", "8h", "2s", "4s", "2d"];
let CONDS: const u8[:][16] = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"];

// build fills the sweep.
fn build(s: Sweep&) {
    data_processing(s);
    aliases(s);
    loads_stores(s);
    branches(s);
    system(s);
    base_extensions(s);
    floating_point(s);
    advanced_simd(s);
    simd_extensions(s);
    crypto(s);
    invalid(s);
}

fn data_processing(s: Sweep&) {
    for m in ["add", "adds", "sub", "subs"] {
        let flags = m[m.len - 1] == 's';
        form(s, C_DP, str(m, " (immediate), 64-bit"));
        ln(s, str(m, " x0, x1, #0"));
        ln(s, str(m, " x29, x30, #4095"));
        ln(s, str(m, " x3, sp, #1, lsl #12"));
        ln(s, str(m, if flags { " xzr, x7, #2730, lsl #12" } else { " sp, sp, #16" }));
        al(s, str(m, " x0, x1, #4096"));
        al(s, str(m, " x0, x1, 8"));
        al(s, str(m, " x0, x1, #0x10"));
        al(s, str(m, " x0, x1, #-8"));
        form(s, C_DP, str(m, " (immediate), 32-bit"));
        ln(s, str(m, " w0, w1, #0"));
        ln(s, str(m, " w29, w30, #4095, lsl #12"));
        ln(s, str(m, if flags { " wzr, wsp, #1" } else { " wsp, w3, #1" }));
        form(s, C_DP, str(m, " (shifted register), 64-bit"));
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " x29, x30, x28, lsl #63"));
        ln(s, str(m, " x3, xzr, x4, lsr #1"));
        ln(s, str(m, " xzr, x5, xzr, asr #32"));
        form(s, C_DP, str(m, " (shifted register), 32-bit"));
        ln(s, str(m, " w0, w1, w2"));
        ln(s, str(m, " w29, w30, w28, lsl #31"));
        ln(s, str(m, " wzr, wzr, w4, asr #7"));
        form(s, C_DP, str(m, " (extended register), 64-bit"));
        ln(s, str(m, " x0, x1, w2, uxtb"));
        ln(s, str(m, " x3, x4, w5, uxth #1"));
        ln(s, str(m, " x6, x7, w8, uxtw #2"));
        ln(s, str(m, " x9, x10, x11, uxtx #3"));
        ln(s, str(m, " x12, x13, w14, sxtb #4"));
        ln(s, str(m, " x15, x16, w17, sxth"));
        ln(s, str(m, " x18, x19, w20, sxtw #1"));
        ln(s, str(m, " x21, x22, x23, sxtx"));
        ln(s, str(m, " x24, sp, x25"));
        ln(s, str(m, " x26, sp, x27, lsl #4"));
        if !flags {
            ln(s, str(m, " sp, x28, x29"));
            ln(s, str(m, " sp, sp, x30, lsl #2"));
        }
        form(s, C_DP, str(m, " (extended register), 32-bit"));
        ln(s, str(m, " w0, w1, w2, uxtb"));
        ln(s, str(m, " w3, w4, w5, sxth #2"));
        ln(s, str(m, " w6, wsp, w7"));
        al(s, str(m, " w8, wsp, w9, uxtw #3"));
        ln(s, str(m, " w10, wsp, w11, lsl #2"));
    }
    for m in ["and", "orr", "eor", "ands"] {
        form(s, C_DP, str(m, " (immediate), 64-bit"));
        ln(s, str(m, " x0, x1, #0xff"));
        ln(s, str(m, " x29, x30, #0x5555555555555555"));
        ln(s, str(m, " x2, xzr, #0x8000000000000001"));
        ln(s, str(m, if m == "ands" { " xzr, x3, #0xfffffffffffffff0" } else { " sp, x3, #0xfffffffffffffff0" }));
        ln(s, str(m, " x4, x5, #0xffff0000ffff0000"));
        al(s, str(m, " x6, x7, #255"));
        form(s, C_DP, str(m, " (immediate), 32-bit"));
        ln(s, str(m, " w0, w1, #0xf0f0f0f0"));
        ln(s, str(m, " w29, w30, #0x80000001"));
        ln(s, str(m, if m == "ands" { " wzr, w2, #0x7ffffffe" } else { " wsp, w2, #0x7ffffffe" }));
        al(s, str(m, " w3, w4, #-2"));
    }
    for m in ["and", "bic", "orr", "orn", "eor", "eon", "ands", "bics"] {
        form(s, C_DP, str(m, " (shifted register), 64-bit"));
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " x29, x30, x28, ror #63"));
        ln(s, str(m, " xzr, xzr, x3, lsr #1"));
        ln(s, str(m, " x4, x5, xzr, asr #32"));
        form(s, C_DP, str(m, " (shifted register), 32-bit"));
        ln(s, str(m, " w0, w1, w2, lsl #31"));
        ln(s, str(m, " w29, wzr, w28, ror #7"));
    }
    for m in ["movz", "movn", "movk"] {
        form(s, C_DP, str(m, ", 64-bit"));
        ln(s, str(m, " x0, #0x0"));
        ln(s, str(m, " x29, #0xffff, lsl #48"));
        ln(s, str(m, " xzr, #0x1234, lsl #16"));
        ln(s, str(m, " x30, #0xabcd, lsl #32"));
        al(s, str(m, " x1, #4660"));
        form(s, C_DP, str(m, ", 32-bit"));
        ln(s, str(m, " w0, #0x10"));
        ln(s, str(m, " w30, #0xffff, lsl #16"));
    }
    for m in ["madd", "msub"] {
        form(s, C_DP, str(m));
        ln(s, str(m, " x0, x1, x2, x3"));
        ln(s, str(m, " x29, x30, xzr, x28"));
        ln(s, str(m, " w0, w1, w2, w3"));
        ln(s, str(m, " wzr, w30, w29, wzr"));
    }
    for m in ["smaddl", "smsubl", "umaddl", "umsubl"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, w1, w2, x3"));
        ln(s, str(m, " x29, w30, wzr, x28"));
    }
    for m in ["smulh", "umulh"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " xzr, x30, x29"));
    }
    for m in ["udiv", "sdiv", "lslv", "lsrv", "asrv", "rorv"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " x29, xzr, x30"));
        ln(s, str(m, " w0, w1, w2"));
        ln(s, str(m, " wzr, w30, w29"));
    }
    for m in ["rbit", "rev16", "rev", "clz", "cls"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1"));
        ln(s, str(m, " x30, xzr"));
        ln(s, str(m, " w0, w1"));
        ln(s, str(m, " wzr, w29"));
    }
    form(s, C_DP, "rev32");
    ln(s, "rev32 x0, x1");
    ln(s, "rev32 x30, xzr");
    for m in ["sbfm", "bfm", "ubfm"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1, #8, #31"));
        ln(s, str(m, " x29, x30, #63, #63"));
        ln(s, str(m, " w0, w1, #31, #0"));
        ln(s, str(m, " wzr, wzr, #0, #31"));
    }
    form(s, C_DP, "extr");
    ln(s, "extr x0, x1, x2, #0");
    ln(s, "extr x29, x30, xzr, #63");
    ln(s, "extr w0, w1, w2, #31");
    for m in ["csel", "csinc", "csinv", "csneg"] {
        form(s, C_DP, m);
        for c, i in CONDS {
            if i % 4 != 0 { continue; }
            ln(s, str(m, " x", i, ", x", i + 1, ", x", i + 2, ", ", c));
        }
        ln(s, str(m, " w29, wzr, w30, nv"));
        ln(s, str(m, " xzr, x1, xzr, lt"));
        al(s, str(m, " x0, x1, x2, hs"));
        al(s, str(m, " x0, x1, x2, LO"));
    }
    form(s, C_DP, "adr");
    ln(s, "adr x0, #0");
    ln(s, "adr x29, #-1048576");
    ln(s, "adr x30, #1048575");
    ln(s, "adr xzr, #4");
    form(s, C_DP, "adrp");
    ln(s, "adrp x0, #4096");
    ln(s, "adrp x29, #-4294967296");
    ln(s, "adrp x30, #4294963200");
    for m in ["adc", "adcs", "sbc", "sbcs"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " xzr, x30, xzr"));
        ln(s, str(m, " w0, w1, w2"));
        ln(s, str(m, " w29, wzr, w30"));
    }
    for m in ["ccmp", "ccmn"] {
        form(s, C_DP, str(m, " (register)"));
        ln(s, str(m, " x0, x1, #0, eq"));
        ln(s, str(m, " x30, xzr, #15, nv"));
        ln(s, str(m, " w0, w1, #4, lt"));
        form(s, C_DP, str(m, " (immediate)"));
        ln(s, str(m, " x0, #5, #0, eq"));
        ln(s, str(m, " xzr, #31, #8, al"));
        ln(s, str(m, " w29, #0, #15, ge"));
    }
}

fn aliases(s: Sweep&) {
    form(s, C_DP, "mov (register)");
    al(s, "mov x0, x1");
    al(s, "mov w0, w1");
    al(s, "mov x29, xzr");
    form(s, C_DP, "mov (to or from sp)");
    al(s, "mov sp, x0");
    al(s, "mov x0, sp");
    al(s, "mov wsp, w1");
    form(s, C_DP, "mov (wide immediate)");
    al(s, "mov x0, #5");
    al(s, "mov x0, #0x10000");
    al(s, "mov w0, #0xffff0000");
    al(s, "mov x30, #0xffff000000000000");
    form(s, C_DP, "mov (inverted wide immediate)");
    al(s, "mov x0, #-1");
    al(s, "mov w0, #-2");
    al(s, "mov x1, #0xffffffffffff1234");
    al(s, "mov w2, #0xffffedcb");
    form(s, C_DP, "mov (bitmask immediate)");
    al(s, "mov x0, #0x5555555555555555");
    al(s, "mov w0, #0x80000001");
    al(s, "mov sp, #0xff00");
    for m in ["cmp", "cmn"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, x1"));
        al(s, str(m, " x0, #4"));
        al(s, str(m, " sp, #16"));
        al(s, str(m, " w0, w1, lsl #2"));
        al(s, str(m, " x0, w1, uxtw"));
    }
    form(s, C_DP, "tst");
    al(s, "tst x0, x1");
    al(s, "tst x0, #0xff");
    al(s, "tst w0, #0xf");
    al(s, "tst x0, x1, ror #3");
    for m in ["neg", "negs", "mvn"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, x1"));
        al(s, str(m, " x0, x1, lsl #3"));
        al(s, str(m, " w5, w6"));
    }
    for m in ["ngc", "ngcs"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, x1"));
        al(s, str(m, " w0, w1"));
    }
    for m in ["mul", "mneg"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, x1, x2"));
        al(s, str(m, " w0, w1, w2"));
    }
    for m in ["smull", "umull", "smnegl", "umnegl"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, w1, w2"));
    }
    for m in ["lsl", "lsr", "asr"] {
        form(s, C_DP, str(m, " (immediate)"));
        al(s, str(m, " x0, x1, #4"));
        al(s, str(m, " x0, x1, #63"));
        al(s, str(m, " w0, w1, #0"));
        al(s, str(m, " w0, w1, #31"));
        form(s, C_DP, str(m, " (register)"));
        al(s, str(m, " x0, x1, x2"));
        al(s, str(m, " w0, w1, w2"));
    }
    form(s, C_DP, "ror (immediate)");
    al(s, "ror x0, x1, #8");
    al(s, "ror w0, w1, #31");
    form(s, C_DP, "ror (register)");
    al(s, "ror x0, x1, x2");
    for m in ["ubfx", "sbfx", "bfxil", "ubfiz", "sbfiz", "bfi"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, x1, #4, #8"));
        al(s, str(m, " x0, x1, #0, #64"));
        al(s, str(m, " w0, w1, #31, #1"));
    }
    for m in ["uxtb", "uxth"] {
        form(s, C_DP, m);
        al(s, str(m, " w0, w1"));
    }
    for m in ["sxtb", "sxth"] {
        form(s, C_DP, m);
        al(s, str(m, " w0, w1"));
        al(s, str(m, " x0, w1"));
    }
    form(s, C_DP, "sxtw");
    al(s, "sxtw x0, w1");
    for m in ["cset", "csetm"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, eq"));
        al(s, str(m, " w0, hi"));
    }
    for m in ["cinc", "cinv", "cneg"] {
        form(s, C_DP, m);
        al(s, str(m, " x0, x1, ge"));
        al(s, str(m, " w0, w1, mi"));
    }
}

fn loads_stores(s: Sweep&) {
    let gpr_names: const u8[:][11] = ["ldr x", "str x", "ldr w", "str w", "ldrb w", "strb w", "ldrh w", "strh w", "ldrsb x", "ldrsh x", "ldrsw x"];
    let scales:    const i64[11]   = [8, 8, 4, 4, 1, 1, 2, 2, 1, 2, 4];
    for nm, k in gpr_names {
        let sc = scales[k];
        let sh = if sc == 8 { 3 } else if sc == 4 { 2 } else if sc == 2 { 1 } else { 0 };
        let m = nm[..nm.len - 2];
        let r = nm[nm.len - 1..];
        form(s, C_LS, str(m, " ", r, " (unsigned offset)"));
        ln(s, str(nm, "0, [x1]"));
        ln(s, str(nm, "29, [sp, #", 4095 * sc, "]"));
        ln(s, str(nm, "30, [x2, #", sc, "]"));
        if m[0] == 's' { ln(s, str(m, " ", r, "zr, [x3]")); }
        al(s, str(nm, "4, [x5, #-", sc, "]"));
        form(s, C_LS, str(m, " ", r, " (pre-index)"));
        ln(s, str(nm, "0, [x1, #-256]!"));
        ln(s, str(nm, "29, [sp, #255]!"));
        form(s, C_LS, str(m, " ", r, " (post-index)"));
        ln(s, str(nm, "0, [x1], #-256"));
        ln(s, str(nm, "29, [sp], #255"));
        form(s, C_LS, str(m, " ", r, " (register offset)"));
        ln(s, str(nm, "0, [x1, x2]"));
        ln(s, str(nm, "3, [x4, x5, lsl #", sh, "]"));
        ln(s, str(nm, "6, [sp, w7, uxtw]"));
        ln(s, str(nm, "8, [x9, w10, sxtw #", sh, "]"));
        ln(s, str(nm, "11, [x12, x13, sxtx]"));
        ln(s, str(nm, "29, [x30, xzr, sxtx #", sh, "]"));
        al(s, str(nm, "14, [x15, x16, lsl #0]"));
    }
    let un_names: const u8[:][11] = ["ldur x", "stur x", "ldur w", "stur w", "ldurb w", "sturb w", "ldurh w", "sturh w", "ldursb x", "ldursh x", "ldursw x"];
    for nm in un_names {
        form(s, C_LS, str(nm[..nm.len - 2], " ", nm[nm.len - 1..], " (unscaled)"));
        ln(s, str(nm, "0, [x1]"));
        ln(s, str(nm, "29, [sp, #-256]"));
        ln(s, str(nm, "30, [x2, #255]"));
    }
    for m in ["ldrsb", "ldrsh"] {
        form(s, C_LS, str(m, " w (unsigned offset)"));
        ln(s, str(m, " w0, [x1]"));
        ln(s, str(m, " w29, [sp, #", if m == "ldrsb" { 4095 } else { 8190 }, "]"));
        form(s, C_LS, str(m, " w (register offset)"));
        ln(s, str(m, " w0, [x1, x2]"));
        ln(s, str(m, " w3, [x4, w5, sxtw]"));
    }
    form(s, C_LS, "ldr (literal), general");
    ln(s, "ldr x0, #8");
    ln(s, "ldr w30, #-1048576");
    ln(s, "ldr x1, #1048572");
    form(s, C_LS, "ldrsw (literal)");
    ln(s, "ldrsw x0, #4");
    ln(s, "ldrsw x29, #-4");
    form(s, C_LS, "ldr (literal), FP");
    ln(s, "ldr s0, #8");
    ln(s, "ldr d31, #-4");
    ln(s, "ldr q1, #1048572");
    for m in ["stp", "ldp"] {
        form(s, C_LS, str(m, " (64-bit)"));
        ln(s, str(m, " x29, x30, [sp, #-16]!"));
        ln(s, str(m, " x0, x1, [x2]"));
        ln(s, str(m, " x3, x4, [x5, #504]"));
        ln(s, str(m, " x6, x7, [sp], #-512"));
        ln(s, str(m, " xzr, x8, [x9, #-8]"));
        form(s, C_LS, str(m, " (32-bit)"));
        ln(s, str(m, " w0, w1, [x2, #252]"));
        ln(s, str(m, " w3, w4, [sp, #-256]!"));
        ln(s, str(m, " w5, wzr, [x6], #4"));
        for r in ["s", "d", "q"] {
            let sc = if r == "s" { 4 } else if r == "d" { 8 } else { 16 };
            form(s, C_LS, str(m, " (", r, " registers)"));
            ln(s, str(m, " ", r, "0, ", r, "1, [x2]"));
            ln(s, str(m, " ", r, "8, ", r, "9, [sp, #", 63 * sc, "]"));
            ln(s, str(m, " ", r, "30, ", r, "31, [x3, #", -64 * sc, "]!"));
            ln(s, str(m, " ", r, "4, ", r, "5, [x6], #", sc));
        }
    }
    form(s, C_LS, "ldpsw");
    ln(s, "ldpsw x0, x1, [x2, #4]");
    ln(s, "ldpsw x29, x30, [sp, #-256]!");
    ln(s, "ldpsw x3, x4, [x5], #252");
    for m in ["ldr", "str"] {
        for r in ["b", "h", "s", "d", "q"] {
            let sc = if r == "b" { 1 } else if r == "h" { 2 } else if r == "s" { 4 } else if r == "d" { 8 } else { 16 };
            let sh = if sc == 1 { 0 } else if sc == 2 { 1 } else if sc == 4 { 2 } else if sc == 8 { 3 } else { 4 };
            form(s, C_LS, str(m, " ", r, " (FP/SIMD)"));
            ln(s, str(m, " ", r, "0, [x1]"));
            ln(s, str(m, " ", r, "31, [sp, #", 4095 * sc, "]"));
            ln(s, str(m, " ", r, "2, [x3, #-256]!"));
            ln(s, str(m, " ", r, "4, [x5], #255"));
            ln(s, str(m, " ", r, "6, [x7, x8, lsl #", sh, "]"));
            ln(s, str(m, " ", r, "9, [x10, w11, sxtw]"));
            al(s, str(m, " ", r, "12, [x13, #-8]"));
        }
    }
    for m in ["ldur", "stur"] {
        form(s, C_LS, str(m, " (FP/SIMD)"));
        for r in ["b", "h", "s", "d", "q"] { ln(s, str(m, " ", r, "1, [x2, #-256]")); }
    }
    for m in ["ld1", "st1"] {
        for n in 1..5 {
            form(s, C_LS, str(m, " (", n, " register", if n > 1 { "s" } else { "" }, ")"));
            for a, k in ARR {
                if k % 2 == 1 && n > 2 { continue; }
                var list: u8[>..] = [];
                list.push('{');
                for i in n {
                    if i > 0 { list.append(", "); }
                    format(list, "v", (k * 3 + i) % 32, ".", a);
                }
                list.push('}');
                ln(s, str(m, " ", list, ", [x", k, "]"));
            }
            ln(s, str(m, " {v31.2d", if n > 1 { ", v0.2d" } else { "" }, if n > 2 { ", v1.2d" } else { "" }, if n > 3 { ", v2.2d" } else { "" }, "}, [sp]"));
            ln(s, str(m, " {v0.1d}, [x1]"));
            form(s, C_LS, str(m, " (", n, ", post-index)"));
            var l16: u8[>..] = [];
            l16.push('{');
            for i in n {
                if i > 0 { l16.append(", "); }
                format(l16, "v", i, ".16b");
            }
            l16.push('}');
            ln(s, str(m, " ", l16, ", [x0], #", 16 * n));
            ln(s, str(m, " ", l16, ", [sp], x30"));
            ln(s, str(m, " {v5.8b", if n > 1 { ", v6.8b" } else { "" }, if n > 2 { ", v7.8b" } else { "" }, if n > 3 { ", v8.8b" } else { "" }, "}, [x2], #", 8 * n));
            if n > 1 { al(s, str(m, " {v0.4s-v", n - 1, ".4s}, [x3]")); }
        }
    }
}

fn branches(s: Sweep&) {
    form(s, C_BR, "b");
    ln(s, "b #0");
    ln(s, "b #134217724");
    ln(s, "b #-134217728");
    form(s, C_BR, "bl");
    ln(s, "bl #4");
    ln(s, "bl #-8");
    ln(s, "bl #134217724");
    form(s, C_BR, "b.cond");
    for c, i in CONDS { ln(s, str("b.", c, " #", (i - 8) * 4)); }
    ln(s, "b.eq #1048572");
    ln(s, "b.ne #-1048576");
    al(s, "b.hs #8");
    al(s, "b.lo #8");
    for m in ["cbz", "cbnz"] {
        form(s, C_BR, m);
        ln(s, str(m, " x0, #0"));
        ln(s, str(m, " w30, #-1048576"));
        ln(s, str(m, " xzr, #1048572"));
    }
    for m in ["tbz", "tbnz"] {
        form(s, C_BR, m);
        ln(s, str(m, " x0, #63, #32764"));
        ln(s, str(m, " w30, #31, #-32768"));
        ln(s, str(m, " w0, #0, #4"));
        ln(s, str(m, " x1, #32, #0"));
        al(s, str(m, " x2, #3, #8"));
    }
    form(s, C_BR, "br");
    ln(s, "br x0");
    ln(s, "br x30");
    form(s, C_BR, "blr");
    ln(s, "blr x1");
    ln(s, "blr x29");
    form(s, C_BR, "ret");
    ln(s, "ret");
    ln(s, "ret x0");
    al(s, "ret x30");
    one(s, C_BR, "eret");
}

fn system(s: Sweep&) {
    for m in ["nop", "yield", "wfe", "wfi", "sev", "sevl"] { one(s, C_SYS, m); }
    form(s, C_SYS, "hint");
    al(s, "hint #6");
    ln(s, "hint #127");
    al(s, "hint #0");
    for m in ["dmb", "dsb"] {
        form(s, C_SYS, m);
        for o in ["sy", "st", "ld", "ish", "ishst", "ishld", "nsh", "nshst", "nshld", "osh", "oshst", "oshld"] {
            ln(s, str(m, " ", o));
        }
        ln(s, str(m, " #8"));
        al(s, str(m, " #15"));
    }
    form(s, C_SYS, "isb");
    ln(s, "isb");
    ln(s, "isb #5");
    al(s, "isb sy");
    form(s, C_SYS, "mrs");
    for r in ["nzcv", "fpcr", "fpsr", "tpidr_el0", "tpidrro_el0", "midr_el1", "mpidr_el1", "ctr_el0", "dczid_el0",
              "cntfrq_el0", "cntvct_el0", "sctlr_el1", "ttbr0_el1", "ttbr1_el1", "tcr_el1", "mair_el1",
              "vbar_el1", "esr_el1", "far_el1", "spsr_el1", "elr_el1", "sp_el0", "spsel", "currentel", "daif", "pan"] {
        ln(s, str("mrs x3, ", r));
    }
    ln(s, "mrs xzr, s3_7_c15_c15_7");
    al(s, "mrs x5, s3_3_c4_c2_0");
    al(s, "mrs x6, NZCV");
    form(s, C_SYS, "msr (register)");
    for r in ["nzcv", "fpcr", "fpsr", "tpidr_el0", "sctlr_el1", "ttbr0_el1", "ttbr1_el1", "tcr_el1", "mair_el1",
              "vbar_el1", "esr_el1", "far_el1", "spsr_el1", "elr_el1", "sp_el0", "spsel", "daif", "pan"] {
        ln(s, str("msr ", r, ", x4"));
    }
    ln(s, "msr s3_7_c15_c15_7, xzr");
    form(s, C_SYS, "msr (immediate)");
    ln(s, "msr spsel, #1");
    ln(s, "msr daifset, #15");
    ln(s, "msr daifclr, #2");
    ln(s, "msr uao, #1");
    ln(s, "msr pan, #0");
    ln(s, "msr dit, #1");
    ln(s, "msr ssbs, #0");
    ln(s, "msr tco, #1");
    form(s, C_SYS, "tlbi");
    for t in ["vmalle1", "vmalle1is", "alle1", "alle1is"] { ln(s, str("tlbi ", t)); }
    for t in ["vae1", "vae1is", "vaae1", "vaae1is", "aside1", "vale1"] { ln(s, str("tlbi ", t, ", x7")); }
    form(s, C_SYS, "sys");
    al(s, "sys #3, c7, c5, #1, x0");
    al(s, "sys #0, c7, c5, #0");
    ln(s, "sys #1, c7, c0, #0, x9");
    ln(s, "sys #5, c9, c4, #2");
    ln(s, "sys #7, c15, c15, #7, x30");
    for m in ["svc", "hvc", "smc", "brk", "hlt"] {
        form(s, C_SYS, m);
        ln(s, str(m, " #0"));
        ln(s, str(m, " #65535"));
        al(s, str(m, " #0x10"));
    }
}

// base_extensions: the integer, memory, branch and system instructions of
// the extensions: CRC32, the short sequences, pointer authentication,
// memory tagging, the flag manipulation; the exclusives, acquire and
// release, compare-and-swap, the atomic operations; RCpc, unprivileged,
// non-temporal loads and stores, prefetch; the structure loads and stores;
// the named hints, cache maintenance, the speculation barriers.
fn base_extensions(s: Sweep&) {
    for m in ["crc32b", "crc32h", "crc32w", "crc32cb", "crc32ch", "crc32cw"] {
        form(s, C_DP, m);
        ln(s, str(m, " w0, w1, w2"));
        ln(s, str(m, " w29, w30, wzr"));
    }
    for m in ["crc32x", "crc32cx"] {
        form(s, C_DP, m);
        ln(s, str(m, " w0, w1, x2"));
        ln(s, str(m, " w30, wzr, x29"));
    }
    for m in ["abs", "cnt", "ctz"] {
        form(s, C_DP, str(m, " (general)"));
        ln(s, str(m, " x0, x1"));
        ln(s, str(m, " w29, wzr"));
        ln(s, str(m, " xzr, x30"));
    }
    for m in ["smax", "umax", "smin", "umin"] {
        let signed = m[0] == 's';
        form(s, C_DP, str(m, " (register)"));
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " w29, w30, wzr"));
        form(s, C_DP, str(m, " (immediate)"));
        ln(s, str(m, " x0, x1, #", if signed { -128 } else { 0 }));
        ln(s, str(m, " w29, wzr, #", if signed { 127 } else { 255 }));
        al(s, str(m, " x2, x3, #0x10"));
    }
    for m in ["pacia", "pacib", "pacda", "pacdb", "autia", "autib", "autda", "autdb"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1"));
        ln(s, str(m, " x30, sp"));
        ln(s, str(m, " xzr, x29"));
    }
    for m in ["paciza", "pacizb", "pacdza", "pacdzb", "autiza", "autizb", "autdza", "autdzb", "xpaci", "xpacd"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0"));
        ln(s, str(m, " xzr"));
    }
    form(s, C_DP, "pacga");
    ln(s, "pacga x0, x1, x2");
    ln(s, "pacga x30, xzr, sp");
    form(s, C_DP, "irg");
    ln(s, "irg x0, x1");
    ln(s, "irg sp, sp, x2");
    ln(s, "irg x30, x29");
    al(s, "irg x3, x4, xzr");
    form(s, C_DP, "gmi");
    ln(s, "gmi x0, x1, x2");
    ln(s, "gmi xzr, sp, x30");
    for m in ["subp", "subps"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1, x2"));
        ln(s, str(m, " xzr, sp, sp"));
    }
    form(s, C_DP, "cmpp");
    al(s, "cmpp x0, x1");
    al(s, "cmpp sp, x2");
    for m in ["addg", "subg"] {
        form(s, C_DP, m);
        ln(s, str(m, " x0, x1, #16, #1"));
        ln(s, str(m, " sp, sp, #1008, #15"));
        ln(s, str(m, " x30, x29, #0, #0"));
    }
    for m in ["cfinv", "xaflag", "axflag"] { one(s, C_DP, m); }
    form(s, C_DP, "rmif");
    ln(s, "rmif x0, #3, #4");
    ln(s, "rmif x30, #63, #15");
    ln(s, "rmif xzr, #0, #0");
    for m in ["setf8", "setf16"] {
        form(s, C_DP, m);
        ln(s, str(m, " w0"));
        ln(s, str(m, " wzr"));
    }
    form(s, C_DP, "bfc");
    al(s, "bfc x0, #4, #8");
    al(s, "bfc w0, #0, #32");
    al(s, "bfc x30, #63, #1");
    form(s, C_DP, "rev64 (general)");
    al(s, "rev64 x0, x1");

    for sz in ["b", "h", ""] {
        let wide = sz.len == 0;
        for m in ["stxr", "stlxr"] {
            form(s, C_LS, str(m, sz));
            ln(s, str(m, sz, " w0, w1, [x2]"));
            ln(s, str(m, sz, " w29, w30, [sp]"));
            if wide { ln(s, str(m, " w3, x4, [x5]")); ln(s, str(m, " wzr, x30, [x6]")); }
            al(s, str(m, sz, " w7, w8, [x9, #0]"));
        }
        for m in ["ldxr", "ldaxr", "stllr", "stlr", "ldlar", "ldar"] {
            form(s, C_LS, str(m, sz));
            ln(s, str(m, sz, " w0, [x1]"));
            ln(s, str(m, sz, " wzr, [sp]"));
            if wide { ln(s, str(m, " x30, [x29]")); }
            al(s, str(m, sz, " w2, [x3, #0]"));
        }
        for m in ["cas", "casa", "casl", "casal"] {
            form(s, C_LS, str(m, sz));
            ln(s, str(m, sz, " w0, w1, [x2]"));
            ln(s, str(m, sz, " w30, wzr, [sp]"));
            if wide { ln(s, str(m, " x3, x4, [x5]")); }
        }
    }
    for m in ["stxp", "stlxp"] {
        form(s, C_LS, m);
        ln(s, str(m, " w0, x1, x2, [x3]"));
        ln(s, str(m, " w0, w1, w2, [x3]"));
        ln(s, str(m, " wzr, x29, x30, [sp]"));
    }
    for m in ["ldxp", "ldaxp"] {
        form(s, C_LS, m);
        ln(s, str(m, " x0, x1, [x2]"));
        ln(s, str(m, " w29, wzr, [sp]"));
        ln(s, str(m, " x3, x3, [x4]"));
    }
    for m in ["casp", "caspa", "caspl", "caspal"] {
        form(s, C_LS, m);
        ln(s, str(m, " x0, x1, x2, x3, [x4]"));
        ln(s, str(m, " w28, w29, w30, wzr, [sp]"));
        ln(s, str(m, " x30, xzr, x6, x7, [x8]"));
    }
    for op in ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"] {
        for o in ["", "a", "al", "l"] {
            form(s, C_LS, str("ld", op, o));
            ln(s, str("ld", op, o, " x0, x1, [x2]"));
            ln(s, str("ld", op, o, " w29, wzr, [sp]"));
            ln(s, str("ld", op, o, "b w3, w4, [x5]"));
            ln(s, str("ld", op, o, "h wzr, w30, [x6]"));
        }
        for o in ["", "l"] {
            form(s, C_LS, str("st", op, o));
            al(s, str("st", op, o, " x0, [x1]"));
            al(s, str("st", op, o, " w2, [sp]"));
            al(s, str("st", op, o, "b w3, [x4]"));
            al(s, str("st", op, o, "h w5, [x6]"));
        }
    }
    for o in ["", "a", "al", "l"] {
        form(s, C_LS, str("swp", o));
        ln(s, str("swp", o, " x0, x1, [x2]"));
        ln(s, str("swp", o, " w29, wzr, [sp]"));
        ln(s, str("swp", o, "b w3, w4, [x5]"));
        ln(s, str("swp", o, "h w6, w7, [x8]"));
    }
    form(s, C_LS, "ldapr");
    ln(s, "ldapr x0, [x1]");
    ln(s, "ldapr w30, [sp]");
    ln(s, "ldaprb w0, [x1]");
    ln(s, "ldaprh wzr, [x2]");
    al(s, "ldapr x3, [x4, #0]");
    let un_names: const u8[:][9] = ["ldapur x", "ldapur w", "ldapurb w", "ldapurh w", "ldapursb w", "ldapursb x", "ldapursh w", "ldapursh x", "ldapursw x"];
    for nm in un_names {
        form(s, C_LS, str(nm[..nm.len - 2], " ", nm[nm.len - 1..]));
        ln(s, str(nm, "0, [x1]"));
        ln(s, str(nm, "29, [sp, #-256]"));
        ln(s, str(nm, "30, [x2, #255]"));
    }
    let st_names: const u8[:][5] = ["stlur x", "stlur w", "stlurb w", "stlurh w", "sttr x"];
    for nm in st_names {
        form(s, C_LS, str(nm[..nm.len - 2], " ", nm[nm.len - 1..]));
        ln(s, str(nm, "0, [x1]"));
        ln(s, str(nm, "zr, [sp, #-256]"));
        ln(s, str(nm, "30, [x2, #255]"));
    }
    let tr_names: const u8[:][11] = ["ldtr x", "ldtr w", "ldtrb w", "ldtrh w", "ldtrsb w", "ldtrsb x", "ldtrsh w", "ldtrsh x", "ldtrsw x",
                                     "sttrb w", "sttrh w"];
    for nm in tr_names {
        form(s, C_LS, str(nm[..nm.len - 2], " ", nm[nm.len - 1..]));
        ln(s, str(nm, "0, [x1]"));
        ln(s, str(nm, "29, [sp, #-256]"));
        ln(s, str(nm, "30, [x2, #255]"));
    }
    form(s, C_LS, "sttr w");
    ln(s, "sttr w0, [x1]");
    ln(s, "sttr wzr, [sp, #8]");
    for m in ["stnp", "ldnp"] {
        form(s, C_LS, str(m, " (64-bit)"));
        ln(s, str(m, " x0, x1, [x2]"));
        ln(s, str(m, " x29, x30, [sp, #504]"));
        ln(s, str(m, " xzr, x3, [x4, #-512]"));
        form(s, C_LS, str(m, " (32-bit)"));
        ln(s, str(m, " w0, w1, [x2, #252]"));
        ln(s, str(m, " w3, wzr, [sp, #-256]"));
        for r in ["s", "d", "q"] {
            let sc = if r == "s" { 4 } else if r == "d" { 8 } else { 16 };
            form(s, C_LS, str(m, " (", r, " registers)"));
            ln(s, str(m, " ", r, "0, ", r, "1, [x2]"));
            ln(s, str(m, " ", r, "30, ", r, "31, [sp, #", 63 * sc, "]"));
            ln(s, str(m, " ", r, "4, ", r, "5, [x6, #", -64 * sc, "]"));
        }
    }
    form(s, C_LS, "ldnp (one register twice)");
    ln(s, "ldnp x0, x0, [x1]");
    form(s, C_LS, "prfm (unsigned offset)");
    ln(s, "prfm pldl1keep, [x0]");
    ln(s, "prfm pldl1strm, [x1, #8]");
    ln(s, "prfm pldl2keep, [sp, #32760]");
    ln(s, "prfm pldslckeep, [x2]");
    ln(s, "prfm pstslcstrm, [x3]");
    ln(s, "prfm ir, [x4]");
    al(s, "prfm #24, [x7]");
    ln(s, "prfm #25, [x8]");
    ln(s, "prfm #31, [x5]");
    al(s, "prfm #0, [x6]");
    form(s, C_LS, "prfm (register offset)");
    ln(s, "prfm pstl2strm, [x0, x1, lsl #3]");
    ln(s, "prfm plil3keep, [x0, w1, sxtw]");
    ln(s, "prfm pstl3strm, [x0, x1]");
    ln(s, "prfm plil1strm, [sp, w30, uxtw #3]");
    ln(s, "prfm pldl3keep, [x2, xzr, sxtx]");
    form(s, C_LS, "prfm (literal)");
    ln(s, "prfm plil3keep, #8");
    ln(s, "prfm pldl1keep, #-1048576");
    ln(s, "prfm #30, #1048572");
    ln(s, "prfm #24, #4");
    form(s, C_LS, "rprfm");
    ln(s, "rprfm pldkeep, x1, [x2]");
    ln(s, "rprfm pstkeep, xzr, [sp]");
    ln(s, "rprfm pldstrm, x30, [x29]");
    ln(s, "rprfm pststrm, x3, [x4]");
    ln(s, "rprfm #2, x5, [x6]");
    ln(s, "rprfm #63, x7, [x8]");
    al(s, "rprfm #0, x9, [x10]");
    form(s, C_LS, "prfum");
    ln(s, "prfum pldl1keep, [x0, #-1]");
    ln(s, "prfum pstl1keep, [x1, #255]");
    ln(s, "prfum pstslckeep, [sp]");
    ln(s, "prfum #24, [x7]");
    al(s, "prfm pldl1keep, [x0, #4]");
    al(s, "prfm pldl2strm, [x0, #-8]");
    for m in ["ldraa", "ldrab"] {
        form(s, C_LS, m);
        ln(s, str(m, " x0, [x1]"));
        ln(s, str(m, " x30, [sp, #-4096]"));
        ln(s, str(m, " xzr, [x2, #4088]"));
        ln(s, str(m, " x3, [x4, #8]!"));
        ln(s, str(m, " x5, [sp, #-8]!"));
    }
    form(s, C_LS, "ldg");
    ln(s, "ldg x0, [x1]");
    ln(s, "ldg x30, [sp, #-4096]");
    ln(s, "ldg xzr, [x2, #4080]");
    for m in ["stg", "stzg", "st2g", "stz2g"] {
        form(s, C_LS, m);
        ln(s, str(m, " x0, [x1]"));
        ln(s, str(m, " sp, [x2, #16]"));
        ln(s, str(m, " x30, [sp, #-4096]"));
        ln(s, str(m, " x3, [x4, #4080]!"));
        ln(s, str(m, " x5, [x6], #-16"));
    }
    form(s, C_LS, "stgp");
    ln(s, "stgp x0, x1, [x2]");
    ln(s, "stgp x29, x30, [sp, #1008]");
    ln(s, "stgp xzr, x3, [x4, #-1024]!");
    ln(s, "stgp x5, xzr, [x6], #16");
    for m in ["ldgm", "stgm", "stzgm"] {
        form(s, C_LS, m);
        ln(s, str(m, " x0, [x1]"));
        ln(s, str(m, " xzr, [sp]"));
    }
    let arr: const u8[:][8] = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d"];
    for m in ["ld2", "ld3", "ld4", "st2", "st3", "st4"] {
        let n = m[2] - '0';
        form(s, C_LS, str(m, " (multiple structures)"));
        for a, k in arr {
            if k == 6 { continue; }
            var list: u8[>..] = [];
            list.push('{');
            for i in n {
                if i > 0 { list.append(", "); }
                format(list, "v", (k * 4 + 30 + i) % 32, ".", a);
            }
            list.push('}');
            ln(s, str(m, " ", list, ", [x", k, "]"));
            if k == 1 || k == 7 { ln(s, str(m, " ", list, ", [sp], #", (8 << (k % 2)) * n)); }
            if k == 3 { ln(s, str(m, " ", list, ", [x0], x30")); }
            if k == 4 { ln(s, str(m, " ", list, ", [x1], #", 8 * n)); }
        }
    }
    for m in ["ld1r", "ld2r", "ld3r", "ld4r"] {
        let n = m[2] - '0';
        form(s, C_LS, m);
        for a, k in arr {
            var list: u8[>..] = [];
            list.push('{');
            for i in n {
                if i > 0 { list.append(", "); }
                format(list, "v", (k * 4 + 31 + i) % 32, ".", a);
            }
            list.push('}');
            ln(s, str(m, " ", list, ", [x", k, "]"));
            if k % 3 == 0 { ln(s, str(m, " ", list, ", [sp], #", n << (k / 2))); }
            if k == 5 { ln(s, str(m, " ", list, ", [x9], x8")); }
        }
    }
    let lanes: const u8[:][4] = ["b", "h", "s", "d"];
    for m in ["ld1", "ld2", "ld3", "ld4", "st1", "st2", "st3", "st4"] {
        let n = m[2] - '0';
        form(s, C_LS, str(m, " (one lane)"));
        for t, k in lanes {
            let top = (16 >> k) - 1;
            for idx in [0, top] {
                var list: u8[>..] = [];
                list.push('{');
                for i in n {
                    if i > 0 { list.append(", "); }
                    format(list, "v", (k * 5 + idx + 29 + i) % 32, ".", t);
                }
                format(list, "}[", idx, "]");
                ln(s, str(m, " ", list, ", [x", k, "]"));
                if idx == 0 { ln(s, str(m, " ", list, ", [sp], #", n << k)); }
                else { ln(s, str(m, " ", list, ", [x3], x", 27 + k)); }
            }
        }
    }

    for m in ["braa", "brab", "blraa", "blrab"] {
        form(s, C_BR, m);
        ln(s, str(m, " x0, x1"));
        ln(s, str(m, " x30, sp"));
        ln(s, str(m, " xzr, x29"));
    }
    for m in ["braaz", "brabz", "blraaz", "blrabz"] {
        form(s, C_BR, m);
        ln(s, str(m, " x0"));
        ln(s, str(m, " x30"));
    }
    for m in ["retaa", "retab", "eretaa", "eretab", "drps"] { one(s, C_BR, m); }

    for m in ["dgh", "xpaclri", "pacia1716", "pacib1716", "autia1716", "autib1716", "esb", "csdb", "clrbhb", "paciaz",
              "paciasp", "pacibz", "pacibsp", "autiaz", "autiasp", "autibz", "autibsp", "ssbb", "pssbb", "sb"] {
        one(s, C_SYS, m);
    }
    for t in ["psb csync", "tsb csync", "gcsb dsync", "chkfeat x16"] { one(s, C_SYS, t); }
    form(s, C_SYS, "bti");
    ln(s, "bti r");
    ln(s, "bti c");
    ln(s, "bti j");
    ln(s, "bti jc");
    al(s, "bti");
    form(s, C_SYS, "hint (unnamed)");
    ln(s, "hint #9");
    ln(s, "hint #41");
    al(s, "hint #34");
    form(s, C_SYS, "clrex");
    ln(s, "clrex");
    ln(s, "clrex #0");
    ln(s, "clrex #5");
    al(s, "clrex #15");
    form(s, C_SYS, "dc");
    for op in ["ivac", "isw", "igvac", "igsw", "igdvac", "igdsw", "csw", "cgsw", "cgdsw", "cisw", "cigsw", "cigdsw", "zva", "gva",
               "gzva", "cvac", "cgvac", "cgdvac", "cvau", "cvap", "cgvap", "cgdvap", "cvadp", "cgvadp", "cgdvadp", "civac",
               "cigvac", "cigdvac"] {
        ln(s, str("dc ", op, ", x", op.len * 3));
    }
    al(s, "dc ZVA, x0");
    form(s, C_SYS, "ic");
    ln(s, "ic ialluis");
    ln(s, "ic iallu");
    ln(s, "ic ivau, x2");
    ln(s, "ic ivau, xzr");
    form(s, C_SYS, "at");
    for op in ["s1e1r", "s1e1w", "s1e0r", "s1e0w", "s1e1rp", "s1e1wp", "s1e1a", "s1e2r", "s1e2w", "s12e1r", "s12e1w", "s12e0r",
               "s12e0w", "s1e2a", "s1e3r", "s1e3w", "s1e3a"] {
        ln(s, str("at ", op, ", x", op.len * 4));
    }
    form(s, C_SYS, "sysl");
    ln(s, "sysl x0, #3, c7, c5, #1");
    ln(s, "sysl xzr, #0, c0, c0, #0");
    ln(s, "sysl x30, #7, c15, c15, #7");
    for m in ["wfet", "wfit"] {
        form(s, C_SYS, m);
        ln(s, str(m, " x0"));
        ln(s, str(m, " xzr"));
    }
    for m in ["dcps1", "dcps2", "dcps3"] {
        form(s, C_SYS, m);
        ln(s, m);
        ln(s, str(m, " #5"));
        ln(s, str(m, " #65535"));
        al(s, str(m, " #0"));
    }
    form(s, C_SYS, "udf");
    ln(s, "udf #0");
    ln(s, "udf #65535");
    al(s, "udf #0x10");
}

fn floating_point(s: Sweep&) {
    for m in ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"] {
        form(s, C_FP, m);
        ln(s, str(m, " s0, s1, s2"));
        ln(s, str(m, " d29, d30, d31"));
        ln(s, str(m, " h3, h4, h5"));
    }
    for m in ["fmov", "fabs", "fneg", "fsqrt", "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti"] {
        form(s, C_FP, str(m, if m == "fmov" { " (register)" } else { "" }));
        ln(s, str(m, " s0, s1"));
        ln(s, str(m, " d30, d31"));
        ln(s, str(m, " h2, h3"));
    }
    form(s, C_FP, "fcvt");
    ln(s, "fcvt d0, s1");
    ln(s, "fcvt s2, d3");
    ln(s, "fcvt h4, s5");
    ln(s, "fcvt s6, h7");
    ln(s, "fcvt d8, h9");
    ln(s, "fcvt h10, d31");
    for m in ["scvtf", "ucvtf"] {
        form(s, C_FP, str(m, " (from a general register)"));
        ln(s, str(m, " s0, w1"));
        ln(s, str(m, " d2, x3"));
        ln(s, str(m, " s4, x5"));
        ln(s, str(m, " d6, w7"));
        ln(s, str(m, " h8, w9"));
        ln(s, str(m, " h10, xzr"));
    }
    for m in ["fcvtzs", "fcvtzu"] {
        form(s, C_FP, str(m, " (to a general register)"));
        ln(s, str(m, " w0, s1"));
        ln(s, str(m, " x2, d3"));
        ln(s, str(m, " x4, s5"));
        ln(s, str(m, " w6, d7"));
        ln(s, str(m, " w8, h9"));
        ln(s, str(m, " xzr, h10"));
    }
    form(s, C_FP, "fmov (general register)");
    ln(s, "fmov s0, w1");
    ln(s, "fmov w2, s3");
    ln(s, "fmov d4, x5");
    ln(s, "fmov x6, d7");
    ln(s, "fmov h8, w9");
    ln(s, "fmov w10, h11");
    ln(s, "fmov h12, x13");
    ln(s, "fmov x14, h15");
    ln(s, "fmov d16, xzr");
    for m in ["fcmp", "fcmpe"] {
        form(s, C_FP, m);
        ln(s, str(m, " s0, s1"));
        ln(s, str(m, " d30, d31"));
        ln(s, str(m, " h2, h3"));
        ln(s, str(m, " s4, #0.0"));
        ln(s, str(m, " d5, #0.0"));
        al(s, str(m, " d6, #0"));
    }
    for m in ["fccmp", "fccmpe"] {
        form(s, C_FP, m);
        ln(s, str(m, " s0, s1, #0, eq"));
        ln(s, str(m, " d30, d31, #15, nv"));
        ln(s, str(m, " h2, h3, #8, gt"));
    }
    form(s, C_FP, "fcsel");
    ln(s, "fcsel s0, s1, s2, eq");
    ln(s, "fcsel d29, d30, d31, nv");
    ln(s, "fcsel h3, h4, h5, lt");
    for m in ["fmadd", "fmsub", "fnmadd", "fnmsub"] {
        form(s, C_FP, m);
        ln(s, str(m, " s0, s1, s2, s3"));
        ln(s, str(m, " d28, d29, d30, d31"));
        ln(s, str(m, " h4, h5, h6, h7"));
    }
    form(s, C_FP, "fmov (immediate)");
    ln(s, "fmov d0, #1.0");
    ln(s, "fmov s1, #-2.5");
    ln(s, "fmov h2, #0.5");
    ln(s, "fmov d31, #31.0");
    ln(s, "fmov s30, #0.125");
    ln(s, "fmov d3, #-0.1328125");
    ln(s, "fmov s4, #1.9375");
    ln(s, "fmov h5, #-15.5");
    ln(s, "fmov d6, #2.0");
    al(s, "fmov s7, #1");
    al(s, "fmov d8, #3.0e1");
    form(s, C_FP, "fmov (zero)");
    al(s, "fmov d0, #0.0");
    al(s, "fmov s1, #0.0");
    for m in ["fcvtns", "fcvtnu", "fcvtas", "fcvtau", "fcvtps", "fcvtpu", "fcvtms", "fcvtmu"] {
        form(s, C_FP, str(m, " (to a general register)"));
        ln(s, str(m, " w0, s1"));
        ln(s, str(m, " x2, d3"));
        ln(s, str(m, " x4, s5"));
        ln(s, str(m, " w6, d7"));
        ln(s, str(m, " w8, h9"));
        ln(s, str(m, " xzr, h31"));
    }
    for m in ["scvtf", "ucvtf"] {
        form(s, C_FP, str(m, " (fixed point)"));
        ln(s, str(m, " s0, w1, #1"));
        ln(s, str(m, " s2, w3, #32"));
        ln(s, str(m, " d4, x5, #64"));
        ln(s, str(m, " d6, w7, #16"));
        ln(s, str(m, " s8, x9, #33"));
        ln(s, str(m, " h10, w11, #3"));
        ln(s, str(m, " h31, xzr, #64"));
    }
    for m in ["fcvtzs", "fcvtzu"] {
        form(s, C_FP, str(m, " (fixed point)"));
        ln(s, str(m, " w0, s1, #1"));
        ln(s, str(m, " w2, s3, #32"));
        ln(s, str(m, " x4, d5, #64"));
        ln(s, str(m, " w6, d7, #8"));
        ln(s, str(m, " x8, s9, #40"));
        ln(s, str(m, " w10, h11, #5"));
        ln(s, str(m, " xzr, h31, #64"));
    }
    form(s, C_FP, "fmov (top half of a vector)");
    ln(s, "fmov x0, v1.d[1]");
    ln(s, "fmov v2.d[1], x3");
    ln(s, "fmov xzr, v31.d[1]");
    ln(s, "fmov v31.d[1], xzr");
    al(s, "fmov x4, V5.D[1]");
    form(s, C_FP, "fjcvtzs");
    ln(s, "fjcvtzs w0, d1");
    ln(s, "fjcvtzs wzr, d31");
    for m in ["frint32x", "frint32z", "frint64x", "frint64z"] {
        form(s, C_FP, m);
        ln(s, str(m, " s0, s1"));
        ln(s, str(m, " d30, d31"));
    }
    form(s, C_FP, "bfcvt");
    ln(s, "bfcvt h0, s1");
    ln(s, "bfcvt h31, s30");
}

fn advanced_simd(s: Sweep&) {
    for m in ["add", "sub", "cmgt", "cmge", "cmhi", "cmhs", "cmeq", "cmtst", "addp"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a, k in ARR { ln(s, str(m, " v", k, ".", a, ", v", k + 8, ".", a, ", v", 31 - k, ".", a)); }
    }
    for m in ["mul", "smax", "umax", "smin", "umin", "smaxp", "umaxp", "sminp", "uminp"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a, k in ARR {
            if k == 6 { continue; }
            ln(s, str(m, " v", k, ".", a, ", v", k + 8, ".", a, ", v", 31 - k, ".", a));
        }
    }
    for m in ["and", "bic", "orr", "orn", "eor"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.8b, v1.8b, v2.8b"));
        ln(s, str(m, " v29.16b, v30.16b, v31.16b"));
    }
    for m in ["fadd", "fsub", "fmul", "fdiv", "fmax", "fmin", "fmaxnm", "fminnm", "fcmeq", "fcmge", "fcmgt", "faddp", "fmaxp", "fminp"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.2s, v1.2s, v2.2s"));
        ln(s, str(m, " v29.4s, v30.4s, v31.4s"));
        ln(s, str(m, " v3.2d, v4.2d, v5.2d"));
    }
    for m in ["mul", "mla", "mls"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.4h, v1.4h, v2.h[0]"));
        ln(s, str(m, " v29.8h, v30.8h, v15.h[7]"));
        ln(s, str(m, " v3.2s, v4.2s, v31.s[3]"));
        ln(s, str(m, " v5.4s, v6.4s, v16.s[1]"));
    }
    for m in ["fmul", "fmla", "fmls"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.2s, v1.2s, v2.s[0]"));
        ln(s, str(m, " v29.4s, v30.4s, v31.s[3]"));
        ln(s, str(m, " v3.2d, v4.2d, v20.d[1]"));
    }
    for m in ["shl", "sshr", "ushr", "ssra", "usra"] {
        form(s, C_SIMD, m);
        let left = m == "shl";
        for a, k in ARR {
            let esize = 8 << (k / 2);
            let lo = if left { 0 } else { 1 };
            let hi = if left { esize - 1 } else { esize };
            ln(s, str(m, " v", k, ".", a, ", v", k + 1, ".", a, ", #", if k % 2 == 0 { lo } else { hi }));
        }
    }
    for m in ["addv", "smaxv", "umaxv", "sminv", "uminv"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " b0, v1.8b"));
        ln(s, str(m, " b2, v3.16b"));
        ln(s, str(m, " h4, v5.4h"));
        ln(s, str(m, " h6, v7.8h"));
        ln(s, str(m, " s30, v31.4s"));
    }
    for m in ["abs", "neg"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a, k in ARR { ln(s, str(m, " v", k, ".", a, ", v", 31 - k, ".", a)); }
    }
    for m in ["cnt", "not"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.8b, v1.8b"));
        ln(s, str(m, " v30.16b, v31.16b"));
    }
    for m in ["scvtf", "ucvtf", "fcvtzs", "fcvtzu"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.2s, v1.2s"));
        ln(s, str(m, " v30.4s, v31.4s"));
        ln(s, str(m, " v2.2d, v3.2d"));
    }
    for m in ["uzp1", "uzp2", "trn1", "trn2", "zip1", "zip2"] {
        form(s, C_SIMD, m);
        for a, k in ARR { ln(s, str(m, " v", k, ".", a, ", v", k + 10, ".", a, ", v", 31 - k, ".", a)); }
    }
    form(s, C_SIMD, "ext");
    ln(s, "ext v0.8b, v1.8b, v2.8b, #0");
    ln(s, "ext v3.8b, v4.8b, v5.8b, #7");
    ln(s, "ext v29.16b, v30.16b, v31.16b, #15");
    form(s, C_SIMD, "movi (bytes)");
    ln(s, "movi v0.8b, #0x0");
    ln(s, "movi v31.16b, #0xff");
    form(s, C_SIMD, "movi (halfwords)");
    ln(s, "movi v0.4h, #0x12");
    ln(s, "movi v1.8h, #0xab, lsl #8");
    form(s, C_SIMD, "movi (words)");
    ln(s, "movi v0.2s, #0x12");
    ln(s, "movi v1.4s, #0x34, lsl #8");
    ln(s, "movi v2.4s, #0x56, lsl #16");
    ln(s, "movi v3.2s, #0xff, lsl #24");
    form(s, C_SIMD, "movi (64-bit, .2d)");
    ln(s, "movi v0.2d, #0x0");
    ln(s, "movi v1.2d, #0xff00ff00ff00ff00");
    ln(s, "movi v2.2d, #0xffffffffffffffff");
    form(s, C_SIMD, "mvni (halfwords)");
    ln(s, "mvni v0.4h, #0x12");
    ln(s, "mvni v1.8h, #0xab, lsl #8");
    form(s, C_SIMD, "mvni (words)");
    ln(s, "mvni v0.2s, #0x12");
    ln(s, "mvni v3.4s, #0xff, lsl #24");
    form(s, C_SIMD, "dup (general)");
    for a, k in ARR {
        if k == 6 { ln(s, "dup v6.2d, x7"); continue; }
        ln(s, str("dup v", k, ".", a, ", w", k + 1));
    }
    ln(s, "dup v31.4s, wzr");
    form(s, C_SIMD, "dup (element)");
    ln(s, "dup v0.8b, v1.b[15]");
    ln(s, "dup v2.16b, v3.b[0]");
    ln(s, "dup v4.4h, v5.h[7]");
    ln(s, "dup v6.8h, v7.h[1]");
    ln(s, "dup v8.2s, v9.s[3]");
    ln(s, "dup v10.4s, v11.s[0]");
    ln(s, "dup v12.2d, v31.d[1]");
    form(s, C_SIMD, "umov");
    ln(s, "umov w0, v1.b[15]");
    ln(s, "umov w2, v3.h[7]");
    ln(s, "umov w4, v5.s[3]");
    ln(s, "umov x6, v31.d[1]");
    form(s, C_SIMD, "smov");
    ln(s, "smov w0, v1.b[15]");
    ln(s, "smov w2, v3.h[7]");
    ln(s, "smov x4, v5.b[0]");
    ln(s, "smov x6, v7.h[1]");
    ln(s, "smov x30, v31.s[3]");
    form(s, C_SIMD, "ins (general)");
    ln(s, "ins v0.b[15], w1");
    ln(s, "ins v2.h[7], w3");
    ln(s, "ins v4.s[3], w5");
    ln(s, "ins v31.d[1], xzr");
    form(s, C_SIMD, "ins (element)");
    ln(s, "ins v0.b[15], v1.b[0]");
    ln(s, "ins v2.h[0], v3.h[7]");
    ln(s, "ins v4.s[1], v5.s[3]");
    ln(s, "ins v30.d[1], v31.d[0]");
    form(s, C_SIMD, "mov (vector)");
    al(s, "mov v0.16b, v1.16b");
    al(s, "mov v2.8b, v3.8b");
    form(s, C_SIMD, "mov (to an element)");
    al(s, "mov v0.s[1], w2");
    al(s, "mov v0.d[1], x0");
    al(s, "mov v1.b[15], v2.b[0]");
    form(s, C_SIMD, "mov (from an element)");
    al(s, "mov w0, v1.s[3]");
    al(s, "mov x0, v1.d[1]");
}

// The arrangements by number (size*2 + Q), and a line of three registers
// of one, numbered from k.
let AR8: const u8[:][8] = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d"];
let SC4: const u8[:][4] = ["b", "h", "s", "d"];

fn v3(s: Sweep&, m: const u8[:], a: i64, k: i64) {
    ln(s, str(m, " v", k % 32, ".", AR8[a], ", v", (k + 9) % 32, ".", AR8[a], ", v", (31 - k) % 32, ".", AR8[a]));
}

// arrs adds a line per arrangement of a mask (bit a for arrangement a).
fn arrs(s: Sweep&, m: const u8[:], mask: i64) {
    for a in 8 { if (mask >> a) & 1 == 1 { v3(s, m, a, a * 3); } }
}

fn scal(s: Sweep&, m: const u8[:], mask: i64) {
    for z in 4 { if (mask >> z) & 1 == 1 { ln(s, str(m, " ", SC4[z], z * 7, ", ", SC4[z], 31 - z, ", ", SC4[z], z + 9)); } }
}

// simd_extensions: the Advanced SIMD forms besides advanced_simd's, by
// group: three same (integer, logical, floating point and half precision,
// scalar), three different, the extra three-same group, by element, two
// registers, across lanes, pairwise, the shifts, the modified immediates,
// tbl and tbx, dup to a scalar, and the aliases.
fn simd_extensions(s: Sweep&) {
    let bhs = 0x3F;
    let all = 0xBF;
    let hs = 0x3C;
    for m in ["shadd", "srhadd", "shsub", "sabd", "saba", "mla", "uhadd", "urhadd", "uhsub", "uabd", "uaba", "mls"] {
        form(s, C_SIMD, str(m, " (vector)"));
        arrs(s, m, bhs);
    }
    for m in ["sqadd", "sqsub", "sshl", "sqshl", "srshl", "sqrshl", "uqadd", "uqsub", "ushl", "uqshl", "urshl", "uqrshl"] {
        form(s, C_SIMD, str(m, " (vector)"));
        arrs(s, m, all);
    }
    for m in ["sqdmulh", "sqrdmulh"] {
        form(s, C_SIMD, str(m, " (vector)"));
        arrs(s, m, hs);
    }
    form(s, C_SIMD, "pmul");
    arrs(s, "pmul", 3);
    for m in ["bsl", "bit", "bif"] {
        form(s, C_SIMD, m);
        arrs(s, m, 3);
    }
    for m in ["sqadd", "sqsub", "sqshl", "sqrshl", "uqadd", "uqsub", "uqshl", "uqrshl"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        scal(s, m, 15);
    }
    for m in ["cmgt", "cmge", "sshl", "srshl", "add", "cmtst", "cmhi", "cmhs", "ushl", "urshl", "sub", "cmeq"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        scal(s, m, 8);
    }
    for m in ["sqdmulh", "sqrdmulh"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        scal(s, m, 6);
    }
    for m in ["fmla", "fmls", "fmulx", "frecps", "frsqrts", "fmaxnmp", "fminnmp", "facge", "facgt", "fabd"] {
        form(s, C_SIMD, str(m, " (vector)"));
        arrs(s, m, 0xB0);
    }
    for m in ["fmaxnm", "fmla", "fadd", "fmulx", "fcmeq", "fmax", "frecps", "fminnm", "fmls", "fsub", "fmin", "frsqrts", "fmaxnmp",
              "faddp", "fmul", "fcmge", "facge", "fmaxp", "fdiv", "fminnmp", "fabd", "fcmgt", "facgt", "fminp"] {
        form(s, C_SIMD, str(m, " (vector, half precision)"));
        arrs(s, m, 0x0C);
    }
    for m in ["fmulx", "fcmeq", "frecps", "frsqrts", "fcmge", "facge", "fabd", "fcmgt", "facgt"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        scal(s, m, 14);
    }
    for m in ["fmlal", "fmlsl", "fmlal2", "fmlsl2"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.2s, v1.2h, v2.2h"));
        ln(s, str(m, " v29.4s, v30.4h, v31.4h"));
    }
    for m in ["saddl", "ssubl", "sabal", "sabdl", "smlal", "smlsl", "smull", "uaddl", "usubl", "uabal", "uabdl", "umlal", "umlsl", "umull",
              "sqdmlal", "sqdmlsl", "sqdmull"] {
        let lo = if m[1] == 'q' { 1 } else { 0 };
        form(s, C_SIMD, str(m, " (vector)"));
        for z in lo..3 { ln(s, str(m, " v", z, ".", AR8[z * 2 + 2 + (if z == 2 { 1 } else { 0 })], ", v", z + 10, ".", AR8[z * 2], ", v", 31 - z, ".", AR8[z * 2])); }
        form(s, C_SIMD, str(m, "2 (vector)"));
        for z in lo..3 { ln(s, str(m, "2 v", z + 3, ".", if z == 0 { "8h" } else if z == 1 { "4s" } else { "2d" }, ", v", z + 12, ".", AR8[z * 2 + 1], ", v", 30 - z, ".", AR8[z * 2 + 1])); }
    }
    for m in ["saddw", "ssubw", "uaddw", "usubw"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.8h, v1.8h, v2.8b"));
        ln(s, str(m, " v3.4s, v4.4s, v31.4h"));
        ln(s, str(m, " v29.2d, v30.2d, v5.2s"));
        form(s, C_SIMD, str(m, "2 (vector)"));
        ln(s, str(m, "2 v0.8h, v1.8h, v2.16b"));
        ln(s, str(m, "2 v29.2d, v30.2d, v31.4s"));
    }
    for m in ["addhn", "subhn", "raddhn", "rsubhn"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.8b, v1.8h, v2.8h"));
        ln(s, str(m, " v3.4h, v4.4s, v31.4s"));
        ln(s, str(m, " v29.2s, v30.2d, v5.2d"));
        form(s, C_SIMD, str(m, "2 (vector)"));
        ln(s, str(m, "2 v0.16b, v1.8h, v2.8h"));
        ln(s, str(m, "2 v29.4s, v30.2d, v31.2d"));
    }
    form(s, C_SIMD, "pmull (vector)");
    ln(s, "pmull v0.8h, v1.8b, v2.8b");
    ln(s, "pmull v29.1q, v30.1d, v31.1d");
    form(s, C_SIMD, "pmull2 (vector)");
    ln(s, "pmull2 v0.8h, v1.16b, v2.16b");
    ln(s, "pmull2 v29.1q, v30.2d, v31.2d");
    for m in ["sqdmlal", "sqdmlsl", "sqdmull"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        ln(s, str(m, " s0, h1, h2"));
        ln(s, str(m, " d29, s30, s31"));
    }
    for m in ["sqrdmlah", "sqrdmlsh"] {
        form(s, C_SIMD, str(m, " (vector)"));
        arrs(s, m, hs);
        form(s, C_SIMD, str(m, " (scalar)"));
        scal(s, m, 6);
    }
    for m in ["sdot", "udot", "usdot"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.2s, v1.8b, v2.8b"));
        ln(s, str(m, " v29.4s, v30.16b, v31.16b"));
    }
    form(s, C_SIMD, "fcmla (vector)");
    for a, r in [2, 3, 4, 5, 7] { ln(s, str("fcmla v", a, ".", AR8[a], ", v", a + 10, ".", AR8[a], ", v", 31 - a, ".", AR8[a], ", #", r * 90 % 360)); }
    form(s, C_SIMD, "fcadd (vector)");
    for a in [2, 3, 4, 5, 7] { ln(s, str("fcadd v", a, ".", AR8[a], ", v", a + 10, ".", AR8[a], ", v", 31 - a, ".", AR8[a], ", #", if a % 2 == 0 { 90 } else { 270 })); }
    for m in ["smmla", "ummla", "usmmla"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.4s, v1.16b, v2.16b"));
        ln(s, str(m, " v29.4s, v30.16b, v31.16b"));
    }
    form(s, C_SIMD, "bfdot (vector)");
    ln(s, "bfdot v0.2s, v1.4h, v2.4h");
    ln(s, "bfdot v29.4s, v30.8h, v31.8h");
    for m in ["bfmmla", "bfmlalb", "bfmlalt"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.4s, v1.8h, v2.8h"));
        ln(s, str(m, " v29.4s, v30.8h, v31.8h"));
    }
    for m in ["sqdmulh", "sqrdmulh", "sqrdmlah", "sqrdmlsh"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.4h, v1.4h, v2.h[0]"));
        ln(s, str(m, " v29.8h, v30.8h, v15.h[7]"));
        ln(s, str(m, " v3.2s, v4.2s, v31.s[3]"));
        ln(s, str(m, " v5.4s, v6.4s, v16.s[1]"));
        form(s, C_SIMD, str(m, " (scalar, by element)"));
        ln(s, str(m, " h0, h1, v2.h[7]"));
        ln(s, str(m, " s29, s30, v31.s[3]"));
    }
    for m in ["smlal", "sqdmlal", "smlsl", "sqdmlsl", "smull", "sqdmull", "umlal", "umlsl", "umull"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.4s, v1.4h, v2.h[0]"));
        ln(s, str(m, " v29.2d, v30.2s, v31.s[3]"));
        form(s, C_SIMD, str(m, "2 (by element)"));
        ln(s, str(m, "2 v0.4s, v1.8h, v15.h[7]"));
        ln(s, str(m, "2 v29.2d, v30.4s, v16.s[1]"));
    }
    for m in ["sqdmlal", "sqdmlsl", "sqdmull"] {
        form(s, C_SIMD, str(m, " (scalar, by element)"));
        ln(s, str(m, " s0, h1, v2.h[7]"));
        ln(s, str(m, " d29, s30, v31.s[3]"));
    }
    for m in ["fmla", "fmls", "fmul", "fmulx"] {
        form(s, C_SIMD, str(m, " (by element, half precision)"));
        ln(s, str(m, " v0.4h, v1.4h, v2.h[0]"));
        ln(s, str(m, " v29.8h, v30.8h, v15.h[7]"));
        form(s, C_SIMD, str(m, " (scalar, by element)"));
        ln(s, str(m, " h0, h1, v15.h[7]"));
        ln(s, str(m, " s2, s3, v31.s[3]"));
        ln(s, str(m, " d29, d30, v16.d[1]"));
    }
    form(s, C_SIMD, "fmulx (by element)");
    ln(s, "fmulx v0.2s, v1.2s, v2.s[0]");
    ln(s, "fmulx v29.4s, v30.4s, v31.s[3]");
    ln(s, "fmulx v3.2d, v4.2d, v20.d[1]");
    for m in ["sdot", "udot", "sudot", "usdot"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.2s, v1.8b, v2.4b[0]"));
        ln(s, str(m, " v29.4s, v30.16b, v31.4b[3]"));
    }
    form(s, C_SIMD, "bfdot (by element)");
    ln(s, "bfdot v0.2s, v1.4h, v2.2h[0]");
    ln(s, "bfdot v29.4s, v30.8h, v31.2h[3]");
    for m in ["bfmlalb", "bfmlalt"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.4s, v1.8h, v2.h[0]"));
        ln(s, str(m, " v29.4s, v30.8h, v15.h[7]"));
    }
    for m in ["fmlal", "fmlsl", "fmlal2", "fmlsl2"] {
        form(s, C_SIMD, str(m, " (by element)"));
        ln(s, str(m, " v0.2s, v1.2h, v2.h[0]"));
        ln(s, str(m, " v29.4s, v30.4h, v15.h[7]"));
    }
    form(s, C_SIMD, "fcmla (by element)");
    ln(s, "fcmla v0.4h, v1.4h, v2.h[1], #0");
    ln(s, "fcmla v3.8h, v4.8h, v31.h[3], #90");
    ln(s, "fcmla v29.4s, v30.4s, v16.s[1], #270");

    for m in ["rev64", "cls", "clz"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a in 6 { ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a])); }
    }
    form(s, C_SIMD, "rev32 (vector)");
    for a in 4 { ln(s, str("rev32 v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a])); }
    for m in ["rev16", "rbit"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.8b, v1.8b"));
        ln(s, str(m, " v30.16b, v31.16b"));
    }
    for m in ["suqadd", "sqabs", "usqadd", "sqneg"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a in [0, 1, 2, 3, 4, 5, 7] { ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a])); }
        form(s, C_SIMD, str(m, " (scalar)"));
        for z in 4 { ln(s, str(m, " ", SC4[z], z, ", ", SC4[z], 31 - z)); }
    }
    for m in ["abs", "neg"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        ln(s, str(m, " d0, d1"));
        ln(s, str(m, " d30, d31"));
    }
    for m in ["saddlp", "sadalp", "uaddlp", "uadalp"] {
        form(s, C_SIMD, m);
        for a in 6 { ln(s, str(m, " v", a, ".", AR8[a + 2], ", v", 31 - a, ".", AR8[a])); }
    }
    for m in ["cmgt", "cmeq", "cmlt", "cmge", "cmle"] {
        form(s, C_SIMD, str(m, " (zero)"));
        for a in [0, 1, 2, 3, 4, 5, 7] { ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a], ", #0")); }
        form(s, C_SIMD, str(m, " (scalar, zero)"));
        ln(s, str(m, " d0, d1, #0"));
        ln(s, str(m, " d30, d31, #0"));
    }
    for m in ["fcmgt", "fcmeq", "fcmlt", "fcmge", "fcmle"] {
        form(s, C_SIMD, str(m, " (zero)"));
        for a in [2, 3, 4, 5, 7] { ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a], ", #0.0")); }
        form(s, C_SIMD, str(m, " (scalar, zero)"));
        for z in 1..4 { ln(s, str(m, " ", SC4[z], z, ", ", SC4[z], 31 - z, ", #0.0")); }
        al(s, str(m, " s9, s10, #0"));
    }
    for m in ["xtn", "sqxtn", "sqxtun", "uqxtn"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.8b, v1.8h"));
        ln(s, str(m, " v2.4h, v3.4s"));
        ln(s, str(m, " v30.2s, v31.2d"));
        form(s, C_SIMD, str(m, "2 (vector)"));
        ln(s, str(m, "2 v0.16b, v1.8h"));
        ln(s, str(m, "2 v2.8h, v3.4s"));
        ln(s, str(m, "2 v30.4s, v31.2d"));
        if m != "xtn" {
            form(s, C_SIMD, str(m, " (scalar)"));
            ln(s, str(m, " b0, h1"));
            ln(s, str(m, " h2, s3"));
            ln(s, str(m, " s30, d31"));
        }
    }
    form(s, C_SIMD, "shll");
    ln(s, "shll v0.8h, v1.8b, #8");
    ln(s, "shll v2.4s, v3.4h, #16");
    ln(s, "shll v30.2d, v31.2s, #32");
    form(s, C_SIMD, "shll2");
    ln(s, "shll2 v0.8h, v1.16b, #8");
    ln(s, "shll2 v30.2d, v31.4s, #32");
    form(s, C_SIMD, "fcvtn");
    ln(s, "fcvtn v0.4h, v1.4s");
    ln(s, "fcvtn v30.2s, v31.2d");
    ln(s, "fcvtn2 v0.8h, v1.4s");
    ln(s, "fcvtn2 v30.4s, v31.2d");
    form(s, C_SIMD, "fcvtl");
    ln(s, "fcvtl v0.4s, v1.4h");
    ln(s, "fcvtl v30.2d, v31.2s");
    ln(s, "fcvtl2 v0.4s, v1.8h");
    ln(s, "fcvtl2 v30.2d, v31.4s");
    form(s, C_SIMD, "fcvtxn");
    ln(s, "fcvtxn v0.2s, v1.2d");
    ln(s, "fcvtxn2 v30.4s, v31.2d");
    ln(s, "fcvtxn s2, d3");
    form(s, C_SIMD, "bfcvtn");
    ln(s, "bfcvtn v0.4h, v1.4s");
    ln(s, "bfcvtn2 v30.8h, v31.4s");
    for m in ["frintn", "frintm", "frintp", "frintz", "frinta", "frintx", "frinti", "fabs", "fneg", "fsqrt", "fcvtns", "fcvtms", "fcvtas",
              "fcvtps", "fcvtzs", "fcvtnu", "fcvtmu", "fcvtau", "fcvtpu", "fcvtzu", "frecpe", "frsqrte"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a in [2, 3, 4, 5, 7] { ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a])); }
    }
    for m in ["scvtf", "ucvtf"] {
        form(s, C_SIMD, str(m, " (vector, half precision)"));
        ln(s, str(m, " v0.4h, v1.4h"));
        ln(s, str(m, " v30.8h, v31.8h"));
    }
    for m in ["frint32z", "frint64z", "frint32x", "frint64x"] {
        form(s, C_SIMD, str(m, " (vector)"));
        for a in [4, 5, 7] { ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a])); }
    }
    for m in ["urecpe", "ursqrte"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.2s, v1.2s"));
        ln(s, str(m, " v30.4s, v31.4s"));
    }
    for m in ["fcvtns", "fcvtms", "fcvtas", "fcvtps", "fcvtzs", "fcvtnu", "fcvtmu", "fcvtau", "fcvtpu", "fcvtzu", "scvtf", "ucvtf",
              "frecpe", "frsqrte", "frecpx"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        ln(s, str(m, " h0, h1"));
        ln(s, str(m, " s2, s3"));
        ln(s, str(m, " d30, d31"));
    }
    for m in ["saddlv", "uaddlv"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " h0, v1.8b"));
        ln(s, str(m, " h2, v3.16b"));
        ln(s, str(m, " s4, v5.4h"));
        ln(s, str(m, " s6, v7.8h"));
        ln(s, str(m, " d30, v31.4s"));
    }
    for m in ["fmaxnmv", "fminnmv", "fmaxv", "fminv"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " s0, v1.4s"));
        ln(s, str(m, " h2, v3.4h"));
        ln(s, str(m, " h30, v31.8h"));
    }
    form(s, C_SIMD, "addp (scalar)");
    ln(s, "addp d0, v1.2d");
    ln(s, "addp d30, v31.2d");
    for m in ["faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp"] {
        form(s, C_SIMD, str(m, " (scalar)"));
        ln(s, str(m, " s0, v1.2s"));
        ln(s, str(m, " d2, v3.2d"));
        ln(s, str(m, " h30, v31.2h"));
    }
    for m in ["sshr", "ssra", "srshr", "srsra", "ushr", "usra", "urshr", "ursra", "sri", "shl", "sli", "sqshl", "uqshl", "sqshlu"] {
        let left = m == "shl" || m == "sli" || m == "sqshl" || m == "uqshl" || m == "sqshlu";
        form(s, C_SIMD, str(m, " (vector)"));
        for a in [0, 1, 2, 3, 4, 5, 7] {
            let esize = 8 << (a / 2);
            let lo = if left { 0 } else { 1 };
            let hi = if left { esize - 1 } else { esize };
            ln(s, str(m, " v", a, ".", AR8[a], ", v", 31 - a, ".", AR8[a], ", #", if a % 2 == 0 { lo } else { hi }));
        }
        form(s, C_SIMD, str(m, " (scalar)"));
        let zs = if m == "sqshl" || m == "uqshl" || m == "sqshlu" { 0 } else { 3 };
        for z in zs..4 {
            let esize = 8 << z;
            ln(s, str(m, " ", SC4[z], z, ", ", SC4[z], 31 - z, ", #", if left { esize - 1 } else { esize }));
            ln(s, str(m, " ", SC4[z], z + 4, ", ", SC4[z], 27 - z, ", #", if left { 0 } else { 1 }));
        }
    }
    for m in ["shrn", "rshrn", "sqshrn", "sqrshrn", "sqshrun", "sqrshrun", "uqshrn", "uqrshrn"] {
        form(s, C_SIMD, str(m, " (vector)"));
        ln(s, str(m, " v0.8b, v1.8h, #1"));
        ln(s, str(m, " v2.4h, v3.4s, #16"));
        ln(s, str(m, " v30.2s, v31.2d, #32"));
        form(s, C_SIMD, str(m, "2 (vector)"));
        ln(s, str(m, "2 v0.16b, v1.8h, #8"));
        ln(s, str(m, "2 v30.4s, v31.2d, #1"));
        if m[1] == 'q' {
            form(s, C_SIMD, str(m, " (scalar)"));
            ln(s, str(m, " b0, h1, #8"));
            ln(s, str(m, " h2, s3, #1"));
            ln(s, str(m, " s30, d31, #32"));
        }
    }
    for m in ["sshll", "ushll"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.8h, v1.8b, #7"));
        ln(s, str(m, " v2.4s, v3.4h, #1"));
        ln(s, str(m, " v30.2d, v31.2s, #31"));
        ln(s, str(m, "2 v4.8h, v5.16b, #0"));
        ln(s, str(m, "2 v28.2d, v29.4s, #3"));
    }
    for m in ["sxtl", "uxtl"] {
        form(s, C_SIMD, m);
        al(s, str(m, " v0.8h, v1.8b"));
        al(s, str(m, " v2.2d, v3.2s"));
        al(s, str(m, "2 v4.4s, v5.8h"));
    }
    for m in ["scvtf", "ucvtf", "fcvtzs", "fcvtzu"] {
        form(s, C_SIMD, str(m, " (vector, fixed point)"));
        ln(s, str(m, " v0.4h, v1.4h, #1"));
        ln(s, str(m, " v2.8h, v3.8h, #16"));
        ln(s, str(m, " v4.2s, v5.2s, #32"));
        ln(s, str(m, " v6.4s, v7.4s, #3"));
        ln(s, str(m, " v30.2d, v31.2d, #64"));
        form(s, C_SIMD, str(m, " (scalar, fixed point)"));
        ln(s, str(m, " h0, h1, #16"));
        ln(s, str(m, " s2, s3, #1"));
        ln(s, str(m, " d30, d31, #64"));
    }
    form(s, C_SIMD, "movi (shifting ones)");
    ln(s, "movi v0.2s, #0xff, msl #8");
    ln(s, "movi v31.4s, #0x1, msl #16");
    form(s, C_SIMD, "movi (64-bit scalar)");
    ln(s, "movi d0, #0xff00ff00ff00ff00");
    ln(s, "movi d31, #0x0");
    form(s, C_SIMD, "mvni (shifting ones)");
    ln(s, "mvni v0.2s, #0x12, msl #8");
    ln(s, "mvni v31.4s, #0xff, msl #16");
    for m in ["orr", "bic"] {
        form(s, C_SIMD, str(m, " (vector, immediate)"));
        ln(s, str(m, " v0.4h, #0x12"));
        ln(s, str(m, " v1.8h, #0xff, lsl #8"));
        ln(s, str(m, " v2.2s, #0x1"));
        ln(s, str(m, " v3.4s, #0x80, lsl #8"));
        ln(s, str(m, " v4.2s, #0xff, lsl #16"));
        ln(s, str(m, " v31.4s, #0x7f, lsl #24"));
        al(s, str(m, " v5.4s, #255, lsl #0"));
    }
    form(s, C_SIMD, "fmov (vector, immediate)");
    ln(s, "fmov v0.4h, #1.0");
    ln(s, "fmov v1.8h, #-2.0");
    ln(s, "fmov v2.2s, #0.125");
    ln(s, "fmov v3.4s, #31.0");
    ln(s, "fmov v31.2d, #-0.5");
    for m in ["tbl", "tbx"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.8b, {v1.16b}, v2.8b"));
        ln(s, str(m, " v3.16b, {v4.16b, v5.16b}, v6.16b"));
        ln(s, str(m, " v7.8b, {v30.16b, v31.16b, v0.16b}, v8.8b"));
        ln(s, str(m, " v31.16b, {v28.16b, v29.16b, v30.16b, v31.16b}, v9.16b"));
        al(s, str(m, " v10.16b, {v11.16b-v14.16b}, v12.16b"));
    }
    form(s, C_SIMD, "dup (scalar)");
    ln(s, "dup b0, v1.b[15]");
    ln(s, "dup h2, v3.h[7]");
    ln(s, "dup s4, v5.s[3]");
    ln(s, "dup d30, v31.d[1]");
    form(s, C_SIMD, "mov (scalar)");
    al(s, "mov b0, v1.b[3]");
    al(s, "mov d2, v3.d[0]");
    form(s, C_SIMD, "mvn (vector)");
    al(s, "mvn v0.8b, v1.8b");
    al(s, "mvn v2.16b, v3.16b");
}

// crypto: the cryptographic instructions, each form with its lowest and
// highest registers.
fn crypto(s: Sweep&) {
    for m in ["aese", "aesd", "aesmc", "aesimc"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.16b, v1.16b"));
        ln(s, str(m, " v31.16b, v30.16b"));
    }
    for m in ["sha1c", "sha1p", "sha1m"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " q0, s1, v2.4s"));
        ln(s, str(m, " q31, s30, v29.4s"));
    }
    for m in ["sha256h", "sha256h2"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " q0, q1, v2.4s"));
        ln(s, str(m, " q31, q30, v29.4s"));
    }
    for m in ["sha512h", "sha512h2"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " q0, q1, v2.2d"));
        ln(s, str(m, " q31, q30, v29.2d"));
    }
    for m in ["sha1su0", "sha256su1", "sm3partw1", "sm3partw2", "sm4ekey"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.4s, v1.4s, v2.4s"));
        ln(s, str(m, " v31.4s, v30.4s, v29.4s"));
    }
    for m in ["sha512su1", "rax1"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.2d, v1.2d, v2.2d"));
        ln(s, str(m, " v31.2d, v30.2d, v29.2d"));
    }
    form(s, C_SIMD, "sha1h");
    ln(s, "sha1h s0, s1");
    ln(s, "sha1h s31, s30");
    for m in ["sha1su1", "sha256su0", "sm4e"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.4s, v1.4s"));
        ln(s, str(m, " v31.4s, v30.4s"));
    }
    form(s, C_SIMD, "sha512su0");
    ln(s, "sha512su0 v0.2d, v1.2d");
    ln(s, "sha512su0 v31.2d, v30.2d");
    for m in ["eor3", "bcax"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.16b, v1.16b, v2.16b, v3.16b"));
        ln(s, str(m, " v31.16b, v30.16b, v29.16b, v28.16b"));
    }
    form(s, C_SIMD, "sm3ss1");
    ln(s, "sm3ss1 v0.4s, v1.4s, v2.4s, v3.4s");
    ln(s, "sm3ss1 v31.4s, v30.4s, v29.4s, v28.4s");
    for m in ["sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b"] {
        form(s, C_SIMD, m);
        ln(s, str(m, " v0.4s, v1.4s, v2.s[0]"));
        ln(s, str(m, " v31.4s, v30.4s, v29.s[3]"));
    }
    form(s, C_SIMD, "xar");
    ln(s, "xar v0.2d, v1.2d, v2.2d, #0");
    ln(s, "xar v31.2d, v30.2d, v29.2d, #63");
    ln(s, "xar v3.2d, v4.2d, v5.2d, #10");
    al(s, "xar v6.2d, v7.2d, v8.2d, #0x20");
}

// invalid lists lines every assembler must refuse: the stack pointer
// where the field means the zero register and the other way round,
// mismatched widths, values out of range, operands of the wrong kind.
fn invalid(s: Sweep&) {
    let bad: const u8[:][40] = [
        "add x0, xzr, #1", "add x0, w1, x2", "add sp, x1, x2, asr #1", "adds sp, x1, #1", "and x0, sp, #1",
        "orr x0, x1, #0", "and w0, w1, #0x100000000", "orr xzr, sp, x1", "mov x0, #0x123456789", "movz w0, #1, lsl #32",
        "movz x0, #0x10000", "madd x0, x1, x2, sp", "smaddl x0, x1, w2, x3", "udiv w0, x1, w2", "rev32 w0, w1",
        "ubfm w0, w1, #32, #0", "extr x0, x1, x2, #64", "csel x0, x1, x2, xx", "ccmp x0, #32, #0, eq", "ccmp x0, x1, #16, eq",
        "adr x0, #1048576", "tbz w0, #32, #8", "tbz x0, #3, #2", "b #2", "b.eq #1048576", "cbz sp, #8",
        "ldr x0, [xzr]", "ldrb x0, [x1]", "ldr x0, [x1, #32768]", "ldr x0, [x1, #-257]!", "ldr x0, [x1, w2]",
        "ldr x0, [x1, x2, lsl #2]", "ldp x0, w1, [x2]", "ldp x0, x1, [x2, #4]", "ldpsw w0, w1, [x2]",
        "ld1 {v0.16b, v2.16b}, [x0]", "ld1 {v0.16b}, [x0], #8", "svc #65536", "msr pan, #2", "dmb #16"];
    for t in bad { form(s, C_BAD, t); ln(s, t); }
    let bad2: const u8[:][16] = [
        "add v0.4s, v1.4s, v2.2s", "add v0.1d, v1.1d, v2.1d", "mul v0.2d, v1.2d, v2.2d", "and v0.4s, v1.4s, v2.4s",
        "fadd v0.8b, v1.8b, v2.8b", "shl v0.4s, v1.4s, #32", "sshr v0.4s, v1.4s, #0", "addv s0, v1.2s",
        "dup v0.2d, w0", "umov x0, v1.s[1]", "smov w0, v1.s[1]", "ins v0.s[1], x0", "ext v0.16b, v1.16b, v2.16b, #16",
        "movi v0.2d, #0x1234", "fmov d0, w1", "fcvt s0, s1"];
    for t in bad2 { form(s, C_BAD, t); ln(s, t); }
    let bad3: const u8[:][35] = [
        "casp x1, x2, x3, x4, [x5]", "casp x0, x2, x4, x5, [x6]", "stxr w0, x1, [x2, #8]", "ldxrb x0, [x1]", "stxr x0, x1, [x2]",
        "ldadd x0, w1, [x2]", "ldaddb x0, x1, [x2]", "ldapursw w0, [x1]", "irg x0, x1, sp", "gmi sp, x1, x2",
        "addg x0, x1, #8, #0", "addg x0, x1, #0, #16", "pacia sp, x0", "pacia x0, xzr", "braa x0, xzr", "retaa x0",
        "ldraa x0, [x1, #4]", "ldraa x0, [x1, #4096]", "ldg x0, [x1, #8]", "stgp x0, x1, [x2, #8]", "smax x0, x1, #128",
        "umax x0, x1, #-1", "rmif x0, #64, #0", "setf8 x0", "udf #65536", "clrex #16", "dc zva", "ic iallu, x0",
        "bfc w0, #4, #29", "ldnp x0, x1, [x2, #16]!", "ldtr x0, [x1, #256]", "prfm #32, [x0]", "crc32x w0, w1, w2",
        "abs sp, x1", "rprfm #64, x1, [x2]"];
    for t in bad3 { form(s, C_BAD, t); ln(s, t); }
    let bad4: const u8[:][6] = [
        "ld2 {v0.1d, v1.1d}, [x0]", "ld1 {v0.s, v1.s}[1], [x0]", "ld1r {v0.4s}, [x0], #8", "ld1 {v0.s}[4], [x0]",
        "ld2 {v0.s, v2.s}[1], [x0]", "ld2 {v0.4s, v1.4s}, [x0], #16"];
    for t in bad4 { form(s, C_BAD, t); ln(s, t); }
    let bad5: const u8[:][9] = [
        "fmov s0, #0.1", "fmov d0, #32.0", "fmov h0, #0.0625", "fmov x0, v1.d[0]", "fcvtzs w0, s1, #0", "fcvtns w0, w1",
        "frint32x h0, h1", "bfcvt s0, h1", "fjcvtzs x0, d1"];
    for t in bad5 { form(s, C_BAD, t); ln(s, t); }
    let bad6: const u8[:][8] = [
        "aese v0.8b, v1.8b", "sha1c q0, q1, v2.4s", "sha256h q0, s1, v2.4s", "sha512h q0, q1, v2.4s", "eor3 v0.8b, v1.8b, v2.8b, v3.8b",
        "sm3tt1a v0.4s, v1.4s, v2.s[4]", "xar v0.2d, v1.2d, v2.2d, #64", "sha1h d0, d1"];
    for t in bad6 { form(s, C_BAD, t); ln(s, t); }
}
