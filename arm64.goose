// asm.arm64: an AArch64 (A64) assembler and disassembler, in the syntax GNU
// as and llvm-mc read for ELF targets.
//
//     import asm from "SorinS/goose-asm@...";
//     import asm.arm64;
//
//     let b, err = arm64::assemble("add x0, x1, x2, lsl #4");
//     let text, derr = arm64::disassemble(0x8b021020);
//
// Its functions are in the namespace arm64. An instruction is a mnemonic
// and its operands as both assemblers write them (# before an immediate is
// optional, case does not matter, // starts a comment and ; separates
// statements). A program adds labels, numeric local labels (1: with 1b and
// 1f), expressions, and GNU as's directives for sections, symbols, data
// and alignment; it assembles to a flat image or to an ELF64 object for
// AArch64 Linux.
//
// Errors are text: a function that can fail returns its error message
// last, empty for none, and the message names the line:
// arm64 "add x0, x1": expected 3-4 operands.

namespace arm64;

import std;
import arm64.core;
import arm64.expr;
import arm64.reloc;
import arm64.encode;
import arm64.dataproc;
import arm64.alias;
import arm64.loadstore;
import arm64.system;
import arm64.fp;
import arm64.neon;
import arm64.advsimd;
import arm64.advsimd2;
import arm64.crypto;
import arm64.cfi;
import arm64.dwarf;
import arm64.debug;
import arm64.atomic;
import arm64.memory;
import arm64.integer;
import arm64.structs;
import arm64.disasm;
import arm64.disasm_neon;
import arm64.program;
import arm64.elf;
import arm64.macho;
import arm64.source;
import arm64.floats;

// strip_comment is a line without its comment: // to the end, or /* */.
fn strip_comment(s: const u8[:]) -> const u8[:] {
    var i = 0;
    var in_str = false;
    while i < s.len {
        let c = s[i];
        if in_str {
            if c == '\\' { i += 1; }
            else if c == '"' { in_str = false; }
        } else if c == '"' {
            in_str = true;
        } else if c == '/' && i + 1 < s.len && (s[i + 1] == '/' || s[i + 1] == '*') {
            return s[..i];
        }
        i += 1;
    }
    return s;
}

// line_error is the error for a line: arm64 "LINE": message.
fn line_error(src: const u8[:], msg: const u8[:]) -> u8[>..] {
    var e: u8[>..] = [];
    format(e, "arm64 ", quoted(trim(src)), ": ", msg);
    return e;
}

// assemble_word encodes one instruction: its word, whether there was one
// (a blank line or a comment has none), and an error or "".
fn assemble_word(src: const u8[:]) -> u32, bool, u8[>..] {
    let t = trim(strip_comment(src));
    if t.len == 0 { return 0, false, err_text(""); }
    let mnem, rest = split_line(t);
    var ops: const u8[:][>..] = [];
    split_operands(rest, ops);
    cur_fix = Fixup { .. };
    let w, err = encode_insn(mnem, ops);
    if err.len > 0 { return 0, false, line_error(t, err); }
    return w, true, err;
}

// assemble encodes one instruction to its 4 bytes, little-endian, with no
// symbols: a branch's target is a number, the offset. A blank line gives no
// bytes. A line that is more than one instruction (labels, a directive,
// statements after ';') is assembled as a program of that line.
fn assemble(src: const u8[:]) -> u8[>..], u8[>..] {
    let t = trim(strip_comment(src));
    if t.len > 0 && !is_one_instruction(t) { return assemble_program(src); }
    return assemble_one(t);
}

// assemble_one encodes one instruction (or none, for a blank line).
fn assemble_one(t: const u8[:]) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    if t.len == 0 { return out, err_text(""); }
    reset_symbols();
    cur_pass = 2;
    cur_obj = false;
    cur_pc = 0;
    cur_sect = 0;
    sect_base.clear();
    let w, has, err = assemble_word(t);
    if err.len > 0 { return out, err; }
    if has { put_word(out, w); }
    return out, err;
}

// is_one_instruction says whether a line (its comment taken off) is one
// instruction: not blank, no label, no directive, no "name =", no ';'.
fn is_one_instruction(t: const u8[:]) -> bool {
    if t.len == 0 || t[0] == '.' || t[0] == '#' { return false; }
    var in_str = false;
    for c in t {
        if c == '"' { in_str = !in_str; }
        if !in_str && (c == ';' || c == '=') { return false; }
    }
    var j = 0;
    while j < t.len && is_name_byte(t[j]) { j += 1; }
    if j < t.len && t[j] == ':' { return false; }
    return true;
}

// Labels holds the labels of a buffer and their addresses, as
// collect_labels finds them, for assemble_line.
root struct Labels {
    names: u8[>..]  = [],
    ends:  i64[>..] = [], // where each name ends in names
    addrs: i64[>..] = [],
}

fn label_name(l: Labels&, i: i64) -> const u8[:] {
    let start = if i == 0 { 0 } else { l.ends[i - 1] };
    return l.names[start..l.ends[i]];
}

// collect_labels finds the labels of a program and their addresses (in its
// flat image), without assembling it.
fn collect_labels(l: Labels&, src: const u8[:]) {
    l.names.clear();
    l.ends.clear();
    l.addrs.clear();
    var p = Prog { .. };
    var lst = Listing { .. };
    let err = assemble_prog(p, lst, src, false, 0);
    for s, i in symtab.syms {
        if !s.defined || s.sect < 0 { continue; }
        let name = sym_name(i);
        if !emits_name(name) { continue; }
        l.names.append(name);
        l.ends.push(l.names.len);
        l.addrs.push(abs_addr(Val { off: s.value, sect: s.sect }));
    }
}

// assemble_line assembles one line of a buffer, its labels and comment
// taken off, at address 0, with its labels' addresses from collect_labels:
// for an editor that checks a line. A line with no instruction gives no
// bytes.
fn assemble_line(line: const u8[:], labels: Labels&) -> u8[>..], u8[>..] {
    reset_symbols();
    sect_base.clear();
    sect_base.push(0);
    for i in labels.addrs.len {
        let k = intern_sym(label_name(labels, i));
        let sy .= symtab.syms[k];
        sy.defined = true;
        sy.sect = 0;
        sy.value = labels.addrs[i];
    }
    cur_pass = 2;
    cur_obj = false;
    cur_pc = 0;
    cur_sect = 0;
    var out: u8[>..] = [];
    let body = trim(strip_comment(line));
    var start = 0;
    loop {
        var j = start;
        while j < body.len && is_name_byte(body[j]) { j += 1; }
        if j == start || j >= body.len || body[j] != ':' { break; }
        start = j + 1;
    }
    let w, has, err = assemble_word(body[start..]);
    if err.len > 0 { return out, err; }
    if has { put_word(out, w); }
    return out, err;
}

// The aliases and the vector-only mnemonics, which the instruction table
// does not list.
let EXTRA_MNEMONICS: const u8[:][67] = [
    "mov", "cmp", "cmn", "tst", "neg", "negs", "mvn", "ngc", "ngcs",
    "mul", "mneg", "smull", "umull", "smnegl", "umnegl",
    "lsl", "lsr", "asr", "ror",
    "ubfx", "sbfx", "bfxil", "ubfiz", "sbfiz", "bfi",
    "uxtb", "uxth", "sxtb", "sxth", "sxtw",
    "cset", "csetm", "cinc", "cinv", "cneg",
    "cmgt", "cmge", "cmhi", "cmhs", "cmeq", "cmtst", "addp", "smax", "umax", "smin", "umin",
    "smaxp", "umaxp", "sminp", "uminp", "fcmeq", "fcmge", "fcmgt", "faddp", "fmaxp", "fminp",
    "mla", "mls", "fmla", "fmls", "shl", "sshr", "ushr", "ssra", "usra", "addv", "smaxv",
];

let EXTRA_MNEMONICS2: const u8[:][23] = [
    "umaxv", "sminv", "uminv", "abs", "cnt", "not", "uzp1", "uzp2", "trn1", "trn2", "zip1", "zip2",
    "ext", "movi", "mvni", "dup", "umov", "smov", "ins", "ld1", "st1", "orn", "bic",
];

// The aliases and structure loads and stores of the extensions.
let EXTRA_MNEMONICS3: const u8[:][13] = [
    "bfc", "rev64", "cmpp", "ld2", "ld3", "ld4", "st2", "st3", "st4", "ld1r", "ld2r", "ld3r", "ld4r",
];

// mnemonics is every mnemonic the assembler takes, the b.<cond> branches
// among them, sorted, each once.
fn mnemonics() -> u8[..16][>..] {
    build_insns();
    var all: u8[..16][>..] = [];
    for ins in insns { all.push(ins.name); }
    for m in EXTRA_MNEMONICS { all.push(m); }
    for m in EXTRA_MNEMONICS2 { all.push(m); }
    for m in EXTRA_MNEMONICS3 { all.push(m); }
    simd_mnemonics(all);
    for c in COND_NAMES {
        var b: u8[..16] = "b.";
        b.append(c);
        all.push(b);
    }
    all.push("b.hs");
    all.push("b.lo");
    sort(all) { a, b => compare(a, b) < 0 };
    var out: u8[..16][>..] = [];
    for m in all {
        if out.len > 0 && out[out.len - 1] == m { continue; }
        out.push(m);
    }
    return out;
}

// is_mnemonic says whether the assembler takes s as a mnemonic.
fn is_mnemonic(s: const u8[:]) -> bool {
    for m in mnemonics() {
        if m == s { return true; }
    }
    return false;
}

// simd_mnemonics adds the Advanced SIMD tables' mnemonics, and the "2"
// of each that has one.
fn simd_mnemonics(all: u8[..16][>..]&) {
    fn add(name: const u8[:], two: bool) {
        var n: u8[..16] = [];
        n.append(name);
        all.push(n);
        if two {
            n.push('2');
            all.push(n);
        }
    }
    for &e in same3_table() { add(e.name, false); }
    for e in DIFF3 { add(e.name, true); }
    for e in EXTRA3 { add(e.name, false); }
    for &e in misc2_table() {
        add(e.name, e.kind == M2_NARROW || e.kind == M2_SHLL || e.kind == M2_FCVTN || e.kind == M2_FCVTL || e.kind == M2_FCVTXN ||
                    e.kind == M2_BFCVTN);
    }
    for e in ACROSS { add(e.name, false); }
    for e in SHIFTS { add(e.name, e.kind == SH_NARROW || e.kind == SH_LONG); }
    for e in ELEMS { add(e.name, e.kind == E_LONG); }
    for m in ["fcmla", "tbl", "tbx", "sxtl", "uxtl", "sxtl2", "uxtl2", "fmov"] { add(m, false); }
    for e in CRYPTO { add(e.name, false); }
}

fn put_word(out: u8[>..]&, w: u32) {
    out.push((w & 0xFF) as u8);
    out.push(((w >> 8) & 0xFF) as u8);
    out.push(((w >> 16) & 0xFF) as u8);
    out.push(((w >> 24) & 0xFF) as u8);
}
