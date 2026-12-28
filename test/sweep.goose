// The coverage sweep's lines: one concrete instruction for every
// GPR-integer form of the table. A helper of the tests (no main):
// difftest.goose assembles the lines with nasm and with goose-asm, and
// regression.goose holds them to the recorded ones.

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
    for fl in f.flags {
        if fl == "PSEUDO" { return out, false; }
    }
    out.append(f.mnemonic);
    for tok, i in f.operands {
        let s, ok = sample_operand(tok);
        if !ok { return out, false; }
        out.append(if i == 0 { " " } else { ", " });
        out.append(s);
    }
    return out, true;
}

// sweep_sources is every distinct sample_source line of the table, in table
// order, each followed by a newline.
fn sweep_sources() -> u8[>..] {
    var out:  u8[>..] = [];
    var keep: u8[>..] = []; // the lines seen, which seen's keys view
    var seen = dictionary<const u8[:], bool> {};
    for &f in asm::table() {
        let src, ok = sample_source(f);
        if !ok || seen.contains(src) { continue; }
        let k0 = keep.len;
        keep.append(src);
        seen.insert(keep[k0..], true);
        out.append(src);
        out.push('\n');
    }
    return out;
}
