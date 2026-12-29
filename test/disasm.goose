// The disassembler's tests: byte sequences against the text ndisasm (or,
// where ndisasm is wrong, the right text) gives them; and the round trip:
// every line of the coverage sweep assembled, disassembled (as a program,
// DIS_SOURCE) and assembled again to the same bytes, in 64-bit mode, in
// 32-bit mode where the line assembles there, and the 16-bit sweep's lines
// in 16-bit mode.
//
//     goose run test/disasm.goose [-- -v]      (-v: every failure, not the first 40)

import std;
import os;
import asm from "..";
import sweep;

var failed = 0;
var shown = 0;
var verbose = false;

fn fail(what: const u8[:]) {
    failed++;
    if verbose || shown < 40 {
        print("FAIL ", what);
        shown++;
    }
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c, i in b {
        if i > 0 { out.push(' '); }
        format_int(out, c, 16, 2, '0');
    }
    return out;
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i + 1 < s.len {
        if s[i] == ' ' { i++; continue; }
        let v, ok = asm::parse_int(s[i..i + 2], 16, 16);
        if !ok { abort(str("bad hex ", s)); }
        out.push(v as! u8);
        i += 2;
    }
    return out;
}

// A Case is bytes, a mode, and the text they disassemble to.
struct Case { mode: i64, hex: const u8[:], text: const u8[:] }

let cases: const Case[49] = [
    Case { 64, "6bc3f6", "imul eax,ebx,0xfffffffffffffff6" },
    Case { 64, "48c7c0ffffffff", "mov rax,0xffffffffffffffff" },
    Case { 64, "48b88967452301000000", "mov rax,0x123456789" },
    Case { 64, "6aff", "push qword 0xffffffffffffffff" },
    Case { 64, "8000ff", "add byte [rax],0xff" },
    Case { 64, "c3", "retq" },
    Case { 64, "ca0400", "retf word 0x4" },
    Case { 64, "eb00", "jmp 0x2" },
    Case { 64, "e900000000", "jmp 0x5" },
    Case { 64, "e97b000000", "jmp 0x80" },
    Case { 64, "e900010000", "jmp 0x105" },
    Case { 64, "8a042578563412", "mov al,[abs 0x12345678]" },
    Case { 64, "8b40ff", "mov eax,[rax-0x1]" },
    Case { 64, "8b05faffffff", "mov eax,[rel 0x0]" },
    Case { 64, "648b00", "mov eax,[fs:rax]" },
    Case { 64, "64a4", "fs movsb" },
    Case { 64, "2e74fd", "cs jz 0x0" },
    Case { 64, "c8080001", "enter word 0x8,byte 0x1" },
    Case { 64, "c4e3714ac290", "vblendvps xmm0,xmm1,xmm2,xmm9" },
    Case { 64, "6690", "o16 nop" },
    Case { 64, "f390", "pause" },
    Case { 64, "4891", "xchg rax,rcx" },
    Case { 64, "e410", "in al,byte 0x10" },
    Case { 64, "440f22c0", "mov cr8,rax" },
    Case { 64, "0fc2ca01", "cmpltps xmm1,xmm2" },
    Case { 64, "c5e8c2cb1f", "vcmptrue_usps xmm1,xmm2,xmm3" },
    Case { 64, "62f16cd9584810", "vaddps zmm1{k1}{z},zmm2,dword [rax+0x40]{1to16}" },
    Case { 64, "62f16c7858cb", "vaddps zmm1,zmm2,zmm3,{rz-sae}" },
    Case { 64, "62f17f496f06", "vmovdqu8 zmm0{k1},zword [rsi]" },
    Case { 64, "c4e269900488", "vpgatherdd xmm0,dword [rax+xmm1*4],xmm2" },
    Case { 64, "d8c3", "fadd st3" },
    Case { 64, "dcc3", "fadd st3,st0" },
    Case { 64, "f3a5", "rep movsd" },
    Case { 64, "f00100", "lock add [rax],eax" },
    Case { 64, "f30f1efa", "endbr64" },
    Case { 64, "c4e1f96ec0", "vmovq xmm0,rax" },
    Case { 64, "62f1fd086ec0", "{evex} vmovq xmm0,rax" },
    Case { 64, "c4e17858c1", "{vex3} vaddps xmm0,xmm0,xmm1" },
    Case { 64, "0f", "db 0x0f" },
    Case { 32, "c5d858c1", "vaddps xmm0,xmm4,xmm1" },
    Case { 32, "c4", "db 0xc4" },
    Case { 32, "66e90000", "jmp word 0x4" },
    Case { 32, "8b4508", "mov eax,[ebp+0x8]" },
    Case { 32, "678b00", "mov eax,[bx+si]" },
    Case { 16, "8b4604", "mov ax,[bp+0x4]" },
    Case { 16, "8b1e3412", "mov bx,[0x1234]" },
    Case { 16, "66b878563412", "mov eax,0x12345678" },
    Case { 16, "ea00007c00", "jmp word 0x7c:word 0x0" },
    Case { 16, "cd10", "int byte 0x10" },
];

// Source cases: as disassemble_source writes them, for a program.
let source_cases: const Case[5] = [
    Case { 64, "e900000000", "jmp near $+0x5" },
    Case { 64, "eb00", "jmp $+0x2" },
    Case { 32, "66e90000", "jmp word near $+0x4" },
    Case { 64, "8b05faffffff", "mov eax,[rel $+0x0]" },
    Case { 64, "488d044503000000", "lea rax,[nosplit rax*2+0x3]" },
];

fn test_cases() {
    var pass = 0;
    for &c in cases {
        let b = unhex(c.hex);
        let d = asm::disassemble(b, c.mode, 0);
        var got: u8[>..] = [];
        got.append(d.text);
        if got != c.text || d.len != b.len {
            fail(str("bits ", c.mode, " ", c.hex, ": got ", asm::quoted(got), " (", d.len, " bytes), want ", asm::quoted(c.text)));
            continue;
        }
        pass++;
    }
    print("ok   disasm: ", pass, " of ", cases.len, " byte sequences give their text");
    var spass = 0;
    for &c in source_cases {
        let b = unhex(c.hex);
        let d = asm::disassemble_source(b, c.mode, 0, []);
        var got: u8[>..] = [];
        got.append(d.text);
        if got != c.text {
            fail(str("source bits ", c.mode, " ", c.hex, ": got ", asm::quoted(got), ", want ", asm::quoted(c.text)));
            continue;
        }
        spass++;
    }
    print("ok   disasm: ", spass, " of ", source_cases.len, " byte sequences give their text for a program");
}

// round_trip disassembles bytes (an image at 0) as a program and assembles
// the program: "" when it gives the bytes again, else what went wrong.
fn round_trip(b: const u8[:], mode: i64) -> u8[>..] {
    var src: u8[>..] = [];
    asm::disassembly_text(src, b, mode, 0, asm::DIS_SOURCE);
    if str_contains_s(src, "    db 0x") { return str("not decoded:\n", src); }
    let got, err = asm::assemble_program(src);
    if err.len > 0 { return str("assembling the disassembly: ", err, "\n", src); }
    if got != b { return str("assembled again: ", hexs(got), "\n", src); }
    return "";
}

fn str_contains_s(s: const u8[:], t: const u8[:]) -> bool { asm::str_contains(s, t) }

var others = 0;     // lines whose bytes are another instruction's (nasm_other)

// test_sweep round-trips every line of the coverage sweep in a mode (a
// line that does not assemble there is skipped).
fn test_sweep(mode: i64) {
    var sw = Sweep { .. };
    build_sweep(sw);
    var n = 0;
    var pass = 0;
    for &e in sw.entries {
        let text = sweep_text(sw, e);
        var b: u8[>..] = [];
        if e.prog {
            if mode != 64 { continue; }
            let pb, err = asm::assemble_program(text);
            if err.len > 0 { continue; }
            b.append(pb);
        } else {
            let lb, err = asm::assemble_mode(text, mode);
            if err.len > 0 { continue; }
            b.append(lb);
        }
        if b.len == 0 { continue; }
        n++;
        let why = round_trip(b, mode);
        if why.len > 0 {
            if nasm_other(text, b).len > 0 { others++; continue; }
            fail(str("bits ", mode, " ", asm::quoted(text), " (", hexs(b), "): ", why));
            continue;
        }
        pass++;
    }
    print("ok   disasm: coverage sweep in ", mode, "-bit mode: ", pass, " of ", n, " lines assembled, disassembled and assembled again to the same bytes");
}

// sample16 is a 16-bit operand for an operand type (as the difftest's
// 16-bit sweep writes them), false for none.
fn sample16(o: const u8[:]) -> const u8[:], bool {
    if o == "reg8" || o == "rm8" { return "bl", true; }
    if o == "reg16" || o == "rm16" { return "cx", true; }
    if o == "reg32" || o == "rm32" { return "ecx", true; }
    if o == "mem" { return "[bx+si]", true; }
    if o == "mem8" { return "byte [bx+si+4]", true; }
    if o == "mem16" { return "word [bp+di]", true; }
    if o == "mem32" { return "dword [bx]", true; }
    if o == "imm" || o == "imm8" || o == "sbyteword16" || o == "sbytedword32" { return "7", true; }
    if o == "imm16" { return "0x100", true; }
    if o == "imm32" { return "0x12345", true; }
    if o == "unity" { return "1", true; }
    if o == "reg_al" { return "al", true; }
    if o == "reg_ax" { return "ax", true; }
    if o == "reg_eax" { return "eax", true; }
    if o == "reg_cl" { return "cl", true; }
    if o == "reg_cx" { return "cx", true; }
    if o == "reg_ecx" { return "ecx", true; }
    if o == "reg_dx" { return "dx", true; }
    return "", false;
}

// test_sweep16 round-trips the 16-bit sweep's lines in 16-bit mode.
fn test_sweep16() {
    var n = 0;
    var pass = 0;
    var seen = dictionary<const u8[:], bool> {};
    var lines: u8[][>..] = [];
    for &f in asm::table() {
        if f.operands.len > 3 || asm::flags_have(f.flags, "PSEUDO") { continue; }
        var line: u8[>..] = [];
        line.append(f.mnemonic);
        var ok = true;
        for o0, i in f.operands {
            let s, good = sample16(asm::strip_mods(o0));
            if !good { ok = false; break; }
            line.append(if i == 0 { " " } else { ", " });
            line.append(s);
        }
        if ok { lines.push(copy(line)); }
    }
    for line in lines {
        if seen.get(line) { continue; }
        seen.insert(line, true);
        let b, err = asm::assemble_mode(line, 16);
        if err.len > 0 || b.len == 0 { continue; }
        n++;
        let why = round_trip(b, 16);
        if why.len > 0 {
            if nasm_other(line, b).len > 0 { others++; continue; }
            fail(str("bits 16 ", asm::quoted(line), " (", hexs(b), "): ", why));
            continue;
        }
        pass++;
    }
    print("ok   disasm: 16-bit sweep: ", pass, " of ", n, " lines assembled, disassembled and assembled again to the same bytes");
}

// test_whole disassembles the 64-bit sweep's lines as one program (their
// bytes back to back: branches between them become labels, others go
// from $) and assembles it again: the same bytes.
fn test_whole() {
    var sw = Sweep { .. };
    build_sweep(sw);
    var all: u8[>..] = [];
    var n = 0;
    for &e in sw.entries {
        if e.prog { continue; }
        let text = sweep_text(sw, e);
        let b, err = asm::assemble_mode(text, 64);
        if err.len > 0 || b.len == 0 || nasm_other(text, b).len > 0 { continue; }
        all.append(b);
        n++;
    }
    var src: u8[>..] = [];
    asm::disassembly_text(src, all, 64, 0x401000, asm::DIS_SOURCE);
    let got, err = asm::assemble_program(src);
    if err.len > 0 || got != all {
        var at = 0;
        while at < got.len && at < all.len && got[at] == all[at] { at++; }
        fail(str("whole: the sweep's ", n, " lines as one program assemble again to other bytes (from byte ", at, ") ", err));
        return;
    }
    var data = 0;
    for ln in split(src, '\n') { if asm::has_prefix(ln, "    db ") { data++; if verbose { print(ln); } } }
    print("ok   disasm: the 64-bit sweep's ", n, " lines as one program (", all.len, " bytes) disassembled and assembled again to the same bytes; ",
          data, " as data");
}

fn main() {
    for a in args() { if a == "-v" { verbose = true; } }
    test_cases();
    test_sweep(64);
    test_sweep(32);
    test_sweep16();
    test_whole();
    let nf, sk = asm::dis_form_count();
    print("ok   disasm: ", others, " lines are nasm's encodings of other instructions (nasm_other)");
    if failed > 0 {
        print("disasm: ", failed, " FAILED");
        exit(1);
    }
    print("disasm: all passed (", nf, " decoding forms)");
}
