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
import arm64.disasm;
import arm64.disasm_neon;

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
// bytes.
fn assemble(src: const u8[:]) -> u8[>..], u8[>..] {
    reset_symbols();
    cur_pass = 2;
    cur_obj = false;
    cur_pc = 0;
    cur_sect = 0;
    var out: u8[>..] = [];
    let w, has, err = assemble_word(src);
    if err.len > 0 { return out, err; }
    if has { put_word(out, w); }
    return out, err;
}

fn put_word(out: u8[>..]&, w: u32) {
    out.push((w & 0xFF) as u8);
    out.push(((w >> 8) & 0xFF) as u8);
    out.push(((w >> 16) & 0xFF) as u8);
    out.push(((w >> 24) & 0xFF) as u8);
}
