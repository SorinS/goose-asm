// goose-ndisasm: disassemble x86 machine code, as nasm's ndisasm does,
// with goose-asm's disassembler (the asm package's disassemble).
//
//     goose-ndisasm [-b 16|32|64] [-u] [-o origin] [-e skip] [--labels | --source] file
//
// The output is ndisasm's: each instruction's address, its bytes and its
// text in NASM's syntax, a byte no instruction explains as data (db, or a
// prefix's name). -b gives the mode (16 by default, as ndisasm's; -u is -b
// 32), -o the address the first byte has, -e how many bytes of the file to
// skip first. --labels writes a label before each instruction a branch in
// the code goes to, and the branches name it; --source writes a program to
// assemble instead (BITS, ORG, the labels and the instructions; a branch or
// a RIP-relative operand going outside the code is written from $), which
// goose-asm -f bin (or nasm) assembles back to the same bytes. A file of
// "-" is standard input.

import std;
import os;
import asm from "..";

fn usage() {
    write_stderr("""
        usage: goose-ndisasm [-b 16|32|64] [-u] [-o origin] [-e skip] [--labels | --source] file
          -b bits     the mode: 16 (the default, as ndisasm's), 32 or 64
          -u          32-bit mode (-b 32)
          -o origin   the address of the first byte (decimal, 0x hex, or nasm's other spellings)
          -e skip     skip that many bytes of the file first
          --labels    a label before each instruction a branch in the code goes to, named by the branches
          --source    a program to assemble back to the same bytes (BITS, ORG, labels, instructions)
          -v          print the version
          -h          print this

        """);
}

fn fatal(msg: const u8[:]) {
    write_stderr(str("goose-ndisasm: ", msg, "\n"));
    exit(1);
}

// number reads a number as nasm's readnum does (0x10, 10h, $10, 0b101 …).
fn number(s: const u8[:], what: const u8[:]) -> i64 {
    let v, ok = asm::read_number(s);
    if !ok { fatal(str("`", s, "' is not a number for ", what)); }
    return v;
}

fn main() {
    var file: u8[>..] = [];
    var bits = 16;
    var origin: i64 = 0;
    var skip: i64 = 0;
    var how = asm::DIS_LISTING;
    let args = args();
    var k = 1;
    while k < args.len {
        let a = args[k];
        k++;
        if a.len < 2 || a[0] != '-' {
            if file.len > 0 { fatal("more than one filename specified"); }
            file.append(a);
            continue;
        }
        if a == "--labels" { how = asm::DIS_LABELS; continue; }
        if a == "--source" { how = asm::DIS_SOURCE; continue; }
        if a == "-h" || a == "--help" { usage(); exit(0); }
        if a == "-v" || a == "--version" {
            print("goose-ndisasm version ", asm::VERSION, " (the asm package of goose-asm; instruction table from NASM's insns.dat)");
            exit(0);
        }
        if a == "-u" { bits = 32; continue; }
        let flag = a[..2];
        if flag == "-b" || flag == "-o" || flag == "-e" {
            var v: const u8[:] = a[2..];
            if v.len == 0 {
                if k >= args.len { fatal(str("`", flag, "' requires an argument")); }
                v = args[k];
                k++;
            }
            if flag == "-b" {
                bits = number(v, "-b");
                if bits != 16 && bits != 32 && bits != 64 { fatal("argument to `-b' should be 16, 32 or 64"); }
            } else if flag == "-o" {
                origin = number(v, "-o");
            } else {
                skip = number(v, "-e");
                if skip < 0 { fatal("argument to `-e' should be positive"); }
            }
            continue;
        }
        fatal(str("unrecognised option `", a, "'"));
    }
    if file.len == 0 {
        usage();
        exit(1);
    }
    var data: u8[>..] = [];
    if file == "-" { read_stdin(data); }
    else if !read_file(file, data) { fatal(str("unable to open `", file, "'")); }
    let start = if skip < data.len { skip } else { data.len };
    var out: u8[>..] = [];
    asm::disassembly_text(out, data[start..], bits, origin, how);
    write_stdout(out);
}
