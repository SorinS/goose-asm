// disasm: goose-ndisasm against nasm's ndisasm, end to end, and the library's
// disassembly_text. First the start-up: each command on a file of one byte
// (the process's start, and for goose-ndisasm the build of its decoding
// table from insns.dat). Then the code: by default the program bench.goose
// writes (BLOCKS labelled blocks of everyday x86-64 instructions, with data
// between) assembled by goose-asm's library, else --file's bytes. It times
// RUNS runs of each command (-b 64, the listing read from its standard
// output), the two alternating, and RUNS calls of disassembly_text in this process, whose
// table is built already; it prints the medians, and the bytes each
// disassembles a second.
//
//     goose build -O2 -o build/bench/disasm scripts/bench/disasm.goose
//     build/bench/disasm [--goose-ndisasm PATH] [--ndisasm PATH] [--runs N] [--blocks N] [--file FILE]
//
// goose-ndisasm is --goose-ndisasm, else bin/goose-ndisasm; ndisasm is
// --ndisasm, else $NDISASM, else ndisasm on the PATH.

import std;
import os;
import asm from "../..";
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;

let BODY: const u8[:][34] = [
    "mov rax, rbx", "add rax, 8", "sub rcx, rdx", "xor eax, eax", "mov ecx, COUNT",
    "lea rsi, [rbx+rcx*4+16]", "mov rdx, [rsp+8]", "mov [rbp-16], rax", "cmp rax, 0x100",
    "and r8, r9", "or r10d, 0x7f", "shl rax, 3", "sar rdx, 1", "imul rax, rbx, 12",
    "push rbx", "pop rbx", "inc dword [rax]", "dec r12", "test rax, rax", "movzx eax, byte [rsi]",
    "mov r8, 5", "neg rax", "not rcx", "mov eax, [rel table]", "lea rdi, [rel table+8]",
    "add qword [rsp+8], 0x20", "xchg rax, rbx", "cmovz eax, ebx", "setnz al", "bswap r9",
    "rep stosb", "lock xadd [rdi], rax", "mov eax, SIZE*2+1", "sub rsp, FRAME",
];

// program is bench.goose's program of the given number of blocks.
fn program(blocks: i64) -> u8[>..] {
    var w: u8[>..] = [];
    w.append("BITS 64\n%define COUNT 10\n%define FRAME 0x40\nSIZE equ 24\nglobal _start\n_start:\n");
    for b in blocks {
        format(w, "L", b, ":\n");
        for ins, i in BODY {
            format(w, "    ", ins, "\n");
            if i == 15 { format(w, "    jnz L", max(b - 1, 0), "\n"); }
        }
        format(w, "    jz L", min(b + 2, blocks - 1), "\n");
        format(w, "    call fn", b % 4, "\n");
        if b % 50 == 49 { format(w, "    align 16\nd", b, ": db \"block ", b, "\", 0\n    dq 1, 2, 3\n"); }
    }
    for f in 4 { format(w, "fn", f, ":\n    mov eax, 1\n    ret\n"); }
    w.append("table: dq 0, 1, 2, 3\n    resb 64\n");
    return w;
}

fn median(ts: f64[>..]&) -> f64 {
    sort(ts);
    return ts[ts.len / 2];
}

// ms writes seconds as milliseconds, to one decimal.
fn ms(out: u8[>..]&, s: f64) {
    format_flt(out, s * 1000.0, 1);
    out.append(" ms");
}

// mbs writes bytes a second as MB/s, to one decimal.
fn mbs(out: u8[>..]&, bytes: i64, s: f64) {
    format_flt(out, bytes / s / 1000000.0, 1);
    out.append(" MB/s");
}

fn count_lines(s: const u8[:]) -> i64 {
    var n = 0;
    for c in s { if c == '\n' { n++; } }
    return n;
}

fn main() {
    var gnd:    u8[>..] = [];
    var ndis:   u8[>..] = [];
    var file:   u8[>..] = [];
    var runs = 5;
    var blocks = 2000;
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        var v: u8[>..] = [];
        if k + 1 < arg_count() { arg(k + 1, v); }
        if a == "--goose-ndisasm" { gnd.clear(); gnd.append(v); k += 2; continue; }
        if a == "--ndisasm" { ndis.clear(); ndis.append(v); k += 2; continue; }
        if a == "--file" { file.clear(); file.append(v); k += 2; continue; }
        if a == "--runs" || a == "--blocks" {
            let n, ok = parse_int(v);
            if !ok || n < 1 { print(a, " takes a positive number"); exit(2); }
            if a == "--runs" { runs = n; } else { blocks = n; }
            k += 2;
            continue;
        }
        print("usage: disasm [--goose-ndisasm PATH] [--ndisasm PATH] [--runs N] [--blocks N] [--file FILE]");
        exit(2);
    }
    if gnd.len == 0 { gnd.append("bin/goose-ndisasm"); }
    if ndis.len == 0 { env("NDISASM", ndis); }
    if ndis.len == 0 {
        var e: i64 = 0;
        ndis.append(process::look_path("ndisasm", e));
        if e != 0 || ndis.len == 0 { print("ndisasm not found (--ndisasm PATH, or NDISASM)"); exit(2); }
    }
    if !file_exists(gnd) { print(gnd, " not found: make build, or --goose-ndisasm PATH"); exit(2); }

    var code: u8[>..] = [];
    var what: u8[>..] = [];
    if file.len > 0 {
        if !read_file(file, code) { print("cannot read ", file); exit(2); }
        format(what, file);
    } else {
        let src = program(blocks);
        let b, err = asm::assemble_program(src);
        if err.len > 0 { print("cannot assemble the program: ", err); exit(1); }
        code.append(b);
        format(what, "bench.goose's program of ", blocks, " blocks (", count_lines(src), " lines)");
    }

    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    var tmp: u8[>..] = [];
    format(tmp, base, "/goose-asm-bench-disasm-", random_seed() % 1000000000);
    if !make_dir(tmp) { print("cannot make ", tmp); exit(1); }
    let in_path = str(tmp, "/code.bin");
    let one_path = str(tmp, "/one.bin");
    write_file(in_path, code);
    write_file(one_path, [0x90 as u8][..]);

    var ver: u8[>..] = [];
    {
        var c = process::Cmd { .. };
        c.path.append(ndis);
        process::args(c, ["ndisasm", "-v"]);
        c.stderr = process::STDOUT;
        var e: i64 = 0;
        process::output(c, ver, e);
    }
    print("ndisasm: ", trim_end(ver), " (", ndis, ")");
    print("goose-ndisasm: ", gnd, "; ", runs, " runs each, medians");
    print("code: ", what, ", ", code.len, " bytes, -b 64");

    // cmd makes c the command line of the tool on a file (its listing read
    // from its standard output).
    fn cmd(c: process::Cmd&, tool: const u8[:], name: const u8[:], path: const u8[:]) {
        c.path.append(tool);
        process::args(c, [name, "-b", "64", path]);
        c.stderr = process::NULL;
    }
    // run_one runs a command, its output kept in out: its time.
    fn run_one(c: process::Cmd&, out: u8[>..]&) -> f64 {
        out.clear();
        var e: i64 = 0;
        let t0 = clock();
        let code = process::output(c, out, e);
        let t = clock() - t0;
        if code != 0 || e != 0 { print("FAIL ", c.path, " exits with ", code); exit(1); }
        return t;
    }

    // One run of each must succeed before any timing.
    var cn = process::Cmd { .. };
    var cg = process::Cmd { .. };
    cmd(cn, ndis, "ndisasm", in_path);
    cmd(cg, gnd, "goose-ndisasm", in_path);
    var nt: u8[>..] = [];
    var gt: u8[>..] = [];
    run_one(cn, nt);
    run_one(cg, gt);
    var lt: u8[>..] = [];
    asm::disassembly_text(lt, code, 64, 0, asm::DIS_LISTING);
    if lt != gt { print("FAIL goose-ndisasm's listing is not disassembly_text's"); exit(1); }
    var same = 0;
    let nl = split(nt, '\n');
    let gl = split(gt, '\n');
    for ln, i in gl { if i < nl.len && nl[i] == ln { same++; } }
    print("listing lines: ndisasm ", count_lines(nt), ", goose-ndisasm ", count_lines(gt), " (", same, " the same)");
    print("");

    // Start-up: a file of one byte.
    var sink: u8[>..] = [];
    {
        var c1 = process::Cmd { .. };
        var c2 = process::Cmd { .. };
        cmd(c1, ndis, "ndisasm", one_path);
        cmd(c2, gnd, "goose-ndisasm", one_path);
        var tn: f64[>..] = [];
        var tg: f64[>..] = [];
        for r in max(runs, 9) {
            tn.push(run_one(c1, sink));
            tg.push(run_one(c2, sink));
        }
        var line: u8[>..] = [];
        line.append("start-up (one byte): ndisasm ");
        ms(line, median(tn));
        line.append(", goose-ndisasm ");
        ms(line, median(tg));
        print(line);
    }
    var tn: f64[>..] = [];
    var tg: f64[>..] = [];
    var tl: f64[>..] = [];
    for r in runs {
        tn.push(run_one(cn, sink));
        tg.push(run_one(cg, sink));
    }
    for r in runs {
        var out: u8[>..] = [];
        let t0 = clock();
        asm::disassembly_text(out, code, 64, 0, asm::DIS_LISTING);
        tl.push(clock() - t0);
    }
    let mn = median(tn);
    let mg = median(tg);
    let ml = median(tl);
    print("");
    print("|   bytes |   ndisasm | goose-ndisasm | goose-ndisasm / ndisasm | disassembly_text |");
    print("|--------:|----------:|--------------:|------------------------:|-----------------:|");
    var row: u8[>..] = [];
    format(row, "| ", code.len, " | ");
    ms(row, mn);
    row.append(" (");
    mbs(row, code.len, mn);
    row.append(") | ");
    ms(row, mg);
    row.append(" (");
    mbs(row, code.len, mg);
    row.append(") | ");
    format_flt(row, mg / mn, 2);
    row.append(" | ");
    ms(row, ml);
    row.append(" (");
    mbs(row, code.len, ml);
    row.append(") |");
    print(row);
    delete_file(in_path);
    delete_file(one_path);
    delete_dir(tmp);
}
