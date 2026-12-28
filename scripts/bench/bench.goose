// bench: goose-asm against nasm -f bin, end to end, and goose-asm's library
// call. First the start-up alone: goose-asm -v (the process's start and the
// parse of insns.dat into its table) and nasm -v. Then for each size it
// writes a program, checks that goose-asm, nasm and assemble_program give the
// same bytes, and times RUNS runs of each command (start-up, assembly,
// writing the file), the two alternating, and RUNS calls of assemble_program
// in this process, whose table is built already; it prints the medians.
//
//     goose build -O2 -o build/bench/bench scripts/bench/bench.goose
//     build/bench/bench [--goose-asm PATH] [--nasm PATH] [--runs N] [--blocks N,N,...] [--inputs DIR]
//
// goose-asm is --goose-asm, else bin/goose-asm; nasm is --nasm, else $NASM,
// else nasm on the PATH. The programs are BLOCKS labelled blocks of everyday
// x86-64 instructions (registers, immediates, memory, RIP-relative data,
// prefixes, EQU and %define names), each with a short branch back, a near
// branch forward and a call, with data and an align every 50 blocks: 0
// blocks are 20 lines, 500 are 19,050 and 2,000 are 76,140. --inputs keeps
// each program in DIR as blocksN.asm.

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

// program writes the benchmark's program of the given number of blocks.
fn program(blocks: i64) -> u8[>..] {
    var w: u8[>..] = [];
    w.append("BITS 64\n%define COUNT 10\n%define FRAME 0x40\nSIZE equ 24\nglobal _start\n_start:\n");
    for b in blocks {
        format(w, "L", b, ":\n");
        for ins, i in BODY {
            format(w, "    ", ins, "\n");
            if i == 15 { format(w, "    jnz L", max(b - 1, 0), "\n"); } // short, back
        }
        format(w, "    jz L", min(b + 2, blocks - 1), "\n"); // near, forward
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

fn right(out: u8[>..]&, s: const u8[:], width: i64) {
    for k in max(width - s.len, 0) { out.push(' '); }
    out.append(s);
}

fn main() {
    var goose_asm: u8[>..] = [];
    var nasm:      u8[>..] = [];
    var runs = 5;
    var sizes:  i64[>..] = [];
    var inputs: u8[>..]  = [];
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        var v: u8[>..] = [];
        if k + 1 < arg_count() { arg(k + 1, v); }
        if a == "--goose-asm" { goose_asm.clear(); goose_asm.append(v); k += 2; continue; }
        if a == "--nasm" { nasm.clear(); nasm.append(v); k += 2; continue; }
        if a == "--runs" {
            let n, ok = parse_int(v);
            if !ok || n < 1 { print("--runs takes a positive number"); exit(2); }
            runs = n;
            k += 2;
            continue;
        }
        if a == "--inputs" { inputs.clear(); inputs.append(v); k += 2; continue; }
        if a == "--blocks" {
            for part in split(v, ',') {
                let n, ok = parse_int(part);
                if !ok || n < 0 { print("--blocks takes numbers, comma-separated"); exit(2); }
                sizes.push(n);
            }
            k += 2;
            continue;
        }
        print("usage: bench [--goose-asm PATH] [--nasm PATH] [--runs N] [--blocks N,N,...] [--inputs DIR]");
        exit(2);
    }
    if goose_asm.len == 0 { goose_asm.append("bin/goose-asm"); }
    if sizes.len == 0 { sizes.append([0, 500, 2000]); }
    if nasm.len == 0 { env("NASM", nasm); }
    if nasm.len == 0 {
        var e: i64 = 0;
        nasm.append(process::look_path("nasm", e));
        if e != 0 || nasm.len == 0 { print("nasm not found (--nasm PATH, or NASM)"); exit(2); }
    }
    if !file_exists(goose_asm) { print(goose_asm, " not found: make build, or --goose-asm PATH"); exit(2); }

    var ver: u8[>..] = [];
    {
        var c = process::Cmd { .. };
        c.path.append(nasm);
        process::args(c, ["nasm", "-v"]);
        var e: i64 = 0;
        process::output(c, ver, e);
    }
    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    var tmp: u8[>..] = [];
    format(tmp, base, "/goose-asm-bench-", random_seed() % 1000000000);
    if !make_dir(tmp) { print("cannot make ", tmp); exit(1); }
    let in_path = str(tmp, "/in.asm");
    let nasm_out = str(tmp, "/nasm.bin");
    let goose_out = str(tmp, "/goose.bin");

    print("nasm: ", trim_end(ver), " (", nasm, ")");
    print("goose-asm: ", goose_asm, "; ", runs, " runs each, medians");

    // Start-up alone: -v, which goose-asm answers once its table is built.
    {
        var cv = process::Cmd { .. };
        cv.path.append(goose_asm);
        process::args(cv, ["goose-asm", "-v"]);
        cv.stdout = process::NULL;
        var nv = process::Cmd { .. };
        nv.path.append(nasm);
        process::args(nv, ["nasm", "-v"]);
        nv.stdout = process::NULL;
        var tg: f64[>..] = [];
        var tn: f64[>..] = [];
        var e:  i64      = 0;
        for r in max(runs, 9) {
            let t0 = clock();
            process::run(cv, e);
            let t1 = clock();
            process::run(nv, e);
            let t2 = clock();
            tg.push(t1 - t0);
            tn.push(t2 - t1);
        }
        var line: u8[>..] = [];
        line.append("start-up (-v): goose-asm ");
        ms(line, median(tg));
        line.append(", nasm ");
        ms(line, median(tn));
        print(line);
    }
    print("");
    print("|  lines |   bytes |      nasm | goose-asm | goose-asm / nasm | assemble_program |");
    print("|-------:|--------:|----------:|----------:|-----------------:|-----------------:|");
    var failed = false;
    for blocks in sizes {
        let src = program(blocks);
        if !write_file(in_path, src) { print("cannot write ", in_path); exit(1); }
        if inputs.len > 0 { write_file(str(inputs, "/blocks", blocks, ".asm"), src); }
        let nlines = split(src, '\n').len - 1;

        var cn = process::Cmd { .. };
        cn.path.append(nasm);
        process::args(cn, ["nasm", "-f", "bin", "-o", nasm_out, in_path]);
        cn.stdout = process::NULL;
        cn.stderr = process::NULL;
        var cg = process::Cmd { .. };
        cg.path.append(goose_asm);
        process::args(cg, ["goose-asm", "-o", goose_out, in_path]);
        cg.stdout = process::NULL;
        cg.stderr = process::NULL;

        // One run of each, and the library, must agree before any timing.
        var e: i64 = 0;
        if process::run(cn, e) != 0 || e != 0 { print("nasm failed on ", blocks, " blocks"); exit(1); }
        if process::run(cg, e) != 0 || e != 0 { print("goose-asm failed on ", blocks, " blocks"); exit(1); }
        var want: u8[>..] = [];
        var got:  u8[>..] = [];
        read_file(nasm_out, want);
        read_file(goose_out, got);
        let lib, lerr = asm::assemble_program(src);
        if got != want || lib != want || lerr.len > 0 {
            print("FAIL ", blocks, " blocks: goose-asm and nasm give different bytes ", lerr);
            failed = true;
            continue;
        }

        var tn: f64[>..] = [];
        var tg: f64[>..] = [];
        var tl: f64[>..] = [];
        for r in runs {
            let t0 = clock();
            process::run(cg, e);
            let t1 = clock();
            process::run(cn, e);
            let t2 = clock();
            tg.push(t1 - t0);
            tn.push(t2 - t1);
        }
        for r in runs {
            let t0 = clock();
            let b, err = asm::assemble_program(src);
            tl.push(clock() - t0);
            assert(b.len == want.len);
        }
        let mn = median(tn);
        let mg = median(tg);
        let ml = median(tl);
        var row: u8[>..] = [];
        row.append("| ");
        right(row, str(nlines), 6);
        row.append(" | ");
        right(row, str(want.len), 7);
        row.append(" | ");
        var c1: u8[>..] = [];
        ms(c1, mn);
        right(row, c1, 9);
        row.append(" | ");
        var c2: u8[>..] = [];
        ms(c2, mg);
        right(row, c2, 9);
        row.append(" | ");
        var c3: u8[>..] = [];
        format_flt(c3, mg / mn, 2);
        c3.append("x");
        right(row, c3, 16);
        row.append(" | ");
        var c4: u8[>..] = [];
        ms(c4, ml);
        right(row, c4, 16);
        row.append(" |");
        print(row);
    }

    delete_file(in_path);
    delete_file(nasm_out);
    delete_file(goose_out);
    delete_dir(tmp);
    if failed { exit(1); }
}
