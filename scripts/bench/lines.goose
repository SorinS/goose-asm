// lines: goose-asm's single-line calls, timed in this process: the time
// per line of assemble_mode, assemble_line and assemble_line_with on
// everyday 64-bit instructions, and of the line calls on lines that name
// labels and constants of a 1,200-name buffer. Each figure is the median of
// 9 runs of REPS rounds over the lines (after a round that reads the
// mnemonics' forms); with REPS below 50, one run.
//
//     build/bench/lines [CALL [REPS [FILE]]]
//
// CALL is one of
//     mode     assemble_mode, the everyday lines (FILE's lines instead: one
//              per line, "32 " or "16 " in front for that mode)
//     line     assemble_line, no labels
//     with     assemble_line_with, a small buffer's symbols
//     withN0   assemble_line_with, the 1,200-name buffer's, the everyday lines
//     lineN0   assemble_line, its labels, the everyday lines
//     withN    assemble_line_with, its names, lines that use them
//     lineN    assemble_line, its labels, lines that use them
//     dump, dumpwith, dumpline   each line's result (= hex, or E error) from
//              assemble_mode, assemble_line_with (withN's) or assemble_line
//              (lineN's), for comparing versions
// and without one, all of the timed ones. REPS is 2000 by default; 0 runs
// the first round only and prints the checksum, for an instruction count
// to subtract (valgrind's callgrind on Linux, /usr/bin/time -l on macOS).
// The program uses nothing newer than goose-asm 0.2.0's calls, so the same
// file times that version (built in its tree at scripts/bench/lines.goose).
import std;
import os;
import asm from "../..";

let EVERYDAY: const u8[:][40] = [
    "mov rax, rbx", "add rax, 8", "sub rcx, rdx", "xor eax, eax", "mov ecx, 10",
    "lea rsi, [rbx+rcx*4+16]", "mov rdx, [rsp+8]", "mov [rbp-16], rax", "cmp rax, 0x100",
    "and r8, r9", "or r10d, 0x7f", "shl rax, 3", "sar rdx, 1", "imul rax, rbx, 12",
    "push rbx", "pop rbx", "inc dword [rax]", "dec r12", "test rax, rax", "movzx eax, byte [rsi]",
    "mov r8, 5", "neg rax", "not rcx", "add qword [rsp+8], 0x20", "xchg rax, rbx",
    "cmovz eax, ebx", "setnz al", "bswap r9", "rep stosb", "lock xadd [rdi], rax",
    "mov eax, 49", "sub rsp, 0x40", "ret", "nop", "syscall",
    "movdqu xmm0, [rsi]", "paddd xmm1, xmm2", "vpaddd ymm1, ymm2, ymm3", "vmovdqu ymm0, [rdi+32]", "call rax",
];

// The lines that name the buffer's labels (all of them) and constants (the
// last six).
let NAMED: const u8[:][16] = [
    "lea rsi, [rel lbl10]", "call lbl500", "jmp lbl3", "mov rax, [rel lbl999+8]", "jz lbl77", "lea rdi, [rel lbl4]",
    "call lbl900", "jnz lbl1", "mov rcx, [rel lbl20]", "push qword [rel lbl30]",
    "mov eax, C5", "cmp eax, C3", "add rsp, C9", "mov edx, C100", "sub ecx, C7", "mov r8d, C150",
];

fn hex(out: u8[>..]&, b: const u8[:]) {
    let digits = "0123456789abcdef";
    for c in b {
        out.push(digits[(c >> 4) as i64]);
        out.push(digits[(c & 15) as i64]);
    }
}

// buffer writes the 1,200-name buffer: 200 constants, 1,000 labels.
fn buffer(buf: u8[>..]&) {
    for k in 200 { format(buf, "C", k, " equ ", k * 3, "\n"); }
    for k in 1000 { format(buf, "lbl", k, ":\n    nop\n"); }
}

// timed runs a call over its lines REPS times a run and prints the median
// time per line.
fn timed(call: const u8[:], reps: i64, file: const u8[:]) {
    var text:  u8[>..]          = [];
    var lines: const u8[:][>..] = [];
    var modes: i64[>..]         = [];
    let named = call == "withN" || call == "lineN";
    if file.len > 0 && !named {
        if !read_file(file, text) {
            print("cannot read ", file);
            exit(2);
        }
        for l in split(text, '\n') {
            if l.len == 0 { continue; }
            if asm::has_prefix(l, "32 ") { lines.push(l[3..]); modes.push(32); }
            else if asm::has_prefix(l, "16 ") { lines.push(l[3..]); modes.push(16); }
            else { lines.push(l); modes.push(64); }
        }
    } else if named {
        let n = if call == "withN" { 16 } else { 10 };
        for l in NAMED[..n] { lines.push(l); modes.push(64); }
    } else {
        for l in EVERYDAY { lines.push(l); modes.push(64); }
    }
    var syms = asm::Symbols { .. };
    var lsyms = asm::Symbols { .. };
    var buf: u8[>..] = [];
    if call == "with" {
        asm::collect_symbols(syms, "table: dq 0, 1\nCOUNT equ 10\nfn1:\n ret\n");
    } else {
        buffer(buf);
        asm::collect_symbols(syms, buf);
        asm::collect_labels(lsyms, buf);
    }
    var sink = 0;
    fn round() {
        if call == "mode" {
            for l, i in lines {
                let b, e = asm::assemble_mode(l, modes[i]);
                sink += b.len + e.len;
            }
        } else if call == "line" {
            for l in lines {
                let b, e = asm::assemble_line(l, null);
                sink += b.len + e.len;
            }
        } else if call == "lineN" || call == "lineN0" {
            for l in lines {
                let b, e = asm::assemble_line(l, lsyms.labels);
                sink += b.len + e.len;
            }
        } else {
            for l, i in lines {
                let b, e = asm::assemble_line_with(l, syms, modes[i]);
                sink += b.len + e.len;
            }
        }
    }
    round();
    if reps == 0 {
        print(call, ": checksum ", sink, " (", lines.len, " lines)");
        return;
    }
    var ts: f64[>..] = [];
    let runs = if reps >= 50 { 9 } else { 1 };
    for r in runs {
        let t0 = time_ns();
        for k in reps { round(); }
        let t1 = time_ns();
        ts.push((t1 - t0) / (reps * lines.len) as f64);
    }
    sort(ts);
    var o: u8[>..] = [];
    format(o, call, ": ");
    format_flt(o, ts[ts.len / 2], 1);
    o.append(" ns per line, median of ");
    format(o, runs, " (fastest ");
    format_flt(o, ts[0], 1);
    format(o, "; ", lines.len, " lines x ", reps, "; checksum ", sink, ")");
    print(o);
}

// dump prints each line's result from one call, for comparing versions.
fn dump(call: const u8[:]) {
    var syms = asm::Symbols { .. };
    var lsyms = asm::Symbols { .. };
    var buf: u8[>..] = [];
    buffer(buf);
    asm::collect_symbols(syms, buf);
    asm::collect_labels(lsyms, buf);
    var out: u8[>..] = [];
    fn result(b: const u8[:], e: const u8[:]) {
        if e.len > 0 {
            format(out, "E ", e, "\n");
        } else {
            out.append("= ");
            hex(out, b);
            out.push('\n');
        }
    }
    if call == "dump" {
        for l in EVERYDAY {
            let b, e = asm::assemble_mode(l, 64);
            result(b, e);
        }
    }
    for l in NAMED {
        if call == "dumpwith" {
            let b, e = asm::assemble_line_with(l, syms, 64);
            result(b, e);
        } else if call == "dumpline" {
            let b, e = asm::assemble_line(l, lsyms.labels);
            result(b, e);
        }
    }
    print(out);
}

fn main() {
    var call: u8[>..] = [];
    var reps = 2000;
    var file: u8[>..] = [];
    if arg_count() > 1 { arg(1, call); }
    if arg_count() > 2 {
        var a: u8[>..] = [];
        arg(2, a);
        let n, ok = parse_int(a);
        if !ok || n < 0 {
            print("REPS is a number");
            exit(2);
        }
        reps = n;
    }
    if arg_count() > 3 { arg(3, file); }
    if call == "dump" || call == "dumpwith" || call == "dumpline" {
        dump(call);
        return;
    }
    if call.len > 0 {
        timed(call, reps, file);
        return;
    }
    let all: const u8[:][7] = ["mode", "line", "with", "withN0", "lineN0", "withN", "lineN"];
    for c in all { timed(c, reps, file); }
}
