// The differential tests against nasm (nasm -f bin): fixed encodings,
// register and memory operands, two immediates, data and RIP-relative
// symbols, jumps, 32-bit mode, rep and lock prefixes, each group with its
// own pass rule; the coverage sweep over every GPR-integer form of the
// table; and the whole corpus of test/fixtures/expected.txt, every line and
// origin-0 program goose-asm assembles, against nasm, with each difference
// in a report.
//
//     goose run test/difftest.goose [-- [--nasm PATH] [--report FILE]]
//
// nasm is --nasm, else $NASM, else nasm on the PATH. Running nasm needs
// goose-sys's processes, which the package itself does not use.

import std;
import os;
import dictionary;
import asm from "..";
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import sweep;

var nasm: u8[>..];
var tmp:  u8[>..];         // our own directory, under TMPDIR
var failed = 0;
var report: u8[>..];       // every difference, for --report

fn fail(what: const u8[:]) {
    print("FAIL ", what);
    failed += 1;
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c, i in b {
        if i > 0 { out.push(' '); }
        format_int(out, c, 16, 2, '0');
    }
    return out;
}

// run_nasm assembles text (a whole file) with nasm -f bin: the bytes, and
// false when nasm rejected it.
fn run_nasm(text: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let in_path = str(tmp, "/in.asm");
    let out_path = str(tmp, "/out.bin");
    delete_file(out_path);
    if !write_file(in_path, text) { abort(str("cannot write ", in_path)); }
    var c = process::Cmd { .. };
    c.path.append(nasm);
    process::arg(c, "nasm");
    process::args(c, ["-f", "bin", "-i", str(tmp, "/"), "-o", out_path, in_path]);
    c.stdout = process::NULL;
    c.stderr = process::NULL;
    var e: i64 = 0;
    let code = process::run(c, e);
    if e != 0 { abort(str("cannot run ", nasm, ": ", sys::error_text(e))); }
    if code != 0 { return out, false; }
    if !read_file(out_path, out) { return out, false; }
    return out, true;
}

// nasm_assemble assembles one instruction (nasmAssemble, nasmBits32), and
// nasm_program a program (nasmProgram), in that mode.
fn nasm_assemble(src: const u8[:], bits: i64) -> u8[>..], bool {
    return run_nasm(str("BITS ", bits, "\n", src, "\n"));
}

fn nasm_program(src: const u8[:]) -> u8[>..], bool {
    return run_nasm(str("BITS 64\n", src, "\n"));
}

// strict checks each line against nasm, failing on a miss or a difference
// (Fixed, TwoImmediates, Mode32_HandCases, RepLockPrefix).
fn strict(name: const u8[:], insns: const u8[:][:], bits: i64) {
    var pass = 0;
    for src in insns {
        let want, ok = nasm_assemble(src, bits);
        if !ok {
            fail(str(name, ": nasm rejected ", asm::quoted(src)));
            continue;
        }
        let got, err = asm::assemble_mode(src, bits);
        if err.len > 0 { fail(str(name, ": ", err)); continue; }
        if got != want { fail(str(name, " ", asm::quoted(src), ": got ", hexs(got), ", nasm ", hexs(want))); continue; }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", insns.len, " match nasm");
}

// lenient logs misses and differences and fails only if nothing matched
// (RegOps, Mem).
fn lenient(name: const u8[:], insns: const u8[:][:]) {
    var pass = 0;
    var bad = 0;
    for src in insns {
        let want, ok = nasm_assemble(src, 64);
        if !ok {
            print("     SKIP  ", src, " (nasm rejected)");
            continue;
        }
        let got, err = asm::assemble(src);
        if err.len > 0 {
            print("     MISS  ", src, "  err: ", err);
            bad++;
        } else if got != want {
            print("     DIFF  ", src, "  got ", hexs(got), "  nasm ", hexs(want));
            bad++;
        } else {
            pass++;
        }
    }
    if pass == 0 { fail(str(name, ": no instruction matched nasm")); }
    else { print("ok   ", name, ": ", pass, " match nasm, ", bad, " miss/diff"); }
}

// programs checks programs against nasm, failing on any difference.
fn programs(name: const u8[:], progs: const u8[:][:], bits32: bool) {
    var pass = 0;
    for src, i in progs {
        let want, ok = run_nasm(str("BITS ", if bits32 { 32 } else { 64 }, "\n", src, "\n"));
        if !ok {
            print("     SKIP  ", name, " prog ", i, " (nasm rejected)");
            continue;
        }
        let got, err = asm::assemble_program(src);
        if err.len > 0 { fail(str(name, " prog ", i, ": ", err)); continue; }
        if got != want { fail(str(name, " prog ", i, ":\n       mine ", hexs(got), "\n       nasm ", hexs(want))); continue; }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", progs.len, " programs match nasm");
}

fn repeat(s: const u8[:], n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for k in n { out.append(s); }
    return out;
}

fn test_go_lists() {
    // Fixed encodings.
    strict("Fixed", ["nop", "ret", "leave", "int3", "syscall", "cpuid",
        "cwde", "cdqe", "cdq", "cqo", "cbw", "cwd",
        "clc", "stc", "cmc", "cld", "std", "cli", "sti",
        "hlt", "pause", "lfence", "sfence", "mfence",
        "rdtsc", "rdtscp", "wbinvd", "sahf", "lahf"], 64);
    // Register operands.
    lenient("RegOps", ["add rax, rbx", "sub rcx, rdx", "and r8, r9", "or rax, r15", "cmp rbx, rax",
        "xor eax, eax", "add eax, ebx", "mov rax, rbx", "mov eax, ebx",
        "add al, bl", "mov cl, dl", "xor r10b, r11b",
        "push rax", "push r12", "pop rbx", "pop r15",
        "inc rcx", "dec rdx", "not rax", "neg r8",
        "add eax, 10", "sub rax, 5", "and ecx, 0xff", "cmp rdx, 0x100",
        "shl rax, 1", "shr eax, 1", "sar rbx, 1"]);
    // Memory operands: ModRM, SIB, displacements, RIP, rsp/rbp/r12/r13.
    lenient("Mem", ["mov rax, [rbx]", "mov [rbx], rax", "mov rax, [rbx+8]", "mov rax, [rbx-8]",
        "mov rax, [rbx+0x100]", "mov rax, [rsp]", "mov rax, [rbp]", "mov rax, [r12]",
        "mov rax, [r13]", "mov rax, [rbx+rcx]", "mov rax, [rbx+rcx*4]",
        "mov rax, [rbx+rcx*4+8]", "mov rax, [rax+r8*8+0x10]", "mov rax, [r8+r9]",
        "mov rax, [0x1000]", "mov eax, [rbx]", "mov al, [rbx]",
        "lea rax, [rbx+rcx*2+4]",
        "add rax, [rbx]", "sub [rbx+8], rcx", "and ecx, [rdx]",
        "inc qword [rax]", "dec dword [rbx]", "neg byte [rcx]",
        "mov dword [rax], 1", "mov byte [rbx], 5", "add qword [rsp+8], 0x20"]);
    // Two immediates: ENTER's second, the nesting level.
    strict("TwoImmediates", ["enter 16, 3", "enter 0x20, 0", "enter 16, 35", "enter 0, 31", "enter 0xFFF, 1"], 64);
    // Data directives and RIP-relative symbols.
    programs("DataAndRel", [
        "  lea rsi, [rel arr]\n  mov rax, [rsi]\n  hlt\narr: dq 42, 43, 44\n",
        "  lea rdi, [rel msg]\n  mov al, [rdi]\n  ret\nmsg: db \"hi\", 0\n",
        "  mov eax, [rel val]\n  ret\nval: dd 0x12345678\n",
        "  lea rax, [rel tbl + 8]\n  ret\ntbl: dq 1, 2, 3\n",
        "  movzx rax, word [rel w]\n  ret\nw: dw 0xbeef\n"], false);
    // Jumps, with the 200-nop programs (rel32 forward, backward).
    let far_fwd = str("  jmp far_away\n", repeat("  nop\n", 200), "far_away:\n  ret");
    let far_back = str("back:\n", repeat("  nop\n", 200), "  jmp back");
    programs("Jumps", [
        "start:\n  xor eax, eax\n  inc eax\n  jmp start",
        "  jmp fwd\n  nop\n  nop\nfwd:\n  ret",
        "loop1:\n  dec rcx\n  jnz loop1\n  ret",
        "  cmp rax, rbx\n  je equal\n  mov rax, 1\n  ret\nequal:\n  xor eax, eax\n  ret",
        "  test rax, rax\n  jz done\n  call sub1\ndone:\n  ret\nsub1:\n  inc rax\n  ret",
        far_fwd, far_back], false);
    // 32-bit mode.
    strict("Mode32_HandCases", ["mov eax, ebx", "mov eax, 5", "mov eax, 0x12345678", "mov ecx, edx",
        "add eax, ebx", "add eax, [ebx]", "add eax, [ebx + ecx*4 + 8]", "sub esp, 0x10",
        "and eax, 0xff", "or ebx, ecx", "xor eax, eax", "cmp eax, ebx", "cmp dword [ebx], 0",
        "push eax", "push 0x10", "pop ebx", "lea edi, [ebx + 8]", "lea esi, [eax + ebx*2]",
        "inc ecx", "dec edx", "neg eax", "not ebx", "shl eax, 1", "shl eax, cl", "shr edx, 3",
        "sar eax, 5", "mov dword [eax], 1", "mov byte [eax], 0x7f", "mov word [eax], 0x1234",
        "mov ebx, [0x1000]", "test eax, eax", "imul eax, ebx", "ret", "nop", "int3", "leave", "cdq"], 32);
    // 32-bit programs: nasm gets another BITS 32 first (harmless).
    programs("Mode32_Program", [
        "BITS 32\nstart:\n  mov ecx, 3\nl1:\n  dec ecx\n  jnz l1\n  ret\n",
        "BITS 32\n  xor eax, eax\n  cmp eax, 1\n  je done\n  inc eax\ndone:\n  ret\n",
        "BITS 32\n  push ebp\n  mov ebp, esp\n  jmp over\n  nop\nover:\n  pop ebp\n  ret\n"], true);
    // rep and lock prefixes, in both modes.
    strict("RepLockPrefix 64", ["rep stosb", "rep stosd", "rep movsb", "rep movsd", "rep movsq",
        "repe cmpsb", "repne scasb", "repz cmpsd", "repnz scasd",
        "lock add qword [rax], 1", "lock xadd [rdi], rax",
        "lock cmpxchg [rsi], rbx", "lock inc dword [rax]"], 64);
    strict("RepLockPrefix 32", ["rep stosb", "rep stosd", "rep movsb", "rep movsd",
        "repe cmpsb", "repne scasb", "lock add dword [eax], 1",
        "lock xadd [edi], eax", "lock inc dword [eax]"], 32);
    // A prefixed instruction before a branch, which must count its prefix.
    programs("RepPrefixProgram", ["BITS 64\nstart:\n  mov rcx, 4\n  xor eax, eax\n  rep stosb\n  dec rbx\n  jnz start\n  ret\n"], false);
}

// The coverage sweep synthesizes a concrete instruction for every
// GPR-integer form in the table and assembles it with both the encoder and nasm,
// reporting the match rate and the most common gaps. nasm-rejected lines
// (e.g. 16-bit-only forms invalid in long mode) are excluded, not counted
// against us.
fn test_coverage_sweep() {
    var total = 0;
    var pass = 0;
    var miss = 0;
    var diff = 0;
    var nrej = 0;
    var diff_ex = 0;
    var keys: u8[>..] = [];   // the miss reasons, which miss_tok's keys view
    var miss_tok = dictionary<const u8[:], i64> {};
    let srcs = sweep_sources();
    for src in split(srcs, '\n') {
        if src.len == 0 { continue; }
        let want, nok = nasm_assemble(src, 64);
        if !nok {
            nrej++;
            continue;
        }
        total++;
        let got, err = asm::assemble(src);
        if err.len > 0 {
            miss++;
            var key: u8[>..] = [];
            let t = find(err, "unsupported code token \"");
            if t >= 0 {
                let rest = err[t + 24..];
                let q = find(rest, "\"");
                key.append("token:");
                key.append(rest[..q]);
            } else if find(err, "no matching") >= 0 {
                key.append("no-match");
            } else {
                key.append("other");
            }
            if !miss_tok.contains(key) {
                let k0 = keys.len;
                keys.append(key);
                miss_tok.insert(keys[k0..], 0);
            }
            let cnt = miss_tok.get(key);
            if cnt { cnt += 1; }
        } else if got != want {
            diff++;
            format(report, "DIFF sweep  ", src, "  got ", hexs(got), "  nasm ", hexs(want), "\n");
            if diff_ex < 15 {
                print("     DIFF  ", src, "  got ", hexs(got), "  nasm ", hexs(want));
                diff_ex++;
            }
        } else {
            pass++;
        }
    }
    var pct: u8[>..] = [];
    format_flt(pct, if total > 0 { 100.0 * pass / total } else { 0.0 }, 1);
    print("     coverage sweep: ", total, " GPR forms, ", pass, " match nasm (", pct, "%), ", miss, " miss, ", diff,
          " diff  [", nrej, " nasm-rejected, excluded]");
    format(report, "coverage sweep: ", total, " GPR forms, ", pass, " match nasm (", pct, "%), ", miss, " miss, ", diff,
           " diff  [", nrej, " nasm-rejected, excluded]\n");
    // The most common gaps, by count, ties by name.
    var top: Kv[>..] = [];
    miss_tok.each() { k, v => top.push(Kv { k, v }); };
    sort(top) { a, b => a.v > b.v || (a.v == b.v && compare(a.k, b.k) < 0) };
    for e, n in top {
        if n >= 15 { break; }
        var key: u8[>..] = [];
        key.append(e.k);
        while key.len < 22 { key.push(' '); }
        print("       miss ", key, " ", e.v);
    }
    // Regression floor: GPR-integer coverage and the (edge-case) diff count.
    // The remaining misses are deferred XOP/EVEX/APX encodings; the diffs are
    // known edge cases (nasm's small-imm-to-32-bit optimization, IRET default
    // size, system-instruction address-size prefixes).
    if pass < 870 { fail(str("coverage regressed: ", pass, " match nasm, want >= 870")); }
    if diff > 35 {
        // nasm's encoding of a handful of forms is version-dependent, so the
        // diff count is only a stable regression signal against a current
        // nasm. Modern nasm (3.x) emits the 1-byte CBW/CWDE for movsx ax,al /
        // movsx eax,ax, which the encoder matches, while older nasm (2.14 on
        // stock Ubuntu) emits the long 0f be / 0f bf MOVSX. Keep the coverage
        // floor unconditional, but skip the ceiling when nasm is old-style.
        let cwde, ok = nasm_assemble("movsx eax, ax", 64);
        if ok && cwde != [0x98 as u8] {
            print("     local nasm is old-style (movsx eax,ax -> ", hexs(cwde), ", not 98); skipping the ", diff,
                  "-diff ceiling as version noise, coverage floor still enforced");
        } else {
            fail(str("byte-diff count rose to ", diff, " (want <= 35) — encoder regression?"));
        }
    }
    if failed == 0 || pass >= 870 { print("ok   CoverageSweep"); }
}

// The corpus: every L64, L32 and origin-0 P and I record of the baseline
// whose result is bytes, against nasm. A record nasm rejects is counted, not
// compared. Differences are reported, not failures: they are goose-asm's
// known differences from nasm (README), and the report lists them for the
// nasm at hand.
fn test_corpus(fixture: const u8[:]) {
    var data: u8[>..] = [];
    if !read_file(fixture, data) {
        fail(str("cannot read ", fixture));
        return;
    }
    var n = 0;
    var same = 0;
    var rejected = 0;
    var differ = 0;
    var lines = split(data, '\n');
    var i = 0;
    while i < lines.len {
        let head = lines[i];
        i++;
        if head.len == 0 || head[0] == '#' { continue; }
        var first: const u8[:] = lines[i];
        while i < lines.len && lines[i] != "." { i++; }
        i++;
        let sp = find(head, " ");
        let kind = head[..sp];
        let rest = head[sp + 1..];
        if kind == "F" {
            // A file for %include, where nasm -i looks.
            let nsp = find(rest, " ");
            write_file(str(tmp, "/", unesc(rest[..nsp])), unesc(rest[nsp + 1..]));
            continue;
        }
        if !has_prefix_s(first, "= ") { continue; } // an error, or a hashed image
        var src:  u8[>..] = [];
        var text: u8[>..] = [];
        if kind == "L64" || kind == "L32" {
            src.append(unesc(rest));
            format(text, "BITS ", if kind == "L32" { 32 } else { 64 }, "\n", src, "\n");
        } else if kind == "P" || kind == "I" {
            let osp = find(rest, " ");
            if rest[..osp] != "0" { continue; }
            src.append(unesc(rest[osp + 1..]));
            format(text, "BITS 64\n", src, "\n");
        } else {
            continue;
        }
        n++;
        let want, ok = run_nasm(text);
        if !ok {
            rejected++;
            continue;
        }
        var got: u8[>..] = [];
        for k in 0..(first.len - 2) / 2 {
            got.push((ascii::hex_value(first[2 + 2 * k]) * 16 + ascii::hex_value(first[3 + 2 * k])) as u8);
        }
        if got == want {
            same++;
        } else {
            differ++;
            format(report, "DIFF ", kind, " ", asm::quoted(src), "\n     got  ", hexs(got), "\n     nasm ", hexs(want), "\n");
        }
    }
    print("ok   corpus: ", n, " lines and programs goose-asm assembles; nasm rejects ", rejected, "; of the rest ", same,
          " match nasm and ", differ, " differ (in the report)");
    format(report, "corpus: ", n, " assembled by goose-asm, ", rejected, " rejected by nasm, ", same, " match, ", differ, " differ\n");
}

// A miss reason and its count, for the sweep's top list.
struct Kv { k: const u8[:], v: i64 }

fn has_prefix_s(s: const u8[:], p: const u8[:]) -> bool { s.len >= p.len && s[..p.len] == p }

fn unesc(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i < s.len {
        let c = s[i];
        if c != '\\' || i + 1 >= s.len {
            out.push(c);
            i++;
            continue;
        }
        let d = s[i + 1];
        if d == 'n' { out.push('\n'); i += 2; }
        else if d == 't' { out.push('\t'); i += 2; }
        else if d == 'r' { out.push('\r'); i += 2; }
        else if d == '\\' { out.push('\\'); i += 2; }
        else if d == 'x' && i + 3 < s.len {
            out.push((ascii::hex_value(s[i + 2]) * 16 + ascii::hex_value(s[i + 3])) as u8);
            i += 4;
        } else {
            out.push(c);
            i++;
        }
    }
    return out;
}

fn main() {
    var report_path: u8[>..] = [];
    var fixture:     u8[>..] = [];
    fixture.append("test/fixtures/expected.txt");
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        if a == "--nasm" && k + 1 < arg_count() { k++; arg(k, nasm); }
        else if a == "--report" && k + 1 < arg_count() { k++; arg(k, report_path); }
        else if a == "--fixture" && k + 1 < arg_count() { k++; fixture.clear(); arg(k, fixture); }
        else { print("usage: difftest [--nasm PATH] [--report FILE] [--fixture FILE]"); exit(2); }
        k++;
    }
    if nasm.len == 0 { env("NASM", nasm); }
    if nasm.len == 0 {
        var e: i64 = 0;
        nasm.append(process::look_path("nasm", e));
        if e != 0 || nasm.len == 0 {
            print("SKIP difftest: nasm not found (--nasm PATH, or NASM)");
            exit(0);
        }
    }
    // The version, in the report and on the screen.
    var ver: u8[>..] = [];
    {
        var c = process::Cmd { .. };
        c.path.append(nasm);
        process::args(c, ["nasm", "-v"]);
        var e: i64 = 0;
        process::output(c, ver, e);
    }
    print("nasm: ", nasm, ": ", trim_end(ver));
    format(report, "# goose-asm difftest: ", trim_end(ver), "\n");

    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    format(tmp, base, "/goose-asm-difftest-", random_seed() % 1000000000);
    if !make_dir(tmp) { abort(str("cannot make ", tmp)); }

    test_go_lists();
    test_coverage_sweep();
    test_corpus(fixture);

    // Our own directory, and what is in it.
    var names: u8[>..] = [];
    list_dir(tmp, names);
    for nm in split(names, '\n') { if nm.len > 0 { delete_file(str(tmp, "/", nm)); } }
    delete_dir(tmp);

    if report_path.len > 0 {
        if !write_file(report_path, report) { print("cannot write ", report_path); }
        else { print("report: ", report_path); }
    }
    if failed > 0 {
        print(failed, " FAILED");
        exit(1);
    }
    print("difftest: all passed");
}
