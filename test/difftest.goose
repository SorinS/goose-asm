// The differential tests against nasm (nasm -f bin): fixed encodings,
// register and memory operands, two immediates, data and RIP-relative
// symbols, jumps, 32-bit mode, rep and lock prefixes, each group with its
// own pass rule; the coverage sweep over every GPR-integer form of the
// table; and the whole corpus of test/fixtures/expected.txt, every line and
// origin-0 program goose-asm assembles, against nasm, with each difference
// in a report.
//
//     goose run test/difftest.goose [-- [--nasm PATH] [--report FILE] [--objects]]
//
// --objects leaves out the differential tests' groups and the coverage
// sweep: the corpus, its objects (ELF64, Mach-O, COFF) and DWARF only. nasm
// is --nasm, else $NASM, else nasm on the PATH. Running nasm needs
// goose-sys's processes, which the package itself does not use.

import std;
import os;
import dictionary;
import asm from "..";
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import sweep;

var nasm: u8[>..];
var nasm_major = 0;        // nasm's major version: the SIMD groups are strict from 3 on
var tmp:  u8[>..];         // our own directory, under TMPDIR
var failed = 0;
var report: u8[>..];       // every difference, for --report

fn fail(what: const u8[:]) {
    print("FAIL ", what);
    failed += 1;
}

// hexs is bytes in hex, the first 256 of them and their count after that.
fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c, i in b {
        if i == 256 {
            format(out, " … (", b.len, " bytes)");
            break;
        }
        if i > 0 { out.push(' '); }
        format_int(out, c, 16, 2, '0');
    }
    return out;
}

// NasmCache keeps nasm's results by input: the corpus asks for many inputs
// twice (a line alone and as a program of that line).
root struct NasmCache {
    keys:  u8[>..]                       = [],
    outs:  u8[>..]                       = [],
    index: dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {},
    meta:  i64[>..]                      = [], // per entry: ok, where its bytes start, their length
}

var nasm_cache = NasmCache { .. };

// run_nasm assembles text (a whole file) with nasm -f bin: the bytes, and
// false when nasm rejected it.
fn run_nasm(text: const u8[:]) -> u8[>..], bool {
    let hit = nasm_cache.index.get(text);
    if hit {
        let m = hit * 3;
        var cached: u8[>..] = [];
        cached.append(nasm_cache.outs[nasm_cache.meta[m + 1]..nasm_cache.meta[m + 1] + nasm_cache.meta[m + 2]]);
        return cached, nasm_cache.meta[m] == 1;
    }
    let out, ok = run_nasm_uncached(text);
    let k0 = nasm_cache.keys.len;
    nasm_cache.keys.append(text);
    nasm_cache.index.insert(nasm_cache.keys[k0..], nasm_cache.meta.len / 3);
    nasm_cache.meta.push(if ok { 1 } else { 0 });
    nasm_cache.meta.push(nasm_cache.outs.len);
    nasm_cache.meta.push(out.len);
    nasm_cache.outs.append(out);
    return out, ok;
}

fn run_nasm_uncached(text: const u8[:]) -> u8[>..], bool {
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

// run_nasm_obj assembles text as t.asm (nasm's object files name their
// input) with nasm -f fmt, and with -l: the output, the listing, and
// false when nasm rejected it.
fn run_nasm_obj(text: const u8[:], fmt: const u8[:]) -> u8[>..], u8[>..], bool {
    var out: u8[>..] = [];
    var lst: u8[>..] = [];
    delete_file(str(tmp, "/out.o"));
    if !write_file(str(tmp, "/t.asm"), text) { abort("cannot write t.asm"); }
    var c = process::Cmd { .. };
    c.path.append(nasm);
    c.dir.append(tmp);
    process::arg(c, "nasm");
    // A COFF object holds the time and the input's name unless nasm is told
    // --reproducible, which nasm 3 knows; for an older one both are taken
    // out of its object (goose-asm's is made reproducible).
    let coff = fmt == "win64" || fmt == "win32";
    if coff && nasm_major >= 3 { process::arg(c, "--reproducible"); }
    process::args(c, ["-f", fmt, "-o", "out.o", "-l", "out.lst", "t.asm"]);
    c.stdout = process::NULL;
    c.stderr = process::NULL;
    var e: i64 = 0;
    let code = process::run(c, e);
    if e != 0 { abort(str("cannot run ", nasm, ": ", sys::error_text(e))); }
    if code != 0 { return out, lst, false; }
    if !read_file(str(tmp, "/out.o"), out) { return out, lst, false; }
    read_file(str(tmp, "/out.lst"), lst);
    if coff && nasm_major < 3 && out.len >= 20 {
        for i in 4..8 { out[i] = 0; }
        var sympos: i64 = 0;
        for i in 4 { sympos |= (out[8 + i] as i64) << (8 * i); }
        for i in sympos + 18..sympos + 36 { if i < out.len { out[i] = 0; } }
    }
    return out, lst, true;
}

// bytes_record writes bytes as the baseline records them: "= hex" up to
// 1 KiB, else "h length fnv".
fn bytes_record(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if b.len <= 1024 {
        out.append("= ");
        for c in b { format_int(out, c, 16, 2, '0'); }
        return out;
    }
    var h: u64 = 14695981039346656037;
    for c in b { h = (h ^ c) * 1099511628211; }
    format(out, "h ", b.len, " ");
    format_uint(out, h, 16, 16, '0');
    return out;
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

// simd_strict is strict for the SIMD groups with nasm 3 and later, whose
// instruction table goose-asm reads. An older nasm does not know many of
// these instructions and encodes some of the rest otherwise (its own bugs,
// fixed since, and size prefixes it did not leave out): against it the
// lines it refuses and the differences are recorded in the report, as
// what that nasm does, and do not fail.
fn simd_strict(name: const u8[:], insns: const u8[:][:], bits: i64) {
    if nasm_major >= 3 {
        strict(name, insns, bits);
        return;
    }
    var pass = 0;
    var refused = 0;
    var differ = 0;
    for src in insns {
        let want, ok = nasm_assemble(src, bits);
        if !ok {
            refused++;
            format(report, "OLD ", name, " ", asm::quoted(src), "  (nasm refuses)\n");
            continue;
        }
        let got, err = asm::assemble_mode(src, bits);
        if err.len > 0 { fail(str(name, ": ", err)); continue; }
        if got != want {
            differ++;
            format(report, "OLD ", name, " ", asm::quoted(src), "  got ", hexs(got), "  nasm ", hexs(want), "\n");
            continue;
        }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", insns.len, " match nasm; this nasm refuses ", refused, " and encodes ", differ,
          " otherwise (in the report)");
}

// simd_rejects is rejects with nasm 3 and later; against an older nasm the
// lines it takes are recorded.
fn simd_rejects(name: const u8[:], insns: const u8[:][:], bits: i64) {
    if nasm_major >= 3 {
        rejects(name, insns, bits);
        return;
    }
    var pass = 0;
    for src in insns {
        let want, ok = nasm_assemble(src, bits);
        let got, err = asm::assemble_mode(src, bits);
        if err.len == 0 { fail(str(name, ": goose-asm takes ", asm::quoted(src), " (", hexs(got), ")")); continue; }
        if ok {
            format(report, "OLD ", name, " ", asm::quoted(src), "  nasm takes it: ", hexs(want), "\n");
            continue;
        }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", insns.len, " refused by both; the rest this nasm takes (in the report)");
}

// simd_programs is programs with nasm 3 and later; against an older nasm
// the differences are recorded.
fn simd_programs(name: const u8[:], progs: const u8[:][:]) {
    if nasm_major >= 3 {
        programs(name, progs, false);
        return;
    }
    var pass = 0;
    for src, i in progs {
        let want, ok = run_nasm(str("BITS 64\n", src, "\n"));
        if !ok {
            format(report, "OLD ", name, " prog ", i, "  (nasm refuses)\n");
            continue;
        }
        let got, err = asm::assemble_program(src);
        if err.len > 0 { fail(str(name, " prog ", i, ": ", err)); continue; }
        if got != want {
            format(report, "OLD ", name, " prog ", i, "  got ", hexs(got), "  nasm ", hexs(want), "\n");
            continue;
        }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", progs.len, " programs match nasm; the rest are in the report");
}

// rejects checks that nasm and goose-asm both refuse each line: the
// combinations nasm reports as errors must be errors here too.
fn rejects(name: const u8[:], insns: const u8[:][:], bits: i64) {
    var pass = 0;
    for src in insns {
        let want, ok = nasm_assemble(src, bits);
        if ok {
            fail(str(name, ": nasm takes ", asm::quoted(src), " (", hexs(want), ")"));
            continue;
        }
        let got, err = asm::assemble_mode(src, bits);
        if err.len == 0 {
            fail(str(name, ": goose-asm takes ", asm::quoted(src), " (", hexs(got), "), which nasm refuses"));
            continue;
        }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", insns.len, " refused by both");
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
    // The legacy-encoded SIMD instructions: SSE to SSE4.2, MMX, AES-NI,
    // PCLMULQDQ, SHA, GFNI, CRC32, POPCNT, LZCNT, ADX; registers 8-15, SIB
    // and displacements, mandatory prefixes before REX, a fixed byte after
    // the ModRM (the CMPccPS and PCLMUL aliases).
    simd_strict("LegacySIMD", ["aesenc xmm8, [r9+rcx*4+0x10]", "aesdeclast xmm1, xmm15", "aeskeygenassist xmm2, xmm3, 0x1b",
        "aesimc xmm9, [rax]", "pclmulqdq xmm9, [rax], 0x11", "pclmulhqhqdq xmm1, xmm2", "sha1rnds4 xmm1, xmm2, 3",
        "sha256rnds2 xmm1, [rsp+8]", "sha256rnds2 xmm1, xmm2, xmm0", "sha256msg1 xmm8, xmm9", "sha1nexte xmm3, [r12]",
        "gf2p8affineinvqb xmm1, xmm2, 0x10", "gf2p8mulb xmm10, [rbp]", "crc32 r8d, byte [r9]", "crc32 rax, qword [rbx]",
        "crc32 eax, word [eax]", "popcnt r10, [rax+rbx*8]", "lzcnt ax, bx", "adcx r9, [rax]", "adox eax, ecx",
        "pshufb xmm12, xmm13", "palignr mm1, mm2, 3", "palignr xmm1, xmm2, 15", "pinsrq xmm1, rax, 1",
        "pextrd [rax], xmm2, 1", "movq rax, mm1", "movq xmm8, r9", "movd mm1, [rax]", "cvtsi2sd xmm1, qword [rax]",
        "cvttsd2si r8, xmm9", "ptest xmm1, xmm2", "pcmpistri xmm1, [rax], 0x0c", "movntdqa xmm1, [rax]",
        "maskmovdqu xmm1, xmm2", "cmpltps xmm1, xmm2", "cmpneqsd xmm9, [rax+8]", "cmpps xmm1, xmm2, 7",
        "addpd xmm0, qword [rax]", "blendvps xmm1, xmm2, xmm0", "pshufd xmm0, xmm1, 300", "movq2dq xmm0, mm1",
        "extrq xmm1, 4, 8", "insertq xmm1, xmm2", "movntsd [rax], xmm1", "ldmxcsr [rax]", "emms"], 64);
    simd_strict("LegacySIMD 32", ["addps xmm1, [eax]", "aesenc xmm7, xmm6", "pshufb mm1, [ebx+ecx*4]", "crc32 eax, byte [esi]",
        "movd xmm0, eax", "pextrw eax, xmm1, 2", "pclmulqdq xmm0, [esp+4], 1", "sha256msg2 xmm1, xmm2"], 32);
    simd_rejects("LegacySIMD refused", ["addps xmm16, xmm1", "addps ymm0, ymm1", "addps xmm0, [rax+xmm1*4]", "pshufb mm8, mm1",
        "addps xmm0{k1}, xmm1", "paddb mm1, xmm2", "crc32 eax, xmm1", "aesenc xmm1, ymm2", "movq xmm0, mm1",
        "addps xmm0, dword [rax]"], 64);
    simd_rejects("LegacySIMD 32 refused", ["addps xmm8, xmm1", "movq xmm0, rax"], 32);
    // VEX and XOP: AVX, AVX2, FMA, F16C, BMI1/2 (with RORX, SARX, SHLX,
    // SHRX), VAES, VPCLMULQDQ, GFNI, the {vex} forms nasm needs a prefix
    // for (AVX-VNNI, AVX-IFMA, AVX-NE-CONVERT, AVX-VNNI-INT8/INT16), SHA512,
    // SM3, SM4, CMPccXADD, the mask instructions, AMX, XOP, FMA4, TBM, LWP:
    // both vector lengths, registers 8-15 in each field (the two- or
    // three-byte prefix), VSIB with and without a base, /is4, {vex2} and
    // {vex3}.
    simd_strict("VEX", [
        "vaddps xmm0, xmm1, xmm2", "vaddps ymm8, ymm9, ymm10", "vaddps ymm0, ymm1, ymm10", "vaddps xmm1, xmm9, xmm3",
        "vaddpd xmm0, xmm1, [r9+r10*8+0x80]", "vmulsd xmm0, xmm1, qword [rax]", "vmovaps xmm0, xmm8",
        "vmovaps xmm8, xmm0", "vmovdqu ymm3, [rsp+0x20]", "vpshufb ymm1, ymm2, [rbp]", "vpermq ymm1, ymm2, 0x1b",
        "vperm2i128 ymm1, ymm2, ymm3, 0x31", "vinserti128 ymm1, ymm2, xmm3, 1", "vextracti128 xmm1, ymm2, 1",
        "vpbroadcastd ymm1, xmm2", "vbroadcastss ymm1, [rax]", "vpsllvq ymm1, ymm2, ymm3", "vpsrldq ymm1, ymm2, 4",
        "vfmadd132pd ymm1, ymm2, [rax]", "vfnmsub231ss xmm9, xmm10, xmm11", "vfmaddsub213ps ymm1, ymm2, ymm3",
        "vcvtph2ps ymm1, [rax]", "vcvtps2ph [rax], ymm2, 0", "vblendvpd ymm1, ymm2, ymm3, ymm4",
        "vpblendvb xmm8, xmm9, xmm10, xmm11", "vgatherdpd ymm1, [rax+xmm2*8], ymm3",
        "vgatherqps xmm1, [rax+ymm2*4], xmm3", "vpgatherdd xmm1, [xmm2*4], xmm3",
        "vpgatherdq ymm9, [r13+xmm10*2], ymm11", "vpgatherqq xmm1, [rbp+xmm2], xmm3",
        "vgatherdps ymm1, [rax+ymm9*4+0x10], ymm3", "vaesenc xmm1, xmm2, [rax]", "vaesdeclast ymm8, ymm9, ymm10",
        "vpclmulqdq xmm1, xmm2, xmm3, 0x00", "vpclmullqhqdq ymm1, ymm2, ymm3", "vgf2p8affineqb ymm1, ymm2, ymm3, 7",
        "andn r9, r10, [r11]", "bextr eax, ebx, ecx", "blsr r8, r9", "bzhi eax, [rax], ecx", "mulx r8, r9, r10",
        "pdep eax, ebx, ecx", "pext rax, rbx, [rcx]", "rorx r8d, r9d, 31", "rolx eax, ebx, 1", "sarx rax, rbx, rcx",
        "shlx eax, ecx", "shrx r9d, [rax], r10d", "{vex} vpdpbusd ymm1, ymm2, ymm3",
        "{vex} vpdpwssds xmm1, xmm2, [rax]", "{vex} vpmadd52luq ymm1, ymm2, ymm3", "{vex} vcvtneps2bf16 xmm1, ymm2",
        "{vex} vpdpbssd xmm1, xmm2, xmm3", "{vex} vpdpwsud ymm1, ymm2, ymm3", "vbcstnesh2ps ymm1, [rax]",
        "vsha512msg1 ymm1, xmm2", "vsm3msg1 xmm1, xmm2, xmm3", "vsm4key4 ymm1, ymm2, ymm3",
        "{vex2} vaddps xmm8, xmm1, xmm2", "{vex3} vaddps xmm0, xmm1, xmm2", "{vex3} andn eax, ebx, ecx",
        "vpdpbusd {vex} xmm0, xmm1, xmm2", "cmpbexadd [rax], ecx, edx", "cmpzxadd [rbx+8], r9, r10",
        "vldmxcsr [rax]", "vzeroupper", "kmovw k1, [rax]", "kmovq rax, k3", "kandnd k1, k2, k3",
        "kshiftlq k1, k2, 63", "kunpckbw k1, k2, k3", "kortestw k1, k2", "ldtilecfg [rax]",
        "tileloadd tmm1, [rax+rbx*4]", "tdpbssd tmm1, tmm2, tmm3", "tilestored [r9+r10], tmm7", "tilezero tmm3",
        "vpcmov xmm1, xmm2, xmm3, xmm4", "vpcmov ymm1, ymm2, [rax], ymm4", "vpcmov xmm1, xmm2, xmm3, [rax]",
        "vprotb xmm1, xmm2, 3", "vprotd xmm1, [rax], xmm3", "vpcomb xmm1, xmm2, xmm3, 5", "vfrczps ymm1, [rax]",
        "vpmacsdd xmm1, xmm2, xmm3, xmm4", "vfmaddps ymm1, ymm2, ymm3, [rax]", "vfmaddsd xmm1, xmm2, [rax], xmm4",
        "blcfill r9, [rax]", "bextr eax, ebx, 0x1234", "llwpcb rax", "lwpins eax, ecx, 0x12345678"], 64);
    simd_strict("VEX 32", ["vaddps xmm0, xmm1, xmm2", "vaddps ymm7, ymm6, [eax+ecx*4+8]", "vgatherdps xmm1, [eax+xmm2*4], xmm3",
        "andn eax, ebx, ecx", "vfmadd231ps xmm1, xmm2, xmm3", "vpermq ymm1, ymm2, 1", "rorx eax, ebx, 3", "kmovd k1, eax",
        "vpcmov xmm1, xmm2, xmm3, xmm4"], 32);
    simd_rejects("VEX refused", ["{vex2} vaddps xmm0, xmm1, xmm8", "{vex} vaddps xmm0{k1}, xmm1, xmm2",
        "vgatherdps xmm0, [rax+ymm1*4], xmm2", "vblendvps xmm1, xmm2, xmm3, ymm4", "andn eax, ebx, rcx",
        "vaddps xmm0, ymm1, ymm2", "vgatherdps xmm0, [rax], xmm2", "{vex} vaddps xmm0, xmm1, xmm16",
        "vpcmov xmm1, xmm2, xmm3, xmm16", "vaddps xmm0, xmm1, oword [rax]{1to4}", "vaddps xmm0, xmm1, ah"], 64);
    simd_rejects("VEX 32 refused", ["vaddps xmm0, xmm1, xmm8", "andn eax, ebx, r8d"], 32);
    simd_programs("VEX RIP", [
        "  vmovdqa ymm0, [rel data]\n  vpaddd ymm1, ymm0, [rel data + 32]\n  vpgatherdd xmm2, [rax+xmm3*4], xmm4\n  ret\ndata: dq 1, 2, 3, 4, 5, 6, 7, 8\n",
        "  vaddps xmm0, xmm1, [rel v]\n  vfmadd231ps xmm0, xmm1, [rel v]\n  vpcmov xmm1, xmm2, [rel v], xmm4\n  ret\nv: dd 1, 2, 3, 4\n",
        "  tileloadd tmm1, [rax+rbx*4]\n  andn eax, ebx, [rel w]\n  rorx eax, [rel w], 3\n  ret\nw: dd 7\n",
        "  {vex} vpdpbusd xmm0, xmm1, [rel q]\n  vbroadcastsd ymm1, [rel q]\n  ret\nq: dq 9\n"]);
    // EVEX: AVX-512 and AVX10.2 in all three vector lengths, registers
    // 16-31 in each field, masking and zeroing, broadcasts of 16-, 32- and
    // 64-bit elements, embedded rounding and SAE (where nasm writes them),
    // disp8*N on both sides of its boundaries for full, half, scalar,
    // tuple and mem tuple types, VSIB gathers and scatters with indexes
    // 16-31, register sets, {evex}.
    simd_strict("EVEX", [
        "vaddps zmm0, zmm1, zmm2", "vaddps xmm16, xmm17, xmm18", "vaddps ymm16, ymm1, ymm31",
        "vaddps zmm31, zmm30, zmm29", "vaddps xmm0{k1}, xmm1, xmm2", "vaddps ymm0{k7}{z}, ymm1, ymm2",
        "vaddps zmm0 {z}{k3}, zmm1, zmm2", "vaddps zmm0, zmm1, [rax]{1to16}",
        "vaddps ymm0, ymm1, dword [rax+4]{1to8}", "vaddpd xmm0, xmm1, [rax+8]{1to2}",
        "vaddpd zmm0{k1}{z}, zmm1, qword [rax]{1to8}", "vaddph zmm0, zmm1, [rax]{1to32}",
        "vaddps zmm0, zmm1, zmm2, {rn-sae}", "vaddps zmm0, zmm1, zmm2, {rd-sae}",
        "vaddps zmm0, zmm1, zmm2, {ru-sae}", "vaddps zmm0, zmm1, zmm2, {rz-sae}",
        "vaddsd xmm0, xmm1, xmm2, {rz-sae}", "vcmpps k1, zmm2, zmm3, {sae}, 7",
        "vcmpps k1{k2}, zmm2, [rax]{1to16}, 0", "vmaxps zmm0, zmm1, zmm2, {sae}",
        "vcvtsi2ss xmm0, xmm1, eax, {rn-sae}", "vcvtsi2sd xmm0, xmm1, rax, {ru-sae}",
        "vcvtusi2sd xmm0, xmm1, rax, {rz-sae}", "vcvttss2si eax, xmm1, {sae}", "vcvtps2ph [rax], zmm18, {sae}, 4",
        "vaddps zmm0, zmm1, [rax+0x1fc0]", "vaddps zmm0, zmm1, [rax+0x2000]", "vaddps zmm0, zmm1, [rax-0x2000]",
        "vaddps zmm0, zmm1, [rax-0x2040]", "vaddps zmm0, zmm1, [rax+0x41]", "vaddps ymm0, ymm1, [rax+0xfe0]",
        "vaddps xmm16, xmm1, [rax+0x7f0]", "vaddps zmm0, zmm1, [rax+0x1fc]{1to16}",
        "vaddps zmm0, zmm1, [rax+0x200]{1to16}", "vmovss xmm0{k1}, [rax+0x1fc]", "vmovsd xmm0, [rax+0x3f8]",
        "vmovsd xmm0, [rax+0x400]", "vpbroadcastd zmm0, [rax+0x1fc]", "vbroadcasti32x4 zmm0, [rax+0x7f0]",
        "vmovddup ymm0, [rax+0xfe0]", "vmovddup xmm0, [rax+0x3f8]", "vpmovzxbd zmm0, [rax+0x7f0]",
        "vpgatherdd zmm0{k1}, [rax+zmm1*4]", "vpgatherdd xmm0{k1}, [rax+xmm17*4+0x100]",
        "vgatherqpd zmm9{k2}, [r9+zmm25*8+8]", "vpscatterdd [rax+zmm1*4]{k1}, zmm2",
        "vscatterqps [r10+zmm30*4-0x200]{k3}, ymm17", "vgatherpf0dps [rax+zmm1*4]{k1}",
        "vpcmpd k1{k2}, zmm3, zmm4, 5", "vpcmpeqb k5, zmm6, zmm7", "vpternlogd zmm0, zmm1, zmm2, 0x96",
        "vpermt2d zmm0{k1}, zmm1, zmm2", "vpdpbusd zmm0, zmm1, zmm2", "vpdpbusd xmm0, xmm1, xmm2",
        "vp2intersectd k2, zmm1, zmm2", "v4fmaddps zmm0, zmm4+3, [rax]", "vpopcntb zmm0, zmm1",
        "vpshldvq zmm0, zmm1, [rax]{1to8}", "vgf2p8affineqb zmm0, zmm1, zmm2, 1", "vaesenc zmm0, zmm1, zmm2",
        "vpclmulqdq zmm0, zmm1, zmm2, 0x11", "vcvtne2ps2bf16 zmm0, zmm1, zmm2",
        "vfmadd231ph zmm0{k1}, zmm1, zmm2, {rn-sae}", "vaddsh xmm0, xmm1, [rax+0xfe]", "vcvtph2pd zmm0, [rax]{1to8}",
        "vminmaxps zmm0, zmm1, zmm2, 3", "vcvt2ph2bf8 zmm0, zmm1, zmm2", "{evex} vaddps xmm0, xmm1, xmm2",
        "{evex} vpdpbusd xmm0, xmm1, xmm2", "vpmovm2b zmm0, k1", "vpmovb2m k1, zmm2", "vmovdqu8 zmm0{k1}{z}, [rax]",
        "vmovdqu64 [rax]{k1}, zmm2", "vextracti64x4 ymm0{k1}{z}, zmm1, 1", "vcompressps [rax+0x40]{k1}, zmm2",
        "vexpandpd zmm0{k1}{z}, [rax+0x40]", "vfpclassps k1, [rax]{1to16}, 0x10", "vrndscaleps zmm0, zmm1, {sae}, 4",
        "vgetmantpd zmm0{k1}, [rax+0x80]{1to8}, 3", "vmovw xmm0, ax", "vpgatherdd zmm0, [rax+zmm1*4]",
        "vaddps zmm0, zmm1, zmm2, {rn-sae}, {rz-sae}", "vaddps zmm0, zmm1, [rax]{1to16}{1to16}"], 64);
    simd_strict("EVEX 32", ["vaddps zmm0, zmm1, zmm2", "vaddps zmm0{k1}{z}, zmm1, [eax+0x40]", "vaddps zmm7, zmm6, [ecx]{1to16}",
        "vpgatherdd zmm0{k1}, [eax+zmm1*4]", "vaddps zmm0, zmm1, zmm2, {rz-sae}"], 32);
    simd_rejects("EVEX refused", ["vaddps xmm0, xmm1, xmm2{k1}", "vaddps zmm0{k0}, zmm1, zmm2",
        "vaddps zmm0, zmm1, qword [rax]{1to16}", "vaddps zmm0, zmm1, [rax]{1to8}", "vaddps zmm0, zmm1, zmm2{1to16}",
        "vaddps ymm0, ymm1, ymm2, {rn-sae}", "vaddps zmm0, zmm1, [rax], {rn-sae}", "vaddps zmm0, zmm1, zmm2, {sae}",
        "vmaxps zmm0, zmm1, zmm2, {rn-sae}", "vmovaps [rax]{k1}{z}, zmm1", "vpgatherdd zmm0{k1}, [rax+ymm1*4]",
        "vaddps zmm0{k1}{k2}, zmm1, zmm2", "vcmpps k1{z}, zmm2, zmm3, 0", "vcvtph2pd xmm0, [rax]{1to2}"], 64);
    simd_rejects("EVEX 32 refused", ["vaddps zmm8, zmm1, zmm2", "vaddps zmm0, zmm16, zmm2"], 32);
    simd_programs("EVEX RIP", [
        "  vaddps zmm0{k1}{z}, zmm1, [rel v]\n  vaddps zmm0, zmm1, [rel v]{1to16}\n  vmovdqu64 [rel v]{k2}, zmm31\n  ret\nv: dq 1, 2, 3, 4, 5, 6, 7, 8\n",
        "  vpbroadcastq zmm25, [rel q]\n  vcvtph2ps zmm1, [rel q]\n  vfmadd231ph zmm0, zmm1, [rel q]{1to32}\n  ret\nq: dq 9\n"]);
    // The x87 register operands (with nasm's "to") and the segment,
    // control and debug registers, in both modes.
    simd_strict("x87 and system registers", ["fadd st1", "fadd to st1", "fadd st0, st3", "fadd st3, st0", "faddp st2",
        "fxch st4", "fxch", "fld st1", "fstp st7", "fcmovb st0, st2", "fucomip st0, st1", "fmul to st2", "fdivr st5, st0",
        "fld tword [rax]", "fstp tword [r9+8]", "fsave [r9+64]", "fstsw ax", "mov ax, cs", "mov eax, ds", "mov rax, es",
        "mov cs, ax", "mov fs, rax", "mov word [rax], ss", "mov gs, word [rbx]", "push fs", "pop gs", "mov rax, cr0",
        "mov cr3, rax", "mov rax, cr8", "mov cr8, r9", "mov r10, dr7", "mov dr0, rax", "lldt ax", "sldt [rax]", "str ecx",
        "ltr word [rax]", "cmpxchg16b [rax]"], 64);
    simd_strict("x87 and system registers 32", ["mov eax, cr8", "mov cr8, eax", "mov eax, cr0", "mov ax, ds",
        "mov eax, ds", "mov ds, ax", "push es", "pop ds", "push cs", "mov eax, dr7", "fadd to st1", "fsave [ebx+8]"], 32);
    simd_rejects("x87 and system registers refused", ["fadd to eax", "push es", "mov ecx, cr2", "fadd st8"],
        64);
    // A prefixed instruction before a branch, which must count its prefix.
    programs("RepPrefixProgram", ["BITS 64\nstart:\n  mov rcx, 4\n  xor eax, eax\n  rep stosb\n  dec rbx\n  jnz start\n  ret\n"], false);
    // What 0.2.0's README listed as differences from nasm, each now nasm's
    // bytes.
    simd_strict("README differences", ["push 0x80", "push 0xffff", "push 0x100", "push byte 0x80", "jmp [rax]", "call [rax]",
        "push [rax]", "mov rax, [rel 0x1000]", "enter 0x100", "clzero eax", "invlpga eax, ecx", "monitor eax, ecx, edx",
        "monitorx eax, ecx, edx", "umonitor eax", "jmpe 0x100", "shl ecx, cx", "shr eax, ecx", "rol rax, rcx",
        "lea rax, 0x100", "hint_nop5 eax", "nop 0x1f, eax, ecx", "monitor", "jmp 0x10", "call 0x100", "mov eax, [rcx*2]",
        "mov eax, [rcx*3]", "xchg eax, ebx", "xchg ebx, eax", "rep rep stosb", "repne finit", "{rex} add eax, ebx",
        "mov eax, -7/2", "mov eax, -8 % 3", "mov rax, -8 >> 1", "mov rax, 1 << 65", "mov eax, -7 // 2", "mov eax, -7 %% 3",
        "mov rax, -1 >>> 4", "mov eax, [0x1000]", "mov rax, [0x1000]"], 64);
    simd_strict("README differences 32", ["monitor ax, ecx, edx", "jmp 0x100", "mov eax, [0x1000]",
        "push 0x80", "push word 0x80"], 32);
    // The language: TIMES, data that is an expression, align with a fill,
    // default rel, struc, floating-point constants, local labels, org,
    // EQU, expressions.
    programs3("Language", [
        "nop", "mov eax, 1", "mov rax, -1", "mov rax, 0x123456789", "add [rax], 5", "push 0x80", "push 0x100",
        "push byte 0x80", "jmp [rax]", "call [rax]", "push [rax]", "mov eax, [rax+0]", "mov eax, [rcx*2]",
        "mov eax, [rcx*3]", "mov rax, [rel 0x1000]", "enter 0x100", "enter 16, 3", "clzero eax",
        "monitor eax, ecx, edx", "jmpe 0x100", "shl ecx, cx", "lea rax, 0x100", "rep rep stosb", "repne fninit",
        "repne finit", "repz saveprevssp", "repne xcryptctr", "xchg eax, ebx", "lock add qword [eax], 1",
        "imul eax, 10", "vaddps zmm0{k1}{z}, zmm1, [rax+0x40]", "mov ax, cs", "jmp $", "l: jmp l\nnop",
        "jmp fwd\ntimes 200 nop\nfwd: ret", "mov rax, [fs:rax]", "mov eax, [eax*1+ecx]", "mov eax, [ecx+eax]",
        "hint_nop5 eax", "nop 0x1f, eax, ecx", "default rel\nlea rax, msg\nmsg: db 1", "lea rax, msg\nmsg: db 1",
        "mov eax, [msg]\nmsg: dd 1", "default rel\nmov eax, [msg]\nmsg: dd 1", "push msg\nmsg: db 1",
        "mov rax, msg\nmsg: db 1", "mov eax, msg\nmsg: db 1", "add eax, msg\nmsg: db 1",
        "add eax, end-start\nstart: nop\nend:", "dq handler, 5\nhandler: ret", "dd label - $\nlabel: nop",
        "db 2*3, 'ab', \"cd\", `\\n`", "dw 'abc'", "dd 1.5, -2.0", "dq 3.14159265358979", "dt 1.5", "dw 1.5",
        "times 3 db 1", "times 2 nop", "align 8\nnop", "align 8, db 0xCC\nnop", "db 1\nalign 4\ndb 2",
        "x: equ 5\nmov eax, x", "mov eax, y\ny equ 7",
        "struc pt\n.x: resd 1\n.y: resd 1\nendstruc\nmov eax, pt.y\nmov ecx, pt_size",
        "mov eax, [rbx + pt.y]\nstruc pt\n.x: resd 1\n.y: resd 1\nendstruc",
        "f: nop\n.loop: jmp .loop\ng: nop\n.loop: jmp .loop", "jmp 0x10", "jmp 0x100\njmp -1\ncall 0",
        "mov eax, -7/2", "mov rax, 1 << 64", "mov rax, -8 >> 1", "mov eax, 10 // 3", "mov eax, -7 // 2",
        "mov eax, -7 %% 3", "mov rax, -1 >>> 4", "bits 32\nmov eax, [0x1000]", "bits 32\nlea eax, [eax*2]",
        "bits 32\npush msg\nmsg: db 1", "{rex} add eax, ebx", "{rex} add rax, rbx", "{rex} nop", "{rex} push rax",
        "{rex} addps xmm0, xmm1", "{rex} fadd st0, st1", "dw __utf16__('UEFI '), 0", "dd __utf32__('a€')",
        "dw __utf16be__('x')", "dd __utf32be__('y')", "db __?utf16?__('z')", "mov eax, __utf16__('ab')",
        "dw __utf16__('😀')", "dq __utf16le__('abcd')", "%define u(x) __utf16__(x)\ndw u('Hi'), 0",
        "{rex} mov al, 1"
    ]);
    // The preprocessor: %define with and without parameters, %xdefine,
    // %idefine, %undef, %assign, %if and its family, %rep, %macro with
    // counts, defaults, greedy parameters, %%labels, %rotate, contexts,
    // string functions.
    programs3("Preprocessor", [
        "%if 1 == 1 && 2 > 1\ndb 1\n%elif 1\ndb 2\n%else\ndb 3\n%endif",
        "%assign x 3\n%rep x\ndb x\n%assign x x-1\n%endrep", "%macro m 2\ndb %1, %2, %0\n%endmacro\nm 1, 2",
        "%macro m 1-3 7, 8\ndb %1, %2, %3\n%endmacro\nm 1\nm 1, 2", "%macro m 1+\ndb %1\n%endmacro\nm 1, 2, 3",
        "%macro m 0\n%%l: jmp %%l\n%endmacro\nm\nm", "%define f(a,b) a+b\ndb f(1,2)",
        "%define x 1\n%define x 2\ndb x", "%xdefine a 1\n%xdefine b a\n%undef a\n%define a 5\ndb b",
        "%define a 1\n%define b a\n%undef a\n%define a 5\ndb b", "%idefine Foo 3\ndb FOO, foo",
        "%macro m 0\nnop\n%endmacro\nlbl: m\njmp lbl", "%macro m 0\n%00: nop\n%endmacro\nlbl: m\njmp lbl",
        "%define s 'abc'\n%strlen n s\ndb n", "%rep 3\ndb 1\n%exitrep\n%endrep",
        "%ifidn a, a\ndb 1\n%endif\n%ifidni A, a\ndb 2\n%endif",
        "%ifnum 5\ndb 1\n%endif\n%ifstr 'x'\ndb 2\n%endif\n%ifid x\ndb 3\n%endif", "%push ctx\n%$x: jmp %$x\n%pop",
        "%define y 2\n%ifdef y\ndb 1\n%endif\n%ifndef z\ndb 2\n%endif",
        "%macro m 1\n%rotate 1\ndb %1\n%endmacro\nm 5", "%define A 1\n%define B A %+ 2\ndb B",
        "%assign x 0x10\ndb x\n%assign y x*2+1\ndb y",
        "%define a a+1\n%assign x 1\ndb x", "%ifdef A B\ndb 1\n%endif\n%define B\n%ifdef A B\ndb 2\n%endif",
        "%macro m 1\n%if %0 > 0\ndb %1\n%endif\n%endmacro\nm 4", "%macro m 2\ndb %2\n%endmacro\nm {1, 2}, 3",
        "%define f(a) a\ndb f({1,2})", "%macro m 0\nm2\n%endmacro\n%macro m2 0\ndb 7\n%endmacro\nm",
        "%assign x -1\ndb x", "%substr s 'abcd' 2,2\ndb s\n%strcat c 'ab', 'cd'\ndb c",
        "%defstr s hello world\ndb s", "%macro m 1-*\ndb %0\n%rotate 1\ndb %1\n%endmacro\nm 1,2,3",
        "%macro m 1\ndb %{1}\n%endmacro\nm 9", "%macro m 1\nj%+1 %%x\nnop\n%%x:\n%endmacro\nm z",
        "%macro m 1\nj%-1 %%x\nnop\n%%x:\n%endmacro\nm z", "%rep 2\n%rep 2\ndb 1\n%endrep\ndb 2\n%endrep",
        "%if 0\n%error bad\n%endif\ndb 1", "%warning careful\ndb 1", "%define NUMS 1, 2, 'ab', 3\ndb NUMS",
        "%ifndef NO_X\ndb 1\n%else\ndb 2\n%endif", "%DEFINE V 'v1', 13, 0\ndb V",
        "%macro m 2\n%ifidni %1, a\ndb 1\n%else\ndb %2\n%endif\n%endmacro\nm a, 5\nm b, 6",
        "%macro pushall 1-*\n%rep %0\npush %1\n%rotate 1\n%endrep\n%endmacro\npushall rax, rbx, rcx",
        "%assign i 0\n%rep 4\n%if i == 2\n%exitrep\n%endif\ndb i\n%assign i i+1\n%endrep",
        "struc s1\n.a: resb 1\n.b: resw 1\nendstruc\ndb s1.b, s1_size",
        "%define EMPTY\n%ifempty EMPTY\ndb 1\n%endif",
        "%macro m 1\n%define %$x %1\n%endmacro\n%push\nm 5\ndb %$x\n%pop"
    ]);
    // What nasm refuses, goose-asm refuses too.
    program_rejects("Refused", ["{rex} mov al, ah", "{rex} vaddps xmm0, xmm1, xmm2", "%define a b\n%define b a\ndb a",
        "%macro m 0\ndb %?\n%endmacro\nm", "%define f(x) x*2\n%define g f\ndb g(3)", "mov eax, -8%3", "mov eax, 7%-3",
        "%include defs.inc", "%if 1", "%macro m 0", "%else", "times -1 nop", "jmp short $+200",
        "%error stop here", "%ifdef 1\n%endif", "dw ', 'x"]);
    // 16-bit code: a boot sector, far jumps and calls, segment registers,
    // 16-bit addressing, a switch to 32-bit code.
    programs16("Mode16", [

        "org 0x7c00\nstart: cli\nxor ax, ax\nmov ds, ax\nmov ss, ax\nmov sp, 0x7c00\nsti\njmp short main\nmain: mov si, msg\ncall print\nhlt\njmp $\nprint: lodsb\nor al, al\njz .done\nmov ah, 0x0e\nint 0x10\njmp print\n.done: ret\nmsg: db \"hi\", 0\ntimes 510-($-$$) db 0\ndw 0xaa55",
        "jmp 0x1234:0x5678", "call 0x10:0x20", "jmp far [bx]", "call far [si+4]", "push cs\npop ds\npush es\npop es",
        "mov ax, [es:di]", "mov eax, [ebx+ecx*4]", "lgdt [gdtr]\ngdtr: dw 0\ndd 0",
        "mov eax, cr0\nor al, 1\nmov cr0, eax\njmp 0x08:pm\npm: nop", "start: jmp start\ntimes 300 nop\njmp start",
        "jcxz l\nl: nop", "loop l\nl: nop", "rep movsb\nrep movsw\nrep movsd", "in al, dx\nout 0x80, al",
        "pushf\npopf\npusha\npopa\npushad\npopad", "retf\nretf 4\niret\niretd",
        "mov word [bx], 0x1234\nmov dword [bx], 0x12345678", "db 0x66\nbits 32\nmov eax, 1\nbits 16\nmov ax, 1",
        "bits 32\njmp 0x08:0x1000\nbits 16\njmp 0x08:0x1000", "lea ax, [bx+si+0x10]", "movzx eax, byte [bx]",
        "enter 4, 0\nleave", "xchg ax, bx\nxchg eax, ebx", "call l\nl: ret",
        "push 0x80\npush 0x1234\npush dword 0x12345678"
    ]);
    test_mode16_sweep();
    test_relaxation();
}

// newer is a failure with nasm 3 or later, whose table and preprocessor
// goose-asm follows; with an older nasm it is recorded in the report (as
// what that nasm does) and the count of such is returned.
fn newer(msg: const u8[:]) -> i64 {
    if nasm_major >= 3 {
        fail(msg);
        return 0;
    }
    format(report, "OLD ", msg, "\n");
    return 1;
}

// programs3 checks programs against nasm 3 (newer).
fn programs3(name: const u8[:], progs: const u8[:][:]) {
    var pass = 0;
    var old = 0;
    for src, i in progs {
        let want, ok = run_nasm(str("BITS 64\n", src, "\n"));
        if !ok { old += newer(str(name, ": nasm refuses ", asm::quoted(src))); continue; }
        let got, err = asm::assemble_program(src);
        if err.len > 0 { fail(str(name, " ", asm::quoted(src), ": ", err)); continue; }
        if got != want { old += newer(str(name, " ", asm::quoted(src), ": got ", hexs(got), ", nasm ", hexs(want))); continue; }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", progs.len, " programs match nasm", if old > 0 { str("; ", old, " this nasm does otherwise (in the report)") } else { str("") });
}

// programs16 checks 16-bit programs against nasm.
fn programs16(name: const u8[:], progs: const u8[:][:]) {
    var pass = 0;
    for src, i in progs {
        let text = str("BITS 16\n", src, "\n");
        let want, ok = run_nasm(text);
        if !ok { newer(str(name, ": nasm refuses ", asm::quoted(src))); continue; }
        let got, err = asm::assemble_program(text);
        if err.len > 0 { fail(str(name, " prog ", i, ": ", err)); continue; }
        if got != want { newer(str(name, " ", asm::quoted(src), ": got ", hexs(got), ", nasm ", hexs(want))); continue; }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", progs.len, " programs match nasm");
}

// test_mode16_sweep assembles a line for each integer form of the table
// whose operands have a 16-bit sample (16-bit registers and addressing), in
// BITS 16, with nasm (in one run) and with goose-asm.
fn test_mode16_sweep() {
    var lines: u8[>..] = [];
    var starts: i64[>..] = [];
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
        if !ok { continue; }
        // A line once: the table repeats some (cc forms, relaxed forms).
        var dup = false;
        for k in starts.len {
            let e = if k + 1 < starts.len { starts[k + 1] } else { lines.len };
            if lines[starts[k]..e] == line { dup = true; break; }
        }
        if dup { continue; }
        starts.push(lines.len);
        lines.append(line);
    }
    starts.push(lines.len);
    // One nasm run for them all: each line between two labels and a table
    // of their differences at the end, as the coverage sweep does; a line
    // nasm refuses is taken out and the rest assembled again.
    let n = starts.len - 1;
    var ok: bool[>..] = [];
    var at: i64[>..] = [];
    var len: i64[>..] = [];
    var loc: i64[>..] = [];
    var buf: u8[>..] = [];
    for i in n { ok.push(false); at.push(0); len.push(0); loc.push(0); }
    var active: i64[>..] = [];
    for i in n { active.push(i); }
    let in_path = str(tmp, "/batch16.asm");
    let out_path = str(tmp, "/batch16.bin");
    for attempt in 50 {
        if active.len == 0 { break; }
        var text: u8[>..] = [];
        text.append("BITS 16\n");
        for i in active { format(text, "ls", i, ": ", lines[starts[i]..starts[i + 1]], "\nle", i, ":\n"); }
        text.append("dd ");
        for i, j in active {
            if j > 0 { text.push(','); }
            format(text, "le", i, "-ls", i);
        }
        text.push('\n');
        delete_file(out_path);
        if !write_file(in_path, text) { abort(str("cannot write ", in_path)); }
        var c = process::Cmd { .. };
        c.path.append(nasm);
        process::args(c, ["nasm", "-f", "bin", "-o", out_path, in_path]);
        c.stderr = process::STDOUT;
        var msgs: u8[>..] = [];
        var e: i64 = 0;
        let code = process::output(c, msgs, e);
        if e != 0 { abort(str("cannot run ", nasm, ": ", sys::error_text(e))); }
        if code == 0 {
            var out: u8[>..] = [];
            if !read_file(out_path, out) { abort(str("cannot read ", out_path)); }
            let tab = out.len - 4 * active.len;
            var pos = 0;
            for i, j in active {
                let q = tab + 4 * j;
                var m: i64 = 0;
                for x in 4 { m |= (out[q + x] as i64) << (8 * x); }
                ok[i] = true;
                at[i] = buf.len;
                len[i] = m;
                loc[i] = pos;
                buf.append(out[pos..pos + m]);
                pos += m;
            }
            break;
        }
        // The lines nasm refused: line 2 + 2j is active entry j.
        var bad = dictionary<i64, bool> {};
        for m in split(msgs, '\n') {
            let k = find(m, ".asm:");
            if k < 0 { continue; }
            var q = k + 5;
            var ln = 0;
            while q < m.len && m[q] >= '0' && m[q] <= '9' { ln = ln * 10 + (m[q] as i64 - '0'); q++; }
            if !has_prefix_s(m[q..], ": error:") && !has_prefix_s(m[q..], ": fatal:") { continue; }
            if ln >= 2 && (ln - 2) % 2 == 0 && (ln - 2) / 2 < active.len { bad.insert((ln - 2) / 2, true); }
        }
        if bad.count == 0 { abort(str("16-bit sweep: nasm failed and named no line:\n", msgs)); }
        var kept: i64[>..] = [];
        for i, j in active {
            if !bad.contains(j) { kept.push(i); }
        }
        active.clear();
        active.append(kept);
    }
    var same = 0;
    var differ = 0;
    var miss = 0;
    var both = 0;
    var extra = 0;
    for i in n {
        let src = lines[starts[i]..starts[i + 1]];
        // At the address nasm's file had it, for a line whose bytes depend
        // on it.
        var l = asm::Listing { .. };
        let err = asm::assemble_listing_at(l, str("BITS 16\n", src), loc[i]);
        if !ok[i] && err.len > 0 { both++; continue; }
        if !ok[i] { extra++; format(report, "EXTRA mode16  ", src, "  goose-asm ", hexs(l.bytes), "\n"); continue; }
        let want = buf[at[i]..at[i] + len[i]];
        if err.len > 0 { miss++; format(report, "MISS mode16  ", src, "  nasm ", hexs(want), "  goose-asm: ", err, "\n"); continue; }
        if l.bytes != want { differ++; format(report, "DIFF mode16  ", src, "  got ", hexs(l.bytes), "  nasm ", hexs(want), "\n"); continue; }
        same++;
    }
    print("     16-bit sweep: ", same + differ + miss, " lines nasm takes: ", same, " identical, ", differ, " differ, ", miss,
          " refused; ", extra, " goose-asm takes that nasm refuses; ", both, " both refuse");
    format(report, "16-bit sweep: ", same, " identical, ", differ, " differ, ", miss, " refused, ", extra, " extra, ", both, " both refuse\n");
    if differ + miss + extra > 0 { newer(str("16-bit sweep: ", differ, " differ, ", miss, " refused, ", extra, " taken that nasm refuses")); }
}

// sample16 is a 16-bit mode operand for an operand type, false for none.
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

// program_rejects checks that nasm and goose-asm both refuse each program.
fn program_rejects(name: const u8[:], progs: const u8[:][:]) {
    var pass = 0;
    for src in progs {
        let want, ok = run_nasm(str("BITS 64\n", src, "\n"));
        if ok {
            newer(str(name, ": nasm takes ", asm::quoted(src), " (", hexs(want), ")"));
            continue;
        }
        let got, err = asm::assemble_program(src);
        if err.len == 0 {
            fail(str(name, ": goose-asm takes ", asm::quoted(src), " (", hexs(got), "), which nasm refuses"));
            continue;
        }
        pass++;
    }
    print("ok   ", name, ": ", pass, " of ", progs.len, " programs refused by both");
}

// test_relaxation assembles pseudo-random programs of labels, jumps and
// calls between them, padding, align and data that names the labels, with
// nasm and with goose-asm: the passes must settle every jump where nasm's
// do.
fn test_relaxation() {
    var seed: u64 = 0x9E3779B97F4A7C15;
    fn rnd(n: i64) -> i64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        return ((seed >> 11) % (n as u64)) as i64;
    }
    let jumps: const u8[:][8] = ["jmp", "jz", "jnz", "jc", "call", "jmp near", "ja", "jle"];
    let pads: const i64[14] = [1, 2, 5, 17, 40, 60, 100, 120, 125, 126, 127, 128, 129, 200];
    let aligns: const i64[6] = [2, 4, 8, 16, 32, 64];
    var pass = 0;
    var refused = 0;
    let total = 300;
    for n in total {
        var src: u8[>..] = [];
        let bits32 = rnd(4) == 0;
        let nl = 2 + rnd(20);
        for i in nl {
            format(src, "L", i, ":\n");
            for j in rnd(6) {
                let k = rnd(100);
                if k < 2 { format(src, "  jmp short L", rnd(nl), "\n"); }
                else if k < 35 { format(src, "  ", jumps[rnd(jumps.len)], " L", rnd(nl), "\n"); }
                else if k < 60 { format(src, "  times ", pads[rnd(pads.len)], " nop\n"); }
                else if k < 72 { format(src, "  align ", aligns[rnd(aligns.len)], "\n"); }
                else if k < 80 { format(src, "  dd L", rnd(nl), " - $\n"); }
                else if k < 86 { format(src, "  dq L", rnd(nl), "\n"); }
                else if k < 92 { format(src, "  mov eax, L", rnd(nl), " - L", rnd(nl), "\n"); }
                else if bits32 { format(src, "  mov eax, [L", rnd(nl), "]\n"); }
                else { format(src, "  lea rax, [rel L", rnd(nl), "]\n"); }
            }
        }
        let want, ok = run_nasm(str("BITS ", if bits32 { 32 } else { 64 }, "\n", src));
        let got, err = asm::assemble_program(str("BITS ", if bits32 { 32 } else { 64 }, "\n", src));
        if !ok {
            refused++;
            if err.len == 0 { fail(str("Relaxation: goose-asm takes what nasm refuses:\n", src)); }
            continue;
        }
        if err.len > 0 { fail(str("Relaxation: ", err, "\n", src)); continue; }
        if got != want { fail(str("Relaxation: differs from nasm:\n", src, "       mine ", hexs(got), "\n       nasm ", hexs(want))); continue; }
        pass++;
    }
    print("ok   Relaxation: ", pass, " of ", total - refused, " random programs match nasm (", refused, " refused by both)");
}

// The nasm side of the coverage sweep: every entry assembled by nasm, in
// batches of a few thousand lines to a run. Each entry sits on its own line
// between two labels and a table of their differences ends the file, so
// that one run gives every entry's bytes. A line nasm refuses is reported
// by number; it is taken out and the batch assembled again.
root struct NasmResults {
    ok:  bool[>..] = [],
    at:  i64[>..]  = [],
    len: i64[>..]  = [],
    loc: i64[>..]  = [], // where the entry sat in nasm's file: a relative jump to a number depends on it
    buf: u8[>..]   = [],
}

fn nasm_sweep(sw: const Sweep&, r: NasmResults&) {
    let n = sw.entries.len;
    for i in n { r.ok.push(false); r.at.push(0); r.len.push(0); r.loc.push(0); }
    var lo = 0;
    while lo < n {
        let hi = min(n, lo + 3000);
        nasm_batch(sw, lo, hi, r);
        lo = hi;
    }
}

// entry_line writes entry i as a line of a batch: its label, and for a
// program its RIP target renamed to that label.
fn entry_line(text: u8[>..]&, sw: const Sweep&, i: i64) {
    let e = sw.entries[i];
    let t = sweep_text(sw, e);
    format(text, "ls", i, ": ");
    if e.prog { text.append(asm::replace_all(t[7..], "rip_l", str("ls", i))); } else { text.append(t); }
    format(text, "\nle", i, ":\n");
}

fn nasm_batch(sw: const Sweep&, lo: i64, hi: i64, r: NasmResults&) {
    var active: i64[>..] = [];
    for i in lo..hi { active.push(i); }
    let in_path = str(tmp, "/batch.asm");
    let out_path = str(tmp, "/batch.bin");
    for attempt in 50 {
        if active.len == 0 { return; }
        var text: u8[>..] = [];
        text.append("BITS 64\n");
        for i in active { entry_line(text, sw, i); }
        text.append("dd ");
        for i, j in active {
            if j > 0 { text.push(','); }
            format(text, "le", i, "-ls", i);
        }
        text.push('\n');
        delete_file(out_path);
        if !write_file(in_path, text) { abort(str("cannot write ", in_path)); }
        var c = process::Cmd { .. };
        c.path.append(nasm);
        process::args(c, ["nasm", "-f", "bin", "-o", out_path, in_path]);
        c.stderr = process::STDOUT;
        var msgs: u8[>..] = [];
        var e: i64 = 0;
        let code = process::output(c, msgs, e);
        if e != 0 { abort(str("cannot run ", nasm, ": ", sys::error_text(e))); }
        if code == 0 {
            var out: u8[>..] = [];
            if !read_file(out_path, out) { abort(str("cannot read ", out_path)); }
            let tab = out.len - 4 * active.len;
            var pos = 0;
            for i, j in active {
                let p = tab + 4 * j;
                var n: i64 = 0;
                for x in 4 { n |= (out[p + x] as i64) << (8 * x); }
                r.ok[i] = true;
                r.at[i] = r.buf.len;
                r.len[i] = n;
                r.loc[i] = pos;
                r.buf.append(out[pos..pos + n]);
                pos += n;
            }
            return;
        }
        // The lines nasm refused: line 2 + 2j is active entry j.
        var bad = dictionary<i64, bool> {};
        for m in split(msgs, '\n') {
            let k = find(m, ".asm:");
            if k < 0 { continue; }
            var q = k + 5;
            var ln = 0;
            while q < m.len && m[q] >= '0' && m[q] <= '9' { ln = ln * 10 + (m[q] as i64 - '0'); q++; }
            if !has_prefix_s(m[q..], ": error:") && !has_prefix_s(m[q..], ": fatal:") { continue; }
            if ln >= 2 && (ln - 2) % 2 == 0 && (ln - 2) / 2 < active.len { bad.insert((ln - 2) / 2, true); }
        }
        if bad.count == 0 {
            // Nothing to take out: assemble this batch's lines one at a time.
            for i in active {
                var one: u8[>..] = [];
                one.append("BITS 64\n");
                entry_line(one, sw, i);
                let b, ok = run_nasm(one);
                if ok {
                    r.ok[i] = true;
                    r.at[i] = r.buf.len;
                    r.len[i] = b.len;
                    r.buf.append(b);
                }
            }
            return;
        }
        var kept: i64[>..] = [];
        for i, j in active {
            if !bad.contains(j) { kept.push(i); }
        }
        active.clear();
        active.append(kept);
    }
}

// A family's counts: forms, and of those the ones goose-asm encodes (every
// line nasm takes), encodes the same as nasm, encodes differently, cannot
// encode, and the ones nasm refuses; and lines goose-asm takes that nasm
// refuses.
struct FamilyCount {
    forms: i64 = 0, encoded: i64 = 0, same: i64 = 0, differ: i64 = 0, missing: i64 = 0, refused: i64 = 0,
    extra: i64 = 0,
}

// The coverage sweep assembles every line of the sweep (sweep.goose) with
// goose-asm and with nasm. The integer forms' samples are counted as they
// always were (a match rate, the most common reasons goose-asm fails, a
// regression floor); the SIMD families are counted per family and per form.
fn test_coverage_sweep() {
    var sw = Sweep { .. };
    build_sweep(sw);
    let n = sw.entries.len;
    var nr = NasmResults { .. };
    nasm_sweep(sw, nr);

    // goose-asm, entry by entry.
    var mine_ok: bool[>..] = [];
    var mine_at: i64[>..] = [];
    var mine_len: i64[>..] = [];
    var mine_buf: u8[>..] = [];
    var errs: u8[>..] = [];      // the errors back to back
    var err_at: i64[>..] = [];
    for &e, i in sw.entries {
        let t = sweep_text(sw, e);
        var b: u8[>..] = [];
        var err: u8[>..] = [];
        if e.prog {
            let b1, e1 = asm::assemble_program(t);
            b.append(b1);
            err.append(e1);
        } else if nr.ok[i] && nr.loc[i] != 0 {
            // At the address nasm's file had it, for a line whose bytes
            // depend on it ("jmp 0x100").
            var l = asm::Listing { .. };
            let e1 = asm::assemble_listing_at(l, str("BITS 64\n", t), nr.loc[i]);
            b.append(l.bytes);
            err.append(e1);
        } else {
            let b1, e1 = asm::assemble(t);
            b.append(b1);
            err.append(e1);
        }
        mine_ok.push(err.len == 0);
        mine_at.push(mine_buf.len);
        mine_len.push(b.len);
        mine_buf.append(b);
        err_at.push(errs.len);
        errs.append(err);
    }
    err_at.push(errs.len);

    // The integer samples, as the sweep always counted them.
    var total = 0;
    var pass = 0;
    var miss = 0;
    var diff = 0;
    var nrej = 0;
    var diff_ex = 0;
    var keys: u8[>..] = [];   // the miss reasons, which miss_tok's keys view
    var reasons: u8[>..] = [];
    var reason_ends: i64[>..] = [];
    for &e, i in sw.entries {
        if !e.sample { continue; }
        let src = sweep_text(sw, e);
        if !nr.ok[i] {
            nrej++;
            continue;
        }
        total++;
        let want = nr.buf[nr.at[i]..nr.at[i] + nr.len[i]];
        if !mine_ok[i] {
            miss++;
            let err = errs[err_at[i]..err_at[i + 1]];
            var key: u8[>..] = [];
            let t = find(err, "unsupported code token \"");
            if t >= 0 {
                let rest = err[t + 24..];
                let q = find(rest, "\"");
                key.append("token:");
                key.append(rest[..q]);
            } else if find(err, "APX") >= 0 {
                key.append("APX (not encoded)");
            } else if find(err, "no matching") >= 0 {
                key.append("no-match");
            } else {
                key.append("other");
            }
            reasons.append(key);
            reason_ends.push(reasons.len);
            format(report, "MISS sweep  ", src, "  nasm ", hexs(want), "  goose-asm: ", err, "\n");
            continue;
        }
        let got = mine_buf[mine_at[i]..mine_at[i] + mine_len[i]];
        if got != want {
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
    var miss_tok = dictionary<const u8[:], i64> {};
    var start = 0;
    for end in reason_ends {
        let key = reasons[start..end];
        start = end;
        if !miss_tok.contains(key) { miss_tok.insert(key, 0); }
        let cnt = miss_tok.get(key);
        if cnt { cnt += 1; }
    }
    var top: Kv[>..] = [];
    miss_tok.each() { k, v => top.push(Kv { k, v }); };
    sort(top) { a, b => a.v > b.v || (a.v == b.v && compare(a.k, b.k) < 0) };
    for e, m in top {
        if m >= 15 { break; }
        var key: u8[>..] = [];
        key.append(e.k);
        while key.len < 22 { key.push(' '); }
        print("       miss ", key, " ", e.v);
    }
    // Regression floor: GPR-integer coverage and the (edge-case) diff count.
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

    // The SIMD families, per form: a form is identical when every line of it
    // nasm takes goose-asm encodes to the same bytes, differs when one is
    // encoded otherwise, is missing when goose-asm cannot encode one, and is
    // refused when nasm takes none of its lines.
    var fams: FamilyCount[70] = [FamilyCount { .. }; 70];
    var k = 0;
    var lines_same = 0;
    var lines_diff = 0;
    var lines_miss = 0;
    var lines_extra = 0;
    var lines_both = 0;
    while k < n {
        let form = sw.entries[k].form;
        var j = k;
        while j < n && sw.entries[j].form == form { j++; }
        let fam = form_family(asm::table()[form]);
        var fi = -1;
        for name, x in families { if name == fam { fi = x; } }
        if fi >= 0 {
            var taken = 0;
            var same = 0;
            var differ = 0;
            var missing = 0;
            var extras: u8[>..] = []; // the form's lines goose-asm takes and nasm refuses
            var nextra = 0;
            for i in k..j {
                let src = sweep_text(sw, sw.entries[i]);
                let kind = if sw.entries[i].prog { "P" } else { "L" };
                if !nr.ok[i] {
                    if mine_ok[i] {
                        fams[fi].extra++;
                        lines_extra++;
                        nextra++;
                        format(extras, "EXTRA ", fam, " ", kind, " ", src, "  got ",
                               hexs(mine_buf[mine_at[i]..mine_at[i] + mine_len[i]]), "  (nasm refuses)\n");
                    } else {
                        lines_both++;
                        format(report, "BOTH ", fam, " ", kind, " ", src, "  (both refuse)\n");
                    }
                    continue;
                }
                taken++;
                let want = nr.buf[nr.at[i]..nr.at[i] + nr.len[i]];
                if !mine_ok[i] {
                    missing++;
                    lines_miss++;
                    format(report, "MISS ", fam, " ", kind, " ", src, "  nasm ", hexs(want), "  (", errs[err_at[i]..err_at[i + 1]],
                           ")\n");
                    continue;
                }
                let got = mine_buf[mine_at[i]..mine_at[i] + mine_len[i]];
                if got == want { same++; lines_same++; continue; }
                differ++;
                lines_diff++;
                format(report, "DIFF ", fam, " ", kind, " ", src, "  got ", hexs(got), "  nasm ", hexs(want), "\n");
            }
            // A form nasm refuses whole (an instruction it does not know) is
            // one line of the report; a form it refuses in part, a line per
            // line refused.
            if taken == 0 && nextra > 0 {
                let ff = asm::table()[form];
                format(report, "REFUSED ", fam, " ", ff.mnemonic);
                for o, x in ff.operands { format(report, if x == 0 { " " } else { "," }, o); }
                format(report, "  (nasm refuses all ", j - k, " lines; goose-asm takes ", nextra, ")\n");
            } else {
                report.append(extras);
            }
            fams[fi].forms++;
            if taken == 0 { fams[fi].refused++; }
            else if missing > 0 { fams[fi].missing++; }
            else if differ > 0 { fams[fi].differ++; fams[fi].encoded++; }
            else { fams[fi].same++; fams[fi].encoded++; }
        }
        k = j;
    }
    print("     SIMD families (forms):        forms  encoded  identical  differ  not encoded  nasm refuses  extra lines");
    format(report, "SIMD families (forms): family | forms | encoded | identical | differ | not encoded | nasm refuses | extra lines\n");
    var tf = FamilyCount { .. };
    for name, x in families {
        let c = fams[x];
        if c.forms == 0 { continue; }
        var label: u8[>..] = [];
        label.append(name);
        while label.len < 22 { label.push(' '); }
        print("       ", label, rjust(c.forms, 11), rjust(c.encoded, 9), rjust(c.same, 11), rjust(c.differ, 8), rjust(c.missing, 13),
              rjust(c.refused, 14), rjust(c.extra, 13));
        format(report, name, " | ", c.forms, " | ", c.encoded, " | ", c.same, " | ", c.differ, " | ", c.missing, " | ",
               c.refused, " | ", c.extra, "\n");
        tf.forms += c.forms;
        tf.encoded += c.encoded;
        tf.same += c.same;
        tf.differ += c.differ;
        tf.missing += c.missing;
        tf.refused += c.refused;
        tf.extra += c.extra;
    }
    print("       all                   ", rjust(tf.forms, 11), rjust(tf.encoded, 9), rjust(tf.same, 11), rjust(tf.differ, 8),
          rjust(tf.missing, 13), rjust(tf.refused, 14), rjust(tf.extra, 13));
    format(report, "all | ", tf.forms, " | ", tf.encoded, " | ", tf.same, " | ", tf.differ, " | ", tf.missing, " | ",
           tf.refused, " | ", tf.extra, "\n");
    print("     SIMD lines: ", lines_same + lines_diff + lines_miss, " nasm takes: ", lines_same, " identical, ", lines_diff,
          " differ, ", lines_miss, " not encoded; ", lines_extra, " goose-asm takes that nasm refuses; ", lines_both,
          " both refuse");
    format(report, "SIMD lines: ", lines_same, " identical, ", lines_diff, " differ, ", lines_miss, " not encoded, ",
           lines_extra, " taken by goose-asm and refused by nasm, ", lines_both, " refused by both\n");
    // Against nasm 3, whose table goose-asm reads, every SIMD line must be
    // the same; an older nasm's differences are its own (in the report).
    if nasm_major >= 3 && lines_diff + lines_miss + lines_extra > 0 {
        fail(str("SIMD sweep: ", lines_diff, " lines differ from nasm, ", lines_miss, " are not encoded, ", lines_extra,
                 " are taken where nasm refuses them"));
    }
    if failed == 0 || pass >= 870 { print("ok   CoverageSweep"); }
}

// rjust writes v right-aligned in a field of w.
fn rjust(v: i64, w: i64) -> u8[>..] {
    var s: u8[>..] = [];
    format(s, v);
    var out: u8[>..] = [];
    while out.len + s.len < w { out.push(' '); }
    out.append(s);
    return out;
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
    var missed = 0;
    var objs = 0;
    var objs_same = 0;
    var objs_refused = 0;
    var lists = 0;
    var lists_same = 0;
    var progs: u8[>..] = []; // the programs goose-asm assembles, each ended by a NUL, for test_obj_corpus
    var progs32: u8[>..] = []; // the 32-bit ones, for win32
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
        if kind == "O" || kind == "LST" {
            // An object file, or its listing, against nasm -f FORMAT's.
            let fsp = find(rest, " ");
            let fmt = rest[..fsp];
            // (One with DWARF, FORMAT+dwarf, is in /goose-asm/: test_dwarf
            // has its programs.)
            if find(fmt, "+") >= 0 { continue; }
            let src = unesc(rest[fsp + 1..]);
            let nb, nl, nok = run_nasm_obj(src, fmt);
            if !nok {
                if !has_prefix_s(first, "E ") { objs_refused++; format(report, "OBJ ", kind, " ", fmt, " nasm refuses ", asm::quoted(src), "\n"); }
                continue;
            }
            if kind == "O" {
                objs++;
                if first == bytes_record(nb) { objs_same++; }
                else { format(report, "DIFF O ", fmt, " ", asm::quoted(src), "\n     got  ", first, "\n     nasm ", bytes_record(nb), "\n"); }
            } else {
                lists++;
                let got = if has_prefix_s(first, "t ") { unesc(first[2..]) } else { str(first) };
                if got == nl { lists_same++; }
                else { format(report, "DIFF LST ", fmt, " ", asm::quoted(src), "\n     got\n", got, "\n     nasm\n", nl, "\n"); }
            }
            continue;
        }
        let refused = has_prefix_s(first, "E ");
        if !has_prefix_s(first, "= ") && !refused { continue; } // a hashed image
        var src:  u8[>..] = [];
        var text: u8[>..] = [];
        if kind == "L64" || kind == "L32" {
            src.append(unesc(rest));
            format(text, "BITS ", if kind == "L32" { 32 } else { 64 }, "\n", src, "\n");
        } else if kind == "P" || kind == "I" {
            let osp = find(rest, " ");
            if rest[..osp] != "0" { continue; }
            src.append(unesc(rest[osp + 1..]));
            // A program that starts with its own BITS needs no other (and so
            // shares nasm's result with the line alone).
            if has_prefix_s(src, "BITS 32\n") || has_prefix_s(src, "BITS 16\n") { format(text, src, "\n"); }
            else { format(text, "BITS 64\n", src, "\n"); }
        } else {
            continue;
        }
        let want, ok = run_nasm(text);
        if refused {
            // goose-asm refuses it: a miss when nasm takes it.
            if ok {
                missed++;
                format(report, "MISS ", kind, " ", asm::quoted(src), "\n     nasm ", hexs(want), "\n     goose-asm: ",
                       first[2..], "\n");
            }
            continue;
        }
        n++;
        if kind != "L32" {
            progs.append(text);
            progs.push(0);
        }
        if kind == "L32" || has_prefix_s(text, "BITS 32\n") {
            progs32.append(text);
            progs32.push(0);
        }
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
          " match nasm and ", differ, " differ; nasm takes ", missed, " that goose-asm refuses (in the report)");
    print("ok   corpus objects: ", objs_same, " of ", objs, " object files identical to nasm's, ", lists_same, " of ", lists,
          " listings; ", objs_refused, " nasm refuses (in the report)");
    if nasm_major >= 3 && (objs_same < objs || lists_same < lists || objs_refused > 0) {
        fail(str("corpus objects: ", objs - objs_same, " object files and ", lists - lists_same, " listings differ from nasm's"));
    }
    format(report, "corpus objects: ", objs_same, " of ", objs, " identical, listings ", lists_same, " of ", lists, "\n");
    format(report, "corpus: ", n, " assembled by goose-asm, ", rejected, " rejected by nasm, ", same, " match, ", differ,
           " differ; ", missed, " taken by nasm and refused by goose-asm\n");
    test_obj_corpus(progs, "elf64");
    test_obj_corpus(progs, "win64");
    test_obj_corpus(progs32, "win32");
    test_obj_corpus(progs, "macho64");
    test_obj_examples();
    test_dwarf(progs, "elf64");
    test_dwarf(progs, "macho64");
    test_line_forms("elf64");
    test_line_forms("macho64");
}

// line_forms are the %line lines of Graken's corpus (its nasm-line
// branch's tests/nasm/reject), where nasm 3.02 refuses the first 15 and
// takes the other 20 (some with a warning); then more of nasm's rules: what
// ends the directive's name, a name's strings and blanks, a cpp line
// marker's C escapes, control characters, numbers past 32 bits.
let line_forms: const u8[:][62] = [
    "%line", "%line abc", "%line -5", "%line +5", "%line+5", "%line 5+", "%line 5+ 1", "%line 5+-1", "%line 5file",
    "%line 5+0file", "%line 5.0", "%line 5e3", "%line5", "% line 5", "#line 5",
    "%line 0x10", "%line 10h", "%line 1_000", "%line $5", "%line 2147483648", "%line 5+2147483648 f.goose",
    "%line 99999999999999999999999", "%line 5-1", "%line 5 +1", "%line 5 -1", "%line 5\"f.goose\"", "%line 5 \"abc",
    "%line 5 ''", "%line 5 \"f.goose\" 1 3", "%line 5 `f.goose`", "%line 5 a'b.goose", "%line 5 a%b.goose",
    "%line 5 caf\xc3\xa9.goose", "%line 5 f.goose\\", "# 5 \"f.goose\"",
    "%line.5", "%line$5", "%line@x 5", "%line~ 5", "%line# 5", "%line? 5", "%line\xc3\xa9 5", "%LINE 7 b.goose",
    "%line $$", "%line 5+$", "%line $", "%line 5fil a.goose", "%line 5++1", "#5", "#", "##5", " # 5", "# comment",
    "%line 5 a  \t b.goose", "%line 5 a \"b  c\" d", "%line 5 a\x0b\x0cb", "# 5 \"a\\\\b.goose\"", "# 5 \"a\\\"b.goose\"",
    "# 5 `f.goose`", "%line 5 `a\\nb`", "%line 5 'a\x01b'", "%line 4294967301",
];

// line_progs are programs whose lines end otherwise than at a line feed (a
// carriage return, CR LF, a NUL, a ^Z, a backslash before each), and %line
// in a skipped branch, a macro's body and a %rep block.
let line_progs: const u8[:][27] = [
    "BITS 64\n; note\rmov eax, 1\nret\n", "BITS 64\n; note\x00mov eax, 1\nret\n", "BITS 64\n; note\x1amov eax, 1\nret\n",
    "BITS 64\r\nnop\r\nret\r\n", "BITS 64\n\rnop\n\rret\n", "BITS 64\nmov eax, \\\r1\nret\n", "BITS 64\nmov eax, \\\r\n1\nret\n",
    "BITS 64\ndb 1 ; x\\\x00db 2\nret\n", "BITS 64\ndb 1 ; x\\\x1adb 2\nret\n", "BITS 64\nnop\x1a", "BITS 64\nnop\n\x1a\nnop\n",
    "BITS 64\nnop\r", "BITS 64\ndb 1 ; x\\", "BITS 64\ndb 'a\x00b'\n", "BITS 64\n%line 10+0 a.goose\rnop\x00nop\x1anop\r\nnop\n",
    "BITS 64\nnop\x1a\nnop\n", "BITS 64\rnop\rnop\r\rnop\r", "BITS 64\ndb 1, \\\r\r\ndb 2\nnop\n", "BITS 64\nmov eax, \\\x001\nret\n",
    "BITS 64\r\ndb 1, \\\r\n2\r\nnop\r\n\x1a", "BITS 64\n%macro m 0\rnop\r%endmacro\rm\x00m\n", "\x1a\x1a\x1a",
    "bits 64\n%if 0\n%line abc\n%endif\nnop\n", "bits 64\n%macro m 0\n%line abc\n%endmacro\nnop\n",
    "bits 64\n%rep 2\n%line 100+0 q.goose\nnop\n%endrep\nnop\n", "bits 64\n%if 0\n%line 5 `a\\nb`\n%endif\nnop\n",
    "bits 64\n%if 0\n%else\n%line abc\n%endif\nnop\n",
];

// line_case assembles a program both ways, as an object of a format (elf64,
// macho64) with DWARF and a listing: true when both refuse it, or both take
// it with the same object, listing and warnings; else the difference is in
// the report.
fn line_case(text: const u8[:], dir: const u8[:], fmt: const u8[:]) -> bool {
    fn no_files(name: const u8[:], t: u8[>..]&) -> u8[>..] { return "no files"; }
    var l = asm::Listing { .. };
    let opts = asm::Options { file_name: "t.asm", format: fmt, debug: "dwarf", debug_dir: dir, listing: true, .. };
    let err = asm::assemble_file(l, text, opts, no_files);
    var gw: u8[>..] = [];
    for &w in l.warns { asm::warning_text(gw, l, w); }
    delete_file(str(tmp, "/out.o"));
    delete_file(str(tmp, "/out.lst"));
    write_file(str(tmp, "/t.asm"), text);
    var c = process::Cmd { .. };
    c.path.append(nasm);
    c.dir.append(tmp);
    process::args(c, ["nasm", "-f", fmt, "-g", "-F", "dwarf", "-o", "out.o", "-l", "out.lst", "t.asm"]);
    c.stderr = process::STDOUT;
    var msgs: u8[>..] = [];
    var e: i64 = 0;
    let code = process::output(c, msgs, e);
    if e != 0 { abort(str("cannot run ", nasm, ": ", sys::error_text(e))); }
    var nb: u8[>..] = [];
    var nl: u8[>..] = [];
    let nok = code == 0 && read_file(str(tmp, "/out.o"), nb);
    read_file(str(tmp, "/out.lst"), nl);
    if err.len > 0 && !nok { return true; }
    var lt: u8[>..] = [];
    if err.len == 0 { asm::listing_text(lt, l); }
    if err.len == 0 && nok && l.bytes == nb && lt == nl && gw == msgs { return true; }
    format(report, "LINE ", fmt, " ", asm::quoted(text), "\n     goose-asm: ", if err.len > 0 { err[..] } else { "takes it" }, " ", gw,
           "\n     nasm: ", if nok { "takes it" } else { "refuses it" }, " ", msgs, "\n");
    if err.len == 0 && nok && l.bytes != nb { format(report, "     objects differ\n"); }
    if err.len == 0 && nok && lt != nl { format(report, "     listing\n", lt, "     nasm's\n", nl); }
    return false;
}

// test_line_forms holds %line's forms (each after bits 64 and default rel,
// two nops after it) and line_progs to nasm's, as objects of a format:
// refused by both, or taken by both with the same object (DWARF too),
// listing and warnings.
fn test_line_forms(fmt: const u8[:]) {
    var dir = sys::realpath(tmp);
    dir.push('/');
    var same = 0;
    for form in line_forms {
        if line_case(str("bits 64\ndefault rel\n", form, "\nnop\nnop\n"), dir, fmt) { same++; }
    }
    print("ok   %line's forms (Graken's corpus and more), ", fmt, ": ", same, " of ", line_forms.len,
          " as nasm's (refused by both, or the same object with DWARF, listing and warnings)");
    format(report, "%line forms, ", fmt, ": ", same, " of ", line_forms.len, " as nasm's\n");
    if nasm_major >= 3 && same < line_forms.len { fail(str("%line forms, ", fmt, ": ", line_forms.len - same, " differ from nasm's")); }
    var psame = 0;
    for src in line_progs {
        if line_case(src, dir, fmt) { psame++; }
    }
    print("ok   line ends (CR, CR LF, NUL, ^Z, a backslash before them) and %line in branches and bodies, ", fmt, ": ", psame,
          " of ", line_progs.len, " programs as nasm's");
    format(report, "line ends and %line programs, ", fmt, ": ", psame, " of ", line_progs.len, " as nasm's\n");
    if nasm_major >= 3 && psame < line_progs.len { fail(str("line ends, ", fmt, ": ", line_progs.len - psame, " programs differ from nasm's")); }
}

// run_nasm_dwarf assembles text as t.asm with nasm -f FORMAT -g -F dwarf:
// the object, and false when nasm rejected it.
fn run_nasm_dwarf(text: const u8[:], name: const u8[:], fmt: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    delete_file(str(tmp, "/out.o"));
    if !write_file(str(tmp, "/", name), text) { abort("cannot write the input"); }
    var c = process::Cmd { .. };
    c.path.append(nasm);
    c.dir.append(tmp);
    process::arg(c, "nasm");
    process::args(c, ["-f", fmt, "-g", "-F", "dwarf", "-o", "out.o", name]);
    c.stdout = process::NULL;
    c.stderr = process::NULL;
    var e: i64 = 0;
    let code = process::run(c, e);
    if e != 0 { abort(str("cannot run ", nasm, ": ", sys::error_text(e))); }
    if code != 0 { return out, false; }
    if !read_file(str(tmp, "/out.o"), out) { return out, false; }
    return out, true;
}

// dwarf_cases are programs for debug information beyond the corpus's:
// macros (and .nolist ones), %rep, %line with and without a step and a
// name, line markers, data in an executable section, sections taken up
// again, lines far apart, a label's data typed as nasm's debug formats
// type it.
let dwarf_cases: const u8[:][14] = [
    "section .text\nf:\n    push rbx\n    mov eax, 1\n    pop rbx\n    ret\nsection .data\nx: dd 5\n",
    "section .text\n%macro m 0\n    inc eax\n    inc ebx\n%endmacro\n    m\n    nop\n    m\n%rep 3\n    dec eax\n%endrep\n    ret\n",
    "%macro q 0.nolist\n  inc eax\n  inc ebx\n%endmacro\nsection .text\n  q\n  q\n  ret\n",
    "section .text\n  nop\n%line 100+2 foo.c\n  nop\n  nop\n%line 50 \"bar.c\"\n  nop\n%line 7-1\n  nop\n  nop\n",
    "section .text\n  nop\n# 30 \"gen.c\" 1\n  nop\n  nop\n",
    "section .text\n  db 1, 2, 3\n  nop\nsection .text2 exec\n  ret\nsection .text\n  ret\nsection .text2\n  int3\n",
    "section .text\n  nop\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n  times 300 nop\n  nop\n  ret\n",
    "section .data\na: db 1\nb: dw 2\nc: dd 3\nd: dq 4\ne: dt 1.5\nf: do 'a'\ng: dy 'b'\nh: dz 'c'\ni: db\nj: times 0 db 1\nk: dd 1.5\nl: do 1.5\n",
    "section .bss\na: resb 1\nb: resw 2\nc: resd 1\nd: resq 1\ne: rest 1\nf: reso 1\ng: resy 1\nh: resz 1\n",
    "global g:function\nglobal h:data 4\nextern e\nsection .text\ng: ret\nsection .data\nh: dd 1\nk: equ 5\n  dd 2\nm: dq e\n",
    "section .text\nstart:\n%rep 2\n  nop\n%line 9 x.asm\n  nop\n%endrep\n  jmp start\n",
    "section .data\n  dd 1\nsection .text\n  ret\n",
    // goose-goose's: %line N+0 FILE.goose before each run of a Goose line's
    // instructions, files switching, a local label between.
    "section .text\nglobal gg_function_3\nextern gg_function_4\ngg_function_3:\n%line 12+0 main.goose\n\tpush\trbx\n\tmov\tebx, edi\n%line 13+0 main.goose\n\tcall\tgg_function_4\n.L1:\n%line 7+0 lib/util.goose\n\tadd\teax, ebx\n%line 14+0 main.goose\n\tpop\trbx\n\tret\n",
    "section .text\nf:\n%line 3+0 a.goose\n  nop\n  nop\n%line 3+0 a.goose\n  nop\n%line 2+0 a.goose\n  nop\n%line 900+0 a.goose\n  nop\n%line 1+0 b.goose\n  ret\n",
];

// test_dwarf assembles each program of the corpus that goose-asm takes as
// an object of a format (elf64, macho64) with DWARF (nasm -g -F dwarf), and
// dwarf_cases, against nasm: byte for byte (the compilation unit names the
// directory, as nasm's does).
fn test_dwarf(progs: const u8[:], fmt: const u8[:]) {
    var n = 0;
    var same = 0;
    var nasm_refuses = 0;
    var goose_refuses = 0;
    var seen = dictionary<const u8[:], bool> {};
    var dir = sys::realpath(tmp);
    dir.push('/');
    fn resolve(name: const u8[:], text: u8[>..]&) -> u8[>..] {
        if read_file(str(tmp, "/", name), text) { return ""; }
        return "not found";
    }
    fn one(text: const u8[:]) {
        var l = asm::Listing { .. };
        let opts = asm::Options { file_name: "t.asm", format: fmt, debug: "dwarf", debug_dir: dir, .. };
        let err = asm::assemble_file(l, text, opts, resolve);
        let nb, nok = run_nasm_dwarf(text, "t.asm", fmt);
        if err.len > 0 {
            if nok { goose_refuses++; format(report, "DWARF ", fmt, " MISS ", asm::quoted(text), "\n     goose-asm: ", err, "\n"); }
            return;
        }
        if !nok { nasm_refuses++; return; }
        n++;
        if l.bytes == nb { same++; }
        else { format(report, "DWARF ", fmt, " DIFF ", asm::quoted(text), "\n     got  ", hexs(l.bytes), "\n     nasm ", hexs(nb), "\n"); }
    }
    var start = 0;
    for c, i in progs {
        if c != 0 { continue; }
        let text = progs[start..i];
        start = i + 1;
        if seen.get(text) { continue; }
        seen.insert(text, true);
        one(text);
    }
    for t in dwarf_cases { one(unesc(t)); }
    print("ok   corpus as ", fmt, " objects with DWARF (-g -F dwarf): ", same, " of ", n, " identical to nasm's; nasm refuses ",
          nasm_refuses, ", goose-asm ", goose_refuses);
    format(report, "corpus as ", fmt, " with DWARF: ", same, " of ", n, " identical; nasm refuses ", nasm_refuses, ", goose-asm ",
           goose_refuses, "\n");
    if nasm_major >= 3 && (same < n || goose_refuses > 0) {
        fail(str("corpus as ", fmt, " with DWARF: ", n - same, " objects differ from nasm's, ", goose_refuses, " refused"));
    }
}

// test_obj_examples assembles examples/elf (which make example-elf links
// and runs on Linux) as ELF64 objects, examples/macho (make example-macho)
// as Mach-O ones and examples/win (make example-win) as win64 and win32
// ones, by their names, against nasm: byte for byte.
fn test_obj_examples() {
    var n = 0;
    var same = 0;
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no files"; }
    for dir in ["examples/elf", "examples/macho", "examples/win"] {
        var names: u8[>..] = [];
        list_dir(dir, names);
        for nm in split(names, '\n') {
            if nm.len < 5 || nm[nm.len - 4..] != ".asm" { continue; }
            let fmt: const u8[:] = if dir == "examples/elf" { "elf64" } else if dir == "examples/macho" { "macho64" }
                                   else if find(nm, "32") >= 0 { "win32" } else { "win64" };
            var src: u8[>..] = [];
            if !read_file(str(dir, "/", nm), src) { continue; }
            n++;
            var l = asm::Listing { .. };
            let opts = asm::Options { file_name: "t.asm", format: fmt, reproducible: true, .. };
            let err = asm::assemble_file(l, src, opts, no_files);
            let nb, nl, nok = run_nasm_obj(src, fmt);
            if err.len == 0 && nok && l.bytes == nb { same++; }
            else { format(report, "EXAMPLE ", dir, "/", nm, " differs: ", err, "\n"); }
        }
    }
    print("ok   examples/elf, examples/macho and examples/win: ", same, " of ", n, " objects identical to nasm's");
    if nasm_major >= 3 && same < n { fail(str("examples: ", n - same, " differ from nasm's")); }
}

// test_obj_corpus assembles each program of the corpus that goose-asm
// assembles (origin 0) as an object of a format, against nasm -f FORMAT:
// the object byte for byte, and the listing.
fn test_obj_corpus(progs: const u8[:], fmt: const u8[:]) {
    var n = 0;
    var same = 0;
    var lists_same = 0;
    var nasm_refuses = 0;
    var goose_refuses = 0;
    var seen = dictionary<const u8[:], bool> {};
    var start = 0;
    fn resolve(name: const u8[:], text: u8[>..]&) -> u8[>..] {
        if read_file(str(tmp, "/", name), text) { return ""; }
        return "not found";
    }
    for c, i in progs {
        if c != 0 { continue; }
        let text = progs[start..i];
        start = i + 1;
        if seen.get(text) { continue; }
        seen.insert(text, true);
        var l = asm::Listing { .. };
        let opts = asm::Options { file_name: "t.asm", format: fmt, listing: true, reproducible: true, .. };
        let err = asm::assemble_file(l, text, opts, resolve);
        let nb, nl, nok = run_nasm_obj(text, fmt);
        if err.len > 0 {
            if nok { goose_refuses++; format(report, "OBJ ", fmt, " MISS ", asm::quoted(text), "\n     goose-asm: ", err, "\n"); }
            continue;
        }
        if !nok { nasm_refuses++; continue; }
        n++;
        if l.bytes == nb { same++; }
        else { format(report, "OBJ ", fmt, " DIFF ", asm::quoted(text), "\n     got  ", hexs(l.bytes), "\n     nasm ", hexs(nb), "\n"); }
        var lt: u8[>..] = [];
        asm::listing_text(lt, l);
        if lt == nl { lists_same++; }
        else { format(report, "OBJ ", fmt, " LISTING ", asm::quoted(text), "\n     got\n", lt, "\n     nasm\n", nl, "\n"); }
    }
    print("ok   corpus as ", fmt, " objects: ", same, " of ", n, " identical to nasm's, ", lists_same, " listings; nasm refuses ",
          nasm_refuses, ", goose-asm ", goose_refuses, " (in the report)");
    format(report, "corpus as ", fmt, " objects: ", same, " of ", n, " identical, listings ", lists_same, "; nasm refuses ", nasm_refuses,
           ", goose-asm ", goose_refuses, "\n");
    // (goose-asm refuses a branch to a number with an 8-bit field in COFF,
    // where nasm writes the instruction without the field.)
    if nasm_major >= 3 && (same < n || lists_same < n || ((fmt == "elf64" || fmt == "macho64") && goose_refuses > 0)) {
        fail(str("corpus as ", fmt, " objects: ", n - same, " objects and ", n - lists_same, " listings differ from nasm's"));
    }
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
    var objects_only = false;
    fixture.append("test/fixtures/expected.txt");
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        if a == "--nasm" && k + 1 < arg_count() { k++; arg(k, nasm); }
        else if a == "--report" && k + 1 < arg_count() { k++; arg(k, report_path); }
        else if a == "--fixture" && k + 1 < arg_count() { k++; fixture.clear(); arg(k, fixture); }
        else if a == "--objects" { objects_only = true; }
        else { print("usage: difftest [--nasm PATH] [--report FILE] [--fixture FILE] [--objects]"); exit(2); }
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
    let vk = find(ver, "version ");
    if vk >= 0 {
        var q = vk + 8;
        while q < ver.len && ver[q] >= '0' && ver[q] <= '9' { nasm_major = nasm_major * 10 + (ver[q] as i64 - '0'); q++; }
    }

    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    format(tmp, base, "/goose-asm-difftest-", random_seed() % 1000000000);
    if !make_dir(tmp) { abort(str("cannot make ", tmp)); }

    if !objects_only {
        test_go_lists();
        test_coverage_sweep();
    }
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
