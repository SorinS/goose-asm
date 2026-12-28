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
var nasm_major = 0;        // nasm's major version: the SIMD groups are strict from 3 on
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
            format(text, "BITS 64\n", src, "\n");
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
    format(report, "corpus: ", n, " assembled by goose-asm, ", rejected, " rejected by nasm, ", same, " match, ", differ,
           " differ; ", missed, " taken by nasm and refused by goose-asm\n");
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
