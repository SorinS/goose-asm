# goose-asm

An x86 and x86-64 assembler for [Goose](https://github.com/aardappel/goose),
written in Goose. It reads NASM's Intel syntax and writes a flat binary,
byte for byte as `nasm -f bin` does within the limits below. NASM's own
instruction table, `insns.dat`, drives it: the table is compiled into the
program, and a hand-written encoder interprets each form's code string.

| | | |
|---|---|---|
| `asm` | the library | single instructions, whole programs and their listings, the preprocessor, the per-line entry points an editor uses |
| `goose-asm` | the command | `goose-asm [-f bin] [-o out] [-i dir] file.asm` |

## Using it

### The command

```bash
make build                                  # bin/goose-asm
bin/goose-asm -o hello examples/hello.asm   # the same bytes as nasm -f bin -o hello examples/hello.asm
bin/goose-asm -E -i inc prog.asm            # the preprocessed text
```

`-f bin` is the only format, and the default, as it is nasm's. Without
`-o` the output is the input's name without its extension (`goose-asm.out`
where that would be the input itself). `%include` looks in the current
directory, then in each `-i` (or `-I`) directory. On an error nothing is
written and the exit code is 1.

### The library

A program declares the package once, in its root file:

```goose
import asm from "../goose-asm.git";   // a path; or from GitHub at a tag or commit: "SorinS/goose-asm@<ref>"

fn main() {
    // One instruction, in 64-bit mode: the bytes, and an error or "".
    let b, err = asm::assemble("mov rax, [rbx+rcx*4+8]");
    print(b.len, " bytes ", err);

    // A program: labels and branches, data, EQU, %define, %include.
    let src = "start:\n  mov ecx, 3\nl1:\n  dec ecx\n  jnz l1\n  ret\n";
    let image, perr = asm::assemble_program(src);

    // The same, and where each line landed (address, length, source line).
    var l = asm::Listing { .. };
    let lerr = asm::assemble_listing(l, src);
    for s in l.spans { print(s.line, " ", s.addr, " ", s.len); }
}
```

A function that can fail returns its error message last, empty for none,
and the message names the line: `asm "mov eax, foo": undefined symbol "foo"`.

| Function | What |
|---|---|
| `assemble(src)`, `assemble_mode(src, mode)` | one instruction, in `BITS64` (the default) or `BITS32` |
| `assemble_program(src)` | a whole program to a flat image |
| `assemble_listing(l, src)`, `assemble_listing_at(l, src, origin)` | the same into a `Listing`: the bytes, a span per instruction line, the entry point (`global`, `_start` or `main`), the externs; at a load address |
| `assemble_listing_for(l, src, origin, resolve)` | with `%include` resolved by `resolve`, a function value: `{ name, text => … }` appends the file and returns "" or an error |
| `preprocess(src)`, `preprocess_into(r, src)`, `preprocess_with(r, src, resolve)` | the preprocessor alone: the text, and where each line came from |
| `collect_symbols(s, src)`, `collect_labels(s, src)` | the names a buffer defines (labels, EQU constants, externs) |
| `assemble_line_with(line, s, mode)`, `assemble_line(line, labels)` | one line of a buffer against those names, as an editor checks a line |
| `detect_bits(src)` | the mode a program asks for |
| `table()` | the expanded instruction table, 8,567 forms |

`Listing`, `Symbols` and `PreprocessResult` are root structs: the caller
declares one (`var l = asm::Listing { .. };`) and passes it in.

## What it assembles

- **Modes**: `BITS 64` (the default) and `BITS 32`, chosen by the first
  `BITS` line.
- **Instructions**: the table's forms whose code-string tokens the encoder
  implements, which is every form but APX's and a few integer ones (shifts
  with the count in `cx` or `ecx`, LEA of a number, the immediate form of
  the hint NOPs, MONITOR without operands):
  - the integer instructions: legacy and REX prefixes, ModRM, SIB and
    displacements, immediates (two for `ENTER`), RIP-relative operands,
    `rel8`/`rel32` branches sized as nasm sizes them (short when the
    target fits, settled over passes), the `SETcc` and `CMOVcc` families,
    `rep`, `repe`, `repne` and `lock` on the same line;
  - the x87 instructions with register operands (`st0`-`st7`, and nasm's
    `to`: `fadd to st1`), and the segment, control, debug and test
    registers (`mov ax, ds`, `push fs`, `mov cr3, rax`, `mov rax, dr7`);
  - the legacy-encoded SIMD instructions: MMX, 3DNow!, SSE to SSE4.2,
    SSE4A, AES-NI, PCLMULQDQ, SHA, GFNI, with CRC32, POPCNT, LZCNT and ADX;
  - every VEX form: AVX, AVX2, FMA, F16C, BMI1 and BMI2 (with RORX, SARX,
    SHLX and SHRX), VAES, VPCLMULQDQ, GFNI, AVX-VNNI, AVX-IFMA,
    AVX-NE-CONVERT, AVX-VNNI-INT8/INT16, SHA512, SM3, SM4, CMPccXADD, the
    AVX-512 mask instructions (`kmovw`, `kandb`, …), AMX;
  - every XOP form: XOP, FMA4 (nasm tags them SSE5), TBM, LWP;
  - every EVEX form but APX's: AVX-512 (F, VL, BW, DQ, CD, ER, PF, FP16,
    BF16, VNNI, IFMA, VBMI, VBMI2, BITALG, VPOPCNTDQ, VP2INTERSECT, 4FMAPS,
    4VNNIW), GFNI, VAES, VPCLMULQDQ and SM4 in EVEX, AVX10.2, AMX-AVX512.
- **Registers**: the GPRs, `xmm0`-`xmm31`, `ymm0`-`ymm31`, `zmm0`-`zmm31`,
  `k0`-`k7`, `tmm0`-`tmm7`, `mm0`-`mm7`, `st0`-`st7`, `es`, `cs`, `ss`,
  `ds`, `fs`, `gs`, `cr0`-`cr15`, `dr0`-`dr15`, `tr0`-`tr7`; register sets
  as nasm writes them (`zmm4+3`); VSIB memory operands (`[rax+ymm9*8]`,
  nasm's `[xmm2*4]` and `[rbp+xmm2]` too).
- **EVEX decorations**, where nasm writes them: `{k1}`-`{k7}` and `{z}`
  after the first operand, `{1to2}`-`{1to32}` after a memory operand, and
  `{rn-sae}`, `{rd-sae}`, `{ru-sae}`, `{rz-sae}`, `{sae}` as an operand of
  their own after the one they apply to (`vaddps zmm0, zmm1, zmm2,
  {rz-sae}`, `vcmpps k1, zmm2, zmm3, {sae}, 7`). Compressed displacements
  (disp8*N) are chosen as nasm chooses them.
- **Encoding prefixes**: `{vex}`, `{vex2}`, `{vex3}` and `{evex}`, before
  the mnemonic or its first operand. nasm needs `{vex}` for the VEX forms
  of AVX-VNNI, AVX-IFMA, AVX-NE-CONVERT and AVX-VNNI-INT8/INT16, which it
  otherwise leaves to their EVEX forms; so does goose-asm.
- **Data and space**: `db`, `dw`, `dd`, `dq` with numbers (and strings in
  `db`), `resb` to `resz`, `align` (NOPs) and `alignb` (zeroes).
- **Symbols**: labels with or without a colon (`msg db 'hi'`), `equ` in
  both spellings, `$` and `$$`, `global` (the entry point), `extern` (a
  synthetic stub address per name, from 0x10000, for a loader or an
  emulator to trap).
- **Expressions**: `+ - * / % << >> & | ^ ~`, parentheses, character
  constants, numbers in every nasm radix spelling (`0x1f`, `1fh`, `0b101`,
  `101b`, `0o17`, `17q`, …), relocatable and absolute values kept apart.
- **Preprocessor**: object-like `%define`, `%ifdef`, `%ifndef`, `%elifdef`,
  `%elifndef`, `%else`, `%endif`, and `%include`.
- **Accepted and ignored**: `section`, `segment`, `cpu`, `use64`,
  `default abs`.
- **Refused with an error**: `org`, `times`, `incbin`, `%macro`,
  function-like `%define`, `default rel`, other `BITS` widths, `align` with
  a fill, comments of other assemblers (`//`, `#`).

## NASM compatibility

### How it is tested

- **The differential tests** (`make difftest`) assemble with goose-asm and
  with `nasm -f bin` and compare bytes: fixed encodings, register and
  memory operands, two immediates, data and RIP-relative symbols, jumps,
  32-bit mode, `rep` and `lock`; and for SIMD, hand-picked lines of the
  legacy, VEX and EVEX families in both modes (every vector length,
  masking and zeroing, broadcasts, rounding, SAE, disp8*N on both sides of
  its boundaries, VSIB, `/is4`, registers 8-31, `{vex}` and the rest),
  RIP-relative programs, and lines that both must refuse (a mask where
  none is allowed, `{k0}`, a broadcast of the wrong size, rounding on 256
  bits or on memory, registers 16-31 without EVEX). Each group has its
  pass rule; most must match exactly.
- **The coverage sweep** takes every form of the table it can write an
  instruction for: the integer forms, one line each, as always; and every
  form of the SIMD, x87 and system-register families, with a line each for
  low registers, high ones (8-15, or 16-31 for EVEX), a memory operand with
  a SIB and an 8-bit displacement, a 32-bit displacement (for EVEX the two
  sides of the disp8*N boundary, 127*N and 128*N), a RIP-relative operand,
  and for EVEX a mask with zeroing, a broadcast, rounding and SAE where the
  form takes them: 39,322 lines. nasm assembles them a few thousand to a
  run, each line between two labels whose differences end the file. The
  SIMD families are reported per family and must all match nasm 3.
- **The corpus**: every line and program of the regression baseline that
  goose-asm assembles (the hand-written cases of `test/fixtures/cases.txt`,
  2,000 pseudo-random lines, each single line also as a program) goes past
  nasm too, and each difference is written to a report.
- **The regression baseline** (`make test`) holds goose-asm to its recorded
  results for all 44,644 cases, the sweep's lines among them: bytes, error
  messages, listings, preprocessor output.

### Results

| `make difftest` | nasm 3.02 (macOS) | nasm 2.14.02 (Ubuntu 20.04) |
|---|---|---|
| differential tests | all pass | all pass; for the SIMD, x87 and system-register groups the report records what 2.14 refuses or encodes otherwise |
| coverage sweep: integer forms | 1,250 of 1,358 match; 95 not encoded; 13 differ; 107 more nasm refuses | 961 of 1,002 match; 23 not encoded; 18 differ; 463 more nasm refuses |
| coverage sweep: SIMD, x87, system registers | 6,802 forms, 38,175 lines nasm takes: all identical; nasm refuses 16 forms | 5,015 forms identical, 51 differ, 3 only 2.14 takes, 1,733 it refuses |
| corpus | 1,244 assembled: 1,167 match, 36 differ, 41 nasm refuses | 1,117 match, 55 differ, 72 nasm refuses |

Of the 95 integer forms not encoded, 67 are APX's (REX2 and EVEX's map
4). The other 28 are shifts with the count in `cx` or `ecx` (16), which
nasm 3 writes with the count in `cl` (`shl ecx, cx` is `shl ecx, cl`),
LEA of a number (3), the immediate form of the hint NOPs (3), MONITOR
written without operands (1), and near jumps and calls to a number on a
line assembled alone (5; in a program they work). Per family, a form is
identical when every line of it that nasm takes is the same bytes, and
refused when nasm takes none of its lines; in these families goose-asm
encodes every form nasm 3.02 takes:

| family | forms | encoded | identical | differ | nasm 3.02 refuses | identical (2.14.02) | differ (2.14.02) | nasm 2.14.02 refuses |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SSE | 68 | 68 | 68 | 0 | 0 | 68 | 0 | 0 |
| SSE2 | 167 | 167 | 167 | 0 | 0 | 163 | 2 | 2 |
| SSE3 | 10 | 10 | 10 | 0 | 0 | 10 | 0 | 0 |
| SSSE3 | 16 | 16 | 16 | 0 | 0 | 16 | 0 | 0 |
| SSE4.1 | 57 | 57 | 57 | 0 | 0 | 57 | 0 | 0 |
| SSE4.2 | 5 | 5 | 5 | 0 | 0 | 5 | 0 | 0 |
| SSE4A | 6 | 6 | 6 | 0 | 0 | 6 | 0 | 0 |
| MMX | 116 | 116 | 116 | 0 | 0 | 116 | 0 | 0 |
| AES-NI | 6 | 6 | 6 | 0 | 0 | 6 | 0 | 0 |
| PCLMULQDQ | 5 | 5 | 5 | 0 | 0 | 5 | 0 | 0 |
| SHA | 8 | 8 | 8 | 0 | 0 | 8 | 0 | 0 |
| GFNI | 3 | 3 | 3 | 0 | 0 | 3 | 0 | 0 |
| CRC32 | 8 | 8 | 8 | 0 | 0 | 4 | 1 | 3 |
| POPCNT | 3 | 3 | 3 | 0 | 0 | 3 | 0 | 0 |
| LZCNT | 3 | 3 | 3 | 0 | 0 | 3 | 0 | 0 |
| ADX | 4 | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 3DNow! | 29 | 29 | 29 | 0 | 0 | 29 | 0 | 0 |
| x87 | 221 | 221 | 221 | 0 | 0 | 221 | 0 | 0 |
| Segment, control, debug | 32 | 16 | 16 | 0 | 16 | 16 | 0 | 13 |
| AVX | 1,192 | 1,192 | 1,192 | 0 | 0 | 1,192 | 0 | 0 |
| AVX2 | 302 | 302 | 302 | 0 | 0 | 302 | 0 | 0 |
| FMA | 192 | 192 | 192 | 0 | 0 | 192 | 0 | 0 |
| F16C | 4 | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| BMI1 | 14 | 14 | 14 | 0 | 0 | 10 | 0 | 4 |
| BMI2 | 84 | 84 | 84 | 0 | 0 | 16 | 0 | 68 |
| VAES | 8 | 8 | 8 | 0 | 0 | 8 | 0 | 0 |
| VPCLMULQDQ | 10 | 10 | 10 | 0 | 0 | 10 | 0 | 0 |
| GFNI (VEX) | 12 | 12 | 12 | 0 | 0 | 12 | 0 | 0 |
| AVX-VNNI | 8 | 8 | 8 | 0 | 0 | 0 | 0 | 8 |
| AVX-IFMA | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 4 |
| AVX-NE-CONVERT | 16 | 16 | 16 | 0 | 0 | 0 | 0 | 16 |
| AVX-VNNI-INT8 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 12 |
| AVX-VNNI-INT16 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 12 |
| SHA512 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 3 |
| SM3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 3 |
| SM4 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 4 |
| CMPccXADD | 60 | 60 | 60 | 0 | 0 | 0 | 0 | 60 |
| MSR-IMM | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 2 |
| AVX512 mask | 292 | 292 | 292 | 0 | 0 | 63 | 0 | 229 |
| AMX | 38 | 38 | 38 | 0 | 0 | 0 | 0 | 38 |
| XOP | 150 | 150 | 150 | 0 | 0 | 150 | 0 | 0 |
| FMA4 | 128 | 128 | 128 | 0 | 0 | 128 | 0 | 0 |
| TBM | 22 | 22 | 22 | 0 | 0 | 20 | 0 | 2 |
| LWP | 8 | 8 | 8 | 0 | 0 | 8 | 0 | 0 |
| VEX, other | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 2 |
| AVX512-F | 1,763 | 1,763 | 1,763 | 0 | 0 | 1,289 | 0 | 474 |
| AVX512-BW | 560 | 560 | 560 | 0 | 0 | 464 | 0 | 96 |
| AVX512-DQ | 177 | 177 | 177 | 0 | 0 | 177 | 0 | 0 |
| AVX512-CD | 18 | 18 | 18 | 0 | 0 | 18 | 0 | 0 |
| AVX512-ER | 14 | 14 | 14 | 0 | 0 | 14 | 0 | 0 |
| AVX512-PF | 16 | 16 | 16 | 0 | 0 | 16 | 0 | 0 |
| AVX512-FP16 | 368 | 368 | 368 | 0 | 0 | 0 | 0 | 368 |
| AVX512-BF16 | 15 | 15 | 15 | 0 | 0 | 0 | 0 | 15 |
| AVX512-VNNI | 24 | 24 | 24 | 0 | 0 | 24 | 0 | 0 |
| AVX512-IFMA | 6 | 6 | 6 | 0 | 0 | 6 | 0 | 0 |
| AVX512-VBMI | 18 | 18 | 18 | 0 | 0 | 18 | 0 | 0 |
| AVX512-VBMI2 | 90 | 90 | 90 | 0 | 0 | 42 | 48 | 0 |
| AVX512-BITALG | 9 | 9 | 9 | 0 | 0 | 9 | 0 | 0 |
| AVX512-VPOPCNTDQ | 6 | 6 | 6 | 0 | 0 | 6 | 0 | 0 |
| AVX512-VP2INTERSECT | 6 | 6 | 6 | 0 | 0 | 0 | 0 | 6 |
| AVX512-4FMAPS | 4 | 4 | 4 | 0 | 0 | 2 | 0 | 2 |
| AVX512-4VNNIW | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 2 |
| AVX512-BMM | 7 | 7 | 7 | 0 | 0 | 0 | 0 | 7 |
| GFNI (EVEX) | 18 | 18 | 18 | 0 | 0 | 18 | 0 | 0 |
| VAES (EVEX) | 24 | 24 | 24 | 0 | 0 | 24 | 0 | 0 |
| VPCLMULQDQ (EVEX) | 30 | 30 | 30 | 0 | 0 | 30 | 0 | 0 |
| SM4 (EVEX) | 6 | 6 | 6 | 0 | 0 | 0 | 0 | 6 |
| AVX10.2 | 260 | 260 | 260 | 0 | 0 | 0 | 0 | 260 |
| AMX-AVX512 | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 12 |
| **all** | **6,802** | **6,786** | **6,786** | **0** | **16** | **5,015** | **51** | **1,733** |

nasm 3.02 refuses 16 forms of the segment, control and debug family
because they are 32-bit only and the sweep writes 64-bit lines; the
difftest's 32-bit group covers them. Each difference is listed in
[test/nasm](test/nasm), one report per nasm version, and they come down
to the following.

### Where goose-asm differs from nasm

**Wrong code**, which assembles and does something else:

- **Local labels are not scoped.** nasm attaches `.loop` to the label
  before it, so two functions can each have a `.loop`. goose-asm keeps one
  `.loop`, the last, and both branches go to it.
- **Indirect jumps, calls and pushes through memory without a size**
  (`jmp [rax]`, `call [rax]`, `push [rax]`) take the 16-bit form (a `66`
  prefix). With `qword` they are right.
- **`push` with an immediate of 0x80 to 0xff** takes the sign-extended
  8-bit form, so it pushes -128 to -1. **0x100 to 0xffff** takes the 16-bit
  form (`66 68`), which moves rsp by 2.
- **`enter` with one operand** (`enter 26`) puts it in the wrong field;
  `enter 26, 0` is right.
- **32-bit address registers in 64-bit mode**: `clzero eax`,
  `invlpga eax, ecx`, `monitor eax, ecx, edx`, `monitorx` and `umonitor ecx`
  lack the `67` prefix, so they use the 64-bit registers.
- **`[rel 0x1000]`**, `rel` on a number, is RIP-relative, a different
  address from nasm's absolute one.
- **A single line assembled alone** (`assemble`, not a program) takes an
  undefined name as 0: `mov rax, foo` is `mov eax, 0`. In a program it is an
  error.
- **`jmpe` with an immediate** takes a 16-bit offset (`66 0f b8 iw`), where
  nasm writes a 32-bit one.

**Expressions**: nasm's `/`, `%` and `>>` are unsigned, its signed ones
are `//` and `%%` (and `>>>` from nasm 3), and it masks a shift count to
6 bits. goose-asm's `/`, `%` and `>>` are signed, it has none of the
other three, and a shift by 64 or more shifts everything out: `-7/2` is
-3, `-8 >> 1` is -4 and `1 << 64` is 0, where nasm gives
0x7ffffffffffffffc, 0x7ffffffffffffffc and 1.

**Sections**: `section` is accepted and ignored, so the output follows the
source: `.data` written first comes first, where `nasm -f bin` puts `.text`
first.

**Size choices**, where both encodings run the same:

- `[rcx*2]` as a SIB with a 32-bit displacement (nasm: `[rcx+rcx]`);
- `mov eax, [0x1000]` in 32-bit mode through ModRM (nasm: the moffs form);
- `xchg eax, ebx` as `87 c3` (nasm: `93`);
- a short jump to a numeric target that fits (nasm keeps it near);
- a repeated `rep`, or one on an instruction whose own prefix is the same,
  is written twice (nasm writes one), and `wait` follows `repne` (nasm puts
  it first).

**Against nasm 2.14.02**, goose-asm follows nasm 3.02's table, and the
report records where 2.14 does otherwise:

- instructions it does not know: AVX512-FP16, AVX512-BF16, VP2INTERSECT,
  4VNNIW, AVX512-BMM, AVX10.2, AMX and AMX-AVX512, SHA512, SM3, SM4,
  CMPccXADD, URDMSR and UWRMSR, the immediate forms of `rdmsr` and
  `wrmsrns`, the `{vex}` forms of AVX-VNNI, AVX-IFMA, AVX-NE-CONVERT and
  AVX-VNNI-INT8/INT16, and `endbr64`, `serialize`, `clui`, `uiret` and
  others, which it reads as labels;
- nasm 3's other names and shorter forms: the comparisons into a mask
  register (`vcmpeqps k1, zmm2, zmm3`, `vpcmpltud k1, zmm2, zmm3`), the
  mask instructions without the K or the size (`ktest`, `kmov`,
  `andb k1, k2, k3`), with two operands (`kandw k1, k2`) or a 16-bit
  register (`kmovw k1, ax`), BMI's forms with two operands
  (`andn eax, ebx`) or a count register of another size
  (`shlx eax, ebx, cl`), `rolx`, and `crc32 eax, rbx`;
- an explicit size on a memory operand, which 2.14 refuses for many forms
  (`cmpps xmm1, oword [rax], 7`, `pshufb xmm1, oword [rax]`,
  `subsd xmm0, qword [rax]`, `movhpd qword [rax], xmm1`,
  `vcmpss xmm1, xmm2, dword [rax], 7`), and `addpd xmm0, qword [rax]`,
  whose size nasm 3 does not check;
- rounding after the last operand of `vcvtsi2ss`, `vcvtsi2sd`,
  `vcvtusi2ss` and `vcvtusi2sd` (`vcvtsi2ss xmm1, xmm2, eax, {rz-sae}`),
  where 2.14 wants it before, and 4FMAPS with registers 16-31;
- encodings that are its own bugs, fixed since: VPSHLDV and VPSHRDV get a
  stray immediate byte, `vpcompressb` and `vpcompressw` scale an 8-bit
  displacement by 4 and 8 instead of 1 and 2, `vpexpandb` and `vpexpandw`
  swap their registers, `ptwrite` lacks its F3 prefix and `retw 0x100`
  its 66;
- longer encodings where nasm 3 writes shorter ones that run the same:
  REX.W in `crc32 rdx, bl`, `pextrw rcx, xmm2, 7`, `pinsrw xmm1, rdx, 7`
  and `str rdx`, 66 or REX.W in `smsw`, and MOVSX or MOVSXD for
  `movsx ax, al`, `movsx eax, ax` and `movsx rax, eax`, where nasm 3
  writes `cbw`, `cwde` and `cdqe`;
- `66 67` where nasm 3 writes `67 66` (`crc32 eax, word [eax]`), `{vex2}`
  ignored where a two-byte prefix cannot do (`{vex2} vaddps xmm0, xmm1,
  xmm8`), and the Cyrix `rsdc` and `svdc` taken in 64-bit mode, which
  nasm 3 marks 32-bit only.

## What is missing

- **Output formats**: a flat binary only; no ELF, Mach-O or COFF objects,
  so no linking.
- **Sections**: ignored, as above; one address space in source order.
- **Symbols and relocations**: `global` only picks the entry point, and an
  `extern` is a stub address, not an undefined symbol with relocations.
- **APX**: no REX2, no `r16`-`r31`, no EVEX-promoted integer forms (the new
  data destinations, `{nf}`, `{zu}`, `ccmp` and `ctest`), no `push2`,
  `pop2` or `jmpabs`. A form that is APX's fails as unsupported; the VEX
  and EVEX forms that APX shares (`andn`, `kmovw` with `{evex}`) are
  encoded in their VEX form only.
- **Other operands and prefixes**: MPX's `bnd0`-`bnd3`; the `{rex}`,
  `{rex2}`, `{nf}`, `{zu}`, `{pt}` and `{pn}` prefixes.
- **A few integer forms nasm 3 takes**: shifts with the count in `cx` or
  `ecx` (`shl ecx, cx`, which nasm writes as `shl ecx, cl` by way of the
  forms it has for `{nf}`), LEA of a number (`lea rax, 0x100`), the
  immediate form of the hint NOPs, MONITOR without operands.
- **Table macros**: of `insns.dat`'s generator lines, 23 are not expanded:
  `$eshift` and `$xshift evex=1` (APX's shifts), `$hint` (the hint NOPs) and
  `$br`, whose branch forms are generated otherwise.
- **The rest of NASM's language**: multi-line macros (`%macro`), `%if`,
  `%assign`, `%rep`, function-like `%define`, `times`, `incbin`, `org`,
  `struc`, `default rel`, 16-bit code, floating-point constants, and data
  that is a label or an expression (`dq handler`, `db 2*3`), so no jump
  tables.
- **A disassembler.**
- **Case** is mapped as ASCII only.
- **Windows**: not tested. goose-asm is Goose throughout, and `insns.dat`
  goes in through `embed_file`, which MSVC accepts at any size, but no
  build or test has run there.
- `assemble_listing_at`'s load address relocates immediates (`mov rsi, msg`)
  but not absolute memory operands (`[msg]`).

## Speed against nasm

`make bench` (`scripts/bench/bench.goose`) times goose-asm and
`nasm -f bin` as commands, start to finish (the process's start,
goose-asm's parse of `insns.dat` into its table, assembly, writing the
file), on programs of everyday instructions with short and near branches,
calls, data and `align`, which both assemble to the same bytes; the
benchmark checks that before it times. It also times `assemble_program`
in-process, with the table built. Medians of 5.

| | 20 lines | 19,050 lines | 76,140 lines |
|---|---:|---:|---:|
| **macOS arm64 (Apple M1)**: nasm 3.02 | 12.5 ms | 2,011 ms | 31,035 ms |
| goose-asm, built with clang | 14.6 ms | 63 ms | 210 ms |
| `assemble_program` | under 0.1 ms | 47 ms | 186 ms |
| **Linux x86-64 (Intel i7-8700)**: nasm 2.14.02 | 2.4 ms | 995 ms | 14,123 ms |
| goose-asm, built with clang 17 | 5.7 ms | 79 ms | 295 ms |
| goose-asm, built with GCC 14.1 | 5.8 ms | 77 ms | 295 ms |
| `assemble_program`, clang 17 and GCC 14.1 | under 0.1 ms | 71 ms both | 284 ms both |

Start-up alone (`-v`) takes goose-asm 13.9 ms and nasm 11.6 ms on the Mac,
and goose-asm 5.1 ms (clang 17) or 5.2 ms (GCC 14.1) and nasm 1.4 ms on
Linux: the difference is goose-asm's parse of `insns.dat` into its table,
which every run does. The table now has 8,567 forms, where it had 6,384
before the SIMD work, in less memory, and start-up and a 20-line program
take the time they took then, within the noise (on the M1, 13.9 ms and
14.5 ms before, 13.9 ms and 14.6 ms now; in instructions, within 1%).
Larger programs are four to six times faster than before (the M1: 260 and
990 ms then; the i7-8700 with clang 17: 452 and 1,766 ms), because an
instruction now finds its forms through an index by mnemonic rather than
by scanning the whole table. The first lookup builds the index, which
costs a one-line program about a million instructions more than before
(2.7%, some 0.1 ms on the M1); 20 lines have paid it back.

nasm's time on the large programs is its default multipass optimization
(`-Ox`), which settles every branch's size: on 19,050 lines nasm 3.02 takes
2.0 s on the Mac, against 0.13 s at `-O1`, whose output is 3% larger.
goose-asm writes the `-Ox` bytes.

## Building and testing

goose v2026.6 or later (`embed_file`), and for `make difftest` and
`make bench` nasm and git (they fetch
[goose-sys](https://github.com/SorinS/goose-sys) for running processes;
the package itself needs nothing). Compiling goose-asm's C takes about 3 s
with clang -O2 on the M1 and 5 s with clang 17 or 5.5 s with GCC 14.1 -O2
on the i7-8700 (2.3, 3.7 and 3.9 s before the SIMD work).

```bash
make build          # bin/goose-asm
make test           # the tests under the JIT at -O0, -O2 and --debug, and the example
make test-native    # the tests built with the C compiler (GOOSE_CC)
make difftest       # against nasm (NASM=path; REPORT=file for the list of differences)
make bench          # the speed against nasm
make baseline       # rewrite the regression baseline after an intended change (read the diff)
```

The compiler is `GOOSE`, else `goose` on the PATH, else
`../goose.git/build/goose`.

- `test/table.goose`: the embedded `insns.dat` against the file, the whole
  table parsed (5,502 forms), lines split into fields, the macros expanded
  (8,567 forms) and the expanded table against the recorded one.
- `test/units.goose`: the vector, mask, tile, x87 and system registers and
  the decorations as operands, a few SIMD encodings, `detect_bits`,
  64-bit-only forms refused in 32-bit mode, single lines against a buffer's
  labels, quoting and number parsing.
- `test/regression.goose`: the 44,644 cases of the baseline.
- `test/sweep.goose`: the coverage sweep's lines, which the difftest and
  the regression baseline both use.
- `test/difftest.goose`: against nasm, as above.

| goose v2026.7 | `make test` | `make test-native` | `make difftest` |
|---|---|---|---|
| macOS arm64 | 9/9 and the example | 3/3 with clang | nasm 3.02: all pass |
| Linux x86-64 | 9/9 and the example | 3/3 with clang 17, with GCC 14.1 | nasm 2.14.02: all pass |

goose v2026.6 gives the same results, with the same difftest reports.

## Layout

```
asm.goose, asm.build          the package's entry (namespace asm) and its sidecar
text.goose, macros.goose,     its other modules
generators.goose, operands.goose,
encode.goose, vector.goose, expr.goose,
preproc.goose, program.goose
insns.dat                     NASM's instruction table, embedded by asm.goose
tools/goose-asm.goose         the command
examples/                     hello.asm, assembled, listed and checked by hello.goose
test/                         the tests (programs of their own, excluded from the package)
test/fixtures/                the regression baseline (expected.txt, table.txt) and its inputs (cases.txt, random.txt)
test/nasm/                    the difftest's reports, per nasm version
scripts/bench/                the benchmark against nasm
```

## License

Apache 2.0. `insns.dat` is NASM's, BSD-2-Clause ([NOTICE](NOTICE)).
