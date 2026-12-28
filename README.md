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
| `table()` | the expanded instruction table, 6,384 forms |

`Listing`, `Symbols` and `PreprocessResult` are root structs: the caller
declares one (`var l = asm::Listing { .. };`) and passes it in.

## What it assembles

- **Modes**: `BITS 64` (the default) and `BITS 32`, chosen by the first
  `BITS` line.
- **Instructions**: the integer instructions of the table whose code-string
  tokens the encoder implements: legacy and REX prefixes, ModRM, SIB and
  displacements, immediates (two for `ENTER`), RIP-relative operands,
  `rel8`/`rel32` branches sized as nasm sizes them (short when the target
  fits, settled over passes), the `SETcc` and `CMOVcc` families, `rep`,
  `repe`, `repne` and `lock` on the same line.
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
  32-bit mode, `rep` and `lock`. Each group has its pass rule; most must
  match exactly.
- **The coverage sweep** takes every integer form of the table, writes one
  instruction for it (1,242 lines), and assembles each with both.
- **The corpus**: every line and program of the regression baseline that
  goose-asm assembles (the hand-written cases of `test/fixtures/cases.txt`,
  the sweep, 2,000 pseudo-random lines, each single line also as a program)
  goes past nasm too, and each difference is written to a report.
- **The regression baseline** (`make test`) holds goose-asm to its recorded
  results for all 6,313 cases: bytes, error messages, listings,
  preprocessor output.

### Results

| `make difftest` | nasm 3.02 (macOS) | nasm 2.14.02 (Ubuntu 20.04) |
|---|---|---|
| differential tests | all pass | all pass |
| coverage sweep | 1,016 of 1,167 forms match; 129 not encoded; 22 differ; 75 more nasm refuses | 878 of 1,012 match; 87 not encoded; 47 differ; 230 more nasm refuses |
| corpus | 1,029 assembled: 950 match, 37 differ, 42 nasm refuses | 928 match, 54 differ, 47 nasm refuses |

The forms not encoded are mostly the VEX, EVEX, XOP and APX ones (see
what is missing). Each difference is listed in [test/nasm](test/nasm), one
report per nasm version, and they come down to the following.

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
- **REX before a mandatory prefix**: the 64-bit forms of `crc32`,
  `ptwrite`, `incsspq`, `rdsspq`, `wrussq`, `aand`, `aor` and `axor` put REX
  before their `f2`, `f3` or `66` prefix, where the CPU ignores it.
- **`enter` with one operand** (`enter 26`) puts it in the wrong field;
  `enter 26, 0` is right.
- **32-bit address registers in 64-bit mode**: `clzero eax`,
  `invlpga eax, ecx`, `monitor eax, ecx, edx`, `monitorx` and `umonitor ecx`
  lack the `67` prefix, so they use the 64-bit registers.
- **`[rel 0x1000]`**, `rel` on a number, is RIP-relative, a different
  address from nasm's absolute one.
- **A single line assembled alone** (`assemble`, not a program) takes an
  undefined name as 0: `mov rax, cs` is `mov eax, 0`. In a program it is an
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

**Against nasm 2.14.02** the coverage sweep also differs on `movsx ax, al`
and `movsx eax, ax`, which goose-asm writes as `cbw` and `cwde` as nasm 3
does and 2.14 does not, and on instructions 2.14 does not know (`endbr64`,
`serialize`, `clui`, …), which it reads as labels.

## What is missing

- **Output formats**: a flat binary only; no ELF, Mach-O or COFF objects,
  so no linking.
- **Sections**: ignored, as above; one address space in source order.
- **Symbols and relocations**: `global` only picks the entry point, and an
  `extern` is a stub address, not an undefined symbol with relocations.
- **SIMD and other encodings**: no VEX, EVEX or XOP (AVX, AVX-512, the
  mask registers), no APX (REX2, the new data destinations), no x87
  register operands (`st1`), no segment, control or debug register operands.
- **Table macros**: of `insns.dat`'s generator lines, 48 are not expanded:
  `$eshift` and `$xshift` (the APX shift forms and RORX, SARX, SHLX, SHRX),
  `$k` (the AVX-512 mask instructions, `kmov` and the rest) and `$hint`
  (the hint NOPs). The branch forms of `$br` are generated otherwise.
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
| **macOS arm64 (Apple M1)**: nasm 3.02 | 12.7 ms | 2,001 ms | 30,754 ms |
| goose-asm, built with clang | 14.1 ms | 254 ms | 988 ms |
| `assemble_program` | under 0.1 ms | 240 ms | 978 ms |
| **Linux x86-64 (Intel i7-8700)**: nasm 2.14.02 | 2.3 ms | 1,001 ms | 14,190 ms |
| goose-asm, built with clang 17 | 5.4 ms | 457 ms | 1,773 ms |
| goose-asm, built with GCC 14.1 | 5.8 ms | 467 ms | 1,819 ms |
| `assemble_program`, clang 17 and GCC 14.1 | under 0.1 ms | 431 and 444 ms | 1,727 and 1,789 ms |

Start-up alone (`-v`) takes goose-asm 13.7 ms and nasm 11.4 ms on the Mac,
and goose-asm 5.9 ms (clang 17) or 5.5 ms (GCC 14.1) and nasm 1.6 ms on
Linux: the difference is goose-asm's parse of `insns.dat` into its table,
which every run does.

nasm's time on the large programs is its default multipass optimization
(`-Ox`), which settles every branch's size: on 19,050 lines nasm 3.02 takes
2.0 s on the Mac, against 0.13 s at `-O1`, whose output is 3% larger.
goose-asm writes the `-Ox` bytes.

## Building and testing

goose v2026.6 or later (`embed_file`), and for `make difftest` and
`make bench` nasm and git (they fetch
[goose-sys](https://github.com/SorinS/goose-sys) for running processes;
the package itself needs nothing). Compiling goose-asm's C takes about 2 s
with clang -O2 on the M1 and 4 s with clang 17 or GCC 14.1 -O2 on the
i7-8700; on the M1 the embedded table accounts for some 0.2 s of it.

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
  table parsed (5,493 forms), lines split into fields, the size macros
  expanded (6,384 forms) and the expanded table against the recorded one.
- `test/units.goose`: `detect_bits`, 64-bit-only forms refused in 32-bit
  mode, single lines against a buffer's labels, quoting and number parsing.
- `test/regression.goose`: the 6,313 cases of the baseline.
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
encode.goose, expr.goose,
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
