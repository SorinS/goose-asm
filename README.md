# goose-asm

An x86 and x86-64 assembler for [Goose](https://github.com/aardappel/goose),
written in Goose. It reads NASM's language, its preprocessor included, and
writes a flat binary, an ELF64 object, a Mach-O object for x86-64 macOS or a
COFF object for Windows byte for byte as `nasm -f bin`, `-f elf64`, `-f
macho64`, `-f win64` and `-f win32` do, with nasm's warnings and a listing
in nasm's format. NASM's own instruction table, `insns.dat`, drives it: its
macros are expanded as nasm's `preinsns.pl` expands them, forms are picked
as nasm's matcher picks them and encoded as nasm's encoder encodes them.

| | | |
|---|---|---|
| `asm` | the library | single instructions, whole programs and their listings, the preprocessor, the per-line entry points an editor uses |
| `goose-asm` | the command | `goose-asm [-f bin\|elf64\|macho64\|win64\|win32] [-o out] [-l list] [-d NAME[=VALUE]] [-u NAME] [--before LINE] [-i dir] [-g] [--cfi] file.asm` |
| `goose-ndisasm` | the disassembler's command | `goose-ndisasm [-b 16\|32\|64] [-o origin] [-e skip] [--labels\|--source] file`: ndisasm's listing, or a program that assembles back to the same bytes ([The disassembler](#the-disassembler)) |
| `asm.arm64` | the AArch64 half | an AArch64 assembler and disassembler in GNU as's syntax, to a flat image, an ELF64 object as GNU as writes it, or a Mach-O object for Apple silicon ([AArch64](#aarch64)) |
| `goose-asm-arm64` | its command | `goose-asm-arm64 [-f bin\|elf\|macho] [--gprefix STR] [-I dir] [-g] [--cfi] [-o out] [--origin ADDR] file.s`, `goose-asm-arm64 -d file.bin` |

## Using it

### The command

```bash
make build                                  # bin/goose-asm
bin/goose-asm -o hello examples/hello.asm   # the same bytes as nasm -f bin -o hello examples/hello.asm
bin/goose-asm -dNO_VGA -l kernel.lst kernel.asm   # nasm's -d and its listing
bin/goose-asm -E -i inc prog.asm            # the preprocessed text
bin/goose-asm -f elf64 examples/elf/hello.asm && cc examples/elf/hello.o -o hello   # an object to link
bin/goose-asm -f macho64 --gprefix _ examples/macho/hello.asm && cc -arch x86_64 examples/macho/hello.o -o hello   # macOS
```

The output formats, as nasm names them:

| `-f` | what | in | for |
|---|---|---|---|
| `bin` (the default) | a flat binary: the sections laid out as nasm's `outbin`, `org` | 64-bit mode (`BITS` to change) | boot sectors, kernels, firmware, shellcode, emulators |
| `elf64` | a relocatable ELF64 object (`.o`) | 64-bit mode | Linux, the BSDs: `cc`, `ld` (bfd, gold, lld) |
| `macho64` | a Mach-O object for x86-64 (`.o`) | 64-bit mode | macOS on an Intel Mac, or under Rosetta on Apple silicon: `cc -arch x86_64`, Apple's `ld` |
| `win64` | a COFF object for x64 Windows (`.obj`) | 64-bit mode | `link`, `lld-link` |
| `win32` | a COFF object for x86 Windows (`.obj`) | 32-bit mode | `link`, `lld-link` |

`make example-elf` links and runs [examples/elf](examples/elf) with the C
library; `make example-macho` links and runs [examples/macho](examples/macho)
on macOS (x86-64, under Rosetta on Apple silicon); `make example-win` links
[examples/win](examples/win) into PE executables with lld-link. Without
`-o` the output is the input's name without its extension, with `.o` for
ELF and Mach-O and `.obj` for COFF (`goose-asm.out` where that would be the
input itself). A COFF object holds the time it was made and the input's
name, as nasm's does;
`--reproducible` leaves both out, as nasm's does. `-d NAME[=VALUE]`
(or `-D`) defines a macro before the first line, `-u NAME` (or `-U`)
undefines one, `-p FILE` (or `-P`) includes a file first. `%include` and
`incbin` look in the current directory, then in each `-i` (or `-I`)
directory. `-l FILE` writes a listing in nasm's format. `-g` (or `-F
dwarf`, `-gdwarf`) adds nasm's DWARF to an ELF64 or a Mach-O object ([Debug
information](#debug-information)); `--cfi` adds unwind information for the
functions goose-asm can follow ([Unwind information](#unwind-information)).
`--gprefix STR`,
`--gpostfix STR`, `--lprefix STR` and `--lpostfix STR` (and nasm's other
spellings, `--prefix`, `--postfix`, `--suffix`, `--gsuffix`, `--lsuffix`)
put STR before or after the names of an object's global and extern
symbols (`g`) or its other ones (`l`). `-Ox`, nasm's default, is the only
optimization level. nasm's default warnings go to standard error as
`FILE:LINE: warning: TEXT [-w+NAME]` and into the listing where nasm puts
them; `-w` and `-W` are taken and change nothing. Warnings and errors are
at the place nasm names: the file and line `%line` gives, a macro's caller,
with nasm's `... from macro` lines. On an error nothing is
written and the exit code is 1.

### The library

A program declares the package once, in its root file:

```goose
import asm from "SorinS/goose-asm@v1.0.0";   // or a path to a checkout: "../goose-asm.git"

fn main() {
    // One instruction, in 64-bit mode: the bytes, and an error or "".
    let b, err = asm::assemble("mov rax, [rbx+rcx*4+8]");
    print(b.len, " bytes ", err);

    // A program: labels and branches, data, EQU, macros, %include.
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
| `assemble(src)`, `assemble_mode(src, mode)` | one instruction, in `BITS64` (the default), `BITS32` or `BITS16` |
| `assemble_program(src)` | a whole program to a flat image |
| `assemble_listing(l, src)`, `assemble_listing_at(l, src, origin)` | the same into a `Listing`: the bytes, a span per instruction line, the entry point (`global`, `_start` or `main`), the externs; at a load address |
| `assemble_listing_for(l, src, origin, resolve)` | with `%include` and `incbin` resolved by `resolve`, a function value: `{ name, text => … }` appends the file and returns "" or an error |
| `assemble_file(l, src, opts, resolve)` | as the command assembles: `Options` holds the predefinitions (`%define`, `%undef` and `%include` lines, as `-d`, `-u` and `-p` make them), the input's name, the output format (`"bin"`, `"elf64"`, `"macho64"`, `"win64"`, `"win32"`), the symbol prefixes and suffixes (`mangle`), whether to keep what a listing needs (`listing`), debug information (`debug: "dwarf"`, the input's directory, `debug_dir`, and for Mach-O its name there, `debug_base`) and unwind information (`cfi`); `l.bytes` is the flat binary or the object file, `l.warns` the warnings, `l.cfi_why` the functions given no unwind information and why |
| `listing_text(out, l)` | the listing of an `assemble_file` made with `listing: true`, in nasm's format |
| `preprocess(src)`, `preprocess_into(r, src)`, `preprocess_with(r, src, resolve)`, `preprocess_opts(r, src, predefs, name, format, resolve)` | the preprocessor alone: the text, and where each line came from |
| `collect_symbols(s, src)`, `collect_labels(s, src)` | the names a buffer defines (labels, EQU constants, externs) |
| `assemble_line_with(line, s, mode)`, `assemble_line(line, labels)` | one line of a buffer against those names, as an editor checks a line |
| `detect_bits(src)` | the mode a program asks for |
| `table()` | the expanded instruction table, 9,696 forms (the assembler reads a mnemonic's forms when it first meets it) |
| `disassemble(code, mode, addr)`, `disassemble_source(code, mode, addr, labels)`, `disassembly_text(out, code, mode, origin, how)` | the disassembler ([The disassembler](#the-disassembler)) |

`Listing`, `Symbols` and `PreprocessResult` are root structs: the caller
declares one (`var l = asm::Listing { .. };`) and passes it in.

## What it assembles

- **Modes**: `BITS 64` (the default), `BITS 32` and `BITS 16`, and `USE16`,
  `USE32`, `USE64`, anywhere in a program.
- **Instructions**: every form of the table but APX's, chosen as nasm 3.02
  chooses them:
  - the integer instructions: legacy, REX and `{rex}` prefixes in nasm's
    order, ModRM, SIB and displacements as nasm's `process_ea` picks them
    (`[rcx*2]` is `[rcx+rcx]`, `nosplit`, `rel` and `abs`, the base a
    register's place decides), immediates and their sizes (`push 0x80` is
    `68 80 00 00 00`), 16- and 32-bit addressing, moffs, far jumps and
    calls, `rel8`/`rel16`/`rel32` branches sized as nasm sizes them (short
    when the target fits, settled over passes), every condition code,
    `rep`, `repe`, `repne` and `lock`;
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
- **Encoding prefixes**: `{vex}`, `{vex2}`, `{vex3}`, `{evex}` and `{rex}`,
  before the mnemonic or its first operand. nasm needs `{vex}` for the VEX
  forms of AVX-VNNI, AVX-IFMA, AVX-NE-CONVERT and AVX-VNNI-INT8/INT16,
  which it otherwise leaves to their EVEX forms; so does goose-asm.
- **Data and space**: `db` to `dz` with numbers, expressions, labels
  (`dq handler`, `dd label - $`), strings (padded to whole elements),
  floating-point constants in nasm's formats (8-bit, half, single, double,
  x87 extended, quad; decimal, hexadecimal, `__?Infinity?__` and the NaNs),
  `?`, `dup`, a size keyword on an item, nasm's string functions
  (`__?utf16?__('…')` and the rest); `resb` to `resz`; `times`; `incbin`
  (file, offset, length); `align` and `alignb`, with a fill (`align 16,
  db 0xcc`); `struc`/`endstruc` and `istruc`/`at`/`iend`.
- **Sections**: `section` and `segment` with nasm's attributes (`progbits`
  and `nobits`, `alloc`, `exec`, `write`, `tls`, `align=`, and for a flat
  binary `start=`, `vstart=` and `valign=`), the known sections' defaults
  (`.text`, `.data`, `.rodata`, `.bss`, `.tdata`, `.tbss` and the rest),
  `sectalign`, and `__SECT__`, the directive the last `section` made. A
  flat binary lays them out as nasm's `outbin` does: `.text` first, the
  progbits sections in the order they appear, each at its aligned start,
  the nobits ones after them.
- **COFF objects** for Windows, as nasm's `outcoff` writes them: sections
  in the order they were made (`.text` last when no directive named it,
  as nasm makes it in its last pass), with the `code`, `data`, `rdata`,
  `bss`, `info` and `align=` attributes and the known names' defaults
  (`.pdata` and `.xdata` for win64), long names in the string table; the
  symbol table (`.file`, the sections with their auxiliary records,
  `.absolut`, the symbols in nasm's order, `function` symbols, `@feat.00`
  for win32); relocations with their addends in the field (win64's
  `ADDR64`, `ADDR32`, `ADDR32NB` for `wrt ..imagebase` and by default in
  `.pdata` and `.xdata`, `REL32`; win32's `DIR32` and `REL32`, a 64-bit
  address zero-extended); `export` (`.drectve`) and `safeseh` (`.sxdata`).
- **ELF64 objects**, as nasm's `outelf` writes them: its section order and
  alignments, `.note.GNU-stack` as declared, the symbol table (the file,
  the sections, locals in the order they are defined, then the globals,
  externs and commons; `global main:function`, `global tbl:data 32`,
  sizes, `hidden` and the other visibilities, TLS symbols), and the
  relocations nasm picks with their addends: `R_X86_64_PC32`, `PLT32`
  (`call f wrt ..plt`), `GOTPCREL` (`[rel x wrt ..got]`), `64`, `32`, `32S`,
  `16`, `8`, `GOTTPOFF` (`wrt ..gottpoff`), `GOTPC32`, `GOTOFF64`, `PC64`
  and the rest, against a section's symbol or the extern's own; `common`
  with its alignment; `osabi`; `[gprefix _]`, `%pragma output gprefix _`
  and the other symbol prefixes and suffixes.
- **Mach-O objects** for x86-64 macOS, as nasm's `outmacho` writes them:
  `__TEXT,__text` first and always there, the other sections in the order
  they were made, by nasm's names (`.text`, `.data`, `.rodata`, `.bss` and
  the DWARF ones) or by Mach-O's (`section __DATA,__mine`), with the types
  and attributes nasm takes (`data`, `code`, `mixed`, `bss`, `zerofill`,
  `no_dead_strip`, `live_support`, `strip_static_syms`, `debug`) and their
  alignments (`align=`, raised by `align` and `sectalign`), `.rodata`'s
  `__DATA,__const` in `__TEXT` when nothing relocates it; one
  `LC_SEGMENT_64`, `LC_SYMTAB`, and `LC_BUILD_VERSION` when `build_version`
  asks for it; the symbols local first, then the defined and the undefined
  external ones sorted by name, `private_extern` globals, commons, absolute
  symbols; each relocation against a symbol, as nasm's 64-bit Mach-O has it
  (the target's own, or the symbol at or before it in its section, found as
  nasm's red-black tree finds it), its addend in the field:
  `X86_64_RELOC_BRANCH` for a call, jmp or jcc (and, nasm's rule, for any
  relative field after their opcodes), `SIGNED`, `UNSIGNED` (64-bit
  addresses only), `GOT_LOAD` and `GOT` for `wrt ..gotpcrel`, `TLV` for
  `wrt ..tlvp`; `no_dead_strip`, `build_version`, `%pragma macho` and the
  symbol prefixes and suffixes (`--gprefix _` for C's names).
- **Symbols**: labels with or without a colon (`msg db 'hi'`), local labels
  (`.loop`, scoped to the last label without a dot, with `..@` and nasm's
  other `..` names), `equ` in both spellings, `$` and `$$`, `org`,
  `absolute`, `default rel` and `default abs`, `global`, `extern`,
  `required` and `common`: symbols of an object; in a flat binary `global`
  picks the entry point, and an `extern` is a synthetic stub address per
  name, from 0x10000, for a loader or an emulator to trap.
- **Expressions**: nasm's evaluator: `+ - * / // % %% << >> >>> & | ^ ~
  !`, comparisons and `&& || ^^`, `?:`, parentheses, `seg` and `wrt`,
  character constants, numbers in every nasm radix spelling (`0x1f`,
  `1fh`, `$1f`, `0b101`, `101b`, `0o17`, `17q`, `1_000`, …); `/`, `%` and
  `>>` unsigned and shift counts masked, as in nasm; relocatable and
  absolute values kept apart.
- **Preprocessor**: nasm's: `%define`, `%xdefine`, `%idefine` and
  `%ixdefine` with and without parameters, `%undef`, `%assign`,
  `%defstr`, `%deftok`, `%strlen`, `%substr`, `%strcat`, `%+` and `%[…]`;
  `%macro`, `%imacro`, `%rmacro` with counts, ranges, greedy parameters,
  defaults and overloads, `%0 %00 %1 %{n} %+n %-n %? %??`, `%%labels`,
  `%rotate`, `%exitmacro`, `%unmacro`; `%rep` with `%exitrep`; `%if` with
  expressions and `%ifdef`, `%ifmacro`, `%ifctx`, `%ifidn`, `%ifidni`,
  `%ifid`, `%ifnum`, `%ifstr`, `%iftoken`, `%ifempty`, `%ifenv`, their n
  and `%elif` forms; `%push`, `%pop`, `%repl` and `%$names`; `%include`;
  `%error`, `%fatal`, `%warning`; `%line` and cpp's line markers (`# 12
  "x.c"`), which number the lines and name the file for the listing,
  messages and debug information as nasm's do, and the forms nasm refuses
  refused with its errors; lines that end as nasm's line reader ends them
  (a line feed, a carriage return, CR LF, a NUL or a ^Z), joined by a
  backslash just before a line feed or a carriage return; nasm's
  predefined macros (`__?NASM_MAJOR?__` and the rest, `__?FILE?__`,
  `__?LINE?__`, `__?BITS?__`, `__?OUTPUT_FORMAT?__`, and the names
  without `?`).
- **Warnings**: nasm's default ones, on standard error and in the listing
  where nasm's `list_emit` writes them (before the line their bytes start;
  a later TIMES repetition's after `<rep Nh>`): a number too large for its
  field or for 64 bits, a character constant too long, implicit `DEFAULT
  ABS`, a label alone without a colon, redundant prefixes, no operand for
  `db`, an obsolete form, an absolute address asked to be RIP-relative,
  `lock` where it cannot go, an invalid prefix for the form, `es`/`cs`/
  `ss`/`ds` in 64-bit mode, `resb` in a section with contents, `%elif` or
  `%else` after `%else`, trailing garbage after `%else` or `%endif`, an
  unterminated string, and `%warning`.
- **Accepted and ignored**: `cpu`, `float`, `warning`, any other
  `%pragma`.
- **Refused with an error**: APX's instructions; comments of other
  assemblers (`//`, `#`), with a hint; `%use`, `%local`, `%arg`,
  `%stacksize`, `%clear`, `%defalias`; `follows=` and `vfollows=`; a
  reservation of a negative size, one that would make more than 256 MiB of
  output, and one of more than 2^56 bytes in a nobits section.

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
  form takes them: 39,876 lines. nasm assembles them a few thousand to a
  run, each line between two labels whose differences end the file. The
  SIMD families are reported per family and must all match nasm 3.
- **The 16-bit sweep**: a line for each integer form with a 16-bit sample
  (16-bit registers and addressing), in `BITS 16`.
- **The language and the preprocessor**: programs of `times`, data
  expressions, `align` with a fill, `struc`, floats, `org`, local labels,
  string functions; macros, `%rep`, the conditionals, contexts; 16-bit
  programs (a boot sector, far jumps, a switch to 32-bit code); programs
  nasm refuses, which must be refused; and every item 0.2.0's README listed
  as a difference from nasm.
- **Branch sizes**: 300 pseudo-random programs of labels, jumps and calls
  between them, padding, `align` and data that names the labels, against
  nasm: the passes must settle every jump where nasm's do.
- **The corpus**: every line and program of the regression baseline (the
  hand-written cases of `test/fixtures/cases.txt`, 2,000 pseudo-random
  lines, each single line also as a program) goes past nasm too: each
  difference, and each line goose-asm refuses that nasm takes, is written
  to a report.
- **Objects**: every program of the corpus that goose-asm assembles is also
  assembled as an ELF64, a Mach-O and a win64 object (and each 32-bit one
  as a win32 object), by goose-asm and by nasm, and the objects and the
  listings compared byte for byte; so are the baseline's object cases
  (sections, symbols of every kind, relocations, warnings, prefixes,
  exports; for Mach-O each relocation type and the symbol it names, the
  directives, and what Mach-O cannot hold) and the examples.
- **Linking**: `make example-elf` links examples/elf with the C library and
  runs it: `main` calling `puts` through the PLT, functions C calls that
  call C back and use its data through the GOT, their own data in every
  kind of section, a common block, a table of absolute addresses, a TLS
  variable, and a position-dependent program with 32-bit absolute
  addresses. `make example-macho` links examples/macho on macOS for x86-64
  (under Rosetta on Apple silicon) and runs it: `main` calling `puts`,
  functions C calls that call C back and use its data through the GOT
  (`GOT_LOAD`) and its thread-local variable through its descriptor
  (`TLV`), their own data in `__TEXT,__const`, `__DATA,__data` and
  `__bss`, a common block, a table of absolute addresses, a private
  external function; assembled plain, with `-g` and with `--cfi`.
- **The regression baseline** (`make test`) holds goose-asm to its recorded
  results for all 45,417 cases, the sweep's lines among them: bytes, error
  messages, listings, objects, preprocessor output.

### Results

| `make difftest` | nasm 3.02 (macOS) | nasm 2.14.02 (Ubuntu 20.04) |
|---|---|---|
| differential tests | all pass | all pass; for the SIMD, x87, system-register, language, preprocessor and 16-bit groups the report records what 2.14 refuses or does otherwise |
| coverage sweep: integer forms | 1,570 of 1,888 identical; none different; 318 not encoded, all APX's; 131 more nasm refuses | 1,139 of 1,171 identical; 14 differ; 18 only 2.14 takes; 848 more it refuses |
| coverage sweep: SIMD, x87, system registers | 6,802 forms, 38,175 lines nasm takes: all identical; nasm refuses 16 forms | 5,015 forms identical, 51 differ, 3 only 2.14 takes, 1,733 it refuses |
| 16-bit sweep | 1,262 lines, all identical | 1,050 identical, 6 differ, 206 only 3.02 takes |
| branch sizes, 300 random programs | all identical | all identical |
| corpus | 1,481 assembled: 1,473 identical, none different, 8 nasm refuses; nasm takes 1 that goose-asm refuses (`resb -1`) | 1,409 identical, 24 differ, 48 nasm refuses; 2.14 takes 171 that goose-asm refuses |
| the corpus as ELF64 objects | 768 objects, all identical, and all 768 listings | 733 of 747 identical, 674 listings; 23 more 2.14 refuses |
| the corpus as win64 objects | 767 objects, all identical, and all 767 listings; goose-asm refuses 1 (`loop 0x10`, where nasm writes the instruction without its field) | 732 of 746 identical, 673 listings; 23 more 2.14 refuses; the rest differ where 2.14 encodes otherwise or keeps an unused extern |
| the corpus as win32 objects (its 32-bit lines and programs) | 178 objects, all identical, and all 178 listings | 173 of 176 identical, 153 listings; 2 more 2.14 refuses |
| the corpus as Mach-O objects (macho64) | 745 objects, all identical, and all 745 listings; the others both refuse (32-bit addresses, which Mach-O cannot hold, and the like) | not run |
| the baseline's object cases, examples/elf and examples/win | 18 of 18 and 5 of 5 identical, listings too | 11 of 15 cases identical, 5 listings; 3 more 2.14 refuses; 5 of 5 examples identical |
| the baseline's Mach-O object cases and examples/macho | 12 of 12 and 2 of 2 identical, listings too; the 19 cases Mach-O cannot hold both refuse | not run |

**Programs**: the [BareMetal](https://github.com/ReturnInfinity/BareMetal)
exokernel (32 files, 6,669 lines of NASM), assembled as its build.sh does,
is byte for byte nasm 3.02's kernel.sys with build.sh's flags, with none,
with each of its nine `NO_*` flags and with all nine, and so is
BareMetal-Monitor; their `-l` listings are nasm's too, line for line. Its
bootloader [Pure64](https://github.com/ReturnInfinity/Pure64), 16-, 32- and
64-bit code, gives nasm's bytes and listings for all eight of its builds.

**Objects**: the 257 assembly files the compiler
[goose-goose](https://github.com/SorinS/goose-goose) writes for its tests
(`tests/b1`, `tests/bench`) assemble with `-f elf64`, and with `-f win64`,
to nasm 3.02's objects byte for byte; the 1,535 it writes for its 49 test
programs (`--all --lines`) assemble with `-f macho64 --gprefix _ -g -F
dwarf` to nasm 3.02's Mach-O objects byte for byte, and goose-goose's
difftest passes all 49 programs on macOS under Rosetta with goose-asm as
the assembler (`-asm macho -as goose-asm -asflags "-f macho64 --gprefix _
-g -F dwarf"`), as it does with nasm. examples/macho, linked by Apple
clang 21 and ld for x86-64 and run under Rosetta, runs correctly, plain,
with `-g` and with `--cfi`. examples/elf, linked by GCC 14.1 and by clang
17, each with ld.bfd, ld.gold and ld.lld 17, as position-independent
executables and not (Ubuntu 20.04, x86-64): all 30 programs link and run
correctly. Against nasm 2.14.02 the objects that differ do so where nasm 3
changed: 2.14 keeps an extern nothing uses, aligns a section declared with
attributes but no `align=` to its default rather than to 1, and lacks some
of 3's warnings. examples/win, linked by lld-link against import libraries
llvm-dlltool makes, gives a PE32+ and a PE32 executable; they have not run
on Windows yet.

The integer forms not encoded are APX's (REX2, and EVEX's map 4 with the
new data destinations, `{nf}`, `{zu}`, `ccmp` and `ctest`), which nasm 3.02
encodes and goose-asm refuses. Per family, a form is identical when every
line of it that nasm takes is the same bytes, and refused when nasm takes
none of its lines; in these families goose-asm encodes every form nasm
3.02 takes:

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

Against nasm 3.02, these and no others:

- **APX** is refused, as above.
- **Reservations**: one of a negative size is refused (nasm takes it and
  moves backwards), and so is one that would make more than 256 MiB of
  output, or more than 2^56 bytes in a nobits section.
- **Code or data in a nobits section** (`.bss`): nasm lists its bytes and
  warns once for each piece it hands the output format; goose-asm drops it
  as nasm does, without the warnings or the listed bytes.
- **Warnings** nasm gives that goose-asm does not: the ones the list above
  leaves out (`-w+forward`'s cases, the other `pp-*` and `prefix-*` ones,
  `reloc-*` ones, which are off by default).
- **Errors** name the statement (`asm "mov eax, foo": undefined symbol
  "foo"`) where nasm names the file and line; a program nasm refuses is
  refused, but the message is goose-asm's. A warning in a macro's
  expansion is given at the call's line, without the `... from macro`
  lines nasm writes after it.
- **COFF**: a branch to a number with an 8-bit field (`loop 0x10`) is
  refused, where nasm writes the instruction without the field; a label
  in a `.text` no directive named is an undefined external, as nasm makes
  it, so name `.text` (`section .text`) in a Windows program.
- **Mach-O**: `subsections_via_symbols` (and `%pragma macho
  subsections_via_symbols`) is refused: nasm puts each global label in a
  subsection of its own, which changes how the program assembles (every
  reference across functions relocated, no short jumps), and goose-asm
  keeps one section whole. A constant defined relative to an extern (`k
  equ ext + 4`), on which nasm stops with a panic, is refused.
- **Extensions**: goose-asm takes `wrt ..gotpcrel` in an ELF64 object as
  `..got` (the name nasm gives it in Mach-O), and a bare `gprefix _` (and
  the other prefix directives) as well as the bracketed `[gprefix _]`, which
  is the only one nasm takes; in a Mach-O object the bracketed forms of its
  directives (`[build_version macos, 11, 0]`), which nasm takes as standard
  macros and `%pragma macho` only; and `ptr` after a size (`qword ptr
  [rbx]`), which nasm refuses.

**Against nasm 2.14.02**, goose-asm follows nasm 3.02's table and
preprocessor, and the report records where 2.14 does otherwise:

- instructions it does not know: AVX512-FP16, AVX512-BF16, VP2INTERSECT,
  4VNNIW, AVX512-BMM, AVX10.2, AMX and AMX-AVX512, SHA512, SM3, SM4,
  CMPccXADD, URDMSR and UWRMSR, the immediate forms of `rdmsr` and
  `wrmsrns`, the `{vex}` forms of AVX-VNNI, AVX-IFMA, AVX-NE-CONVERT and
  AVX-VNNI-INT8/INT16, and `endbr64`, `serialize`, `clui`, `uiret` and
  others, which it reads as labels; nor `{rex}`, `>>>`, shifts with the
  count in `cx` or `ecx`, LEA of a number or a label without brackets,
  the hint NOPs' immediate form, MONITOR without operands, ENTER with one
  operand, and indirect jumps, calls and pushes through memory without a
  size;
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
  swap their registers, `ptwrite` lacks its F3 prefix, `retw 0x100` its
  66, and `monitorx` with 32-bit registers its 67; and `jmpe` with an
  immediate is taken as relative, where nasm 3 writes the address;
- longer encodings where nasm 3 writes shorter ones that run the same:
  REX.W in `crc32 rdx, bl`, `pextrw rcx, xmm2, 7`, `pinsrw xmm1, rdx, 7`
  and `str rdx`, 66 or REX.W in `smsw`, and MOVSX or MOVSXD for
  `movsx ax, al`, `movsx eax, ax` and `movsx rax, eax`, where nasm 3
  writes `cbw`, `cwde` and `cdqe`;
- prefixes in another order: `66 67` where nasm 3 writes `67 66`
  (`crc32 eax, word [eax]`), `f0 67` for `67 f0`, `f3 66` for `66 f3`;
  `{vex2}` ignored where a two-byte prefix cannot do (`{vex2} vaddps xmm0,
  xmm1, xmm8`); the Cyrix, 486 and Pentium-era instructions nasm 3 marks
  32-bit only (`rsdc`, `svdc`, `ibts`, `xbts`, `cmpxchg486`, `umov`,
  `salc`, `smint`, `rdshr` and the rest) taken in 64-bit mode;
- its preprocessor: a function-like macro's arguments taken from past the
  text it is named in (`%define g f` makes `g(3)` `f(3)`), and `%exitrep`
  inside an `%if` that ends the pass only at its end.

## Debug information

`-g` (or `-F dwarf`, `-gdwarf`; `-F null` for none) gives an ELF64 object
nasm's DWARF, byte for byte as `nasm -f elf64 -g -F dwarf` writes it: a
compilation unit naming the input and its directory, `.debug_line` with a
row for each line that puts bytes in an executable section,
`.debug_aranges` for each such section, `.debug_info` and `.debug_abbrev`,
the empty `.debug_pubnames`, `.debug_frame` and `.debug_loc` nasm writes,
their relocations and the three section symbols nasm adds; a label before
data or a reservation is typed as an object, with the size nasm's debug
formats give it (nasm's quirks included: `do` 32 bytes, `dy` 64, `dz`
none, `reso` 16).

A Mach-O object gets nasm's DWARF for Mach-O, byte for byte as `nasm -f
macho64 -g -F dwarf` writes it: `__DWARF,__debug_abbrev`, `__debug_info`,
`__debug_line` and `__debug_str` after the program's sections, DWARF 2,
with no relocations; the compilation unit names the producer, the input's
name in its real path and that path's directory (`Options.debug_base` and
`debug_dir`), its high address the sum of the sizes of the sections that
hold instructions; a line program per such section, with the rows the ELF
one has, each from address 0 and ended by an advance of one byte, and the
files' directories and base names as nasm lists them (the directories
numbered from 0, nasm's).

The lines are nasm's: a macro's lines are where its body was written,
unless the macro is `.nolist`, whose lines are its call's. `%line N[+M]
[FILE]` and cpp's line markers (`# N "FILE"`) number the lines as nasm's
do: the `%line` line itself is N, the next line N+M, M is 1 when it is
not given and 0 holds a run of lines at N, and FILE names the file from
there on; the listing, the warnings and the errors use the same numbers.
goose-goose writes `%line N+0 FILE.goose` before each run of a Goose
line's instructions, so its objects' line tables point into the Goose
source.

| `make difftest`, nasm 3.02 | |
|---|---|
| the corpus as ELF64 objects with `-g -F dwarf`, and 14 programs for the lines (macros, `.nolist` ones, `%rep`, `%line` with and without a step or a file, line markers, goose-goose's `%line N+0` with file switches) | 782 objects, all identical |
| the same as Mach-O objects (`-f macho64 -g -F dwarf`) | 757 objects, all identical |
| `%line`'s forms: the 35 of Graken's corpus with nasm's verdicts, and 27 more (what ends the directive's name, strings and blanks in the file's name, a line marker's C escapes, control characters, numbers past 32 bits) | nasm refuses 32, and goose-asm refuses them with the same kind of error; the 30 it takes give the same objects, listings and warnings; as ELF64 and as Mach-O objects |
| lines that end at a carriage return, CR LF, a NUL or a ^Z, a backslash before each; `%line` in a skipped branch, a macro's body and `%rep` | 27 programs, all as nasm's, as ELF64 and as Mach-O objects |

Over 1,716 assembly files goose-goose wrote for its tests, with `%line
N+0 FILE.goose` before each run of instructions (and with none, with
`+1` steps, with file switches), the objects, listings and warnings are
nasm's; `llvm-dwarfdump --verify` finds no errors in examples/elf's
objects. The 1,535 files goose-goose writes for its 49 test programs
(with `--all --lines`), assembled with `-f macho64 --gprefix _ -g -F
dwarf`, are nasm's Mach-O objects byte for byte.

## Unwind information

`--cfi` gives an ELF64 object unwind information, which nasm cannot write
(it has no `.cfi_*` directives): `.eh_frame` for each function whose stack
use goose-asm can follow from its instructions, and with `-g` the same in
`.debug_frame`. Unwinders (libgcc's and LLVM's, behind C++ exceptions and
`backtrace()`), debuggers and profilers then walk through those functions.
A function is a global label in an executable section, up to the next
global label there or the section's end, and its instructions
(goose-asm's bytes, decoded) must keep to this shape, which
goose-goose's functions have:

- a prologue: pushes of callee-saved registers (rbx, rbp, r12-r15), then
  at most one `sub rsp, N`;
- a body that does not write rsp, but for calls;
- before each `ret` an epilogue that undoes the prologue: `add rsp, N`,
  then the pops in the reverse order, with instructions between them that
  leave rsp and the flow alone; or the same before a `jmp` out of the
  function, a tail call (to an extern, another section, a place outside
  the function or its own start);
- a panic path: `sub rsp, N` in the body, then code that does not write
  rsp, to a call that does not return, followed by a label or the
  function's end (the label is in the body's state again).

Any other function gets no unwind information (`--cfi-report` says which,
and why: a push or pop elsewhere, another write to rsp, `leave`, a label
inside an epilogue, data among the instructions), and a program with none
gives the object it gives without `--cfi`. Without `--cfi` nothing
changes. The CFA is rsp plus an offset throughout, the return address at
CFA-8, each saved register where its push put it. The encoding is LLVM's:
`clang -c` of the same code with the matching `.cfi_*` directives gives
the same `.eh_frame` bytes, and with `-gdwarf-3` the same `.debug_frame`
(the CIE every x86-64 object has, "zR" with pc-relative 4-byte addresses;
an FDE per function, `R_X86_64_PC32` to its section's symbol, and
`R_X86_64_64` and `R_X86_64_32` in `.debug_frame`; `remember_state` and
`restore_state` around an epilogue with code after it).

A Mach-O object gets `__TEXT,__eh_frame` for the same functions (nasm
writes no unwind information for Mach-O either), in LLVM's encoding for
Mach-O: the CIE with pc-relative 8-byte addresses, FDEs padded to 8
bytes, each FDE's start the distance from its field to the function in
the object, which needs no relocation (Apple's linker reads it against the
object's sections), and no `.debug_frame`. Apple's linker gives every
symbol of a section an unwind entry of its own, a local label too
(goose-goose's `.Lbounds`), and a symbol no FDE starts at gets none; so a
function's FDE is cut at each symbol inside it, each piece's program
starting with the rules in force there. The linker makes compact unwind
information of the pieces it can, and keeps the others as DWARF.

- `test/units.goose`: a function with a frame, a call, an epilogue and a
  panic path after it, and a leaf, give clang's bytes with and without
  `-g`, relocated alike; shapes it cannot follow get none and leave the
  object as it is.
- `make unwind-cfi` (x86-64 Linux, `test/cfi/`): goose-goose's shapes (a
  frame with a call, panic paths with and without a frame, two of them, a
  tail call, a move inside an epilogue) linked with C and C++. glibc's
  `backtrace()` from the callees finds the asm function and `main`; C++
  exceptions thrown through the asm frames are caught, and the values the
  catcher keeps in callee-saved registers survive them; gdb stops at every
  instruction the program reaches (59 of the 66), and its backtrace
  reaches `main` at each. Without `--cfi` the exceptions abort,
  `backtrace()` stops at the asm frames and gdb's own analysis fails at
  some instructions. Passed with clang 17 and GCC 14.1 (Ubuntu 20.04, gdb
  9.2).
- Over the 2,749 distinct files goose-goose wrote for its tests, every
  function gets an FDE, `llvm-dwarfdump --verify` passes, and an
  independent check agrees: a data flow over llvm-objdump's instructions
  (rsp's offset from the CFA along every path, the saved registers'
  slots) against llvm-dwarfdump's unwind rows at each reachable
  instruction.
- Mach-O: `test/units.goose` holds a function's pieces to their bytes;
  `make unwind-cfi-macho` (macOS, `test/cfi/run-macho.sh`) links the same
  shapes for x86-64 with C and C++, run under Rosetta on Apple silicon:
  `_Unwind_Backtrace` from the callees finds the asm function and `main`
  (8 walks), and the C++ exceptions thrown through the asm frames are
  caught with the catcher's callee-saved registers intact, with `--cfi`
  and with `-g --cfi`; without `--cfi` both fail. Over the 1,535 files
  goose-goose writes for its 49 test programs, the Mach-O FDEs give the
  unwind rows of the ELF ones at every byte (`llvm-dwarfdump --eh-frame`).

**For goose-goose.** With `ASM=goose-asm`, adding `--cfi` to the
assembler's flags (`-f elf64 --cfi`, and `-g` for line tables; on macOS
`-f macho64 --gprefix _ -g -F dwarf --cfi`) lets its functions unwind like
the C around them; with nasm they have no unwind information. `%line N+0
FILE.goose` before each run of instructions makes `-g`'s line table, the
listing and the messages point into the Goose source, and changes no byte
of the code. Graken's NASM reader, which reads the `.asm` files for the
proofs, would have to accept (and skip) `%line` lines, or be given the
files without them. The shapes above are the contract: a panic call last
before a label or the function's end (it is taken not to return),
callee-saved pushes before a single `sub rsp`, the frame torn down in full
before a tail call; a function outside them gets no unwind information
rather than wrong information.

## The disassembler

`disassemble(code, mode, addr)` decodes an instruction in 16-, 32- or
64-bit mode to NASM's syntax: its length, its text, and for a branch or a
RIP-relative operand its target. NASM's table drives it: each form of
`insns.dat`, its macros expanded, becomes a decoding program, as ndisasm's
forms are; forms are found by their opcode bytes and tried in the table's
order, and where two decode the same bytes the one that assembles back to
them wins (goose-asm's assembler says). It decodes the legacy, VEX, XOP
and EVEX encodings (masking, zeroing, broadcasts, rounding and SAE,
disp8*N, VSIB, registers 16-31), the x87, MMX, 3DNow!, AMX and system
instructions: every form of the table but APX's and three Cyrix ones
(`BB0_RESET`, `RDM`, `SMINT`), 7,210 decoding forms.

| Function | What |
|---|---|
| `disassemble(code, mode, addr)` | one instruction at `addr`: a `Dis` with its `len`, its `text`, whether it decoded (`ok`; else one byte as data) and a branch's or a memory operand's `target` |
| `disassemble_source(code, mode, addr, labels)` | the same as a program's line: a target with a label as the label, any other from `$` (`jmp $+0x20`), and what nasm needs to give these bytes (sizes, `strict`, `near`, `nosplit`, `{vex3}`, `{evex}`); where no text assembles back to the bytes, `db` with the instruction as a comment (`exact` false) |
| `disassemble_all(out, code, mode, origin)` | every instruction of a buffer |
| `disassembly_text(out, code, mode, origin, how)` | a buffer as ndisasm writes it (`DIS_LISTING`), with labels at the branches' targets (`DIS_LABELS`), or as a program (`DIS_SOURCE`: `BITS`, `ORG`, labels, instructions) |

`goose-ndisasm` is its command, as ndisasm: `-b 16|32|64` (16 by default,
as ndisasm's; `-u` is `-b 32`), `-o ORIGIN`, `-e SKIP`, a file or `-` for
standard input; `--labels` and `--source` for the other two ways. The
listing is ndisasm's layout (the address, up to 8 bytes a line, the rest
on lines of their own); `--source`'s program assembles back to the same
bytes with goose-asm or nasm.

| | 64-bit | 32-bit | 16-bit |
|---|---:|---:|---:|
| the sweep's lines, assembled, disassembled for a program and assembled again: the same bytes | 39,373 of 39,384 | 9,686 of 9,694 | 1,256 of 1,262 |
| the same text as ndisasm 3.02's | 32,056 | 9,541 | 1,236 |

The lines that do not come back (25) are nasm's encodings of other
instructions: `ud2` and `ud2a` with operands, the hint NOPs, `pop cs`,
`umov` and the like, which nasm assembles to another instruction's bytes.
The 64-bit sweep's 34,352 lines as one program (241,667 bytes, its
branches turned into labels) come back the same, with one instruction as
data (`0b d6`, `or edx,esi`, which nasm writes as `09 f2`). Each
difference from ndisasm is classed in `test/nasm/ndisasm-3.02.txt`; the
largest are ndisasm's: 4,113 EVEX compressed displacements it scales
otherwise (its text assembles to other bytes), 2,500 EVEX instructions
with EVEX.b set that it does not decode, comparisons it names with
another predicate; then other spellings of the same bytes. Of 30
compressed displacements over the tuple types, goose-asm's text has the
source's displacement, as llvm-mc's does; ndisasm's has another in 14 and
it decodes none of the 3 broadcasts. Against llvm-mc and GNU objdump
2.47, on a sample of 3,058 instructions, 2,952 and 2,968 have the same
mnemonic, 90 and 90 another name for the same instruction (nasm's names of
comparison predicates and conditions, VIA's `xcrypt` and the like), and
llvm-mc decodes 16 not at all. dyld's x86-64 code (macOS's, 606,251
bytes) and the 13 BareMetal binaries of the comparison above, through
`--source`, assemble back to the same bytes.

`make bench-disasm` (`scripts/bench/disasm.goose`) times goose-ndisasm
and ndisasm on bench.goose's program of 76,140 lines (287,771 bytes),
whose listings are line for line the same: on an Apple M1, ndisasm 3.02
takes 69 ms (4.2 MB/s), goose-ndisasm 61 ms (4.7 MB/s, 28 ms of it its
start-up, which builds the decoding table), `disassembly_text` 29 ms in
process (9.9 MB/s).

## What is missing

- **Output formats**: a flat binary, ELF64, Mach-O for x86-64 and COFF
  (win64, win32) objects; no Mach-O for 32-bit x86 (`macho32`), ELF32 or
  x32, DJGPP COFF (`coff`), OMF (`obj`), `as86`, `aout`, `dbg`, `ith` or
  `srec`; no map file.
- **Mach-O**: `subsections_via_symbols` (above).
- **Debug information**: DWARF for ELF64 and Mach-O only. No STABS (`-F
  stabs`), no CodeView (`-F cv8`, for win64 and win32), which would take
  nasm's `codeview.c`, about 800 lines: `.debug$S` with each source file's
  MD5 (so the files' bytes) and real path, the string table, a line table
  per section and the symbol records (`S_OBJNAME` with the object's full
  path, `S_COMPILE2`, a record per label and data label), and `.debug$T`
  with the data labels' types.
- **COFF**: COMDAT sections (`comdat=`), `wrt ..symtab`, CodeView debug
  information.
- **Sections**: `follows=` and `vfollows=` in a flat binary.
- **APX**: no REX2, no `r16`-`r31`, no EVEX-promoted integer forms (the new
  data destinations, `{nf}`, `{zu}`, `ccmp` and `ctest`), no `push2`,
  `pop2` or `jmpabs`, refused as APX's; the VEX and EVEX forms that APX
  shares (`andn`, `kmovw` with `{evex}`) are encoded in their VEX form
  only.
- **Other operands and prefixes**: MPX's `bnd0`-`bnd3`; the `{rex2}`,
  `{nf}`, `{zu}`, `{pt}` and `{pn}` prefixes.
- **Warnings**: nasm's default ones but those listed above; `-w` cannot turn
  one on or off.
- **Preprocessor**: `%use` and nasm's packages, `%local`, `%arg`,
  `%stacksize`, `%clear`, `%defalias`, the preprocessor functions of
  nasm 2.16 and later (`%eval()`, `%str()` and the rest), the date and
  time macros (`__?DATE?__`, …), the environment (`%!NAME`).
- **Case** is mapped as ASCII only.
- **Windows**: not tested. goose-asm is Goose throughout, and `insns.dat`
  and `insns.exp` go in through `embed_file`, which MSVC accepts at any
  size, but no build or test has run there.

## Speed against nasm

`make bench` (`scripts/bench/bench.goose`) times goose-asm and
`nasm -f bin` as commands, start to finish (the process's start, reading
the forms of the mnemonics the program uses from `insns.exp`, assembly,
writing the file), on programs of everyday instructions with short and
near branches, calls, data and `align`, which both assemble to the same
bytes; the benchmark checks that before it times. It also times
`assemble_program` in-process. Medians of 5; 0.2.0's in brackets.

| | 20 lines | 19,050 lines | 76,140 lines |
|---|---:|---:|---:|
| **macOS arm64 (Apple M1)**: nasm 3.02 | 12.2 ms | 1,967 ms | 29,692 ms |
| goose-asm, built with clang | 12.5 ms (13.4) | 36 ms (61) | 107 ms (203) |
| `assemble_program` | under 0.1 ms | 22 ms (46) | 88 ms (188) |
| **Linux x86-64 (Intel i7-8700)**: nasm 2.14.02 | 2.5 ms | 1,029 ms | 14,846 ms |
| goose-asm, built with clang 17 | 3.2 ms (5.7) | 42 ms (79) | 149 ms (295) |
| goose-asm, built with GCC 14.1 | 3.3 ms (5.8) | 41 ms (77) | 157 ms (295) |
| `assemble_program`, clang 17 / GCC 14.1 | under 0.1 ms | 33 / 35 ms (71) | 136 / 143 ms (284) |

Start-up alone (`-v`) takes goose-asm and nasm about 11 ms each on the
Mac (13.1 ms for 0.2.0), and goose-asm 1.5 to 1.6 ms and nasm 1.4 to
1.5 ms on Linux (5.1 and 5.2 ms for 0.2.0): goose-asm does not parse the
whole table when it starts, only the forms of each mnemonic it meets,
and what the matcher and the encoder read of a form (its code's tokens,
its SIMD operand specs and size flags) the first time they need it.
Larger programs are faster because the passes settle in a few rounds: a
label ahead of a statement is taken to have moved as far as the
statement has (except past an `align`), where nasm takes the last pass's
place as it is and needs dozens of passes for the same bytes.

**Single lines.** `make bench-lines` (`scripts/bench/lines.goose`) times
the single-line calls in-process: `assemble_mode` (`assemble`) on 40
everyday 64-bit instructions, `assemble_line` and `assemble_line_with` on
the same lines, and the two line calls on lines that use the labels and
constants of a 1,200-name buffer. Per line, medians of 9, 0.2.0's in
brackets, and the instructions per line (the M1's counter, valgrind on
Linux):

| | `assemble_mode` | `assemble_line` | `assemble_line_with` | `assemble_line_with`, its names | `assemble_line`, its labels |
|---|---:|---:|---:|---:|---:|
| M1 | 423 ns (517) | 425 (798) | 502 (723) | 726 (935) | 673 (1,009) |
| i7-8700, clang 17 | 651 ns (818) | 652 (1,376) | 785 (1,274) | 1,133 (1,521) | 991 (1,568) |
| i7-8700, GCC 14.1 | 687 ns (872) | 722 (1,417) | 802 (1,282) | 1,116 (1,497) | 1,012 (1,567) |
| instructions, M1 | 6,618 (8,221) | 6,653 (12,777) | 8,026 (11,498) | 10,527 (14,919) | 9,728 (16,434) |
| instructions, clang 17 | 6,854 (8,883) | 6,860 (13,722) | 8,265 (12,414) | 10,995 (16,078) | 10,157 (17,493) |
| instructions, GCC 14.1 | 6,825 (9,949) | 6,830 (14,408) | 8,153 (13,108) | 10,777 (17,584) | 9,771 (18,808) |

On the coverage sweep's 34,845 lines, mostly SIMD forms, `assemble_mode`
takes 677 ns a line on the M1 (1,170), 957 with clang 17 (1,937) and
1,106 with GCC 14.1 (1,855). A line that is one instruction goes straight
to the matcher and the encoder, with the names it uses for the line
calls; any other line (a label, a directive, data, TIMES, an undefined
name, a field the flat image would place otherwise, an error) goes
through the whole pipeline as a program of that line, which gives the
same bytes and errors: `test/fastpath.goose` compares the two on every
single line of the regression baseline in the three modes and on
variants of them. The line calls define only the names a line uses,
where every label and constant of the buffer was defined for each line
before (46 µs a line against 1,200 names).

nasm's time on the large programs is its default multipass optimization
(`-Ox`), which settles every branch's size: on 19,050 lines nasm 3.02 takes
2.2 s on the Mac, against 0.13 s at `-O1`, whose output is 3% larger.
goose-asm writes the `-Ox` bytes. goose-asm's 8.9 MB of C take 11.6 s to
compile with clang 17 -O2 and 13.0 s with GCC 14.1 -O2 on the i7-8700 (5.0
and 5.5 s for 0.2.0).

## Building and testing

goose v2026.6 or later (`embed_file`), and for `make difftest` and
`make bench` nasm and git (they fetch
[goose-sys](https://github.com/SorinS/goose-sys) for running processes;
the package itself needs nothing).

```bash
make build          # bin/goose-asm
make test           # the tests under the JIT at -O0, -O2 and --debug, and the example
make test-native    # the tests built with the C compiler (GOOSE_CC)
make difftest       # against nasm (NASM=path; REPORT=file for the list of differences; OBJECTS=1 the corpus and its objects alone), a minute or two
make example-elf    # examples/elf linked (CC, LINKFLAGS) and run: Linux x86-64
make example-macho  # examples/macho linked (CC -arch x86_64) and run: macOS, an Intel Mac or Rosetta
make example-win    # examples/win linked into PE executables (LLD_LINK, DLLTOOL)
make bench          # the speed against nasm
make bench-lines    # the single-line calls' speed, per line (in-process)
make difftest-disasm  # the disassembler against ndisasm (NDISASM=path); LLVM_MC, OBJDUMP=path for their names
make bench-disasm   # goose-ndisasm's speed against ndisasm
make unwind-cfi     # unwinding through --cfi's .eh_frame (x86-64 Linux; CC, CXX, GDB)
make unwind-cfi-macho  # unwinding through --cfi's __TEXT,__eh_frame (macOS, x86-64: Intel or Rosetta; CC, CXX)
make baseline       # rewrite the regression baseline and insns.exp after an intended change (read the diff)
```

The compiler is `GOOSE`, else `goose` on the PATH, else
`../goose.git/build/goose`.

- `test/table.goose`: the embedded `insns.dat` against the file, the whole
  table parsed (5,502 forms), lines split into fields, the macros expanded
  as nasm's `preinsns.pl` expands them (9,696 forms, none skipped), and
  the expanded table against `insns.exp`, which the assembler reads.
- `test/units.goose`: the vector, mask, tile, x87 and system registers and
  the decorations as operands, a few SIMD encodings, `detect_bits`,
  64-bit-only forms refused in 32-bit mode, single lines against a buffer's
  labels, quoting and number parsing, a listing against nasm's, a
  pre-included file (`-p`), lines put before the source (`--before`), the
  symbol prefixes, `..gotpcrel`, a Mach-O object's header and load
  commands, `--cfi`'s Mach-O bytes.
- `test/regression.goose`: the 45,417 cases of the baseline.
- `test/fastpath.goose`: the single-line calls against the whole pipeline
  they skip for a line that is one instruction: every single line of the
  baseline (its lines and those of its programs) in the three modes, and
  every 64th line's variants (a constant, a label, `$` or `$$` for a
  number; a label, a comment, a prefix or TIMES around it); with
  `-- --all`, every variant of every line, 1,732,880 checks.
- `test/sweep.goose`: the coverage sweep's lines, which the difftest and
  the regression baseline both use.
- `test/difftest.goose`: against nasm, as above.
- `test/disasm.goose`: the disassembler's cases, the sweep's round trip in
  the three modes, the 64-bit sweep as one program; `test/ndisasm.goose`
  and `test/identity.goose`: against ndisasm, llvm-mc and objdump
  (`make difftest-disasm`); `test/cfi/`: `make unwind-cfi`'s and `make
  unwind-cfi-macho`'s programs.

| goose v2026.7 | `make test` | `make test-native` | `make difftest` |
|---|---|---|---|
| macOS arm64 | 18/18 and the example | 5/5 with clang | nasm 3.02: all pass |
| Linux x86-64 (0.4.0) | 12/12 and the example | 4/4 with clang 17, with GCC 14.1 | nasm 2.14.02: all pass |

goose v2026.6 gives the same results, with the same difftest reports.

## Layout

```
asm.goose, asm.build          the package's entry (namespace asm) and its sidecar
text.goose                    text helpers
macros.goose, generators.goose  nasm's table macros (preinsns.pl), condition codes, relaxed forms
insns.dat                     NASM's instruction table, embedded by asm.goose for the table's test
insns.exp                     the table with its macros expanded, embedded and read a mnemonic at a time
operands.goose                instructions and operands as nasm's parser reads them
matching.goose                nasm's matcher: operand types, the forms an instruction takes
encode.goose, vector.goose    nasm's encoder: prefixes, ModRM, SIB, displacements, VEX, XOP, EVEX
eval.goose, float.goose       nasm's scanner and expression evaluator, floating-point constants
preproc.goose                 nasm's preprocessor
program.goose                 programs: statements, passes, labels, directives, data, warnings
sections.goose                sections, their attributes, and the flat binary's layout (nasm's outbin)
elf.goose                     ELF64 objects (nasm's outelf): sections, symbols, relocations
macho.goose                   Mach-O objects for x86-64 (nasm's outmacho): sections, symbols, relocations, DWARF
coff.goose                    COFF objects for win64 and win32 (nasm's outcoff)
listing.goose                 the listing in nasm's format
dwarf.goose                   nasm's DWARF for -g -F dwarf (outelf's dwarf_ functions)
cfi.goose                     --cfi: the functions it can follow, .eh_frame and .debug_frame, Mach-O's __eh_frame
disasm.goose                  the disassembler: insns.dat's forms as decoding programs, listings, programs
tools/goose-asm.goose         the command
tools/goose-ndisasm.goose     the disassembler's command
arm64.goose, arm64/           the AArch64 half (namespace arm64): its entry, then core.goose (lines, registers),
                              expr.goose, reloc.goose, encode.goose (the instruction table), dataproc.goose,
                              integer.goose (CRC32, CSSC, pointer authentication, tagging), alias.goose,
                              loadstore.goose, memory.goose (RCpc, unprivileged, prefetch, tagging), atomic.goose
                              (exclusives, LSE), structs.goose (ld1-ld4, st1-st4), system.goose, fp.goose,
                              neon.goose, advsimd.goose and advsimd2.goose (Advanced SIMD, a table per group for
                              both directions), crypto.goose, disasm.goose, disasm_neon.goose, program.goose,
                              source.goose (macros, repeats, conditionals, .include), floats.goose, elf.goose,
                              macho.goose, cfi.goose (.cfi_*, --cfi, compact unwind), dwarf.goose (line tables,
                              the compilation unit), debug.goose (their sections in the objects)
tools/goose-asm-arm64.goose   its command
tools/arm64-decode/           DeepMind's AArch64 decoder, driven for the check (Decode.lean, build.sh)
examples/                     hello.asm, assembled, listed and checked by hello.goose
examples/elf/                 programs to link with the C library (make example-elf)
examples/macho/               programs to link with the C library on macOS, x86-64 (make example-macho)
examples/win/                 programs to link against kernel32 (make example-win)
examples/arm64/               AArch64 programs to link with the C library (make example-arm64; as Mach-O objects on
                              macOS, make example-arm64-macho, with macho.s and tlv.s), or to run on QEMU with a runtime of
                              their own (qemu-rt.s, make example-arm64-qemu)
test/                         the tests (programs of their own, excluded from the package)
test/fixtures/                the regression baseline (expected.txt) and its inputs (cases.txt, random.txt)
test/fixtures/arm64-expected.txt  the AArch64 half's baseline
test/arm64*.goose             the AArch64 tests: units and baseline, the sweep, the Advanced SIMD combinations,
                              the object cases, the debug and unwind cases, the difftest, the Mach-O objects
                              against clang and llvm-mc, the DeepMind check
test/native/                  make test-arm64-native: the instructions run on Apple silicon, against C
test/cfi/arm64/               make unwind-arm64-macho: AArch64 function shapes, C and C++ callers, the runner
test/nasm/                    the difftest's reports, per nasm version
test/cfi/                     make unwind-cfi and unwind-cfi-macho: goose-goose's function shapes, C and C++
                              callers, the runners
scripts/bench/                the benchmarks: against nasm (bench.goose), the single-line calls (lines.goose),
                              the disassembler against ndisasm (disasm.goose)
```

## AArch64

`asm.arm64` is an assembler and disassembler for AArch64 (A64), in the
syntax GNU as and llvm-mc read for ELF targets, written in Goose, and
`goose-asm-arm64` is its command. It assembles one instruction, a program
to a flat image, a program to an ELF64 object for AArch64 laid out byte
for byte as GNU as writes it, or a program to a Mach-O object for arm64
that Apple's linker links (macOS on Apple silicon), as llvm-mc writes it;
with the debug and unwind information both write (`.cfi_*`, `.file` and
`.loc`, `-g`), and unwind information of its own for the functions
without `.cfi_*` whose frames it can follow (`--cfi`). It disassembles a
word to the instruction's canonical text, which assembles to the same
word. It takes the whole A64 instruction set but SVE, SVE2 and SME ([What
is missing](#what-is-missing-1)).

### One package, two namespaces

goose's packages are one to a repository: a git source's package is the
repository's root (subdirectories as package roots are not built, as
goose's docs/design/packages.md lists), and two packages cannot come from
one repository at one ref. So the AArch64 half is part of `asm`: the module
`arm64.goose`, in a namespace of its own, `arm64`, with its files in
`arm64/`. `asm.goose` does not import it, and it imports none of the x86
modules.

```goose
import asm from "../goose-asm.git";   // or SorinS/goose-asm@ a release with the AArch64 half
import asm.arm64;

fn main() {
    let b, err = arm64::assemble("add x0, x1, x2, lsl #4");   // 20 10 02 8b
    let text, derr = arm64::disassemble(0x8b021020);          // "add x0, x1, x2, lsl #4"
    var l = arm64::Listing { .. };
    let oerr = arm64::assemble_object(l, "\t.text\n\t.globl f\nf:\tret\n");   // l.bytes: an ELF64 object
}
```

A program that imports only `asm` compiles to the same C as before the
AArch64 half (5.5 MB, the x86 tables): the half costs nothing unless it is
imported. A program of the AArch64 half carries the x86 tables, as the
package's entry comes with it: 1.5 MB built.

### The command

```bash
make build-arm64                                   # bin/goose-asm-arm64
bin/goose-asm-arm64 -f elf -o hello.o hello.s      # the same bytes as GNU as's hello.o
bin/goose-asm-arm64 -f elf -I include -o lib.o lib.s   # .include and .incbin look in include too
bin/goose-asm-arm64 -f macho --gprefix _ -o hello.o hello.s && cc hello.o -o hello   # macOS
bin/goose-asm-arm64 -f elf -g --cfi -o f.o f.s        # line tables, and unwind information where f.s has no .cfi_*
bin/goose-asm-arm64 --origin 0x80000 -o kernel.bin kernel.s   # a flat binary at a load address
bin/goose-asm-arm64 -d kernel.bin > kernel.s       # text that assembles to the same bytes
```

A command of its own: GNU's syntax shares none of nasm's flags, directives
or preprocessor, so `goose-asm` keeps nasm's options. `-f bin` (the
default) writes the sections that have contents, in the order they were
made, each at its alignment; `-f elf` an ELF64 object; `-f macho` a Mach-O
one, where `--gprefix STR` puts STR before the global and undefined
symbols' names (`--gprefix _` gives C's names on Darwin their leading
underscore, so that the source keeps them as on Linux). `.include` and
`.incbin` look for a file by its name as given (from the current
directory), then in each `-I DIR` (or `-IDIR`) in order, as GNU as 2.47
and llvm-mc do (neither looks in the including file's directory); an
error in an included file names it and its line after the `.include`'s.
`-g` gives an object line tables, each instruction at its line of the
source, and the compilation unit (GNU as's DWARF in an ELF object,
llvm-mc's in a Mach-O one), unless `.file` and `.loc` give the lines;
`--cfi` gives unwind information to the functions without `.cfi_*`
directives whose frames it can follow, and `--cfi-report` also writes a
line on standard error for each function given none, and why ([Debug and
unwind information](#debug-and-unwind-information)). The compilation
directory is the current one (`$PWD` when it is that, as both
assemblers name it). Without `-o` the output is the input's name without its extension (with
`.o` for an object). `-d` writes one instruction a line with its address
and word in a comment; a word the assembler does not know, or would write
otherwise (a field the hardware ignores set), is `.inst`. An error names
the file and the line, nothing is written, and the exit code is 1.

### The library

| Function | What |
|---|---|
| `assemble(src)`, `assemble_word(src)` | one instruction: its 4 bytes (or word); a branch's target is a number, the offset; a line with labels, a directive or `;` is assembled as a program |
| `assemble_program(src)` | a program to a flat image at address 0 |
| `assemble_listing(l, src)`, `assemble_listing_at(l, src, origin)` | the same into a `Listing`: the bytes, a span (line, address, length) per statement that made bytes, the error's line; at a load address |
| `assemble_object(l, src)` | a program to an ELF64 object (`l.bytes`) |
| `assemble_macho(l, src, prefix)` | a program to a Mach-O object for arm64 (`l.bytes`), the global and undefined symbols' names after `prefix` (`"_"` for C's on Darwin) |
| `assemble_file(l, src, opts, read)` | as the command assembles: `Options` gives the output (`format`: `"bin"`, `"elf"` or `"macho"`; `origin`; `prefix`), the include directories (`include_dirs`, separated by newlines), `-g` (`debug`), `--cfi` (`cfi`), and the compilation unit's `name`, `comp_dir` and `producer` (empty for GNU as's or llvm-mc's); `l.cfi_why` holds a line for each function `--cfi` gave none, and why; `read`, a function value `{ path, data => … }`, appends the file at `path` to `data` and returns `""` or why it cannot, for `.include` and `.incbin` (the others refuse them: the assembler does no I/O of its own) |
| `collect_labels(labels, src)`, `assemble_line(line, labels)` | the labels of a buffer (a `Labels`), and one line of it against them, as an editor checks a line |
| `disassemble(w)`, `disassemble_bytes(b)` | the canonical text of a word, or of 4 bytes |
| `mnemonics()`, `is_mnemonic(s)` | every mnemonic it takes (`b.<cond>` among them), sorted |

`Listing` and `Labels` are root structs: the caller declares one
(`var l = arm64::Listing { .. };`) and passes it in. A function that can
fail returns its error last, empty for none, naming the line:
`arm64 "add x0, x1": expected 3-4 operands`.

### What it assembles

- **Data processing**: `add`, `adds`, `sub`, `subs` (immediate with
  `lsl #12`, shifted register, extended register `uxtb` to `sxtx`, the
  stack pointer forms; a negative immediate or one of bits 12-23 is
  taken as both assemblers take it); `and`, `orr`, `eor`, `ands` with a
  bitmask immediate, and the eight logical instructions on a shifted
  register; `movz`, `movn`, `movk`; `madd`, `msub`, `smaddl`, `smsubl`,
  `umaddl`, `umsubl`, `smulh`, `umulh`; `udiv`, `sdiv`, `lslv`, `lsrv`,
  `asrv`, `rorv`; `rbit`, `rev16`, `rev32`, `rev`, `clz`, `cls`; `sbfm`,
  `bfm`, `ubfm`, `extr`; `csel`, `csinc`, `csinv`, `csneg`; `adr`, `adrp`;
  `adc`, `adcs`, `sbc`, `sbcs`; `ccmp`, `ccmn`; `crc32b` to `crc32cx`;
  the CSSC instructions (`abs`, `cnt`, `ctz`, `smax`, `smin`, `umax`,
  `umin`, of a register or an immediate); the flag manipulation ones
  (`cfinv`, `xaflag`, `axflag`, `rmif`, `setf8`, `setf16`).
- **Loads and stores**: `ldr`, `str` and their byte, halfword and signed
  forms, and `ldur`, `stur` and theirs, of general registers and of B, H,
  S, D and Q registers, in every addressing mode (unsigned offset, chosen
  over the unscaled one as both assemblers choose; pre- and post-index;
  register offset with `lsl`, `uxtw`, `sxtw`, `sxtx`); literal loads (`ldr`
  of W, X, S, D, Q, `ldrsw`, `prfm`); `ldp`, `stp`, `ldnp`, `stnp` of
  general, S, D and Q registers and `ldpsw`; `ldtr`, `sttr` and kin; the
  exclusives (`ldxr`, `stxr`, `ldxp`, `stxp`, their acquire and release
  forms, `clrex`), load-acquire and store-release (`ldar`, `stlr`,
  `ldapr`, `ldapur`, `stlur`, the LORegion `ldlar` and `stllr`); the LSE
  atomics (`ldadd` to `ldumin`, `swp`, `cas`, `casp`, each with its
  acquire and release forms, and the `st` aliases); `prfm`, `prfum`,
  `rprfm`; `ldraa`, `ldrab`; the memory tagging ones (`ldg`, `stg`,
  `stzg`, `st2g`, `stz2g`, `stgp`, `ldgm`, `stgm`, `stzgm`).
- **Branches**: `b`, `bl`, `b.<cond>`, `cbz`, `cbnz`, `tbz`, `tbnz`, `br`,
  `blr`, `ret`, `eret`, `drps`; with pointer authentication `braa`,
  `brab`, `blraa`, `blrab`, their `z` forms, `retaa`, `retab`, `eretaa`,
  `eretab`.
- **System**: the hints by name (`nop`, `yield`, `wfe`, `wfi`, `sev`,
  `sevl`, `dgh`, `esb`, `psb csync`, `tsb csync`, `csdb`, `bti` with its
  targets, `paciasp` and the other pointer authentication hints) or as
  `hint #n`; `dmb`, `dsb`, `isb`, `sb`, `ssbb`, `pssbb`; `wfet`, `wfit`;
  `mrs` and `msr` of the system registers by name or as
  `s<op0>_<op1>_c<n>_c<m>_<op2>`; `msr` of the PSTATE fields; `dc`, `ic`,
  `at` (48 operations) and `tlbi`, `sys`, `sysl`; `svc`, `hvc`, `smc`,
  `brk`, `hlt`, `dcps1` to `dcps3`, `udf`.
- **Pointer authentication and memory tagging** beyond those: `pacia` to
  `autdzb`, `xpaci`, `xpacd`, `pacga`; `irg`, `gmi`, `subp`, `subps`,
  `addg`, `subg`.
- **Floating point**: the 2-source, 1-source and 3-source instructions,
  the `frint`s and `frint32x` to `frint64z`, `fcvt`, `bfcvt`, `scvtf`,
  `ucvtf`, `fcvtzs`, `fcvtzu` (with a fixed-point `#fbits`), the rounding
  conversions `fcvtns` to `fcvtau`, `fjcvtzs`, `fmov` between registers,
  to and from general ones and `v.d[1]`, and of an immediate (`#0.0` as
  `fmov` from the zero register, as llvm-mc writes it), `fcmp`, `fcmpe`
  (with `#0.0`), `fccmp`, `fccmpe`, `fcsel`, in H, S and D.
- **Advanced SIMD**, every group of the instruction set: three registers
  of one arrangement (the integer, saturating, halving and rounding ones,
  the logical ones and `bsl`, `bit`, `bif`, the floating-point ones in
  half, single and double precision, `fmlal` and kin, the dot products
  `sdot`, `udot`, `usdot`, the matrix multiplies, BFloat16's `bfdot`,
  `bfmlalb`, `bfmmla`); three different (`saddl` to `umull2`, `pmull`
  and `pmull2` of bytes and of 64-bit polynomials, the narrowing high
  halves); by element (`mla` to `sqrdmlsh`, `fmla` to `fmulx`, `fcmla`,
  the dot products); two registers (`rev16` to `rev64`, `cnt`, `not`,
  `rbit`, `clz`, `cls`, `abs`, `neg`, `sqabs`, `sqneg`, the compares with
  zero, `xtn`, `sqxtn` and kin, `fcvtn`, `fcvtl`, `fcvtxn`, `bfcvtn`,
  the conversions and `frint`s, `frecpe`, `frsqrte`, `urecpe`, `ursqrte`,
  `fsqrt`, `sadalp` and kin, `shll`); across lanes (`addv`, `saddlv`,
  `uaddlv`, `smaxv` to `uminv`, `fmaxv` to `fminnmv`); shifts by an
  immediate (`sshr` to `urshr`, `ssra`, `usra`, `srsra`, `ursra`, `shl`,
  `sqshl`, `uqshl`, `sqshlu`, `sli`, `sri`, the narrowing `shrn` to
  `sqrshrun`, the widening `sshll`, `ushll` and their aliases `sxtl`,
  `uxtl`, the fixed-point conversions); `movi`, `mvni` (with `lsl` and
  `msl`), `orr`, `bic` and `fmov` of a vector immediate; `tbl`, `tbx`;
  `uzp1` to `zip2`, `ext`; `dup`, `umov`, `smov`, `ins`; and the scalar
  forms of all these (`add d0, d1, d2`, `addp d0, v1.2d`, `sqdmulh s0,
  s1, v2.s[1]`, `fcvtzs s0, s1, #3`).
- **Structure loads and stores**: `ld1` to `ld4` and `st1` to `st4` of
  multiple structures, `ld1r` to `ld4r`, and of single lanes, with
  post-index by the immediate or a register.
- **Cryptography**: `aese`, `aesd`, `aesmc`, `aesimc`; `sha1c`, `sha1p`,
  `sha1m`, `sha1h`, `sha1su0`, `sha1su1`; `sha256h`, `sha256h2`,
  `sha256su0`, `sha256su1`; `sha512h`, `sha512h2`, `sha512su0`,
  `sha512su1`; SHA-3's `eor3`, `bcax`, `rax1`, `xar`; `sm3ss1`,
  `sm3tt1a` to `sm3tt2b`, `sm3partw1`, `sm3partw2`, `sm4e`, `sm4ekey`.
- **Aliases**: `mov` (registers, the stack pointer, a wide, inverted or
  bitmask immediate, vectors and elements), `cmp`, `cmn`, `tst`, `neg`,
  `negs`, `mvn`, `ngc`, `ngcs`, `mul`, `mneg`, `smull`, `umull`, `smnegl`,
  `umnegl`, `lsl`, `lsr`, `asr`, `ror`, `ubfx`, `sbfx`, `bfxil`, `ubfiz`,
  `sbfiz`, `bfi`, `bfc`, `uxtb`, `uxth`, `sxtb`, `sxth`, `sxtw`, `cset`,
  `csetm`, `cinc`, `cinv`, `cneg`, `cmpp`; the LSE stores (`stadd` to
  `stumin`, and their release forms); `sxtl`, `uxtl`; the hints, barriers
  and system operations by name (`dc civac`, `ic ialluis`, `at s1e1r`).
- **Syntax**: case does not matter but in symbols; `#` before an
  immediate is optional; `//` and `/* */` comments, and a line starting
  with `#`; `;` between statements; labels, numeric local labels (`1:`,
  `1b`, `1f`), `.` for the statement's address; expressions with GNU's
  precedence (`|| && == != < <= > >= + - | & ^ ! * / % << >>`, unary
  `- ~ !`), numbers in decimal, `0x`, `0b` and octal, `'c'`; the
  relocation operators GNU as 2.47 takes, each in the instructions it
  takes it in (adr, adrp, a literal load, add, a load or store of each
  size, a move-wide): `:lo12:`, `:pg_hi21:` and `_nc`, `:abs_g0:` to
  `:abs_g3:` with `_nc` and the signed `_s`, the PC-relative `:prel_g0:` to
  `:prel_g3:` and `_nc`, `:got:` (adrp's and a literal load's),
  `:got_lo12:`, `:gotpage_lo15:`, `:gotoff_lo15:`, `:gotoff_g1:`,
  `:gotoff_g0_nc:`, and the TLS ones: `:tprel:`, `:tprel_hi12:`,
  `:tprel_lo12:`, `:tprel_lo12_nc:`, `:tprel_g0:` to `:tprel_g2:`,
  `:dtprel_*:`, `:gottprel:`, `:gottprel_lo12:`, `:gottprel_g1:`,
  `:gottprel_g0_nc:`, `:tlsdesc:`, `:tlsdesc_lo12:`, `:tlsdesc_off_g1:`,
  `:tlsdesc_off_g0_nc:`, `:tlsgd:`, `:tlsgd_lo12:`, `:tlsgd_g1:`,
  `:tlsgd_g0_nc:`, `:tlsldm:`, `:tlsldm_lo12_nc:`; a flat image resolves
  `:prel_g*:` and `:abs_g*_s:`, with movz or movn by the sign, as GNU as
  does for a number. In a Mach-O object Apple's syntax too: `sym@PAGE`,
  `@PAGEOFF`, `@GOTPAGE`, `@GOTPAGEOFF`, `@TLVPPAGE`, `@TLVPPAGEOFF`, an
  addend before or after the variant (an ELF object refuses it).
- **Directives**: `.text`, `.data`, `.bss`, `.section` (with GNU's flags
  and types), `.pushsection`, `.popsection`, `.previous`; `.globl`,
  `.global`, `.local`, `.weak`, `.hidden`, `.protected`, `.internal`,
  `.type`, `.size`, `.extern`; `.equ`, `.set`, `=`; `.byte`, `.hword`,
  `.short`, `.word`, `.long`, `.int`, `.quad`, `.xword`, `.dword` and the
  `.Nbyte`s, `.inst`; `.ascii`, `.asciz`, `.string`; `.zero`, `.skip`,
  `.space`, `.fill`; `.align` (a power of two), `.p2align`, `.balign`,
  with a fill and a maximum (code is padded with `nop`s, after zeros for a
  part of a word, as GNU as pads it); `.arch`, `.arch_extension`, `.cpu`
  (taken, changing nothing); `.end`. `.macro` and `.endm` with GNU's
  parameters (defaults, `:req`, `:vararg`, keyword arguments, arguments
  separated by commas or blanks, a quoted one losing its quotes), `\@`
  and `\()`, `.exitm`, `.purgem`, a macro called by its name in any case;
  `.rept`, `.irp`, `.irpc` and `.endr`; `.if`, `.ifdef`, `.ifndef`, `.ifc`,
  `.ifnc`, `.ifeqs`, `.ifnes`, `.ifb`, `.ifnb`, `.ifeq` to `.iflt`, with
  `.else` and `.elseif`; `.err`, `.error`; `.include`, `.incbin`; `.comm`,
  `.lcomm`; `.file "name"`; `.ident`; the `.cfi_*` directives
  (`.cfi_sections`, `.cfi_startproc` with `simple`, `.cfi_endproc`,
  `.cfi_def_cfa`, `.cfi_def_cfa_register`, `.cfi_def_cfa_offset`,
  `.cfi_adjust_cfa_offset`, `.cfi_offset`, `.cfi_rel_offset`,
  `.cfi_val_offset`, `.cfi_restore`, `.cfi_undefined`, `.cfi_same_value`,
  `.cfi_register`, `.cfi_remember_state`, `.cfi_restore_state`,
  `.cfi_negate_ra_state`, `.cfi_window_save`, `.cfi_b_key_frame`,
  `.cfi_signal_frame`, `.cfi_return_column`, `.cfi_escape`,
  `.cfi_personality` and `.cfi_lsda` in the pc-relative encodings);
  `.file N "name"` (and `.file N "dir" "name"` in a Mach-O object) and
  `.loc` with all its options; `.uleb128`, `.sleb128` (a label
  difference the first pass cannot know is sized by assembling again, as
  GNU as relaxes it); `.float`, `.single`, `.double`, `.float16`, converted
  exactly and rounded as GNU as rounds, ties away from zero (in a Mach-O
  object to even, as llvm-mc), GNU's NaNs; section groups (`G`, `?`,
  `comdat`) and mergeable sections (`M`, `S`, the entry size);
  `.tlsdesccall`. In a Mach-O object: `.subsections_via_symbols`,
  `.private_extern`, `.weak_definition`, `.weak_reference`,
  `.no_dead_strip`, `.zerofill`, `.tbss`, and `.comm`'s and `.lcomm`'s
  alignment a power of two, as Apple's assembler takes them. The first
  pass reads the statements as GNU as's one pass does, so a conditional, a
  repeat's count or a macro's argument sees the symbols defined before it.
- **Objects**: as GNU as (BFD) writes them: the sections in the order they
  were made (`.text`, `.data`, `.bss` first), each `.rela` after its own;
  the symbols in the order GNU as makes them (a section symbol per section,
  the mapping symbols `$x` and `$d` where GNU as puts them, labels,
  constants, then the global, weak and undefined ones), `.L` names left
  out; BFD's string tables; relocations with addends: CALL26, JUMP26,
  CONDBR19, TSTBR14, ADR_PREL_LO21, ADR_PREL_PG_HI21 and _NC,
  ADD_ABS_LO12_NC, LDST8/16/32/64/128_ABS_LO12_NC, LD_PREL_LO19,
  ADR_GOT_PAGE, LD64_GOT_LO12_NC, GOT_LD_PREL19, LD64_GOTPAGE_LO15,
  LD64_GOTOFF_LO15, MOVW_GOTOFF_G0_NC and G1, MOVW_UABS_G0 to G3,
  MOVW_SABS_G0 to G2, MOVW_PREL_G0 to G3, the TLS ones (TLSGD, TLSLD,
  TLSIE, TLSLE, TLSDESC with TLSDESC_CALL), ABS16/32/64, PREL16/32/64; a
  local symbol's against its section, but where GNU as keeps the symbol:
  a GOT entry's and a TLS one (a `.L` symbol too, which goes into the
  symbol table after the others), a mergeable section's with an addend, a
  COMDAT section's from outside it; a symbol of a TLS section, or that a
  TLS relocation names, STT_TLS. The SHT_GROUP sections first, with the
  signatures GNU as makes; `.file`'s STT_FILE symbol first; `.ident`'s
  `.comment`, its section symbol last; common symbols in SHN_COMMON, with
  GNU's default alignment; `.lcomm`'s symbols after `.bss`'s contents, as
  GNU as puts them in its subsection 1.
  This is GNU as 2.47's layout. Ubuntu 24.04's GNU as 2.42 differs in
  two ways: it puts a GOT entry for a local symbol against the symbol's
  section, and it pads each section's place in the file to the section's
  alignment. The objects link and run the same.
- **Mach-O objects**, as llvm-mc (Apple clang's assembler) lays them out:
  `LC_SEGMENT_64`, `LC_BUILD_VERSION` (macOS 11.0, the first on Apple
  silicon, unless `.build_version macos, 13, 0` says otherwise),
  `LC_SYMTAB` and `LC_DYSYMTAB`; `.text`, `.data`, `.bss` and `.rodata` in
  `__TEXT,__text`, `__DATA,__data`, `__DATA,__bss` and `__TEXT,__const`
  (`__DATA,__const` when it is relocated), and GNU's other names where
  clang puts what they hold on Darwin (`.text.*`, `.data.*`, `.bss.*`,
  `.rodata.*` the same ways, mergeable strings of bytes in
  `__TEXT,__cstring`, mergeable 4, 8 and 16-byte constants in
  `__TEXT,__literal4`, 8 and 16, `.data.rel.ro` in `__DATA,__const`,
  `.init_array` and `.fini_array` in `__DATA,__mod_init_func` and
  `__mod_term_func`, `.tdata` and `.tbss` in `__DATA,__thread_data` and
  `__thread_bss`; `.preinit_array` and groups refused), any other section
  by Apple's name (`.section __TEXT,__cstring,cstring_literals`, with a
  type and attributes, the thread-local ones among them),
  `.note.GNU-stack` left out, the zerofill sections last;
  the symbols local first, a section's `ltmpN` among them as llvm-mc makes
  them, then the defined and the undefined external ones sorted by name,
  `.weak` a weak definition or reference, `.hidden` a private external,
  `.type` and `.size` taken and changing nothing, a constant
  N_NO_DEAD_STRIP as llvm-mc gives it, `L` names temporaries as `.L` ones
  (one a relocation names in a section atomized by its contents, such as
  `__cstring`, kept, as llvm-mc keeps it); each relocation against a
  symbol, the target's own or for a local label the one at or before it in
  its section: `ARM64_RELOC_BRANCH26` for `bl` and `b`, `PAGE21` for
  `adrp`, `PAGEOFF12` for `:lo12:` (the instruction says the scale),
  `GOT_LOAD_PAGE21` and `GOT_LOAD_PAGEOFF12` for `:got:` and
  `:got_lo12:`, `TLVP_LOAD_PAGE21` and `TLVP_LOAD_PAGEOFF12` for
  `@TLVPPAGE` and `@TLVPPAGEOFF` (a thread-local variable's descriptor),
  an `ARM64_RELOC_ADDEND` before any of the first three for an addend,
  `UNSIGNED` for an address (its addend in the field), a `SUBTRACTOR` and
  `UNSIGNED` pair for an address less `.`; common symbols with their
  alignment in the description; `.subsections_via_symbols`'s
  `MH_SUBSECTIONS_VIA_SYMBOLS`. A branch, `adr` or an address difference
  within its section is resolved, as llvm-mc resolves it (but with
  `.subsections_via_symbols` a branch to a symbol of another atom, which is
  relocated); `b.cond`, `cbz`, `tbz`, `adr`, a literal load, the MOVW
  operators and the ELF TLS operators have no Mach-O relocation, and
  their target must be in their own section.
- **Debug and unwind information** ([below](#debug-and-unwind-information)):
  in an ELF object `.eh_frame` and `.debug_frame`, `.debug_line`,
  `.debug_info`, `.debug_abbrev`, `.debug_aranges`, `.debug_str` and
  `.debug_ranges` as GNU as 2.47 writes them; in a Mach-O object
  `__compact_unwind`, `__eh_frame` and DWARF as llvm-mc writes them.
- **Refused**: the unpredictable forms, as llvm-mc refuses them (GNU as
  warns): a written-back base that is also a transfer register, a pair
  load of one register twice, an exclusive's status register that is also
  its data or base register; the stack pointer where a field means the
  zero register and the other way round; registers of mixed widths.

**Canonical text**: the disassembler writes the instruction itself, never
an alias (`cmp x0, #4` is `subs xzr, x0, #4`, `lsl x0, x1, #4` is `ubfm x0,
x1, #60, #59`, `mov v0.16b, v1.16b` is `orr v0.16b, v1.16b, v1.16b`), as
DeepMind's model and `objdump -M no-aliases` read it; immediates in decimal
but for the logical, move-wide and vector ones in hexadecimal, as llvm-mc
writes them; a PC-relative target as its offset (`b #-8`), which assembles
to the same word anywhere. The hints, barriers and system operations GNU
objdump names (`paciasp`, `bti c`, `dgh`, `csdb`, `ssbb`, `dc civac`)
are written by name, as GNU objdump writes them without `-M no-aliases`.

### Debug and unwind information

**ELF.** The `.cfi_*` directives give `.eh_frame` as GNU as writes it for
AArch64 (dw2gencfi.c): the CIE ("zR", "zRB" for the B key, "zPLR" with a
personality and an LSDA; code alignment 4, data alignment -8, x30), each
FDE's CIE chosen as GNU as chooses it (the newest of its kind whose
instructions begin the FDE's, else a new one holding them up to the first
advance), the padding, `R_AARCH64_PREL32` against the section; with
`.cfi_sections .debug_frame`, `.debug_frame`. `.file N "name"` and `.loc`
give the line table, and with `-g` each instruction its line of the
source (one row a line, as GNU as makes them: a macro's instructions on
the line that calls it, a repeat's on their own, an included file's in
that file); version 2 with `-g`, 3 for `.loc` alone; and the compilation
unit, its name, directory and producer (`GNU AS 2.47`, unless `producer`
says otherwise), a subprogram for each function symbol with a size (with
GNU's unspecified return type in version 3), `.debug_aranges`, and
`.debug_ranges` for code in more than one section. The sections, their
relocations and their symbols are where GNU as puts them, byte for byte.

**Mach-O.** As llvm-mc writes them: `__LD,__compact_unwind` with an entry
for every FDE, its encoding chosen as LLVM's backend chooses it
(frameless with the stack's size, a frame with the pairs of x19-x28 and
d8-d15 it keeps, or DWARF's mode for anything else), and
`__TEXT,__eh_frame` for the FDEs in DWARF's mode (code alignment 1,
8-byte pc-relative addresses, a CIE per key, the FDEs sorted by it);
DWARF version 4 (`__DWARF`), a line table with minimum instruction length
1, and with `-g` rows for `__text` alone and a `DW_TAG_label` for each
label there that goes into the symbol table (`llvm-mc (based on LLVM
23.1.6)` the producer). `.cfi_personality`, `.cfi_lsda`,
`.cfi_signal_frame`, `.cfi_return_column` and `.cfi_startproc simple` are
refused there.

**--cfi.** A function is a global label in a section of code, up to the
next one there or the section's end; one with `.cfi_*` directives keeps
its own. Its words (the assembled bytes, decoded) must keep to the frames
GCC and clang lay out for AAPCS64:

- a prologue, its steps in this order, each at most once, from the
  function's first word (after `bti`, and `paciasp` or `pacibsp`): the
  frame made by a push (`stp x29, x30, [sp, #-N]!`, any pair or one
  register of x19-x30 and d8-d15) or by `sub sp, sp, #N`; the callee-saved
  registers stored into it at `[sp, #k]`; the frame record taken as the
  frame pointer (`mov x29, sp`, `add x29, sp, #K`, where the frame keeps
  x29 and x30), with more stores after it; `sub sp, sp, #M` for locals;
- a body that writes neither sp nor x29;
- before each return (`ret`, `retaa`, or a `b` or `br` out) an epilogue
  that undoes the prologue in turn: the locals given back (`add sp, sp,
  #M`, `mov sp, x29`, `sub sp, x29, #K`), every stored register loaded
  back, the frame given back (the pop of the push, or `add sp, sp, #N`),
  `autiasp` or `autibsp`.

A function with no prologue has its CFA at sp throughout. Each step gives
the directives a compiler writes after it (`def_cfa_offset`, `offset`,
`def_cfa` x29, `restore`, `negate_ra_state`; `remember_state` before an
epilogue with code after its return, `restore_state` after that return),
and the bytes are those GNU as (or llvm-mc) gives for them. Any other
function gets no unwind information, and `--cfi-report` says why: a write
to sp or x29 outside the steps, an epilogue that does not undo the
prologue, a return without one, data among the instructions. Without
`--cfi` nothing changes.

### How it is tested

- `make test-arm64` (in `make test`) needs nothing but goose: the entry
  points, the bitmask immediate both ways over every field, programs, a
  listing, labels for one line, a load address, errors, the unpredictable
  forms refused; and the regression baseline: the coverage sweep's 4,310
  lines (bytes or error, and disassembly), 41 objects, and those and 15
  more as Mach-O objects, and the 20 debug and unwind cases as ELF and
  Mach-O objects (with what `--cfi` gave none), under `-O0`, `-O2` and
  `--debug`; the reader's errors and lines, an included file's error, the
  relocation operators each instruction refuses.
- `make difftest-arm64` against llvm-mc, GNU as and GNU objdump (`LLVM_MC`,
  `GAS`, `GAS_MARCH`, `OBJDUMP`): the coverage sweep (each of 1,115
  instruction forms by class, with low and high registers, the stack
  pointer and the zero register where a form takes them, the ends of each
  range; 114 lines every assembler must refuse), assembled by all three
  and compared form by form; every word read back against `objdump -M
  no-aliases`, and against llvm-objdump's; both round trips; words near
  the sweep's with their operand fields at random; the Advanced SIMD
  combinations (`test/arm64_combos.goose`: every mnemonic of the groups
  with every arrangement, element size and operand kind, 118,082 lines,
  the most of them invalid), each taken where both assemblers take it, with
  their word, and refused where both refuse it; the object cases against GNU as's byte for
  byte and llvm-mc's section by section (both reading the files of the
  `.include` and `.incbin` case beside it, with `-I inc`): among them
  macros, repeats and conditionals, every relocation operator in every
  instruction that takes it, the TLS sequences, groups, mergeable
  sections, `.comm` and `.lcomm`, the LEBs and the floats; the debug and
  unwind cases (`test/arm64_debug.goose`) against GNU as's byte for byte,
  `--cfi`'s given to GNU as with the directives it made, in their places.
- `make test-arm64-native` (`test/native/`): the instructions run on this
  processor, each function called from C, which knows what it must give:
  base.s (CRC32, the atomics and compare-and-swap, the exclusives,
  load-acquire and store-release, the RCpc, non-temporal and unprivileged
  loads and stores, prefetch, the structure loads and stores, pointer
  authentication's round trips, the flag manipulation, `dc zva`), fp.s
  (`fmov` of immediates, the conversions with each rounding and to and
  from fixed point, `fjcvtzs`, `frint32x` and kin, the top half of a
  vector), simd.s (103 functions over the groups of Advanced SIMD, each
  against C's lanes), crypto.s (AES-128 against FIPS-197's vectors, SHA-1
  and SHA-256 against FIPS 180's, SHA-512's and SHA-3's instructions
  against their definitions on 1,000 random operands, `pmull`); a file
  whose features `sysctl hw.optional.arm` says the processor lacks is
  skipped. macOS on Apple silicon.
- `make unwind-arm64-macho` (`test/cfi/arm64/`): seven function shapes
  (frames with x19-x22, with d8 and d9 and locals, an epilogue in the
  middle, a tail call, a frame without x29, clang's frame with its compact
  unwind directives, a frame made by `sub sp`) assembled with their
  `.cfi_*` directives, with `--cfi` and with `-g --cfi`, linked with C and
  C++ and run: `_Unwind_Backtrace` from the callee finds the asm function
  and `main`, C++ exceptions thrown through the asm frames are caught, and
  the values the catcher keeps in callee-saved registers survive them;
  without unwind information both fail. macOS on Apple silicon.
- `make deepmind-arm64 GRAKEN=checkout` decodes every word of the sweep
  with the trusted decoder of DeepMind's AArch64 model, in
  [Graken](https://github.com/SorinS/goose-graken) (lake builds in that
  checkout's `.lake`).
- `make example-arm64` links examples/arm64 with the C library and runs it
  (Linux on AArch64); `make example-arm64-qemu` links it for bare metal with
  GNU ld, beside a runtime of its own (examples/arm64/qemu-rt.s), and runs it
  on QEMU's virt machine, where no AArch64 Linux is at hand.
- Mach-O: the baseline holds every object case as a Mach-O object too, and
  the Mach-O cases (addends, the symbol a relocation names, GOT loads, an
  address less `.` in another section, sections by Apple's names, weak and
  private external symbols, `.build_version`, and what Mach-O cannot
  relocate, GNU's section names, `.subsections_via_symbols`), and the cases
  in Apple's syntax (relocations with addends, private and weak symbols, a
  thread-local variable, `.subsections_via_symbols`, `.zerofill`,
  examples/arm64/tlv.s). `make difftest-arm64-macho`
  (`test/arm64_macho.goose`) writes each case that assembles as a Mach-O
  object again in Apple's syntax (`@PAGE`, `@PAGEOFF`, `@GOTPAGE`,
  `@GOTPAGEOFF`, the underscore, `L` for `.L`, `.weak_definition`,
  `.private_extern`, Apple's section names for GNU's) for `clang -c -arch
  arm64`, and gives it the cases in Apple's syntax as they are: each
  section's bytes must be the same, and the symbols and relocations must
  mean the same (each symbol by its name, type and place, each relocation
  by its place, type and the place it reaches with its addend). `make
  example-arm64-macho` links examples/arm64 (hello, calls, macho.s's
  Mach-O relocations, and tlv.s's thread-local variable, bumped from two
  threads) with C and runs them natively. The same target compares the
  debug and unwind cases' Mach-O objects with llvm-mc's (`LLVM_MC`):
  each section's bytes, and the symbols and relocations by what they
  mean.

### Results

Against llvm-mc 23.1.6 and GNU as 2.47 (aarch64-elf, on macOS), and GNU
objdump 2.47 and llvm-objdump 23.1.6:

| class | forms | identical | differ |
|---|---:|---:|---:|
| data processing | 188 | 188 | 0 |
| loads and stores | 269 | 269 | 0 |
| branches | 24 | 24 | 0 |
| system | 57 | 57 | 0 |
| SIMD (and the cryptographic instructions) | 521 | 521 | 0 |
| floating point | 56 | 56 | 0 |
| **all** | **1,115** | **1,115** | **0** |

Each form is identical to both assemblers on every line they take: 4,163
of the 4,165 lines llvm-mc takes (the other two are invalid lines, below),
and all 4,160 GNU as takes. Where they differ in what they take
([Where goose-asm differs](#where-goose-asm-differs-from-gnu-as-and-llvm-mc)):

- `adrp x0, #4096`: a numeric page offset, as llvm-mc takes it; GNU as wants
  an expression (`adrp x0, sym`). Three such lines.
- `fcmp d6, #0` and `fcmpe d6, #0`: as GNU as takes them; llvm-mc wants
  `#0.0`.
- `fmov d0, #0.0` and `fmov s1, #0.0`: as llvm-mc takes them, an `fmov`
  from the zero register; GNU as refuses them.
- Of the 114 lines every assembler must refuse, goose-asm and GNU as refuse
  all; llvm-mc takes two: `msr pan, #2` (PAN is a bit) and `ext v0.16b,
  v1.16b, v2.16b, #16`, which it writes as `#0`.
- The unpredictable forms above, which goose-asm and llvm-mc refuse, GNU
  as takes with a warning; llvm-mc takes one of them, `ldpsw` with a
  written-back base that is also a destination.

**The Advanced SIMD combinations**: of the 118,082 lines, goose-asm takes
5,049, each with the word llvm-mc and GNU as write, reading each back to
it; it takes none that both refuse, and refuses none that both take. 48
lines llvm-mc alone takes: the conversions of Armv9.6's FPRCVT between
H, S and D registers and an integer in another size (`fcvtns s1, h31`,
`scvtf h1, s31`), which goose-asm does not implement.

**Disassembly**: all 4,165 words goose-asm writes for the sweep read as
`objdump -M no-aliases` reads them (where it writes a hint's number, a
`sys` or `dsb #0` and `#4`, as GNU objdump names them without it).
llvm-objdump reads 4,046 of them as goose-asm writes them; the other 119
differ in its spelling alone: 105 where its `-M no-aliases` still writes
an alias, 12 where it writes `hs` or `lo` for `cs` or `cc`, and 2 where it
writes `ir` for prefetch operation 24 outside `prfm`'s unsigned offset.
**Round trips**: `assemble(disassemble(w))` is `w` for all 4,165 words,
and `disassemble(assemble(t))` is `t` for all 3,814 canonical lines (the
others, aliases and other spellings, give the instruction they stand
for). **Words near the sweep's**: of 33,320 with operand fields at random,
11,336 decode; 11,326 as objdump reads them and 10 more where objdump names
a system register goose-asm writes by its encoding; 11,242 assemble back
to the word and 94 to the canonical word (a field the hardware ignores
set: a logical immediate's `immr` bits above its element, `dup`'s index
bits).

**Objects**: all 41 cases (examples/arm64's among them) are byte for byte
GNU as's. 34 have llvm-mc's sections, relocations and symbols; the other 7
are where llvm-mc and GNU as differ, and goose-asm follows GNU as: data
then code in `.text`, and an `.incbin` in code (llvm-mc does not align the
instruction after the `.byte` or the file's bytes; GNU as pads to the word
with zeros under a `$d`); `.comm`'s default alignment (GNU as's the size's
power of two up to 16, llvm-mc's 1) and `.lcomm`'s place (GNU as's after
`.bss`'s contents, aligned by its size); a COMDAT group's relocations (GNU
as keeps a symbol of a COMDAT section a relocation from outside names,
llvm-mc takes its section); and three llvm-mc refuses: GNU's float forms
(`0f3.25`, `snan`, `.float16`), and the operators it does not take
(`:tlsgd:`, `:tlsldm:`, adr's TLS forms, the TLS descriptor and GOT offset
MOVW groups). GNU as rounds a float's tie away from zero (llvm-mc to
even), takes the GOT and TLS operators of a load of any size (llvm-mc and
goose-asm a 64-bit one), and encodes `:dtprel_hi12:` unshifted and `movz`
of a checked TLS group as written (llvm-mc shifts the first and writes
`movn` for the second); goose-asm does as GNU as. llvm-mc lays an object
out otherwise (one string table, a section symbol only where a relocation
needs one, `$d` in `.rodata`), so that comparison is by content.

**Debug and unwind information**: all 18 ELF cases are GNU as's byte for
byte: every `.cfi_*` directive, CIEs shared and made, `.debug_frame`, a
personality and an LSDA, the B key; `.loc` with every option, a line
advance past a special opcode's reach, data after a `.loc`; `-g` with
functions, with two sections of code, with a macro, an included file,
`.rept`, `.irp` and `.irpc`, nested; and `--cfi` on 13 function shapes (made with the
directives it gave them), with and without `-g`, and on 4 it refuses,
each with its reason. Of the 13 Mach-O cases, 12 have llvm-mc's sections,
symbols and relocations; in the thirteenth the CFA is x29 plus 32, which
llvm-mc gives compact unwind's frame mode (where the CFA is x29 plus 16)
and goose-asm DWARF's.

**Native runs** on an Apple M1 (macOS 26): base.s, fp.s, simd.s and
crypto.s run, each function's results C's. The instructions the M1 lacks
(the CSSC ones, memory tagging, SM3, SM4, BFloat16, the matrix
multiplies, the newer hints) have no native run: their words are checked
against the two assemblers and the disassembler only. The unwinding test
passes with the directives, with `--cfi` and with `-g --cfi`, and fails
without them, as it should. A frame that signs its return address
(`paciasp`, with `.cfi_negate_ra_state`) did not unwind on this Mac (the
walk stops at it), so that shape is held to its bytes only, which are GNU
as's and llvm-mc's.

**DeepMind's decoder**, run on 0.5.0's sweep (not on 1.0's, which needs
the model built again), reads 1,573 of its 1,617 words as goose-asm's
text says, and none otherwise:

| class | forms | read alike | the model refuses |
|---|---:|---:|---:|
| data processing | 135 | 135 | 0 |
| loads and stores | 101 | 96 | 5 |
| branches | 11 | 10 | 1 |
| system | 20 | 14 | 6 |
| SIMD | 83 | 83 | 0 |
| floating point | 35 | 35 | 0 |

The model refuses a byte load or store with a register offset and S set
(`ldrb w0, [x1, x2, lsl #0]`, `sxtw #0`, `sxtx #0`), as it takes one
encoding per instruction: code for the model writes such an offset without
the amount. The rest are outside the model: `eret`, `hvc`, `smc`, `hlt`,
`tlbi` and `sys`, and `msr` of a PSTATE field other than DIT.

**Linking**: examples/arm64 (a program calling `puts`; functions C calls
that call C back, use C's data through the GOT, tables of absolute and
PC-relative addresses, floating point and NEON; a position-dependent program
of MOVW relocations), linked by GNU ld 2.47 for bare metal and run on QEMU
11.1's virt machine (Cortex-A72): all three run correctly. On Linux on AArch64
with GCC and clang, as position-independent executables and not: not run
yet.

**Mach-O**: against Apple clang 21 (macOS 26, Apple silicon), 36 of
the 40 cases goose-asm assembles as Mach-O objects have clang's
section bytes, symbols and relocations (the 5 in Apple's syntax among
them); four differ, all known: in `byte-then-code` and `incbin-in-code`
llvm-mc does not align the instruction after a `.byte` or the file's
bytes (goose-asm pads it to a word, as GNU as does); in
`macro-arguments-by-blanks` llvm-mc for Darwin does not separate a macro's
arguments by blanks (`load x2 5` passes one, `x25`; GNU as two, as
goose-asm); in examples/arm64/calls.s an address less `.` within its
section (`.word seven - .`) is a number in goose-asm's object, a
`SUBTRACTOR` and `UNSIGNED` pair in clang's (llvm-mc relocates one where an
alignment lies between the two, or, with `.subsections_via_symbols`, a
label after it). The 14 cases goose-asm refuses are ELF's (sections
Mach-O has no place for, a group, the MOVW and ELF TLS operators, a 16-bit
relocation) and the Mach-O cases' errors; clang refuses two in Apple's
syntax (`.pushsection`, GNU's float forms). examples/arm64's hello,
calls, macho and tlv, linked by Apple's ld through clang, run correctly on
Apple silicon (tlv's two threads each with its own copy), the linker
silent.

### Where goose-asm differs from GNU as and llvm-mc

Where the two assemblers differ, goose-asm follows GNU as in an ELF
object and llvm-mc in a Mach-O one, and in what it takes the one that
takes the more regular form; besides the lines listed under Results:

- **Taken**: the optional `#0` after an atomic's or exclusive's base (`ldadd
  x0, x1, [x2, #0]`), as GNU as and the Arm ARM take it (llvm-mc refuses
  it); `prfm` with the name `ir` only in its unsigned-offset form, as GNU
  as takes it.
- **Refused**: GNU as's hexadecimal bit patterns for an `fmov` immediate
  (`fmov d0, #0x70`), `movi` of `#-1` for all ones, llvm-mc's `scvtf s0,
  w1, #33` (a fixed-point shift past the register's width, which llvm-mc
  takes modulo).
- **Unwind information in a Mach-O object**: an FDE whose CFA is x29 plus
  anything but 16 gets DWARF's mode, where llvm-mc gives it compact
  unwind's frame mode, which assumes 16 and unwinds wrong.
- **Line tables**: with `-g` a macro's instructions are on the line that
  calls it in both; a repeat's (`.rept`, `.irp`, `.irpc`) are on their own
  lines in an ELF object, as GNU as puts them, and on the repeat's in a
  Mach-O one, as llvm-mc puts them; an included file's are in that file for GNU as, and in the input
  (file 1) at the included file's line numbers for llvm-mc, both
  followed. llvm-mc numbers the last instruction of an included file
  wrongly when nothing follows it in the file; goose-asm gives it its
  line.
- **llvm-objdump**: goose-asm's text is GNU objdump's `-M no-aliases`;
  llvm-objdump's differs in the spellings above.

### What is missing

- **SVE, SVE2 and SME**: the scalable vector and matrix instructions are
  not implemented. This is the one gap of 1.0 in the instruction set: the
  rest of A64 is taken to the standard above, and SVE could not be (no
  processor at hand runs it to check the words natively, and its tables
  are as large as all the rest). The sweep does not list it.
- **Other instructions**: Armv9.6's FPRCVT conversions (the 48
  combination lines llvm-mc alone takes), and the newest extensions besides
  (FP8, LUT, the Armv9.5 and 9.6 checked pointer arithmetic and the rest
  the two assemblers take with `+all`).
- **Directives**: `.altmacro` (`%expr`, `&`, `<...>`); `.bfloat16`; `.print`,
  `.warning` and the directives that only report; subsections (`.text 1`);
  `.org`. GNU as refuses a float far beyond or below its format by its own
  thresholds, which goose-asm does not follow (it refuses one beyond the
  format before rounding, and rounds one below to zero). In a Mach-O
  object `.cfi_personality`, `.cfi_lsda`, `.cfi_signal_frame`,
  `.cfi_return_column` and `.cfi_startproc simple`.
- **Unwinding on Linux**: no AArch64 Linux was at hand, so the ELF unwind
  information has not unwound a program; its bytes are GNU as's for the
  same directives, and those directives unwind the Mach-O run.
- **Objects**: ELF32 (ILP32), with the ILP32 relocations (`:gotpage_lo14:`).
  In a Mach-O object: Apple's `;` comments and `%%` (`;` separates
  statements, as in GNU's syntax), the linker optimization hints (`.loh`),
  `.alt_entry`, `.indirect_symbol` and symbol stubs, the variants of data
  (`.quad sym@GOT`), and an address less `.` relocated where llvm-mc
  relocates it.

## What 1.0 promises

From 1.0.0 on, until a 2.0:

- **The library's API.** What this README names stays as it is: the
  functions, their parameters and results, the fields of `Options` and of
  the listing (`asm` and `asm.arm64` alike). New fields and functions may
  come; none goes or changes its meaning.
- **The commands' flags.** `goose-asm`, `goose-asm-arm64` and
  `goose-ndisasm` keep their flags and what each does; a new flag may
  come.
- **x86 and x86-64: nasm 3.02's output.** Where [How it is
  tested](#how-it-is-tested) and [Results](#results) say goose-asm gives
  nasm's bytes (flat binaries, ELF64, Mach-O for x86-64, COFF for win64
  and win32, the listings, the warnings), a later goose-asm gives the same
  bytes; a difference found is a bug, fixed in a 1.x. [Where goose-asm
  differs from nasm](#where-goose-asm-differs-from-nasm) and [What is
  missing](#what-is-missing) list what is not promised.
- **AArch64: GNU as 2.47's and llvm-mc's output.** The instructions as
  [its tests](#how-it-is-tested-1) check them: their words as GNU as and
  llvm-mc encode them, their text as GNU objdump prints it; ELF64 objects
  as GNU as writes them, Mach-O objects for Apple silicon as llvm-mc
  writes them, both with their debug and unwind information, as far as
  [its results](#results-1) go. [Its gaps](#what-is-missing-1) (SVE first
  among them) are not promised.
- **The object formats:** flat binaries, ELF64 (x86-64 and AArch64),
  Mach-O (x86-64 and arm64), COFF (x64 and x86). No other format is
  promised.

Output that changes because nasm, GNU as or llvm-mc change is not a break:
the versions named here are the ones promised.

## License

Apache 2.0. `insns.dat` is NASM's, BSD-2-Clause ([NOTICE](NOTICE)).
