// goose-asm-arm64: assemble AArch64 source, in the syntax GNU as and
// llvm-mc read, to a flat binary, an ELF64 object or a Mach-O object; or
// disassemble a flat binary.
//
//     goose-asm-arm64 [-f bin|elf|macho] [--gprefix STR] [-I DIR]... [-g] [--cfi] [-o outfile] [--origin ADDR] [--] file.s
//     goose-asm-arm64 -d [--origin ADDR] [-o outfile] [--] file.bin
//
// -f bin, a flat binary, is the default: the sections that have contents,
// in the order they were made, each at its alignment, from ADDR (0 unless
// --origin). -f elf writes an ELF64 relocatable object for AArch64, byte
// for byte as GNU as writes it; -f macho a Mach-O object for arm64, which
// Apple's linker links (macOS on Apple silicon). --gprefix STR puts STR
// before the names of a Mach-O object's global and undefined symbols:
// --gprefix _ gives C's names on Darwin, their leading underscore.
// .include and .incbin look for a file by its name as given (from the
// current directory), then in each -I directory in order, as GNU as does.
// -g gives an object line tables, each instruction at its line of the
// source, with the compilation unit (GNU as's DWARF in an ELF object,
// llvm-mc's in a Mach-O one), unless .file and .loc give the lines. --cfi
// gives the functions with no .cfi_* directives whose frames it can follow
// unwind information; --cfi-report also writes a line on standard error
// for each function given none, and why.
// Without -o the output is the input's name without its extension, with ".o" for
// an object (goose-asm-arm64.out when that would be the input itself). On
// an error nothing is written, the message names the file and line, and
// the exit code is 1.
//
// -d writes the instructions of a flat binary, one a line, as text that
// assembles to the same bytes: the canonical instruction (never an alias),
// a PC-relative target as its offset, a word that is no instruction the
// assembler knows (or that it would encode otherwise) as .inst, trailing
// bytes as .byte, and after each a comment with its address and word. To
// standard output, else -o.

import std;
import os;
import asm from "..";
import asm.arm64;
import sys from "SorinS/goose-sys@v1.0.0";   // realpath, for -g's directory

fn usage() {
    write_stderr("""
        usage: goose-asm-arm64 [-f bin|elf|macho] [--gprefix STR] [-I DIR]... [-g] [--cfi] [-o outfile] [--origin ADDR] [--] file.s
               goose-asm-arm64 -d [--origin ADDR] [-o outfile] [--] file.bin
          -f format     the output: bin, a flat binary (the default); elf, an ELF64 object; macho, a
                        Mach-O object for arm64 (macOS)
          --gprefix STR put STR before a Mach-O object's global and undefined symbols' names
                        (--gprefix _ for C's names on Darwin)
          -I DIR        a directory .include and .incbin look in after the current one (also -IDIR;
                        more than one, in order)
          -g            line tables and the compilation unit (DWARF), each instruction at its line
          --cfi         unwind information for the functions whose frames it can follow
          --cfi-report  --cfi, and a line on standard error for each function given none, and why
          -o outfile    where the output goes (default: file.s's name without its extension,
                        .o for an object; standard output for -d)
          --origin ADDR the flat binary's load address (decimal or 0x hexadecimal)
          -d            disassemble a flat binary, to text that assembles to the same bytes
          -v            print the version
          -h            print this

        """);
}

fn fatal(msg: const u8[:]) {
    write_stderr(str("goose-asm-arm64: fatal: ", msg, "\n"));
    exit(1);
}

fn default_output(input: const u8[:], ext: const u8[:]) -> u8[>..] {
    var slash = -1;
    var dot = -1;
    for c, i in input {
        if c == '/' || c == '\\' { slash = i; dot = -1; }
        else if c == '.' { dot = i; }
    }
    var out: u8[>..] = [];
    if dot > slash + 1 { out.append(input[..dot]); } else { out.append(input); }
    out.append(ext);
    if out == input {
        out.clear();
        out.append("goose-asm-arm64.out");
    }
    return out;
}

fn parse_addr(s: const u8[:]) -> i64, bool {
    if s.len > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
        let v, ok = parse_uint(s[2..], 16);
        return v as! i64, ok;
    }
    return parse_int(s, 10);
}

// disassemble_file writes the text of a flat binary's words.
fn disassemble_file(data: const u8[:], origin: i64, out: u8[>..]&) {
    var i = 0;
    while i + 4 <= data.len {
        let w: u32 = data[i] | (data[i + 1] as u32) << 8 | (data[i + 2] as u32) << 16 | (data[i + 3] as u32) << 24;
        let text, err = arm64::disassemble(w);
        // a word the hardware runs but the assembler writes otherwise (a
        // field it ignores set) is .inst, so the text assembles to the same
        // bytes
        var exact = err.len == 0;
        if exact {
            let b, aerr = arm64::assemble(text);
            exact = aerr.len == 0 && b.len == 4 && b[..] == data[i..i + 4];
        }
        var line: u8[>..] = [];
        line.push('\t');
        if !exact {
            line.append(".inst 0x");
            format_uint(line, w, 16, 8, '0');
        } else {
            line.append(text);
        }
        while line.len < 48 { line.push(' '); }
        line.append("// ");
        format_uint(line, (origin + i) as! u64, 16);
        line.append(": ");
        format_uint(line, w, 16, 8, '0');
        line.push('\n');
        out.append(line);
        i += 4;
    }
    while i < data.len {
        format(out, "\t.byte 0x");
        format_uint(out, data[i], 16, 2, '0');
        out.push('\n');
        i += 1;
    }
}

fn main() {
    var input:  u8[>..] = [];
    var output: u8[>..] = [];
    var fmt:    u8[>..] = [];
    fmt.append("bin");
    var origin: i64 = 0;
    var dis = false;
    var gprefix: u8[>..] = [];
    var dirs:    u8[>..] = [];
    var debug = false;
    var cfi = false;
    var cfi_report = false;
    let a = args();
    var i = 1;
    var rest = false;
    while i < a.len {
        let s = a[i];
        if !rest && s == "--" { rest = true; i += 1; continue; }
        if !rest && (s == "-h" || s == "--help") { usage(); exit(0); }
        if !rest && s == "-v" { print("goose-asm-arm64 ", asm::VERSION); exit(0); }
        if !rest && s == "-d" { dis = true; i += 1; continue; }
        if !rest && s == "-g" { debug = true; i += 1; continue; }
        if !rest && s == "--cfi" { cfi = true; i += 1; continue; }
        if !rest && s == "--cfi-report" { cfi = true; cfi_report = true; i += 1; continue; }
        if !rest && s.len > 10 && s[..10] == "--gprefix=" { gprefix.clear(); gprefix.append(s[10..]); i += 1; continue; }
        if !rest && (s == "-f" || s == "-o" || s == "--origin" || s == "--gprefix" || s == "-I") {
            if i + 1 >= a.len { fatal(str("option ", s, " needs a value")); }
            let v = a[i + 1];
            if s == "-f" { fmt.clear(); fmt.append(v); }
            else if s == "-I" { format(dirs, v, "\n"); }
            else if s == "-o" { output.clear(); output.append(v); }
            else if s == "--gprefix" { gprefix.clear(); gprefix.append(v); }
            else {
                let o, ok = parse_addr(v);
                if !ok { fatal(str("bad origin ", v)); }
                origin = o;
            }
            i += 2;
            continue;
        }
        if !rest && s.len > 2 && s[0] == '-' && s[1] == 'f' { fmt.clear(); fmt.append(s[2..]); i += 1; continue; }
        if !rest && s.len > 2 && s[0] == '-' && s[1] == 'o' { output.clear(); output.append(s[2..]); i += 1; continue; }
        if !rest && s.len > 2 && s[0] == '-' && s[1] == 'I' { format(dirs, s[2..], "\n"); i += 1; continue; }
        if !rest && s.len > 1 && s[0] == '-' { fatal(str("unrecognised option ", s)); }
        if input.len > 0 { fatal("more than one input file"); }
        input.append(s);
        i += 1;
    }
    if input.len == 0 { usage(); exit(1); }
    var data: u8[>..] = [];
    if !read_file(input, data) { fatal(str("cannot read ", input)); }
    if dis {
        var text: u8[>..] = [];
        disassemble_file(data, origin, text);
        if output.len == 0 { write_stdout(text); exit(0); }
        if !write_file(output, text) { fatal(str("cannot write ", output)); }
        exit(0);
    }
    let macho = fmt == "macho" || fmt == "macho64";
    if fmt != "bin" && fmt != "elf" && fmt != "elf64" && !macho { fatal(str("unknown output format ", fmt, " (bin, elf or macho)")); }
    if gprefix.len > 0 && !macho { fatal("--gprefix is for a Mach-O object (-f macho)"); }
    let obj = fmt != "bin";
    if (debug || cfi) && !obj { fatal("-g and --cfi are for an object (-f elf or -f macho)"); }
    var l = arm64::Listing { .. };
    // .include and .incbin: the name as given, then each -I directory
    // (the assembler tries them in turn)
    fn read(path: const u8[:], text: u8[>..]&) -> u8[>..] {
        if read_file(path, text) { return ""; }
        return "no such file or not readable";
    }
    // the compilation directory, as GNU as and llvm-mc name it: $PWD when it
    // is the current directory, else the current directory's real path
    var cwd = sys::realpath(".");
    var pwd: u8[>..] = [];
    if env("PWD", pwd) && pwd.len > 0 && pwd[0] == '/' && sys::realpath(pwd) == cwd {
        cwd.clear();
        cwd.append(pwd);
    }
    let opts = arm64::Options { format: if macho { "macho" } else if obj { "elf" } else { "bin" }, origin: origin, prefix: gprefix,
                                include_dirs: dirs, debug: debug, cfi: cfi, name: input, comp_dir: cwd };
    let err = arm64::assemble_file(l, data, opts, read);
    if err.len > 0 {
        var msg: u8[>..] = [];
        format(msg, input);
        if l.err_line >= 0 { format(msg, ":", l.err_line + 1); }
        format(msg, ": error: ", err, "\n");
        write_stderr(msg);
        exit(1);
    }
    if cfi_report { write_stderr(l.cfi_why); }
    if output.len == 0 { output = default_output(input, if obj { ".o" } else { "" }); }
    if !write_file(output, l.bytes) { fatal(str("cannot write ", output)); }
}
