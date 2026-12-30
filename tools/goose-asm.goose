// goose-asm: assemble NASM/Intel-syntax x86/x86-64 source to a flat binary
// or a relocatable object, with nasm's flags.
//
//     goose-asm [-f bin|elf64|macho64|win64|win32] [-o outfile] [-l listfile]
//               [-d NAME[=VALUE]]... [-u NAME]... [--before LINE]... [-i dir]...
//               [-E] [-Ox] [-w...] [--reproducible] [--] file.asm
//
// -f bin, a flat binary, is the default, as it is nasm's; -f elf64 writes
// an ELF64 object, -f macho64 a Mach-O one for x86-64 macOS, -f win64 and
// -f win32 COFF objects for Windows, as nasm's do (a COFF object with the
// time and the input's name, but for --reproducible). Without -o the output
// is the input's name without its extension, with ".o" for ELF and Mach-O
// and ".obj" for COFF (goose-asm.out when that would be the input itself). -d (or -D) defines a macro as "%define
// NAME VALUE" would before the first line, -u (or -U) undefines one, and
// --before puts a line of its own there; these and -p take effect in the
// order given, as nasm's do. %include and incbin look in the current directory, then in each -i (or
// -I) directory, as nasm does. -l writes a listing in nasm's format. -E
// writes the preprocessed text instead (to -o, else standard output). -O
// takes nasm's default, -Ox, only. goose-asm gives nasm's default
// warnings, on standard error as FILE:LINE: warning: TEXT and in the
// listing; -w and -W are accepted and change nothing. On an error nothing
// is written and the exit code is 1.

import std;
import os;
import asm from "..";
import sys from "SorinS/goose-sys@v1.0.0";   // realpath, for -g's directory

fn usage() {
    write_stderr("""
        usage: goose-asm [-f bin|elf64|macho64|win64|win32] [-o outfile] [-l listfile] [-d NAME[=VALUE]]...
                         [-u NAME]... [--before LINE]... [-i dir]... [-E] [--reproducible] [--] file.asm
          -f format   the output format: bin, a flat binary (the default); elf64, an ELF64 object;
                      macho64, a Mach-O object for x86-64 macOS; win64 or win32, a COFF object for Windows
          -o outfile  where the output goes (default: file.asm's name without its extension,
                      .o for ELF and Mach-O, .obj for COFF)
          -l listfile write a listing in nasm's format
          -d NAME[=VALUE]  define a macro before the first line (also -D)
          -u NAME     undefine a macro before the first line (also -U)
          --before LINE  put LINE before the first line (also --before=LINE)
          -i dir      a directory %include and incbin look in after the current one (also -I, -idir)
          -E          preprocess only: write the preprocessed text (to -o, else standard output)
          -Ox         nasm's default optimization, the only one goose-asm has
          --reproducible  a COFF object without the time or the input's name
          --gprefix STR, --gpostfix STR, --lprefix STR, --lpostfix STR (also --prefix, --postfix,
                      --suffix, --gsuffix, --lsuffix): put STR before or after the names of an
                      object's global and extern symbols (g) or its other ones (l)
          -g          debug information (DWARF for elf64 and macho64, as nasm -g -F dwarf); -F dwarf
                      the same, -gdwarf too
          --cfi       unwind information for elf64 and macho64: .eh_frame (and .debug_frame with -g,
                      for elf64) for each function whose prologue and epilogues goose-asm can
                      follow; none for the others
          --cfi-report  --cfi, and a line on standard error for each function given none, and why
          -v          print the version
          -h          print this

        """);
}

fn fatal(msg: const u8[:]) {
    write_stderr(str("goose-asm: fatal: ", msg, "\n"));
    exit(1);
}

// default_output is nasm's default output name: the input without its
// extension, with the format's (".o" for elf64, none for bin), or
// goose-asm.out where that is the input itself.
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
        write_stderr(str("goose-asm: warning: default output file same as input, using `goose-asm.out' for output\n"));
        out.clear();
        out.append("goose-asm.out");
    }
    return out;
}

// debug_format is the debug format nasm's -g and -F ask for an output
// format: nasm's default (dwarf for elf64 and macho64, cv8 for COFF, null
// for a flat binary) where -F named none; fatal for one goose-asm does not
// write.
fn debug_format(asked: const u8[:], ofmt: const u8[:]) -> const u8[:] {
    let f: const u8[:] = if asked.len > 0 { asked } else if ofmt == "elf64" || ofmt == "macho64" { "dwarf" }
                         else if ofmt == "bin" { "null" } else { "cv8" };
    let known = (ofmt == "elf64" && (f == "dwarf" || f == "stabs")) || (ofmt == "macho64" && f == "dwarf") ||
                ((ofmt == "win64" || ofmt == "win32") && f == "cv8") || f == "null";
    if !known { fatal(str("unrecognized debug format `", f, "' for output format `", ofmt, "'")); }
    if f != "dwarf" && f != "null" { fatal(str("debug format `", f, "' is not supported (goose-asm writes dwarf for elf64 and macho64)")); }
    return f;
}

// debug_dir is the directory nasm's DWARF names the input's: the directory
// of its real path, with a '/' at the end; and debug_base the input's name
// there, which Mach-O's DWARF names.
fn debug_dir(input: const u8[:]) -> u8[>..] {
    var rp = sys::realpath(input);
    if rp.len == 0 { rp.append(input); }
    var slash = -1;
    for c, i in rp { if c == '/' { slash = i; } }
    var out: u8[>..] = [];
    if slash < 0 { out.append("."); } else { out.append(rp[..slash + 1]); }
    return out;
}

fn debug_base(input: const u8[:]) -> u8[>..] {
    var rp = sys::realpath(input);
    if rp.len == 0 { rp.append(input); }
    var slash = -1;
    for c, i in rp { if c == '/' { slash = i; } }
    var out: u8[>..] = [];
    out.append(rp[slash + 1..]);
    return out;
}

fn main() {
    var input:   u8[>..] = [];
    var output:  u8[>..] = [];
    var listing: u8[>..] = [];
    var dirs:    u8[>..] = [];    // the -i directories, each ending in '/' and a NUL
    var predefs: u8[>..] = [];    // the -d and -u directives, a line each
    var ofmt:    u8[>..] = [];    // -f's
    var mangle: const u8[:][4] = ["", "", "", ""]; // --gprefix and the rest, in asm's MG_ order
    var reproducible = false;                       // --reproducible: a COFF object with no time stamp or file name
    var debug = false;                              // -g, -F: debug information
    var debug_asked: u8[>..] = [];                  // the format -F or -gFORMAT named
    var cfi = false;                                // --cfi: unwind information
    var cfi_report = false;                         // --cfi-report: and what had none
    ofmt.append("bin");
    var preprocess_only = false;
    var no_more_options = false;
    let args = args();
    var k = 1;
    while k < args.len {
        let a = args[k];
        k++;
        if no_more_options || a.len == 0 || a[0] != '-' || a == "-" {
            if input.len > 0 { fatal("more than one input file specified"); }
            input.append(a);
            continue;
        }
        if a == "--" { no_more_options = true; continue; }
        if a == "--reproducible" { reproducible = true; continue; }
        if a == "--cfi" { cfi = true; continue; }
        if a == "--cfi-report" { cfi = true; cfi_report = true; continue; }
        if a.len > 2 && a[..2] == "--" {
            // --gprefix STR and the rest (or --gprefix=STR): nasm's symbol
            // prefixes and suffixes.
            var name: const u8[:] = a[2..];
            var v: const u8[:] = "";
            var has_v = false;
            let eq = asm::index_byte(name, '=');
            if eq >= 0 { v = name[eq + 1..]; name = name[..eq]; has_v = true; }
            if name == "before" {
                // --before LINE: a line before the first, in order with
                // the -d, -u and -p ones, as nasm's pp_pre_command.
                if !has_v {
                    if k >= args.len { fatal("option `--before' requires an argument"); }
                    v = args[k];
                    k++;
                }
                format(predefs, v, "\n");
                continue;
            }
            let m = asm::mangle_kind(name);
            if m >= 0 {
                if !has_v {
                    if k >= args.len { fatal(str("option `--", name, "' requires an argument")); }
                    v = args[k];
                    k++;
                }
                // (The first one given stays, as nasm's.)
                if mangle[m].len == 0 { mangle[m] = v; }
                continue;
            }
        }
        if a == "-h" || a == "--help" { usage(); exit(0); }
        if a == "-v" || a == "--version" {
            print("goose-asm version ", asm::VERSION, " (the asm package of goose-asm; instruction table from NASM's insns.dat)");
            exit(0);
        }
        if a == "-E" || a == "-e" { preprocess_only = true; continue; }
        if a.len >= 2 && a[..2] == "-g" {
            // -g, or -gFORMAT (-g -F FORMAT).
            debug = true;
            if a.len > 2 {
                debug_asked.clear();
                debug_asked.append(asm::trim_space(a[2..]));
            }
            continue;
        }
        if a.len >= 2 && a[..2] == "-F" {
            var v: const u8[:] = a[2..];
            if v.len == 0 {
                if k >= args.len { fatal("option `-F' requires an argument"); }
                v = args[k];
                k++;
            }
            debug = true;
            debug_asked.clear();
            debug_asked.append(v);
            continue;
        }
        let flag = a[..2];
        if flag == "-O" {
            let level = a[2..];
            if level != "x" && level != "X" && level != "" {
                fatal(str("optimization level `", level, "' is not supported (only -Ox, nasm's default)"));
            }
            continue;
        }
        if flag == "-w" || flag == "-W" { continue; }
        // The options with a value take it in the same word or the next.
        if flag == "-f" || flag == "-o" || flag == "-i" || flag == "-I" || flag == "-l" || flag == "-d" || flag == "-D" ||
           flag == "-u" || flag == "-U" || flag == "-p" || flag == "-P" {
            var v: const u8[:] = a[2..];
            if v.len == 0 {
                if k >= args.len { fatal(str("option `", flag, "' requires an argument")); }
                v = args[k];
                k++;
            }
            if flag == "-f" {
                if v != "bin" && v != "elf64" && v != "macho64" && v != "win64" && v != "win32" {
                    fatal(str("unrecognised output format `", v, "' (bin, elf64, macho64, win64, win32)"));
                }
                ofmt.clear();
                ofmt.append(v);
            } else if flag == "-o" {
                output.clear();
                output.append(v);
            } else if flag == "-l" {
                listing.clear();
                listing.append(v);
            } else if flag == "-d" || flag == "-D" {
                // NAME or NAME=VALUE, as nasm's pp_pre_define.
                let eq = asm::index_byte(v, '=');
                if eq >= 0 { format(predefs, "%define ", v[..eq], " ", v[eq + 1..], "\n"); }
                else { format(predefs, "%define ", v, "\n"); }
            } else if flag == "-u" || flag == "-U" {
                format(predefs, "%undef ", v, "\n");
            } else if flag == "-p" || flag == "-P" {
                format(predefs, "%include \"", v, "\"\n");
            } else {
                dirs.append(v);
                if v.len > 0 && v[v.len - 1] != '/' && v[v.len - 1] != '\\' { dirs.push('/'); }
                dirs.push(0);
            }
            continue;
        }
        fatal(str("unrecognised option `", a, "'"));
    }
    if input.len == 0 {
        usage();
        exit(1);
    }

    var src: u8[>..] = [];
    if !read_file(input, src) { fatal(str("unable to open input file `", input, "'")); }

    // %include and incbin: the current directory, then each -i directory.
    fn resolve(name: const u8[:], text: u8[>..]&) -> u8[>..] {
        if read_file(name, text) { return ""; }
        var start = 0;
        for c, i in dirs {
            if c != 0 { continue; }
            // Found in an include directory: its path, after a NUL, which
            // debug information names the file by.
            let path = str(dirs[start..i], name);
            if read_file(path, text) {
                var r: u8[>..] = [];
                r.push(0);
                r.append(path);
                return r;
            }
            start = i + 1;
        }
        return "not found in the current directory or an -i directory";
    }

    var dfmt: u8[>..] = [];
    var ddir: u8[>..] = [];
    var dbase: u8[>..] = [];
    if debug {
        let f = debug_format(debug_asked, ofmt);
        if f != "null" {
            dfmt.append(f);
            ddir.append(debug_dir(input));
            dbase.append(debug_base(input));
        }
    }
    let opts = asm::Options { predefs: predefs, file_name: input, format: ofmt, listing: listing.len > 0, mangle: mangle,
                              timestamp: time_ns() / 1000000000, reproducible: reproducible, debug: dfmt,
                              debug_dir: ddir, debug_base: dbase, cfi: cfi };
    if preprocess_only {
        var r = asm::PreprocessResult { .. };
        let err = asm::preprocess_opts(r, src, opts.predefs, opts.file_name, opts.format, resolve);
        if err.len > 0 {
            write_stderr(str(input, ": error: ", err, "\n"));
            exit(1);
        }
        var text: u8[>..] = [];
        text.append(r.text);
        text.push('\n');
        if output.len == 0 { write_stdout(text); }
        else if !write_file(output, text) { fatal(str("unable to open output file `", output, "'")); }
        return;
    }

    var l = asm::Listing { .. };
    let err = asm::assemble_file(l, src, opts, resolve);
    if err.len > 0 {
        // At the line nasm names (FILE:LINE, as %line left it), where the
        // error has one.
        // (A preprocessor's error has its message alone after the place,
        // as nasm's, not the library's "line N: " too.)
        let msg: const u8[:] = if l.err_at.len > 0 && l.err_msg.len > 0 { l.err_msg[..] } else { err[..] };
        write_stderr(str(if l.err_at.len > 0 { l.err_at[..] } else { input[..] }, ": error: ", msg, "\n", l.err_chain));
        exit(1);
    }
    // The warnings, as nasm writes them: FILE:LINE: warning: TEXT, with
    // nasm's "... from macro" lines.
    for &w in l.warns {
        var text: u8[>..] = [];
        asm::warning_text(text, l, w);
        write_stderr(text);
    }
    if cfi_report { write_stderr(l.cfi_why); }
    if output.len == 0 {
        output.append(default_output(input, if ofmt == "bin" { "" } else if ofmt == "elf64" || ofmt == "macho64" { ".o" } else { ".obj" }));
    }
    if !write_file(output, l.bytes) { fatal(str("unable to open output file `", output, "'")); }
    if listing.len > 0 {
        var text: u8[>..] = [];
        asm::listing_text(text, l);
        if !write_file(listing, text) { fatal(str("unable to open listing file `", listing, "'")); }
    }
}
