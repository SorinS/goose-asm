// asm.program: whole programs, assembled as nasm assembles them
// (asm/nasm.c, asm/assemble.c).
//
// The program is read once into statements: a label, and an instruction, a
// data or space directive, an EQU, or an assembler directive. It is then
// assembled in passes, as nasm does: each pass defines every label where it
// falls, with the values the previous pass gave the names it refers to (a
// name not yet defined is unknown on the first pass, and nasm's choices for
// unknown values are optimistic: a short jump, a byte immediate); the
// passes stop when one defines no label anywhere else than the pass before
// did, and that pass's bytes are the program's. A statement that refers to
// no name, $ or $$ is the same in every pass, and is encoded once.
//
// The bytes of a flat image are each statement's in order, the fields that
// hold an address (a label's, an extern's) resolved for the image's origin
// at the end.

namespace asm;

import std;
import dictionary;
import text;
import operands;
import encode;
import eval;
import preproc;

// A LineSpan locates one assembled line in the output: its source line
// (0-based), its start address (origin 0), and its byte length. It lets
// tooling map an address back to the source line that produced it.
struct LineSpan {
    line: i64, // 0-based source line index
    addr: i64, // start address from origin 0
    len:  i64, // number of bytes
}

// A Listing is the result of assembling a program with source positions
// retained — for debuggers, run-to-cursor, and other address↔line tooling.
// The caller owns one and passes it in.
root struct Listing {
    bytes: u8[>..]       = [],  // the flat byte stream (== assemble_program's output)
    spans: LineSpan[>..] = [],  // one entry per line that emitted bytes
    entry: i64           = 0,   // offset into bytes where execution starts (see entry_offset)

    // entry_symbol is the label entry came from, empty when execution simply
    // starts at offset 0. It distinguishes a kernel entry (_start) from one
    // that is notionally called (main), which decide different argv layouts.
    entry_symbol: u8[>..] = [],

    // origins says where each line of the preprocessed text came from, for
    // callers that need to map a position back to a file. Spans are already
    // translated; this is for anything else that reports by line. A file
    // number names a file of file_names and file_ends, as in a
    // PreprocessResult (listing_file gives the name).
    origins:    SourceLine[>..] = [],
    file_names: u8[>..]         = [],
    file_ends:  i64[>..]        = [],

    // externs maps each "extern NAME" to the image-relative address of its
    // stub. There is no linker: the addresses are synthetic, and it is the
    // emulator that gives them behaviour by trapping a PC that lands there.
    // Its keys are views of extern_names.
    externs:      SymMap  = SymMap {},
    extern_names: u8[>..] = [],

    // What a listing in nasm's format shows of each statement that made or
    // reserved bytes, and the fields whose value is an address (nasm lists
    // them in brackets, before the origin is added).
    items: ListItem[>..] = [],
    fixes: ListFix[>..]  = [],
    // The lines a listing shows (PreprocessResult.events), for listing_text,
    // and the sections' bytes it shows (the flat image, or an object's
    // sections back to back).
    contents:   u8[>..]        = [],
    events:     ListEvent[>..] = [],
    // The warnings, each with its line of the preprocessed text.
    warns:      ListWarn[>..]  = [],
    warn_text:  u8[>..]        = [],
    event_text: u8[>..]        = [],
    // Where nasm's errors and warnings put a line (SourceLine.top_file,
    // top_line, chain_at, chain_n): the files by name, as debug
    // information names them, and the "... from macro" lines; and an
    // error's place, nasm's way ("x.asm:12"), its "... from macro" lines
    // (empty where the error has no line) and, for a preprocessor's error,
    // its message alone.
    dbg_names:   u8[>..]       = [],
    dbg_ends:    i64[>..]      = [],
    chains:      MacChain[>..] = [],
    chain_names: u8[>..]       = [],
    err_at:      u8[>..]       = [],
    err_chain:   u8[>..]       = [],
    err_msg:     u8[>..]       = [],
    // With --cfi, a line for each function given no unwind information,
    // and why.
    cfi_why:     u8[>..]       = [],
}

// warning_text writes a warning of a listing as nasm writes it: FILE:LINE:
// warning: TEXT, the place nasm's (%line's file and line, a macro's
// caller's), and a "... from macro" line for each macro level the line was
// made in.
fn warning_text(out: u8[>..]&, l: const Listing&, w: const ListWarn&) {
    listing_where(out, l, w.top_file, w.top_line);
    format(out, ": warning: ", l.warn_text[w.at..w.end], "\n");
    for k in w.chain_n {
        let c = l.chains[w.chain_at + k];
        listing_where(out, l, c.file, c.line);
        format(out, ": ... from macro `", l.chain_names[c.name_at..c.name_end], "' defined here\n");
    }
}

// listing_where writes a place of a listing as nasm writes it.
fn listing_where(out: u8[>..]&, l: const Listing&, file: i64, line: i64) {
    if file > 0 && file <= l.dbg_ends.len {
        let start = if file == 1 { 0 } else { l.dbg_ends[file - 2] };
        out.append(l.dbg_names[start..l.dbg_ends[file - 1]]);
    }
    format(out, ":", line);
}

// A ListItem is a statement as a listing shows it: its line of the
// preprocessed text, its offset in its section, its length, and how it
// repeats, reserves or includes (see Stmt).
struct ListItem { line: i64, addr: i64, at: i64, len: i64, times: i64, unit: i64, res: i64, bin: i64 }

// image_at is where an offset of a section is in the flat image (-1 for
// none: an absolute address).
fn image_at(p: const Prog&, seg: i64, off: i64) -> i64 {
    if seg < 0 || seg >= p.secs.len { return -1; }
    return p.secs[seg].start - p.origin + off;
}

// A ListWarn is a warning: its line of the preprocessed text, the listing
// line it follows, its place in that line's bytes (Warn's), its file (0 the
// input) and line (from 1), and its text (in Listing.warn_text).
struct ListWarn { line: i64 = 0, event: i64 = 0, pos: i64 = 0, file: i64 = 0, lineno: i64 = 0, at: i64 = 0, end: i64 = 0,
                  top_file: i64 = 0, top_line: i64 = 0, chain_at: i64 = 0, chain_n: i64 = 0 }

// A ListFix is a field holding an address: its offset in the image, its
// size, the address's offset in its section (with the addend), and whether
// it is relative (to another section, or to a number: nasm lists those in
// parentheses).
struct ListFix { at: i64, size: i64, value: i64, rel: bool }

// A SymMap is a table of names and their values. Its keys are views of text
// that outlives it.
type SymMap = dictionary<const u8[:], i64>;

// listing_file is the name of file number k of a listing's origins: "" for
// the buffer itself.
fn listing_file(l: const Listing&, k: i64) -> const u8[:] {
    if k <= 0 || k > l.file_ends.len { return ""; }
    let start = if k == 1 { 0 } else { l.file_ends[k - 2] };
    return l.file_names[start..l.file_ends[k - 1]];
}

// assemble_program assembles a multi-line NASM/Intel program in 64-bit mode
// (unless it says BITS 32) to a flat byte stream: the bytes, and an error or
// "".
fn assemble_program(src: const u8[:]) -> u8[>..], u8[>..] {
    var l = Listing { .. };
    let err = assemble_listing(l, src);
    if err.len > 0 { return [], copy(err); }
    return copy(l.bytes), "";
}

// assemble_listing assembles a program like assemble_program, additionally
// recording where each line's bytes landed (address + length).
fn assemble_listing(l: Listing&, src: const u8[:]) -> u8[>..] { assemble_listing_at(l, src, 0) }

// assemble_listing_for assembles for a load address, resolving %include
// (and incbin) through the function value it is given (see preproc.goose).
fn assemble_listing_for<R>(l: Listing&, src: const u8[:], origin: i64) -> u8[>..] {
    var pre = PreprocessResult { .. };
    let perr = preprocess_with(pre, src, R);
    if perr.len > 0 { return str("asm: ", perr); }
    var p = Prog { .. };
    var o = Out { .. };
    var syms = SymTab { .. };
    let err = assemble_prog(p, o, syms, pre.text, origin, BITS64, R);
    if err.len > 0 { return err; }
    fill_listing(l, p, o, syms, pre, false);
    return "";
}

// Options are what the command gives an assembly besides the source: the
// predefinitions (nasm's -d and -u as %define and %undef lines, -p as
// %include lines, and --before's lines as they are given), the
// input's name (__?FILE?__) and the output format (__?OUTPUT_FORMAT?__).
struct Options {
    predefs:   const u8[:] = "",
    file_name: const u8[:] = "",
    format:    const u8[:] = "bin",
    listing:   bool        = false, // keep what listing_text needs
    // The symbols' prefixes and suffixes (--gprefix and the rest, MG_
    // order), set before the source's directives, which cannot change them.
    mangle:    const u8[:][4] = ["", "", "", ""],
    // A COFF object's time stamp (seconds since 1970; nasm writes the time
    // it runs), and nasm's --reproducible: 0 for it and no file name.
    timestamp: i64         = 0,
    reproducible: bool     = false,
    // Debug information (nasm's -g and -F): "" for none, "dwarf" for an
    // ELF64 object's DWARF; and the directory the input is in, as nasm
    // names it in the compilation unit (its real path, with a '/' at the
    // end).
    debug:     const u8[:] = "",
    debug_dir: const u8[:] = "",
    // The input's name in its real path, which a Mach-O object's DWARF
    // names (nasm's): "" for the base name of file_name.
    debug_base: const u8[:] = "",
    // Unwind information (--cfi): .eh_frame (and .debug_frame with debug)
    // for the functions whose stack use cfi.goose can follow; an ELF64
    // object's, and a Mach-O one's __TEXT,__eh_frame.
    cfi:       bool        = false,
}

// assemble_file assembles a source file as the command does: %include and
// incbin through R, the options' predefinitions.
fn assemble_file<R>(l: Listing&, src: const u8[:], opts: const Options&) -> u8[>..] {
    let fmt = format_of(opts.format);
    if fmt < 0 { return str("asm: output format ", quoted(opts.format), " is not supported"); }
    var pre = PreprocessResult { .. };
    let perr = preprocess_opts(pre, src, opts.predefs, opts.file_name, opts.format, R);
    if perr.len > 0 {
        l.err_at.append(pre.err_at);
        l.err_chain.append(pre.err_chain);
        l.err_msg.append(pre.err_msg);
        return str("asm: ", perr);
    }
    var p = Prog { format: fmt, wrt_names: if fmt == FMT_ELF64 { 1 } else if fmt == FMT_WIN64 { 64 } else if fmt == FMT_WIN32 { 32 }
                                           else if fmt == FMT_MACHO64 { 2 } else { 0 }, .. };
    for m, k in opts.mangle {
        if m.len > 0 { set_mangle(p, k, m); }
    }
    var o = Out { .. };
    var syms = SymTab { .. };
    let err = assemble_prog(p, o, syms, pre.text, 0, if fmt == FMT_WIN32 { BITS32 } else { BITS64 }, R);
    if err.len > 0 {
        // The line the error is on, where nasm puts it.
        if p.err_line >= 0 && p.err_line < pre.lines.len {
            let org = pre.lines[p.err_line];
            where_nasm(l.err_at, pre, org.top_file, org.top_line);
            chain_text(l.err_chain, pre, org.chain_at, org.chain_n);
        }
        return err;
    }
    if opts.debug.len > 0 && !(opts.debug == "dwarf" && (fmt == FMT_ELF64 || fmt == FMT_MACHO64)) {
        return str("asm: debug format ", quoted(opts.debug), " is not supported for output format ", quoted(opts.format));
    }
    if opts.cfi && fmt != FMT_ELF64 && fmt != FMT_MACHO64 {
        return str("asm: unwind information (--cfi) is for output formats \"elf64\" and \"macho64\", not ", quoted(opts.format));
    }
    if fmt == FMT_ELF64 {
        let eerr = elf_object(p, o, syms, opts.file_name, pre, opts.debug == "dwarf", opts.debug_dir, opts.cfi, l.cfi_why);
        if eerr.len > 0 { return eerr; }
    } else if fmt == FMT_MACHO64 {
        let merr = macho_object(p, o, syms, opts.file_name, pre, opts.debug == "dwarf", opts.debug_dir, opts.debug_base,
                                opts.cfi, l.cfi_why);
        if merr.len > 0 { return merr; }
    } else if fmt == FMT_WIN64 || fmt == FMT_WIN32 {
        let cerr = coff_object(p, o, syms, if opts.reproducible { "" } else { opts.file_name },
                               if opts.reproducible { 0 } else { opts.timestamp });
        if cerr.len > 0 { return cerr; }
    }
    fill_listing(l, p, o, syms, pre, opts.listing);
    return "";
}

// format_of is the output format a name names (bin, elf64, win64, win32,
// macho64), -1 for none.
fn format_of(name: const u8[:]) -> i64 {
    if name.len == 0 || name == "bin" { return FMT_BIN; }
    if name == "elf64" { return FMT_ELF64; }
    if name == "win64" { return FMT_WIN64; }
    if name == "win32" { return FMT_WIN32; }
    if name == "macho64" { return FMT_MACHO64; }
    return -1;
}

// assemble_listing_at assembles like assemble_listing for an image that will
// be loaded at origin: the program's labels have the addresses they will have
// there, as with "org origin". Spans stay image-relative.
fn assemble_listing_at(l: Listing&, src: const u8[:], origin: i64) -> u8[>..] {
    var pre = PreprocessResult { .. };
    let perr = preprocess_into(pre, src);
    if perr.len > 0 { return str("asm: ", perr); }
    var p = Prog { .. };
    var o = Out { .. };
    var syms = SymTab { .. };
    let err = assemble_prog(p, o, syms, pre.text, origin, BITS64, no_file);
    if err.len > 0 { return err; }
    fill_listing(l, p, o, syms, pre, false);
    return "";
}

// no_file stands in for a resolver where there is none: %include is refused
// by the preprocessor, incbin here.
fn no_file(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "incbin is not available here (no files)"; }

// assemble is assemble_mode in 64-bit mode.
fn assemble(src: const u8[:]) -> u8[>..], u8[>..] { return assemble_mode(src, BITS64); }

// assemble_mode assembles one line in a mode (BITS32 or BITS64), as a
// program of that line: the bytes, and an error or "". A name the line
// does not define is an error.
fn assemble_mode(src: const u8[:], mode: Mode) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    if !fast_line(out, src, mode, false, 1, null, null) {
        let err = mode_pipeline(out, src, mode);
        if err.len > 0 { return [], copy(err); }
    }
    return out, "";
}

// assemble_mode_pipeline is assemble_mode through the whole pipeline, a
// program of the line, for every line: what fast_line must give.
fn assemble_mode_pipeline(src: const u8[:], mode: Mode) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = mode_pipeline(out, src, mode);
    if err.len > 0 { return [], copy(err); }
    return out, "";
}

// mode_pipeline assembles a program of the line, its bytes appended to
// out: an error or "".
fn mode_pipeline(out: u8[>..]&, src: const u8[:], mode: Mode) -> u8[>..] {
    var p = Prog { .. };
    var o = Out { .. };
    var syms = SymTab { .. };
    let err = assemble_prog(p, o, syms, src, 0, mode, no_file);
    if err.len > 0 { return copy(err); }
    image_bytes(out, o);
    return "";
}

// fast_line assembles a line that is one instruction as the pipeline
// would (parse_stmt, a pass, build_image), without it: the instruction's
// bytes appended to out, and true. It takes the line as run_insn does,
// at the start of .text at address 0, with the names of labels and
// constants (null for none) that the line uses defined as line_names
// defines them; any line it does not take (a label, a directive, TIMES,
// data or space, an undefined name, a field build_image would refuse, an
// error, a prefix nasm warns of) is false, out as it was, for the
// pipeline. critical and pass are the pass's: an assemble_mode line is
// assembled in a first pass, a line_against one in a critical second. A
// warning the instruction gives is dropped, as the single-line calls drop
// it.
fn fast_line(out: u8[>..]&, src: const u8[:], mode: i64, critical: bool, pass: i64, labels: SymMap?,
             constants: SymMap?) -> bool {
    if index_byte(src, '\n') >= 0 { return false; }
    // The statement's text, as parse_stmt makes it.
    let s = trim_space(strip_comment(src));
    var sc = scanner(s);
    var ins = insn0;
    loop {
        let t = sc.tok;
        if t.kind == TK_PREFIX {
            if t.num == PX_TIMES || prefix_redundant(ins, t.num) { return false; }
            if add_prefix(ins, t.num).len > 0 { return false; }
            scan(sc);
            continue;
        }
        if t.kind == TK_REG && reg_cls(t.num) == RC_SREG {
            if ins.pfx_seg >= 0 { return false; }
            ins.pfx_seg = reg_num(t.num);
            scan(sc);
            continue;
        }
        if t.kind == TK_BRACE {
            let e, known = enc_brace(t.text);
            if !known || e == 0 || ins.force != ENC_NONE { return false; }
            ins.force = e;
            scan(sc);
            continue;
        }
        if t.kind == TK_SPECIAL && t.num == SP_STRICT { scan(sc); continue; }
        break;
    }
    // A mnemonic of the table (never a directive's word): with a colon
    // after it, a label. (An unknown one fails in encode_insn.)
    if sc.tok.kind != TK_ID { return false; }
    let word = sc.tok.text;
    if word.len >= 24 { return false; }
    for c in word { ins.mnem.push(upper_byte(c)); }
    scan(sc);
    if tok_is(sc, ':') { return false; }
    let mnem: const u8[:] = ins.mnem;
    if data_width(mnem) != 0 || reserve_width(mnem) != 0 || mnem == "INCBIN" || mnem == "EQU" { return false; }
    var syms = SymTab { .. };
    if (labels && labels.count > 0) || (constants && constants.count > 0) { line_names(syms, s, labels, constants); }
    let ctx = EvalCtx { syms: syms, critical: critical, pass: pass, .. };
    let perr = parse_operands(ins, sc, ctx);
    var ok = perr.len == 0;
    for i in ins.nops {
        if ins.ops[i].forward || ins.ops[i].unknown { ok = false; }
    }
    if ok {
        let at = out.len;
        var fixes: Fixup[>..] = [];
        enc_base = at;
        let ectx = EncCtx { bits: mode, .. };
        let err = encode_insn(out, fixes, ins, ectx);
        if err.len > 0 || (fixes.len > 0 && !fast_fixups(out, at, fixes)) {
            out.resize(at);
            ok = false;
        }
    }
    if have_warns { drop_warns(); }
    return ok;
}

// fast_fixups fills in an instruction's fields as run_insn and build_image
// would for the instruction alone at the start of .text (address 0, the
// flat image's origin), its bytes at out[at..]: false for a field
// build_image would refuse or place otherwise.
fn fast_fixups(out: u8[>..]&, at: i64, fixes: const Fixup[:]) -> bool {
    for &f in fixes {
        if f.wrt != NO_SEG { return false; }
        // A name's value counts from .text's start, 0, as a number's does.
        if f.seg != NO_SEG && f.seg != 0 { return false; }
        // A relative field counts from the instruction's end; a
        // self-relative immediate ("1-$", not relative) from 0, its value
        // as it is (run_insn makes it relative to 0).
        var v = f.off;
        if f.rel { v = wrap_sub(v, f.end); }
        for b in f.size {
            let q = at + f.at + b;
            if q >= 0 && q < out.len { out[q] = (v >> (8 * b)) as! u8; }
        }
    }
    return true;
}

// insn0 is an Insn as it starts (Insn { .. }), copied whole: cheaper than
// building one field by field.
let insn0: Insn = Insn { .. };

// drop_warns forgets the warnings noted (a single line's, which the
// single-line calls do not report).
recursive fn drop_warns() {
    have_warns = false;
    pending_warns.clear();
    pending_pos.clear();
    pending_parse_warns.clear();
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

let ST_NONE = 0;    // nothing, or only a label
let ST_INSN = 1;    // an instruction, data, space or incbin, possibly with TIMES
let ST_DIR = 2;     // an assembler directive
let ST_EQU = 3;     // NAME equ EXPR

// The directives.
let D_SECTION = 1;
let D_ABSOLUTE = 2;
let D_BITS = 3;
let D_DEFAULT = 4;
let D_GLOBAL = 5;
let D_EXTERN = 6;
let D_COMMON = 7;
let D_REQUIRED = 8;
let D_STATIC = 9;
let D_CPU = 10;
let D_FLOAT = 11;
let D_WARNING = 12;
let D_SECTALIGN = 13;
let D_ORG = 14;
let D_MAP = 15;
let D_OSABI = 16;
let D_LIST = 17;
let D_DEBUG = 18;
let D_STRUC = 19;
let D_ENDSTRUC = 20;
let D_ISTRUC = 21;
let D_IEND = 22;
let D_AT = 23;
let D_ALIGN = 24;
let D_ALIGNB = 25;
let D_USE16 = 26;
let D_USE32 = 27;
let D_USE64 = 28;
let D_MANGLE = 29;     // gprefix and the rest (mangle_kind)
let D_EXPORT = 30;     // win32, win64
let D_SAFESEH = 31;    // win32
let D_SUBSECTIONS = 32;   // Mach-O's subsections_via_symbols
let D_NO_DEAD_STRIP = 33; // Mach-O's no_dead_strip
let D_BUILD_VERSION = 34; // Mach-O's build_version

// A DirName is a directive's word; macho, one of Mach-O's standard macros,
// a directive without brackets only in a Mach-O object.
struct DirName { word: const u8[:], d: i64, macho: bool = false }

let directive_names: const DirName[43] = [
    DirName { "section", D_SECTION }, DirName { "segment", D_SECTION }, DirName { "absolute", D_ABSOLUTE },
    DirName { "bits", D_BITS }, DirName { "default", D_DEFAULT }, DirName { "global", D_GLOBAL },
    DirName { "extern", D_EXTERN }, DirName { "common", D_COMMON }, DirName { "required", D_REQUIRED },
    DirName { "static", D_STATIC }, DirName { "cpu", D_CPU }, DirName { "float", D_FLOAT },
    DirName { "warning", D_WARNING }, DirName { "sectalign", D_SECTALIGN }, DirName { "org", D_ORG },
    DirName { "map", D_MAP }, DirName { "osabi", D_OSABI }, DirName { "list", D_LIST }, DirName { "debug", D_DEBUG },
    DirName { "struc", D_STRUC }, DirName { "endstruc", D_ENDSTRUC }, DirName { "istruc", D_ISTRUC },
    DirName { "iend", D_IEND }, DirName { "at", D_AT }, DirName { "align", D_ALIGN }, DirName { "alignb", D_ALIGNB },
    DirName { "use16", D_USE16 }, DirName { "use32", D_USE32 }, DirName { "use64", D_USE64 },
    DirName { "prefix", D_MANGLE }, DirName { "gprefix", D_MANGLE }, DirName { "suffix", D_MANGLE },
    DirName { "gsuffix", D_MANGLE }, DirName { "postfix", D_MANGLE }, DirName { "gpostfix", D_MANGLE },
    DirName { "lprefix", D_MANGLE }, DirName { "lsuffix", D_MANGLE }, DirName { "lpostfix", D_MANGLE },
    DirName { "export", D_EXPORT }, DirName { "safeseh", D_SAFESEH },
    DirName { "subsections_via_symbols", D_SUBSECTIONS, true }, DirName { "no_dead_strip", D_NO_DEAD_STRIP, true },
    DirName { "build_version", D_BUILD_VERSION, true },
];

// The names an object's symbols get around them (nasm's mangle_strings):
// a local's prefix and suffix, a global's (an extern's) prefix and suffix.
let MG_LPREFIX = 0;
let MG_LSUFFIX = 1;
let MG_GPREFIX = 2;
let MG_GSUFFIX = 3;

// mangle_kind is the MG_ a mangling directive (or option, without its
// dashes) sets, -1 for none.
fn mangle_kind(w: const u8[:]) -> i64 {
    if equal_fold(w, "prefix") || equal_fold(w, "gprefix") { return MG_GPREFIX; }
    if equal_fold(w, "suffix") || equal_fold(w, "gsuffix") || equal_fold(w, "postfix") || equal_fold(w, "gpostfix") { return MG_GSUFFIX; }
    if equal_fold(w, "lprefix") { return MG_LPREFIX; }
    if equal_fold(w, "lsuffix") || equal_fold(w, "lpostfix") { return MG_LSUFFIX; }
    return -1;
}

// A Stmt is one line of the program: its label as written, and what follows
// it, classified; and where the last pass assembled it.
struct Stmt {
    line:  i64         = 0,       // the line of the preprocessed text
    text:  const u8[:] = "",      // the line, without its comment
    label: const u8[:] = "",
    body:  const u8[:] = "",      // the instruction, or the directive's argument
    kind:  i64         = ST_NONE,
    dir:   i64         = 0,
    sym:   bool        = true,    // its body names a symbol, $ or $$
    orphan: bool       = false,   // a label alone, without a colon (nasm warns)
    seg:   i64         = 0,       // where the last pass put it
    off:   i64         = 0,
    size:  i64         = 0,
    out_at: i64        = 0,       // its bytes in the pass's buffer
    fx_at:  i64        = 0,       // its fixups in the pass's list
    fx_n:   i64        = 0,
    cache_at:  i64     = -1,      // the bytes of a statement that names nothing, encoded once
    cache_len: i64     = 0,
    // For a listing: how many times the statement repeats (TIMES, align's
    // padding) and the bytes of one repetition, the bytes it reserves
    // (resb, alignb), the bytes it includes (incbin).
    times: i64         = 1,
    unit:  i64         = 0,
    res:   i64         = 0,
    bin:   i64         = 0,
    // For debug information: the size nasm's debug formats give the label
    // before a data or reserve line (debug_typevalue), 0 for none.
    dsize: i64         = 0,
}

// A Prog holds a program being assembled: its text and statements, and the
// state of the pass.
root struct Prog {
    stmts:   Stmt[>..]    = [],
    cache:   u8[>..]      = [],    // the cached statements' bytes
    names:   u8[>..]      = [],    // names made while assembling (local labels' full names, struc fields)
    mode:    i64          = 64,    // the mode the program starts in
    origin:  i64          = 0,     // the flat image's load address: the org directive's, else base
    base:    i64          = 0,     // the load address the caller gives (assemble_listing_at), 0 by default
    externs: i64          = 0,     // how many externs (their stubs' number)

    // The pass.
    pass:      i64         = 0,
    critical:  bool        = false,
    changed:   bool        = false,
    unknowns:  bool        = false, // some statement used a value not yet known
    bits:      i64         = 64,
    rel_mask:  i64         = 0,
    insn_at:   i64         = 0,     // where the instruction or data line being assembled starts in the pass's bytes
    shift:     i64         = 0,     // how far this pass has moved the statement being assembled (EvalCtx.shift)
    moved:     bool        = false, // whether this pass moved a statement
    scope_k:   i64         = -1,    // the local labels' scope: the last label without a dot (a symbol), -1 for none
    format:    i64         = FMT_BIN, // the output format, whose sections the program's are
    wrt_names: i64         = 0,     // its WRT targets (EvalCtx.wrt_names)
    secs:      Section[>..] = [],   // the sections, .text first
    cur_sec:   i64         = 0,     // the current section
    cur_len:   i64         = 0,     // its length, while it is current (secs[cur_sec].len is written back when it stops being)
    cur_nobits: bool       = false, // whether it is nobits
    cur_used:  bool        = false, // whether it is used (written back with its length)
    ndeclared: i64         = 0,     // how many sections a directive has named
    origin_set: bool       = false, // an org directive set the origin
    cur_stmt:  i64         = 0,     // the statement being assembled
    reldef:    bool        = false, // a default directive has said rel or abs (nasm's reldef)
    warned_abs: bool       = false, // this pass has warned of an implicit DEFAULT ABS
    warns:     Warn[>..]   = [],    // the pass's warnings
    warn_text: u8[>..]     = [],
    sectalign_off: bool    = false, // "sectalign off": align no longer raises the section's alignment
    mangle:    const u8[:][4] = ["", "", "", ""], // the symbols' prefixes and suffixes (MG_), in names
    mangle_set: i64        = 0,     // which of them are set (bit MG_), once each, as nasm's
    osabi:     i64         = 0,     // an object's OS ABI and its version (the osabi directive)
    abiver:    i64         = 0,
    exports:   u8[>..]     = [],    // COFF: the export directives' names, each ended by a NUL
    drectve:   i64         = -1,    // their .drectve section
    safeseh:   u8[>..]     = [],    // win32: the safeseh directives' names this pass, each ended by a NUL
    sxdata:    i64         = -1,    // their .sxdata section
    no_strip:  u8[>..]     = [],    // Mach-O: the no_dead_strip directives' names this pass, each ended by a NUL
    bv_platform: i64       = 0,     // Mach-O: the build_version directive's platform (0 for none), minimum OS and SDK
    bv_minos:  i64         = 0,
    bv_sdk:    i64         = 0,
    in_abs:    bool        = false, // in [absolute] space (a struc)
    abs_seg:   i64         = NO_SEG,
    abs_off:   i64         = 0,
    struc_k:   i64         = -1,    // the struc being defined (a symbol), -1 for none
    istruc_k:  i64         = -1,    // the structure an istruc is an instance of
    istruc_start: i64      = 0,
    err_line:  i64         = -1,
}

// An Out holds what a pass writes: its bytes, statement after statement,
// its fixups, and the error that stopped it.
root struct Out {
    out:   u8[>..]    = [],
    fx:    Fixup[>..] = [],
    err:   u8[>..]    = [],
    image: u8[>..]    = [], // the output: the flat binary (build_image), the object file
    contents: u8[>..] = [], // an object's sections' bytes back to back, for a listing
}

// directive_of reads a line as an assembler directive (a known word, or
// any word in brackets, "[section .data]"): the directive and its
// argument, or 0.
fn directive_of(s0: const u8[:]) -> i64, const u8[:] {
    let d, arg = directive_in(s0, false);
    return d, arg;
}

// directive_in is directive_of for an output format: a Mach-O directive
// (one of its standard macros, which nasm defines for Mach-O alone) is one
// without brackets only where macho says so.
fn directive_in(s0: const u8[:], macho: bool) -> i64, const u8[:] {
    var s = s0;
    var bracket = false;
    if s.len > 0 && s[0] == '[' {
        let e = rindex_of_byte(s, ']');
        if e < 0 { return 0, ""; }
        s = trim_space(s[1..e]);
        bracket = true;
    }
    var i = 0;
    while i < s.len && is_wordc(s[i]) { i++; }
    if i == 0 { return 0, ""; }
    let w = s[..i];
    let rest = trim_space(s[i..]);
    if rest.len > 0 && rest[0] == ':' && !bracket { return 0, ""; }
    if rest.len > 0 && (rest[0] == '=' || rest[0] == ',') { return 0, ""; }
    let c = lower_byte(w[0]);
    for &d in directive_names {
        if d.word.len == w.len && d.word[0] == c && equal_fold(d.word, w) {
            if d.macho && !macho && !bracket { return 0, ""; }
            // "at", "align" and the rest of the macro-like words take
            // operands; a bare word that is also a label in a program is not
            // one of them.
            return d.d, rest;
        }
    }
    return 0, "";
}

fn rindex_of_byte(s: const u8[:], c: u8) -> i64 {
    var i = s.len - 1;
    while i >= 0 {
        if s[i] == c { return i; }
        i--;
    }
    return -1;
}

// is_mnemonic reports whether a word (any case) is an instruction or a
// data, space or incbin directive: a mnemonic of the table.
fn is_mnemonic(w: const u8[:]) -> bool {
    if w.len == 0 || w.len >= 24 { return false; }
    var up: u8[..24] = [];
    for c in w { up.push(upper_byte(c)); }
    return first_form(up) >= 0;
}

// strip_comment removes a trailing ';' comment, ignoring semicolons inside a
// string ("db 'a;b'" is data, not a comment).
fn strip_comment(s: const u8[:]) -> const u8[:] {
    var i = 0;
    while i < s.len {
        let c = s[i];
        if c == '\'' || c == '"' || c == '`' {
            let e = quote_end(s, i);
            if e >= s.len { return s; }
            i = e + 1;
            continue;
        }
        if c == ';' { return s[..i]; }
        i++;
    }
    return s;
}

// parse_stmts reads the program's lines into statements.
fn parse_stmts(p: Prog&, text: const u8[:]) {
    var ln = 0;
    var start = 0;
    let macho = p.format == FMT_MACHO64;
    while start <= text.len {
        var end = start;
        while end < text.len && text[end] != '\n' { end++; }
        let raw = text[start..end];
        start = end + 1;
        p.stmts.push(parse_stmt_in(raw, ln, macho));
        ln++;
    }
}

// parse_stmt classifies one line.
fn parse_stmt(raw: const u8[:], ln: i64) -> Stmt { parse_stmt_in(raw, ln, false) }

// parse_stmt_in classifies one line of a program for an output format:
// macho, whether Mach-O's standard macros (no_dead_strip and the rest) are
// directives without brackets.
fn parse_stmt_in(raw: const u8[:], ln: i64, macho: bool) -> Stmt {
    var st = Stmt { line: ln, .. };
    let s = trim_space(strip_comment(raw));
    st.text = s;
    if s.len == 0 { return st; }
    let d, arg = directive_in(s, macho);
    if d != 0 && d != D_ALIGN && d != D_ALIGNB && d != D_AT {
        st.kind = ST_DIR;
        st.dir = d;
        st.body = arg;
        return st;
    }
    // A label: a name with a colon, or one that is not a mnemonic; a
    // mnemonic is a label only with a colon (nasm's "loop:").
    var body = s;
    var sc = scanner(s);
    if sc.tok.kind == TK_ID {
        let name = sc.tok.text;
        let after = sc.pos;
        scan(sc);
        if tok_is(sc, ':') {
            st.label = name;
            body = trim_space(s[sc.pos..]);
        } else if !is_mnemonic(name) && d == 0 {
            st.label = name;
            body = trim_space(s[after..]);
            st.orphan = body.len == 0;
        }
    }
    if body.len == 0 {
        st.kind = ST_NONE;
        return st;
    }
    // EQU (after a label).
    var i = 0;
    while i < body.len && is_wordc(body[i]) { i++; }
    if st.label.len > 0 && i == 3 && equal_fold(body[..3], "equ") {
        st.kind = ST_EQU;
        st.body = trim_space(body[3..]);
        return st;
    }
    let d2, arg2 = directive_in(body, macho);
    if d2 == D_ALIGN || d2 == D_ALIGNB || d2 == D_AT {
        st.kind = ST_DIR;
        st.dir = d2;
        st.body = arg2;
        st.sym = true;
        return st;
    }
    st.kind = ST_INSN;
    st.body = body;
    st.sym = names_something(body);
    return st;
}

// lookup_keyword_kind is the token kind a word scans as.
fn lookup_keyword_kind(w: const u8[:]) -> i64 {
    let k, _ = lookup_keyword(w);
    if k != TK_ID { return k; }
    if lookup_reg(w) != 0 { return TK_REG; }
    return TK_ID;
}

// names_something reports whether an instruction line refers to a name
// (other than its mnemonic), $ or $$: whether its encoding may change from
// pass to pass.
fn names_something(body: const u8[:]) -> bool {
    var sc = scanner(body);
    var first = true;
    while sc.tok.kind != TK_EOS {
        let k = sc.tok.kind;
        if k == TK_HERE || k == TK_BASE { return true; }
        if k == TK_ID {
            if !first || !is_mnemonic(sc.tok.text) { return true; }
            first = false;
        }
        if k == TK_ERRSTR || k == TK_ERRNUM { return true; }
        if k == TK_FLOAT { return true; }
        scan(sc);
    }
    return false;
}

// ---------------------------------------------------------------------------
// Passes
// ---------------------------------------------------------------------------

let MAX_PASSES = 1000;

// assemble_prog assembles a program's (preprocessed) text: the statements'
// bytes and fixups of the last pass in p, the symbols in syms; an error or
// "". incbin reads its files through R.
fn assemble_prog<R>(p: Prog&, o: Out&, syms: SymTab&, text: const u8[:], origin: i64, mode: i64) -> u8[>..] {
    p.origin = origin;
    p.base = origin;
    p.mode = mode;
    parse_stmts(p, text);
    // The default section, .text, first (Mach-O's __TEXT,__text).
    new_section(p, if p.format == FMT_MACHO64 { "__TEXT,__text" } else { ".text" });
    // The externs (each a segment of its own), commons and globals.
    for &st, k in p.stmts {
        if st.kind != ST_DIR { continue; }
        if st.dir == D_EXTERN || st.dir == D_REQUIRED || st.dir == D_GLOBAL || st.dir == D_COMMON {
            let err = declare_names(p, syms, st.body, st.dir, k);
            if err.len > 0 { return str("asm ", quoted(st.text), ": ", err); }
        }
    }
    var pass = 1;
    loop {
        if pass > MAX_PASSES { return "asm: no stable assembly: the program's labels keep moving"; }
        let ok = run_pass(p, o, syms, pass, false, R);
        if !ok { return copy(o.err); }
        // Settled: nothing moved and no label changed (a first pass that
        // defined no label has nothing to settle).
        if !p.changed && !p.moved {
            if !p.unknowns { break; }
            // A name nothing defines: the final pass reports it.
            let ok2 = run_pass(p, o, syms, pass + 1, true, R);
            if !ok2 { return copy(o.err); }
            break;
        }
        pass++;
    }
    if p.format == FMT_BIN { return build_image(p, o); }
    return "";
}

// declare_names declares the names of an extern, required, global or
// common directive (statement k): "extern a, b:function", "global
// main:function", "common buf 64:16". An extern or a common is a segment
// of its own; a global becomes one when it is defined.
fn declare_names(p: Prog&, syms: SymTab&, arg: const u8[:], dir: i64, k: i64) -> u8[>..] {
    for part in split(arg, ',') {
        var n = trim_space(part);
        var attrs = n[n.len..];
        var size_text = n[n.len..];
        if dir == D_COMMON {
            // common NAME SIZE[:ALIGN]
            var e0 = 0;
            while e0 < n.len && n[e0] != ' ' && n[e0] != '\t' && n[e0] != ':' { e0++; }
            let rest = trim_space(n[e0..]);
            n = n[..e0];
            let c = index_byte(rest, ':');
            if c >= 0 {
                size_text = trim_space(rest[..c]);
                attrs = trim_space(rest[c + 1..]);
            } else {
                size_text = rest;
            }
        } else {
            let c = index_byte(n, ':');
            if c >= 0 {
                attrs = trim_space(n[c + 1..]);
                n = trim_space(n[..c]);
            }
        }
        if n.len > 0 && n[0] == '$' { n = n[1..]; }
        if n.len == 0 { continue; }
        let a0 = p.names.len;
        p.names.append(attrs);
        let kept_attrs = p.names[a0..];
        let ek = sym_add(syms, n);
        let e .= syms.entries[ek];
        if dir == D_GLOBAL {
            if e.global == GL_NONE { e.global = GL_GLOBAL; }
            e.attrs = kept_attrs;
            continue;
        }
        if dir == D_COMMON {
            let ctx = EvalCtx { syms: syms, critical: true, .. };
            let v, fwd, err = eval_text(size_text, ctx);
            if err.len > 0 { return err; }
            if !is_simple(v) { return "common size must be a constant"; }
            if e.kind == 0 || e.kind == SYM_EXTERN {
                if e.kind == 0 {
                    e.seg = EXTERN_SEG + p.externs;
                    p.externs++;
                }
                e.kind = SYM_COMMON;
                e.off = 0;
                e.defined = 1;
                e.global = GL_COMMON;
                e.size = v.num;
                e.attrs = kept_attrs;
                e.line = k;
            }
            continue;
        }
        if e.kind == 0 {
            e.kind = SYM_EXTERN;
            e.seg = EXTERN_SEG + p.externs;
            e.off = 0;
            e.defined = 1;
            p.externs++;
            e.global = if dir == D_REQUIRED { GL_REQUIRED } else { GL_EXTERN };
            e.attrs = kept_attrs;
            e.line = k;
        }
    }
    return "";
}

// run_pass assembles every statement once, false with p.err on an error
// (which only the final, critical pass reports for a statement that used
// a value not yet known).
fn run_pass<R>(p: Prog&, o: Out&, syms: SymTab&, pass: i64, critical: bool) -> bool {
    p.pass = pass;
    p.critical = critical;
    p.changed = false;
    p.moved = false;
    p.unknowns = false;
    p.bits = p.mode;
    p.rel_mask = 0;
    p.scope_k = -1;
    for &s in p.secs {
        s.len = 0;
        s.bflags &= BF_TYPE;
    }
    p.cur_sec = 0;
    p.cur_len = 0;
    p.cur_nobits = p.secs[0].nobits;
    p.cur_used = p.secs[0].used;
    p.origin = p.base;
    p.origin_set = false;
    p.reldef = false;
    p.warned_abs = false;
    p.safeseh.clear();
    p.no_strip.clear();
    p.warns.clear();
    p.warn_text.clear();
    p.sectalign_off = false;
    p.in_abs = false;
    o.out.clear();
    o.fx.clear();
    next_soaks(syms);
    for k in p.stmts.len {
        let err = run_stmt(p, o, syms, k, R);
        if have_warns { take_warns(p, k); }
        if err.len > 0 {
            o.err.clear();
            o.err.append(err);
            p.err_line = p.stmts[k].line;
            return false;
        }
    }
    p.secs[p.cur_sec].len = p.cur_len;
    p.secs[p.cur_sec].used = p.secs[p.cur_sec].used || p.cur_used;
    return true;
}

// The location statements are assembled at.
fn cur_seg(p: const Prog&) -> i64 { if p.in_abs { p.abs_seg } else { p.cur_sec } }
fn cur_off(p: const Prog&) -> i64 { if p.in_abs { p.abs_off } else { p.cur_len } }

fn advance(p: Prog&, n: i64) {
    if p.in_abs { p.abs_off = wrap_add(p.abs_off, n); } else { p.cur_len = wrap_add(p.cur_len, n); }
}

// eval_ctx is the context a statement's expressions are evaluated in.
fn eval_ctx(p: const Prog&, syms: SymTab&) -> EvalCtx {
    return EvalCtx { syms: syms, here_seg: cur_seg(p), here_off: cur_off(p), scope: scope_name(p, syms),
                     critical: p.critical, pass: p.pass, wrt_names: p.wrt_names, shift: p.shift };
}

// scope_name is the local labels' scope: the last label without a dot.
fn scope_name(p: const Prog&, syms: const SymTab&) -> const u8[:] {
    if p.scope_k < 0 { return ""; }
    return syms.entries[p.scope_k].name;
}

// stmt_error is a statement's error, as goose-asm words them: the line's
// text, quoted, and the message.
fn stmt_error(st: const Stmt&, msg: const u8[:]) -> u8[>..] {
    return str("asm ", quoted(if st.kind == ST_DIR || st.body.len == 0 { st.text } else { st.body }), ": ", msg);
}

// define_label defines a name at a value in this pass; a label whose value
// differs from the last pass's makes another pass necessary.
fn define_label(p: Prog&, syms: SymTab&, name0: const u8[:], seg: i64, off: i64, normal: bool, unknown: bool) -> u8[>..] {
    var full: u8[>..] = [];
    local_name(full, name0, scope_name(p, syms));
    var k = sym_find(syms, full);
    if k < 0 { k = sym_add(syms, full); }
    let e .= syms.entries[k];
    let nseg = seg;
    if e.defined == p.pass && e.kind != SYM_EXTERN {
        if e.seg != nseg || e.off != off { return str("label ", quoted(full), " inconsistently redefined"); }
    } else {
        if e.kind == SYM_EXTERN && e.defined > 0 {
            // A label of an extern's name: it is defined here after all.
            e.kind = SYM_LABEL;
        }
        if e.defined == 0 || e.seg != nseg || e.off != off { p.changed = true; }
        if e.kind == 0 || e.kind == SYM_COMMON { e.kind = if normal { SYM_LABEL } else { SYM_EQU }; }
        if !normal { e.kind = SYM_EQU; }
        e.seg = nseg;
        e.off = off;
        e.defined = p.pass;
        e.line = p.cur_stmt;
    }
    if normal && name0.len > 0 && name0[0] != '.' {
        // The scope of the local labels that follow.
        p.scope_k = k;
    }
    return "";
}

// implicit_abs gives nasm's warning for an absolute address in 64-bit code
// with no default rel or abs said (once a pass): whether it did.
recursive fn implicit_abs(ins: const Insn&) -> bool {
    for i in ins.nops {
        let op = &ins.ops[i];
        if op.kind == OP_MEM && op.base_id == 0 && op.index_id == 0 && op.eaflags & (EAF_REL | EAF_ABS | EAF_FS | EAF_GS) == 0 {
            note_parse_warn("implicit DEFAULT ABS is deprecated [-w+implicit-abs-deprecated]");
            return true;
        }
    }
    return false;
}

// warn_orphan is nasm's warning for a label alone without a colon.
recursive fn warn_orphan(label: const u8[:]) {
    note_parse_warn(str("label `", label, "' alone on a line without a colon might be in error [-w+label-orphan]"));
}

// take_warns records the warnings statement k gave: its parsing's (before
// its bytes), then its output's, each at its place (pending_pos, in the
// pass's bytes, which the statement's start in them makes its own).
recursive fn take_warns(p: Prog&, k: i64) {
    have_warns = false;
    let start = p.stmts[k].out_at;
    if pending_parse_warns.len > 0 {
        var a = 0;
        for c, i in pending_parse_warns {
            if c != '\n' { continue; }
            warn(p, k, pending_parse_warns[a..i], 0);
            a = i + 1;
        }
        pending_parse_warns.clear();
    }
    if pending_warns.len > 0 {
        var a = 0;
        var n = 0;
        for c, i in pending_warns {
            if c != '\n' { continue; }
            let pos = if n < pending_pos.len { pending_pos[n] - start } else { 0 };
            warn(p, k, pending_warns[a..i], max(pos, 0));
            a = i + 1;
            n++;
        }
        pending_warns.clear();
    }
    pending_pos.clear();
}

// run_stmt assembles statement k in the current pass (run_pass takes the
// warnings it gives).
fn run_stmt<R>(p: Prog&, o: Out&, syms: SymTab&, k: i64) -> u8[>..] {
    let st .= p.stmts[k];
    // How far this pass has moved the statement, against the last pass. A
    // statement that moved may have used a label ahead of it at a place
    // the label did not reach (an align took the difference up): another
    // pass then, with nothing moved, uses every label where it is.
    p.shift = if p.pass > 1 && st.seg == cur_seg(p) { wrap_sub(cur_off(p), st.off) } else { 0 };
    if p.shift != 0 || st.seg != cur_seg(p) { p.moved = true; }
    st.seg = cur_seg(p);
    st.off = cur_off(p);
    st.out_at = o.out.len;
    st.fx_at = o.fx.len;
    st.fx_n = 0;
    st.size = 0;
    if st.label.len > 0 && st.kind != ST_EQU {
        // (cur_stmt: where a name is defined, for an object's symbols.)
        p.cur_stmt = k;
        if st.orphan { warn_orphan(st.label); }
        let err = define_label(p, syms, st.label, cur_seg(p), cur_off(p), true, false);
        if err.len > 0 { return stmt_error(st, err); }
        if !p.in_abs { p.cur_used = true; }
    }
    if st.kind == ST_NONE { return ""; }
    if st.kind == ST_EQU {
        p.cur_stmt = k;
        let err = run_equ(p, syms, st);
        scan_warns = false;
        return err;
    }
    if st.kind == ST_DIR {
        p.cur_stmt = k;
        let err = run_directive(p, o, syms, st, R);
        st.size = o.out.len - st.out_at;
        st.fx_n = o.fx.len - st.fx_at;
        if st.size > 0 { end_in_section(p, o, st); }
        return err;
    }
    // An instruction, data or space: once encoded for a statement that
    // names nothing.
    // (A statement is cached only where it made bytes in a section with
    // contents, which an earlier pass then marked used; its section is the
    // same in every pass.)
    if !st.sym && st.cache_at >= 0 {
        o.out.append(p.cache[st.cache_at..st.cache_at + st.cache_len]);
        st.size = st.cache_len;
        advance(p, st.size);
        return "";
    }
    let nobits = !p.in_abs && p.cur_nobits;
    let err = run_insn(p, o, syms, st, R);
    scan_warns = false;
    if err.len > 0 { return comment_hint(st, err); }
    st.size = o.out.len - st.out_at;
    st.fx_n = o.fx.len - st.fx_at;
    if st.size > 0 || st.res > 0 { end_in_section(p, o, st); }
    // (A statement with a warning is assembled every pass, so that the last
    // pass has its warnings.)
    if !st.sym && st.fx_n == 0 && !p.in_abs && !nobits && !have_warns {
        st.cache_at = p.cache.len;
        st.cache_len = st.size;
        p.cache.append(o.out[st.out_at..]);
    }
    return "";
}

// A Warn is a warning: the statement, its text (in Prog.warn_text), and
// its place in the statement's bytes (the listing writes it before the
// line those bytes start; a place past the first TIMES repetition's bytes
// is a later repetition's).
struct Warn { stmt: i64 = 0, at: i64 = 0, end: i64 = 0, pos: i64 = 0 }

// warn_at_line records a warning an output format gives after the passes,
// for the statement of a line of the preprocessed text, at a place in its
// bytes.
fn warn_at_line(p: Prog&, line: i64, text: const u8[:], pos: i64) {
    var lo = 0;
    var hi = p.stmts.len;
    while lo < hi {
        let mid = (lo + hi) / 2;
        if p.stmts[mid].line < line { lo = mid + 1; } else { hi = mid; }
    }
    if lo < p.stmts.len { warn(p, lo, text, pos); }
}

// warn records a warning for statement k, at a place in its bytes.
fn warn(p: Prog&, k: i64, text: const u8[:], pos: i64) {
    let a = p.warn_text.len;
    p.warn_text.append(text);
    p.warns.push(Warn { stmt: k, at: a, end: p.warn_text.len, pos: pos });
}

// warn_zeroing warns of space reserved in a section with contents, in the
// output format's words.
fn warn_zeroing(p: Prog&, pos: i64) {
    let name = p.secs[p.cur_sec].name;
    if p.format == FMT_BIN || p.format == FMT_MACHO64 { note_warn(str("uninitialized space declared in ", name, " section: zeroing [-w+zeroing]"), pos); }
    else if p.format == FMT_ELF64 { note_warn(str("uninitialized space declared in non-BSS section `", name, "': zeroing [-w+zeroing]"), pos); }
    else { note_warn(str("uninitialised space declared in non-BSS section `", name, "': zeroing [-w+zeroing]"), pos); }
}

// set_mangle sets a symbol prefix or suffix, unless one is set already.
fn set_mangle(p: Prog&, k: i64, v: const u8[:]) {
    if p.mangle_set & (1 << k) != 0 { return; }
    p.mangle_set |= 1 << k;
    let a = p.names.len;
    p.names.append(v);
    p.mangle[k] = p.names[a..];
}

// end_in_section finishes a statement that made or reserved bytes: the
// default .text is used then; in a nobits section (.bss) nothing is kept
// but the length (nasm ignores data there, with a warning).
fn end_in_section(p: Prog&, o: Out&, st: Stmt&) {
    if p.in_abs { return; }
    p.cur_used = true;
    if p.cur_nobits {
        o.out.resize(st.out_at);
        o.fx.resize(st.fx_at);
        st.size = 0;
        st.fx_n = 0;
    }
}

// comment_hint is err, or for a line with another language's comment in it
// ("#", "//", "/*" at its start or after a blank, outside strings) the hint
// that nasm's comments start with ';'.
fn comment_hint(st: const Stmt&, err: const u8[:]) -> u8[>..] {
    var m = foreign_comment_prefix(st.body);
    if m.len == 0 { m = foreign_comment_after_code(st.body); }
    if m.len == 0 { return str(err); }
    return str("asm ", quoted(st.body), ": ", quoted(m), " starts a comment in GNU as/C, not in nasm — use ';'");
}

fn foreign_comment_prefix(s: const u8[:]) -> const u8[:] {
    if has_prefix(s, "//") { return "//"; }
    if has_prefix(s, "/*") { return "/*"; }
    if has_prefix(s, "#") { return "#"; }
    return "";
}

// foreign_comment_after_code finds such a marker after a blank, outside
// strings; the blank keeps nasm's "//" operator ("10//3") out of it.
fn foreign_comment_after_code(s: const u8[:]) -> const u8[:] {
    var quote: u8 = 0;
    for c, i in s {
        if quote != 0 {
            if c == quote { quote = 0; }
        } else if c == '\'' || c == '"' || c == '`' {
            quote = c;
        } else if c == ' ' || c == '\t' {
            let m = foreign_comment_prefix(trim_left_set(s[i..], " \t"));
            if m.len > 0 { return m; }
        }
    }
    return "";
}

// run_equ defines an EQU's name.
fn run_equ(p: Prog&, syms: SymTab&, st: Stmt&) -> u8[>..] {
    scan_warns = true;
    let ctx = eval_ctx(p, syms);
    let v, fwd, err = eval_text(st.body, ctx);
    if err.len > 0 { return stmt_error(st, err); }
    if fwd || v.unknown {
        // As nasm: a value not yet known is 0 for now.
        p.unknowns = true;
        let r0 = define_label(p, syms, st.label, NO_SEG, 0, false, false);
        if r0.len > 0 { return stmt_error(st, r0); }
        return "";
    }
    if v.regs.len > 0 || v.wrt != NO_SEG || !is_reloc(v, ctx.here_seg) || is_self_relative(v, ctx.here_seg) {
        return stmt_error(st, "bad syntax for EQU");
    }
    let r = define_label(p, syms, st.label, reloc_seg(v), v.num, false, false);
    if r.len > 0 { return stmt_error(st, r); }
    return "";
}

// ---------------------------------------------------------------------------
// Directives
// ---------------------------------------------------------------------------

fn run_directive<R>(p: Prog&, o: Out&, syms: SymTab&, st: Stmt&) -> u8[>..] {
    let d = st.dir;
    let arg = st.body;
    if d == D_BITS || d == D_USE16 || d == D_USE32 || d == D_USE64 {
        var w = 0;
        if d == D_USE16 { w = 16; } else if d == D_USE32 { w = 32; } else if d == D_USE64 { w = 64; }
        else {
            let n, ok = atoi(trim_space(arg));
            if !ok { return str("asm ", quoted(str("bits ", arg)), ": not supported — only BITS 16, 32 and 64 are implemented, not ", arg); }
            w = n;
        }
        if w != 16 && w != 32 && w != 64 {
            return str("asm ", quoted(str("BITS ", arg)), ": not supported — only BITS 16, 32 and 64 are implemented, not ", w);
        }
        p.bits = w;
        return "";
    }
    if d == D_DEFAULT {
        var sc = scanner(arg);
        while sc.tok.kind != TK_EOS {
            let t = sc.tok;
            if t.kind == TK_SPECIAL && t.num == SP_REL { p.rel_mask |= EAF_NOTFSGS; p.reldef = true; }
            else if t.kind == TK_SPECIAL && t.num == SP_ABS { p.rel_mask &= ~EAF_NOTFSGS; p.reldef = true; }
            else if t.kind == TK_PREFIX && (t.num == PX_BND || t.num == PX_NOBND) { }
            else if tok_is(sc, ',') { }
            else { return str("asm ", quoted(str("default ", arg)), ": unknown 'default' parameter ", quoted(t.text)); }
            scan(sc);
        }
        return "";
    }
    if d == D_SECTION {
        let err = section_directive(p, syms, arg);
        p.cur_nobits = p.secs[p.cur_sec].nobits;
        if err.len > 0 { return str("asm ", quoted(st.text), ": ", err); }
        return "";
    }
    if d == D_MANGLE {
        // [gprefix _]: once set, a prefix or suffix stays (the command's
        // first).
        var w = trim_space(st.text);
        if w.len > 0 && w[0] == '[' { w = trim_space(w[1..]); }
        var e = 0;
        while e < w.len && is_wordc(w[e]) { e++; }
        let k = mangle_kind(w[..e]);
        if k >= 0 { set_mangle(p, k, trim_space(arg)); }
        return "";
    }
    if d == D_EXPORT || d == D_SAFESEH {
        let coff = p.format == FMT_WIN64 || p.format == FMT_WIN32;
        if !coff || (d == D_SAFESEH && p.format != FMT_WIN32) {
            return str("asm ", quoted(st.text), ": unrecognized directive [", if d == D_EXPORT { "export" } else { "safeseh" }, "]");
        }
        let a = trim_space(arg);
        if a.len == 0 { return ""; }
        if d == D_SAFESEH {
            // .sxdata (made by the first one), and this pass's names.
            if p.sxdata < 0 { p.sxdata = coff_info_section(p, ".sxdata", SCN_LNK_INFO); }
            p.safeseh.append(a);
            p.safeseh.push(0);
            return "";
        }
        // nasm's AddExport, in the first pass: .drectve, made by the first
        // one, and the name, unless a name before the last added is it.
        if p.pass != 1 { return ""; }
        var e = 0;
        while e < a.len && a[e] != ' ' && a[e] != '\t' { e++; }
        let name = a[..e];
        if trim_space(a[e..]).len > 0 { return str("asm ", quoted(st.text), ": unrecognized export qualifier `", trim_space(a[e..]), "'"); }
        if p.drectve < 0 { p.drectve = coff_info_section(p, ".drectve", COFF_INFO_FLAGS); }
        var start = 0;
        var last = -1;
        for c, i in p.exports { if c == 0 { last = start; start = i + 1; } }
        start = 0;
        for c, i in p.exports {
            if c != 0 { continue; }
            if start != last && p.exports[start..i] == name { return ""; }
            start = i + 1;
        }
        p.exports.append(name);
        p.exports.push(0);
        return "";
    }
    if d == D_SUBSECTIONS || d == D_NO_DEAD_STRIP || d == D_BUILD_VERSION {
        return macho_directive(p, st, d);
    }
    if d == D_OSABI {
        if p.format == FMT_BIN { return str("asm ", quoted(st.text), ": unrecognized directive [osabi]"); }
        let a = trim_space(arg);
        if a.len == 0 { return ""; }
        var c = index_byte(a, ',');
        let n1, ok1 = read_number(trim_space(if c >= 0 { a[..c] } else { a }));
        if !ok1 { return str("asm ", quoted(st.text), ": `osabi' directive requires a parameter"); }
        if n1 < 0 || n1 > 255 { return str("asm ", quoted(st.text), ": valid osabi numbers are 0 to 255"); }
        p.osabi = n1;
        p.abiver = 0;
        if c >= 0 {
            let n2, ok2 = read_number(trim_space(a[c + 1..]));
            if !ok2 || n2 < 0 || n2 > 255 { return str("asm ", quoted(st.text), ": invalid ABI version number (valid: 0 to 255)"); }
            p.abiver = n2;
        }
        return "";
    }
    if d == D_GLOBAL || d == D_EXTERN || d == D_REQUIRED || d == D_STATIC || d == D_CPU ||
       d == D_FLOAT || d == D_WARNING || d == D_LIST || d == D_DEBUG || d == D_MAP || d == D_COMMON {
        // Read before the passes (declare_names); nothing to do here.
        return "";
    }
    if d == D_SECTALIGN {
        let a = trim_space(arg);
        if equal_fold(a, "off") { p.sectalign_off = true; return ""; }
        if equal_fold(a, "on") { p.sectalign_off = false; return ""; }
        let ctx = eval_ctx(p, syms);
        let v, fwd, err = eval_text(a, ctx);
        if err.len > 0 { return str("asm ", quoted(st.text), ": ", err); }
        if !fwd && is_simple(v) { section_align(p, v.num); }
        return "";
    }
    if d == D_ORG {
        let ctx = eval_ctx(p, syms);
        let v, fwd, err = eval_text(arg, ctx);
        if err.len > 0 { return str("asm ", quoted(str("org ", arg)), ": ", err); }
        if fwd || !is_simple(v) { return str("asm ", quoted(str("org ", arg)), ": ORG value must be a critical expression"); }
        if p.format != FMT_BIN { return str("asm ", quoted(str("org ", arg)), ": parser: instruction expected"); }
        if p.origin_set && v.num != p.origin { return str("asm ", quoted(str("org ", arg)), ": program origin redefined"); }
        p.origin = v.num;
        p.origin_set = true;
        return "";
    }
    if d == D_ALIGN || d == D_ALIGNB { return run_align(p, o, syms, st, d == D_ALIGNB, R); }
    if d == D_ABSOLUTE {
        let ctx = eval_ctx(p, syms);
        let v, fwd, err = eval_text(arg, ctx);
        if err.len > 0 { return str("asm ", quoted(str("absolute ", arg)), ": ", err); }
        if fwd || v.unknown { p.unknowns = true; }
        p.in_abs = true;
        p.abs_seg = reloc_seg(v);
        p.abs_off = v.num;
        return "";
    }
    if d == D_STRUC {
        // struc NAME [, start]: the fields that follow are offsets from start
        // (0), NAME is the start, and endstruc defines NAME_size.
        let parts = split(arg, ',');
        let name = trim_space(parts[0]);
        var start = 0;
        if parts.len > 1 {
            let ctx = eval_ctx(p, syms);
            let v, fwd, err = eval_text(parts[1], ctx);
            if err.len > 0 { return str("asm ", quoted(str("struc ", arg)), ": ", err); }
            start = v.num;
        }
        p.in_abs = true;
        p.abs_seg = NO_SEG;
        p.abs_off = start;
        let err = define_label(p, syms, name, NO_SEG, start, true, false);
        if err.len > 0 { return str("asm ", quoted(str("struc ", arg)), ": ", err); }
        p.struc_k = sym_find(syms, name);
        return "";
    }
    if d == D_ENDSTRUC {
        if p.struc_k < 0 { return "asm \"endstruc\": endstruc without struc"; }
        var n: u8[>..] = [];
        n.append(syms.entries[p.struc_k].name);
        n.append("_size");
        let start = syms.entries[p.struc_k].off;
        let err = define_label(p, syms, n, NO_SEG, wrap_sub(p.abs_off, start), false, false);
        if err.len > 0 { return str("asm \"endstruc\": ", err); }
        p.struc_k = -1;
        p.in_abs = false;
        return "";
    }
    if d == D_ISTRUC {
        p.istruc_k = sym_add(syms, trim_space(arg));
        p.istruc_start = cur_off(p);
        return "";
    }
    if d == D_AT { return run_at(p, o, syms, st, R); }
    if d == D_IEND {
        if p.istruc_k < 0 { return "asm \"iend\": iend without istruc"; }
        var n: u8[>..] = [];
        n.append(syms.entries[p.istruc_k].name);
        n.append("_size");
        let size = lookup_value(syms, n);
        let npad = wrap_sub(size, wrap_sub(cur_off(p), p.istruc_start));
        if npad < 0 { return "asm \"iend\": the structure is larger than its definition"; }
        for i in npad { o.out.push(0); }
        advance(p, npad);
        p.istruc_k = -1;
        return "";
    }
    return "";
}

// macho_directive runs one of Mach-O's directives (nasm's standard macros
// for Mach-O, and its %pragma macho ones): no_dead_strip NAME, ... (the
// names, for the object to mark their sections), build_version PLATFORM,
// MAJOR, MINOR[, TRAILING] [sdk_version MAJOR, MINOR[, TRAILING]] (the
// LC_BUILD_VERSION command); subsections_via_symbols is refused.
fn macho_directive(p: Prog&, st: const Stmt&, d: i64) -> u8[>..] {
    let word: const u8[:] = if d == D_SUBSECTIONS { "subsections_via_symbols" } else if d == D_NO_DEAD_STRIP { "no_dead_strip" }
                            else { "build_version" };
    if p.format != FMT_MACHO64 { return str("asm ", quoted(st.text), ": unrecognized directive [", word, "]"); }
    let a = trim_space(st.body);
    let bracket = st.text.len > 0 && st.text[0] == '[';
    if d == D_SUBSECTIONS {
        if a.len > 0 { return str("asm ", quoted(st.text), ": bad argument to %pragma macho64 subsections_via_symbols"); }
        // nasm puts each global label in a subsection of its own, which
        // changes how the program assembles (every reference across
        // functions relocated, no short jumps); goose-asm does not.
        return str("asm ", quoted(st.text), ": subsections_via_symbols is not supported");
    }
    if d == D_NO_DEAD_STRIP {
        // The names, separated by commas or blanks.
        if a.len == 0 { return str("asm ", quoted(st.text), ": no_dead_strip names no symbol"); }
        var i = 0;
        while i < a.len {
            var j = i;
            while j < a.len && is_wordc(a[j]) { j++; }
            if j == i { return str("asm ", quoted(st.text), ": invalid symbol in NO_DEAD_STRIP"); }
            if j < a.len && a[j] != ',' && a[j] != ' ' && a[j] != '\t' { return str("asm ", quoted(st.text), ": cannot parse contents after symbol"); }
            p.no_strip.append(a[i..j]);
            p.no_strip.push(0);
            i = j;
            while i < a.len && (a[i] == ' ' || a[i] == '\t') { i++; }
            if i < a.len && a[i] == ',' {
                i++;
                while i < a.len && (a[i] == ' ' || a[i] == '\t') { i++; }
            }
        }
        return "";
    }
    // build_version: the standard macro takes three parameters or more.
    if !bracket && split(a, ',').len < 3 { return str("asm ", quoted(st.text), ": parser: instruction expected"); }
    var i = 0;
    var platform = 0;
    let names: const u8[:][12] = ["macos", "ios", "tvos", "watchos", "bridgeos", "macCatalyst", "iossimulator", "tvossimulator",
                                  "watchossimulator", "driverkit", "xros", "xrsimulator"];
    for n, k in names {
        if i + n.len <= a.len && a[i..i + n.len] == n && (i + n.len == a.len || !is_wordc(a[i + n.len])) {
            platform = k + 1;
            i += n.len;
            break;
        }
    }
    if platform == 0 { return str("asm ", quoted(st.text), ": unknown platform name"); }
    fn skip_blanks() { while i < a.len && (a[i] == ' ' || a[i] == '\t') { i++; } }
    // A version: major (to 65535), minor (to 255), and a trailing number
    // (to 255) after a comma; false for anything else.
    fn version(v: i64&) -> bool {
        var parts: i64[3] = [0, 0, 0];
        let limits: const i64[3] = [65535, 255, 255];
        for k in 3 {
            let s0 = i;
            var n: i64 = 0;
            while i < a.len && a[i] >= '0' && a[i] <= '9' {
                if n < 1000000 { n = n * 10 + (a[i] as i64 - '0'); }
                i++;
            }
            if i == s0 || n > limits[k] { return false; }
            parts[k] = n;
            skip_blanks();
            if k == 0 {
                if i >= a.len || a[i] != ',' { return false; }
            } else if i >= a.len || a[i] != ',' || k == 2 {
                break;
            }
            i++;
            skip_blanks();
        }
        v = (parts[0] << 16) | (parts[1] << 8) | parts[2];
        return true;
    }
    skip_blanks();
    if i >= a.len || a[i] != ',' { return str("asm ", quoted(st.text), ": version number required, comma expected"); }
    i++;
    skip_blanks();
    var minos: i64 = 0;
    if !version(minos) { return str("asm ", quoted(st.text), ": malformed version number"); }
    var sdk: i64 = 0;
    skip_blanks();
    if i < a.len {
        let sv = "sdk_version";
        if i + sv.len <= a.len && a[i..i + sv.len] == sv && (i + sv.len == a.len || !is_wordc(a[i + sv.len])) {
            i += sv.len;
            skip_blanks();
            if !version(sdk) { return str("asm ", quoted(st.text), ": malformed sdk_version"); }
        } else {
            return str("asm ", quoted(st.text), ": extra characters in build_version");
        }
    }
    p.bv_platform = platform;
    p.bv_minos = minos;
    p.bv_sdk = sdk;
    return "";
}

// lookup_value is a name's offset (0 when undefined).
fn lookup_value(syms: const SymTab&, name: const u8[:]) -> i64 {
    let k = sym_find(syms, name);
    if k < 0 { return 0; }
    return syms.entries[k].off;
}

// run_align is nasm's align and alignb macros: "times (((N) - (($-$$) %
// (N))) % (N)) fill", the fill a NOP for align (or the instruction given),
// nothing written for alignb (resb).
fn run_align<R>(p: Prog&, o: Out&, syms: SymTab&, st: Stmt&, alignb: bool) -> u8[>..] {
    syms.soaks_now.push(SoakAt { seg: cur_seg(p), off: cur_off(p) });
    st.times = 1;
    st.unit = 0;
    st.res = 0;
    st.bin = 0;
    var sc = scanner(st.body);
    let ctx = eval_ctx(p, syms);
    var hint = Hint { .. };
    let v, fwd, err = evaluate(sc, ctx, hint);
    let what = str(if alignb { "alignb " } else { "align " }, st.body);
    if err.len > 0 { return str("asm ", quoted(what), ": ", err); }
    if fwd || !is_simple(v) {
        p.unknowns = true;
        if p.critical { return str("asm ", quoted(what), ": non-constant alignment"); }
        return "";
    }
    let n = v.num;
    if n <= 0 || n & (n - 1) != 0 { return str("asm ", quoted(what), ": alignment must be a positive power of two, got ", n); }
    // nasm's align macros: "sectalign n" first, unless sectalign is off.
    if !p.sectalign_off { section_align(p, n); }
    let off = cur_off(p);
    let npad = op_umod(wrap_sub(n, op_umod(off, n)), n);
    let fill = if tok_is(sc, ',') { trim_space(st.body[sc.tok.at + 1..]) } else { st.body[0..0] };
    if npad == 0 { return ""; }
    if fill.len == 0 {
        // nasm's macros: TIMES n NOP for align, RESB n for alignb.
        if alignb {
            for i in npad { o.out.push(0); }
            st.res = npad;
        } else {
            for i in npad { o.out.push(0x90); }
            st.times = npad;
            st.unit = 1;
        }
        advance(p, npad);
        return "";
    }
    // align N, FILL: the fill instruction, times the count.
    var tmp = Stmt { line: st.line, text: st.text, body: fill, kind: ST_INSN, .. };
    let at0 = o.out.len;
    for i in npad {
        let e = run_insn(p, o, syms, tmp, R);
        if e.len > 0 { return e; }
        if i == 0 { st.unit = o.out.len - at0; }
    }
    st.times = npad;
    return "";
}

// run_at is istruc's at: "at FIELD, DATA" pads to the field's offset in the
// structure (FIELD, or STRUC.FIELD for a local name) and assembles DATA.
fn run_at<R>(p: Prog&, o: Out&, syms: SymTab&, st: Stmt&) -> u8[>..] {
    let comma = index_byte(st.body, ',');
    let field = trim_space(if comma >= 0 { st.body[..comma] } else { st.body });
    if p.istruc_k < 0 { return str("asm ", quoted(str("at ", st.body)), ": at without istruc"); }
    var full: u8[>..] = [];
    if field.len > 0 && field[0] == '.' { full.append(syms.entries[p.istruc_k].name); }
    full.append(field);
    let fo = lookup_value(syms, full);
    let so = syms.entries[p.istruc_k].off;
    let npad = wrap_sub(wrap_sub(fo, so), wrap_sub(cur_off(p), p.istruc_start));
    if npad < 0 { return str("asm ", quoted(str("at ", st.body)), ": the field is behind the current position"); }
    for i in npad { o.out.push(0); }
    advance(p, npad);
    if comma >= 0 {
        var tmp = Stmt { line: st.line, text: st.text, body: trim_space(st.body[comma + 1..]), kind: ST_INSN, .. };
        return run_insn(p, o, syms, tmp, R);
    }
    return "";
}

// ---------------------------------------------------------------------------
// Instructions and data
// ---------------------------------------------------------------------------

// MAX_OUTPUT bounds the bytes a pass writes in all (TIMES, DUP, INCBIN and
// a reservation in a section with contents included), so that a typo
// cannot ask for gigabytes; MAX_NOBITS bounds a reservation that writes
// nothing (in a nobits section such as .bss, or absolute space), well
// short of overflowing an offset.
let MAX_OUTPUT = 1 << 28;
let MAX_NOBITS = 1 << 56;

// run_insn assembles an instruction, data, space or incbin line, with its
// TIMES.
fn run_insn<R>(p: Prog&, o: Out&, syms: SymTab&, st: Stmt&) -> u8[>..] {
    scan_warns = true;
    let ctx = eval_ctx(p, syms);
    p.insn_at = o.out.len;
    st.times = 1;
    st.unit = 0;
    st.res = 0;
    st.bin = 0;
    st.dsize = 0;
    var sc = scanner(st.body);
    var ins = insn0;
    var times = 1;
    // TIMES, and the prefixes.
    loop {
        let t = sc.tok;
        if t.kind == TK_PREFIX && t.num == PX_TIMES {
            scan(sc);
            var hint = Hint { .. };
            let v, fwd, err = evaluate(sc, ctx, hint);
            if err.len > 0 { return stmt_error(st, err); }
            if fwd || v.unknown {
                p.unknowns = true;
                if p.critical { return stmt_error(st, "non-constant argument supplied to TIMES"); }
                times = 0;
            } else if !is_simple(v) {
                return stmt_error(st, "non-constant argument supplied to TIMES");
            } else {
                times = v.num;
                if st.sym { syms.soaks_now.push(SoakAt { seg: cur_seg(p), off: cur_off(p) }); }
            }
            continue;
        }
        if t.kind == TK_PREFIX {
            if prefix_redundant(ins, t.num) { note_parse_warn("instruction has redundant prefixes [-w+other]"); }
            let e = add_prefix(ins, t.num);
            if e.len > 0 { return stmt_error(st, e); }
            scan(sc);
            continue;
        }
        if t.kind == TK_REG && reg_cls(t.num) == RC_SREG {
            if ins.pfx_seg == reg_num(t.num) { note_parse_warn("instruction has redundant prefixes [-w+other]"); }
            else if ins.pfx_seg >= 0 { return stmt_error(st, "instruction has conflicting prefixes"); }
            ins.pfx_seg = reg_num(t.num);
            scan(sc);
            continue;
        }
        if t.kind == TK_BRACE {
            let e, known = enc_brace(t.text);
            if !known || e == 0 { return stmt_error(st, str("the ", t.text, " prefix is not supported")); }
            if ins.force != ENC_NONE { return stmt_error(st, "instruction has conflicting prefixes"); }
            ins.force = e;
            scan(sc);
            continue;
        }
        if t.kind == TK_SPECIAL && t.num == SP_STRICT { scan(sc); continue; }
        break;
    }
    if times < 0 { return stmt_error(st, str("TIMES value ", times, " is negative")); }
    st.times = times;
    if sc.tok.kind == TK_EOS {
        // Prefixes alone: their bytes (nasm's notional RESB 0).
        let at0 = o.out.len;
        for r in times {
            // nasm assembles them as RESB 0 with the prefixes, and warns as
            // for any instruction.
            if ins.pfx_lock { note_warn("instruction is not lockable [-w+prefix-lock-error]", o.out.len); }
            if p.bits == 64 && ins.pfx_seg >= 0 && ins.pfx_seg < 4 {
                enc_base = o.out.len;
                warn_seg_ignored(ins.pfx_seg);
            }
            emit_prefix_bytes(p, o, ins);
            if r == 0 { st.unit = o.out.len - at0; }
        }
        return "";
    }
    if sc.tok.kind != TK_ID {
        return stmt_error(st, str("instruction expected, found ", quoted(st.body[sc.tok.at..])));
    }
    let word = sc.tok.text;
    if word.len >= 24 { return stmt_error(st, str("unknown instruction ", quoted(word))); }
    for c in word { ins.mnem.push(upper_byte(c)); }
    scan(sc);
    let mnem: const u8[:] = ins.mnem;
    let dw = data_width(mnem);
    if dw != 0 {
        if times > 0 && sc.tok.kind != TK_EOS { st.dsize = debug_data_size(dw); }
        return run_data(p, o, syms, st, sc, dw, times, ctx);
    }
    let rw = reserve_width(mnem);
    if rw != 0 {
        if times > 0 { st.dsize = rw; }
        return run_reserve(p, o, syms, st, sc, mnem, rw, times, ctx);
    }
    if mnem == "INCBIN" { return run_incbin(p, o, st, sc, times, ctx, R); }
    if mnem == "EQU" { return stmt_error(st, "EQU not preceded by label"); }
    if first_form(mnem) < 0 { return stmt_error(st, str("unknown instruction ", quoted(word))); }
    let perr = parse_operands(ins, sc, ctx);
    if perr.len > 0 { return stmt_error(st, perr); }
    if p.bits == 64 && !p.reldef && !p.warned_abs { p.warned_abs = implicit_abs(ins); }
    for i in ins.nops {
        if ins.ops[i].forward || ins.ops[i].unknown { p.unknowns = true; }
    }
    if p.in_abs && p.abs_seg == NO_SEG && times > 0 {
        // Code in [absolute] space only reserves its size.
    }
    let base = cur_off(p);
    let at0 = o.out.len;
    for r in times {
        if r == 1 { st.unit = o.out.len - at0; }
        let at = o.out.len;
        let ectx = EncCtx { bits: p.bits, loc_seg: cur_seg(p), loc_off: cur_off(p), rel_mask: p.rel_mask };
        var ins2 = ins;
        let n0 = o.fx.len;
        {
            var bytes: u8[>..] = [];
            var fixes: Fixup[>..] = [];
            enc_base = at; // where the encoder's warnings' places count from
            let err = encode_insn(bytes, fixes, ins2, ectx);
            if err.len > 0 {
                // Wait for the final pass to say what is wrong.
                if !p.critical && p.unknowns { return ""; }
                return stmt_error(st, err);
            }
            o.out.append(bytes);
            for &f in fixes { o.fx.push(f); }
        }
        let n = o.out.len - at;
        for j in n0..o.fx.len {
            // The field's place in the pass's bytes and in its section, and
            // the instruction's end in its section.
            o.fx[j].soff = wrap_add(o.fx[j].at, cur_off(p));
            o.fx[j].at = o.fx[j].at + at;
            if o.fx[j].selfrel && !o.fx[j].rel {
                // A self-relative immediate ("1-$"): relative, from base 0
                // (its value already counts from the line), as nasm's
                // out_imm has it.
                o.fx[j].rel = true;
                o.fx[j].end = 0;
            } else {
                o.fx[j].end = wrap_add(o.fx[j].end, cur_off(p));
            }
            o.fx[j].fseg = cur_seg(p);
            o.fx[j].line = st.line;
        }
        advance(p, n);
        if o.out.len > MAX_OUTPUT { return stmt_error(st, str("the output exceeds the ", MAX_OUTPUT, "-byte limit")); }
    }
    return "";
}

// emit_prefix_bytes writes the bytes of prefixes that stand alone.
fn emit_prefix_bytes(p: Prog&, o: Out&, ins: const Insn&) {
    var n = 0;
    if ins.pfx_wait { o.out.push(0x9B); n++; }
    if ins.pfx_seg >= 0 { o.out.push(seg_prefix_bytes[ins.pfx_seg & 7]); n++; }
    let a = prefix_value(ins.pfx_asize, p.bits);
    if a >= 0 { o.out.push(a as! u8); n++; }
    if ins.pfx_lock { o.out.push(0xF0); n++; }
    let ov = prefix_value(ins.pfx_osize, p.bits);
    if ov >= 0 { o.out.push(ov as! u8); n++; }
    let r = prefix_value(ins.pfx_rep, p.bits);
    if r >= 0 { o.out.push(r as! u8); n++; }
    advance(p, n);
}

// reserve_width: the element width of a RESx directive, 0 for none.
fn reserve_width(mnem: const u8[:]) -> i64 {
    if mnem == "RESB" { return 1; }
    if mnem == "RESW" { return 2; }
    if mnem == "RESD" { return 4; }
    if mnem == "RESQ" { return 8; }
    if mnem == "REST" { return 10; }
    if mnem == "RESO" { return 16; }
    if mnem == "RESY" { return 32; }
    if mnem == "RESZ" { return 64; }
    return 0;
}

// run_reserve reserves space: in a flat image, zeroes.
fn run_reserve(p: Prog&, o: Out&, syms: SymTab&, st: Stmt&, sc: Scanner&, mnem: const u8[:], width: i64, times: i64,
               ctx: const EvalCtx&) -> u8[>..] {
    if sc.tok.kind == TK_EOS { return stmt_error(st, str(str_lower(mnem), " takes one operand")); }
    var hint = Hint { .. };
    let v, fwd, err = evaluate(sc, ctx, hint);
    if err.len > 0 { return stmt_error(st, err); }
    if sc.tok.kind != TK_EOS { return stmt_error(st, str(str_lower(mnem), " takes one operand")); }
    if fwd || v.unknown {
        p.unknowns = true;
        if p.critical { return stmt_error(st, "attempt to reserve non-constant quantity of memory"); }
        return "";
    }
    if !is_simple(v) { return stmt_error(st, "attempt to reserve non-constant quantity of memory"); }
    if v.num < 0 { return stmt_error(st, str("cannot reserve a negative count (", v.num, ")")); }
    let nobits = p.in_abs || p.secs[p.cur_sec].nobits;
    let limit = if nobits { MAX_NOBITS } else { MAX_OUTPUT - o.out.len };
    var n: i64 = 0;
    if v.num > 0 && times > 0 {
        if times > limit / width || v.num > limit / (width * times) {
            if nobits { return stmt_error(st, str("reserving more than ", MAX_NOBITS, " bytes")); }
            return stmt_error(st, str("the output exceeds the ", MAX_OUTPUT, "-byte limit"));
        }
        n = v.num * width * times;
    }
    if !nobits { for i in n { o.out.push(0); } }
    // nasm folds TIMES into the reservation (not into none: "<rep Nh>").
    st.res = n;
    if n > 0 && !p.in_abs && !p.secs[p.cur_sec].nobits { warn_zeroing(p, o.out.len); }
    if n > 0 { st.times = 1; }
    advance(p, n);
    return "";
}

// run_incbin includes a file's bytes: "incbin NAME[, OFFSET[, LENGTH]]".
fn run_incbin<R>(p: Prog&, o: Out&, st: Stmt&, sc: Scanner&, times: i64, ctx: const EvalCtx&) -> u8[>..] {
    if sc.tok.kind != TK_STR { return stmt_error(st, "`incbin' expects a file name"); }
    var name: u8[>..] = [];
    unquote(name, sc.tok.text);
    scan(sc);
    var base = 0;
    var len = -1;
    var nargs = 0;
    while tok_is(sc, ',') {
        scan(sc);
        var hint = Hint { .. };
        let v, fwd, err = evaluate(sc, ctx, hint);
        if err.len > 0 { return stmt_error(st, err); }
        if !is_simple(v) { return stmt_error(st, "`incbin': non-numeric parameter"); }
        if nargs == 0 { base = v.num; } else if nargs == 1 { len = v.num; } else { return stmt_error(st, "`incbin': more than three parameters"); }
        nargs++;
    }
    var data: u8[>..] = [];
    let rerr = R(name, data);
    // (A NUL and a path after it: found at that path.)
    if rerr.len > 0 && rerr[0] != 0 { return stmt_error(st, str("`incbin': unable to open file ", quoted(name), ": ", rerr)); }
    var a = base;
    if a > data.len { a = data.len; }
    var b = data.len;
    if len >= 0 && a + len < b { b = a + len; }
    if b > a && times > MAX_OUTPUT / (b - a) { return stmt_error(st, str("the output exceeds the ", MAX_OUTPUT, "-byte limit")); }
    for r in times { o.out.append(data[a..b]); }
    st.bin = b - a;
    st.unit = b - a;
    advance(p, wrap_mul(b - a, times));
    return "";
}

// run_data assembles a db, dw, dd, dq, dt, do, dy or dz line, as nasm's
// parse_eops and out_eops do: numbers and relocatable values of the
// element's size, strings (padded to whole elements), floating-point
// constants in the element's format, "?" for an uninitialized element,
// "N dup (…)" repeats, and a size keyword overriding the element.
fn run_data(p: Prog&, o: Out&, syms: SymTab&, st: Stmt&, sc: Scanner&, width: i64, times: i64, ctx: const EvalCtx&) -> u8[>..] {
    // TIMES repeats the items as they were evaluated, at the line's start
    // ($ is the same in every repetition), as nasm does.
    let start = o.out.len;
    let fx0 = o.fx.len;
    let w0 = pending_warns.len;
    let n0 = pending_pos.len;
    if sc.tok.kind == TK_EOS { note_parse_warn("no operand for data declaration [-w+db-empty]"); }
    if !data_items(p, o, st, sc, width, ctx, 1, false) { return copy(o.err); }
    if times > 1 && pending_warns.len > w0 {
        // nasm writes each repetition, and warns for each.
        var ws: u8[>..] = [];
        ws.append(pending_warns[w0..]);
        var ps: i64[>..] = [];
        ps.append(pending_pos[n0..]);
        let one = o.out.len - start;
        for r in 1..times {
            pending_warns.append(ws);
            for x in ps { pending_pos.push(x + r * one); }
        }
    }
    if sc.tok.kind != TK_EOS { return stmt_error(st, str("comma expected after operand, got ", quoted(sc.s[sc.tok.at..]))); }
    let one = o.out.len - start;
    let nfx = o.fx.len - fx0;
    // TIMES: the same items again.
    if one > 0 && times > MAX_OUTPUT / one { return stmt_error(st, str("the output exceeds the ", MAX_OUTPUT, "-byte limit")); }
    for r in 1..times {
        let at = o.out.len;
        for j in nfx {
            var f = o.fx[fx0 + j];
            f.at = f.at + (at - start);
            f.soff = wrap_add(f.soff, at - start);
            o.fx.push(f);
        }
        o.out.append(o.out[start..start + one]);
    }
    st.unit = one;
    advance(p, wrap_mul(one, times));
    if times == 0 {
        o.out.resize(start);
        o.fx.resize(fx0);
    }
    return "";
}

// data_items reads the items of a data line up to its end (or to the ')'
// that closes a dup list, inner), each repeated dup times.
recursive fn data_items(p: Prog&, o: Out&, st: Stmt&, sc: Scanner&, width: i64, ctx: const EvalCtx&, dup: i64, inner: bool) -> bool {
    while sc.tok.kind != TK_EOS {
        if inner && tok_is(sc, ')') { return true; }
        var elem = width;
        var rep = 1;
        // A size keyword overrides the element size; "N dup" repeats.
        if sc.tok.kind == TK_SIZE {
            elem = sc.tok.num / 8;
            scan(sc);
        }
        let item_at = sc.tok.at;
        let sf = if sc.tok.kind == TK_ID { strfunc_kind(sc.tok.text) } else { 0 };
        if sf != 0 {
            // __?utf16?__('text') and the rest: the string they make.
            let fname = sc.tok.text;
            scan(sc);
            let parens = tok_is(sc, '(');
            if parens { scan(sc); }
            if sc.tok.kind != TK_STR { return fail_stmt(p, o, st, str(fname, " must be followed by a string constant")); }
            var raw: u8[>..] = [];
            unquote(raw, sc.tok.text);
            scan(sc);
            if parens {
                if !tok_is(sc, ')') { return fail_stmt(p, o, st, str("unterminated ", fname, " function")); }
                scan(sc);
            }
            let dstart = o.out.len;
            {
                var conv: u8[>..] = [];
                if !utf_transform(conv, raw, sf) { return fail_stmt(p, o, st, str("invalid input string to ", fname)); }
                o.out.append(conv);
            }
            let len = o.out.len - dstart;
            let npad = if len % elem == 0 { 0 } else { elem - len % elem };
            for i in npad { o.out.push(0); }
            let one = o.out.len - dstart;
            for r in 1..dup { o.out.append(o.out[dstart..dstart + one]); }
        } else if tok_is(sc, '?') {
            scan(sc);
            for i in wrap_mul(elem, dup) { o.out.push(0); }
        } else if sc.tok.kind == TK_STR && end_of_item(sc) {
            let lit = sc.tok.text;
            scan(sc);
            if lone_open_quote(sc) { sc.tok.kind = TK_EOS; }
            let dstart = o.out.len;
            {
                var sb: u8[>..] = [];
                unquote(sb, lit);
                o.out.append(sb);
            }
            let len = o.out.len - dstart;
            let npad = if len % elem == 0 { 0 } else { elem - len % elem };
            for i in npad { o.out.push(0); }
            let one = o.out.len - dstart;
            for r in 1..dup { o.out.append(o.out[dstart..dstart + one]); }
        } else if sc.tok.kind == TK_FLOAT || ((tok_is(sc, '-') || tok_is(sc, '+')) && next_is_float(sc)) {
            var sign = 1;
            if tok_is(sc, '-') { sign = -1; scan(sc); } else if tok_is(sc, '+') { scan(sc); }
            let lit = sc.tok.text;
            scan(sc);
            var b: u8[..16] = [];
            {
                let ferr = float_bytes(b, lit, sign, elem);
                if ferr.len > 0 { return fail_stmt(p, o, st, ferr); }
            }
            for r in dup { o.out.append(b); }
        } else {
            var v = ExprVal { .. };
            var fwd = false;
            {
                var hint = Hint { .. };
                let v1, f1, e1 = evaluate(sc, ctx, hint);
                if e1.len > 0 { return fail_stmt(p, o, st, e1); }
                v = v1;
                fwd = f1;
            }
            if sc.tok.kind == TK_DUP {
                if fwd || v.unknown || !is_simple(v) { return fail_stmt(p, o, st, "non-constant argument supplied to DUP"); }
                if v.num < 0 { return fail_stmt(p, o, st, "negative argument supplied to DUP"); }
                rep = v.num;
                if rep > MAX_OUTPUT || wrap_mul(dup, rep) > MAX_OUTPUT { return fail_stmt(p, o, st, str("the output exceeds the ", MAX_OUTPUT, "-byte limit")); }
                scan(sc);
                if tok_is(sc, '(') {
                    scan(sc);
                    if !data_items(p, o, st, sc, elem, ctx, wrap_mul(dup, rep), true) { return false; }
                    if !tok_is(sc, ')') { return fail_stmt(p, o, st, "expected `)' after subexpression"); }
                    scan(sc);
                } else {
                    let e = one_item(p, o, st, sc, elem, ctx, wrap_mul(dup, rep));
                    if e.len > 0 { return fail_raw(p, o, e); }
                }
            } else {
                if elem > 8 { return fail_stmt(p, o, st, str("integer supplied as ", elem * 8, "-bit data")); }
                if fwd || v.unknown { p.unknowns = true; }
                let e = emit_value(p, o, st, v, fwd, elem, dup, ctx);
                if e.len > 0 { return fail_raw(p, o, e); }
            }
        }
        if sc.tok.kind == TK_EOS { return true; }
        if inner && tok_is(sc, ')') { return true; }
        if !tok_is(sc, ',') { return fail_stmt(p, o, st, str("comma expected after operand, got ", quoted(sc.s[sc.tok.at..]))); }
        scan(sc);
    }
    return true;
}

// fail_stmt and fail_raw put an error in p.err and report false.
fn fail_stmt(p: Prog&, o: Out&, st: const Stmt&, msg: const u8[:]) -> bool {
    o.err.clear();
    o.err.append(stmt_error(st, msg));
    return false;
}

fn fail_raw(p: Prog&, o: Out&, msg: const u8[:]) -> bool {
    o.err.clear();
    o.err.append(msg);
    return false;
}

// one_item reads the single item after "N dup" without parentheses.
fn one_item(p: Prog&, o: Out&, st: Stmt&, sc: Scanner&, elem: i64, ctx: const EvalCtx&, dup: i64) -> u8[>..] {
    if sc.tok.kind == TK_STR && end_of_item(sc) {
        let lit = sc.tok.text;
        scan(sc);
        if lone_open_quote(sc) { sc.tok.kind = TK_EOS; }
        let dstart = o.out.len;
        {
            var sb: u8[>..] = [];
            unquote(sb, lit);
            o.out.append(sb);
        }
        let len = o.out.len - dstart;
        let npad = if len % elem == 0 { 0 } else { elem - len % elem };
        for i in npad { o.out.push(0); }
        let one = o.out.len - dstart;
        for r in 1..dup { o.out.append(o.out[dstart..dstart + one]); }
        return "";
    }
    if tok_is(sc, '?') {
        scan(sc);
        for i in wrap_mul(elem, dup) { o.out.push(0); }
        return "";
    }
    var hint = Hint { .. };
    let v, fwd, err = evaluate(sc, ctx, hint);
    if err.len > 0 { return stmt_error(st, err); }
    if fwd || v.unknown { p.unknowns = true; }
    return emit_value(p, o, st, v, fwd, elem, dup, ctx);
}

// end_of_item reports whether the token after the current one ends an item
// (',', ')' or the end), which makes a string a string rather than part of
// an expression.
fn end_of_item(sc: const Scanner&) -> bool {
    var s2 = sc;
    scan(s2);
    return s2.tok.kind == TK_EOS || tok_is(s2, ',') || tok_is(s2, ')') || lone_open_quote(s2);
}

// lone_open_quote reports a quote alone at the end of the line, right after
// a string ("dw ', ''"): nasm's look past the string unquotes it in place,
// which leaves the end of the line (and nasm warns of the open string).
fn lone_open_quote(sc: const Scanner&) -> bool { sc.tok.kind == TK_ERRSTR && sc.tok.text.len == 1 }

fn next_is_float(sc: const Scanner&) -> bool {
    var s2 = sc;
    scan(s2);
    return s2.tok.kind == TK_FLOAT;
}

// emit_value writes a data value of elem bytes, dup times: a number, or
// zeroes and a fixup for a relocatable value.
fn emit_value(p: Prog&, o: Out&, st: Stmt&, v: const ExprVal&, fwd: bool, elem: i64, dup: i64, ctx: const EvalCtx&) -> u8[>..] {
    if v.unknown {
        for i in wrap_mul(elem, dup) { o.out.push(0); }
        return "";
    }
    if v.regs.len > 0 || !is_reloc(v, ctx.here_seg) { return stmt_error(st, "expression is not simple or relocatable"); }
    let seg = reloc_seg(v);
    let selfrel = is_self_relative(v, ctx.here_seg);
    for r in dup {
        if seg == NO_SEG && v.wrt == NO_SEG && !selfrel {
            if v.num < -128 || v.num > 127 { overflow_warn(v.num, elem, 0, o.out.len); }
            for b in elem { o.out.push((v.num >> (8 * b)) as! u8); }
        } else {
            // The field's place in the pass's bytes, and its offset in its
            // section.
            let at = o.out.len;
            let field_off = wrap_add(ctx.here_off, at - p.insn_at);
            // A relative value ("label - $") is relative to the line's start,
            // which its value already counts: its base is 0, as nasm's.
            o.fx.push(Fixup { at: at, size: elem, seg: seg, wrt: v.wrt, off: v.num, rel: selfrel, end: 0,
                              selfrel: selfrel, fseg: ctx.here_seg, soff: field_off, line: st.line, .. });
            for i in elem { o.out.push(0); }
        }
    }
    return "";
}


// ---------------------------------------------------------------------------
// The image
// ---------------------------------------------------------------------------

let EXTERN_STUB_BASE = 0x10000;
let EXTERN_STUB_SIZE = 16;

// image_bytes appends the flat image: the last pass's bytes.
fn image_bytes(out: u8[>..]&, o: const Out&) { out.append(o.image); }

// fill_listing fills a listing from an assembled program.
fn take_pre_warn(l: Listing&, pre: const PreprocessResult&, k: i64) {
    let w = pre.warns[k];
    l.warns.push(ListWarn { line: w.line, event: w.event, pos: -1, file: w.file, lineno: w.lineno,
                            at: l.warn_text.len, end: l.warn_text.len + (w.end - w.at), top_file: w.top_file,
                            top_line: w.top_line, chain_at: w.chain_at, chain_n: w.chain_n });
    l.warn_text.append(pre.warn_text[w.at..w.end]);
}

fn fill_listing(l: Listing&, p: const Prog&, o: const Out&, syms: SymTab&, pre: const PreprocessResult&, listing: bool) {
    l.bytes.append(o.image);
    l.dbg_names.append(pre.dbg_names);
    l.dbg_ends.append(pre.dbg_ends);
    l.chains.append(pre.chains);
    l.chain_names.append(pre.chain_names);
    if listing { fill_listing_text(l, p, o, pre); }
    // The warnings, the preprocessor's and the assembler's, in the order of
    // the lines they follow (the preprocessor's first for one line).
    var pw = 0;
    for &w in p.warns {
        let line = p.stmts[w.stmt].line;
        let o = if line >= 0 && line < pre.lines.len { pre.lines[line] } else { SourceLine { .. } };
        while pw < pre.warns.len && pre.warns[pw].event <= o.event {
            take_pre_warn(l, pre, pw);
            pw++;
        }
        l.warns.push(ListWarn { line: line, event: o.event, pos: w.pos, file: o.file, lineno: o.line + 1,
                                at: l.warn_text.len, end: l.warn_text.len + (w.end - w.at), top_file: o.top_file,
                                top_line: o.top_line, chain_at: o.chain_at, chain_n: o.chain_n });
        l.warn_text.append(p.warn_text[w.at..w.end]);
    }
    while pw < pre.warns.len {
        take_pre_warn(l, pre, pw);
        pw++;
    }
    for &st in p.stmts {
        if st.size <= 0 || st.kind == ST_NONE || st.kind == ST_EQU { continue; }
        // The line of the buffer (an included line is reported as -1).
        var line = -1;
        let s = st.line;
        if s >= 0 && s < pre.lines.len {
            let o = pre.lines[s];
            if o.file == 0 { line = o.line; } else { line = o.included_at; }
        }
        l.spans.push(LineSpan { line: line, addr: image_at(p, st.seg, st.off), len: st.size });
    }
    let entry, entry_sym = entry_offset(p, syms);
    l.entry = entry;
    l.entry_symbol.append(entry_sym);
    syms.index.each() { n, k =>
        let e = syms.entries[k];
        if e.kind == SYM_EXTERN {
            let n0 = l.extern_names.len;
            l.extern_names.append(n);
            l.externs.insert(l.extern_names[n0..], EXTERN_STUB_BASE + (e.seg - EXTERN_SEG) * EXTERN_STUB_SIZE);
        }
    };
    l.file_names.append(pre.file_names);
    l.file_ends.append(pre.file_ends);
}

// fill_listing_text keeps in a Listing what listing_text needs: the
// sections' bytes, each statement's place and repetitions, the fields
// holding addresses, and the listed lines.
fn fill_listing_text(l: Listing&, p: const Prog&, o: const Out&, pre: const PreprocessResult&) {
    if p.format == FMT_BIN { l.contents.append(o.image); } else { l.contents.append(o.contents); }
    for &st in p.stmts {
        // (nasm lists "<rep Nh>" for TIMES above 1 even with no bytes.)
        if (st.kind == ST_INSN && (st.size > 0 || st.res > 0 || st.times > 1)) || (st.kind == ST_DIR && (st.size > 0 || st.res > 0)) {
            l.items.push(ListItem { line: st.line, addr: st.off, at: image_at(p, st.seg, st.off), len: st.size,
                                    times: st.times, unit: if st.unit > 0 { st.unit } else { st.size }, res: st.res,
                                    bin: st.bin });
        }
    }
    for &f in o.fx {
        let at = image_at(p, f.fseg, f.soff);
        // (win32's addresses are 32-bit: a wider one is listed as one and
        // the zeroes after it.)
        let size = if p.format == FMT_WIN32 && f.size > 4 { 4 } else { f.size };
        if !f.rel && (f.seg != NO_SEG || f.wrt != NO_SEG) { l.fixes.push(ListFix { at: at, size: size, value: f.off, rel: false }); }
        else if f.rel && (f.seg == NO_SEG || f.seg != f.fseg || f.wrt != NO_SEG) {
            l.fixes.push(ListFix { at: at, size: f.size, value: f.off, rel: true });
        }
    }
    l.origins.append(pre.lines);
    l.events.append(pre.events);
    l.event_text.append(pre.event_text);
}

// entry_offset picks where execution begins: an explicit "global sym" if it
// names a label, else the conventional _start or main, else 0.
fn entry_offset(p: const Prog&, syms: const SymTab&) -> i64, const u8[:] {
    for &st in p.stmts {
        if st.kind == ST_DIR && st.dir == D_GLOBAL {
            var n = trim_space(st.body);
            let c = index_any(n, ":, \t");
            if c >= 0 { n = n[..c]; }
            let k = sym_find(syms, n);
            if k >= 0 && syms.entries[k].kind == SYM_LABEL && syms.entries[k].defined > 0 {
                return image_at(p, syms.entries[k].seg, syms.entries[k].off), n;
            }
            break;
        }
    }
    let names: const u8[:][2] = ["_start", "main"];
    for name in names {
        let k = sym_find(syms, name);
        if k >= 0 && syms.entries[k].kind == SYM_LABEL && syms.entries[k].defined > 0 {
            return image_at(p, syms.entries[k].seg, syms.entries[k].off), name;
        }
    }
    return 0, "";
}

// ---------------------------------------------------------------------------
// Editor entry points
// ---------------------------------------------------------------------------

// Symbols is everything a line may refer to — labels, EQU constants and
// externs — gathered from a whole buffer. Its maps' keys are views of its
// own text.
root struct Symbols {
    text:      u8[>..] = [],
    labels:    SymMap  = SymMap {},
    constants: SymMap  = SymMap {},
}

// collect_labels fills s (fresh) with the names defined in a program; see
// collect_symbols.
fn collect_labels(s: Symbols&, src: const u8[:]) { collect_symbols(s, src); }

// collect_symbols fills s (fresh) with every name a buffer defines: its
// labels (at nominal addresses), its EQU constants, its externs.
fn collect_symbols(s: Symbols&, src: const u8[:]) {
    var pre = PreprocessResult { .. };
    let err = preprocess_into(pre, src);
    collect_symbols_from(s, pre.text);
}

// collect_symbols_for gathers names with %include resolved, so a buffer's
// symbols include those its includes define.
fn collect_symbols_for<R>(s: Symbols&, src: const u8[:]) {
    var pre = PreprocessResult { .. };
    let err = preprocess_with(pre, src, R);
    if err.len == 0 {
        collect_symbols_from(s, pre.text);
        return;
    }
    collect_symbols(s, src);
}

fn collect_symbols_from(s: Symbols&, text: const u8[:]) {
    let t0 = s.text.len;
    s.text.append(text);
    let src = s.text[t0..];
    var p = Prog { .. };
    var o = Out { .. };
    var syms = SymTab { .. };
    let err = assemble_prog(p, o, syms, src, 0, detect_bits(src), no_file);
    // The names, whatever the assembly's outcome: the externs first, each at
    // its stub's address (as a flat image has them), then the labels (at 0)
    // and the constants (at their values).
    var nstub = 0;
    var start = 0;
    while start <= src.len {
        var end = start;
        while end < src.len && src[end] != '\n' { end++; }
        let st = parse_stmt(src[start..end], 0);
        start = end + 1;
        if st.kind == ST_DIR && (st.dir == D_EXTERN || st.dir == D_REQUIRED) {
            for part in split(st.body, ',') {
                var n = trim_space(part);
                let c = index_byte(n, ':');
                if c >= 0 { n = trim_space(n[..c]); }
                if n.len > 0 && !s.labels.contains(n) {
                    s.labels.insert(n, EXTERN_STUB_BASE + nstub * EXTERN_STUB_SIZE);
                    nstub++;
                }
            }
        }
    }
    var ln = 0;
    start = 0;
    while start <= src.len {
        var end = start;
        while end < src.len && src[end] != '\n' { end++; }
        let st = parse_stmt(src[start..end], ln);
        start = end + 1;
        ln++;
        if st.kind == ST_DIR { continue; }
        if st.label.len == 0 { continue; }
        if st.kind == ST_EQU {
            let k = sym_find(syms, st.label);
            let v = if k >= 0 { syms.entries[k].off } else { 0 };
            if !s.constants.contains(st.label) { s.constants.insert(st.label, v); }
            continue;
        }
        if !s.labels.contains(st.label) { s.labels.insert(st.label, 0); }
    }
}

// assemble_line assembles a single source line in 64-bit mode, against the
// labels of collect_labels (null for none).
fn assemble_line(line: const u8[:], labels: SymMap?) -> u8[>..], u8[>..] {
    return assemble_line_mode(line, labels, BITS64);
}

// assemble_line_with assembles one line against a buffer's symbols — the
// form editor tooling should use, so a line sees the names the whole
// program does.
fn assemble_line_with(line: const u8[:], syms: Symbols&, mode: Mode) -> u8[>..], u8[>..] {
    return line_against(line, syms.labels, syms.constants, mode);
}

// assemble_line_mode assembles a single source line against labels (null
// for none): a label-only or blank line yields no bytes and no error.
fn assemble_line_mode(line: const u8[:], labels: SymMap?, mode: Mode) -> u8[>..], u8[>..] {
    var none = SymMap {};
    return line_against(line, labels, none, mode);
}

// line_against assembles a line with the given names defined: labels at
// their (nominal) offsets in the line's section, constants as numbers.
fn line_against(line: const u8[:], labels: SymMap?, constants: SymMap?, mode: Mode) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    if !fast_line(out, line, mode, true, 2, labels, constants) {
        let err = line_pipeline(out, line, labels, constants, mode, false);
        if err.len > 0 { return [], copy(err); }
    }
    return out, "";
}

// line_against_pipeline is line_against through the pipeline (a statement
// in a critical pass), for every line: what fast_line must give. With
// every, all the names are defined; else, for an instruction, only those
// it uses (line_names), which gives the same.
fn line_against_pipeline(line: const u8[:], labels: SymMap?, constants: SymMap?, mode: Mode, every: bool) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = line_pipeline(out, line, labels, constants, mode, every);
    if err.len > 0 { return [], copy(err); }
    return out, "";
}

// line_pipeline is line_against_pipeline's work, the bytes appended to
// out: an error or "".
fn line_pipeline(out: u8[>..]&, line: const u8[:], labels: SymMap?, constants: SymMap?, mode: Mode, every: bool) -> u8[>..] {
    let st0 = parse_stmt(line, 0);
    if st0.kind == ST_NONE { return ""; }
    var p = Prog { .. };
    var o = Out { .. };
    var syms = SymTab { .. };
    if st0.kind == ST_INSN && !every {
        // An instruction looks up only the names in it: those, as the whole
        // table would give them.
        line_names(syms, st0.body, labels, constants);
    } else {
        all_names(syms, labels, constants);
    }
    p.mode = mode;
    p.origin = 0;
    new_section(p, ".text");
    var st = st0;
    st.label = ""; // the line's own label is the buffer's
    p.stmts.push(st);
    p.critical = true;
    p.pass = 2;
    p.bits = mode;
    let err = run_stmt(p, o, syms, 0, no_file);
    if have_warns { take_warns(p, 0); }
    if err.len > 0 { return copy(err); }
    p.secs[p.cur_sec].len = p.cur_len;
    p.secs[p.cur_sec].used = p.secs[p.cur_sec].used || p.cur_used;
    let rerr = build_image(p, o);
    if rerr.len > 0 { return copy(rerr); }
    out.append(o.image);
    return "";
}

// all_names defines every label (at its offset in the line's section) and
// every constant; a name that is both is the constant.
fn all_names(syms: SymTab&, labels: SymMap?, constants: SymMap?) {
    if labels { labels.each() { n, a => def_label_name(syms, n, a); }; }
    if constants { constants.each() { n, a => def_const_name(syms, n, a); }; }
}

// line_names defines the names an instruction's text uses, as all_names
// would: each name the scanner reads in it (the evaluator looks a name up
// as it is written, outside any label's scope).
fn line_names(syms: SymTab&, body: const u8[:], labels: SymMap?, constants: SymMap?) {
    var sc = scanner(body);
    while sc.tok.kind != TK_EOS {
        if sc.tok.kind == TK_ID {
            let n = sc.tok.text;
            var done = false;
            if constants {
                let v = constants.get(n);
                if v {
                    def_const_name(syms, n, v);
                    done = true;
                }
            }
            if !done && labels {
                let a = labels.get(n);
                if a { def_label_name(syms, n, a); }
            }
        }
        scan(sc);
    }
}

fn def_label_name(syms: SymTab&, n: const u8[:], a: i64) {
    let k = sym_add(syms, n);
    let e .= syms.entries[k];
    e.kind = SYM_LABEL;
    e.seg = 0;
    e.off = a;
    e.defined = 1;
}

fn def_const_name(syms: SymTab&, n: const u8[:], v: i64) {
    let k = sym_add(syms, n);
    let e .= syms.entries[k];
    e.kind = SYM_EQU;
    e.seg = NO_SEG;
    e.off = v;
    e.defined = 1;
}

// detect_bits returns the CPU mode a program starts in, read from its first
// BITS directive ("BITS 32", "[BITS 32]", "use32"); BITS64 when there is
// none.
fn detect_bits(src: const u8[:]) -> Mode {
    for raw in split(src, '\n') {
        let line = trim_space(strip_comment(raw));
        let d, arg = directive_of(line);
        if d == D_BITS {
            let a = trim_space(arg);
            if a == "16" { return BITS16; }
            if a == "32" { return BITS32; }
            if a == "64" { return BITS64; }
        }
        if d == D_USE16 { return BITS16; }
        if d == D_USE32 { return BITS32; }
        if d == D_USE64 { return BITS64; }
    }
    return BITS64;
}

// strip_mods removes an operand type's modifiers ("rm64|near" is rm64,
// "rm64*" too).
fn strip_mods(tok0: const u8[:]) -> const u8[:] {
    var tok = tok0;
    let i = index_byte(tok, '|');
    if i >= 0 { tok = tok[..i]; }
    return trim_right_set(tok, "?*");
}

// is_label_name reports whether s is a plausible NASM label (no spaces;
// starts with a letter, '_', '.', '?' or '@').
fn is_label_name(s0: const u8[:]) -> bool {
    let s = trim_space(s0);
    if s.len == 0 || !is_id_start(s[0]) { return false; }
    for c in s { if !is_id_char(c) { return false; } }
    return true;
}
