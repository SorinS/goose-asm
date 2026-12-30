// The AArch64 half's Mach-O objects against Apple clang's assembler
// (llvm-mc for Darwin). Each object case goose-asm assembles as a Mach-O
// object (test/arm64_objects.goose: the ELF cases and the Mach-O ones,
// with --gprefix _) is written again in Apple's syntax (GNU's relocation
// operators as @PAGE, @PAGEOFF, @GOTPAGE and @GOTPAGEOFF; Darwin's
// underscore on the external names; GNU's .L temporaries as Darwin's L
// ones; .weak as .weak_definition or .weak_reference; .hidden as
// .private_extern; GNU's section names as Apple's, where goose-asm put
// them; .type, .size and the notes left out) and assembled by clang -c
// -arch arm64; the cases in Apple's syntax (build_apple) go to it as they
// are, and to goose-asm without a prefix. The objects must have the same bytes in each
// section, and their symbols and relocations must mean the same: a symbol
// by its name, type, description and place (a section and an offset in
// it), a relocation by its place, type, length and the place it reaches,
// its addend counted in (an ARM64_RELOC_ADDEND's, an address's in the
// field). The layout may differ. llvm-mc's ltmp symbols (a section's
// start) are compared by the places they reach.
//
//     goose run test/arm64_macho.goose [-- [--clang PATH] [--report FILE]]
//
// clang is --clang, else $CLANG, else clang on the PATH; without it, or
// off macOS, the test is skipped. Running it needs goose-sys's processes.

import std;
import os;
import asm from "..";
import asm.arm64;
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import arm64_objects;
import arm64_debug;

var clang:  u8[>..];
var llvm_mc: u8[>..];
var tmp:    u8[>..];
var report: u8[>..];

// An MObj is a Mach-O object as read: per section its names (seg,sect),
// address, size, flags, bytes and relocations; per symbol its name, type,
// section, description and value.
root struct MObj {
    snames: u8[>..]  = [],
    sends:  i64[>..] = [],
    saddr:  i64[>..] = [],
    ssize:  i64[>..] = [],
    sflags: i64[>..] = [],
    sdata:  u8[>..]  = [],
    sdat0:  i64[>..] = [],  // where each section's bytes start in sdata
    rsect:  i64[>..] = [],  // per relocation: its section, address, word
    raddr:  i64[>..] = [],
    rword:  i64[>..] = [],
    ynames: u8[>..]  = [],
    yends:  i64[>..] = [],
    ytype:  i64[>..] = [],
    ysect:  i64[>..] = [],
    ydesc:  i64[>..] = [],
    yvalue: i64[>..] = [],
}

fn u(b: const u8[:], at: i64, n: i64) -> i64 {
    var v: i64 = 0;
    for k in n { v |= (b[at + k] as i64) << (8 * k); }
    return v;
}

fn sname(o: MObj&, i: i64) -> const u8[:] { o.snames[(if i == 0 { 0 } else { o.sends[i - 1] })..o.sends[i]] }
fn yname(o: MObj&, i: i64) -> const u8[:] { o.ynames[(if i == 0 { 0 } else { o.yends[i - 1] })..o.yends[i]] }
fn sbytes(o: MObj&, i: i64) -> const u8[:] { o.sdata[o.sdat0[i]..o.sdat0[i] + (if o.sflags[i] & 0xFF == 1 { 0 } else { o.ssize[i] })] }

// read_macho reads an object: false when it is not a 64-bit Mach-O one.
fn read_macho(o: MObj&, b: const u8[:]) -> bool {
    if b.len < 32 || u(b, 0, 4) != 0xFEEDFACF { return false; }
    var at = 32;
    for c in u(b, 16, 4) {
        let cmd = u(b, at, 4);
        if cmd == 0x19 {
            for i in u(b, at + 64, 4) {
                let h = at + 72 + 80 * i;
                for j in 16 { if b[h + 16 + j] != 0 { o.snames.push(b[h + 16 + j]); } }
                o.snames.push(',');
                for j in 16 { if b[h + j] != 0 { o.snames.push(b[h + j]); } }
                o.sends.push(o.snames.len);
                o.saddr.push(u(b, h + 32, 8));
                o.ssize.push(u(b, h + 40, 8));
                let flags = u(b, h + 64, 4);
                o.sflags.push(flags);
                o.sdat0.push(o.sdata.len);
                if flags & 0xFF != 1 { o.sdata.append(b[u(b, h + 48, 4)..u(b, h + 48, 4) + u(b, h + 40, 8)]); }
                let reloff = u(b, h + 56, 4);
                for r in u(b, h + 60, 4) {
                    o.rsect.push(i);
                    o.raddr.push(u(b, reloff + 8 * r, 4));
                    o.rword.push(u(b, reloff + 8 * r + 4, 4));
                }
            }
        } else if cmd == 2 {
            let symoff = u(b, at + 8, 4);
            let stroff = u(b, at + 16, 4);
            for i in u(b, at + 12, 4) {
                let e = symoff + 16 * i;
                var k = stroff + u(b, e, 4);
                while b[k] != 0 { o.ynames.push(b[k]); k += 1; }
                o.yends.push(o.ynames.len);
                o.ytype.push(b[e + 4]);
                o.ysect.push(b[e + 5]);
                o.ydesc.push(u(b, e + 6, 2));
                o.yvalue.push(u(b, e + 8, 8));
            }
        }
        at += u(b, at + 4, 4);
    }
    return true;
}

// place writes where a symbol is: its section and offset, its value for an
// absolute one, its name for an undefined one; plus an addend.
fn place(out: u8[>..]&, o: MObj&, y: i64, add: i64) {
    let t = o.ytype[y] & 0xE;
    if t == 0xE {
        let s = o.ysect[y] - 1;
        format(out, sname(o, s), "+", o.yvalue[y] - o.saddr[s] + add);
    } else if t == 2 {
        format(out, "abs ", o.yvalue[y] + add);
    } else {
        format(out, "undef ", yname(o, y), "+", add);
    }
}

// meanings writes an object's symbols and relocations as lines that mean
// the same in both objects, sorted.
fn meanings(o: MObj&, out: u8[>..]&) {
    var buf:  u8[>..]  = [];    // the lines, back to back
    var ends: i64[>..] = [];
    for y in o.yends.len {
        let n = yname(o, y);
        if n.len >= 4 && n[..4] == "ltmp" { continue; }
        format(buf, "symbol ", n, " type ", o.ytype[y], " desc ", o.ydesc[y], " at ");
        place(buf, o, y, 0);
        ends.push(buf.len);
    }
    var i = 0;
    while i < o.rsect.len {
        var w = o.rword[i];
        var add: i64     = 0;
        var sub: u8[>..] = [];
        if (w >> 28) == 10 {
            // ARM64_RELOC_ADDEND: the next one's addend, 24 bits signed.
            add = w & 0xFFFFFF;
            if add >= 0x800000 { add -= 0x1000000; }
            i += 1;
            w = o.rword[i];
        }
        if (w >> 28) == 1 {
            // SUBTRACTOR: the place its UNSIGNED takes away.
            place(sub, o, w & 0xFFFFFF, 0);
            i += 1;
            w = o.rword[i];
        }
        let s = o.rsect[i];
        let a = o.raddr[i];
        let typ = w >> 28;
        let length = (w >> 25) & 3;
        let ext = (w >> 27) & 1;
        format(buf, "reloc ", sname(o, s), "+", a, " type ", typ, " pcrel ", (w >> 24) & 1, " length ", length, " to ");
        // An address keeps its addend in the field.
        var field: i64 = 0;
        if typ == 0 {
            let d = sbytes(o, s);
            let n: i64 = 1 << length;
            field = u(d, a, n);
            if n == 4 && field >= 0x80000000 { field -= 0x100000000; }
        }
        if ext == 1 {
            place(buf, o, w & 0xFFFFFF, add + field);
        } else {
            let t = (w & 0xFFFFFF) - 1;
            format(buf, sname(o, t), "+", field - o.saddr[t] + add);
        }
        if sub.len > 0 { format(buf, " less ", sub); }
        ends.push(buf.len);
        i += 1;
    }
    var idx: i64[>..] = [];
    for j in ends.len { idx.push(j); }
    fn line(j: i64) -> const u8[:] { buf[(if j == 0 { 0 } else { ends[j - 1] })..ends[j]] }
    sort(idx) { a, b => compare(line(a), line(b)) < 0 };
    for j in idx { format(out, line(j), "\n"); }
}

fn is_word_byte(c: u8) -> bool { (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$' }

// in_list says whether a name is one of the names, each ended by a NUL.
fn in_list(list: const u8[:], name: const u8[:]) -> bool {
    var start = 0;
    for c, i in list {
        if c != 0 { continue; }
        if list[start..i] == name { return true; }
        start = i + 1;
    }
    return false;
}

// apple writes a source in Apple's syntax: ext, the external names (each
// ended by a NUL), take Darwin's underscore; defined, the defined ones,
// tell .weak_definition from .weak_reference.
fn apple(out: u8[>..]&, src: const u8[:], ext: const u8[:], defined: const u8[:], rodata_seg: const u8[:]) {
    for raw in split(src, '\n') {
        // The first word after the line's labels ("f:"), and what follows.
        var t = trim(raw);
        var first: u8[>..] = [];
        var j = 0;
        loop {
            first.clear();
            j = 0;
            while j < t.len && !(t[j] == ' ' || t[j] == '\t') { first.push(t[j]); j += 1; }
            if first.len < 2 || first[first.len - 1] != ':' { break; }
            t = trim(t[j..]);
        }
        let rest = trim(t[j..]);
        // (a line left out stays as an empty one, for -g's line numbers)
        if first == ".type" || first == ".size" || first == ".protected" || first == ".internal" || first == ".local" { out.push('\n'); continue; }
        if first == ".section" && rest.len >= 5 && rest[..5] == ".note" { out.push('\n'); continue; }
        if first == ".section" && rest.len > 0 && rest[0] == '.' {
            format(out, "\t.section ", apple_section(rest, rodata_seg), "\n");
            continue;
        }
        if first == ".weak" || first == ".hidden" {
            for n in split(rest, ',') {
                let name = trim(n);
                let d: const u8[:] = if first == ".hidden" { ".private_extern" } else if in_list(defined, name) { ".weak_definition" }
                                     else { ".weak_reference" };
                format(out, "\t", d, " ", if in_list(ext, name) { "_" } else { "" }, name, "\n");
            }
            continue;
        }
        // The code part: the relocation operators, adrp's page, the names.
        var code = raw;
        var comment = raw[raw.len..];
        let cut = find(raw, "//");
        if cut >= 0 { code = raw[..cut]; comment = raw[cut..]; }
        let is_adrp = first == "adrp";
        var i = 0;
        var commas = 0;
        var pending: const u8[:] = "";   // the operator's suffix for the name that follows
        while i < code.len {
            let c = code[i];
            if c == ',' { commas += 1; }
            if c == ':' {
                // :lo12:, :got_lo12:, :got:, :pg_hi21:
                var e = i + 1;
                while e < code.len && code[e] != ':' { e += 1; }
                let op = code[i + 1..e];
                if e < code.len && (op == "lo12" || op == "got_lo12" || op == "got" || op == "pg_hi21") {
                    pending = if op == "lo12" { "@PAGEOFF" } else if op == "got_lo12" { "@GOTPAGEOFF" } else if op == "got" { "@GOTPAGE" }
                              else { "@PAGE" };
                    i = e + 1;
                    continue;
                }
            }
            if is_word_byte(c) && !(c >= '0' && c <= '9') && (i == 0 || !is_word_byte(code[i - 1])) {
                var e = i;
                while e < code.len && is_word_byte(code[e]) { e += 1; }
                var name = code[i..e];
                // (A register, a mnemonic or a directive is no name of the
                // lists; adrp's operand without an operator is its page.)
                var dname: u8[>..] = [];
                if name.len > 2 && name[0] == '.' && name[1] == 'L' { dname.append(name[1..]); } else { dname.append(name); }
                if in_list(ext, name) { out.push('_'); }
                out.append(dname);
                if pending.len > 0 { out.append(pending); pending = ""; }
                else if is_adrp && commas == 1 && name != first && !(name.len >= 2 && name[0] == 'x' && name[1] >= '0' && name[1] <= '9') &&
                        !(e < code.len && code[e] == '@') {
                    out.append("@PAGE");
                }
                i = e;
                continue;
            }
            out.push(c);
            i += 1;
        }
        out.append(comment);
        out.push('\n');
    }
}

// apple_section is the Apple name of a GNU section, as goose-asm maps it
// (".rodata" and its kin to rodata_seg's __const, where goose-asm put it).
fn apple_section(rest: const u8[:], rodata_seg: const u8[:]) -> u8[>..] {
    let parts = split(rest, ',');
    let n = trim(parts[0]);
    let f = if parts.len > 1 { trim(parts[1]) } else { "" };
    let merge = find(f, "M") >= 0;
    let strings = find(f, "S") >= 0;
    let ent = if parts.len > 3 { trim(parts[3]) } else { "" };
    fn under(p: const u8[:]) -> bool { n == p || (n.len > p.len && n[..p.len] == p && n[p.len] == '.') }
    if under(".text") { return str("__TEXT,__text,regular,pure_instructions"); }
    if under(".data.rel.ro") { return str("__DATA,__const"); }
    if under(".data") { return str("__DATA,__data"); }
    if under(".bss") { return str("__DATA,__bss,zerofill"); }
    if under(".rodata") {
        if merge && strings && ent == "1" { return str("__TEXT,__cstring,cstring_literals"); }
        if merge && !strings && (ent == "4" || ent == "8" || ent == "16") { return str("__TEXT,__literal", ent, ",", ent, "byte_literals"); }
        return str(rodata_seg, ",__const");
    }
    if under(".init_array") { return str("__DATA,__mod_init_func,mod_init_funcs"); }
    if under(".fini_array") { return str("__DATA,__mod_term_func,mod_term_funcs"); }
    if under(".tdata") { return str("__DATA,__thread_data,thread_local_regular"); }
    if under(".tbss") { return str("__DATA,__thread_bss,thread_local_zerofill"); }
    return str(n);
}

// The cases known to differ from llvm-mc's, and why.
struct Known { name: const u8[:], why: const u8[:] }

let known: const Known[4] = [
    Known { "byte-then-code", "llvm-mc does not align an instruction after a .byte; goose-asm pads it to a word, as GNU as does" },
    Known { "incbin-in-code", "llvm-mc does not align an instruction after .incbin's bytes; goose-asm pads it to a word, as GNU as does" },
    Known { "macro-arguments-by-blanks", "llvm-mc for Darwin does not separate a macro's arguments by blanks (x2 5 is one, x25); GNU as does, and goose-asm" },
    Known { "examples/arm64/calls.s", "an address less '.' within its section (.word seven - .) is a number in goose-asm's; llvm-mc's is a SUBTRACTOR and UNSIGNED pair where an alignment is between them" },
];

fn run(prog: const u8[:], argv: const u8[:][:], out: u8[>..]&) -> i64 {
    var c = process::Cmd { .. };
    c.dir.append(tmp);
    process::arg(c, prog);
    process::args(c, argv);
    c.stderr = process::STDOUT;
    var e: i64 = 0;
    let code = process::output(c, out, e);
    if e != 0 { abort(str("cannot run ", prog, ": ", sys::error_text(e))); }
    return code;
}

fn main() {
    var report_path: u8[>..] = [];
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        if a == "--clang" && k + 1 < arg_count() { k++; arg(k, clang); }
        else if a == "--report" && k + 1 < arg_count() { k++; arg(k, report_path); }
        else if a == "--llvm-mc" && k + 1 < arg_count() { k++; arg(k, llvm_mc); }
        else { print("usage: arm64_macho [--clang PATH] [--llvm-mc PATH] [--report FILE]"); exit(2); }
        k++;
    }
    if clang.len == 0 { env("CLANG", clang); }
    if clang.len == 0 {
        var e: i64 = 0;
        clang.append(process::look_path("clang", e));
        if e != 0 || clang.len == 0 { print("SKIP arm64_macho: clang not found (--clang PATH, or CLANG)"); exit(0); }
    }
    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    format(tmp, base, "/goose-asm-arm64-macho-", random_seed() % 1000000000);
    if !make_dir(tmp) { abort(str("cannot make ", tmp)); }
    {
        // An Apple clang that assembles for arm64 Mach-O, else nothing to do.
        var out: u8[>..] = [];
        write_file(str(tmp, "/probe.s"), "\tret\n");
        if run(clang, ["-c", "-arch", "arm64", "-o", "probe.o", "probe.s"], out) != 0 {
            print("SKIP arm64_macho: ", clang, " does not assemble for arm64 Mach-O");
            exit(0);
        }
    }
    var cases = a64objects::Cases { .. };
    a64objects::build(cases);
    a64objects::build_macho(cases);
    a64objects::build_apple(cases);
    // the files the cases' .include and .incbin read, beside them
    make_dir(str(tmp, "/", a64objects::INCLUDE_DIRS));
    for fname, fk in a64objects::FILE_NAMES {
        if !write_file(str(tmp, "/", fname), a64objects::FILE_TEXTS[fk]) { abort(str("cannot write ", fname)); }
    }
    let mopts = arm64::Options { format: "macho", prefix: "_", include_dirs: a64objects::INCLUDE_DIRS };
    let aopts = arm64::Options { format: "macho", include_dirs: a64objects::INCLUDE_DIRS };
    var n = 0;
    var same = 0;
    var known_diff = 0;
    var refused = 0;
    var clang_refused = 0;
    for i in cases.ends.len {
        let name = a64objects::case_name(cases, i);
        let src = a64objects::case_text(cases, i);
        var l = arm64::Listing { .. };
        let apple_case = a64objects::is_apple(name);
        let err = arm64::assemble_file(l, src, if apple_case { aopts } else { mopts }, a64objects::read_case_file);
        if err.len > 0 { refused++; format(report, "REFUSED ", name, ": ", err, "\n"); continue; }
        var g = MObj { .. };
        if !read_macho(g, l.bytes) { print("FAIL ", name, ": not a Mach-O object"); continue; }
        // The external names (without their underscore) and the defined
        // ones, and where .rodata went.
        var ext:        u8[>..]     = [];
        var defined:    u8[>..]     = [];
        var rodata_seg: const u8[:] = "__TEXT";
        for y in g.yends.len {
            let yn = yname(g, y);
            let bare = if yn.len > 0 && yn[0] == '_' { yn[1..] } else { yn };
            if g.ytype[y] & 1 != 0 && yn.len > 0 && yn[0] == '_' { ext.append(bare); ext.push(0); }
            if g.ytype[y] & 0xE != 0 { defined.append(bare); defined.push(0); }
        }
        for s in g.sends.len { if sname(g, s) == "__DATA,__const" { rodata_seg = "__DATA"; } }
        var asrc: u8[>..] = [];
        if apple_case { asrc.append(src); } else { apple(asrc, src, ext, defined, rodata_seg); }
        write_file(str(tmp, "/a.s"), asrc);
        delete_file(str(tmp, "/a.o"));
        var out: u8[>..] = [];
        if run(clang, ["-c", "-arch", "arm64", "-I", a64objects::INCLUDE_DIRS, "-o", "a.o", "a.s"], out) != 0 {
            clang_refused++;
            format(report, "CLANG REFUSES ", name, ":\n", out, asrc, "\n");
            continue;
        }
        var cb: u8[>..] = [];
        read_file(str(tmp, "/a.o"), cb);
        var c = MObj { .. };
        if !read_macho(c, cb) { print("FAIL ", name, ": clang's is not a Mach-O object"); continue; }
        n++;
        var why: u8[>..] = [];
        // The sections' bytes, by name (an empty section may be in one only).
        for s in g.sends.len {
            var t = -1;
            for x in c.sends.len { if sname(c, x) == sname(g, s) { t = x; } }
            if t < 0 { if g.ssize[s] > 0 { format(why, "  section ", sname(g, s), " is goose-asm's alone\n"); } continue; }
            if sbytes(g, s) != sbytes(c, t) || g.ssize[s] != c.ssize[t] { format(why, "  section ", sname(g, s), "'s bytes differ\n"); }
            if g.sflags[s] & 0xFF != c.sflags[t] & 0xFF { format(why, "  section ", sname(g, s), "'s type differs\n"); }
        }
        for x in c.sends.len {
            var t = -1;
            for s in g.sends.len { if sname(c, x) == sname(g, s) { t = s; } }
            if t < 0 && c.ssize[x] > 0 { format(why, "  section ", sname(c, x), " is clang's alone\n"); }
        }
        var gm: u8[>..] = [];
        var cm: u8[>..] = [];
        meanings(g, gm);
        meanings(c, cm);
        if gm != cm { format(why, "  goose-asm's symbols and relocations:\n", gm, "  clang's:\n", cm); }
        var k_why: const u8[:] = "";
        for &kn in known { if kn.name == name { k_why = kn.why; } }
        if why.len == 0 { same++; }
        else if k_why.len > 0 { known_diff++; format(report, "KNOWN ", name, ": ", k_why, "\n", why); }
        else { format(report, "DIFF ", name, "\n", why); print("DIFF ", name, "\n", why); }
    }
    print("ok   ", same, " of ", n, " Mach-O objects mean the same as clang's, ", known_diff, " differ as known (", refused,
          " cases goose-asm refuses as Mach-O, ", clang_refused, " clang refuses in Apple's syntax)");
    for &kn in known { print("     known: ", kn.name, ": ", kn.why); }
    let dfailed = debug_cases();
    for fname in a64objects::FILE_NAMES { delete_file(str(tmp, "/", fname)); }
    delete_dir(str(tmp, "/", a64objects::INCLUDE_DIRS));
    var names: u8[>..] = [];
    list_dir(tmp, names);
    for nm in split(names, '\n') { if nm.len > 0 { delete_file(str(tmp, "/", nm)); } }
    delete_dir(tmp);
    if report_path.len > 0 { write_file(report_path, report); print("report: ", report_path); }
    if same + known_diff < n || dfailed > 0 { print(n - same - known_diff + dfailed, " FAILED"); exit(1); }
    print("arm64_macho: all passed");
}

// compare_objects says how a Mach-O object of goose-asm's differs from
// another (the sections' bytes by name, the symbols and relocations by
// what they mean); empty when they do not.
fn compare_objects(g: MObj&, c: MObj&, why: u8[>..]&) {
    for s in g.sends.len {
        var t = -1;
        for x in c.sends.len { if sname(c, x) == sname(g, s) { t = x; } }
        if t < 0 { if g.ssize[s] > 0 { format(why, "  section ", sname(g, s), " is goose-asm's alone\n"); } continue; }
        if sbytes(g, s) != sbytes(c, t) || g.ssize[s] != c.ssize[t] { format(why, "  section ", sname(g, s), "'s bytes differ\n"); }
        if g.sflags[s] != c.sflags[t] { format(why, "  section ", sname(g, s), "'s flags differ\n"); }
    }
    for x in c.sends.len {
        var t = -1;
        for s in g.sends.len { if sname(c, x) == sname(g, s) { t = s; } }
        if t < 0 && c.ssize[x] > 0 { format(why, "  section ", sname(c, x), " is the other's alone\n"); }
    }
    var gm: u8[>..] = [];
    var cm: u8[>..] = [];
    meanings(g, gm);
    meanings(c, cm);
    if gm != cm { format(why, "  goose-asm's symbols and relocations:\n", gm, "  the other's:\n", cm); }
}

// The debug and unwind cases (test/arm64_debug.goose) against llvm-mc: the
// unwind sections (__compact_unwind, __eh_frame), the DWARF ones, and the
// rest, section by section. The compilation unit is a.s, in this test's
// directory. One case differs as known: in cfi-compact-offset the CFA is
// x29 plus 32, which llvm-mc gives compact unwind's frame mode (the CFA x29
// plus 16) and goose-asm DWARF's, which unwinds right.
fn debug_cases() -> i64 {
    if llvm_mc.len == 0 { env("LLVM_MC", llvm_mc); }
    if llvm_mc.len == 0 {
        var e: i64 = 0;
        let hb = process::look_path("/opt/homebrew/opt/llvm/bin/llvm-mc", e);
        if e == 0 && hb.len > 0 { llvm_mc.append(hb); }
        else { e = 0; llvm_mc.append(process::look_path("llvm-mc", e)); }
        if llvm_mc.len == 0 { print("SKIP debug and unwind cases: llvm-mc not found (--llvm-mc PATH, or LLVM_MC)"); return 0; }
    }
    var dc = a64debug::Cases { .. };
    a64debug::build(dc);
    for fname, fk in a64debug::FILE_NAMES {
        if !write_file(str(tmp, "/", fname), a64debug::FILE_TEXTS[fk]) { abort(str("cannot write ", fname)); }
    }
    let dir = sys::realpath(tmp);
    var n = 0;
    var same = 0;
    var known_diff = 0;
    var failed = 0;
    for i in dc.ends.len {
        let flags = dc.flags[i];
        if (flags & a64debug::MACHO) == 0 { continue; }
        let name = a64debug::case_name(dc, i);
        let src = a64debug::case_text(dc, i);
        let g_on = (flags & a64debug::G) != 0;
        let opts = arm64::Options { format: "macho", prefix: "_", debug: g_on, cfi: (flags & a64debug::CFI) != 0, name: "a.s",
                                    comp_dir: dir };
        var l = arm64::Listing { .. };
        let err = arm64::assemble_file(l, src, opts, a64debug::read_case_file);
        if err.len > 0 { print("FAIL debug case ", name, ": ", err); failed++; continue; }
        var g = MObj { .. };
        if !read_macho(g, l.bytes) { print("FAIL debug case ", name, ": not a Mach-O object"); failed++; continue; }
        // llvm-mc's input: Apple's syntax, and --cfi's directives in their places
        var ext:     u8[>..] = [];
        var defined: u8[>..] = [];
        for y in g.yends.len {
            let yn = yname(g, y);
            let bare = if yn.len > 0 && yn[0] == '_' { yn[1..] } else { yn };
            if g.ytype[y] & 1 != 0 && yn.len > 0 && yn[0] == '_' { ext.append(bare); ext.push(0); }
            if g.ytype[y] & 0xE != 0 { defined.append(bare); defined.push(0); }
        }
        let gsrc = if (flags & a64debug::CFI) != 0 { a64debug::with_directives(src, l, "%%") } else { str(src) };
        var asrc: u8[>..] = [];
        apple(asrc, gsrc, ext, defined, "__TEXT");
        write_file(str(tmp, "/a.s"), asrc);
        delete_file(str(tmp, "/a.o"));
        var out: u8[>..] = [];
        var argv: const u8[:][>..] = [];
        argv.push("-triple=arm64-apple-macos11.0");
        argv.push("-mattr=+all");
        argv.push("-filetype=obj");
        if g_on { argv.push("-g"); }
        argv.push("-o");
        argv.push("a.o");
        argv.push("a.s");
        if run(llvm_mc, argv, out) != 0 { print("FAIL debug case ", name, ": llvm-mc refuses:\n", out); failed++; continue; }
        var cb: u8[>..] = [];
        read_file(str(tmp, "/a.o"), cb);
        var c = MObj { .. };
        if !read_macho(c, cb) { print("FAIL debug case ", name, ": llvm-mc's is not a Mach-O object"); failed++; continue; }
        n++;
        var why: u8[>..] = [];
        compare_objects(g, c, why);
        if why.len == 0 { same++; }
        else if name == "cfi-compact-offset" { known_diff++; format(report, "KNOWN debug case ", name, "\n", why); }
        else { print("DIFF debug case ", name, "\n", why); failed++; }
    }
    for fname in a64debug::FILE_NAMES { delete_file(str(tmp, "/", fname)); }
    print("ok   debug and unwind: ", same, " of ", n, " Mach-O cases have llvm-mc's sections, symbols and relocations, ", known_diff,
          " differs as known (cfi-compact-offset: llvm-mc gives a CFA of x29 plus 32 compact unwind's frame mode, which takes x29 plus 16)");
    return failed;
}
