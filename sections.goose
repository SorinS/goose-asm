// asm.sections: a program's sections, as nasm's output formats keep them:
// the flat binary's (outbin.c: progbits and nobits, start, vstart, align,
// follows and the rest, laid out after the assembly), ELF's (outelf.c:
// type, flags, alignment and entry size, with the defaults of its known
// sections), COFF's (outcoff.c) and Mach-O's (outmacho.c: a segment and a
// section name, a type and attributes, an alignment); a section named for
// the first time is created, and the default .text is the first of them.

namespace asm;

import std;
import text;

// The output formats.
let FMT_BIN = 0;
let FMT_ELF64 = 1;
let FMT_WIN64 = 2;
let FMT_WIN32 = 3;
let FMT_MACHO64 = 4;

// Mach-O's section types and attributes, and the bits nasm takes for a
// section's type (its S_NASM_TYPE_MASK: the type and the two instruction
// attributes).
let S_REGULAR = 0;
let S_ZEROFILL = 1;
let S_ATTR_PURE_INSTRUCTIONS = 0x80000000;
let S_ATTR_STRIP_STATIC_SYMS = 0x20000000;
let S_ATTR_NO_DEAD_STRIP = 0x10000000;
let S_ATTR_LIVE_SUPPORT = 0x08000000;
let S_ATTR_DEBUG = 0x02000000;
let S_ATTR_SOME_INSTRUCTIONS = 0x400;
let S_ATTR_EXT_RELOC = 0x200;
let S_ATTR_LOC_RELOC = 0x100;
let MACHO_TYPE_MASK = 0x800004FF;
let MACHO_CODE = 0x80000400;  // S_REGULAR, some and pure instructions

// A MachoKnown is a section Mach-O knows by nasm's name: its segment,
// section and flags (outmacho.c's known_sections).
struct MachoKnown { name: const u8[:], seg: const u8[:], sect: const u8[:], flags: i64 }

let macho_known: const MachoKnown[8] = [
    MachoKnown { ".text", "__TEXT", "__text", MACHO_CODE },
    MachoKnown { ".data", "__DATA", "__data", S_REGULAR },
    MachoKnown { ".rodata", "__DATA", "__const", S_REGULAR },
    MachoKnown { ".bss", "__DATA", "__bss", S_ZEROFILL },
    MachoKnown { ".debug_abbrev", "__DWARF", "__debug_abbrev", S_ATTR_DEBUG },
    MachoKnown { ".debug_info", "__DWARF", "__debug_info", S_ATTR_DEBUG },
    MachoKnown { ".debug_line", "__DWARF", "__debug_line", S_ATTR_DEBUG },
    MachoKnown { ".debug_str", "__DWARF", "__debug_str", S_ATTR_DEBUG },
];

// macho_flags_of is the flags of a Mach-O section by its section name, as
// nasm's lookup_known_section by name finds them: S_REGULAR for any name
// it does not know.
fn macho_flags_of(sect: const u8[:]) -> i64 {
    for &k in macho_known {
        if k.sect == sect { return k.flags; }
    }
    return S_REGULAR;
}

// A MachoAttr is an attribute of a Mach-O section directive: a type (with
// the instruction attributes) or an attribute (MACHO_TYPE_MASK set where it
// gives no type), as outmacho.c's sect_attribs.
struct MachoAttr { name: const u8[:], flags: i64 }

let macho_attrs: const MachoAttr[9] = [
    MachoAttr { "data", S_REGULAR }, MachoAttr { "code", MACHO_CODE },
    MachoAttr { "mixed", S_REGULAR | S_ATTR_SOME_INSTRUCTIONS }, MachoAttr { "bss", S_ZEROFILL },
    MachoAttr { "zerofill", S_ZEROFILL }, MachoAttr { "no_dead_strip", MACHO_TYPE_MASK | S_ATTR_NO_DEAD_STRIP },
    MachoAttr { "live_support", MACHO_TYPE_MASK | S_ATTR_LIVE_SUPPORT },
    MachoAttr { "strip_static_syms", MACHO_TYPE_MASK | S_ATTR_STRIP_STATIC_SYMS },
    MachoAttr { "debug", MACHO_TYPE_MASK | S_ATTR_DEBUG },
];

// ELF's section types and flags.
let SHT_PROGBITS = 1;
let SHT_NOTE = 7;
let SHT_NOBITS = 8;
let SHT_INIT_ARRAY = 14;
let SHT_FINI_ARRAY = 15;
let SHT_PREINIT_ARRAY = 16;
let SHF_WRITE = 1;
let SHF_ALLOC = 2;
let SHF_EXECINSTR = 4;
let SHF_MERGE = 0x10;
let SHF_STRINGS = 0x20;
let SHF_TLS = 0x400;

// COFF's section flags, and nasm's defaults (outcoff.c's, for win32 and
// win64): the alignment in bits 20-23 (log2 + 1).
let SCN_CNT_CODE = 0x20;
let SCN_CNT_INITIALIZED_DATA = 0x40;
let SCN_CNT_UNINITIALIZED_DATA = 0x80;
let SCN_LNK_INFO = 0x200;
let SCN_LNK_REMOVE = 0x800;
let SCN_ALIGN_MASK = 0x00F00000;
let SCN_MEM_EXECUTE = 0x20000000;
let SCN_MEM_READ = 0x40000000;
let SCN_MEM_WRITE = 0x80000000;
let COFF_TEXT_FLAGS = 0x60500020;   // code, 16-byte aligned, execute, read
let COFF_DATA_FLAGS = 0xC0300040;   // initialized data, 4, read, write
let COFF_BSS_FLAGS = 0xC0300080;    // uninitialized data, 4, read, write
let COFF_RDATA_FLAGS = 0x40400040;  // initialized data, 8, read
let COFF_PDATA_FLAGS = 0x40300040;  // initialized data, 4, read
let COFF_XDATA_FLAGS = 0x40400040;  // initialized data, 8, read
let COFF_INFO_FLAGS = 0x00100A00;   // 1, info, remove
let COFF_MAX_ALIGN = 8192;

// coff_default_flags is nasm's flags for a COFF section of a name.
fn coff_default_flags(p: const Prog&, name: const u8[:]) -> i64 {
    if name == ".data" { return COFF_DATA_FLAGS; }
    if name == ".rdata" { return COFF_RDATA_FLAGS; }
    if name == ".bss" { return COFF_BSS_FLAGS; }
    if p.format == FMT_WIN64 && name == ".pdata" { return COFF_PDATA_FLAGS; }
    if p.format == FMT_WIN64 && name == ".xdata" { return COFF_XDATA_FLAGS; }
    return COFF_TEXT_FLAGS;
}

// coff_align_flags is COFF's alignment bits for n bytes (a power of two).
fn coff_align_flags(n: i64) -> i64 {
    var l = 0;
    while (1 << l) < n { l++; }
    return (l + 1) << 20;
}

// The flat binary's section flags (outbin.c's).
let BF_TYPE = 1;       // progbits or nobits given
let BF_START = 2;
let BF_VSTART = 4;
let BF_ALIGN = 8;
let BF_VALIGN = 16;
let BF_FOLLOWS = 32;
let BF_VFOLLOWS = 64;

// A Section is one of a program's sections.
struct Section {
    name:     const u8[:] = "",
    nobits:   bool        = false,
    stype:    i64         = SHT_PROGBITS, // ELF's type
    flags:    i64         = 0,            // ELF's flags
    align:    i64         = 0,            // ELF's alignment; the flat binary's (align=, sectalign)
    entsize:  i64         = 0,
    declared: i64         = -1,  // when a directive first named it (in order), -1 for the default .text that none did
    used:     bool        = false, // the default .text: something went into it
    len:      i64         = 0,   // its length so far in the pass
    // The flat binary's attributes, and the section created before it.
    bflags:   i64         = 0,
    bstart:   i64         = 0,
    bvstart:  i64         = 0,
    bvalign:  i64         = 0,
    follows:  const u8[:] = "",
    vfollows: const u8[:] = "",
    prev:     i64         = -1,
    // Where the flat binary puts it: its start in the file's addresses, and
    // the address its labels have (vstart).
    start:    i64         = 0,
    vstart:   i64         = 0,
    // COFF's flags (with the default alignment), the alignment a directive
    // gave (bytes, 0 for the default), sectalign's, and the pass that last
    // named it.
    cflags:   i64         = 0,
    calign:   i64         = 0,
    csalign:  i64         = 0,
    cseen:    i64         = 0,
    // Mach-O's: the section's name is "SEGMENT,SECTION" (mseg and msect,
    // views of it); its type and attributes, its alignment (the power of
    // two, -1 for none given), and whether a directive named it by its
    // Mach-O name (which keeps .rodata's __DATA,__const in its segment).
    mseg:     const u8[:] = "",
    msect:    const u8[:] = "",
    mflags:   i64         = 0,
    malign:   i64         = -1,
    mby_name: bool        = false,
}

// An ElfKnown is a section ELF knows by name: its type, flags, alignment.
struct ElfKnown { name: const u8[:], stype: i64, flags: i64, align: i64 }

let elf_known: const ElfKnown[14] = [
    ElfKnown { ".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 16 },
    ElfKnown { ".rodata", SHT_PROGBITS, SHF_ALLOC, 4 },
    ElfKnown { ".lrodata", SHT_PROGBITS, SHF_ALLOC, 4 },
    ElfKnown { ".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 4 },
    ElfKnown { ".ldata", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 4 },
    ElfKnown { ".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 4 },
    ElfKnown { ".lbss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 4 },
    ElfKnown { ".tdata", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE | SHF_TLS, 4 },
    ElfKnown { ".tbss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE | SHF_TLS, 4 },
    ElfKnown { ".comment", SHT_PROGBITS, 0, 1 },
    ElfKnown { ".preinit_array", SHT_PREINIT_ARRAY, SHF_ALLOC, 8 },
    ElfKnown { ".init_array", SHT_INIT_ARRAY, SHF_ALLOC, 8 },
    ElfKnown { ".fini_array", SHT_FINI_ARRAY, SHF_ALLOC, 8 },
    ElfKnown { ".note", SHT_NOTE, 0, 4 },
];

// elf_known_of is the known section of a name: its type, flags and
// alignment; any other name is a progbits section, allocated, aligned to 1.
fn elf_known_of(name: const u8[:]) -> i64, i64, i64 {
    for &k in elf_known {
        if k.name == name { return k.stype, k.flags, k.align; }
    }
    return SHT_PROGBITS, SHF_ALLOC, 1;
}

// is_power2 reports whether n is a power of two.
fn is_power2(n: i64) -> bool { n > 0 && n & (n - 1) == 0 }

// ElfAttrs are a section directive's ELF attributes, as nasm's
// elf_section_attrib reads them: the flags set and cleared, the type, the
// alignment (1 when attributes are given without one, as nasm has it) and
// the entry size; given: whether there were any.
struct ElfAttrs { fand: i64 = 0, forr: i64 = 0, stype: i64 = 0, align: i64 = 0, entsize: i64 = 0, given: bool = false }

// elf_attrs reads a section directive's attributes for ELF: an error or "".
fn elf_attrs(a: ElfAttrs&, text: const u8[:]) -> u8[>..] {
    let t = trim_space(text);
    if t.len == 0 { return ""; }
    a.given = true;
    var align = 0;
    var xalign = 0;
    for w0 in fields(t) {
        let w = w0;
        let eq = index_byte(w, '=');
        let opt = if eq >= 0 { w[..eq] } else { w };
        let val = if eq >= 0 { w[eq + 1..] } else { w[w.len..] };
        let o = str_lower(opt);
        if o == "align" {
            if val.len == 0 { return "section align without value specified"; }
            let n, ok = attr_number(val);
            if !ok { return str("invalid section alignment ", quoted(val)); }
            if n != 0 && !is_power2(n) { return str("section alignment ", n, " is not a power of two"); }
            if n > align { align = n; }
        } else if o == "alloc" { a.fand |= SHF_ALLOC; a.forr |= SHF_ALLOC; }
        else if o == "noalloc" { a.fand |= SHF_ALLOC; a.forr &= ~SHF_ALLOC; }
        else if o == "exec" { a.fand |= SHF_EXECINSTR; a.forr |= SHF_EXECINSTR; }
        else if o == "noexec" { a.fand |= SHF_EXECINSTR; a.forr &= ~SHF_EXECINSTR; }
        else if o == "write" { a.fand |= SHF_WRITE; a.forr |= SHF_WRITE; }
        else if o == "nowrite" || o == "readonly" { a.fand |= SHF_WRITE; a.forr &= ~SHF_WRITE; }
        else if o == "tls" { a.fand |= SHF_TLS; a.forr |= SHF_TLS; }
        else if o == "notls" { a.fand |= SHF_TLS; a.forr &= ~SHF_TLS; }
        else if o == "merge" { a.fand |= SHF_MERGE; a.forr |= SHF_MERGE; }
        else if o == "nomerge" { a.fand |= SHF_MERGE; a.forr &= ~SHF_MERGE; }
        else if o == "strings" { a.fand |= SHF_STRINGS; a.forr |= SHF_STRINGS; }
        else if o == "nostrings" { a.fand |= SHF_STRINGS; a.forr &= ~SHF_STRINGS; }
        else if o == "progbits" { a.stype = SHT_PROGBITS; }
        else if o == "nobits" { a.stype = SHT_NOBITS; }
        else if o == "note" { a.stype = SHT_NOTE; }
        else if o == "preinit_array" { a.stype = SHT_PREINIT_ARRAY; }
        else if o == "init_array" { a.stype = SHT_INIT_ARRAY; }
        else if o == "fini_array" { a.stype = SHT_FINI_ARRAY; }
        else {
            // An entry size: a size word, times a count ("dword*2").
            let star = index_byte(o, '*');
            let unit: const u8[:] = if star >= 0 { o[..star] } else { o };
            var mult = 1;
            if star >= 0 {
                let m, ok = attr_number(o[star + 1..]);
                if ok { mult = m; }
            }
            var bytes = 0;
            var ualign = 0;
            if unit == "byte" { bytes = 1; ualign = 1; }
            else if unit == "word" { bytes = 2; ualign = 2; }
            else if unit == "dword" { bytes = 4; ualign = 4; }
            else if unit == "qword" { bytes = 8; ualign = 8; }
            else if unit == "tword" || unit == "tbyte" { bytes = 10; ualign = 2; }
            else if unit == "oword" || unit == "xword" { bytes = 16; ualign = 16; }
            else if unit == "yword" { bytes = 32; ualign = 32; }
            else if unit == "zword" { bytes = 64; ualign = 64; }
            else if unit == "pointer" { bytes = 8; ualign = 8; }
            if bytes > 0 {
                a.entsize = bytes * mult;
                xalign = ualign;
            }
            // nasm warns of an unknown attribute and ignores it.
        }
    }
    if a.stype == SHT_PREINIT_ARRAY || a.stype == SHT_INIT_ARRAY || a.stype == SHT_FINI_ARRAY {
        if xalign == 0 { xalign = 8; }
        if a.entsize == 0 { a.entsize = 8; }
    }
    if align == 0 { align = xalign; }
    if align == 0 { align = 1; }
    a.align = align;
    return "";
}

// attr_number reads a number as nasm writes one: false for anything else.
fn attr_number(s: const u8[:]) -> i64, bool {
    var sc = scanner(s);
    if sc.tok.kind != TK_NUM { return 0, false; }
    let n = sc.tok.num;
    scan(sc);
    return n, sc.tok.kind == TK_EOS;
}

// new_section adds a section of a name to a program, as its output format
// creates one: the index.
fn new_section(p: Prog&, name: const u8[:]) -> i64 {
    let n0 = p.names.len;
    p.names.append(name);
    var s = Section { name: p.names[n0..], prev: p.secs.len - 1, .. };
    if p.format == FMT_ELF64 {
        let t, f, a = elf_known_of(name);
        s.stype = t;
        s.flags = f;
        s.align = a;
        s.nobits = t == SHT_NOBITS;
    } else if p.format == FMT_WIN64 || p.format == FMT_WIN32 {
        s.cflags = coff_default_flags(p, name);
        s.nobits = s.cflags == COFF_BSS_FLAGS;
    } else if p.format == FMT_MACHO64 {
        // name is "SEGMENT,SECTION"; the flags are those of the section's
        // name, as nasm's known sections give them.
        let c = index_byte(s.name, ',');
        s.mseg = s.name[..c];
        s.msect = s.name[c + 1..];
        s.mflags = macho_flags_of(s.msect);
        s.nobits = s.mflags & 0xFF == S_ZEROFILL;
    } else if p.format == FMT_BIN {
        // .text and .data are progbits, .bss nobits after the last progbits
        // section; any other progbits unless it says nobits.
        if name == ".bss" {
            s.nobits = true;
            s.bflags = BF_TYPE;
            s.prev = -1;
        } else if name == ".text" || name == ".data" {
            s.bflags = BF_TYPE;
        }
    }
    p.secs.push(s);
    return p.secs.len - 1;
}

// find_section is the index of a section of a name, or -1.
fn find_section(p: const Prog&, name: const u8[:]) -> i64 {
    for &s, i in p.secs {
        if s.name == name { return i; }
    }
    return -1;
}

// coff_info_section is the section a COFF directive makes for itself
// (.drectve, .sxdata), made now with flags if new: its index.
fn coff_info_section(p: Prog&, name: const u8[:], flags: i64) -> i64 {
    var k = find_section(p, name);
    if k < 0 {
        k = new_section(p, name);
        p.secs[k].cflags = flags;
        p.secs[k].nobits = false;
    }
    if p.secs[k].declared < 0 {
        p.secs[k].declared = p.ndeclared;
        p.ndeclared++;
    }
    return k;
}

// section_align raises the current section's alignment to n (a power of
// two), as nasm's sectalign does.
fn section_align(p: Prog&, n: i64) {
    if p.in_abs || !is_power2(n) { return; }
    let s .= p.secs[p.cur_sec];
    if p.format == FMT_WIN64 || p.format == FMT_WIN32 {
        let a = if n > COFF_MAX_ALIGN { COFF_MAX_ALIGN } else { n };
        if a > s.csalign { s.csalign = a; }
        return;
    }
    if p.format == FMT_MACHO64 {
        // (nasm's macho_sectalign takes the power of two of a 32-bit value.)
        if n > 0xFFFFFFFF { return; }
        let l = log2_of(n);
        if l > s.malign { s.malign = l; }
        return;
    }
    if n > s.align { s.align = n; }
    s.bflags |= BF_ALIGN;
}

// log2_of is the power of two n is (n a power of two).
fn log2_of(n: i64) -> i64 {
    var l = 0;
    while l < 63 && (1 << l) < n { l++; }
    return l;
}

// section_directive switches to a section, created if new, with the
// attributes after its name: an error or "".
fn section_directive(p: Prog&, syms: SymTab&, arg: const u8[:]) -> u8[>..] {
    let t = trim_space(arg);
    var e = 0;
    while e < t.len && t[e] != ' ' && t[e] != '\t' { e++; }
    let name = t[..e];
    let attrs = trim_space(t[e..]);
    if name.len == 0 { return "section name expected"; }
    if p.format == FMT_MACHO64 { return macho_section_directive(p, name, attrs); }
    var k = find_section(p, name);
    // The default .text is created, for an object, by the first directive
    // that names it (nasm makes it only when the last pass needs it).
    let fresh = k < 0 || (k == 0 && p.secs[0].declared < 0);
    if k < 0 { k = new_section(p, name); }
    if p.secs[k].declared < 0 {
        p.secs[k].declared = p.ndeclared;
        p.ndeclared++;
    }
    // (The section being left keeps its length; this one's is current.)
    p.secs[p.cur_sec].len = p.cur_len;
    p.secs[p.cur_sec].used = p.secs[p.cur_sec].used || p.cur_used;
    p.cur_sec = k;
    p.cur_len = p.secs[k].len;
    p.cur_used = p.secs[k].used;
    p.in_abs = false;
    if p.format == FMT_WIN64 || p.format == FMT_WIN32 {
        // nasm's coff_section_names: code (or text), data, rdata, bss, info,
        // align=N; flags only when the section is new, then the larger
        // alignment.
        var flags = 0;
        var align = 0;
        for w in fields(attrs) {
            let lw = str_lower(w);
            if lw == "code" || lw == "text" { flags = COFF_TEXT_FLAGS; }
            else if lw == "data" { flags = COFF_DATA_FLAGS; }
            else if lw == "rdata" { flags = COFF_RDATA_FLAGS; }
            else if lw == "bss" { flags = COFF_BSS_FLAGS; }
            else if lw == "info" { flags = COFF_INFO_FLAGS; }
            else if has_prefix(lw, "align=") {
                let v = w[6..];
                var digits = v.len > 0;
                for c in v { if c < '0' || c > '9' { digits = false; } }
                if !digits { return "argument to `align' is not numeric"; }
                var n: i64 = 0;
                for c in v { if n < (1 << 40) { n = n * 10 + (c - '0'); } }
                if n != 0 && !is_power2(n) { return "argument to `align' is not a power of two"; }
                if n > COFF_MAX_ALIGN { return str("maximum alignment in COFF is ", COFF_MAX_ALIGN, " bytes"); }
                align = n;
            } else if has_prefix(lw, "comdat=") {
                return "COMDAT sections are not supported";
            }
        }
        let s .= p.secs[k];
        if fresh {
            s.cflags = if flags != 0 { flags } else { coff_default_flags(p, name) };
            s.nobits = s.cflags == COFF_BSS_FLAGS;
            s.calign = align;
        } else {
            if flags != 0 && (flags ^ s.cflags) & ~SCN_ALIGN_MASK != 0 && s.cseen == p.pass {
                note_parse_warn(str("section attributes changed on redeclaration of section `", name, "' [-w+other]"));
            }
            if align > s.calign { s.calign = align; }
        }
        s.cseen = p.pass;
        return "";
    }
    if p.format == FMT_ELF64 {
        if name == ".shstrtab" || name == ".strtab" || name == ".symtab" || name == ".symtab_shndx" {
            return str("attempt to redefine reserved section name ", quoted(name));
        }
        var a = ElfAttrs { .. };
        let err = elf_attrs(a, attrs);
        if err.len > 0 { return err; }
        let s .= p.secs[k];
        if fresh {
            if a.stype != 0 { s.stype = a.stype; }
            s.flags = (s.flags & ~a.fand) | a.forr;
            if a.given { s.align = a.align; }
            s.entsize = a.entsize;
            s.nobits = s.stype == SHT_NOBITS;
        } else {
            if a.align > s.align { s.align = a.align; }
            if a.entsize != 0 && s.entsize == 0 { s.entsize = a.entsize; }
        }
        if a.forr & SHF_MERGE != 0 && s.entsize == 0 {
            if s.flags & SHF_STRINGS == 0 { return "section attribute merge specified without an entry size or `strings'"; }
            s.entsize = 1;
        }
        return "";
    }
    if p.format == FMT_BIN { return bin_attrs(p, syms, k, attrs); }
    return "";
}

// macho_section_directive switches to a Mach-O section, as nasm's
// macho_section: named "SEGMENT,SECTION" (its flags those of the section's
// name, nasm's known sections) or by one of nasm's names (.text, .data,
// .rodata, .bss and the DWARF ones), created if new; then the attributes:
// align=N, a type (data, code, mixed, bss, zerofill), which may change only
// when the section is new, and the attributes no_dead_strip, live_support,
// strip_static_syms and debug. An error or "".
fn macho_section_directive(p: Prog&, name: const u8[:], attrs: const u8[:]) -> u8[>..] {
    var key: u8[>..] = [];
    var by_name = false;
    let comma = index_byte(name, ',');
    if comma >= 0 {
        let seg = name[..comma];
        let sect = name[comma + 1..];
        if seg.len == 0 { return "empty segment name"; }
        if seg.len > 16 { return str("segment name ", seg, " too long"); }
        if sect.len == 0 { return "empty section name"; }
        if sect.len > 16 { return str("section name ", sect, " too long"); }
        format(key, seg, ",", sect);
        by_name = true;
    } else {
        var found = false;
        for &k in macho_known {
            if k.name == name {
                format(key, k.seg, ",", k.sect);
                found = true;
                break;
            }
        }
        if !found { return str("unknown section name ", name); }
    }
    var k = find_section(p, key);
    let fresh = k < 0;
    if fresh { k = new_section(p, key); }
    if p.secs[k].declared < 0 {
        p.secs[k].declared = p.ndeclared;
        p.ndeclared++;
    }
    // (The section being left keeps its length; this one's is current.)
    p.secs[p.cur_sec].len = p.cur_len;
    p.secs[p.cur_sec].used = p.secs[p.cur_sec].used || p.cur_used;
    p.cur_sec = k;
    p.cur_len = p.secs[k].len;
    p.cur_used = p.secs[k].used;
    p.in_abs = false;
    let s .= p.secs[k];
    s.mby_name = s.mby_name || by_name;
    // The attributes: the type the last one gives (MACHO_TYPE_MASK, all
    // set, for none) and the attributes they add.
    var flags = MACHO_TYPE_MASK;
    var i = 0;
    while i < attrs.len {
        while i < attrs.len && (attrs[i] == ' ' || attrs[i] == '\t') { i++; }
        if i >= attrs.len { break; }
        var j = i;
        while j < attrs.len && attrs[j] != ' ' && attrs[j] != '\t' { j++; }
        let w = attrs[i..j];
        i = j;
        if w.len >= 6 && equal_fold(w[..6], "align=") {
            // A number as C's strtoul reads one (decimal, 0x hexadecimal, 0
            // octal), of 32 bits, a power of two.
            let n, ok = c_number(w[6..]);
            if !ok { return str("unknown or missing alignment value \"", w[6..], "\" specified for section \"", name, "\""); }
            let v = n & 0xFFFFFFFF;
            if v & (v - 1) != 0 { return str("alignment of ", v, " (for section \"", name, "\") is not a power of two"); }
            let l = if v == 0 { 0 } else { log2_of(v) };
            if l > s.malign { s.malign = l; }
            continue;
        }
        var known = false;
        for &a in macho_attrs {
            if equal_fold(a.name, w) {
                if a.flags & MACHO_TYPE_MASK != MACHO_TYPE_MASK { flags = (flags & ~MACHO_TYPE_MASK) | (a.flags & MACHO_TYPE_MASK); }
                flags |= a.flags & ~MACHO_TYPE_MASK;
                known = true;
                break;
            }
        }
        if !known { return str("unknown section attribute ", w, " for section ", name); }
    }
    if flags & MACHO_TYPE_MASK != MACHO_TYPE_MASK {
        if !fresh && (s.mflags ^ flags) & MACHO_TYPE_MASK != 0 { return str("inconsistent section attributes for section ", name); }
        s.mflags = (s.mflags & ~MACHO_TYPE_MASK) | flags;
    } else {
        s.mflags |= flags & ~MACHO_TYPE_MASK;
    }
    s.nobits = s.mflags & 0xFF == S_ZEROFILL;
    return "";
}

// c_number reads a number as C's strtoul with base 0 does (decimal, 0x
// hexadecimal, 0 octal), the whole text (nothing is 0): false for
// anything else.
fn c_number(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, true; }
    var base = 10;
    var i = 0;
    if s.len > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') { base = 16; i = 2; }
    else if s[0] == '0' { base = 8; }
    var n: u64 = 0;
    while i < s.len {
        let c = lower_byte(s[i]);
        var d = 99;
        if c >= '0' && c <= '9' { d = c as i64 - '0'; }
        else if c >= 'a' && c <= 'f' { d = c as i64 - 'a' + 10; }
        if d >= base { return 0, false; }
        n = n * (base as u64) + (d as u64);
        i++;
    }
    return n as! i64, true;
}

// bin_attrs reads a section directive's attributes for the flat binary, as
// nasm's bin_assign_attributes: an error or "".
fn bin_attrs(p: Prog&, syms: SymTab&, k: i64, attrs: const u8[:]) -> u8[>..] {
    let s .= p.secs[k];
    var i = 0;
    while i < attrs.len {
        while i < attrs.len && (attrs[i] == ' ' || attrs[i] == '\t') { i++; }
        if i >= attrs.len { break; }
        var j = i;
        while j < attrs.len && attrs[j] != ' ' && attrs[j] != '\t' && attrs[j] != '=' { j++; }
        let w = str_lower(attrs[i..j]);
        if j < attrs.len && attrs[j] == '=' {
            // A value: a word, or a parenthesized expression.
            var v0 = j + 1;
            var v1 = v0;
            if v1 < attrs.len && attrs[v1] == '(' {
                var depth = 0;
                while v1 < attrs.len {
                    if attrs[v1] == '(' { depth++; } else if attrs[v1] == ')' { depth--; if depth == 0 { v1++; break; } }
                    v1++;
                }
            } else {
                while v1 < attrs.len && attrs[v1] != ' ' && attrs[v1] != '\t' { v1++; }
            }
            let val = attrs[v0..v1];
            i = v1;
            if w == "follows" || w == "vfollows" {
                return str("the ", w, "= section attribute is not supported");
            }
            let ctx = EvalCtx { syms: syms, critical: true, .. };
            let v, fwd, err = eval_text(val, ctx);
            if err.len > 0 { return err; }
            if !is_simple(v) { return "section attribute value must be a critical expression"; }
            let n = v.num;
            if w == "align" {
                if !is_power2(n) { return "argument to `align' is not a power of two"; }
                if s.bflags & BF_START != 0 && s.bstart & (n - 1) != 0 { return "`align' value conflicts with section start address"; }
                if s.bflags & BF_ALIGN == 0 || n > s.align { s.align = n; }
                s.bflags |= BF_ALIGN;
            } else if w == "valign" {
                if !is_power2(n) { return "argument to `valign' is not a power of two"; }
                if s.bflags & BF_VALIGN == 0 || n > s.bvalign { s.bvalign = n; }
                s.bflags |= BF_VALIGN;
            } else if w == "start" {
                if s.bflags & BF_START != 0 && n != s.bstart { return "section start address redefined"; }
                s.bstart = n;
                s.bflags |= BF_START;
                s.bflags &= ~BF_ALIGN;
            } else if w == "vstart" {
                if s.bflags & BF_VSTART != 0 && n != s.bvstart { return "section virtual start address (vstart) redefined"; }
                s.bvstart = n;
                s.bflags |= BF_VSTART;
                s.bflags &= ~BF_VALIGN;
            }
            // nasm ignores any other attribute, with a warning.
            continue;
        }
        i = j;
        if w == "nobits" {
            if s.bflags & BF_TYPE != 0 && !s.nobits { return "attempt to change section type from progbits to nobits"; }
            s.nobits = true;
            s.bflags |= BF_TYPE;
        } else if w == "progbits" {
            if s.bflags & BF_TYPE != 0 && s.nobits { return "attempt to change section type from nobits to progbits"; }
            s.nobits = false;
            s.bflags |= BF_TYPE;
        }
    }
    return "";
}

// align_up rounds n up to a multiple of a (a power of two, or 0 or 1 for
// none).
fn align_up(n: i64, a: i64) -> i64 {
    if a <= 1 { return n; }
    return (n + a - 1) & ~(a - 1);
}

// bin_layout places a flat binary's sections, as nasm's bin_cleanup does:
// the progbits sections in their order (a section with start= takes its
// place by its address, with the ones after it), the first at the origin,
// each other after the one before, aligned (to 4 unless align= or align
// said otherwise); the nobits sections after the section created before
// them (.bss after the last progbits one), aligned (valign, 4).
fn bin_layout(p: Prog&) -> u8[>..] {
    // The progbits sections in output order.
    var order: i64[>..] = [];
    var groups: i64[>..] = []; // group leaders' positions in order
    {
        var plist: i64[>..] = [];
        for &s, i in p.secs { if !s.nobits { plist.push(i); } }
        // Groups: a section with a start, and the ones after it without.
        var g = 0;
        while g < plist.len {
            var e = g + 1;
            while e < plist.len && p.secs[plist[e]].bflags & BF_START == 0 { e++; }
            // Insert the group before the first placed section with a
            // larger start.
            var at = order.len;
            if p.secs[plist[g]].bflags & BF_START != 0 {
                for q, x in order {
                    let sq = p.secs[q];
                    if sq.bflags & BF_START != 0 && p.secs[plist[g]].bstart < sq.bstart { at = x; break; }
                }
            }
            var rest: i64[>..] = [];
            for x in at..order.len { rest.push(order[x]); }
            order.resize(at);
            for x in g..e { order.push(plist[x]); }
            order.append(rest);
            g = e;
        }
    }
    if order.len == 0 { return ""; }
    // The starts.
    let first .= p.secs[order[0]];
    if p.origin_set {
        if first.bflags & BF_START != 0 {
            if first.bstart < p.origin { return str("section ", first.name, " begins before program origin"); }
        } else if first.bflags & BF_ALIGN != 0 {
            first.bstart = align_up(p.origin, first.align);
        } else {
            first.bstart = p.origin;
        }
    } else {
        if first.bflags & BF_START == 0 { first.bstart = p.base; }
        p.origin = first.bstart;
    }
    first.bflags |= BF_START;
    var pend = first.bstart;
    for k in order {
        let s .= p.secs[k];
        if s.bflags & BF_START == 0 {
            if s.bflags & BF_ALIGN == 0 { s.align = 4; }
            s.bstart = align_up(pend, s.align);
        }
        s.start = s.bstart;
        if s.bflags & BF_VSTART != 0 { s.vstart = s.bvstart; }
        else if s.bflags & BF_VALIGN != 0 { s.vstart = align_up(pend, s.bvalign); }
        else { s.vstart = s.start; }
        if s.start < pend { continue; }
        pend = s.start + s.len;
    }
    // The nobits sections, after the section before them.
    let last = order[order.len - 1];
    var done: bool[>..] = [];
    for &s in p.secs { done.push(!s.nobits); }
    for round in p.secs.len + 1 {
        var progress = false;
        for &s, i in p.secs {
            if done[i] { continue; }
            if s.bflags & BF_VSTART != 0 {
                s.vstart = s.bvstart;
            } else {
                let prev = if s.prev < 0 { last } else { s.prev };
                if !done[prev] { continue; }
                let va = if s.bflags & BF_VALIGN != 0 { s.bvalign } else if s.bflags & BF_ALIGN != 0 { s.align } else { 4 };
                s.vstart = align_up(p.secs[prev].vstart + p.secs[prev].len, va);
            }
            s.start = s.vstart;
            done[i] = true;
            progress = true;
        }
        if !progress { break; }
    }
    return "";
}

// section_base is the address a section's labels count from in the flat
// binary: its vstart.
fn section_base(p: const Prog&, seg: i64) -> i64 {
    if seg < 0 || seg >= p.secs.len { return 0; }
    return p.secs[seg].vstart;
}

// build_image lays a flat binary out (bin_layout) and writes it to
// o.image: each progbits section's bytes at its start less the origin,
// zeroes between them, and every fixup filled in.
// image_stmt reports whether a statement's bytes go in the flat image.
fn image_stmt(p: const Prog&, st: const Stmt&) -> bool {
    return st.size > 0 && st.seg >= 0 && st.seg < p.secs.len && !p.secs[st.seg].nobits &&
           (st.kind == ST_INSN || st.kind == ST_DIR);
}

// image_by_runs writes the flat image section by section in the order of
// their places, each section's statements' bytes appended a run at a time
// (statements one after another in the pass's bytes as well as in their
// section: a program of one section is a single run). False, with the
// image unfinished, when the sections overlap or a section's bytes do not
// follow each other.
fn image_by_runs(p: const Prog&, o: Out&) -> bool {
    var order: i64[>..] = [];
    for &s, k in p.secs {
        if !s.nobits && s.len > 0 { order.push(k); }
    }
    sort(order) { a, b => p.secs[a].start < p.secs[b].start };
    if order.len == 1 && p.secs[order[0]].start == p.origin && o.out.len == p.secs[order[0]].len {
        // One section, all the pass's bytes: the image as it is.
        o.image.append(o.out);
        return true;
    }
    for k in order {
        let base = p.secs[k].start - p.origin;
        if base < o.image.len { return false; }
        o.image.push_n(0, base - o.image.len);
        var off = 0;
        var run_a = -1;
        var run_b = -1;
        for &st in p.stmts {
            if st.seg != k || !image_stmt(p, st) { continue; }
            if st.off != off { return false; }
            off += st.size;
            if st.out_at == run_b {
                run_b += st.size;
                continue;
            }
            if run_a >= 0 { o.image.append(o.out[run_a..run_b]); }
            run_a = st.out_at;
            run_b = st.out_at + st.size;
        }
        if run_a >= 0 { o.image.append(o.out[run_a..run_b]); }
        if off != p.secs[k].len { return false; }
    }
    return true;
}

fn build_image(p: Prog&, o: Out&) -> u8[>..] {
    let lerr = bin_layout(p);
    if lerr.len > 0 { return str("asm: ", lerr); }
    var end = p.origin;
    for &s in p.secs {
        if !s.nobits && s.len > 0 && s.start + s.len > end { end = s.start + s.len; }
    }
    if end - p.origin > MAX_OUTPUT { return str("asm: the output exceeds the ", MAX_OUTPUT, "-byte limit"); }
    o.image.clear();
    if !image_by_runs(p, o) {
        // Sections that overlap, or bytes not one after another: byte by
        // byte where each statement puts them.
        o.image.clear();
        o.image.push_n(0, end - p.origin);
        for &st in p.stmts {
            if !image_stmt(p, st) { continue; }
            let at = p.secs[st.seg].start - p.origin + st.off;
            for b in st.size { o.image[at + b] = o.out[st.out_at + b]; }
        }
    }
    if o.image.len < end - p.origin { o.image.push_n(0, end - p.origin - o.image.len); }
    for &f in o.fx {
        if f.wrt != NO_SEG { return "asm: WRT not supported by binary output format"; }
        if f.fseg < 0 || f.fseg >= p.secs.len { continue; }
        var target: i64 = 0;
        if f.seg == NO_SEG {
            target = f.off;
        } else if f.seg >= EXTERN_SEG {
            target = wrap_add(wrap_add(p.origin, EXTERN_STUB_BASE + (f.seg - EXTERN_SEG) * EXTERN_STUB_SIZE), f.off);
        } else {
            target = wrap_add(section_base(p, f.seg), f.off);
        }
        var v = target;
        if f.rel { v = wrap_sub(target, wrap_add(section_base(p, f.fseg), f.end)); }
        let at = p.secs[f.fseg].start - p.origin + f.soff;
        for b in f.size {
            if at + b >= 0 && at + b < o.image.len { o.image[at + b] = (v >> (8 * b)) as! u8; }
        }
    }
    return "";
}
