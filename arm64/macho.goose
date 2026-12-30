// arm64.macho: an assembled program as a Mach-O object for arm64
// (MH_OBJECT, CPU_TYPE_ARM64), as llvm-mc (Apple clang's assembler) lays
// one out and Apple's linker reads it:
//
// - the header, then LC_SEGMENT_64 (one unnamed segment with a header per
//   section), LC_BUILD_VERSION (macOS 11.0 unless .build_version says
//   otherwise), LC_SYMTAB and LC_DYSYMTAB;
// - the sections in the order they were made, the zerofill ones last, each
//   at its alignment in the segment's addresses and at the same place in
//   the file: __TEXT,__text always, the others when they hold bytes or a
//   symbol. GNU's names have places: .text is __TEXT,__text, .data
//   __DATA,__data, .bss __DATA,__bss, .rodata __TEXT,__const (or
//   __DATA,__const when it is relocated); .note.GNU-stack is left out; any
//   other section is named "SEGMENT,SECTION" as Apple's assembler names it,
//   with a type and attributes;
// - the relocations of each section, its last first, as llvm-mc writes
//   them; then the symbol table (the local symbols, then the defined
//   external ones and the undefined ones, each sorted by name) and the
//   string table. The global and undefined symbols take a prefix (Darwin's
//   leading underscore, from the command's --gprefix _).
//
// Every relocation in code names a symbol: the target's own, or for a
// local label the symbol at or before it in its section, its distance
// from it in an ARM64_RELOC_ADDEND before the relocation (an address's
// addend is in the field). bl and b are ARM64_RELOC_BRANCH26; adrp
// ARM64_RELOC_PAGE21 and :lo12: ARM64_RELOC_PAGEOFF12 (the instruction
// says the scale); :got: and :got_lo12: ARM64_RELOC_GOT_LOAD_PAGE21 and
// ARM64_RELOC_GOT_LOAD_PAGEOFF12; an address ARM64_RELOC_UNSIGNED; an
// address less '.' a SUBTRACTOR and UNSIGNED pair. A branch or address
// within its section is resolved here, as llvm-mc resolves it; b.cond, cbz,
// tbz, adr, a literal load and the MOVW operators have no Mach-O
// relocation, and need their target in their own section.

namespace arm64;

import std;

let MH_MAGIC_64_A:  u64 = 0xFEEDFACF;
let CPU_TYPE_ARM64: u64 = 0x0100000C;
let ARM64_RELOC_UNSIGNED = 0;
let ARM64_RELOC_SUBTRACTOR = 1;
let ARM64_RELOC_BRANCH26 = 2;
let ARM64_RELOC_PAGE21 = 3;
let ARM64_RELOC_PAGEOFF12 = 4;
let ARM64_RELOC_GOT_LOAD_PAGE21 = 5;
let ARM64_RELOC_GOT_LOAD_PAGEOFF12 = 6;
let ARM64_RELOC_ADDEND = 10;
let ARM64_RELOC_TLVP_LOAD_PAGE21 = 8;
let ARM64_RELOC_TLVP_LOAD_PAGEOFF12 = 9;
let MH_SUBSECTIONS_VIA_SYMBOLS = 0x2000;
let MACHO_PURE_INSTRUCTIONS = 0x80000000;
let MACHO_SOME_INSTRUCTIONS = 0x400;

// A MachoType and a MachoAttr are a section type's and an attribute's names
// in Apple's assembler, and their bits.
struct MachoName { name: const u8[:], bits: i64 }

let macho_types: const MachoName[18] = [
    MachoName { "regular", 0 }, MachoName { "zerofill", 1 }, MachoName { "cstring_literals", 2 },
    MachoName { "4byte_literals", 3 }, MachoName { "8byte_literals", 4 }, MachoName { "literal_pointers", 5 },
    MachoName { "non_lazy_symbol_pointers", 6 }, MachoName { "lazy_symbol_pointers", 7 },
    MachoName { "mod_init_funcs", 9 }, MachoName { "mod_term_funcs", 10 }, MachoName { "coalesced", 11 },
    MachoName { "interposing", 13 }, MachoName { "16byte_literals", 14 },
    MachoName { "thread_local_regular", 0x11 }, MachoName { "thread_local_zerofill", 0x12 },
    MachoName { "thread_local_variables", 0x13 }, MachoName { "thread_local_variable_pointers", 0x14 },
    MachoName { "thread_local_init_function_pointers", 0x15 },
];

// is_zerofill_type says whether a section type has no bytes in the file:
// zerofill and thread_local_zerofill.
fn is_zerofill_type(t: i64) -> bool { t == 1 || t == 0x12 }

// is_literal_type says whether a section's type has its contents atomized
// by themselves, not by symbols (cstring and the literals, the pointers,
// the initializers): a temporary label there that a relocation names is
// kept in the symbol table, as llvm-mc keeps it.
fn is_literal_type(t: i64) -> bool {
    return t == 2 || t == 3 || t == 4 || t == 5 || t == 6 || t == 7 || t == 9 || t == 10 || t == 13 || t == 14 || t == 0x14;
}

// Whether .subsections_via_symbols was given: the header's
// MH_SUBSECTIONS_VIA_SYMBOLS, and a reference to a symbol in another atom
// of its section is relocated.
var macho_subsections: bool = false;

let macho_attrs_a: const MachoName[7] = [
    MachoName { "pure_instructions", 0x80000000 }, MachoName { "no_toc", 0x40000000 },
    MachoName { "strip_static_syms", 0x20000000 }, MachoName { "no_dead_strip", 0x10000000 },
    MachoName { "live_support", 0x08000000 }, MachoName { "self_modifying_code", 0x04000000 },
    MachoName { "debug", 0x02000000 },
];

// macho_section switches to a section of a Mach-O object, made if new:
// ops are a .section directive's operands ("__TEXT,__cstring,
// cstring_literals", or GNU's ".rodata", "a", ...) or .text's, .data's or
// .bss's name.
fn macho_section(p: Prog&, ops: const u8[:][:]) -> u8[>..] {
    var key:   u8[..40] = [];
    var flags: i64      = 0;
    var rodata = false;
    var drop = false;
    let first = unquote_name(ops[0]);
    let by_name = ops.len >= 2 && first.len > 0 && trim(ops[1]).len > 0 && trim(ops[1])[0] != '"';
    if by_name {
        // SEGMENT, SECTION[, TYPE[, ATTRIBUTES]]
        let seg = trim(ops[0]);
        let sect = trim(ops[1]);
        if seg.len > 16 { return str("segment name ", quoted(seg), " is longer than 16"); }
        if sect.len == 0 || sect.len > 16 { return str("section name ", quoted(sect), " must have 1 to 16 characters"); }
        if ops.len > 4 { return err_text("a section's stub size is not supported"); }
        key.append(seg);
        key.push(',');
        key.append(sect);
        if seg == "__TEXT" && sect == "__text" { flags = MACHO_PURE_INSTRUCTIONS; }
        else if seg == "__DATA" && (sect == "__bss" || sect == "__common") { flags = 1; }
        else if seg == "__DATA" && sect == "__thread_bss" { flags = 0x12; }
        else if seg == "__TEXT" && sect == "__cstring" { flags = 2; }
        if ops.len >= 3 {
            let t = trim(ops[2]);
            var found = false;
            for &m in macho_types {
                if m.name == t { flags = (flags & ~0xFF) | m.bits; found = true; }
            }
            if !found { return str("unknown section type ", quoted(t)); }
        }
        if ops.len >= 4 {
            for a in split(trim(ops[3]), '+') {
                let w = trim(a);
                var found = false;
                for &m in macho_attrs_a {
                    if m.name == w { flags |= m.bits; found = true; }
                }
                if !found { return str("unknown section attribute ", quoted(w)); }
            }
        }
    } else {
        // GNU's names, where clang puts what they hold on Darwin
        let f = if ops.len > 1 { unquote_name(ops[1]) } else { "" };
        var merge = false;
        var strings = false;
        for c in f {
            if c == 'G' || c == '?' { return err_text("a section group (G) has no place in a Mach-O object"); }
            if c == 'M' { merge = true; }
            if c == 'S' { strings = true; }
        }
        var entsize: i64 = 0;
        if merge && ops.len > 3 {
            let v, ok = parse_imm(ops[3]);
            if ok { entsize = v; }
        }
        if first == ".text" || starts_with(first, ".text.") {
            key.append("__TEXT,__text");
            flags = MACHO_PURE_INSTRUCTIONS;
        } else if first == ".data.rel.ro" || starts_with(first, ".data.rel.ro.") {
            key.append("__DATA,__const");
        } else if first == ".data" || starts_with(first, ".data.") {
            key.append("__DATA,__data");
        } else if first == ".bss" || starts_with(first, ".bss.") {
            key.append("__DATA,__bss");
            flags = 1;
        } else if first == ".rodata" || starts_with(first, ".rodata.") || first == ".rodata1" {
            // mergeable strings of bytes are C strings, mergeable 4, 8 and
            // 16-byte constants literals; the rest constants
            if merge && strings && entsize == 1 {
                key.append("__TEXT,__cstring");
                flags = 2;
            } else if merge && !strings && (entsize == 4 || entsize == 8 || entsize == 16) {
                format(key, "__TEXT,__literal", entsize);
                flags = if entsize == 4 { 3 } else if entsize == 8 { 4 } else { 14 };
            } else {
                key.append("__DATA,__const");
                rodata = true;
            }
        } else if first == ".init_array" || starts_with(first, ".init_array.") {
            key.append("__DATA,__mod_init_func");
            flags = 9;
        } else if first == ".fini_array" || starts_with(first, ".fini_array.") {
            key.append("__DATA,__mod_term_func");
            flags = 10;
        } else if first == ".tdata" || starts_with(first, ".tdata.") {
            key.append("__DATA,__thread_data");
            flags = 0x11;
        } else if first == ".tbss" || starts_with(first, ".tbss.") {
            key.append("__DATA,__thread_bss");
            flags = 0x12;
        } else if starts_with(first, ".note") && first.len <= 40 {
            // GNU's notes (.note.GNU-stack): no place in Mach-O; left out.
            key.append(first);
            drop = true;
        } else {
            return str("section ", quoted(first), " has no Mach-O name: name it as Apple's assembler does (.section __DATA,__name)");
        }
    }
    let k0 = find_sect(p, key);
    if k0 >= 0 {
        // A directive naming __DATA,__const itself (or .data.rel.ro) keeps
        // it in __DATA.
        if by_name || !rodata { p.secs[k0].mrodata = false; }
        switch_to(p, k0);
        return err_text("");
    }
    if cur_pass == 2 { return str("internal error: section ", quoted(key), " made in the second pass"); }
    let zerofill = is_zerofill_type(flags & 0xFF);
    let exec = flags & (MACHO_PURE_INSTRUCTIONS | MACHO_SOME_INSTRUCTIONS) != 0;
    let k = new_sect(p, key, if zerofill { SHT_NOBITS } else { SHT_PROGBITS },
                     SHF_ALLOC | (if exec { SHF_EXECINSTR } else { 0 }), 0);
    p.secs[k].mflags = flags;
    if is_literal_type(flags & 0xFF) { sect_bits[k] |= SB_LITERAL; }
    p.secs[k].mrodata = rodata;
    p.secs[k].mdrop = drop;
    switch_to(p, k);
    return err_text("");
}

// macho_build_version reads .build_version PLATFORM, MAJOR, MINOR[,
// UPDATE] [sdk_version MAJOR, MINOR[, UPDATE]], as llvm-mc does: the
// LC_BUILD_VERSION command's platform, minimum OS and SDK.
fn macho_build_version(args: const u8[:]) -> u8[>..] {
    let names: const u8[:][12] = ["macos", "ios", "tvos", "watchos", "bridgeos", "macCatalyst", "iossimulator",
                                  "tvossimulator", "watchossimulator", "driverkit", "xros", "xrsimulator"];
    let a = trim(args);
    var i = 0;
    while i < a.len && is_name_byte(a[i]) { i += 1; }
    var platform = 0;
    for n, k in names { if a[..i] == n { platform = k + 1; } }
    if platform == 0 { return str("unknown platform ", quoted(a[..i])); }
    fn skip() { while i < a.len && is_space(a[i]) { i += 1; } }
    fn version(v: i64&) -> bool {
        var parts: i64[3] = [0, 0, 0];
        let limits: const i64[3] = [65535, 255, 255];
        for k in 3 {
            skip();
            let s0 = i;
            var n: i64 = 0;
            while i < a.len && a[i] >= '0' && a[i] <= '9' {
                if n < 1000000 { n = n * 10 + (a[i] as i64 - '0'); }
                i += 1;
            }
            if i == s0 || n > limits[k] { return false; }
            parts[k] = n;
            skip();
            if k == 0 {
                if i >= a.len || a[i] != ',' { return false; }
            } else if i >= a.len || a[i] != ',' || k == 2 {
                break;
            }
            i += 1;
        }
        v = (parts[0] << 16) | (parts[1] << 8) | parts[2];
        return true;
    }
    skip();
    if i >= a.len || a[i] != ',' { return err_text(".build_version: a version must follow the platform"); }
    i += 1;
    var minos: i64 = 0;
    if !version(minos) { return err_text(".build_version: a version is MAJOR, MINOR[, UPDATE]"); }
    var sdk: i64 = 0;
    skip();
    if i < a.len {
        var j = i;
        while j < a.len && is_name_byte(a[j]) { j += 1; }
        if a[i..j] != "sdk_version" { return str(".build_version: unexpected ", quoted(a[i..])); }
        i = j;
        if !version(sdk) { return err_text(".build_version: an SDK version is MAJOR, MINOR[, UPDATE]"); }
        skip();
        if i < a.len { return str(".build_version: unexpected ", quoted(a[i..])); }
    }
    macho_platform = platform;
    macho_minos = minos;
    macho_sdk = sdk;
    return err_text("");
}

// A MachoSym is a symbol of the table: the program's symbol (-1 for a
// section's ltmp symbol), its name (in a buffer), its type, section number
// (from 1, 0 for none), description, value, its program section and offset
// there (-1 for none), when it was made, and its number in the table and
// its name's place in the string table.
struct MachoSym { sym: i64 = -1, at: i64 = 0, end: i64 = 0, ntype: i64 = 0, sect: i64 = 0, desc: i64 = 0, value: i64 = 0,
                  k: i64 = -1, off: i64 = 0, order: i64 = 0, snum: i64 = 0, strx: i64 = 0 }

// A MachoRel is a relocation entry as written: its place, symbol (a
// MachoSym's index, or a section number when not ext), and the rest of its
// word.
struct MachoRel { sect: i64 = 0, addr: i64 = 0, snum: i64 = 0, pcrel: i64 = 0, length: i64 = 2, ext: i64 = 1, typ: i64 = 0,
                  grp: i64 = 0 }

// A MachoSect is a section of the object: the program's section, its
// names, flags, alignment (the power of two), size, address.
struct MachoSect { k: i64 = 0, seg: const u8[:] = "", sect: const u8[:] = "", flags: i64 = 0, align: i64 = 0, size: i64 = 0,
                   addr: i64 = 0, zerofill: bool = false }

fn name_less_a(a: const u8[:], b: const u8[:]) -> bool {
    var i = 0;
    while i < a.len && i < b.len {
        if a[i] != b[i] { return a[i] < b[i]; }
        i += 1;
    }
    return a.len < b.len;
}

// write_macho writes the Mach-O object of an assembled program, the global
// and undefined symbols' names after prefix.
fn write_macho(p: Prog&, out: u8[>..]&, prefix: const u8[:]) -> u8[>..] {
    // The sections that go into the object, and each one's number.
    var rcount: i64[>..] = [];
    for k in p.secs.len { rcount.push(0); }
    for r in p.relocs { rcount[r.sect] += 1; }
    var has_sym: bool[>..] = [];
    for k in p.secs.len { has_sym.push(false); }
    for s, i in symtab.syms {
        if s.defined && s.sect >= 0 && s.rel_sym < 0 && emits_name(sym_name(i)) { has_sym[s.sect] = true; }
    }
    var text_const = false;
    for k in p.secs.len { if sect_name(p, k) == "__TEXT,__const" { text_const = true; } }
    var ms: MachoSect[>..] = [];
    for zf in 2 {
        for k in p.secs.len {
            let s = p.secs[k];
            if s.mdrop {
                if s.size > 0 || has_sym[k] { return str("section ", quoted(sect_name(p, k)), " has no place in Mach-O, and must stay empty"); }
                continue;
            }
            let zerofill = s.typ == SHT_NOBITS;
            if zerofill != (zf == 1) { continue; }
            if k != 0 && s.size == 0 && !has_sym[k] { continue; }
            let name = sect_name(p, k);
            var c = 0;
            while c < name.len && name[c] != ',' { c += 1; }
            var m = MachoSect { k: k, seg: name[..c], sect: name[c + 1..], flags: s.mflags, align: log2_of(s.align), size: s.size,
                                zerofill: zerofill, .. };
            if s.code { m.flags |= MACHO_SOME_INSTRUCTIONS; }
            if s.mrodata && rcount[k] == 0 && !text_const { m.seg = "__TEXT"; }
            ms.push(m);
        }
    }
    var num: i64[>..] = [];   // per program section, its number in the object (from 1), 0 for none
    for k in p.secs.len { num.push(0); }
    for &m, i in ms { num[m.k] = i + 1; }

    // The layout: each section at its alignment, the zerofill ones last.
    var addr:     i64 = 0;
    var filesize: i64 = 0;
    for &m in ms {
        addr = align_up(addr, 1 << m.align);
        m.addr = addr;
        addr += m.size;
        if !m.zerofill { filesize = addr; }
    }
    let vmsize = addr;

    // The symbols: the local ones in the order they were made, then the
    // defined external ones and the undefined ones, by name. Each section
    // has a local ltmpN at its start (N its number less one), made with the
    // section, as llvm-mc makes them: a relocation of a place before any
    // other symbol of its section names it.
    var names:  u8[>..]       = [];
    var syms:   MachoSym[>..] = [];
    var of_sym: i64[>..]      = []; // per program symbol, its MachoSym, -1 for none
    // the temporary labels a relocation names (in a literal section), kept
    var kept: bool[>..] = [];
    for i in symtab.syms.len { kept.push(false); }
    for r in p.relocs { if r.sym >= 0 && !emits_name(sym_name(r.sym)) { kept[r.sym] = true; } }
    var order: i64[>..] = [];
    for i in symtab.syms.len { order.push(i); of_sym.push(-1); }
    sort(order) { a, b => symtab.syms[a].order < symtab.syms[b].order };
    var nltmp = 0;
    for &m, i in ms {
        // llvm-mc's own symbol at the start of __debug_info, __debug_abbrev
        // and __debug_line stands for an ltmp, and is not in the table
        if p.secs[m.k].mbegin { continue; }
        var t = MachoSym { at: names.len, ntype: 0xE, sect: i + 1, value: m.addr, k: m.k, off: 0, order: p.secs[m.k].order, .. };
        format(names, "ltmp", nltmp);
        nltmp += 1;
        t.end = names.len;
        syms.push(t);
    }
    for i in order {
        let s = symtab.syms[i];
        let name = sym_name(i);
        if !emits_name(name) && !kept[i] { continue; }
        let ext = s.global || s.weak || !s.defined;
        if s.defined && s.sect < 0 && s.sect != SECT_ABS { continue; } // set relative to an undefined symbol: not written
        if s.defined && s.rel_sym >= 0 { continue; }
        if !s.defined && !s.global && !s.weak && !s.used { continue; }
        var m = MachoSym { sym: i, at: names.len, order: s.order, .. };
        if ext { names.append(prefix); }
        // (a kept .L label is Darwin's L one)
        names.append(if kept[i] && name.len > 1 && name[0] == '.' { name[1..] } else { name });
        m.end = names.len;
        if s.defined {
            if s.sect == SECT_ABS {
                m.ntype = 2;          // N_ABS
                m.value = s.value;
                m.desc = 0x20;        // N_NO_DEAD_STRIP, as llvm-mc gives a constant
            } else {
                if num[s.sect] == 0 { return str("symbol ", quoted(name), " is in a section Mach-O leaves out"); }
                m.ntype = 0xE;        // N_SECT
                m.sect = num[s.sect];
                m.value = ms[num[s.sect] - 1].addr + s.value;
                m.k = s.sect;
                m.off = s.value;
            }
            if ext { m.ntype |= 1; }
            if ext && s.vis == 2 { m.ntype |= 0x10; }   // .hidden: a private external
            if s.weak { m.desc = 0x80; }                // N_WEAK_DEF
            if s.nodead { m.desc |= 0x20; }             // N_NO_DEAD_STRIP
        } else {
            m.ntype = 1;              // N_UNDF, N_EXT
            if s.weak { m.desc = 0x40; }                // N_WEAK_REF
            if s.common {
                // a common symbol: its size, and its alignment's power of two
                m.value = s.size;
                if s.value > 1 { m.desc = log2_of(s.value) << 8; }
            }
        }
        of_sym[i] = syms.len;
        syms.push(m);
    }
    var table:  i64[>..] = [];
    var extdef: i64[>..] = [];
    var undef:  i64[>..] = [];
    for &m, i in syms {
        if m.ntype & 1 == 0 { table.push(i); }
        else if m.ntype & 0xE != 0 { extdef.push(i); }
        else { undef.push(i); }
    }
    sort(table) { a, b => syms[a].order < syms[b].order || (syms[a].order == syms[b].order && a < b) };
    let nlocal = table.len;
    sort(extdef) { a, b => name_less_a(names[syms[a].at..syms[a].end], names[syms[b].at..syms[b].end]) };
    sort(undef) { a, b => name_less_a(names[syms[a].at..syms[a].end], names[syms[b].at..syms[b].end]) };
    table.append(extdef);
    table.append(undef);
    for j, n in table { syms[j].snum = n; }
    var strtab: u8[>..] = [];
    strtab.push(0);
    for j in table {
        syms[j].strx = strtab.len;
        strtab.append(names[syms[j].at..syms[j].end]);
        strtab.push(0);
    }
    while strtab.len % 8 != 0 { strtab.push(0); }

    // The sections' bytes, and the relocations.
    var image: u8[>..] = [];
    for i in filesize { image.push(0); }
    for &m in ms {
        if m.zerofill { continue; }
        let s = p.secs[m.k];
        for b in s.size { image[m.addr + b] = p.image[s.start + b]; }
    }
    // atom finds the symbol of the table at or before an offset of a
    // section: the last such by place, the latest made of those at one
    // place (a label before its section's ltmp); -1 for none.
    fn atom(k: i64, off: i64) -> i64 {
        var best = -1;
        for &m, j in syms {
            if m.k != k || m.off > off { continue; }
            if best < 0 || m.off > syms[best].off || (m.off == syms[best].off && m.order > syms[best].order) { best = j; }
        }
        return best;
    }
    var rels: MachoRel[>..] = [];
    var grp = 0;   // the program's relocation each entry is for (a pair is one's)
    for r in p.relocs {
        grp += 1;
        let k = r.sect;
        if num[k] == 0 { return str("a relocation in ", quoted(sect_name(p, k)), ", which Mach-O leaves out"); }
        let at = ms[num[k] - 1].addr + r.off;
        // The target: a symbol of the table and the addend from it; or a
        // place in a section without a symbol before it (an address only).
        var target = -1;
        var addend: i64 = r.addend;
        if r.sym >= 0 {
            target = of_sym[r.sym];
            if target < 0 { return str("a relocation against ", quoted(sym_name(r.sym)), ", which is not in the symbol table"); }
        } else if r.typ == R_MACHO_SECT64 {
            target = -1;
        } else if r.tsect >= 0 {
            target = atom(r.tsect, r.addend);
            if target >= 0 { addend = r.addend - syms[target].off; }
        } else {
            return err_text("a relocation against an absolute value");
        }
        let t = r.typ;
        var typ = -1;
        var pcrel = 0;
        var length = 2;
        if t == R_AARCH64_CALL26 || t == R_AARCH64_JUMP26 { typ = ARM64_RELOC_BRANCH26; pcrel = 1; }
        else if t == R_AARCH64_ADR_PREL_PG_HI21 { typ = ARM64_RELOC_PAGE21; pcrel = 1; }
        else if t == R_AARCH64_ADD_ABS_LO12_NC || t == R_AARCH64_LDST8_ABS_LO12_NC || t == R_AARCH64_LDST16_ABS_LO12_NC ||
                t == R_AARCH64_LDST32_ABS_LO12_NC || t == R_AARCH64_LDST64_ABS_LO12_NC || t == R_AARCH64_LDST128_ABS_LO12_NC {
            typ = ARM64_RELOC_PAGEOFF12;
        }
        else if t == R_AARCH64_ADR_GOT_PAGE { typ = ARM64_RELOC_GOT_LOAD_PAGE21; pcrel = 1; }
        else if t == R_AARCH64_LD64_GOT_LO12_NC { typ = ARM64_RELOC_GOT_LOAD_PAGEOFF12; }
        else if t == R_MACHO_TLVP_PAGE21 { typ = ARM64_RELOC_TLVP_LOAD_PAGE21; pcrel = 1; }
        else if t == R_MACHO_TLVP_PAGEOFF12 { typ = ARM64_RELOC_TLVP_LOAD_PAGEOFF12; }
        else if t == R_AARCH64_ABS64 || t == R_AARCH64_ABS32 || t == R_AARCH64_PREL64 || t == R_AARCH64_PREL32 || t == R_MACHO_SECT64 {
            typ = ARM64_RELOC_UNSIGNED;
            length = if t == R_AARCH64_ABS32 || t == R_AARCH64_PREL32 { 2 } else { 3 };
        }
        if typ < 0 {
            return str("Mach-O has no relocation for this reference (", reloc_name(t), "): its target must be in its own section");
        }
        if typ == ARM64_RELOC_UNSIGNED {
            let bytes: i64 = 1 << length;
            if t == R_AARCH64_PREL64 || t == R_AARCH64_PREL32 {
                // target - place: a SUBTRACTOR naming the place's symbol,
                // then an UNSIGNED naming the target's.
                let sub = atom(k, r.off);
                if sub < 0 { return err_text("an address less '.' needs a symbol at or before '.' in its section"); }
                if target < 0 { return err_text("an address less '.' needs a symbol at or before its target"); }
                addend -= r.off - syms[sub].off;
                rels.push(MachoRel { sect: k, addr: r.off, snum: sub, length: length, typ: ARM64_RELOC_SUBTRACTOR, grp: grp });
                rels.push(MachoRel { sect: k, addr: r.off, snum: target, length: length, typ: ARM64_RELOC_UNSIGNED, grp: grp });
            } else if target >= 0 {
                rels.push(MachoRel { sect: k, addr: r.off, snum: target, length: length, typ: ARM64_RELOC_UNSIGNED, grp: grp });
            } else {
                // No symbol before it: against its section, the field the
                // address in the object.
                if length != 3 { return err_text("a 32-bit address of a local label with no symbol before it in its section"); }
                addend = ms[num[r.tsect] - 1].addr + r.addend;
                rels.push(MachoRel { sect: k, addr: r.off, snum: num[r.tsect], length: length, ext: 0, typ: ARM64_RELOC_UNSIGNED,
                                     grp: grp });
            }
            for b in bytes { image[at + b] = ((addend >> (8 * b)) & 0xFF) as u8; }
            continue;
        }
        if target < 0 {
            return err_text("a reference in code to a local label with no symbol before it in its section, which Mach-O cannot relocate");
        }
        if typ == ARM64_RELOC_GOT_LOAD_PAGE21 || typ == ARM64_RELOC_GOT_LOAD_PAGEOFF12 || typ == ARM64_RELOC_TLVP_LOAD_PAGE21 ||
           typ == ARM64_RELOC_TLVP_LOAD_PAGEOFF12 {
            if addend != 0 { return err_text("a GOT or TLV reference cannot have an addend"); }
        } else if addend != 0 {
            if addend < -(1 << 23) || addend >= (1 << 23) { return str("addend ", addend, " does not fit Mach-O's 24 bits"); }
            rels.push(MachoRel { sect: k, addr: r.off, snum: addend & 0xFFFFFF, ext: 0, typ: ARM64_RELOC_ADDEND, grp: grp });
        }
        rels.push(MachoRel { sect: k, addr: r.off, snum: target, pcrel: pcrel, length: length, typ: typ, grp: grp });
    }

    // The file: the header and the load commands, the sections' bytes, the
    // relocations, the symbols and their names.
    let nsect = ms.len;
    let sizeofcmds = 72 + 80 * nsect + 24 + 24 + 80;
    let data_off = 32 + sizeofcmds;
    var rel_off = align_up(data_off + filesize, 8);
    var nrel: i64[>..] = [];
    for i in nsect { nrel.push(0); }
    for &r in rels { nrel[num[r.sect] - 1] += 1; }
    let symoff = rel_off + 8 * rels.len;
    let stroff = symoff + 16 * syms.len;
    out.clear();
    put32(out, MH_MAGIC_64_A);
    put32(out, CPU_TYPE_ARM64);
    put32(out, 0);                       // CPU_SUBTYPE_ARM64_ALL
    put32(out, 1);                       // MH_OBJECT
    put32(out, 4);
    put32(out, sizeofcmds as u64);
    put32(out, (if macho_subsections { MH_SUBSECTIONS_VIA_SYMBOLS } else { 0 }) as u64);
    put32(out, 0);
    put32(out, 0x19);                    // LC_SEGMENT_64
    put32(out, (72 + 80 * nsect) as u64);
    for i in 16 { out.push(0); }
    put64(out, 0);
    put64(out, vmsize as u64);
    put64(out, data_off as u64);
    put64(out, filesize as u64);
    put32(out, 7);
    put32(out, 7);
    put32(out, nsect as u64);
    put32(out, 0);
    var roff = rel_off;
    for &m, i in ms {
        for j in 16 { out.push(if j < m.sect.len { m.sect[j] } else { 0 }); }
        for j in 16 { out.push(if j < m.seg.len { m.seg[j] } else { 0 }); }
        put64(out, m.addr as u64);
        put64(out, m.size as u64);
        put32(out, (if m.zerofill { 0 } else { data_off + m.addr }) as u64);
        put32(out, m.align as u64);
        put32(out, (if nrel[i] > 0 { roff } else { 0 }) as u64);
        put32(out, nrel[i] as u64);
        roff += 8 * nrel[i];
        put32(out, m.flags as! u64);
        put32(out, 0);
        put32(out, 0);
        put32(out, 0);
    }
    put32(out, 0x32);                    // LC_BUILD_VERSION
    put32(out, 24);
    put32(out, macho_platform as u64);
    put32(out, macho_minos as u64);
    put32(out, macho_sdk as u64);
    put32(out, 0);
    put32(out, 2);                       // LC_SYMTAB
    put32(out, 24);
    put32(out, symoff as u64);
    put32(out, syms.len as u64);
    put32(out, stroff as u64);
    put32(out, strtab.len as u64);
    put32(out, 0xB);                     // LC_DYSYMTAB
    put32(out, 80);
    put32(out, 0);
    put32(out, nlocal as u64);
    put32(out, nlocal as u64);
    put32(out, extdef.len as u64);
    put32(out, (nlocal + extdef.len) as u64);
    put32(out, undef.len as u64);
    for i in 12 { put32(out, 0); }
    out.append(image);
    while out.len < rel_off { out.push(0); }
    // Each section's relocations, its last first; a pair (ADDEND before its
    // relocation, SUBTRACTOR before its UNSIGNED) in its order.
    for &m in ms {
        var i = rels.len - 1;
        while i >= 0 {
            var j = i;
            while j > 0 && rels[j - 1].grp == rels[i].grp { j -= 1; }
            if rels[i].sect == m.k {
                for q in j..i + 1 {
                    let r = rels[q];
                    put32(out, r.addr as u64);
                    let sn = if r.ext == 1 { syms[r.snum].snum } else { r.snum };
                    put32(out, ((sn & 0xFFFFFF) | (r.pcrel << 24) | (r.length << 25) | (r.ext << 27) | (r.typ << 28)) as u64);
                }
            }
            i = j - 1;
        }
    }
    for j in table {
        let m = syms[j];
        put32(out, m.strx as u64);
        out.push(m.ntype as u8);
        out.push(m.sect as u8);
        put16(out, m.desc as u64);
        put64(out, m.value as! u64);
    }
    out.append(strtab);
    return err_text("");
}

// reloc_name is an ELF relocation's name, for a message.
fn reloc_name(t: i64) -> const u8[:] {
    if t == R_AARCH64_CONDBR19 { return "a conditional branch"; }
    if t == R_AARCH64_TSTBR14 { return "tbz or tbnz"; }
    if t == R_AARCH64_LD_PREL_LO19 { return "a literal load"; }
    if t == R_AARCH64_ADR_PREL_LO21 { return "adr"; }
    if (t >= R_AARCH64_MOVW_UABS_G0 && t <= 272) || is_prel_movw(t) { return "a MOVW operator"; }
    if is_tls_reloc(t) { return "an ELF TLS operator"; }
    if is_got_reloc(t) { return "this GOT operator"; }
    if t == R_AARCH64_ADR_PREL_PG_HI21 + 1 { return ":pg_hi21_nc:"; }
    return "a 16-bit field";
}

// assemble_macho assembles a program to a Mach-O object for arm64
// (l.bytes), the global and undefined symbols' names after prefix ("_" for
// C's names on Darwin).
fn assemble_macho(l: Listing&, src: const u8[:], prefix: const u8[:]) -> u8[>..] {
    let opts = Options { format: "macho", prefix: prefix };
    return assemble_file(l, src, opts, no_file);
}

// The atoms of a Mach-O object's sections, as llvm-mc finds them: each
// linker-visible symbol (not a temporary label) begins one, by section and
// address, the latest made of those at one address last; built when the
// first pass has placed them, for the second.
var atom_syms: i64[>..];

fn atom_less(a: i64, b: i64) -> bool {
    let x = symtab.syms[a];
    let y = symtab.syms[b];
    if x.sect != y.sect { return x.sect < y.sect; }
    if x.value != y.value { return x.value < y.value; }
    return x.order < y.order;
}

fn build_atoms() {
    atom_syms.clear();
    for s, i in symtab.syms {
        if s.defined && s.sect >= 0 && s.rel_sym < 0 && emits_name(sym_name(i)) { atom_syms.push(i); }
    }
    sort(atom_syms) { a, b => atom_less(a, b) };
}

// atom_at is the atom at an offset of a section (its symbol), -1 for none.
fn atom_at(sect: i64, off: i64) -> i64 {
    var lo = 0;
    var hi = atom_syms.len;
    // the first entry past (sect, off)
    while lo < hi {
        let mid = (lo + hi) / 2;
        let s = symtab.syms[atom_syms[mid]];
        if s.sect < sect || (s.sect == sect && s.value <= off) { lo = mid + 1; } else { hi = mid; }
    }
    if lo == 0 { return -1; }
    let k = atom_syms[lo - 1];
    return if symtab.syms[k].sect == sect { k } else { -1 };
}
