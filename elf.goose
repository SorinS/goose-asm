// asm.elf: an ELF64 relocatable object (nasm -f elf64), written as nasm's
// outelf.c writes one: the header; the section headers (the program's
// sections in the order a directive first named them, the default .text
// after them unless named, then .shstrtab, .symtab, .strtab and a .rela
// section for each section with relocations); each section's data, sixteen
// bytes aligned. The symbol table holds the file's name, a symbol per
// section, the local symbols (labels, constants, local labels and nasm's
// ..@ ones, in the order they are defined) and then the global ones
// (globals where they are defined, externs where they are declared if
// used, commons); a relocation against a label names its section's symbol,
// against an extern or common its own.

namespace asm;

import std;
import text;

let R_X86_64_64 = 1;
let R_X86_64_PC32 = 2;
let R_X86_64_GOT32 = 3;
let R_X86_64_PLT32 = 4;
let R_X86_64_GOTPCREL = 9;
let R_X86_64_32 = 10;
let R_X86_64_32S = 11;
let R_X86_64_16 = 12;
let R_X86_64_PC16 = 13;
let R_X86_64_8 = 14;
let R_X86_64_PC8 = 15;
let R_X86_64_PC64 = 24;
let R_X86_64_GOTOFF64 = 25;
let R_X86_64_GOTPC32 = 26;
let R_X86_64_GOT64 = 27;
let R_X86_64_GOTPCREL64 = 28;
let R_X86_64_GOTTPOFF = 22;

let STB_LOCAL = 0;
let STB_GLOBAL = 1;
let STB_WEAK = 2;
let STT_NOTYPE = 0;
let STT_OBJECT = 1;
let STT_FUNC = 2;
let STT_SECTION = 3;
let STT_FILE = 4;
let STT_TLS = 6;
let STT_GNU_IFUNC = 10;
let STV_DEFAULT = 0;
let STV_INTERNAL = 1;
let STV_HIDDEN = 2;
let STV_PROTECTED = 3;
let SHN_ABS = 0xFFF1;
let SHN_COMMON = 0xFFF2;

// An ElfSym is a symbol of the table: its name's place in .strtab, value,
// size, info (binding and type), visibility, section index; and for a
// global, the symbol entry it is.
struct ElfSym { strpos: i64 = 0, value: i64 = 0, size: i64 = 0, info: i64 = 0, other: i64 = 0, shndx: i64 = 0, entry: i64 = -1 }

// An ElfRel is a relocation: its section (an index of the program's
// sections), place, symbol (a section's: -1 - its output index, or a
// global's: its number among the globals), type and addend.
struct ElfRel { sec: i64 = 0, at: i64 = 0, sym: i64 = 0, rtype: i64 = 0, addend: i64 = 0 }

// An Emit is a symbol in the order nasm defines them: the statement it is
// defined (or declared) on, its place there, its symbol entry.
struct Emit { stmt: i64 = 0, k: i64 = 0, entry: i64 = 0 }

fn put16(out: u8[>..]&, v: i64) { for b in 2 { out.push((v >> (8 * b)) as! u8); } }
fn put32(out: u8[>..]&, v: i64) { for b in 4 { out.push((v >> (8 * b)) as! u8); } }
fn put64(out: u8[>..]&, v: i64) { for b in 8 { out.push((v >> (8 * b)) as! u8); } }

// elf_special reads a global's or extern's attributes ("function", "data
// 4", "object hidden", "function main.end-main"): the type, binding,
// visibility and size (an expression in ctx); an error or "".
fn elf_special(attrs: const u8[:], global: bool, ctx: const EvalCtx&, stype: i64&, bind: i64&, vis: i64&, size: i64&) -> u8[>..] {
    var s = trim_space(attrs);
    while s.len > 0 {
        var e = 0;
        while e < s.len && s[e] != ' ' && s[e] != '\t' { e++; }
        let w = str_lower(s[..e]);
        var ok = true;
        if w == "data" || w == "object" { stype = STT_OBJECT; }
        else if w == "function" { stype = STT_FUNC; }
        else if w == "notype" { stype = STT_NOTYPE; }
        else if w == "weak" { bind = STB_WEAK; }
        else if w == "strong" { bind = STB_GLOBAL; }
        else if w == "hidden" { vis = STV_HIDDEN; }
        else if w == "default" { vis = STV_DEFAULT; }
        else if w == "internal" { vis = STV_INTERNAL; }
        else if w == "protected" { vis = STV_PROTECTED; }
        else if w == "gnu_ifunc" { stype = STT_GNU_IFUNC; }
        else { ok = false; }
        if !ok { break; }
        s = trim_space(s[e..]);
    }
    if !global && bind != STB_LOCAL { return "weak and strong only applies to global symbols"; }
    if s.len > 0 {
        let v, fwd, err = eval_text(s, ctx);
        if err.len > 0 { return err; }
        if !is_simple(v) { return "cannot use relocatable expression as symbol size"; }
        size = v.num;
    }
    return "";
}

// object_emits lists a program's symbols in the order nasm's output
// formats get them (labels and constants where they are defined, externs
// where they are declared if used, commons where they are declared); a
// name of nasm's own (..x, but for ..@ labels) is an error ("unrecognised"
// or "unrecognized", as the format spells it).
fn object_emits(emits: Emit[>..]&, p: const Prog&, syms: const SymTab&, spelling: const u8[:]) -> u8[>..] {
    for &e, k in syms.entries {
        if e.name.len >= 2 && e.name[0] == '.' && e.name[1] == '.' && !(e.name.len >= 3 && e.name[2] == '@') {
            if (e.kind == SYM_LABEL || e.kind == SYM_EQU) && e.defined == p.pass && e.line >= 0 {
                return str("asm: ", spelling, " special symbol `", e.name, "'");
            }
            continue;
        }
        if e.kind == SYM_LABEL || e.kind == SYM_EQU {
            if e.defined != p.pass || e.line < 0 { continue; }
            emits.push(Emit { stmt: e.line, k: 0, entry: k });
        } else if e.kind == SYM_EXTERN {
            if e.used == 0 && e.global != GL_REQUIRED { continue; }
            emits.push(Emit { stmt: e.line, k: 0, entry: k });
        } else if e.kind == SYM_COMMON {
            emits.push(Emit { stmt: e.line, k: 0, entry: k });
        }
    }
    sort(emits) { a, b => a.stmt < b.stmt || (a.stmt == b.stmt && (syms.entries[a.entry].order < syms.entries[b.entry].order ||
        (syms.entries[a.entry].order == syms.entries[b.entry].order && a.entry < b.entry))) };
    return "";
}

// object_ext_entry is the symbol entry of each extern's and common's
// segment (by its number from EXTERN_SEG), -1 for none.
fn object_ext_entry(p: const Prog&, syms: const SymTab&) -> i64[>..] {
    var ext_entry: i64[>..] = [];
    ext_entry.push_n(-1, p.externs);
    for &e, k in syms.entries {
        if (e.kind == SYM_EXTERN || e.kind == SYM_COMMON) && e.seg >= EXTERN_SEG && e.seg - EXTERN_SEG < p.externs {
            ext_entry[e.seg - EXTERN_SEG] = k;
        }
    }
    return ext_entry;
}

// object_data puts the bytes of the sections in order (of the program's)
// back to back in data, dstart holding where each section begins (nobits
// ones take no bytes), a run of statements at a time.
fn object_data(data: u8[>..]&, dstart: i64[>..]&, p: const Prog&, o: const Out&, order: const i64[:]) {
    dstart.push_n(0, p.secs.len);
    var listed: bool[>..] = [];
    listed.push_n(false, p.secs.len);
    for k in order {
        dstart[k] = data.len;
        listed[k] = true;
        if !p.secs[k].nobits { data.push_n(0, p.secs[k].len); }
    }
    for &st in p.stmts {
        if st.size <= 0 || st.seg < 0 || st.seg >= p.secs.len || p.secs[st.seg].nobits || !listed[st.seg] { continue; }
        if st.kind != ST_INSN && st.kind != ST_DIR { continue; }
        let at = dstart[st.seg] + st.off;
        copy_from(data[at..at + st.size], o.out[st.out_at..st.out_at + st.size]);
    }
}

// elf_object writes a program's ELF64 object to o.image, and the sections'
// bytes back to back to o.contents (for a listing): an error or "". With
// debug, nasm's -g -F dwarf: the DWARF sections (dwarf.goose) after the
// program's, their sections' symbols after the program's, and data labels
// typed as nasm's debug formats type them; pre says where each line is,
// comp_dir is the input's directory. With cfi (--cfi), .eh_frame for the
// functions cfi.goose can follow (and .debug_frame with debug), and a line
// per function it cannot in cfi_why; with no such function the object is
// the one without cfi.
fn elf_object(p: Prog&, o: Out&, syms: SymTab&, file_name: const u8[:], pre: const PreprocessResult&, debug: bool,
              comp_dir: const u8[:], cfi: bool, cfi_why: u8[>..]&) -> u8[>..] {
    // The sections in output order: as a directive first named them, the
    // default .text after them unless one did (and only if used).
    var order: i64[>..] = [];
    {
        var named: i64[>..] = [];
        for &s, i in p.secs { if s.declared >= 0 { named.push(i); } }
        sort(named) { a, b => p.secs[a].declared < p.secs[b].declared };
        order.append(named);
        if p.secs[0].declared < 0 && p.secs[0].used { order.push(0); }
    }
    var shndx: i64[>..] = [];
    shndx.push_n(0, p.secs.len);
    for k, i in order { shndx[k] = i + 1; }
    for &s, i in p.secs {
        if shndx[i] == 0 && (s.len > 0 || s.used) { return str("asm: section ", quoted(s.name), " was never named"); }
    }

    // The symbols, in the order nasm defines them.
    var emits: Emit[>..] = [];
    let serr = object_emits(emits, p, syms, "unrecognised");
    if serr.len > 0 { return copy(serr); }
    let ext_entry = object_ext_entry(p, syms);

    // .strtab: the file's name, then each symbol's in that order; and the
    // symbols, local and global.
    var strtab: u8[>..] = [];
    strtab.push(0);
    strtab.append(file_name);
    strtab.push(0);
    var locals: ElfSym[>..] = [];
    var globals: ElfSym[>..] = [];
    var global_of: i64[>..] = [];  // per symbol entry, its number among the globals, -1 for none
    global_of.push_n(-1, syms.entries.len);
    // With debug, the size nasm's debug formats give each symbol: the last
    // defined before a data or reserve line takes its size (and is typed
    // an object, unless it has a type or is absolute).
    var dsize: i64[>..] = [];
    dsize.push_n(0, emits.len);
    if debug {
        var ei = 0;
        var last = -1;
        for &st, k in p.stmts {
            while ei < emits.len && emits[ei].stmt <= k { last = ei; ei++; }
            if st.dsize > 0 && last >= 0 && dsize[last] == 0 && st.kind == ST_INSN { dsize[last] = st.dsize; }
        }
    }
    for &em, emi in emits {
        let e = syms.entries[em.entry];
        let pos = strtab.len;
        let is_global = e.kind == SYM_EXTERN || e.kind == SYM_COMMON || e.global == GL_GLOBAL || e.global == GL_EXTERN ||
                        e.global == GL_REQUIRED;
        // The name with its prefix and suffix (nasm's mangle_label_name: a
        // global's or an extern's; a common takes a local's).
        let g = is_global && e.kind != SYM_COMMON;
        strtab.append(p.mangle[if g { MG_GPREFIX } else { MG_LPREFIX }]);
        strtab.append(e.name);
        strtab.append(p.mangle[if g { MG_GSUFFIX } else { MG_LSUFFIX }]);
        strtab.push(0);
        var sym = ElfSym { strpos: pos, entry: em.entry, .. };
        var stype = STT_NOTYPE;
        var bind = if is_global { STB_GLOBAL } else { STB_LOCAL };
        var vis = STV_DEFAULT;
        var size: i64 = 0;
        if e.kind == SYM_EXTERN {
            sym.shndx = 0;
        } else if e.kind == SYM_COMMON {
            sym.shndx = SHN_COMMON;
            sym.size = e.size;
            // The alignment, if given, is the value.
            let a = trim_space(e.attrs);
            if a.len > 0 {
                let n, ok = attr_number(a);
                if !ok { return str("asm: alignment constraint ", quoted(a), " is not a valid number"); }
                if !is_power2(n) { return str("asm: alignment constraint ", quoted(a), " is not a power of two"); }
                sym.value = n;
            }
        } else if e.seg == NO_SEG {
            sym.shndx = SHN_ABS;
            sym.value = e.off;
        } else if e.seg >= 0 && e.seg < p.secs.len {
            sym.shndx = shndx[e.seg];
            sym.value = e.off;
        } else {
            // The value of an extern's (an EQU of one): the extern.
            sym.shndx = 0;
        }
        if e.kind != SYM_COMMON && e.attrs.len > 0 {
            let ctx = EvalCtx { syms: syms, critical: true, pass: p.pass, .. };
            let err = elf_special(e.attrs, is_global, ctx, stype, bind, vis, size);
            if err.len > 0 { return str("asm: ", err); }
            if size != 0 { sym.size = size; }
        }
        // In a TLS section a symbol is TLS, whatever its special said (as
        // nasm's elf_deflabel has it).
        if e.kind != SYM_EXTERN && e.kind != SYM_COMMON && e.seg >= 0 && e.seg < p.secs.len &&
           p.secs[e.seg].flags & SHF_TLS != 0 {
            stype = STT_TLS;
        }
        if dsize[emi] > 0 && stype == STT_NOTYPE && sym.shndx != SHN_ABS {
            stype = STT_OBJECT;
            sym.size = dsize[emi];
        }
        sym.info = (bind << 4) | stype;
        sym.other = vis;
        if bind == STB_LOCAL {
            locals.push(sym);
        } else {
            global_of[em.entry] = globals.len;
            globals.push(sym);
        }
    }
    let nsect = order.len;
    // The sections' data.
    var data: u8[>..] = [];      // the progbits sections, back to back
    var dstart: i64[>..] = [];   // per program section, where it is in data
    object_data(data, dstart, p, o, order);
    // With cfi, the functions' unwind information (cfi.goose).
    var cfns: CfiFn[>..] = [];
    var cops: u8[>..] = [];
    if cfi { cfi_analyze(cfns, cops, cfi_why, p, o, syms, data, dstart); }
    let has_cfi = cfns.len > 0;
    // With debug, the symbols of .debug_info, .debug_abbrev and .debug_line
    // follow the sections' (and .debug_frame's, when it has FDEs).
    let ndebug = if debug { if has_cfi { 4 } else { 3 } } else { 0 };
    let first_global = 2 + nsect + ndebug + locals.len;

    // The sections' relocations.
    // Where the listing finds each section's bytes.
    for k in order { p.secs[k].start = dstart[k]; }
    p.origin = 0;
    var rels: ElfRel[>..] = [];
    for &f in o.fx {
        if f.fseg < 0 || f.fseg >= p.secs.len || shndx[f.fseg] == 0 { continue; }
        let at = dstart[f.fseg] + f.soff;
        var value: i64 = 0;
        var rtype = 0;
        var sym = 0;
        var add: i64 = 0;
        // The symbol: a section's, or an extern's or common's own.
        let to_section = f.seg >= 0 && f.seg < p.secs.len;
        var target_entry = -1;
        if !to_section && f.seg >= EXTERN_SEG {
            if f.seg - EXTERN_SEG < ext_entry.len { target_entry = ext_entry[f.seg - EXTERN_SEG]; }
            if target_entry < 0 || global_of[target_entry] < 0 { return "asm: a relocation names an undefined symbol"; }
        }
        if f.rel {
            // Relative: the addend counts from the field (to the end of the
            // instruction for a branch; for a value relative to the line's
            // start its own place).
            add = wrap_add(wrap_sub(f.off, f.end), f.soff);
            if f.seg == NO_SEG {
                // nasm: a branch to a number in an object: no relocation, the
                // number less the distance to the end.
                value = wrap_sub(f.off, wrap_sub(f.end, f.soff));
            } else if f.wrt == NO_SEG {
                rtype = if f.size == 4 { R_X86_64_PC32 } else if f.size == 8 { R_X86_64_PC64 } else if f.size == 2 { R_X86_64_PC16 } else { R_X86_64_PC8 };
                if f.size != 4 && f.size != 8 && f.size != 2 && f.size != 1 { return "asm: unsupported relative relocation size"; }
            } else if f.size == 4 && f.wrt == WRT_PLT {
                rtype = R_X86_64_PLT32;
            } else if (f.size == 4 || f.size == 8) && (f.wrt == WRT_GOT || f.wrt == WRT_GOTPC || f.wrt == WRT_GOTPCREL) {
                rtype = if f.size == 4 { R_X86_64_GOTPCREL } else { R_X86_64_GOTPCREL64 };
            } else if f.size == 4 && f.wrt == WRT_GOTTPOFF {
                rtype = R_X86_64_GOTTPOFF;
            } else {
                return "asm: ELF64 format does not support this use of WRT";
            }
            // ..plt, ..got: the exact global symbol, for a label of this
            // file.
            if rtype != 0 && f.wrt != NO_SEG && to_section {
                var found = -1;
                for &g, gi in globals {
                    let e = syms.entries[g.entry];
                    if e.seg == f.seg && e.off == f.off && e.kind == SYM_LABEL { found = gi; break; }
                }
                if found < 0 { return "asm: unable to find a suitable global symbol for this reference"; }
                sym = first_global + found;
                add = wrap_sub(add, f.off);
            }
        } else {
            add = f.off;
            if f.seg == NO_SEG {
                value = f.off;
            } else if f.wrt == NO_SEG {
                if f.size == 1 { rtype = R_X86_64_8; }
                else if f.size == 2 { rtype = R_X86_64_16; }
                else if f.size == 4 { rtype = if f.signed { R_X86_64_32S } else { R_X86_64_32 }; }
                else if f.size == 8 { rtype = R_X86_64_64; }
                else { return "asm: unsupported relocation size"; }
            } else if f.wrt == WRT_GOTPC {
                rtype = R_X86_64_GOTPC32;
                add = wrap_add(add, f.soff);
            } else if f.wrt == WRT_GOTOFF {
                if f.size != 8 { return "asm: ELF64 requires ..gotoff references to be qword"; }
                rtype = R_X86_64_GOTOFF64;
            } else if f.wrt == WRT_GOT {
                if f.size == 4 { rtype = R_X86_64_GOT32; } else if f.size == 8 { rtype = R_X86_64_GOT64; }
                else { return "asm: invalid ..got reference"; }
            } else if f.wrt == WRT_SYM {
                if f.size == 1 { rtype = R_X86_64_8; }
                else if f.size == 2 { rtype = R_X86_64_16; }
                else if f.size == 4 { rtype = if f.signed { R_X86_64_32S } else { R_X86_64_32 }; }
                else { rtype = R_X86_64_64; }
            } else if f.wrt == WRT_PLT {
                return "asm: ELF format cannot produce non-PC-relative PLT references";
            } else {
                return "asm: ELF format does not support this use of WRT";
            }
            if rtype != 0 && (f.wrt == WRT_GOT || f.wrt == WRT_SYM) && to_section {
                var found = -1;
                for &g, gi in globals {
                    let e = syms.entries[g.entry];
                    if e.seg == f.seg && e.kind == SYM_LABEL && (e.off == f.off || (f.wrt == WRT_SYM && e.off <= f.off)) {
                        if found < 0 || syms.entries[globals[found].entry].off < e.off { found = gi; }
                    }
                }
                if found < 0 { return "asm: unable to find a suitable global symbol for this reference"; }
                sym = first_global + found;
                add = wrap_sub(add, syms.entries[globals[found].entry].off);
            }
        }
        if rtype == 0 {
            for b in f.size { data[at + b] = (value >> (8 * b)) as! u8; }
            continue;
        }
        if sym == 0 {
            if to_section {
                if shndx[f.seg] == 0 { return "asm: a relocation names a section that was never named"; }
                sym = 1 + shndx[f.seg];
            } else {
                sym = first_global + global_of[target_entry];
            }
        }
        rels.push(ElfRel { sec: f.fseg, at: f.soff, sym: sym, rtype: rtype, addend: add });
        for b in f.size { data[at + b] = 0; }
    }

    // The section names: the program's, then the tables', then .rela's.
    var shstrtab: u8[>..] = [];
    shstrtab.push(0);
    var name_at: i64[>..] = [];
    for k in order {
        name_at.push(shstrtab.len);
        shstrtab.append(p.secs[k].name);
        shstrtab.push(0);
    }
    // With debug, the DWARF sections and their names.
    var dw = DwarfOut { .. };
    let dnames: const u8[:][10] = [".debug_aranges", ".rela.debug_aranges", ".debug_pubnames", ".debug_info",
                                    ".rela.debug_info", ".debug_abbrev", ".debug_line", ".rela.debug_line",
                                    ".debug_frame", ".debug_loc"];
    var dname_at: i64[10] = [0; 10];
    if debug {
        dwarf_sections(dw, p, pre, shndx, nsect, file_name, comp_dir);
        for n, i in dnames {
            dname_at[i] = shstrtab.len;
            shstrtab.append(n);
            shstrtab.push(0);
        }
    }
    let ndsect = if debug { 10 } else { 0 };
    // With cfi: .eh_frame after them (and its relocations, and
    // .debug_frame's, after the program's).
    var eh: u8[>..] = [];
    var eh_rel: u8[>..] = [];
    var dframe: u8[>..] = [];
    var dframe_rel: u8[>..] = [];
    let neh = if has_cfi { 1 } else { 0 };
    var eh_name: i64 = 0;
    if has_cfi {
        var sym_of: i64[>..] = [];
        for k in p.secs.len { sym_of.push(1 + shndx[k]); }
        cfi_eh_frame(eh, eh_rel, cfns, cops, sym_of);
        if debug { cfi_debug_frame(dframe, dframe_rel, cfns, cops, sym_of, 2 + nsect + 3); }
        eh_name = shstrtab.len;
        shstrtab.append(".eh_frame");
        shstrtab.push(0);
    }
    let shstrtab_name = shstrtab.len;
    shstrtab.append(".shstrtab");
    shstrtab.push(0);
    let symtab_name = shstrtab.len;
    shstrtab.append(".symtab");
    shstrtab.push(0);
    let strtab_name = shstrtab.len;
    shstrtab.append(".strtab");
    shstrtab.push(0);
    var has_rel: bool[>..] = [];
    has_rel.push_n(false, p.secs.len);
    for &r in rels { has_rel[r.sec] = true; }
    var rel_name: i64[>..] = [];
    for k in order {
        if has_rel[k] {
            rel_name.push(shstrtab.len);
            shstrtab.append(".rela");
            shstrtab.append(p.secs[k].name);
            shstrtab.push(0);
        } else {
            rel_name.push(0);
        }
    }
    var eh_rel_name: i64 = 0;
    var dframe_rel_name: i64 = 0;
    if has_cfi {
        eh_rel_name = shstrtab.len;
        shstrtab.append(".rela.eh_frame");
        shstrtab.push(0);
        if debug {
            dframe_rel_name = shstrtab.len;
            shstrtab.append(".rela.debug_frame");
            shstrtab.push(0);
        }
    }

    // .symtab.
    var symtab: u8[>..] = [];
    fn sym_out(s: ElfSym) {
        put32(symtab, s.strpos);
        symtab.push(s.info as! u8);
        symtab.push(s.other as! u8);
        put16(symtab, s.shndx);
        put64(symtab, s.value);
        put64(symtab, s.size);
    }
    sym_out(ElfSym { .. });
    sym_out(ElfSym { strpos: 1, info: (STB_LOCAL << 4) | STT_FILE, shndx: SHN_ABS, .. });
    for i in nsect { sym_out(ElfSym { info: (STB_LOCAL << 4) | STT_SECTION, shndx: i + 1, .. }); }
    if debug {
        // .debug_info's, .debug_abbrev's and .debug_line's: section
        // symbols, but untyped where the program has no section (nasm types
        // them with what its loop over the sections left).
        let dt = if nsect > 0 { STT_SECTION } else { STT_NOTYPE };
        for j in [3, 5, 6] { sym_out(ElfSym { info: (STB_LOCAL << 4) | dt, shndx: 1 + nsect + j, .. }); }
        // .debug_frame's, for its FDEs' pointers to their CIE.
        if has_cfi { sym_out(ElfSym { info: (STB_LOCAL << 4) | STT_SECTION, shndx: 1 + nsect + 8, .. }); }
    }
    for &s in locals { sym_out(s); }
    for &s in globals { sym_out(s); }

    // The headers: the program's sections, the tables, the .rela sections.
    var nrel = 0;
    for k in order { if has_rel[k] { nrel++; } }
    let ncfirel = if has_cfi { if debug { 2 } else { 1 } } else { 0 };
    let nsections = 1 + nsect + ndsect + neh + 3 + nrel + ncfirel;
    let shstrndx = 1 + nsect + ndsect + neh;
    var foffs = align_up(64 + 64 * nsections, 16);
    var hdrs: u8[>..] = [];
    var blobs: u8[>..] = [];  // the data after the headers
    fn header(name: i64, stype: i64, flags: i64, has_data: bool, len: i64, link: i64, info: i64, align: i64, entsize: i64) {
        put32(hdrs, name);
        put32(hdrs, stype);
        put64(hdrs, flags);
        put64(hdrs, 0);
        put64(hdrs, if stype == 0 { 0 } else { foffs });
        put64(hdrs, len);
        put32(hdrs, link);
        put32(hdrs, info);
        put64(hdrs, align);
        put64(hdrs, entsize);
        if has_data { foffs += align_up(len, 16); }
    }
    fn blob(b: const u8[:]) {
        blobs.append(b);
        blobs.push_n(0, align_up(b.len, 16) - b.len);
    }
    header(0, 0, 0, false, 0, 0, 0, 0, 0);
    for k, i in order {
        let s = p.secs[k];
        header(name_at[i], s.stype, s.flags, !s.nobits, s.len, 0, 0, s.align, s.entsize);
        if !s.nobits { blob(data[dstart[k]..dstart[k] + s.len]); }
    }
    if debug {
        let d0 = 1 + nsect;
        let symtab_ndx = shstrndx + 1;
        header(dname_at[0], 1, 0, true, dw.aranges.len, 0, 0, 1, 0);
        blob(dw.aranges);
        header(dname_at[1], 4, 0, true, dw.aranges_rel.len, symtab_ndx, d0, 8, 24);
        blob(dw.aranges_rel);
        header(dname_at[2], 1, 0, true, 0, 0, 0, 1, 0);
        header(dname_at[3], 1, 0, true, dw.info.len, 0, 0, 1, 0);
        blob(dw.info);
        header(dname_at[4], 4, 0, true, dw.info_rel.len, symtab_ndx, d0 + 3, 8, 24);
        blob(dw.info_rel);
        header(dname_at[5], 1, 0, true, dw.abbrev.len, 0, 0, 1, 0);
        blob(dw.abbrev);
        header(dname_at[6], 1, 0, true, dw.line.len, 0, 0, 1, 0);
        blob(dw.line);
        header(dname_at[7], 4, 0, true, dw.line_rel.len, symtab_ndx, d0 + 6, 8, 24);
        blob(dw.line_rel);
        header(dname_at[8], 1, 0, true, dframe.len, 0, 0, 8, 0);
        blob(dframe);
        header(dname_at[9], 1, 0, true, 0, 0, 0, 1, 0);
    }
    if has_cfi {
        // SHT_X86_64_UNWIND, allocated, as GNU as and LLVM write it.
        header(eh_name, 0x70000001, SHF_ALLOC, true, eh.len, 0, 0, 8, 0);
        blob(eh);
    }
    header(shstrtab_name, 3, 0, true, shstrtab.len, 0, 0, 1, 0);
    blob(shstrtab);
    header(symtab_name, 2, 0, true, symtab.len, shstrndx + 2, first_global, 8, 24);
    blob(symtab);
    header(strtab_name, 3, 0, true, strtab.len, 0, 0, 1, 0);
    blob(strtab);
    for k, i in order {
        if !has_rel[k] { continue; }
        var r: u8[>..] = [];
        for &x in rels {
            if x.sec != k { continue; }
            put64(r, x.at);
            put64(r, (x.sym << 32) | x.rtype);
            put64(r, x.addend);
        }
        header(rel_name[i], 4, 0, true, r.len, shstrndx + 1, i + 1, 8, 24);
        blob(r);
    }
    if has_cfi {
        header(eh_rel_name, 4, 0, true, eh_rel.len, shstrndx + 1, 1 + nsect + ndsect, 8, 24);
        blob(eh_rel);
        if debug {
            header(dframe_rel_name, 4, 0, true, dframe_rel.len, shstrndx + 1, 1 + nsect + 8, 8, 24);
            blob(dframe_rel);
        }
    }

    // The ELF header, the section headers, the data.
    o.contents.clear();
    o.contents.append(data);
    o.image.clear();
    fn out_bytes(b: const u8[:]) { o.image.append(b); }
    // ELF, 64-bit, little-endian, version 1, System V.
    var ident: u8[16] = [0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ident[7] = p.osabi as! u8;  // the osabi directive's
    ident[8] = p.abiver as! u8;
    var out: u8[>..] = [];
    out.append(ident);
    put16(out, 1);           // ET_REL
    put16(out, 62);          // EM_X86_64
    put32(out, 1);           // EV_CURRENT
    put64(out, 0);           // e_entry
    put64(out, 0);           // e_phoff
    put64(out, 64);          // e_shoff
    put32(out, 0);           // e_flags
    put16(out, 64);          // e_ehsize
    put16(out, 0);           // e_phentsize
    put16(out, 0);           // e_phnum
    put16(out, 64);          // e_shentsize
    put16(out, nsections);
    put16(out, shstrndx);
    out.append(hdrs);
    out.push_n(0, align_up(64 + 64 * nsections, 16) - (64 + 64 * nsections));
    out.append(blobs);
    out_bytes(out);
    return "";
}
