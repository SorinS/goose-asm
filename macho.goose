// asm.macho: a Mach-O object for x86-64 (nasm -f macho64), written as
// nasm's outmacho.c writes one: the header; an LC_BUILD_VERSION command when
// a build_version directive asks for one; one LC_SEGMENT_64, with a header
// for each section in the order the sections were made (__TEXT,__text
// first, there even when empty, then the DWARF sections of -g); LC_SYMTAB;
// the sections' data, each at a 4-byte boundary of the file; from an 8-byte
// boundary the relocations, a section's after the one before's and each
// section's last first; the symbol table (the local symbols in the order
// nasm defines them, then the defined external ones and the undefined ones,
// each sorted by name); the string table (the external symbols' names
// first, then the local ones').
//
// Every relocation names a symbol, as nasm's 64-bit Mach-O has it: an
// extern's or a common's own, or for a place in a section the symbol at or
// before it there (the one nasm's red-black tree finds), with the place's
// distance from that symbol in the field. A call, jmp or jcc to another
// section or an extern is X86_64_RELOC_BRANCH, any other relative field
// X86_64_RELOC_SIGNED (its addend in the field), wrt ..gotpcrel
// X86_64_RELOC_GOT_LOAD for a mov from it and X86_64_RELOC_GOT otherwise,
// wrt ..tlvp X86_64_RELOC_TLV, an address X86_64_RELOC_UNSIGNED (64-bit
// only, as nasm's).

namespace asm;

import std;
import text;

let MH_MAGIC_64 = 0xFEEDFACF;
let CPU_TYPE_X86_64 = 0x01000007;
let CPU_SUBTYPE_I386_ALL = 3;
let MH_OBJECT = 1;
let MH_SUBSECTIONS_VIA_SYMBOLS = 0x2000;
let LC_SEGMENT_64 = 0x19;
let LC_SYMTAB = 2;
let LC_BUILD_VERSION = 0x32;
let N_EXT = 1;
let N_PEXT = 0x10;
let N_UNDF = 0;
let N_ABS = 2;
let N_SECT = 0xE;
let N_TYPE = 0xE;
let X86_64_RELOC_UNSIGNED = 0;
let X86_64_RELOC_SIGNED = 1;
let X86_64_RELOC_BRANCH = 2;
let X86_64_RELOC_GOT_LOAD = 3;
let X86_64_RELOC_GOT = 4;
let X86_64_RELOC_TLV = 9;

// nasm's kinds of relocation, before the type: an address, a relative
// field, a direct branch, wrt ..gotpcrel (and a mov from it), wrt ..tlvp.
let RL_ABS = 0;
let RL_REL = 1;
let RL_BRANCH = 2;
let RL_GOT = 3;
let RL_GOTLOAD = 4;
let RL_TLV = 5;

// A MachSym is a symbol of the table: its name (in a buffer of names), its
// type and section number (from 1, 0 for none), its value (an offset in
// its section until the layout adds the section's address), its number in
// the order nasm defines the symbols (initial) and in the table (snum),
// and its name's place in the string table.
struct MachSym { at: i64 = 0, end: i64 = 0, ntype: i64 = 0, sect: i64 = 0, value: i64 = 0, initial: i64 = 0, snum: i64 = 0,
                 strx: i64 = 0 }

// A MachRel is a relocation: its section (an index of the program's), its
// place there, its symbol (a symbol's initial number, then its number in
// the table), whether it is relative, its length (log2 of its bytes),
// whether it names a symbol, and its type.
struct MachRel { sec: i64 = 0, addr: i64 = 0, snum: i64 = 0, pcrel: i64 = 0, length: i64 = 0, ext: i64 = 1, rtype: i64 = 0 }

// A MachSect is a section of the object: its names, flags, alignment (the
// power of two), size, whether it has data in the file (and where in a
// buffer), its relocations, and where the layout puts it.
struct MachSect { seg: const u8[:] = "", sect: const u8[:] = "", flags: i64 = 0, align: i64 = 0, size: i64 = 0,
                  zerofill: bool = false, data_at: i64 = 0, nreloc: i64 = 0, extreloc: bool = false, by_name: bool = false,
                  addr: i64 = 0, offset: i64 = 0, fpad: i64 = 0 }

// ---------------------------------------------------------------------------
// nasm's red-black tree (nasmlib/rbtree.c: a left-leaning one, threaded),
// which finds the symbol a relocation names: the last symbol at or before a
// place, of the first found on the way down when several are there. Its
// nodes are in an array; -1 is none.
// ---------------------------------------------------------------------------

let RB_BLACK = 1;  // the node is black
let RB_PRED = 2;   // its left link is a thread (to its predecessor)
let RB_SUCC = 4;   // its right link is a thread (to its successor)

// An RbNode is a node: its key (an offset, compared unsigned), links and
// flags, and its symbol.
struct RbNode { key: u64 = 0, left: i64 = -1, right: i64 = -1, flags: i64 = 0, sym: i64 = -1 }

fn rb_red_left_left(t: const RbNode[:], h: i64) -> bool {
    return t[h].flags & RB_PRED == 0 && t[t[h].left].flags & (RB_BLACK | RB_PRED) == 0 &&
           t[t[t[h].left].left].flags & RB_BLACK == 0;
}

fn rb_red_right(t: const RbNode[:], h: i64) -> bool { t[h].flags & RB_SUCC == 0 && t[t[h].right].flags & RB_BLACK == 0 }

fn rb_red_both(t: const RbNode[:], h: i64) -> bool {
    return t[h].flags & (RB_PRED | RB_SUCC) == 0 && t[t[h].left].flags & t[t[h].right].flags & RB_BLACK == 0;
}

fn rb_rotate_left(t: RbNode[>..]&, h: i64) -> i64 {
    let x = t[h].right;
    let hf = t[h].flags;
    let xf = t[x].flags;
    if xf & RB_PRED != 0 {
        t[h].right = x;
        t[h].flags = (hf & RB_PRED) | RB_SUCC;
    } else {
        t[h].right = t[x].left;
        t[h].flags = hf & RB_PRED;
    }
    t[x].flags = (hf & RB_BLACK) | (xf & RB_SUCC);
    t[x].left = h;
    return x;
}

fn rb_rotate_right(t: RbNode[>..]&, h: i64) -> i64 {
    let x = t[h].left;
    let hf = t[h].flags;
    let xf = t[x].flags;
    if xf & RB_SUCC != 0 {
        t[h].left = x;
        t[h].flags = (hf & RB_SUCC) | RB_PRED;
    } else {
        t[h].left = t[x].right;
        t[h].flags = hf & RB_SUCC;
    }
    t[x].flags = (hf & RB_BLACK) | (xf & RB_PRED);
    t[x].right = h;
    return x;
}

recursive fn rb_insert_at(t: RbNode[>..]&, tree0: i64, node: i64) -> i64 {
    var tree = tree0;
    if rb_red_both(t, tree) {
        t[tree].flags ^= RB_BLACK;
        t[t[tree].left].flags ^= RB_BLACK;
        t[t[tree].right].flags ^= RB_BLACK;
    }
    if t[node].key < t[tree].key {
        t[node].right = tree;
        if t[tree].flags & RB_PRED != 0 {
            t[node].left = t[tree].left;
            t[tree].flags &= ~RB_PRED;
            t[tree].left = node;
        } else {
            let l = rb_insert_at(t, t[tree].left, node);
            t[tree].left = l;
        }
    } else {
        t[node].left = tree;
        if t[tree].flags & RB_SUCC != 0 {
            t[node].right = t[tree].right;
            t[tree].flags &= ~RB_SUCC;
            t[tree].right = node;
        } else {
            let r = rb_insert_at(t, t[tree].right, node);
            t[tree].right = r;
        }
    }
    if rb_red_right(t, tree) { tree = rb_rotate_left(t, tree); }
    if rb_red_left_left(t, tree) { tree = rb_rotate_right(t, tree); }
    return tree;
}

// rb_insert adds a node for a symbol at a key to a tree: the tree's root.
fn rb_insert(t: RbNode[>..]&, tree: i64, key: i64, sym: i64) -> i64 {
    t.push(RbNode { key: key as! u64, flags: RB_PRED | RB_SUCC, sym: sym });
    let node = t.len - 1;
    if tree < 0 { return node; }
    return rb_insert_at(t, tree, node);
}

// rb_search is the node of the last key at or before key, -1 for none.
fn rb_search(t: const RbNode[:], tree0: i64, key0: i64) -> i64 {
    let key = key0 as! u64;
    var tree = tree0;
    var best = -1;
    if tree < 0 { return best; }
    loop {
        if t[tree].key > key {
            if t[tree].flags & RB_PRED != 0 { break; }
            tree = t[tree].left;
        } else {
            best = tree;
            if t[tree].key == key || t[tree].flags & RB_SUCC != 0 { break; }
            tree = t[tree].right;
        }
    }
    return best;
}

// ---------------------------------------------------------------------------
// The object
// ---------------------------------------------------------------------------

// macho_special reads a global's attributes, as nasm's macho_symdef does:
// a first word that begins "private_extern" (any case) makes it a private
// external (N_PEXT); anything else is an error.
fn macho_special(attrs: const u8[:], pext: bool&) -> u8[>..] {
    let a = trim_space(attrs);
    if a.len == 0 { return ""; }
    var n = 0;
    while n < a.len && a[n] != ' ' && a[n] != '\t' { n++; }
    if n <= 14 && equal_fold(a[..n], "private_extern"[..n]) {
        pext = true;
        return "";
    }
    return str("asm: unrecognised symbol type `", a[..n], "'");
}

// base_name and dir_name split a path as nasm's nasm_basename and
// nasm_dirname do: the name after the last '/', and what is before it
// with the '/' ("." for none).
fn base_name(path: const u8[:]) -> const u8[:] {
    var i = path.len;
    while i > 0 && path[i - 1] != '/' { i--; }
    return path[i..];
}

fn dir_name(path: const u8[:]) -> const u8[:] {
    var i = path.len;
    while i > 0 && path[i - 1] != '/' { i--; }
    if i == 0 { return "."; }
    return path[..i];
}

// name_less orders names as C's strcmp does.
fn name_less(a: const u8[:], b: const u8[:]) -> bool {
    var i = 0;
    while i < a.len && i < b.len {
        if a[i] != b[i] { return a[i] < b[i]; }
        i++;
    }
    return a.len < b.len;
}

// macho_object writes a program's Mach-O object to o.image, and the
// sections' bytes back to back to o.contents (for a listing): an error or
// "". With debug, nasm's DWARF for Mach-O (macho_dwarf) in __DWARF
// sections after the program's; debug_dir is the directory of the input's
// real path (with a '/' at the end) and debug_base its name there ("" for
// the base name of file_name). With cfi (--cfi), __TEXT,__eh_frame for the
// functions cfi.goose can follow, and a line per function it cannot in
// cfi_why; with no such function the object is the one without cfi.
fn macho_object(p: Prog&, o: Out&, syms: SymTab&, file_name: const u8[:], pre: const PreprocessResult&, debug: bool,
                debug_dir: const u8[:], debug_base: const u8[:], cfi: bool, cfi_why: u8[>..]&) -> u8[>..] {
    let nprog = p.secs.len;

    // no_dead_strip: the sections of the symbols it names.
    var ns = 0;
    for c, i in p.no_strip {
        if c != 0 { continue; }
        let name = p.no_strip[ns..i];
        ns = i + 1;
        let k = sym_find(syms, name);
        if k < 0 || syms.entries[k].defined <= 0 || syms.entries[k].kind == SYM_SPECIAL {
            return str("asm: unknown symbol `", name, "' in no_dead_strip");
        }
        let e = syms.entries[k];
        if e.kind == SYM_EXTERN || e.kind == SYM_COMMON || e.seg < 0 || e.seg >= nprog {
            return str("asm: symbol `", name, "' is external or absolute");
        }
        p.secs[e.seg].mflags |= S_ATTR_NO_DEAD_STRIP;
    }

    // The symbols, in the order nasm defines them, and the trees of each
    // section's (and the absolute ones') by offset.
    var emits: Emit[>..] = [];
    let serr = object_emits(emits, p, syms, "unrecognized");
    if serr.len > 0 { return copy(serr); }
    var names: u8[>..]      = [];
    var msyms: MachSym[>..] = [];
    var nodes: RbNode[>..]  = [];
    var roots: i64[>..]     = [];
    roots.push_n(-1, nprog);
    var abs_root = -1;
    var ext_sym: i64[>..] = [];     // per extern's or common's segment, its symbol's number
    ext_sym.push_n(-1, p.externs);
    for &em in emits {
        let e = syms.entries[em.entry];
        let is_global = e.kind == SYM_EXTERN || e.kind == SYM_COMMON || e.global == GL_GLOBAL || e.global == GL_EXTERN ||
                        e.global == GL_REQUIRED;
        // The name with its prefix and suffix (a common takes a local's).
        let g = is_global && e.kind != SYM_COMMON;
        let at = names.len;
        names.append(p.mangle[if g { MG_GPREFIX } else { MG_LPREFIX }]);
        names.append(e.name);
        names.append(p.mangle[if g { MG_GSUFFIX } else { MG_LSUFFIX }]);
        var ms = MachSym { at: at, end: names.len, initial: msyms.len, .. };
        let special = trim_space(e.attrs);
        if e.kind == SYM_EXTERN || e.kind == SYM_COMMON {
            // An extern, undefined (private_extern is taken and changes
            // nothing, as nasm's macho_symdef has it); a common, undefined
            // with its size for the value, and no attributes.
            if special.len > 0 {
                if e.kind == SYM_COMMON { return "asm: no special symbol features supported here"; }
                var pext = false;
                let err = macho_special(special, pext);
                if err.len > 0 { return err; }
            }
            ms.ntype = N_EXT;
            if e.kind == SYM_COMMON { ms.value = e.size; }
            if e.seg >= EXTERN_SEG && e.seg - EXTERN_SEG < ext_sym.len { ext_sym[e.seg - EXTERN_SEG] = msyms.len; }
        } else {
            if is_global { ms.ntype = N_EXT; }
            if special.len > 0 {
                var pext = false;
                let err = macho_special(special, pext);
                if err.len > 0 { return err; }
                if pext && is_global { ms.ntype |= N_PEXT; }
            }
            if e.seg == NO_SEG {
                ms.ntype |= N_ABS;
                ms.value = e.off;
                abs_root = rb_insert(nodes, abs_root, e.off, msyms.len);
            } else if e.seg >= 0 && e.seg < nprog {
                ms.ntype |= N_SECT;
                ms.sect = e.seg + 1;
                ms.value = e.off;
                roots[e.seg] = rb_insert(nodes, roots[e.seg], e.off, msyms.len);
            } else {
                // A constant of an extern's address: nasm's Mach-O cannot write
                // one (it stops with a panic).
                return str("asm: symbol `", e.name, "' is defined relative to an external symbol, which Mach-O output cannot express");
            }
        }
        msyms.push(ms);
    }

    // The sections' data, and the relocations nasm's macho_output and
    // add_reloc make of the fields that hold addresses, the fields filled
    // in as it fills them.
    var order: i64[>..] = [];
    for k in nprog { order.push(k); }
    var data:   u8[>..]  = [];
    var dstart: i64[>..] = [];
    object_data(data, dstart, p, o, order);
    // With cfi, the functions' unwind information (cfi.goose).
    var cfns: CfiFn[>..] = [];
    var cops: u8[>..]    = [];
    if cfi { cfi_analyze(cfns, cops, cfi_why, p, o, syms, data, dstart); }
    var rels:     MachRel[>..] = [];
    var extreloc: bool[>..]    = [];
    extreloc.push_n(false, nprog);
    for &f in o.fx {
        if f.fseg < 0 || f.fseg >= nprog || p.secs[f.fseg].nobits { continue; }
        let at = dstart[f.fseg] + f.soff;
        let to_section = f.seg >= 0 && f.seg < nprog;
        let to_extern = f.seg >= EXTERN_SEG;
        if !to_section && !to_extern && f.seg != NO_SEG { return "asm: Mach-O format does not support section base references"; }
        let code = p.secs[f.fseg].mflags & S_ATTR_SOME_INSTRUCTIONS != 0;
        var kind = RL_ABS;
        var addr: i64 = 0;
        if !f.rel {
            if f.seg == NO_SEG {
                for b in f.size { data[at + b] = (f.off >> (8 * b)) as! u8; }
                continue;
            }
            if f.wrt != NO_SEG { return "asm: Mach-O format does not support this use of WRT"; }
            if f.size != 8 { return "asm: Mach-O 64-bit format does not support 32-bit absolute addresses"; }
            addr = f.off;
        } else {
            if f.size != 4 && f.size != 8 { return "asm: Mach-O 64-bit format supports only 32-bit relative relocations"; }
            // From the field's end (an instruction's end, or for a value
            // relative to the line its start, 0).
            addr = wrap_sub(f.off, wrap_sub(f.end, f.soff));
            kind = RL_REL;
            if f.wrt == NO_SEG {
                // nasm's hack: the two bytes before the field are a call's,
                // jmp's or jcc's opcode.
                if code {
                    var op0: u8 = 0;
                    var op1: u8 = 0;
                    if f.soff >= 2 {
                        op0 = data[at - 2];
                        op1 = data[at - 1];
                    } else if f.soff == 1 {
                        op1 = data[at - 1];
                    }
                    if (op0 != 0x0F && op1 & 0xFE == 0xE8) || (op0 == 0x0F && op1 & 0xF0 == 0x80) { kind = RL_BRANCH; }
                }
            } else if f.wrt == WRT_GOTPCREL {
                kind = RL_GOT;
                // A mov from the GOT entry: REX.W 8B and a RIP-relative ModRM.
                if code && f.soff >= 3 && data[at - 3] & 0xF8 == 0x48 && data[at - 2] == 0x8B && data[at - 1] & 0xC7 == 0x05 {
                    kind = RL_GOTLOAD;
                }
            } else if f.wrt == WRT_TLVP {
                kind = RL_TLV;
            } else {
                return "asm: Mach-O format does not support this use of WRT";
            }
        }
        // add_reloc: the symbol, the type, the adjustment to the field.
        var r = MachRel { sec: f.fseg, addr: f.soff, length: if f.size == 8 { 3 } else { 2 }, .. };
        var adjust: i64 = 0;
        var ext_target = -1;
        if to_extern {
            if f.seg - EXTERN_SEG < ext_sym.len { ext_target = ext_sym[f.seg - EXTERN_SEG]; }
            if ext_target < 0 { return "asm: a relocation names an undefined symbol"; }
        }
        if kind == RL_ABS {
            if to_extern { r.snum = ext_target; } else { r.ext = 0; }
        } else if kind == RL_REL || kind == RL_BRANCH {
            r.rtype = X86_64_RELOC_SIGNED;
            r.pcrel = 1;
            if to_extern {
                r.snum = ext_target;
                if kind == RL_BRANCH { r.rtype = X86_64_RELOC_BRANCH; }
            } else {
                r.ext = 0;
                if to_section && kind == RL_BRANCH { r.rtype = X86_64_RELOC_BRANCH; }
            }
        } else {
            r.rtype = if kind == RL_GOT { X86_64_RELOC_GOT } else if kind == RL_GOTLOAD { X86_64_RELOC_GOT_LOAD } else { X86_64_RELOC_TLV };
            r.pcrel = 1;
            if f.seg == NO_SEG { return "asm: Unsupported use of WRT"; }
            if to_extern {
                r.snum = ext_target;
            } else {
                // The symbol at the place exactly.
                let nd = rb_search(nodes, roots[f.seg], f.off);
                if nd < 0 || nodes[nd].key != f.off as! u64 { return "asm: unable to find a suitable symbol for this reference"; }
                adjust = wrap_sub(adjust, nodes[nd].key as! i64);
                r.snum = nodes[nd].sym;
            }
        }
        if r.ext == 0 {
            // A symbol for the place: the last at or before it in its section
            // (or among the absolute symbols, for a number).
            let nd = rb_search(nodes, if to_section { roots[f.seg] } else { abs_root }, f.off);
            if nd < 0 {
                return if to_section { "asm: unable to find a suitable symbol for this reference" }
                       else { "asm: unable to find a suitable absolute symbol for this reference" };
            }
            adjust = wrap_sub(adjust, nodes[nd].key as! i64);
            r.snum = nodes[nd].sym;
            r.ext = 1;
        }
        if r.pcrel == 1 { adjust = wrap_add(adjust, f.size); }
        addr = wrap_add(addr, adjust);
        extreloc[f.fseg] = true;
        rels.push(r);
        // An address's 8 bytes; a relative field's 4 (and 4 zeroes for an
        // 8-byte one, as nasm writes it).
        for b in f.size { data[at + b] = if f.rel && b >= 4 { 0 } else { (addr >> (8 * b)) as! u8 }; }
    }

    // The sections: the program's, then the DWARF ones.
    var ms:    MachSect[>..] = [];
    var blobs: u8[>..]       = [];
    for &s, k in p.secs {
        var m = MachSect { seg: s.mseg, sect: s.msect, flags: s.mflags, align: if s.malign < 0 { 0 } else { s.malign },
                           size: s.len, zerofill: s.mflags & 0xFF == S_ZEROFILL, data_at: blobs.len, extreloc: extreloc[k],
                           by_name: s.mby_name, .. };
        if !m.zerofill { blobs.append(data[dstart[k]..dstart[k] + s.len]); }
        ms.push(m);
    }
    for &r in rels { ms[r.sec].nreloc++; }
    if debug {
        var d_abbrev: u8[>..] = [];
        var d_info:   u8[>..] = [];
        var d_line:   u8[>..] = [];
        var d_str:    u8[>..] = [];
        let base = if debug_base.len > 0 { debug_base } else { base_name(file_name) };
        macho_dwarf(d_abbrev, d_info, d_line, d_str, p, pre, base, debug_dir);
        let dnames: const u8[:][4] = ["__debug_abbrev", "__debug_info", "__debug_line", "__debug_str"];
        for n, j in dnames {
            let dsect: const u8[:] = if j == 0 { d_abbrev } else if j == 1 { d_info } else if j == 2 { d_line } else { d_str };
            // (A DWARF section the program made itself takes the DWARF
            // after its own data, as nasm's.)
            var found = -1;
            for &m, i in ms { if m.seg == "__DWARF" && m.sect == n { found = i; } }
            if found < 0 {
                ms.push(MachSect { seg: "__DWARF", sect: n, flags: S_ATTR_DEBUG, data_at: blobs.len, .. });
                found = ms.len - 1;
            }
            if found < nprog {
                // Its data is not last in blobs: move it there.
                let old = ms[found];
                var copy_of: u8[>..] = [];
                copy_of.append(blobs[old.data_at..old.data_at + old.size]);
                ms[found].data_at = blobs.len;
                blobs.append(copy_of);
            }
            blobs.append(dsect);
            ms[found].size += dsect.len;
        }
    }
    // With cfi: __TEXT,__eh_frame after them (its FDEs' starts filled in
    // once the layout has placed the sections).
    var eh_sect = -1;
    var efns: CfiFn[>..] = [];
    var eops: u8[>..]    = [];
    if cfns.len > 0 {
        // An FDE for each piece of a function between the symbols in it: the
        // linker gives each symbol of a section an unwind entry of its own,
        // and one an FDE does not start at has none.
        for &f in cfns {
            var splits: i64[>..] = [];
            for &m in msyms {
                if m.ntype & N_TYPE == N_SECT && m.sect == f.seg + 1 && m.value > f.start && m.value < f.end { splits.push(m.value - f.start); }
            }
            sort(splits) { a, b => a < b };
            cfi_split(efns, eops, f, cops, splits);
        }
        var zeros: i64[>..] = [];
        zeros.push_n(0, nprog);
        var eh: u8[>..] = [];
        cfi_eh_frame_macho(eh, efns, eops, zeros, 0);
        // S_COALESCED, with no TOC, static symbols stripped, live support,
        // as LLVM writes it.
        ms.push(MachSect { seg: "__TEXT", sect: "__eh_frame", flags: 0x6800000B, align: 3, size: eh.len, data_at: blobs.len, .. });
        eh_sect = ms.len - 1;
        blobs.append(eh);
    }
    if ms.len > 255 { return "asm: MachO output is limited to 255 sections"; }
    // .rodata's __DATA,__const is __TEXT,__const when nothing relocates it,
    // unless named so or a __TEXT,__const is there.
    var text_const = false;
    for &m in ms { if m.seg == "__TEXT" && m.sect == "__const" { text_const = true; } }
    for &m in ms {
        if m.nreloc > 0 {
            m.flags |= S_ATTR_LOC_RELOC;
            if m.extreloc { m.flags |= S_ATTR_EXT_RELOC; }
        } else if m.seg == "__DATA" && m.sect == "__const" && !m.by_name && !text_const {
            m.seg = "__TEXT";
        }
    }

    // The symbol table: the local symbols, then the defined external ones
    // and the undefined ones, each sorted by name; the strings of the
    // external ones first.
    var strtab: u8[>..] = [];
    strtab.push(0);
    var nsyms = 0;
    var extdef: i64[>..] = [];
    var undef:  i64[>..] = [];
    for &s, i in msyms {
        if s.ntype & N_EXT == 0 {
            s.snum = nsyms;
            nsyms++;
        } else {
            if s.ntype & N_TYPE != N_UNDF { extdef.push(i); } else { undef.push(i); }
            s.strx = strtab.len;
            strtab.append(names[s.at..s.end]);
            strtab.push(0);
        }
    }
    for &s in msyms {
        if s.ntype & N_EXT != 0 { continue; }
        s.strx = strtab.len;
        strtab.append(names[s.at..s.end]);
        strtab.push(0);
    }
    sort(extdef) { a, b => name_less(names[msyms[a].at..msyms[a].end], names[msyms[b].at..msyms[b].end]) };
    sort(undef) { a, b => name_less(names[msyms[a].at..msyms[a].end], names[msyms[b].at..msyms[b].end]) };
    for i in extdef { msyms[i].snum = nsyms; nsyms++; }
    for i in undef { msyms[i].snum = nsyms; nsyms++; }
    for &r in rels { r.snum = msyms[r.snum].snum; }

    // The layout: each section at its alignment in the segment's addresses,
    // and in the file after the one before at a 4-byte boundary.
    var vmsize:   i64 = 0;
    var filesize: i64 = 0;
    for &m in ms {
        m.addr = align_up(vmsize, 1 << m.align);
        vmsize = m.addr + m.size;
        if !m.zerofill {
            m.fpad = align_up(filesize, 4) - filesize;
            m.offset = filesize + m.fpad;
            filesize += m.size + m.fpad;
            vmsize += m.fpad;
        }
    }
    if eh_sect >= 0 {
        var addrs: i64[>..] = [];
        for k in nprog { addrs.push(ms[k].addr); }
        var eh: u8[>..] = [];
        cfi_eh_frame_macho(eh, efns, eops, addrs, ms[eh_sect].addr);
        copy_from(blobs[ms[eh_sect].data_at..ms[eh_sect].data_at + eh.len], eh);
    }
    let has_bv = p.bv_platform != 0;
    let sizeofcmds = (if has_bv { 24 } else { 0 }) + 72 + 80 * ms.len + (if nsyms > 0 { 24 } else { 0 });
    let ncmds = (if has_bv { 1 } else { 0 }) + 1 + (if nsyms > 0 { 1 } else { 0 });
    let data_off = 32 + sizeofcmds;
    let rel_base = align_up(data_off + filesize, 8);
    var nrel_all = 0;
    for &m in ms { nrel_all += m.nreloc; }
    let symoff = rel_base + 8 * nrel_all;
    let stroff = symoff + 16 * nsyms;

    var out: u8[>..] = [];
    put32(out, MH_MAGIC_64);
    put32(out, CPU_TYPE_X86_64);
    put32(out, CPU_SUBTYPE_I386_ALL);
    put32(out, MH_OBJECT);
    put32(out, ncmds);
    put32(out, sizeofcmds);
    put32(out, 0);           // flags
    put32(out, 0);           // reserved
    if has_bv {
        put32(out, LC_BUILD_VERSION);
        put32(out, 24);
        put32(out, p.bv_platform);
        put32(out, p.bv_minos);
        put32(out, p.bv_sdk);
        put32(out, 0);       // no tools
    }
    put32(out, LC_SEGMENT_64);
    put32(out, 72 + 80 * ms.len);
    out.push_n(0, 16);       // an object's one segment has no name
    put64(out, 0);
    put64(out, vmsize);
    put64(out, data_off);
    put64(out, filesize);
    put32(out, 7);           // read, write, execute
    put32(out, 7);
    put32(out, ms.len);
    put32(out, 0);
    var reloff = rel_base;
    for &m in ms {
        var nm: u8[16] = [0; 16];
        for c, j in m.sect { if j < 16 { nm[j] = c; } }
        out.append(nm[..]);
        var sg: u8[16] = [0; 16];
        for c, j in m.seg { if j < 16 { sg[j] = c; } }
        out.append(sg[..]);
        put64(out, m.addr);
        put64(out, m.size);
        if !m.zerofill {
            put32(out, data_off + m.offset);
            put32(out, m.align);
            put32(out, if m.nreloc > 0 { reloff } else { 0 });
            put32(out, m.nreloc);
            reloff += 8 * m.nreloc;
        } else {
            put32(out, 0);
            put32(out, m.align);
            put32(out, 0);
            put32(out, 0);
        }
        put32(out, m.flags);
        put32(out, 0);
        put64(out, 0);
    }
    if nsyms > 0 {
        put32(out, LC_SYMTAB);
        put32(out, 24);
        put32(out, symoff);
        put32(out, nsyms);
        put32(out, stroff);
        put32(out, strtab.len);
    }
    for &m in ms {
        if m.zerofill { continue; }
        out.push_n(0, m.fpad);
        out.append(blobs[m.data_at..m.data_at + m.size]);
    }
    out.push_n(0, rel_base - out.len);
    for k in ms.len {
        if k >= nprog { continue; }
        var i = rels.len - 1;
        while i >= 0 {
            let r = rels[i];
            i--;
            if r.sec != k { continue; }
            put32(out, r.addr);
            put32(out, r.snum | (r.pcrel << 24) | (r.length << 25) | (r.ext << 27) | (r.rtype << 28));
        }
    }
    fn sym_out(s: const MachSym&) {
        put32(out, s.strx);
        out.push(s.ntype as! u8);
        out.push(s.sect as! u8);
        put16(out, 0);
        put64(out, if s.ntype & N_TYPE == N_SECT && s.sect != 0 { s.value + ms[s.sect - 1].addr } else { s.value });
    }
    for &s in msyms { if s.ntype & N_EXT == 0 { sym_out(s); } }
    for i in extdef { sym_out(msyms[i]); }
    for i in undef { sym_out(msyms[i]); }
    out.append(strtab);

    for k in order { p.secs[k].start = dstart[k]; }
    p.origin = 0;
    o.contents.clear();
    o.contents.append(data);
    o.image.clear();
    o.image.append(out);
    return "";
}

// macho_dwarf builds nasm's DWARF for a Mach-O object (outmacho.c's
// macho_dbg_ functions): .debug_line, version 2, with a line program per
// section that holds instructions (rows where a statement's first byte
// goes after its place changed, as for ELF, each program from address 0
// and ended by an advance of one byte), its directories and files
// (nasm's: the directories numbered from 0); .debug_str with the
// producer, the input's name and its directory (base, dir); .debug_info
// with the compilation unit (its high_pc the sum of those sections'
// sizes) and one subprogram; .debug_abbrev. No relocations.
fn macho_dwarf(abbrev: u8[>..]&, info: u8[>..]&, line: u8[>..]&, dstr: u8[>..]&, p: const Prog&, pre: const PreprocessResult&,
               base: const u8[:], dir: const u8[:]) {
    var files:    i64[>..]         = []; // the debug files, in the order they are first named (from 1)
    var file_dir: i64[>..]         = []; // each one's directory (from 0)
    var dirs:     const u8[:][>..] = [];
    var sects:    DwarfSect[>..]   = [];
    var bytes:    u8[>..]          = [];
    var chunks:   DwarfChunk[>..]  = [];
    var cur_file = 0;
    var cur_line = 1;
    var immcall = false;
    var last_file = -1;
    var last_line = -1;
    var last_seg = -3;
    var csect = -1;
    for &st in p.stmts {
        if st.size <= 0 && st.res <= 0 { continue; }
        if st.kind != ST_INSN && st.kind != ST_DIR { continue; }
        if st.line < 0 || st.line >= pre.lines.len { continue; }
        let o = pre.lines[st.line];
        if o.dbg_file <= 0 { continue; }
        let seg = if st.seg >= 0 && st.seg < p.secs.len { st.seg } else { -2 };
        if o.dbg_file != last_file || o.dbg_line != last_line || seg != last_seg {
            // nasm's macho_dbg_linenum: the file (its name and directory),
            // the line, and a row to make.
            last_file = o.dbg_file;
            last_line = o.dbg_line;
            last_seg = seg;
            var fi = -1;
            for f, i in files { if f == o.dbg_file { fi = i; } }
            if fi < 0 {
                files.push(o.dbg_file);
                fi = files.len - 1;
                let d = dir_name(debug_file_name(pre, o.dbg_file));
                var di = -1;
                for x, i in dirs { if x == d { di = i; break; } }
                if di < 0 {
                    dirs.push(d);
                    di = dirs.len - 1;
                }
                file_dir.push(di);
            }
            cur_file = fi + 1;
            cur_line = o.dbg_line;
            immcall = true;
        }
        // nasm's macho_dbg_output, for a section of instructions only.
        if seg < 0 || p.secs[seg].mflags & S_ATTR_SOME_INSTRUCTIONS == 0 { continue; }
        if csect < 0 || sects[csect].sec != seg {
            csect = -1;
            for &s, i in sects { if s.sec == seg { csect = i; } }
            if csect < 0 {
                sects.push(DwarfSect { sec: seg, .. });
                csect = sects.len - 1;
                let at = bytes.len;
                bytes.push(0);
                bytes.push(9);
                bytes.push(DW_LNE_SET_ADDRESS);
                put64(bytes, 0);
                chunks.push(DwarfChunk { sect: csect, at: at, end: bytes.len });
            }
        }
        if !immcall { continue; }
        let at = bytes.len;
        let cs .= sects[csect];
        let ln = int32(cur_line - cs.line);
        let aa = st.off - cs.off;
        if cur_file != cs.file {
            bytes.push(DW_LNS_SET_FILE);
            bytes.push(cur_file as! u8);
            cs.file = cur_file;
        }
        if ln != 0 {
            let soc = (ln - DW_LINE_BASE) + (DW_LINE_RANGE * aa) + DW_OPCODE_BASE;
            if ln >= DW_LINE_BASE && ln < DW_LINE_BASE + DW_LINE_RANGE && soc < 256 {
                bytes.push(soc as! u8);
            } else {
                bytes.push(DW_LNS_ADVANCE_LINE);
                put_sleb(bytes, ln);
                if aa != 0 {
                    bytes.push(DW_LNS_ADVANCE_PC);
                    put_uleb(bytes, aa);
                }
                bytes.push(DW_LNS_COPY);
            }
            cs.line = cur_line;
            cs.off = st.off;
        }
        if bytes.len > at { chunks.push(DwarfChunk { sect: csect, at: at, end: bytes.len }); }
        immcall = false;
    }
    // Each program ends where its section does (an advance of one byte, as
    // nasm writes it), with end_sequence.
    var high_addr: i64 = 0;
    for &s, i in sects {
        let at = bytes.len;
        bytes.push(DW_LNS_ADVANCE_PC);
        bytes.push((p.secs[s.sec].len - s.off) as! u8);
        bytes.push(0);
        bytes.push(1);
        bytes.push(DW_LNE_END_SEQUENCE);
        chunks.push(DwarfChunk { sect: i, at: at, end: bytes.len });
        high_addr += p.secs[s.sec].len;
    }
    var progs: u8[>..] = [];
    for i in sects.len {
        for &c in chunks { if c.sect == i { progs.append(bytes[c.at..c.end]); } }
    }

    // .debug_line: the header, the directories and files, the programs.
    var h: u8[>..] = [];
    h.push(1);
    h.push(1);
    h.push(DW_LINE_BASE as! u8);
    h.push(DW_LINE_RANGE);
    h.push(DW_OPCODE_BASE);
    let std_lengths: const u8[12] = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];
    h.append(std_lengths);
    for d in dirs {
        h.append(d);
        h.push(0);
    }
    h.push(0);
    for k, i in files {
        h.append(base_name(debug_file_name(pre, k)));
        h.push(0);
        h.push(file_dir[i] as! u8);
        h.push(0);
        h.push(0);
    }
    h.push(0);
    put32(line, h.len + progs.len + 6);
    put16(line, 2);
    put32(line, h.len);
    line.append(h);
    line.append(progs);

    // .debug_str: the producer, the input's name, its directory.
    dstr.append("NASM 3.02");
    dstr.push(0);
    let name_at = dstr.len;
    dstr.append(base);
    dstr.push(0);
    let dir_at = dstr.len;
    dstr.append(dir);
    dstr.push(0);

    // .debug_info: the compilation unit and its subprogram.
    var f: u8[>..] = [];
    put16(f, 2);
    put32(f, 0);
    f.push(8);
    f.push(1);
    put32(f, 0);
    put16(f, 0x8001);                // DW_LANG_Mips_Assembler
    put32(f, name_at);
    put32(f, dir_at);
    put32(f, 0);
    put64(f, 0);
    put64(f, high_addr);
    f.push(2);
    put64(f, 0);
    put64(f, 0);
    f.push(0);
    put32(info, f.len);
    info.append(f);

    // .debug_abbrev: the compilation unit's and the subprogram's.
    let ab: const u8[29] = [1, 0x11, 1, 0x25, 0x0E, 0x13, 5, 3, 0x0E, 0x1B, 0x0E, 0x10, 6, 0x11, 1, 0x12, 1, 0, 0,
                            2, 0x2E, 0, 0x11, 1, 0x40, 1, 0, 0, 0];
    abbrev.append(ab);
}
