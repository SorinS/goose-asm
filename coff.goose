// asm.coff: a COFF object for Windows (nasm -f win64, -f win32), written as
// nasm's outcoff.c writes one: the file header; a header for each section,
// in the order they were made (a directive's, or the default .text where
// something first went into it); each section's data followed by its
// relocations; the symbol table (.file with the input's name, each section
// with its auxiliary record, .absolut, then the program's symbols in the
// order nasm defines them, and for win32 @feat.00); the string table (long
// section names, then long symbol names). A relocation keeps its addend in
// the field, and names a section's symbol for a label, an extern's or
// common's own symbol, or .absolut for a number.

namespace asm;

import std;
import text;

let IMAGE_FILE_MACHINE_AMD64 = 0x8664;
let IMAGE_FILE_MACHINE_I386 = 0x14C;
let IMAGE_REL_AMD64_ADDR64 = 1;
let IMAGE_REL_AMD64_ADDR32 = 2;
let IMAGE_REL_AMD64_ADDR32NB = 3;
let IMAGE_REL_AMD64_REL32 = 4;
let IMAGE_REL_I386_DIR32 = 6;
let IMAGE_REL_I386_REL32 = 0x14;

// A CoffSym is a symbol of the table: its name (or its place in the string
// table, the name then empty), value, section number (0 undefined or
// common, -1 absolute), type (0x20 for a function), storage class (2
// external, 3 static).
struct CoffSym { name: const u8[:] = "", strpos: i64 = 0, value: i64 = 0, section: i64 = 0, stype: i64 = 0, class: i64 = 3 }

// A CoffRel is a relocation: its section (an index of the program's), its
// place there, its symbol's index, its type.
struct CoffRel { sec: i64 = 0, at: i64 = 0, sym: i64 = 0, rtype: i64 = 0 }

// coff_special reads a global's, extern's or common's attributes, as nasm's
// coff_deflabel does: "function" (the type 0x20), nothing else.
fn coff_special(attrs: const u8[:], name: const u8[:], stype: i64&) -> u8[>..] {
    for w in fields(attrs) {
        if equal_fold(w, "function") { stype = 0x20; }
        else { return str("asm: unrecognised symbol type `", w, "' on `", name, "'"); }
    }
    return "";
}

// coff_object writes a program's COFF object to o.image (win64 or win32 by
// p.format), with the time stamp given and the input's name in the .file
// record ("" for none, as nasm's --reproducible), and the sections' bytes
// back to back to o.contents (for a listing): an error or "".
fn coff_object(p: Prog&, o: Out&, syms: SymTab&, file_name: const u8[:], timestamp: i64) -> u8[>..] {
    let win64 = p.format == FMT_WIN64;
    // The sections in the order they were made: the ones directives named,
    // then the default .text if something went into it and none named it
    // (nasm makes it at its first output, in the last pass).
    var order: i64[>..] = [];
    for &s, i in p.secs { if s.declared >= 0 { order.push(i); } }
    sort(order) { a, b => p.secs[a].declared < p.secs[b].declared };
    let late_text = p.secs[0].declared < 0;
    if late_text && p.secs[0].len > 0 { order.push(0); }
    var secno: i64[>..] = [];  // per program section, its number (from 1), 0 for none
    secno.push_n(0, p.secs.len);
    for k, i in order { secno[k] = i + 1; }
    for &s, i in p.secs {
        if secno[i] == 0 && s.len > 0 { return str("asm: section ", quoted(s.name), " was never named"); }
    }

    // The string table: the long section names (when the sections were
    // made), then the long symbol names.
    var strs: u8[>..] = [];
    var name_pos: i64[>..] = [];
    for k in order {
        let n = p.secs[k].name;
        if n.len > 8 {
            name_pos.push(strs.len + 4);
            strs.append(n);
            strs.push(0);
        } else {
            name_pos.push(-1);
        }
    }

    // The symbols, in the order nasm defines them.
    var emits: Emit[>..] = [];
    let serr = object_emits(emits, p, syms, "unrecognized");
    if serr.len > 0 { return copy(serr); }
    let ext_entry = object_ext_entry(p, syms);
    var csyms: CoffSym[>..] = [];
    var names: u8[>..] = [];       // the symbols' names as written (prefixes and all), back to back
    var name_at: i64[>..] = [];
    var sym_of: i64[>..] = [];     // per symbol entry, its index among the real symbols, -1 for none
    sym_of.push_n(-1, syms.entries.len);
    for &em in emits {
        let e = syms.entries[em.entry];
        let is_global = e.kind == SYM_EXTERN || e.kind == SYM_COMMON || e.global == GL_GLOBAL || e.global == GL_EXTERN ||
                        e.global == GL_REQUIRED;
        // The name with its prefix and suffix (a common takes a local's).
        let g = is_global && e.kind != SYM_COMMON;
        let a = names.len;
        names.append(p.mangle[if g { MG_GPREFIX } else { MG_LPREFIX }]);
        names.append(e.name);
        names.append(p.mangle[if g { MG_GSUFFIX } else { MG_LSUFFIX }]);
        name_at.push(a);
        var sym = CoffSym { class: if is_global { 2 } else { 3 }, .. };
        if e.kind == SYM_EXTERN {
            sym.section = 0;
        } else if e.kind == SYM_COMMON {
            // A common: undefined, its size the value.
            sym.section = 0;
            sym.value = e.size;
        } else if e.seg == NO_SEG {
            sym.section = -1;
            sym.value = e.off;
        } else if e.seg >= 0 && e.seg < p.secs.len {
            // A label of the default .text no directive named: nasm defines
            // the symbols before its last pass makes that section, so the
            // label is an undefined external, its value 0.
            sym.section = if e.seg == 0 && late_text { 0 } else { secno[e.seg] };
            sym.value = if sym.section == 0 { 0 } else { e.off };
        } else {
            sym.section = 0;
        }
        if sym.section == 0 { sym.class = 2; }
        if e.attrs.len > 0 {
            let err = coff_special(e.attrs, e.name, sym.stype);
            if err.len > 0 { return err; }
        }
        sym_of[em.entry] = csyms.len;
        csyms.push(sym);
    }
    if !win64 {
        // @feat.00, for link /safeseh, unless the program has one.
        var has = false;
        for &em in emits { if syms.entries[em.entry].name == "@feat.00" { has = true; } }
        if !has {
            name_at.push(names.len);
            names.append("@feat.00");
            csyms.push(CoffSym { value: 1, section: -1, class: 3, .. });
        }
    }
    for &s, i in csyms {
        let end = if i + 1 < name_at.len { name_at[i + 1] } else { names.len };
        let n = names[name_at[i]..end];
        if n.len > 8 {
            csyms[i].strpos = strs.len + 4;
            strs.append(n);
            strs.push(0);
        } else {
            csyms[i].name = n;
        }
    }
    let nsect = order.len;
    let initsym = 3 + 2 * nsect;  // .file and its record, .absolut, two a section

    // .drectve's exports and .sxdata's handlers, written now as nasm does.
    var drectve: u8[>..] = [];
    var start = 0;
    for c, i in p.exports {
        if c != 0 { continue; }
        drectve.append("-export:");
        drectve.append(p.exports[start..i]);
        drectve.push(' ');
        start = i + 1;
    }
    var sxdata: u8[>..] = [];
    start = 0;
    for c, i in p.safeseh {
        if c != 0 { continue; }
        let want = p.safeseh[start..i];
        start = i + 1;
        var found = -1;
        for &s, j in csyms {
            let end = if j + 1 < name_at.len { name_at[j + 1] } else { names.len };
            if names[name_at[j]..end] == want { found = j; break; }
        }
        if found < 0 { return "asm: `safeseh' directive requires valid symbol"; }
        put32(sxdata, found + initsym);
        csyms[found].stype = 0x20;
    }
    if p.drectve >= 0 { p.secs[p.drectve].len = drectve.len; }
    if p.sxdata >= 0 { p.secs[p.sxdata].len = sxdata.len; }

    // The sections' data and relocations.
    var data: u8[>..] = [];
    var dstart: i64[>..] = [];
    object_data(data, dstart, p, o, order);
    if p.drectve >= 0 { copy_from(data[dstart[p.drectve]..dstart[p.drectve] + drectve.len], drectve); }
    if p.sxdata >= 0 { copy_from(data[dstart[p.sxdata]..dstart[p.sxdata] + sxdata.len], sxdata); }
    for k in order { p.secs[k].start = dstart[k]; }
    p.origin = 0;
    var rels: CoffRel[>..] = [];
    for &f in o.fx {
        if f.fseg < 0 || f.fseg >= p.secs.len || secno[f.fseg] == 0 { continue; }
        let at = dstart[f.fseg] + f.soff;
        let to_section = f.seg >= 0 && f.seg < p.secs.len;
        var sym = 0;
        if to_section {
            if secno[f.seg] == 0 { return "asm: a relocation names a section that was never named"; }
            sym = 2 + 2 * (secno[f.seg] - 1);
        } else if f.seg >= EXTERN_SEG {
            var target = -1;
            if f.seg - EXTERN_SEG < ext_entry.len { target = ext_entry[f.seg - EXTERN_SEG]; }
            if target < 0 || sym_of[target] < 0 { return "asm: a relocation names an undefined symbol"; }
            sym = initsym + sym_of[target];
        } else if f.seg == NO_SEG {
            sym = initsym - 1;
        } else {
            return "asm: COFF format does not support segment base references";
        }
        if f.wrt == WRT_SYMTAB { return "asm: wrt ..symtab is not supported"; }
        // win32 takes no WRT (nasm's coff_out says so first); win64 takes
        // ..imagebase for an address, and ignores it on a relative field.
        if !win64 && f.wrt != NO_SEG { return "asm: WRT not supported by COFF output formats"; }
        // win64: in .pdata and .xdata a value is wrt ..imagebase unless it
        // says otherwise, as nasm's coff_out has it.
        var wrt = f.wrt;
        if win64 && wrt == NO_SEG && (p.secs[f.fseg].name == ".pdata" || p.secs[f.fseg].name == ".xdata") { wrt = WRT_IMAGEBASE; }
        var rtype = 0;
        var value: i64 = 0;
        if f.rel {
            if f.size == 2 { return "asm: COFF format does not support 16-bit relocations"; }
            if f.size != 4 { return str("asm: COFF format does not support ", f.size * 8, "-bit relative relocations"); }
            if f.seg == NO_SEG && !win64 { return "asm: Win32 COFF does not correctly support relative references to absolute addresses"; }
            rtype = if win64 { IMAGE_REL_AMD64_REL32 } else { IMAGE_REL_I386_REL32 };
            // The addend from the end of the field, less what follows it in
            // the instruction (nasm's data + 4 - size).
            value = wrap_add(wrap_sub(f.off, wrap_sub(f.end, f.soff)), 4);
        } else {
            value = f.off;
            if f.seg == NO_SEG && wrt == NO_SEG {
                for b in f.size { data[at + b] = (value >> (8 * b)) as! u8; }
                continue;
            }
            if !win64 && f.size > 4 {
                // win32's addresses are 32-bit: an unsigned wider one is
                // zero-extended (nasm warns), a signed one refused.
                if f.signed { return str("asm: ", f.size * 8, "-bit signed relocation unsupported by output format win32"); }
                var k = 0;
                while k < p.stmts.len && p.stmts[k].line < f.line { k++; }
                let pos = if k < p.stmts.len && p.stmts[k].seg == f.fseg { f.soff - p.stmts[k].off } else { 0 };
                warn_at_line(p, f.line, str(f.size * 8, "-bit unsigned relocation zero-extended from 32 bits [-w+zext-reloc]"), pos);
                if wrt != NO_SEG { return "asm: COFF format does not support WRT types"; }
                rels.push(CoffRel { sec: f.fseg, at: f.soff, sym: sym, rtype: IMAGE_REL_I386_DIR32 });
                for b in f.size { data[at + b] = if b < 4 { (value >> (8 * b)) as! u8 } else { 0 }; }
                continue;
            }
            if win64 {
                if f.size == 8 {
                    if wrt == WRT_IMAGEBASE { return "asm: operand size mismatch: 'wrt ..imagebase' is a 32-bit operand"; }
                    rtype = IMAGE_REL_AMD64_ADDR64;
                } else {
                    rtype = if wrt == WRT_IMAGEBASE { IMAGE_REL_AMD64_ADDR32NB } else { IMAGE_REL_AMD64_ADDR32 };
                }
            } else {
                if wrt != NO_SEG { return "asm: COFF format does not support WRT types"; }
                if f.size != 4 { return "asm: COFF format does not support non-32-bit relocations"; }
                rtype = IMAGE_REL_I386_DIR32;
            }
        }
        rels.push(CoffRel { sec: f.fseg, at: f.soff, sym: sym, rtype: rtype });
        for b in f.size { data[at + b] = (value >> (8 * b)) as! u8; }
    }

    // The layout: the header, the section headers, then each section's data
    // and its relocations.
    var nrel: i64[>..] = [];
    nrel.push_n(0, p.secs.len);
    for &r in rels { nrel[r.sec]++; }
    var pos = 20 + 40 * nsect;
    var dpos: i64[>..] = [];
    var rpos: i64[>..] = [];
    for k in order {
        if p.secs[k].nobits {
            dpos.push(0);
            rpos.push(0);
            continue;
        }
        if nrel[k] >= 0xFFFF { return str("asm: too many relocations in section ", quoted(p.secs[k].name)); }
        dpos.push(pos);
        pos += p.secs[k].len;
        rpos.push(if nrel[k] > 0 { pos } else { pos });
        pos += 10 * nrel[k];
    }
    let sympos = pos;
    var out: u8[>..] = [];
    put16(out, if win64 { IMAGE_FILE_MACHINE_AMD64 } else { IMAGE_FILE_MACHINE_I386 });
    put16(out, nsect);
    put32(out, timestamp);
    put32(out, sympos);
    put32(out, csyms.len + initsym);
    put16(out, 0);   // no optional header
    put16(out, 0);   // flags: none for win32 and win64
    for k, i in order {
        let s = p.secs[k];
        if name_pos[i] < 0 {
            var nm8: u8[8] = [0; 8];
            for c, j in s.name { nm8[j] = c; }
            out.append(nm8[..]);
        } else {
            // "/" and the name's place in the string table, seven digits.
            var np = name_pos[i] % 100000000;
            out.push('/');
            var div = 1000000;
            for d in 7 {
                out.push(('0' + np / div % 10) as! u8);
                div /= 10;
            }
        }
        put32(out, 0);   // virtual size
        put32(out, 0);   // virtual address
        put32(out, s.len);
        put32(out, dpos[i]);
        put32(out, rpos[i]);
        put32(out, 0);   // line numbers
        put16(out, nrel[k]);
        put16(out, 0);
        // The alignment: a directive's, else the flags' default; then
        // sectalign's if larger.
        var af = if s.calign > 0 { coff_align_flags(s.calign) } else { s.cflags & SCN_ALIGN_MASK };
        if s.csalign > 0 && coff_align_flags(s.csalign) > af { af = coff_align_flags(s.csalign); }
        put32(out, (s.cflags & ~SCN_ALIGN_MASK) | af);
    }
    for k in order {
        if p.secs[k].nobits { continue; }
        out.append(data[dstart[k]..dstart[k] + p.secs[k].len]);
        for &r in rels {
            if r.sec != k { continue; }
            put32(out, r.at);
            put32(out, r.sym);
            put16(out, r.rtype);
        }
    }
    // The symbols.
    fn sym_out(name: const u8[:], strpos: i64, value: i64, section: i64, stype: i64, class: i64, aux: i64) {
        if name.len > 0 || strpos == 0 {
            var nm8: u8[8] = [0; 8];
            for c, j in name { if j < 8 { nm8[j] = c; } }
            out.append(nm8[..]);
        } else {
            put32(out, 0);
            put32(out, strpos);
        }
        put32(out, value);
        put16(out, section);
        put16(out, stype);
        out.push(class as! u8);
        out.push(aux as! u8);
    }
    sym_out(".file", 0, 0, -2, 0, 0x67, 1);
    var fname: u8[18] = [0; 18];
    for c, j in file_name { if j < 18 { fname[j] = c; } }
    out.append(fname[..]);
    for k, i in order {
        sym_out(p.secs[k].name, 0, 0, i + 1, 0, 3, 1);
        put32(out, p.secs[k].len);
        put16(out, nrel[k]);
        out.push_n(0, 12);
    }
    sym_out(".absolut", 0, 0, -1, 0, 3, 0);
    for &s in csyms { sym_out(s.name, s.strpos, s.value, s.section, s.stype, s.class, 0); }
    put32(out, strs.len + 4);
    out.append(strs);

    o.contents.clear();
    o.contents.append(data);
    o.image.clear();
    o.image.append(out);
    return "";
}
