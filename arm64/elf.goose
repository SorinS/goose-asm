// arm64.elf: an assembled program as an ELF64 relocatable object for
// AArch64 (EM_AARCH64), laid out byte for byte as GNU as (BFD) lays one
// out:
//
// - the section headers: the null one, then each section in the order it
//   was made (.text, .data and .bss first), each followed by its .rela
//   section when it has relocations, then .symtab, .strtab, .shstrtab;
// - the file: the ELF header, the sections' contents in header order (each
//   at its alignment, at most 8 bytes), .symtab, .strtab, the .rela
//   sections, .shstrtab, then the section headers at an 8-byte boundary;
// - the symbols: the null one, the local ones in the order they were made
//   (a section symbol per section, the mapping symbols, the labels and
//   constants, but not .L names), then the global, weak and undefined ones
//   in the order they were first named;
// - the string tables as BFD's finalize makes them: each string once, in
//   the order first added, a string that ends a longer one stored inside
//   it (".text" in ".rela.text");
// - relocations with addends (RELA): against the symbol for a global, weak
//   or undefined one, else against the section's symbol with the label's
//   address in the addend.

namespace arm64;

import std;

let EM_AARCH64:    u16 = 183;
let SHT_SYMTAB:    u32 = 2;
let SHT_STRTAB:    u32 = 3;
let SHT_RELA:      u32 = 4;
let SHF_INFO_LINK: u64 = 0x40;
let SHN_ABS:       u16 = 0xFFF1;

// A StrTab is a string table as BFD builds one.
root struct StrTab {
    text:  u8[>..]  = [],  // the strings added, in order
    at:    i64[>..] = [],  // per string: where it starts in text
    len:   i64[>..] = [],  // its length
    pos:   i64[>..] = [],  // its offset in the table, once finalized
    slots: i64[>..] = [],  // a hash of the strings: number plus 1, 0 for none
    out:   u8[>..]  = [],  // the table
}

fn st_str(t: StrTab&, i: i64) -> const u8[:] { t.text[t.at[i]..t.at[i] + t.len[i]] }

fn st_slot(t: StrTab&, s: const u8[:]) -> i64 {
    let mask = t.slots.len - 1;
    var k = (name_hash(s) & (mask as u64)) as i64;
    loop {
        let v = t.slots[k];
        if v == 0 || st_str(t, v - 1) == s { return k; }
        k = (k + 1) & mask;
    }
}

// st_add adds a string, once: its number (-1 for the empty string, which
// is offset 0).
fn st_add(t: StrTab&, s: const u8[:]) -> i64 {
    if s.len == 0 { return -1; }
    if t.slots.len == 0 { for i in 64 { t.slots.push(0); } }
    let k = st_slot(t, s);
    if t.slots[k] != 0 { return t.slots[k] - 1; }
    let i = t.at.len;
    t.at.push(t.text.len);
    t.len.push(s.len);
    t.pos.push(0);
    t.text.append(s);
    t.slots[k] = i + 1;
    if t.at.len * 2 > t.slots.len {
        let n = t.slots.len * 2;
        t.slots.clear();
        for j in n { t.slots.push(0); }
        for j in t.at.len { t.slots[st_slot(t, st_str(t, j))] = j + 1; }
    }
    return i;
}

fn st_pos(t: StrTab&, i: i64) -> i64 { if i < 0 { 0 } else { t.pos[i] } }

// strrev_less orders strings by their reversed bytes, a shorter before a
// longer one it ends (BFD's strrevcmp).
fn strrev_less(t: StrTab&, a: i64, b: i64) -> bool {
    let sa = st_str(t, a);
    let sb = st_str(t, b);
    var i = sa.len - 1;
    var j = sb.len - 1;
    while i >= 0 && j >= 0 {
        if sa[i] != sb[j] { return sa[i] < sb[j]; }
        i -= 1;
        j -= 1;
    }
    return sa.len < sb.len;
}

// st_finish lays the table out: each string not stored inside another, in
// order, after a 0; the others at the end of the one they end.
fn st_finish(t: StrTab&) {
    let n = t.at.len;
    var order: i64[>..] = [];
    for i in n { order.push(i); }
    sort(order) { a, b => strrev_less(t, a, b) };
    var inside: i64[>..] = [];  // per string: the string it is stored in, -1 for none
    for i in n { inside.push(-1); }
    if n > 0 {
        var e = order[n - 1];
        var k = n - 2;
        while k >= 0 {
            let c = order[k];
            let se = st_str(t, e);
            let sc = st_str(t, c);
            if se.len > sc.len && se[se.len - sc.len..] == sc { inside[c] = e; }
            else { e = c; }
            k -= 1;
        }
    }
    t.out.clear();
    t.out.push(0);
    for i in n {
        if inside[i] >= 0 { continue; }
        t.pos[i] = t.out.len;
        t.out.append(st_str(t, i));
        t.out.push(0);
    }
    for i in n {
        let e = inside[i];
        if e >= 0 { t.pos[i] = t.pos[e] + t.len[e] - t.len[i]; }
    }
}

// A Shdr is a section header as written, and what it is: a section of the
// program (sect), its relocations (rela), or a table.
struct Shdr {
    name:    i64 = -1,
    typ:     u32 = 0,
    flags:   u64 = 0,
    off:     i64 = 0,
    size:    i64 = 0,
    link:    u32 = 0,
    info:    u32 = 0,
    align:   i64 = 1,
    entsize: i64 = 0,
    sect:    i64 = -1,
    rela:    i64 = -1,
}

// An ElfSym is a symbol as written, with what it came from and its place.
struct ElfSym {
    name:  i64 = -1,
    info:  u8  = 0,
    other: u8  = 0,
    shndx: u16 = 0,
    value: i64 = 0,
    size:  i64 = 0,
    order: i64 = 0,
    sym:   i64 = -1, // the program's symbol, or -1
    sect:  i64 = -1, // the section of a section symbol, or -1
    map:   i64 = -1, // the mapping symbol, or -1
}

root struct ElfOut {
    shdrs:  Shdr[>..]   = [],
    syms:   ElfSym[>..] = [],
    symidx: i64[>..]    = [], // per program symbol: its index in .symtab, 0 for none
    secsym: i64[>..]    = [], // per section: its section symbol's index
    shidx:  i64[>..]    = [], // per section: its header's index
}

// emits_name says whether a symbol of that name goes into the object:
// not the .L names nor the numeric local labels.
fn emits_name(name: const u8[:]) -> bool {
    if name.len >= 2 && name[0] == '.' && name[1] == 'L' { return false; }
    return name.len > 0 && name[0] != 2;
}

fn put16(out: u8[>..]&, v: u64) { for i in 2 { out.push(((v >> (8 * i)) & 0xFF) as u8); } }
fn put32(out: u8[>..]&, v: u64) { for i in 4 { out.push(((v >> (8 * i)) & 0xFF) as u8); } }
fn put64(out: u8[>..]&, v: u64) { for i in 8 { out.push(((v >> (8 * i)) & 0xFF) as u8); } }

fn pad_to(out: u8[>..]&, align: i64) {
    if align <= 1 { return; }
    while (out.len & (align - 1)) != 0 { out.push(0); }
}

fn align_up(v: i64, a: i64) -> i64 { if a <= 1 { v } else { (v + a - 1) & ~(a - 1) } }

// write_elf writes the object of an assembled program.
fn write_elf(p: Prog&, out: u8[>..]&) -> u8[>..] {
    var e = ElfOut { .. };
    var strtab = StrTab { .. };
    var shstr = StrTab { .. };
    // relocations per section
    var nrel: i64[>..] = [];
    for k in p.secs.len { nrel.push(0); }
    for r in p.relocs { nrel[r.sect] += 1; }
    // the section headers
    e.shdrs.push(Shdr { .. });
    for k in p.secs.len {
        let s = p.secs[k];
        e.shidx.push(e.shdrs.len);
        e.shdrs.push(Shdr { typ: s.typ, flags: s.flags, size: s.size, align: s.align, entsize: s.entsize, sect: k });
        if nrel[k] > 0 {
            e.shdrs.push(Shdr { typ: SHT_RELA, flags: SHF_INFO_LINK, size: nrel[k] * 24, align: 8, entsize: 24, rela: k });
        }
    }
    let symtab_ix = e.shdrs.len;
    e.shdrs.push(Shdr { typ: SHT_SYMTAB, align: 8, entsize: 24 });
    let strtab_ix = e.shdrs.len;
    e.shdrs.push(Shdr { typ: SHT_STRTAB, align: 1 });
    let shstr_ix = e.shdrs.len;
    e.shdrs.push(Shdr { typ: SHT_STRTAB, align: 1 });

    // the symbols: locals in the order made, then the others
    var locals: ElfSym[>..] = [];
    for k in p.secs.len {
        locals.push(ElfSym { info: 3, shndx: e.shidx[k] as u16, order: p.secs[k].order, sect: k });
    }
    for m, j in p.maps {
        if m.gone { continue; }
        locals.push(ElfSym { shndx: e.shidx[m.sect] as u16, value: m.off, order: m.order, map: j });
    }
    var globals: ElfSym[>..] = [];
    for s, i in symtab.syms {
        let name = sym_name(i);
        if !emits_name(name) { continue; }
        let bind_global = s.global || s.weak;
        var shndx: u16 = 0;
        if s.defined {
            if s.sect == SECT_ABS { shndx = SHN_ABS; }
            else if s.sect >= 0 { shndx = e.shidx[s.sect] as u16; }
            else { continue; } // set relative to an undefined symbol: not written
        }
        let es = ElfSym { info: s.typ, other: s.vis, shndx: shndx, value: if s.defined { s.value } else { 0 }, size: s.size, order: s.order, sym: i };
        if s.defined && !bind_global {
            locals.push(es);
        } else if bind_global || s.used {
            var g = es;
            g.info = (if s.weak { 2 } else { 1 }) << 4 | s.typ;
            globals.push(g);
        }
    }
    sort(locals) { a, b => a.order < b.order };
    sort(globals) { a, b => a.order < b.order };
    e.syms.push(ElfSym { .. });
    for s in locals { e.syms.push(s); }
    let first_global = e.syms.len;
    for s in globals { e.syms.push(s); }
    for i in symtab.syms.len { e.symidx.push(0); }
    for k in p.secs.len { e.secsym.push(0); }
    for s, i in e.syms {
        if s.sym >= 0 { e.symidx[s.sym] = i; }
        if s.sect >= 0 { e.secsym[s.sect] = i; }
    }
    // the names
    for i in e.syms.len {
        let s = e.syms[i];
        if s.sym >= 0 { e.syms[i].name = st_add(strtab, sym_name(s.sym)); }
        else if s.map >= 0 { e.syms[i].name = st_add(strtab, if p.maps[s.map].code { "$x" } else { "$d" }); }
    }
    st_finish(strtab);
    st_add(shstr, ".symtab");
    st_add(shstr, ".strtab");
    st_add(shstr, ".shstrtab");
    for i in 1..e.shdrs.len {
        let h = e.shdrs[i];
        if h.sect >= 0 { e.shdrs[i].name = st_add(shstr, sect_name(p, h.sect)); }
        else if h.rela >= 0 {
            var n: u8[>..] = [];
            format(n, ".rela", sect_name(p, h.rela));
            e.shdrs[i].name = st_add(shstr, n);
        }
    }
    e.shdrs[symtab_ix].name = st_add(shstr, ".symtab");
    e.shdrs[strtab_ix].name = st_add(shstr, ".strtab");
    e.shdrs[shstr_ix].name = st_add(shstr, ".shstrtab");
    st_finish(shstr);

    // the layout
    var off: i64 = 64;
    for i in 1..e.shdrs.len {
        let h .= e.shdrs[i];
        if h.sect < 0 { continue; }
        // BFD aligns a section in the file to its alignment, at most 8 bytes
        off = align_up(off, if h.align > 8 { 8 } else { h.align });
        h.off = off;
        if h.typ != SHT_NOBITS { off += h.size; }
    }
    let st .= e.shdrs[symtab_ix];
    off = align_up(off, 8);
    st.off = off;
    st.size = e.syms.len * 24;
    st.link = strtab_ix as u32;
    st.info = first_global as u32;
    off += st.size;
    let sst .= e.shdrs[strtab_ix];
    sst.off = off;
    sst.size = strtab.out.len;
    off += sst.size;
    for i in 1..e.shdrs.len {
        let h .= e.shdrs[i];
        if h.rela < 0 { continue; }
        off = align_up(off, 8);
        h.off = off;
        h.link = symtab_ix as u32;
        h.info = e.shidx[h.rela] as u32;
        off += h.size;
    }
    let shs .= e.shdrs[shstr_ix];
    shs.off = off;
    shs.size = shstr.out.len;
    off += shs.size;
    let shoff = align_up(off, 8);

    // the bytes
    out.clear();
    out.append([0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    put16(out, 1);                       // ET_REL
    put16(out, EM_AARCH64);
    put32(out, 1);                       // EV_CURRENT
    put64(out, 0);                       // entry
    put64(out, 0);                       // phoff
    put64(out, shoff as u64);
    put32(out, 0);                       // flags
    put16(out, 64);                      // ehsize
    put16(out, 0);                       // phentsize
    put16(out, 0);                       // phnum
    put16(out, 64);                      // shentsize
    put16(out, e.shdrs.len as u64);
    put16(out, shstr_ix as u64);
    for i in 1..e.shdrs.len {
        let h = e.shdrs[i];
        if h.sect < 0 || h.typ == SHT_NOBITS { continue; }
        while out.len < h.off { out.push(0); }
        let s = p.secs[h.sect];
        out.append(p.image[s.start..s.start + s.size]);
    }
    while out.len < st.off { out.push(0); }
    for s in e.syms {
        put32(out, st_pos(strtab, s.name) as u64);
        out.push(s.info);
        out.push(s.other);
        put16(out, s.shndx);
        put64(out, s.value as! u64);
        put64(out, s.size as! u64);
    }
    out.append(strtab.out);
    for i in 1..e.shdrs.len {
        let h = e.shdrs[i];
        if h.rela < 0 { continue; }
        while out.len < h.off { out.push(0); }
        for r in p.relocs {
            if r.sect != h.rela { continue; }
            let symi = if r.sym >= 0 { e.symidx[r.sym] } else { e.secsym[r.tsect] };
            put64(out, r.off as u64);
            put64(out, ((symi as u64) << 32) | (r.typ as u64));
            put64(out, r.addend as! u64);
        }
    }
    out.append(shstr.out);
    while out.len < shoff { out.push(0); }
    for h in e.shdrs {
        put32(out, st_pos(shstr, h.name) as u64);
        put32(out, h.typ);
        put64(out, h.flags);
        put64(out, 0);                   // addr
        put64(out, h.off as u64);
        put64(out, h.size as u64);
        put32(out, h.link);
        put32(out, h.info);
        put64(out, (if h.typ == 0 { 0 } else { h.align }) as u64);
        put64(out, h.entsize as u64);
    }
    return err_text("");
}

// assemble_object assembles a program to an ELF64 object for AArch64.
fn assemble_object(l: Listing&, src: const u8[:]) -> u8[>..] {
    var p = Prog { .. };
    l.bytes.clear();
    l.spans.clear();
    l.err_line = -1;
    let err = assemble_prog(p, l, src, true, 0);
    if err.len > 0 { return err; }
    return write_elf(p, l.bytes);
}
