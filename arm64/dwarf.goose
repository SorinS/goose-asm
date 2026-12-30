// arm64.dwarf: line tables and the compilation unit, as GNU as writes them
// for AArch64 (dwarf2dbg.c): from .file N "name" and .loc directives, or
// with -g from each instruction's line of the source.
//
// A row of the line table is made at each .loc, at the address of the
// instruction after it (two .loc lines in a row make two rows there); with
// -g and no .loc, at each instruction, its source line in file 1. Each
// section with rows is a sequence: DW_LNE_set_address, then per row the
// changes of file, column, discriminator, isa and is_stmt, the flags, and
// the line and address advance, as a special opcode where one fits, else
// DW_LNS_advance_line, DW_LNS_const_add_pc or DW_LNS_advance_pc; then the
// section's end and DW_LNE_end_sequence.
//
// The DWARF version is 2 with -g and 3 for .loc alone (GNU as's levels),
// for the line table and the compilation unit; the line table's minimum
// instruction length is 4, line base -5, line range 14, opcode base 10
// (13 in version 3). The compilation unit names the input (or file 1), its
// directory, the producer, MIPS assembler as the language (GNU as's for
// assembly), and the code's addresses: low_pc and high_pc for one section,
// DW_AT_ranges and .debug_ranges for more; a subprogram for each
// symbol of type function that has a size. .debug_aranges lists the
// sections with rows. The fields relocations fill are 0 (the addend is the
// relocation's).
//
// A Mach-O object's are llvm-mc's (Apple clang's assembler), DWARF version
// 4 (dwarf_sections_mc): the line table's minimum instruction length 1 and
// opcode base 13; .loc's column and isa 0 unless given; a row at the next
// instruction or data; with -g, rows for __text alone, and the compilation
// unit with a DW_TAG_label for each label there that goes in the symbol
// table, its name without a leading underscore, and no .debug_str (the
// strings in place).

namespace arm64;

import std;

let DW_LINE_BASE = -5;
let DW_LINE_RANGE = 14;

// A DwRow is a row of the line table: its section and address, and the
// .loc state there.
struct DwRow {
    sect:     i64  = 0,
    addr:     i64  = 0,
    file:     i64  = 1,
    line:     i64  = 1,
    col:      i64  = 0,
    is_stmt:  bool = true,
    bblock:   bool = false,
    prologue: bool = false,
    epilogue: bool = false,
    isa:      i64  = 0,
    discrim:  i64  = 0,
}

root struct DwarfState {
    names:    u8[>..]    = [],  // the files' and directories' names
    files:    i64[>..]   = [],  // per file N (from 1): its name in names, start, end, and directory (0 none): 4 a file
    dirs:     i64[>..]   = [],  // per directory (from 1): its name's start and end
    rows:     DwRow[>..] = [],
    pending:  bool       = false,
    cur:      DwRow      = DwRow { .. },
    loc_seen: bool       = false, // .file N or .loc: rows from .loc alone
    mc:       bool       = false, // llvm-mc's ways (a Mach-O object)
    gfiles:   i64[>..]   = [],    // -g's files (from 1): each name's start and end in names
    gfile:    i64        = 0,     // -g's last row's file and line
    gline:    i64        = 0,
}

// dwarf_gfile is -g's number for a source file (the input first, then
// each file .include reads, in the order their instructions come).
fn dwarf_gfile(st: DwarfState&, name: const u8[:]) -> i64 {
    for k in st.gfiles.len / 2 {
        if dw_name(st, st.gfiles[2 * k], st.gfiles[2 * k + 1]) == name { return k + 1; }
    }
    st.gfiles.push(st.names.len);
    st.names.append(name);
    st.gfiles.push(st.names.len);
    return st.gfiles.len / 2;
}

fn dw_name(st: DwarfState&, at: i64, end: i64) -> const u8[:] { st.names[at..end] }

// dwarf_file reads .file N "name": file N, its directory the name's part
// before the last '/'.
fn dwarf_file(st: DwarfState&, args: const u8[:]) -> u8[>..] {
    let t = trim(args);
    var i = 0;
    while i < t.len && t[i] >= '0' && t[i] <= '9' { i += 1; }
    let n, ok = parse_int(t[..i], 10);
    if !ok || n < 1 || n > 10000 { return err_text(".file needs a number from 1"); }
    var name: u8[>..] = [];
    let used, oks = parse_string(trim(t[i..]), name);
    if !oks { return err_text(".file N needs a file name"); }
    var dname: u8[>..] = [];
    let rest = trim(trim(t[i..])[used..]);
    if rest.len > 0 {
        // llvm-mc's .file N "directory" "name"
        if !st.mc { return err_text(".file N takes a file name alone"); }
        var second: u8[>..] = [];
        let used2, ok2 = parse_string(rest, second);
        if !ok2 || trim(rest[used2..]).len > 0 { return err_text(".file N takes a directory and a file name"); }
        dname.append(name);
        name.clear();
        name.append(second);
    }
    if st.mc && 4 * (n - 1) > st.files.len { return err_text(".file numbers start at 1 and leave none out"); }
    st.loc_seen = true;
    var slash = -1;
    if dname.len == 0 { for c, k in name { if c == '/' { slash = k; } } }
    var dir: i64 = 0;
    if slash > 0 || dname.len > 0 {
        let d = if dname.len > 0 { dname[..] } else { name[..slash] };
        for di in st.dirs.len / 2 {
            if dw_name(st, st.dirs[2 * di], st.dirs[2 * di + 1]) == d { dir = di + 1; }
        }
        if dir == 0 {
            st.dirs.push(st.names.len);
            st.names.append(d);
            st.dirs.push(st.names.len);
            dir = st.dirs.len / 2;
        }
    }
    while st.files.len < 4 * n { st.files.push(0); }
    let base = if slash >= 0 { name[slash + 1..] } else { name[..] };
    st.files[4 * (n - 1)] = 1;
    st.files[4 * (n - 1) + 1] = st.names.len;
    st.names.append(base);
    st.files[4 * (n - 1) + 2] = st.names.len;
    st.files[4 * (n - 1) + 3] = dir;
    return err_text("");
}

// dwarf_loc reads .loc file line [column] [options], at an address: a row
// at the next instruction (one pending is made at addr first).
fn dwarf_loc(st: DwarfState&, args: const u8[:], sect: i64, addr: i64) -> u8[>..] {
    let f = words(trim(args));
    if f.len < 2 { return err_text(".loc needs a file and a line"); }
    let file, ok1 = parse_int(f[0], 10);
    let line, ok2 = parse_int(f[1], 10);
    if !ok1 || !ok2 || file < 1 || line < 0 { return err_text("bad .loc file or line"); }
    if 4 * file > st.files.len || st.files[4 * (file - 1)] == 0 { return str(".loc of file ", file, ", which no .file names"); }
    if st.pending { dwarf_row(st, sect, addr); }
    st.loc_seen = true;
    // GNU keeps the column, is_stmt and isa the last .loc left unless given;
    // llvm-mc keeps is_stmt alone
    var r = DwRow { file: file, line: line, col: if st.mc { 0 } else { st.cur.col }, is_stmt: st.cur.is_stmt,
                    isa: if st.mc { 0 } else { st.cur.isa } };
    var k = 2;
    if k < f.len && f[k].len > 0 && f[k][0] >= '0' && f[k][0] <= '9' {
        let c, okc = parse_int(f[k], 10);
        if !okc { return err_text("bad .loc column"); }
        r.col = c;
        k += 1;
    }
    while k < f.len {
        let w = f[k];
        if w == "basic_block" { r.bblock = true; k += 1; continue; }
        if w == "prologue_end" { r.prologue = true; k += 1; continue; }
        if w == "epilogue_begin" { r.epilogue = true; k += 1; continue; }
        if (w == "is_stmt" || w == "isa" || w == "discriminator" || w == "view") && k + 1 < f.len {
            let v, okv = parse_int(f[k + 1], 10);
            if w != "view" && (!okv || v < 0) { return str("bad .loc ", w); }
            if w == "is_stmt" {
                if v > 1 { return err_text("is_stmt is 0 or 1"); }
                r.is_stmt = v == 1;
            } else if w == "isa" {
                r.isa = v;
            } else if w == "discriminator" {
                r.discrim = v;
            }
            k += 2;
            continue;
        }
        return str("unknown .loc option ", quoted(w));
    }
    st.cur = r;
    st.pending = true;
    return err_text("");
}

// dwarf_row makes the pending .loc's row at an address.
fn dwarf_row(st: DwarfState&, sect: i64, addr: i64) {
    var r = st.cur;
    r.sect = sect;
    r.addr = addr;
    st.rows.push(r);
    st.pending = false;
    // the flags and discriminator are the row's alone
    st.cur.bblock = false;
    st.cur.prologue = false;
    st.cur.epilogue = false;
    st.cur.discrim = 0;
}

// dwarf_insn is an instruction at an address of a section, from a line of
// a source file (dwarf_gfile's number): the pending .loc's row, or with -g
// (and no .loc) a row of its own. GNU makes one where the file or line is
// not the last row's (a macro's instructions are on the line that calls
// it); llvm-mc one per instruction, in __text alone (which text says), all
// in file 1.
fn dwarf_insn(st: DwarfState&, g: bool, sect: i64, addr: i64, file: i64, line: i64, text: bool) {
    if st.pending { dwarf_row(st, sect, addr); return; }
    if !g || st.loc_seen { return; }
    if st.mc {
        if text { st.rows.push(DwRow { sect: sect, addr: addr, file: 1, line: line }); }
        return;
    }
    if file == st.gfile && line == st.gline { return; }
    st.gfile = file;
    st.gline = line;
    st.rows.push(DwRow { sect: sect, addr: addr, file: file, line: line });
}

// dwarf_data is data at an address: for llvm-mc, the pending .loc's row.
fn dwarf_data(st: DwarfState&, sect: i64, addr: i64) {
    if st.mc && st.pending { dwarf_row(st, sect, addr); }
}

// A DwReloc is a relocation of a debug section: at off, of type typ,
// against a debug section's symbol (dsect, DS_*), a program section's
// (sect), or a program symbol (sym).
let DS_LINE = 1;
let DS_INFO = 2;
let DS_ABBREV = 3;
let DS_STR = 4;
let DS_RANGES = 5;

struct DwReloc {
    off:    i64 = 0,
    typ:    i64 = 0,
    dsect:  i64 = 0,
    sect:   i64 = -1,
    sym:    i64 = -1,
    addend: i64 = 0,
}

// A DwFunc is a subprogram: a function's symbol, its section, address and
// size, and whether it is global.
struct DwFunc {
    sym:    i64  = 0,
    sect:   i64  = 0,
    addr:   i64  = 0,
    size:   i64  = 0,
    global: bool = false,
}

root struct DwarfOut {
    line:        u8[>..]      = [],
    line_rel:    DwReloc[>..] = [],
    info:        u8[>..]      = [],
    info_rel:    DwReloc[>..] = [],
    abbrev:      u8[>..]      = [],
    aranges:     u8[>..]      = [],
    aranges_rel: DwReloc[>..] = [],
    str:         u8[>..]      = [],
    ranges:      u8[>..]      = [],
    ranges_rel:  DwReloc[>..] = [],
    has_ranges:  bool         = false,
}

// dw_inc writes a row's line and address advance (GNU as's
// emit_inc_line_addr), or with end the sequence's end.
fn dw_inc(out: u8[>..]&, line_delta: i64, addr_delta: i64, opcode_base: i64, end: bool) {
    dw_inc_x(out, line_delta, addr_delta, opcode_base, end, false);
}

// dw_inc_x is dw_inc, or with mc LLVM's MCDwarfLineAddr::encode, which
// differs at a sequence's end: no DW_LNS_advance_pc of 0.
fn dw_inc_x(out: u8[>..]&, line_delta: i64, addr_delta: i64, opcode_base: i64, end: bool, mc: bool) {
    let max_special = (255 - opcode_base) / DW_LINE_RANGE;
    if end {
        if addr_delta == max_special { out.push(8); }
        else if addr_delta != 0 || !mc { out.push(2); put_uleb_c(out, addr_delta); }
        out.append([0, 1, 1]);
        return;
    }
    var ld = line_delta;
    var tmp = ld - DW_LINE_BASE;
    var need_copy = false;
    if tmp < 0 || tmp >= DW_LINE_RANGE {
        out.push(3);
        put_sleb_c(out, ld);
        ld = 0;
        tmp = 0 - DW_LINE_BASE;
        need_copy = true;
    }
    if ld == 0 && addr_delta == 0 { out.push(1); return; }
    tmp += opcode_base;
    if addr_delta < 256 + max_special {
        let op = tmp + addr_delta * DW_LINE_RANGE;
        if op <= 255 { out.push(op as u8); return; }
        let op2 = tmp + (addr_delta - max_special) * DW_LINE_RANGE;
        if op2 <= 255 {
            out.push(8);
            out.push(op2 as u8);
            return;
        }
    }
    out.push(2);
    put_uleb_c(out, addr_delta);
    out.push(if need_copy { 1 } else { tmp as u8 });
}

// dwarf_sections writes the debug sections: g for -g; sect_size gives each
// program section's size; name, comp_dir and producer the compilation
// unit's strings; funcs the subprograms (with -g).
fn dwarf_sections(st: DwarfState&, o: DwarfOut&, g: bool, sect_size: const i64[:], name: const u8[:], comp_dir: const u8[:],
                  producer: const u8[:], funcs: const DwFunc[:]) {
    let version: i64 = if g { 2 } else { 3 };
    let opcode_base: i64 = if version == 2 { 10 } else { 13 };
    // the sections with rows, in the order of their first rows
    var order: i64[>..] = [];
    for r in st.rows {
        if !contains(order[..], r.sect) { order.push(r.sect); }
    }
    // the line table
    let ln .= o.line;
    put32(ln, 0);
    put16(ln, version as u64);
    let hl_at = ln.len;
    put32(ln, 0);
    ln.push(4);
    ln.push(1);
    ln.push(DW_LINE_BASE & 0xFF);
    ln.push(DW_LINE_RANGE);
    ln.push(opcode_base as u8);
    ln.append([0, 1, 1, 1, 1, 0, 0, 0, 1]);
    if version == 3 { ln.append([0, 0, 1]); }
    for di in st.dirs.len / 2 {
        ln.append(dw_name(st, st.dirs[2 * di], st.dirs[2 * di + 1]));
        ln.push(0);
    }
    ln.push(0);
    if st.loc_seen {
        for fi in st.files.len / 4 {
            if st.files[4 * fi] == 0 {
                // a number no .file named: an empty entry
                ln.append([0, 0, 0]);
                continue;
            }
            ln.append(dw_name(st, st.files[4 * fi + 1], st.files[4 * fi + 2]));
            ln.push(0);
            put_uleb_c(ln, st.files[4 * fi + 3]);
            ln.append([0, 0]);
        }
    } else if st.gfiles.len > 0 {
        for k in st.gfiles.len / 2 {
            ln.append(dw_name(st, st.gfiles[2 * k], st.gfiles[2 * k + 1]));
            ln.append([0, 0, 0, 0]);
        }
    } else {
        ln.append(name);
        ln.append([0, 0, 0, 0]);
    }
    ln.push(0);
    let hl = ln.len - hl_at - 4;
    for b in 4 { ln[hl_at + b] = ((hl >> (8 * b)) & 0xFF) as u8; }
    for s in order {
        ln.append([0, 9, 2]);
        o.line_rel.push(DwReloc { off: ln.len, typ: R_AARCH64_ABS64, sect: s });
        put64(ln, 0);
        var file: i64 = 1;
        var line: i64 = 1;
        var col: i64 = 0;
        var isa: i64 = 0;
        var is_stmt = true;
        var addr: i64 = 0;
        for r in st.rows {
            if r.sect != s { continue; }
            if r.file != file { file = r.file; ln.push(4); put_uleb_c(ln, file); }
            if r.col != col { col = r.col; ln.push(5); put_uleb_c(ln, col); }
            if r.discrim != 0 {
                var d: u8[>..] = [];
                put_uleb_c(d, r.discrim);
                ln.push(0);
                put_uleb_c(ln, 1 + d.len);
                ln.push(4);
                ln.append(d);
            }
            if r.isa != isa { isa = r.isa; ln.push(12); put_uleb_c(ln, isa); }
            if r.is_stmt != is_stmt { is_stmt = r.is_stmt; ln.push(6); }
            if r.bblock { ln.push(7); }
            if r.prologue && version >= 3 { ln.push(10); }
            if r.epilogue && version >= 3 { ln.push(11); }
            dw_inc(ln, r.line - line, (r.addr - addr) / 4, opcode_base, false);
            line = r.line;
            addr = r.addr;
        }
        dw_inc(ln, 0, (sect_size[s] - addr) / 4, opcode_base, true);
    }
    let ul = ln.len - 4;
    for b in 4 { ln[b] = ((ul >> (8 * b)) & 0xFF) as u8; }

    // the strings: the name, the directory, the producer, the functions
    let sr .= o.str;
    let name_at = sr.len;
    sr.append(name);
    sr.push(0);
    let dir_at = sr.len;
    sr.append(comp_dir);
    sr.push(0);
    let prod_at = sr.len;
    sr.append(producer);
    sr.push(0);

    // the abbreviations: the unit; a subprogram for each function symbol
    // with a size, DW_AT_external when one is global, and from version 3
    // DW_AT_type, an unspecified type's DIE (GNU as's PR 29517)
    let subs = funcs.len > 0;
    var efunc = false;
    for f in funcs { if f.global { efunc = true; } }
    o.has_ranges = order.len > 1;
    let ab .= o.abbrev;
    ab.append([1, 0x11, if subs { 1 } else { 0 }, 0x10, 0x06]);
    if o.has_ranges { ab.append([0x55, 0x06]); } else { ab.append([0x11, 0x01, 0x12, 0x01]); }
    ab.append([0x03, 0x0E, 0x1B, 0x0E, 0x25, 0x0E, 0x13, 0x05, 0, 0]);
    if subs {
        ab.append([2, 0x2E, 0, 0x03, 0x0E]);
        if efunc { ab.append([0x3F, 0x0C]); }
        if version > 2 { ab.append([0x49, 0x15]); }
        ab.append([0x11, 0x01, 0x12, 0x01, 0, 0]);
        if version > 2 { ab.append([3, 0x3B, 0, 0, 0]); }
    }
    ab.push(0);

    // the compilation unit
    let inf .= o.info;
    put32(inf, 0);
    put16(inf, version as u64);
    o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS32, dsect: DS_ABBREV });
    put32(inf, 0);
    inf.push(8);
    inf.push(1);
    o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS32, dsect: DS_LINE });
    put32(inf, 0);
    if o.has_ranges {
        o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS32, dsect: DS_RANGES });
        put32(inf, 0);
    } else if order.len == 1 {
        o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS64, sect: order[0] });
        put64(inf, 0);
        o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS64, sect: order[0], addend: sect_size[order[0]] });
        put64(inf, 0);
    } else {
        put64(inf, 0);
        put64(inf, 0);
    }
    for at in [name_at, dir_at, prod_at] {
        o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS32, dsect: DS_STR, addend: at });
        put32(inf, 0);
    }
    put16(inf, 0x8001);
    if subs {
        // the unspecified type's place, its ULEB128 in each subprogram
        // sized as GNU as relaxes it
        var tsize: i64 = 1;
        var tplace: i64 = 0;
        loop {
            var size = inf.len;
            for f in funcs { size += 1 + 4 + (if efunc { 1 } else { 0 }) + (if version > 2 { tsize } else { 0 }) + 16; }
            tplace = size;
            var need: i64 = 1;
            var v = tplace >> 7;
            while v != 0 { need += 1; v = v >> 7; }
            if need <= tsize || version <= 2 { break; }
            tsize = need;
        }
        for f in funcs {
            inf.push(2);
            o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS32, dsect: DS_STR, addend: sr.len });
            put32(inf, 0);
            sr.append(sym_name(f.sym));
            sr.push(0);
            if efunc { inf.push(if f.global { 1 } else { 0 }); }
            if version > 2 {
                var v = tplace;
                for k in tsize {
                    let more = k + 1 < tsize;
                    inf.push(((v & 0x7F) | (if more { 0x80 } else { 0 })) as u8);
                    v = v >> 7;
                }
            }
            o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS64, sym: f.sym });
            put64(inf, 0);
            o.info_rel.push(DwReloc { off: inf.len, typ: R_AARCH64_ABS64, sym: f.sym, addend: f.size });
            put64(inf, 0);
        }
        if version > 2 { inf.push(3); }
        inf.push(0);
    }
    let il = inf.len - 4;
    for b in 4 { inf[b] = ((il >> (8 * b)) & 0xFF) as u8; }

    // the address ranges
    let ar .= o.aranges;
    put32(ar, 0);
    put16(ar, 2);
    o.aranges_rel.push(DwReloc { off: ar.len, typ: R_AARCH64_ABS32, dsect: DS_INFO });
    put32(ar, 0);
    ar.push(8);
    ar.push(0);
    while ar.len % 16 != 0 { ar.push(0); }
    for s in order {
        o.aranges_rel.push(DwReloc { off: ar.len, typ: R_AARCH64_ABS64, sect: s });
        put64(ar, 0);
        put64(ar, sect_size[s] as u64);
    }
    put64(ar, 0);
    put64(ar, 0);
    let al = ar.len - 4;
    for b in 4 { ar[b] = ((al >> (8 * b)) & 0xFF) as u8; }

    // the ranges of more than one section: a base address of 0, then each
    if o.has_ranges {
        let rg .= o.ranges;
        put64(rg, 0xFFFFFFFFFFFFFFFF);
        put64(rg, 0);
        for s in order {
            o.ranges_rel.push(DwReloc { off: rg.len, typ: R_AARCH64_ABS64, sect: s });
            put64(rg, 0);
            o.ranges_rel.push(DwReloc { off: rg.len, typ: R_AARCH64_ABS64, sect: s, addend: sect_size[s] });
            put64(rg, 0);
        }
        put64(rg, 0);
        put64(rg, 0);
    }
}

// A DwLabel is a label for llvm-mc's -g: its name (in DwarfState.names,
// from at to end), line and address in __text.
struct DwLabel {
    at:   i64 = 0,
    end:  i64 = 0,
    line: i64 = 0,
    addr: i64 = 0,
}

// dwarf_sections_mc writes the debug sections as llvm-mc does for a Mach-O
// object: g for -g (taken back by a .file N); text the __text section, its
// size text_size; name the input (file 1 with -g), comp_dir and producer
// the compilation unit's; labels the labels in __text. o.line always (when
// there are rows), o.info, o.abbrev and o.aranges with -g. Each address is
// a relocation against its section (sect), its field the address.
fn dwarf_sections_mc(st: DwarfState&, o: DwarfOut&, g: bool, sect_size: const i64[:], text: i64, name: const u8[:], comp_dir: const u8[:],
                     producer: const u8[:], labels: const DwLabel[:]) {
    let gen = g && !st.loc_seen;
    var order: i64[>..] = [];
    for r in st.rows {
        if !contains(order[..], r.sect) { order.push(r.sect); }
    }
    if order.len == 0 && !gen { return; }
    // the file table: .file's, or with -g the input (its directory apart)
    var dirs: u8[>..] = [];   // each directory's name and a 0
    var files: u8[>..] = [];  // each file's entry
    var nd: i64 = 0;
    if gen {
        var slash = -1;
        for c, k in name { if c == '/' { slash = k; } }
        if slash > 0 {
            dirs.append(name[..slash]);
            dirs.push(0);
            files.append(name[slash + 1..]);
            files.push(0);
            files.push(1);
        } else {
            files.append(name);
            files.push(0);
            files.push(0);
        }
        files.append([0, 0]);
    } else {
        for di in st.dirs.len / 2 {
            dirs.append(dw_name(st, st.dirs[2 * di], st.dirs[2 * di + 1]));
            dirs.push(0);
        }
        for fi in st.files.len / 4 {
            files.append(dw_name(st, st.files[4 * fi + 1], st.files[4 * fi + 2]));
            files.push(0);
            put_uleb_c(files, st.files[4 * fi + 3]);
            files.append([0, 0]);
        }
    }
    let ln .= o.line;
    put32(ln, 0);
    put16(ln, 4);
    let hl_at = ln.len;
    put32(ln, 0);
    ln.append([1, 1, 1]);
    ln.push(DW_LINE_BASE & 0xFF);
    ln.push(DW_LINE_RANGE);
    ln.push(13);
    ln.append([0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
    ln.append(dirs);
    ln.push(0);
    ln.append(files);
    ln.push(0);
    let hl = ln.len - hl_at - 4;
    for b in 4 { ln[hl_at + b] = ((hl >> (8 * b)) & 0xFF) as u8; }
    for s in order {
        var file: i64 = 1;
        var line: i64 = 1;
        var col: i64 = 0;
        var isa: i64 = 0;
        var is_stmt = true;
        var addr: i64 = -1;
        for r in st.rows {
            if r.sect != s { continue; }
            if r.file != file { file = r.file; ln.push(4); put_uleb_c(ln, file); }
            if r.col != col { col = r.col; ln.push(5); put_uleb_c(ln, col); }
            if r.discrim != 0 {
                var d: u8[>..] = [];
                put_uleb_c(d, r.discrim);
                ln.push(0);
                put_uleb_c(ln, 1 + d.len);
                ln.push(4);
                ln.append(d);
            }
            if r.isa != isa { isa = r.isa; ln.push(12); put_uleb_c(ln, isa); }
            if r.is_stmt != is_stmt { is_stmt = r.is_stmt; ln.push(6); }
            if r.bblock { ln.push(7); }
            if r.prologue { ln.push(10); }
            if r.epilogue { ln.push(11); }
            if addr < 0 {
                // the sequence's first row: its address, then the line
                ln.append([0, 9, 2]);
                o.line_rel.push(DwReloc { off: ln.len, typ: 0, sect: s, addend: r.addr });
                put64(ln, r.addr as u64);
                dw_inc_x(ln, r.line - line, 0, 13, false, true);
            } else {
                dw_inc_x(ln, r.line - line, r.addr - addr, 13, false, true);
            }
            line = r.line;
            addr = r.addr;
        }
        dw_inc_x(ln, 0, sect_size[s] - addr, 13, true, true);
    }
    let ul = ln.len - 4;
    for b in 4 { ln[b] = ((ul >> (8 * b)) & 0xFF) as u8; }
    if !gen { return; }

    // the abbreviations: the compilation unit, a label
    o.abbrev.append([1, 0x11, 1, 0x10, 0x17, 0x11, 0x01, 0x12, 0x01, 0x03, 0x08, 0x1B, 0x08, 0x25, 0x08, 0x13, 0x05, 0, 0]);
    o.abbrev.append([2, 0x0A, 0, 0x03, 0x08, 0x3A, 0x06, 0x3B, 0x06, 0x11, 0x01, 0, 0, 0]);

    // the compilation unit
    let inf .= o.info;
    put32(inf, 0);
    put16(inf, 4);
    put32(inf, 0);
    inf.push(8);
    inf.push(1);
    put32(inf, 0);
    o.info_rel.push(DwReloc { off: inf.len, typ: 0, sect: text, addend: 0 });
    put64(inf, 0);
    o.info_rel.push(DwReloc { off: inf.len, typ: 0, sect: text, addend: sect_size[text] });
    put64(inf, sect_size[text] as u64);
    inf.append(name);
    inf.push(0);
    inf.append(comp_dir);
    inf.push(0);
    inf.append(producer);
    inf.push(0);
    put16(inf, 0x8001);
    for lb in labels {
        inf.push(2);
        inf.append(dw_name(st, lb.at, lb.end));
        inf.push(0);
        put32(inf, 1);
        put32(inf, lb.line as u64);
        o.info_rel.push(DwReloc { off: inf.len, typ: 0, sect: text, addend: lb.addr });
        put64(inf, lb.addr as u64);
    }
    inf.push(0);
    let il = inf.len - 4;
    for b in 4 { inf[b] = ((il >> (8 * b)) & 0xFF) as u8; }

    // the address ranges: __text
    let ar .= o.aranges;
    put32(ar, 0);
    put16(ar, 2);
    put32(ar, 0);
    ar.push(8);
    ar.push(0);
    while ar.len % 16 != 0 { ar.push(0); }
    o.aranges_rel.push(DwReloc { off: ar.len, typ: 0, sect: text, addend: 0 });
    put64(ar, 0);
    put64(ar, sect_size[text] as u64);
    put64(ar, 0);
    put64(ar, 0);
    let al = ar.len - 4;
    for b in 4 { ar[b] = ((al >> (8 * b)) & 0xFF) as u8; }
}
