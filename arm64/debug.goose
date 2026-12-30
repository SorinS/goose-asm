// arm64.debug: an object's debug and unwind information: the .cfi_*
// directives (cfi.goose) and --cfi's functions, .file N, .loc and -g
// (dwarf.goose), as GNU as writes them into an ELF object and llvm-mc into a
// Mach-O one. The second pass records them; at its end debug_finish adds
// the sections they make to the program, with their relocations and the
// places of their symbols, for the object's writer.
//
// ELF: .debug_line, .debug_info, .debug_abbrev, .debug_aranges,
// .debug_str and .debug_ranges, then .eh_frame and .debug_frame, as GNU as
// makes them; their section symbols in GNU's order (info, abbrev, line,
// the $d at the end of .eh_frame's first CIE, ranges, str, aranges,
// .eh_frame, .debug_frame). Mach-O: __LD,__compact_unwind for every FDE and
// __TEXT,__eh_frame for those compact unwind cannot describe, then
// __DWARF's __debug_info, __debug_abbrev, __debug_aranges and __debug_line,
// as llvm-mc makes them.

namespace arm64;

import std;

var dbg_cfi = CfiState { .. };
var dbg_dw = DwarfState { .. };
var dbg_g:     bool = false;   // -g
var dbg_synth: bool = false;   // --cfi
var dbg_name:  u8[>..];        // the input's name, the compilation directory, the producer
var dbg_dir:   u8[>..];
var dbg_prod:  u8[>..];
var dbg_labels: i64[>..];      // llvm-mc's -g: each label in __text, its symbol, line and address
var dbg_why:   u8[>..];        // --cfi: a line for each function given no unwind information, and why

// The options of the assembly being made, which assemble_file sets from
// its Options and puts back after: -g, --cfi, the compilation unit's name,
// directory and producer, a Mach-O object's prefix of global names.
var dbg_opt_g:      bool = false;
var dbg_opt_cfi:    bool = false;
var dbg_opt_name:   u8[>..];
var dbg_opt_dir:    u8[>..];
var dbg_opt_prod:   u8[>..];
var dbg_opt_prefix: u8[>..];

fn debug_options(g: bool, cfi: bool, name: const u8[:], dir: const u8[:], producer: const u8[:], prefix: const u8[:]) {
    dbg_opt_g = g;
    dbg_opt_cfi = cfi;
    dbg_opt_name.clear();
    dbg_opt_name.append(name);
    dbg_opt_dir.clear();
    dbg_opt_dir.append(dir);
    dbg_opt_prod.clear();
    dbg_opt_prod.append(producer);
    dbg_opt_prefix.clear();
    dbg_opt_prefix.append(prefix);
}

// is_data_directive says whether a directive makes data, which takes the
// row of a .loc before it in llvm-mc's line table.
fn is_data_directive(name: const u8[:]) -> bool {
    return name == ".byte" || name == ".hword" || name == ".short" || name == ".2byte" || name == ".word" || name == ".long" ||
           name == ".int" || name == ".4byte" || name == ".quad" || name == ".xword" || name == ".dword" || name == ".8byte" ||
           name == ".ascii" || name == ".asciz" || name == ".string" || name == ".zero" || name == ".skip" || name == ".space" ||
           name == ".fill" || name == ".uleb128" || name == ".sleb128" || name == ".float" || name == ".single" ||
           name == ".double" || name == ".float16" || name == ".incbin";
}

// R_MACHO_SECT64 is a Mach-O object's address of a place in a section,
// relocated against the section (not a symbol), as llvm-mc relocates the
// addresses of the debug sections and of __compact_unwind.
let R_MACHO_SECT64 = 0x10000;

// debug_reset sets the state up for an assembly: g for -g, synth for
// --cfi, macho for a Mach-O object; name, dir and producer are the
// compilation unit's (empty for the defaults: "a.s", "", GNU as's or
// llvm-mc's producer).
fn debug_reset(g: bool, synth: bool, macho: bool, name: const u8[:], dir: const u8[:], producer: const u8[:]) {
    dbg_cfi.fdes.clear();
    dbg_cfi.insns.clear();
    dbg_cfi.esc.clear();
    dbg_cfi.open = false;
    dbg_cfi.addr = 0;
    dbg_cfi.cfa_off = 0;
    dbg_cfi.saved.clear();
    dbg_cfi.eh_frame = true;
    dbg_cfi.debug_frame = false;
    dbg_dw.names.clear();
    dbg_dw.files.clear();
    dbg_dw.dirs.clear();
    dbg_dw.rows.clear();
    dbg_dw.pending = false;
    dbg_dw.cur = DwRow { .. };
    dbg_dw.loc_seen = false;
    dbg_dw.mc = macho;
    dbg_dw.gfiles.clear();
    dbg_dw.gfile = 0;
    dbg_dw.gline = 0;
    dbg_g = g;
    dbg_synth = synth;
    dbg_name.clear();
    dbg_name.append(if name.len > 0 { name } else { "a.s" });
    dbg_dir.clear();
    dbg_dir.append(dir);
    dbg_prod.clear();
    if producer.len > 0 { dbg_prod.append(producer); }
    else if macho { dbg_prod.append("llvm-mc (based on LLVM 23.1.6)"); }
    else { dbg_prod.append("GNU AS 2.47"); }
    dbg_labels.clear();
    dbg_why.clear();
    if !macho { let one = dwarf_gfile(dbg_dw, dbg_name); }
}

// debug_directive runs .cfi_*, .loc or .file N (name with its dot) in the
// second pass of an object; a flat image keeps none of them.
fn debug_directive(p: Prog&, name: const u8[:], args: const u8[:]) -> u8[>..] {
    if cur_pass != 2 || !obj_mode { return err_text(""); }
    let loc = p.secs[cur_sect].loc;
    if name == ".loc" { return dwarf_loc(dbg_dw, args, cur_sect, loc); }
    if name == ".file" { return dwarf_file(dbg_dw, args); }
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if macho_mode {
        if name == ".cfi_personality" || name == ".cfi_lsda" {
            return str(name, " is not supported in a Mach-O object");
        }
        if name == ".cfi_sections" {
            for o in ops { if trim(o) != ".eh_frame" { return err_text("a Mach-O object's unwind information is in __eh_frame alone"); } }
            return err_text("");
        }
        if name == ".cfi_signal_frame" || name == ".cfi_return_column" || name == ".cfi_startproc" && ops.len > 0 {
            // what llvm-mc writes for these is not checked here
            return str(name, if name == ".cfi_startproc" { " simple" } else { "" }, " is not supported in a Mach-O object");
        }
    }
    return cfi_directive(dbg_cfi, name[1..], ops, cur_sect, loc);
}

// debug_insn is an instruction of item n about to be made, in the second
// pass of an object: a row of the line table.
fn debug_insn(p: Prog&, n: i64) {
    if cur_pass != 2 || !obj_mode { return; }
    let it = p.items[n];
    var file: i64 = 1;
    var line = it.line + 1;
    if it.file > 0 {
        // GNU names the included file; llvm-mc puts its lines in file 1
        line = it.fline + 1;
        if !macho_mode { file = dwarf_gfile(dbg_dw, file_name(it.file)); }
    }
    // GNU gives a repeat's statements their own lines, llvm-mc the repeat's
    if !macho_mode && it.gline >= 0 { line = it.gline + 1; }
    dwarf_insn(dbg_dw, dbg_g, cur_sect, p.secs[cur_sect].loc, file, line, cur_sect == 0);
}

// debug_data is data about to be made, in the second pass: llvm-mc's row
// of a .loc before it.
fn debug_data(p: Prog&) {
    if cur_pass != 2 || !obj_mode { return; }
    dwarf_data(dbg_dw, cur_sect, p.secs[cur_sect].loc);
}

// debug_label is a label of item n defined in the second pass: for
// llvm-mc's -g, a DW_TAG_label when it is in __text and goes in the symbol
// table.
fn debug_label(p: Prog&, sym: i64, n: i64) {
    if cur_pass != 2 || !macho_mode || !dbg_g || cur_sect != 0 || !emits_name(sym_name(sym)) { return; }
    let it = p.items[n];
    dbg_labels.push(sym);
    dbg_labels.push(if it.file > 0 { it.fline + 1 } else { it.line + 1 });
    dbg_labels.push(p.secs[cur_sect].loc);
}

// add_sect adds a section the end of the assembly makes, with its bytes.
fn add_sect(p: Prog&, name: const u8[:], typ: u32, flags: u64, entsize: i64, align: i64, b: const u8[:]) -> i64 {
    let k = new_sect(p, name, typ, flags, entsize);
    let s .= p.secs[k];
    s.align = align;
    s.start = p.image.len;
    s.size = b.len;
    s.loc = b.len;
    p.image.append(b);
    return k;
}

// synth_functions gives the functions --cfi can follow their FDEs: a
// function is a global label in a section of code, up to the next one
// there or the section's end.
fn synth_functions(p: Prog&) {
    for k in p.secs.len {
        let s = p.secs[k];
        if (s.flags & SHF_EXECINSTR) == 0 || s.typ == SHT_NOBITS { continue; }
        var labels: i64[>..] = [];
        for sy, i in symtab.syms {
            if sy.defined && sy.sect == k && sy.rel_sym < 0 && (sy.global || sy.weak) { labels.push(i); }
        }
        sort(labels) { a, b => symtab.syms[a].value < symtab.syms[b].value ||
                                (symtab.syms[a].value == symtab.syms[b].value && symtab.syms[a].order < symtab.syms[b].order) };
        for li in labels.len {
            let i = labels[li];
            let start = symtab.syms[i].value;
            var end = s.size;
            var nx = li + 1;
            while nx < labels.len && symtab.syms[labels[nx]].value == start { nx += 1; }
            if nx < labels.len { end = symtab.syms[labels[nx]].value; }
            if end <= start || (li > 0 && symtab.syms[labels[li - 1]].value == start) { continue; }
            let name = sym_name(i);
            // a function with .cfi_* directives has its own
            var own = false;
            for f in dbg_cfi.fdes { if f.sect == k && f.start < end && f.end > start { own = true; } }
            if own { continue; }
            if (start & 3) != 0 || ((end - start) & 3) != 0 {
                format(dbg_why, name, ": not whole instructions\n");
                continue;
            }
            // data among the instructions
            var data = false;
            var state_code = true;
            for m in p.maps {
                if m.gone || m.sect != k { continue; }
                if m.off <= start { state_code = m.code; }
                else if m.off < end && !m.code { data = true; }
            }
            if data || !state_code {
                format(dbg_why, name, ": data among the instructions\n");
                continue;
            }
            var words: u32[>..] = [];
            var a = s.start + start;
            while a < s.start + end {
                words.push(p.image[a] | (p.image[a + 1] as u32) << 8 | (p.image[a + 2] as u32) << 16 | (p.image[a + 3] as u32) << 24);
                a += 4;
            }
            let why = cfi_synth(dbg_cfi, words[..], k, start);
            if why.len > 0 { format(dbg_why, name, ": ", why, "\n"); }
        }
    }
}

// debug_finish ends the assembly of an object: --cfi's functions, then the
// sections of the unwind and debug information. prefix is a Mach-O
// object's prefix of global names.
fn debug_finish(p: Prog&, prefix: const u8[:]) -> u8[>..] {
    if dbg_cfi.open { return err_text("a .cfi_startproc without its .cfi_endproc"); }
    if dbg_dw.pending {
        // a .loc after the last instruction: its row at the end
        dwarf_row(dbg_dw, cur_sect, p.secs[cur_sect].loc);
    }
    if dbg_synth { synth_functions(p); }
    if macho_mode { return debug_finish_macho(p, prefix); }
    return debug_finish_elf(p);
}

fn sect_sizes(p: Prog&) -> i64[>..] {
    var sizes: i64[>..] = [];
    for s in p.secs { sizes.push(s.size); }
    return sizes;
}

fn debug_finish_elf(p: Prog&) -> u8[>..] {
    let sizes = sect_sizes(p);
    var o = DwarfOut { .. };
    let dwarf = dbg_dw.rows.len > 0;
    if dwarf {
        // the subprograms: the function symbols with a size, in the symbols' order
        var funcs: DwFunc[>..] = [];
        {
            var fs: i64[>..] = [];
            for sy, i in symtab.syms {
                if sy.defined && sy.typ == 2 && sy.sized && sy.size != 0 && sy.sect >= 0 && sy.rel_sym < 0 { fs.push(i); }
            }
            sort(fs) { a, b => symtab.syms[a].order < symtab.syms[b].order };
            for i in fs {
                let sy = symtab.syms[i];
                funcs.push(DwFunc { sym: i, sect: sy.sect, addr: sy.value, size: sy.size, global: sy.global || sy.weak });
            }
        }
        // the unit's name: file 1's as .file gave it, or the input's
        var cu: u8[>..] = [];
        if dbg_dw.loc_seen && dbg_dw.files.len >= 4 && dbg_dw.files[0] != 0 {
            let d = dbg_dw.files[3];
            if d > 0 { format(cu, dw_name(dbg_dw, dbg_dw.dirs[2 * (d - 1)], dbg_dw.dirs[2 * (d - 1) + 1]), "/"); }
            cu.append(dw_name(dbg_dw, dbg_dw.files[1], dbg_dw.files[2]));
        } else {
            cu.append(dbg_name);
        }
        dwarf_sections(dbg_dw, o, dbg_g, sizes[..], cu, dbg_dir, dbg_prod, funcs[..]);
    }
    var eh: u8[>..] = [];
    var eh_rels: CfiReloc[>..] = [];
    var df: u8[>..] = [];
    var df_rels: CfiReloc[>..] = [];
    if dbg_cfi.fdes.len > 0 {
        if dbg_cfi.eh_frame {
            let err = cfi_frame(dbg_cfi, true, eh, eh_rels);
            if err.len > 0 { return err; }
        }
        if dbg_cfi.debug_frame {
            let err = cfi_frame(dbg_cfi, false, df, df_rels);
            if err.len > 0 { return err; }
        }
    }
    // the sections, in GNU's order
    var s_line = -1;
    var s_info = -1;
    var s_abbrev = -1;
    var s_aranges = -1;
    var s_str = -1;
    var s_ranges = -1;
    if dwarf {
        s_line = add_sect(p, ".debug_line", SHT_PROGBITS, 0, 0, 1, o.line);
        s_info = add_sect(p, ".debug_info", SHT_PROGBITS, 0, 0, 1, o.info);
        s_abbrev = add_sect(p, ".debug_abbrev", SHT_PROGBITS, 0, 0, 1, o.abbrev);
        s_aranges = add_sect(p, ".debug_aranges", SHT_PROGBITS, 0, 0, 16, o.aranges);
        s_str = add_sect(p, ".debug_str", SHT_PROGBITS, SHF_MERGE | SHF_STRINGS, 1, 1, o.str);
        if o.has_ranges { s_ranges = add_sect(p, ".debug_ranges", SHT_PROGBITS, 0, 0, 16, o.ranges); }
    }
    var s_eh = -1;
    var s_df = -1;
    if eh.len > 0 { s_eh = add_sect(p, ".eh_frame", SHT_PROGBITS, SHF_ALLOC, 0, 8, eh); }
    if df.len > 0 { s_df = add_sect(p, ".debug_frame", SHT_PROGBITS, 0, 0, 8, df); }
    // the relocations
    fn dsect(d: i64) -> i64 {
        if d == DS_LINE { return s_line; }
        if d == DS_INFO { return s_info; }
        if d == DS_ABBREV { return s_abbrev; }
        if d == DS_STR { return s_str; }
        return s_ranges;
    }
    fn dw_rels(k: i64, rs: const DwReloc[:]) {
        for r in rs {
            if r.sym >= 0 { p.relocs.push(Reloc { sect: k, off: r.off, typ: r.typ, sym: r.sym, tsect: -1, addend: r.addend }); }
            else if r.sect >= 0 { p.relocs.push(Reloc { sect: k, off: r.off, typ: r.typ, tsect: r.sect, addend: r.addend }); }
            else { p.relocs.push(Reloc { sect: k, off: r.off, typ: r.typ, tsect: dsect(r.dsect), addend: r.addend }); }
        }
    }
    if dwarf {
        dw_rels(s_line, o.line_rel[..]);
        dw_rels(s_info, o.info_rel[..]);
        dw_rels(s_aranges, o.aranges_rel[..]);
        if s_ranges >= 0 { dw_rels(s_ranges, o.ranges_rel[..]); }
    }
    fn cfi_rels(k: i64, rs: const CfiReloc[:]) {
        for r in rs {
            if r.sym >= 0 { p.relocs.push(Reloc { sect: k, off: r.off, typ: r.typ, sym: r.sym, tsect: -1, addend: r.addend }); }
            else { p.relocs.push(Reloc { sect: k, off: r.off, typ: r.typ, tsect: if r.sect == -2 { k } else { r.sect }, addend: r.addend }); }
        }
    }
    if s_eh >= 0 { cfi_rels(s_eh, eh_rels[..]); }
    if s_df >= 0 { cfi_rels(s_df, df_rels[..]); }
    // the section symbols' places, and .eh_frame's $d at its first FDE
    if s_info >= 0 { p.secs[s_info].order = next_order(); }
    if s_abbrev >= 0 { p.secs[s_abbrev].order = next_order(); }
    if s_line >= 0 { p.secs[s_line].order = next_order(); }
    if s_eh >= 0 {
        // GNU as's $d comes with the first CIE's alignment, where its padding begins
        p.maps.push(MapSym { sect: s_eh, off: dbg_cfi.pad_at, code: false, order: next_order() });
    }
    if s_ranges >= 0 { p.secs[s_ranges].order = next_order(); }
    if s_str >= 0 { p.secs[s_str].order = next_order(); }
    if s_aranges >= 0 { p.secs[s_aranges].order = next_order(); }
    if s_eh >= 0 { p.secs[s_eh].order = next_order(); }
    if s_df >= 0 { p.secs[s_df].order = next_order(); }
    return err_text("");
}

fn debug_finish_macho(p: Prog&, prefix: const u8[:]) -> u8[>..] {
    let sizes = sect_sizes(p);
    // the unwind information
    if dbg_cfi.fdes.len > 0 {
        var cu: u8[>..] = [];
        var cu_rels: CfiReloc[>..] = [];
        cfi_compact_section(dbg_cfi, cu, cu_rels);
        var which: bool[>..] = [];
        var any = false;
        for fi in dbg_cfi.fdes.len {
            let dwarf_mode = cfi_compact(dbg_cfi, fi) == UNWIND_ARM64_MODE_DWARF;
            which.push(dwarf_mode);
            if dwarf_mode { any = true; }
        }
        let k = add_sect(p, "__LD,__compact_unwind", SHT_PROGBITS, 0, 0, 8, cu);
        p.secs[k].mflags = 0x02000000;
        for r in cu_rels { p.relocs.push(Reloc { sect: k, off: r.off, typ: R_MACHO_SECT64, tsect: r.sect, addend: r.addend }); }
        if any {
            var eh: u8[>..] = [];
            var eh_rels: CfiReloc[>..] = [];
            cfi_macho_frame(dbg_cfi, which[..], eh, eh_rels);
            let e = add_sect(p, "__TEXT,__eh_frame", SHT_PROGBITS, SHF_ALLOC, 0, 8, eh);
            p.secs[e].mflags = 0x6800000B;
            for r in eh_rels {
                let f = dbg_cfi.fdes[r.sym];
                p.relocs.push(Reloc { sect: e, off: r.off, typ: R_AARCH64_PREL64, tsect: f.sect, addend: f.start });
            }
        }
    }
    // the debug information
    var labels: DwLabel[>..] = [];
    var li = 0;
    while li + 2 < dbg_labels.len {
        let i = dbg_labels[li];
        let sy = symtab.syms[i];
        var full: u8[>..] = [];
        if sy.global || sy.weak { full.append(prefix); }
        full.append(sym_name(i));
        let at = dbg_dw.names.len;
        dbg_dw.names.append(if full.len > 0 && full[0] == '_' { full[1..] } else { full[..] });
        labels.push(DwLabel { at: at, end: dbg_dw.names.len, line: dbg_labels[li + 1], addr: dbg_labels[li + 2] });
        li += 3;
    }
    var o = DwarfOut { .. };
    dwarf_sections_mc(dbg_dw, o, dbg_g, sizes[..], 0, dbg_name, dbg_dir, dbg_prod, labels[..]);
    fn mc_rels(k: i64, rs: const DwReloc[:]) {
        for r in rs { p.relocs.push(Reloc { sect: k, off: r.off, typ: R_MACHO_SECT64, tsect: r.sect, addend: r.addend }); }
    }
    if o.info.len > 0 {
        let ki = add_sect(p, "__DWARF,__debug_info", SHT_PROGBITS, 0, 0, 1, o.info);
        let ka = add_sect(p, "__DWARF,__debug_abbrev", SHT_PROGBITS, 0, 0, 1, o.abbrev);
        let kr = add_sect(p, "__DWARF,__debug_aranges", SHT_PROGBITS, 0, 0, 1, o.aranges);
        for k in [ki, ka, kr] { p.secs[k].mflags = 0x02000000; }
        p.secs[ki].mbegin = true;
        p.secs[ka].mbegin = true;
        mc_rels(ki, o.info_rel[..]);
        mc_rels(kr, o.aranges_rel[..]);
    }
    if o.line.len > 0 {
        let kl = add_sect(p, "__DWARF,__debug_line", SHT_PROGBITS, 0, 0, 1, o.line);
        p.secs[kl].mflags = 0x02000000;
        p.secs[kl].mbegin = true;
        mc_rels(kl, o.line_rel[..]);
    }
    return err_text("");
}
