// asm.dwarf: the debug information of an ELF64 object, as nasm -g -F dwarf
// writes it (output/outelf.c's dwarf routines): a line program per
// executable section, the compilation unit that names the input and the
// directory it is in, the address ranges, and the relocations that place
// them; and the symbol types nasm's debug formats give data labels.
//
// A line gets a row of the line program where the first byte of a
// statement goes into an executable section after the statement's place
// (nasm's src_where: a file's line as %line left it, a macro's or a %rep's
// line where its body was written) or its section changed, as nasm's out()
// tells the debug format; rows are nasm's special opcodes, or an
// advance_line, advance_pc and copy where those cannot say it. The
// .debug_pubnames, .debug_frame and .debug_loc sections are empty, as
// nasm's are.

namespace asm;

import std;
import text;

let DW_LNS_COPY = 1;
let DW_LNS_ADVANCE_PC = 2;
let DW_LNS_ADVANCE_LINE = 3;
let DW_LNS_SET_FILE = 4;
let DW_LNE_END_SEQUENCE = 1;
let DW_LNE_SET_ADDRESS = 2;
let DW_LINE_BASE = -5;
let DW_LINE_RANGE = 14;
let DW_OPCODE_BASE = 13;

// The DWARF sections of an object, and their relocations (.rela entries,
// 24 bytes each), empty when no executable section has bytes (nasm then
// writes the sections empty).
root struct DwarfOut {
    aranges:     u8[>..] = [],
    aranges_rel: u8[>..] = [],
    info:        u8[>..] = [],
    info_rel:    u8[>..] = [],
    abbrev:      u8[>..] = [],
    line:        u8[>..] = [],
    line_rel:    u8[>..] = [],
}

// A DwarfSect is an executable section's line program as it is built
// (nasm's sectlist): the program's section, and the line, offset and file
// of its last row.
struct DwarfSect { sec: i64 = 0, line: i64 = 1, off: i64 = 0, file: i64 = 1 }

// A DwarfChunk is a run of a section's line program in the buffer the
// programs are built in, in order.
struct DwarfChunk { sect: i64 = 0, at: i64 = 0, end: i64 = 0 }

// put_uleb and put_sleb write LEB128 numbers.
fn put_uleb(out: u8[>..]&, v0: i64) {
    var v = v0 as! u64;
    loop {
        let b = (v & 127) as! u8;
        v = v >> 7;
        if v == 0 { out.push(b); return; }
        out.push(b | 128);
    }
}

fn put_sleb(out: u8[>..]&, v0: i64) {
    var v = v0;
    loop {
        let b = (v & 127) as! u8;
        v = v >> 7;
        if (v == 0 && b & 64 == 0) || (v == -1 && b & 64 != 0) { out.push(b); return; }
        out.push(b | 128);
    }
}

// put_rela writes a .rela entry: its place, symbol, type and addend.
fn put_rela(out: u8[>..]&, at: i64, sym: i64, rtype: i64, addend: i64) {
    put64(out, at);
    put64(out, (sym << 32) | rtype);
    put64(out, addend);
}

// dwarf_sections builds an object's DWARF sections (nasm's dwarf_linenum,
// dwarf_output and dwarf_generate): p's statements as the last pass placed
// them, pre's lines for where they are, shndx the output index of each of
// p's sections and nsect how many there are (the symbol of section n is
// n + 1, and .debug_info's, .debug_abbrev's and .debug_line's follow the
// sections'), the input's name and the directory it is in (with a '/'
// at the end, nasm's).
fn dwarf_sections(d: DwarfOut&, p: const Prog&, pre: const PreprocessResult&, shndx: const i64[:], nsect: i64,
                  file_name: const u8[:], comp_dir: const u8[:]) {
    let info_sym = 2 + nsect;
    let abbrev_sym = 3 + nsect;
    let line_sym = 4 + nsect;
    var files: i64[>..] = [];       // the debug files, in the order they are first named (from 1)
    var sects: DwarfSect[>..] = [];
    var bytes: u8[>..] = [];
    var chunks: DwarfChunk[>..] = [];
    var cur_file = 0;               // the file of the last place told (an index of files, from 1)
    var cur_line = 1;
    var immcall = false;            // a place was told that no row has taken yet
    var last_file = -1;             // the last place told, and the section of its output
    var last_line = -1;
    var last_seg = -3;
    var csect = -1;
    for &st in p.stmts {
        if st.size <= 0 && st.res <= 0 { continue; }
        if st.kind != ST_INSN && st.kind != ST_DIR { continue; }
        if st.line < 0 || st.line >= pre.lines.len { continue; }
        let o = pre.lines[st.line];
        // A line of no file (the predefinitions' have the input's): no
        // place to tell.
        if o.dbg_file <= 0 { continue; }
        let seg = if st.seg >= 0 && st.seg < p.secs.len { st.seg } else { -2 };
        if o.dbg_file != last_file || o.dbg_line != last_line || seg != last_seg {
            // nasm's dwarf_linenum: the file named (by its name: a debug
            // file is one per name), the line, and a row to make.
            last_file = o.dbg_file;
            last_line = o.dbg_line;
            last_seg = seg;
            var fi = -1;
            for f, i in files { if f == o.dbg_file { fi = i; } }
            if fi < 0 {
                files.push(o.dbg_file);
                fi = files.len - 1;
            }
            cur_file = fi + 1;
            cur_line = o.dbg_line;
            immcall = true;
        }
        // nasm's dwarf_output, for an executable section only.
        if seg < 0 || p.secs[seg].flags & SHF_EXECINSTR == 0 { continue; }
        if csect < 0 || sects[csect].sec != seg {
            csect = -1;
            for &s, i in sects { if s.sec == seg { csect = i; } }
            if csect < 0 {
                // A new section's program starts at its address.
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
        // (nasm's line numbers and their difference are ints: wrapped.)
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
    if sects.len == 0 { return; }

    // Each program ends where its section does (an advance of one byte, as
    // nasm writes it), with end_sequence.
    for &s, i in sects {
        let at = bytes.len;
        bytes.push(DW_LNS_ADVANCE_PC);
        bytes.push((p.secs[s.sec].len - s.off) as! u8);
        bytes.push(0);
        bytes.push(1);
        bytes.push(DW_LNE_END_SEQUENCE);
        chunks.push(DwarfChunk { sect: i, at: at, end: bytes.len });
    }
    var progs: u8[>..] = [];
    var prog_at: i64[>..] = [];      // where each section's program starts in progs
    for i in sects.len {
        prog_at.push(progs.len);
        for &c in chunks { if c.sect == i { progs.append(bytes[c.at..c.end]); } }
    }
    let sect_sym = 1 + shndx[sects[0].sec];

    // .debug_aranges: each section's range.
    var a: u8[>..] = [];
    put16(a, 2);
    put_rela(d.aranges_rel, a.len + 4, info_sym, R_X86_64_32, 0);
    put32(a, 0);
    a.push(8);
    a.push(0);
    put32(a, 0);
    var highaddr: i64 = 0;
    for &s in sects {
        put_rela(d.aranges_rel, a.len + 4, 1 + shndx[s.sec], R_X86_64_64, 0);
        put64(a, 0);
        put64(a, p.secs[s.sec].len);
        highaddr += p.secs[s.sec].len;
    }
    put64(a, 0);
    put64(a, 0);
    put32(d.aranges, a.len);
    d.aranges.append(a);

    // .debug_info: the compilation unit and its one subprogram.
    var f: u8[>..] = [];
    put16(f, 3);
    put_rela(d.info_rel, f.len + 4, abbrev_sym, R_X86_64_32, 0);
    put32(f, 0);
    f.push(8);
    f.push(1);
    put_rela(d.info_rel, f.len + 4, sect_sym, R_X86_64_64, 0);
    put64(f, 0);
    put_rela(d.info_rel, f.len + 4, sect_sym, R_X86_64_64, highaddr);
    put64(f, 0);
    put_rela(d.info_rel, f.len + 4, line_sym, R_X86_64_32, 0);
    put32(f, 0);
    f.append(file_name);
    f.push(0);
    f.append(comp_dir);
    f.push(0);
    f.append("NASM 3.02");
    f.push(0);
    put16(f, 0x8001);                // DW_LANG_Mips_Assembler
    f.push(2);
    put_rela(d.info_rel, f.len + 4, sect_sym, R_X86_64_64, 0);
    put64(f, 0);
    f.push(0);
    f.push(0);
    put32(d.info, f.len);
    d.info.append(f);

    // .debug_abbrev: the compilation unit's and the subprogram's.
    let abbrev: const u8[29] = [1, 0x11, 1, 0x11, 1, 0x12, 1, 0x10, 6, 3, 8, 0x1b, 8, 0x25, 8, 0x13, 5, 0, 0,
                                2, 0x2e, 0, 0x11, 1, 0x40, 0x18, 0, 0, 0];
    d.abbrev.append(abbrev);

    // .debug_line: the header (version 3, nasm's opcode base, line base and
    // range, the files), then the programs.
    var h: u8[>..] = [];
    h.push(1);
    h.push(1);
    h.push(DW_LINE_BASE as! u8);
    h.push(DW_LINE_RANGE);
    h.push(DW_OPCODE_BASE);
    let std_lengths: const u8[12] = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];
    h.append(std_lengths);
    h.push(0);
    for k in files {
        h.append(debug_file_name(pre, k));
        h.push(0);
        h.push(0);
        h.push(0);
        h.push(0);
    }
    h.push(0);
    put32(d.line, h.len + progs.len + 6);
    put16(d.line, 3);
    put32(d.line, h.len);
    d.line.append(h);
    for i in sects.len {
        put_rela(d.line_rel, h.len + 13 + prog_at[i], 1 + shndx[sects[i].sec], R_X86_64_64, 0);
    }
    d.line.append(progs);
}

// debug_data_size is the size nasm's debug formats give a label that a
// data line of elements of w bytes follows (eops_typeinfo and
// debug_typevalue): a DO's 16 bytes are 32, a DY's 32 are 64, a DZ's none.
fn debug_data_size(w: i64) -> i64 {
    if w == 16 { return 32; }
    if w == 32 { return 64; }
    if w == 64 { return 0; }
    return w;
}
