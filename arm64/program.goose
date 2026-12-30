// arm64.program: programs. A program is lines of statements, which ';'
// separates, each with labels before it ("name:", or "N:" for a numeric
// local label, which "Nb" and "Nf" refer to); a statement is an
// instruction, a directive, or "name = expr". Comments are // to the end
// of the line, /* */, and a line whose first character is '#'.
//
// Two passes: the first lays the program out (every instruction is 4
// bytes, so the addresses are known once data and alignment are), the
// second makes the bytes. A program assembles to a flat image, each section
// after the one before at its alignment (the progbits sections in the order
// they were made; the nobits ones after the image, not in it), or to an
// ELF64 object (elf.goose).
//
// The directives are GNU as's: .text .data .bss .section .pushsection
// .popsection .previous; .globl .global .local .weak .hidden .protected
// .internal .type .size .extern; .equ .set and "="; .byte .hword .short
// .2byte .word .long .int .4byte .quad .xword .dword .8byte .inst; .ascii
// .asciz .string; .zero .skip .space .fill; .align .p2align .balign;
// .arch .arch_extension .cpu (taken, changing nothing); .end.
//
// An object needs what GNU as writes of a program besides its bytes: its
// symbols in the order they were first named, a section symbol per section,
// and the mapping symbols ($x where code starts, $d where data does) where
// GNU as puts them. The first pass records them.

namespace arm64;

import std;

let IT_LABEL = 1;  // name:
let IT_LOCAL = 2;  // N:
let IT_STMT = 3;   // an instruction, a directive, or name = expr

// An Item is a label or a statement: its kind, its 0-based line in the
// source (for a statement of an included file or an expansion, the line of
// the .include or the call), its text (in rd.store; num: N of N:), the
// included file it is in (0 for none) and its line there, and for .incbin
// the file's bytes (rd's blob, -1 for none).
struct Item {
    kind:  i64 = 0,
    line:  i64 = 0,
    at:    i64 = 0,
    len:   i64 = 0,
    num:   i64 = 0,
    file:  i64 = 0,
    fline: i64 = 0,
    aux:   i64 = -1,
    gline: i64 = -1, // a repeat's statement: its own line in its file (GNU as's -g line), -1 for the line above
}

// ELF section types and flags.
let SHT_PROGBITS:      u32 = 1;
let SHT_NOTE:          u32 = 7;
let SHT_NOBITS:        u32 = 8;
let SHT_INIT_ARRAY:    u32 = 14;
let SHT_FINI_ARRAY:    u32 = 15;
let SHT_PREINIT_ARRAY: u32 = 16;
let SHF_WRITE:         u64 = 1;
let SHF_ALLOC:         u64 = 2;
let SHF_EXECINSTR:     u64 = 4;
let SHF_MERGE:         u64 = 0x10;
let SHF_STRINGS:       u64 = 0x20;
let SHF_GROUP:         u64 = 0x200;
let SHF_TLS:           u64 = 0x400;

// A Sect is a section: its name (in Prog.names), its ELF type, flags and
// entry size, its alignment, its size after the first pass, the location
// counter, where its bytes are in Prog.image, its address in a flat image,
// when it was made (its section symbol's place among the symbols), and
// the mapping state GNU as keeps for it (0 none yet, 1 data, 2 code).
struct Sect {
    name_at:  i64 = 0,
    name_len: i64 = 0,
    typ:      u32 = 1,
    flags:    u64 = 0,
    entsize:  i64 = 0,
    align:    i64 = 1,
    size:     i64 = 0,
    loc:      i64 = 0,
    start:    i64 = 0,
    base:     i64 = 0,
    order:    i64 = 0,
    mapstate: i64 = 0,
    // A Mach-O object's (macho.goose): the section's type and attributes
    // (its name is "SEGMENT,SECTION"); whether it is .rodata's, which an
    // object puts in __TEXT unless it is relocated; whether it is a section
    // Mach-O has no place for (.note.GNU-stack), left out, and must stay
    // empty; whether it holds instructions.
    mflags:   i64  = 0,
    mrodata:  bool = false,
    mdrop:    bool = false,
    code:     bool = false,
    // An ELF object's: whether its section symbol is one BFD makes as it
    // writes the object (the .comment of .ident), after all the others; its
    // group (Prog.groups), -1 for none.
    late_sym: bool = false,
    group:    i64  = -1,
    // A Mach-O object's: whether llvm-mc gives the section a symbol of its
    // own at its start (__debug_info, __debug_abbrev, __debug_line), so that
    // it has no ltmpN.
    mbegin:   bool = false,
}

// A MapSym is a mapping symbol: where code ($x) or data ($d) starts in a
// section; order is when GNU as makes it, gone when it removed it again.
struct MapSym {
    sect:  i64  = 0,
    off:   i64  = 0,
    code:  bool = false,
    order: i64  = 0,
    gone:  bool = false,
}

// A Reloc is a relocation of the object: in section sect at offset off, of
// type typ, against symbol sym (>= 0) or the section tsect, with addend.
struct Reloc {
    sect:   i64 = 0,
    off:    i64 = 0,
    typ:    i64 = 0,
    sym:    i64 = -1,
    tsect:  i64 = 0,
    addend: i64 = 0,
}

// A LineSpan is where one statement's bytes are: its 0-based line, its
// address and its length.
struct LineSpan {
    line: i64 = 0,
    addr: i64 = 0,
    len:  i64 = 0,
}

// A Listing is an assembled program: the flat image (or the object), a
// span per statement that made bytes, the line of the error, -1 for none,
// and with --cfi a line for each function given no unwind information,
// and why.
root struct Listing {
    bytes:    u8[>..]       = [],
    spans:    LineSpan[>..] = [],
    err_line: i64           = -1,
    cfi_why:  u8[>..]       = [],
}

// A Prog is the state of an assembly.
root struct Prog {
    items:  Item[>..]     = [],
    secs:   Sect[>..]     = [],
    names:  u8[>..]       = [],
    maps:   MapSym[>..]   = [],
    relocs: Reloc[>..]    = [],
    image:  u8[>..]       = [],
    stack:  i64[>..]      = [], // .pushsection's sections
    sets:   i64[>..]      = [], // the items of .set and .equ whose value the first pass could not know
    spans:  LineSpan[>..] = [],
    lcomms: LComm[>..]    = [], // .lcomm's symbols, placed after .bss's contents
    lebs:   Leb[>..]      = [], // the .uleb128 and .sleb128 values the first pass could not know
    files:  FileSym[>..]  = [], // .file's names
    groups: Group[>..]    = [], // the section groups (G), in the order named
}

// A Group is a section group: its name (its signature, in Prog.names) and
// whether it is COMDAT.
struct Group {
    at:     i64  = 0,
    len:    i64  = 0,
    comdat: bool = false,
}

// An LComm is an .lcomm's symbol, size and alignment (a power of two),
// and the mapping symbol it made (-1 for none). GNU as puts them in .bss's
// subsection 1, after the section's other contents, where the end of the
// first pass places them.
struct LComm {
    sym:   i64 = 0,
    size:  i64 = 0,
    align: i64 = 0,
    map:   i64 = -1,
}

// A Leb is a .uleb128 or .sleb128 value the first pass could not know
// (it reads a label defined after it): the statement, the operand, where
// it is, the size the pass gave it, and its number among the values (the
// size an assembly gives it again, after the first finds it).
struct Leb {
    item:    i64  = 0,
    op:      i64  = 0,
    sect:    i64  = 0,
    loc:     i64  = 0,
    size:    i64  = 0,
    ordinal: i64  = 0,
    signed:  bool = false,
}

// A FileSym is a .file's name (in Prog.names) and its place among the
// symbols.
struct FileSym {
    at:    i64 = 0,
    len:   i64 = 0,
    order: i64 = 0,
}

var prev_sect:   i64  = 0;     // the section before the last switch, for .previous
var ended:       bool = false; // .end was seen
var ident_seen:  bool = false; // a .ident was run (the first begins .comment with a NUL)
var leb_count:   i64  = 0;     // the .uleb128 and .sleb128 values so far in the pass
// The sizes an assembly gives the .uleb128 and .sleb128 values (by their
// number) the first pass could not know, from an assembly before it that
// found them; and whether that one did.
var leb_hint:    i64[>..];
var leb_again:   bool = false;
var obj_mode:    bool = false;
var origin_addr: i64  = 0;
// A Mach-O object (macho.goose): its sections by Mach-O's names, references
// within a section resolved; and its build_version (platform, minimum OS,
// SDK; macOS 11.0, the first on Apple silicon, by default).
var macho_mode:  bool = false;
var macho_platform: i64 = 1;
var macho_minos: i64 = 0xB0000;
var macho_sdk:   i64 = 0;

fn sect_name(p: Prog&, k: i64) -> const u8[:] {
    let s = p.secs[k];
    return p.names[s.name_at..s.name_at + s.name_len];
}

fn find_sect(p: Prog&, name: const u8[:]) -> i64 {
    for k in p.secs.len {
        if sect_name(p, k) == name { return k; }
    }
    return -1;
}

// default_attrs is the type and flags GNU as gives a section by its name.
fn default_attrs(name: const u8[:]) -> u32, u64 {
    if name == ".text" || starts_with(name, ".text.") { return SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR; }
    if name == ".data" || starts_with(name, ".data.") || name == ".data1" { return SHT_PROGBITS, SHF_ALLOC | SHF_WRITE; }
    if name == ".bss" || starts_with(name, ".bss.") { return SHT_NOBITS, SHF_ALLOC | SHF_WRITE; }
    if name == ".rodata" || starts_with(name, ".rodata.") || name == ".rodata1" { return SHT_PROGBITS, SHF_ALLOC; }
    if name == ".tdata" || starts_with(name, ".tdata.") { return SHT_PROGBITS, SHF_ALLOC | SHF_WRITE | SHF_TLS; }
    if name == ".tbss" || starts_with(name, ".tbss.") { return SHT_NOBITS, SHF_ALLOC | SHF_WRITE | SHF_TLS; }
    if name == ".init_array" || starts_with(name, ".init_array.") { return SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE; }
    if name == ".fini_array" || starts_with(name, ".fini_array.") { return SHT_FINI_ARRAY, SHF_ALLOC | SHF_WRITE; }
    if name == ".preinit_array" { return SHT_PREINIT_ARRAY, SHF_ALLOC | SHF_WRITE; }
    if starts_with(name, ".note") { return SHT_NOTE, 0; }
    return SHT_PROGBITS, 0;
}

// new_sect makes a section, as the first pass meets it.
fn new_sect(p: Prog&, name: const u8[:], typ: u32, flags: u64, entsize: i64) -> i64 {
    let at = p.names.len;
    p.names.append(name);
    let k = p.secs.len;
    p.secs.push(Sect { name_at: at, name_len: name.len, typ: typ, flags: flags, entsize: entsize, order: next_order() });
    sect_bits.push((if flags & SHF_MERGE != 0 { SB_MERGE } else { 0 }) | (if flags & SHF_TLS != 0 { SB_TLS } else { 0 }));
    return k;
}

fn is_text(p: Prog&, k: i64) -> bool { (p.secs[k].flags & SHF_EXECINSTR) != 0 }
fn is_nobits(p: Prog&, k: i64) -> bool { p.secs[k].typ == SHT_NOBITS }

fn switch_to(p: Prog&, k: i64) {
    if k != cur_sect { prev_sect = cur_sect; }
    cur_sect = k;
}

// make_map adds a mapping symbol at the current location, removing one
// already at that address in the section (GNU as keeps the newer).
fn make_map(p: Prog&, code: bool, off: i64) {
    for i in p.maps.len {
        let j = p.maps.len - 1 - i;
        if p.maps[j].sect == cur_sect && !p.maps[j].gone {
            if p.maps[j].off == off { p.maps[j].gone = true; }
            break;
        }
    }
    p.maps.push(MapSym { sect: cur_sect, off: off, code: code, order: next_order() });
}

// mapping_state is GNU as's: for an instruction (code) or the data of
// .byte, .word, .ascii and the rest (in a section without code, the first
// data makes no $d).
fn mapping_state(p: Prog&, code: bool) {
    if cur_pass != 1 { return; }
    let s .= p.secs[cur_sect];
    if code && s.align < 4 { s.align = 4; }
    let state = if code { 2 } else { 1 };
    if s.mapstate == state { return; }
    if s.mapstate == 0 && !code && !is_text(p, cur_sect) { return; }
    if s.mapstate == 0 && code && s.loc > 0 {
        make_map(p, false, 0);
    }
    mapping_state_2(p, code, s.loc);
}

// mapping_state_2 is GNU as's for space (.zero, .skip, .fill) and
// alignment: a new mapping symbol whenever the state changes.
fn mapping_state_2(p: Prog&, code: bool, off: i64) {
    if cur_pass != 1 { return; }
    let state = if code { 2 } else { 1 };
    if p.secs[cur_sect].mapstate == state { return; }
    p.secs[cur_sect].mapstate = state;
    make_map(p, code, off);
}

// emit puts bytes at the location counter (in the second pass) and
// advances it.
fn emit(p: Prog&, b: const u8[:]) {
    let s .= p.secs[cur_sect];
    if cur_pass == 2 && s.typ != SHT_NOBITS {
        let at = s.start + s.loc;
        for c, i in b { p.image[at + i] = c; }
    }
    s.loc += b.len;
}

fn emit_word(p: Prog&, w: u32) {
    let s .= p.secs[cur_sect];
    if cur_pass == 2 && s.typ != SHT_NOBITS {
        let at = s.start + s.loc;
        p.image[at] = (w & 0xFF) as u8;
        p.image[at + 1] = ((w >> 8) & 0xFF) as u8;
        p.image[at + 2] = ((w >> 16) & 0xFF) as u8;
        p.image[at + 3] = ((w >> 24) & 0xFF) as u8;
    }
    s.loc += 4;
}

fn emit_fill(p: Prog&, n: i64, fill: u8) {
    let s .= p.secs[cur_sect];
    if cur_pass == 2 && s.typ != SHT_NOBITS {
        let at = s.start + s.loc;
        for i in n { p.image[at + i] = fill; }
    }
    s.loc += n;
}

// define_label defines a label at the location counter (both passes; the
// second checks the address is the same).
fn define_label(p: Prog&, name: const u8[:]) -> u8[>..] {
    let k = intern_sym(name);
    let s .= symtab.syms[k];
    if cur_pass == 1 {
        if s.defined { return str("symbol ", quoted(name), " is already defined"); }
        s.defined = true;
        s.sect = cur_sect;
        s.value = p.secs[cur_sect].loc;
        return err_text("");
    }
    if s.sect != cur_sect || s.value != p.secs[cur_sect].loc {
        return str("internal error: label ", quoted(name), " moved between passes");
    }
    return err_text("");
}

// start_pass sets the location counters and the sections back for a pass.
fn start_pass(p: Prog&) {
    ended = false;
    ident_seen = false;
    leb_count = 0;
    for k in local_count.len { local_count[k] = 0; }
    cur_sect = 0;
    prev_sect = 0;
    p.stack.clear();
    for k in p.secs.len { p.secs[k].loc = 0; }
}

// run_items runs every item again: the second pass.
fn run_items(p: Prog&, src: const u8[:], l: Listing&) -> u8[>..] {
    start_pass(p);
    for n in p.items.len {
        if ended { break; }
        let err = run_item(p, src, l, n);
        if err.len > 0 { return err; }
    }
    return err_text("");
}

// item_error is the error of an item: its line in the listing, and the
// file and line in it of a statement of an included file.
fn item_error(l: Listing&, it: Item, text: const u8[:], err: const u8[:]) -> u8[>..] {
    l.err_line = it.line;
    if it.file > 0 { return str(file_name(it.file), ":", it.fline + 1, ": ", line_error(text, err)); }
    return line_error(text, err);
}

// run_item runs item n (its text in src): a label is defined, a statement
// assembled. In the first pass an error that cannot change the layout waits
// for the second, where a symbol defined later is known.
fn run_item(p: Prog&, src: const u8[:], l: Listing&, n: i64) -> u8[>..] {
    let it = p.items[n];
    let text = src[it.at..it.at + it.len];
    if it.kind == IT_LABEL {
        let err = define_label(p, text);
        if err.len > 0 { return item_error(l, it, text, err); }
        if cur_pass == 2 { debug_label(p, find_sym(text), n); }
        return err_text("");
    }
    if it.kind == IT_LOCAL {
        while local_count.len <= it.num { local_count.push(0); }
        local_count[it.num] += 1;
        var name: u8[..48] = [];
        local_name(name, it.num, local_count[it.num]);
        let err = define_label(p, name);
        if err.len > 0 { return item_error(l, it, text, err); }
        return err_text("");
    }
    let before = p.secs[cur_sect].loc;
    let sect0 = cur_sect;
    let err = run_statement(p, text, n);
    if err.len > 0 {
        if cur_pass == 2 || is_fatal_first_pass(err) { return item_error(l, it, text, err); }
    }
    if cur_pass == 2 && cur_sect == sect0 && p.secs[cur_sect].loc > before && !obj_mode {
        p.spans.push(LineSpan { line: it.line, addr: p.secs[cur_sect].base + before, len: p.secs[cur_sect].loc - before });
    } else if cur_pass == 2 && cur_sect == sect0 && p.secs[cur_sect].loc > before {
        p.spans.push(LineSpan { line: it.line, addr: before, len: p.secs[cur_sect].loc - before });
    }
    return err_text("");
}

// is_fatal_first_pass says whether an error of the first pass stops it: one
// that would change the layout (the rest wait for the second pass, where a
// symbol defined later is known).
fn is_fatal_first_pass(err: const u8[:]) -> bool {
    return starts_with(err, "symbol ") || starts_with(err, "unknown directive") || starts_with(err, "layout: ");
}

// run_statement assembles one statement.
fn run_statement(p: Prog&, text: const u8[:], item: i64) -> u8[>..] {
    if text[0] == '.' {
        var j = 1;
        while j < text.len && (is_name_byte(text[j])) { j += 1; }
        // "name = expr" with a dotted name is a symbol, not a directive
        var k = j;
        while k < text.len && is_space(text[k]) { k += 1; }
        if !(k < text.len && text[k] == '=' && !(k + 1 < text.len && text[k + 1] == '=')) {
            var dname: u8[..32] = [];
            for c in text[..j] {
                if dname.len == 31 { break; }
                dname.push(lower_byte(c));
            }
            return directive(p, dname, trim(text[j..]), item);
        }
    }
    // name = expr
    var j = 0;
    while j < text.len && is_name_byte(text[j]) { j += 1; }
    var k = j;
    while k < text.len && is_space(text[k]) { k += 1; }
    if j > 0 && k < text.len && text[k] == '=' && !(k + 1 < text.len && text[k + 1] == '=') {
        return set_symbol(p, trim(text[..j]), trim(text[k + 1..]), item);
    }
    // an instruction
    if is_nobits(p, cur_sect) { return err_text("instructions in a nobits section"); }
    mapping_state(p, true);
    // instructions are 4-byte aligned: GNU as pads after data with zeros, a
    // $d over the padding and $x after it
    p.secs[cur_sect].code = true;
    let loc = p.secs[cur_sect].loc;
    if (loc & 3) != 0 { code_align(p, 2, -1); }
    let mnem, rest = split_line(text);
    var ops: const u8[:][>..] = [];
    split_operands(rest, ops);
    cur_pc = p.secs[cur_sect].loc;
    cur_fix = Fixup { .. };
    let w, err = encode_insn(mnem, ops);
    if err.len > 0 {
        emit_word(p, 0);
        return err;
    }
    if cur_pass == 2 && cur_fix.typ != 0 {
        p.relocs.push(Reloc { sect: cur_sect, off: cur_pc, typ: cur_fix.typ, sym: cur_fix.sym, tsect: cur_fix.sect, addend: cur_fix.addend });
    }
    debug_insn(p, item);
    emit_word(p, w);
    return err;
}

// set_symbol is .set, .equ and "name = expr": in the first pass a value
// not yet known waits for the end of the pass.
fn set_symbol(p: Prog&, name: const u8[:], expr: const u8[:], item: i64) -> u8[>..] {
    let k = intern_sym(name);
    cur_pc = p.secs[cur_sect].loc;
    let v, err = eval_expr(expr);
    if err.len > 0 { return err; }
    if v.unknown {
        if cur_pass == 1 && !contains(p.sets[..], item) { p.sets.push(item); }
        return err_text("");
    }
    return set_value(k, v);
}

fn set_value(k: i64, v: Val) -> u8[>..] {
    let s .= symtab.syms[k];
    if v.pcrel { return err_text("a symbol cannot be set to a PC-relative value"); }
    s.defined = true;
    s.rel_sym = -1;
    if is_abs(v) {
        s.sect = SECT_ABS;
        s.value = v.off;
    } else if v.sym >= 0 && (symtab.syms[v.sym].global || symtab.syms[v.sym].weak || !symtab.syms[v.sym].defined) {
        s.sect = v.sect;
        s.value = v.off;
        s.rel_sym = v.sym;
    } else {
        s.sect = v.sect;
        s.value = v.off;
    }
    return err_text("");
}

// directive runs one directive.
fn directive(p: Prog&, name: const u8[:], args: const u8[:], item: i64) -> u8[>..] {
    cur_pc = p.secs[cur_sect].loc;
    if starts_with(name, ".cfi_") || name == ".loc" { return debug_directive(p, name, args); }
    if is_data_directive(name) { debug_data(p); }
    if name == ".inst" { debug_insn(p, item); }
    if name == ".text" || name == ".data" || name == ".bss" {
        if args.len > 0 { return err_text("subsections are not supported"); }
        var ops: const u8[:][>..] = [];
        ops.push(name);
        if macho_mode { return macho_section(p, ops); }
        return section(p, name, ops);
    }
    if name == ".section" || name == ".pushsection" {
        var ops: const u8[:][>..] = [];
        split_operands(args, ops);
        if ops.len == 0 || ops[0].len == 0 { return err_text("missing section name"); }
        if name == ".pushsection" { p.stack.push(cur_sect); }
        if macho_mode { return macho_section(p, ops); }
        return section(p, unquote_name(ops[0]), ops);
    }
    if name == ".popsection" {
        if p.stack.len == 0 { return err_text(".popsection without a .pushsection"); }
        let k = p.stack[p.stack.len - 1];
        p.stack.pop();
        switch_to(p, k);
        return err_text("");
    }
    if name == ".previous" {
        switch_to(p, prev_sect);
        return err_text("");
    }
    if name == ".globl" || name == ".global" || name == ".local" || name == ".weak" ||
       name == ".hidden" || name == ".protected" || name == ".internal" {
        if args.len == 0 { return str("missing symbol name for ", name); }
        for s in split(args, ',') {
            let sname = trim(s);
            if !is_label_name(sname) { return str("bad symbol name ", quoted(sname)); }
            let k = intern_sym(sname);
            let sy .= symtab.syms[k];
            if name == ".globl" || name == ".global" { sy.global = true; sy.local = false; }
            else if name == ".local" { sy.local = true; sy.global = false; }
            else if name == ".weak" { sy.weak = true; }
            else if name == ".hidden" { sy.vis = 2; }
            else if name == ".protected" { sy.vis = 3; }
            else { sy.vis = 1; }
        }
        return err_text("");
    }
    if name == ".extern" { return err_text(""); }
    if name == ".type" {
        var ops: const u8[:][>..] = [];
        split_operands(args, ops);
        if ops.len != 2 { return err_text(".type expects a symbol and a type"); }
        let k = intern_sym(ops[0]);
        var t = low(ops[1]);
        if t.len > 0 && (t[0] == '%' || t[0] == '@') {
            var t2: u8[..64] = [];
            t2.append(t[1..]);
            t = t2;
        }
        var typ: u8 = 0;
        if t == "function" || t == "stt_func" { typ = 2; }
        else if t == "object" || t == "stt_object" { typ = 1; }
        else if t == "notype" || t == "stt_notype" { typ = 0; }
        else if t == "tls_object" || t == "stt_tls" { typ = 6; }
        else { return str("unsupported symbol type ", quoted(ops[1])); }
        symtab.syms[k].typ = typ;
        return err_text("");
    }
    if name == ".size" {
        var ops: const u8[:][>..] = [];
        split_operands(args, ops);
        if ops.len != 2 { return err_text(".size expects a symbol and a size"); }
        let k = intern_sym(ops[0]);
        let v, err = eval_expr(ops[1]);
        if err.len > 0 { return err; }
        if cur_pass == 2 {
            if !is_abs(v) { return err_text(".size needs an absolute expression"); }
            symtab.syms[k].size = v.off;
            symtab.syms[k].sized = true;
        }
        return err_text("");
    }
    if name == ".equ" || name == ".set" {
        var ops: const u8[:][>..] = [];
        split_operands(args, ops);
        if ops.len != 2 { return str(name, " expects a symbol and a value"); }
        return set_symbol(p, ops[0], ops[1], item);
    }
    if name == ".byte" { return data(p, args, 1); }
    if name == ".hword" || name == ".short" || name == ".2byte" { return data(p, args, 2); }
    if name == ".word" || name == ".long" || name == ".int" || name == ".4byte" { return data(p, args, 4); }
    if name == ".quad" || name == ".xword" || name == ".dword" || name == ".8byte" { return data(p, args, 8); }
    if name == ".inst" { return inst(p, args); }
    if name == ".ascii" { return strings(p, args, false); }
    if name == ".asciz" || name == ".string" { return strings(p, args, true); }
    if name == ".zero" || name == ".skip" || name == ".space" { return space(p, name, args); }
    if name == ".fill" { return fill(p, args); }
    if name == ".align" || name == ".p2align" || name == ".balign" { return align(p, name, args); }
    if name == ".arch" || name == ".arch_extension" || name == ".cpu" { return err_text(""); }
    if macho_mode && name == ".build_version" { return macho_build_version(args); }
    if macho_mode && name == ".subsections_via_symbols" {
        macho_subsections = true;
        return err_text("");
    }
    if macho_mode && (name == ".private_extern" || name == ".weak_definition" || name == ".weak_reference" || name == ".no_dead_strip") {
        return darwin_symbols(name, args);
    }
    if macho_mode && name == ".zerofill" { return zerofill(p, args, false); }
    if macho_mode && name == ".tbss" { return zerofill(p, args, true); }
    if name == ".end" { ended = true; return err_text(""); }
    if name == ".incbin" { return incbin(p, args, item); }
    if name == ".tlsdesccall" { return tlsdesccall(p, args); }
    if name == ".comm" { return comm(p, args); }
    if name == ".lcomm" { return lcomm(p, args); }
    if name == ".file" { return file_directive(p, args); }
    if name == ".ident" { return ident(p, args); }
    if name == ".uleb128" || name == ".sleb128" { return leb128(p, args, item, name == ".sleb128"); }
    if name == ".float" || name == ".single" { return floats(p, args, 4); }
    if name == ".double" { return floats(p, args, 8); }
    if name == ".float16" { return floats(p, args, 2); }
    return str("unknown directive ", name);
}

// unquote_name is a section name, its quotes taken off.
fn unquote_name(s: const u8[:]) -> const u8[:] {
    let t = trim(s);
    if t.len >= 2 && t[0] == '"' && t[t.len - 1] == '"' { return t[1..t.len - 1]; }
    return t;
}

// section switches to a section, made if new: by name, with GNU as's flags
// ("awx", M, S, T, G, ?) and type (@progbits, @nobits, ...) when given
// (ops[1] and ops[2]), else the name's defaults; after the type, M's entry
// size, then G's group and "comdat". ? puts the section in the group of
// the section before it.
fn section(p: Prog&, name: const u8[:], ops: const u8[:][:]) -> u8[>..] {
    let k0 = find_sect(p, name);
    var typ, fl = default_attrs(name);
    var entsize: i64 = 0;
    var in_group = false;
    var prev_group = false;
    if ops.len > 1 {
        let f = unquote_name(ops[1]);
        fl = 0;
        for c in f {
            if c == 'a' { fl |= SHF_ALLOC; }
            else if c == 'w' { fl |= SHF_WRITE; }
            else if c == 'x' { fl |= SHF_EXECINSTR; }
            else if c == 'M' { fl |= SHF_MERGE; }
            else if c == 'S' { fl |= SHF_STRINGS; }
            else if c == 'T' { fl |= SHF_TLS; }
            else if c == 'G' { in_group = true; }
            else if c == '?' { prev_group = true; }
            else { return str("unsupported section flag ", quoted(f)); }
        }
    }
    var next = 2;
    if ops.len > 2 {
        let t = low(ops[2]);
        var tt = t;
        if tt.len > 0 && (tt[0] == '@' || tt[0] == '%') {
            var t2: u8[..64] = [];
            t2.append(tt[1..]);
            tt = t2;
        }
        if tt == "progbits" { typ = SHT_PROGBITS; }
        else if tt == "nobits" { typ = SHT_NOBITS; }
        else if tt == "note" { typ = SHT_NOTE; }
        else if tt == "init_array" { typ = SHT_INIT_ARRAY; }
        else if tt == "fini_array" { typ = SHT_FINI_ARRAY; }
        else if tt == "preinit_array" { typ = SHT_PREINIT_ARRAY; }
        else { return str("unsupported section type ", quoted(ops[2])); }
        next = 3;
    }
    if (fl & SHF_MERGE) != 0 {
        if next >= ops.len || next < 3 { return err_text("a mergeable section (M) needs its type and entry size"); }
        let v, ok = parse_imm(ops[next]);
        if !ok || v <= 0 { return str("bad entry size ", quoted(ops[next])); }
        entsize = v;
        next += 1;
    }
    var group = -1;
    if in_group {
        if next >= ops.len || next < 3 { return err_text("a section in a group (G) needs its type and the group's name"); }
        let gname = unquote_name(ops[next]);
        if !is_label_name(gname) { return str("bad group name ", quoted(ops[next])); }
        next += 1;
        var comdat = false;
        if next < ops.len && low(ops[next]) == "comdat" {
            comdat = true;
            next += 1;
        }
        group = find_group(p, gname, comdat);
    } else if prev_group {
        group = p.secs[cur_sect].group;
    }
    if next < ops.len { return str("junk at the end of .section: ", quoted(ops[next])); }
    if group >= 0 { fl |= SHF_GROUP; }
    if k0 >= 0 {
        switch_to(p, k0);
        return err_text("");
    }
    if cur_pass == 2 { return str("internal error: section ", quoted(name), " made in the second pass"); }
    // the arrays of pointers have 8-byte entries, as GNU as records
    if typ == SHT_INIT_ARRAY || typ == SHT_FINI_ARRAY || typ == SHT_PREINIT_ARRAY { entsize = 8; }
    let k = new_sect(p, name, typ, fl, entsize);
    p.secs[k].group = group;
    if group >= 0 && p.groups[group].comdat { sect_bits[k] |= SB_COMDAT; }
    switch_to(p, k);
    return err_text("");
}

// find_group is the group of that name, made (with its COMDAT flag) if new.
fn find_group(p: Prog&, name: const u8[:], comdat: bool) -> i64 {
    for g, k in p.groups {
        if p.names[g.at..g.at + g.len] == name { return k; }
    }
    let at = p.names.len;
    p.names.append(name);
    p.groups.push(Group { at: at, len: name.len, comdat: comdat });
    return p.groups.len - 1;
}

// data emits .byte, .hword, .word or .quad values: a number, or in an
// object an address (an ABS relocation) or an address less '.' (a PREL
// one); in a flat image both are resolved.
fn data(p: Prog&, args: const u8[:], size: i64) -> u8[>..] {
    if is_nobits(p, cur_sect) { return err_text("data in a nobits section"); }
    mapping_state(p, false);
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    for o in ops {
        cur_pc = p.secs[cur_sect].loc;
        let v, err = eval_expr(o);
        if err.len > 0 { emit_fill(p, size, 0); return err; }
        var x: i64 = 0;
        if cur_pass == 2 {
            if is_abs(v) {
                x = v.off;
            } else if v.sect == SECT_UNDEF && !obj_mode {
                return undef_error(v);
            } else if obj_mode && (!v.pcrel || needs_reloc(v)) {
                // an address is a relocation, ABS; an address less '.' a PREL
                // one, but for a local label of this section, a number
                var typ = 0;
                if v.pcrel {
                    typ = if size == 8 { R_AARCH64_PREL64 } else if size == 4 { R_AARCH64_PREL32 } else if size == 2 { R_AARCH64_PREL16 } else { 0 };
                } else {
                    typ = if size == 8 { R_AARCH64_ABS64 } else if size == 4 { R_AARCH64_ABS32 } else if size == 2 { R_AARCH64_ABS16 } else { 0 };
                }
                if typ == 0 { return err_text("a relocated value needs 2, 4 or 8 bytes"); }
                ask_fix(typ, v);
                var f = cur_fix;
                if v.pcrel { f.addend += cur_pc - v.pcref; }
                p.relocs.push(Reloc { sect: cur_sect, off: cur_pc, typ: typ, sym: f.sym, tsect: f.sect, addend: f.addend });
            } else if v.pcrel {
                x = if obj_mode { v.off - v.pcref } else { abs_addr(v) - (p.secs[cur_sect].base + v.pcref) };
            } else {
                x = abs_addr(v);
            }
            if size < 8 && is_abs(v) {
                let lim: i64 = 1 << (size * 8);
                if x >= lim || x < -(lim / 2) { return str("value ", x, " does not fit in ", size, " bytes"); }
            }
        }
        var b: u8[..8] = [];
        for i in size { b.push(((x >> (8 * i)) & 0xFF) as u8); }
        emit(p, b);
    }
    return err_text("");
}

// inst emits .inst words: instructions, as far as the mapping goes.
fn inst(p: Prog&, args: const u8[:]) -> u8[>..] {
    if is_nobits(p, cur_sect) { return err_text("instructions in a nobits section"); }
    mapping_state(p, true);
    if (p.secs[cur_sect].loc & 3) != 0 { code_align(p, 2, -1); }
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    for o in ops {
        cur_pc = p.secs[cur_sect].loc;
        let v, ok = parse_imm(o);
        if !ok || v < 0 || v > 0xFFFFFFFF { emit_word(p, 0); return str(".inst needs a 32-bit number: ", quoted(o)); }
        emit_word(p, v as u32);
    }
    return err_text("");
}

// parse_string reads a string literal at s: its bytes into out, and the
// length of the literal; GNU as's escapes.
fn parse_string(s: const u8[:], out: u8[>..]&) -> i64, bool {
    if s.len == 0 || s[0] != '"' { return 0, false; }
    var i = 1;
    while i < s.len {
        let c = s[i];
        if c == '"' { return i + 1, true; }
        if c == '\\' && i + 1 < s.len {
            i += 1;
            let e = s[i];
            if e >= '0' && e <= '7' {
                var v = 0;
                var n = 0;
                while n < 3 && i < s.len && s[i] >= '0' && s[i] <= '7' { v = v * 8 + (s[i] - '0'); i += 1; n += 1; }
                out.push((v & 0xFF) as u8);
                continue;
            }
            if e == 'x' || e == 'X' {
                i += 1;
                var v = 0;
                while i < s.len && ascii::hex_value(s[i]) >= 0 { v = v * 16 + ascii::hex_value(s[i]); i += 1; }
                out.push((v & 0xFF) as u8);
                continue;
            }
            let r: u8 = if e == 'n' { 10 } else if e == 't' { 9 } else if e == 'r' { 13 } else if e == 'b' { 8 } else if e == 'f' { 12 } else if e == 'v' { 11 } else if e == 'a' { 7 } else { e };
            out.push(r);
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    return 0, false;
}

fn strings(p: Prog&, args: const u8[:], zero: bool) -> u8[>..] {
    if is_nobits(p, cur_sect) { return err_text("data in a nobits section"); }
    mapping_state(p, false);
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    for o in ops {
        var b: u8[>..] = [];
        let n, ok = parse_string(o, b);
        if !ok || n != o.len { return str("bad string ", quoted(o)); }
        if zero { b.push(0); }
        emit(p, b);
    }
    return err_text("");
}

// space is .zero, .skip and .space: a size known in the first pass, and a
// fill byte.
fn space(p: Prog&, name: const u8[:], args: const u8[:]) -> u8[>..] {
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if ops.len < 1 || ops.len > 2 || (name == ".zero" && ops.len != 1) { return str("bad ", name, " operands"); }
    let n, ok = parse_imm(ops[0]);
    if !ok { return str("layout: ", name, " needs a size known where it is"); }
    let v, err = eval_expr(trim(ops[0]));
    if v.unknown { return str("layout: ", name, " needs a size known where it is"); }
    if n < 0 { return str(name, " of a negative size"); }
    if n > (1 << 28) { return str(name, " of more than 256 MB"); }
    var f: i64 = 0;
    if ops.len == 2 {
        let fv, ok2 = parse_imm(ops[1]);
        if !ok2 { return str("bad ", name, " fill"); }
        f = fv;
    }
    if n == 0 { return err_text(""); }
    if is_nobits(p, cur_sect) && f != 0 { return err_text("a non-zero fill in a nobits section"); }
    mapping_state_2(p, false, p.secs[cur_sect].loc);
    emit_fill(p, n, (f & 0xFF) as u8);
    return err_text("");
}

// fill is .fill repeat, size, value: repeat copies of value in size bytes
// (at most 8).
fn fill(p: Prog&, args: const u8[:]) -> u8[>..] {
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if ops.len < 1 || ops.len > 3 { return err_text("bad .fill operands"); }
    let rep, ok = parse_imm(ops[0]);
    if !ok { return err_text("layout: .fill needs a count known where it is"); }
    var size: i64 = 1;
    var val:  i64 = 0;
    if ops.len > 1 {
        let s, ok2 = parse_imm(ops[1]);
        if !ok2 || s < 0 { return err_text("bad .fill size"); }
        size = if s > 8 { 8 } else { s };
    }
    if ops.len > 2 {
        let v, ok3 = parse_imm(ops[2]);
        if !ok3 { return err_text("bad .fill value"); }
        val = v;
    }
    if rep < 0 { return err_text(".fill of a negative count"); }
    if rep * size > (1 << 28) { return err_text(".fill of more than 256 MB"); }
    if rep == 0 || size == 0 { return err_text(""); }
    if is_nobits(p, cur_sect) && val != 0 { return err_text("a non-zero fill in a nobits section"); }
    mapping_state_2(p, false, p.secs[cur_sect].loc);
    var b: u8[..8] = [];
    // GNU as writes the value's low 4 bytes, little-endian, and zeros above
    for i in size { b.push(if i < 4 { ((val >> (8 * i)) & 0xFF) as u8 } else { 0 }); }
    for r in rep { emit(p, b); }
    return err_text("");
}

// incbin is .incbin "FILE"[, SKIP[, COUNT]]: the file's bytes (which the
// reader read, the item's blob) from SKIP, COUNT of them or to the end.
fn incbin(p: Prog&, args: const u8[:], item: i64) -> u8[>..] {
    let blob = p.items[item].aux;
    if blob < 0 { return err_text(".incbin needs a file read by assemble_file"); }
    if is_nobits(p, cur_sect) { return err_text("data in a nobits section"); }
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if ops.len > 3 { return err_text(".incbin expects a file name, a skip and a count"); }
    let size = rd.blob_len[blob];
    var skip: i64 = 0;
    var count: i64 = size;
    if ops.len > 1 {
        let v, ok = parse_imm(ops[1]);
        if !ok { return err_text("layout: .incbin needs a skip known where it is"); }
        skip = v;
        count = size - skip;
    }
    if ops.len > 2 {
        let v, ok = parse_imm(ops[2]);
        if !ok { return err_text("layout: .incbin needs a count known where it is"); }
        count = v;
    }
    if skip < 0 || count < 0 || skip > size || count > size - skip {
        return str("skip (", skip, ") or count (", count, ") invalid for file size (", size, ")");
    }
    mapping_state(p, false);
    let at = rd.blob_at[blob] + skip;
    emit(p, rd.blobs[at..at + count]);
    return err_text("");
}

// darwin_symbols is a Mach-O object's .private_extern (a global symbol
// the linker keeps from other images: .hidden's), .weak_definition and
// .weak_reference (.weak's) and .no_dead_strip.
fn darwin_symbols(name: const u8[:], args: const u8[:]) -> u8[>..] {
    if args.len == 0 { return str("missing symbol name for ", name); }
    for s in split(args, ',') {
        let sname = trim(s);
        if !is_label_name(sname) { return str("bad symbol name ", quoted(sname)); }
        let sy .= symtab.syms[intern_sym(sname)];
        if name == ".private_extern" {
            sy.global = true;
            sy.local = false;
            sy.vis = 2;
        } else if name == ".no_dead_strip" {
            sy.nodead = true;
        } else {
            sy.weak = true;
        }
    }
    return err_text("");
}

// zerofill is a Mach-O object's .zerofill SEGMENT, SECTION[, SYMBOL,
// SIZE[, ALIGNMENT]] (with tbss, .tbss SYMBOL, SIZE[, ALIGNMENT] in
// __DATA,__thread_bss): SIZE bytes of the zerofill section, at 2^ALIGNMENT,
// named SYMBOL, the section made if new; the current section stays.
fn zerofill(p: Prog&, args: const u8[:], tbss: bool) -> u8[>..] {
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    var first = 2;
    var sops: const u8[:][>..] = [];
    if tbss {
        sops.push("__DATA");
        sops.push("__thread_bss");
        sops.push("thread_local_zerofill");
        first = 0;
        if ops.len < 2 || ops.len > 3 { return err_text(".tbss expects a symbol, a size and an alignment"); }
    } else {
        if ops.len != 2 && ops.len != 4 && ops.len != 5 { return err_text(".zerofill expects a segment, a section, then a symbol, a size and an alignment"); }
        sops.push(ops[0]);
        sops.push(ops[1]);
        sops.push("zerofill");
    }
    let back = cur_sect;
    let prev = prev_sect;
    let serr = macho_section(p, sops);
    if serr.len > 0 { return copy(serr); }
    let k = cur_sect;
    cur_sect = back;
    prev_sect = prev;
    if ops.len <= first { return err_text(""); }
    let size, ok = parse_imm(ops[first + 1]);
    if !ok || size < 0 { return err_text("layout: a zerofill needs a size known where it is"); }
    var pow: i64 = 0;
    if ops.len > first + 2 {
        let a, ok2 = parse_imm(ops[first + 2]);
        if !ok2 || a < 0 || a > 15 { return err_text("bad zerofill alignment"); }
        pow = a;
    }
    cur_sect = k;
    let s .= p.secs[k];
    let unit: i64 = 1 << pow;
    s.loc = (s.loc + unit - 1) & ~(unit - 1);
    if s.align < unit { s.align = unit; }
    let err = define_label(p, trim(ops[first]));
    if err.len == 0 {
        symtab.syms[find_sym(trim(ops[first]))].size = size;
        emit_fill(p, size, 0);
    }
    cur_sect = back;
    return err;
}

// tlsdesccall is .tlsdesccall SYMBOL: an R_AARCH64_TLSDESC_CALL at the
// next instruction (the blr of a TLS descriptor's call), which lets the
// linker relax the sequence.
fn tlsdesccall(p: Prog&, args: const u8[:]) -> u8[>..] {
    let v, err = eval_expr(trim(args));
    if err.len > 0 { return err; }
    if !obj_mode || macho_mode { return err_text(".tlsdesccall needs an ELF object (-f elf)"); }
    if cur_pass != 2 { return err_text(""); }
    if v.sym < 0 || v.pcrel { return err_text(".tlsdesccall needs a symbol"); }
    ask_fix(R_AARCH64_TLSDESC_CALL, v);
    p.relocs.push(Reloc { sect: cur_sect, off: p.secs[cur_sect].loc, typ: R_AARCH64_TLSDESC_CALL, sym: cur_fix.sym, tsect: cur_fix.sect,
                          addend: cur_fix.addend });
    return err_text("");
}

// comm is .comm SYMBOL, SIZE[, ALIGNMENT]: a common symbol, global, which
// an ELF object gives SHN_COMMON, its alignment as its value (by default
// the size's power of two, at most 16, as GNU as gives it). In a Mach-O
// object the alignment is a power of two, as Apple's assembler takes it,
// and none by default (value 0).
fn comm(p: Prog&, args: const u8[:]) -> u8[>..] {
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if ops.len < 2 || ops.len > 3 { return err_text(".comm expects a symbol, a size and an alignment"); }
    if !is_label_name(ops[0]) { return str("bad symbol name ", quoted(ops[0])); }
    let size, ok = parse_imm(ops[1]);
    if !ok { return err_text(".comm needs a size known where it is"); }
    if size < 0 { return err_text(".comm of a negative size"); }
    var align: i64 = 1;
    if ops.len == 3 {
        let a, ok2 = parse_imm(ops[2]);
        if !ok2 || a < 0 || (macho_mode && a > 15) { return err_text("bad .comm alignment"); }
        align = if macho_mode { 1 << a } else { a };
    } else if macho_mode {
        align = 0;
    } else {
        while align < size && align < 16 { align *= 2; }
    }
    let k = intern_sym(trim(ops[0]));
    let sy .= symtab.syms[k];
    if sy.defined && !sy.common { return str("symbol ", quoted(trim(ops[0])), " is already defined"); }
    sy.common = true;
    sy.global = true;
    sy.local = false;
    sy.value = align;
    sy.size = size;
    sy.sized = true;
    if sy.typ == 0 { sy.typ = 1; }
    return err_text("");
}

// lcomm is .lcomm SYMBOL, SIZE: a local symbol in .bss, aligned to the
// size's power of two up to 8, as GNU as aligns it; the first pass places
// it after .bss's other contents. In a Mach-O object, as llvm-mc does it:
// at the end of __DATA,__bss where it is, aligned to 2^ALIGNMENT when a
// third operand gives one.
fn lcomm(p: Prog&, args: const u8[:]) -> u8[>..] {
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if macho_mode && (ops.len == 2 || ops.len == 3) { return macho_lcomm(p, ops); }
    if ops.len != 2 { return err_text(".lcomm expects a symbol and a size"); }
    if !is_label_name(ops[0]) { return str("bad symbol name ", quoted(ops[0])); }
    let size, ok = parse_imm(ops[1]);
    if !ok { return err_text("layout: .lcomm needs a size known where it is"); }
    if size < 0 { return err_text(".lcomm of a negative size"); }
    if cur_pass != 1 { return err_text(""); }
    let bss = if macho_mode { find_sect(p, "__DATA,__bss") } else { find_sect(p, ".bss") };
    let k = intern_sym(trim(ops[0]));
    if symtab.syms[k].defined || symtab.syms[k].common { return str("symbol ", quoted(trim(ops[0])), " is already defined"); }
    let align: i64 = if size >= 8 { 3 } else if size >= 4 { 2 } else if size >= 2 { 1 } else { 0 };
    var lc = LComm { sym: k, size: size, align: align };
    // the alignment's mapping symbol, where .bss's data starts
    if align > 0 && p.secs[bss].mapstate != 1 {
        p.secs[bss].mapstate = 1;
        lc.map = p.maps.len;
        p.maps.push(MapSym { sect: bss, off: -1, order: next_order() });
    }
    p.lcomms.push(lc);
    symtab.syms[k].defined = true;
    symtab.syms[k].sect = bss;
    return err_text("");
}

// macho_lcomm is a Mach-O object's .lcomm SYMBOL, SIZE[, ALIGNMENT].
fn macho_lcomm(p: Prog&, ops: const u8[:][:]) -> u8[>..] {
    if !is_label_name(ops[0]) { return str("bad symbol name ", quoted(ops[0])); }
    let size, ok = parse_imm(ops[1]);
    if !ok { return err_text("layout: .lcomm needs a size known where it is"); }
    if size < 0 { return err_text(".lcomm of a negative size"); }
    var pow: i64 = 0;
    if ops.len == 3 {
        let a, ok2 = parse_imm(ops[2]);
        if !ok2 || a < 0 || a > 15 { return err_text("bad .lcomm alignment"); }
        pow = a;
    }
    let back = cur_sect;
    cur_sect = find_sect(p, "__DATA,__bss");
    let s .= p.secs[cur_sect];
    let unit: i64 = 1 << pow;
    s.loc = (s.loc + unit - 1) & ~(unit - 1);
    if s.align < unit { s.align = unit; }
    let err = define_label(p, trim(ops[0]));
    if err.len > 0 {
        cur_sect = back;
        return err;
    }
    let k = find_sym(trim(ops[0]));
    symtab.syms[k].size = size;
    emit_fill(p, size, 0);
    cur_sect = back;
    return err_text("");
}

// place_lcomms puts .lcomm's symbols after .bss's contents, at the end of
// the first pass.
fn place_lcomms(p: Prog&) {
    if p.lcomms.len == 0 { return; }
    let k = p.lcomms[0];
    let bss = symtab.syms[k.sym].sect;
    var loc = p.secs[bss].loc;
    for lc in p.lcomms {
        let start = loc;
        if lc.align > 0 {
            let unit: i64 = 1 << lc.align;
            loc = (loc + unit - 1) & ~(unit - 1);
            if p.secs[bss].align < unit { p.secs[bss].align = unit; }
            if lc.map >= 0 { p.maps[lc.map].off = start; }
        }
        let sy .= symtab.syms[lc.sym];
        sy.sect = bss;
        sy.value = loc;
        sy.size = lc.size;
        sy.sized = true;
        if sy.typ == 0 { sy.typ = 1; }
        loc += lc.size;
    }
    p.secs[bss].loc = loc;
}

// file_directive is .file "NAME": an ELF object's STT_FILE symbol, which
// GNU as puts first (the first .file's; a later one where it is made). The
// DWARF form, .file N "NAME", is not taken; a Mach-O object has no place
// for the name.
fn file_directive(p: Prog&, args: const u8[:]) -> u8[>..] {
    let t = trim(args);
    if t.len > 0 && t[0] >= '0' && t[0] <= '9' { return debug_directive(p, ".file", t); }
    var name: u8[>..] = [];
    let n, ok = parse_string(t, name);
    if !ok || n != t.len { return err_text(".file expects a name in double quotes"); }
    if cur_pass != 1 || macho_mode { return err_text(""); }
    let at = p.names.len;
    p.names.append(name);
    p.files.push(FileSym { at: at, len: name.len, order: if p.files.len == 0 { -1 } else { next_order() } });
    return err_text("");
}

// ident is .ident "STRING": the string, NUL-ended, in .comment (merged
// strings, made by the first .ident, which begins it with a NUL), as GNU as
// writes it. A Mach-O object leaves it out, as llvm-mc does.
fn ident(p: Prog&, args: const u8[:]) -> u8[>..] {
    var b: u8[>..] = [];
    let t = trim(args);
    let n, ok = parse_string(t, b);
    if !ok || n != t.len { return err_text(".ident expects a string in double quotes"); }
    if macho_mode { return err_text(""); }
    let back = cur_sect;
    var k = find_sect(p, ".comment");
    if k < 0 {
        if cur_pass == 2 { return err_text("internal error: .comment made in the second pass"); }
        k = new_sect(p, ".comment", SHT_PROGBITS, SHF_MERGE | SHF_STRINGS, 1);
        p.secs[k].late_sym = true;
    }
    cur_sect = k;
    mapping_state(p, false);
    if !ident_seen { emit_fill(p, 1, 0); }
    ident_seen = true;
    b.push(0);
    emit(p, b);
    cur_sect = back;
    return err_text("");
}

// leb_size is the bytes of v in LEB128, signed or not.
fn leb_size(v: i64, signed: bool) -> i64 {
    var n = 1;
    if signed {
        var x = v;
        while !((x >= -64 && x < 64)) {
            x = x >> 7;
            n += 1;
        }
        return n;
    }
    var u = v as! u64;
    while u >= 128 {
        u = u >> 7;
        n += 1;
    }
    return n;
}

// leb_bytes appends v in LEB128 of n bytes (n at least its size).
fn leb_bytes(out: u8[>..]&, v: i64, signed: bool, n: i64) {
    var x = v;
    for i in n {
        var c = (x & 0x7F) as u8;
        x = if signed { x >> 7 } else { ((x as! u64) >> 7) as! i64 };
        if i + 1 < n { c |= 0x80; }
        out.push(c);
    }
}

// leb128 is .uleb128 and .sleb128: each value in LEB128, as few bytes as it
// takes. A value is a number or the difference of two labels of a section;
// one the first pass cannot know (a label after it) has the size an
// assembly before gave it (1 at first), and the assembly is made again
// when that was not its size (as GNU as relaxes it). No mapping symbol,
// as GNU as makes none.
fn leb128(p: Prog&, args: const u8[:], item: i64, signed: bool) -> u8[>..] {
    if is_nobits(p, cur_sect) { return err_text("data in a nobits section"); }
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    for o, k in ops {
        cur_pc = p.secs[cur_sect].loc;
        let v, err = eval_expr(o);
        if err.len > 0 { return err; }
        let ordinal = leb_count;
        leb_count += 1;
        if cur_pass == 1 && (v.unknown || !is_abs(v)) {
            let n = if ordinal < leb_hint.len { leb_hint[ordinal] } else { 1 };
            p.lebs.push(Leb { item: item, op: k, sect: cur_sect, loc: p.secs[cur_sect].loc, size: n, ordinal: ordinal, signed: signed });
            emit_fill(p, n, 0);
            continue;
        }
        if !is_abs(v) {
            if v.sect == SECT_UNDEF && v.sym >= 0 { return str("leb128 operand is an undefined symbol: ", sym_name(v.sym)); }
            return err_text("a leb128 value must be a number or the difference of two labels of a section");
        }
        var n = leb_size(v.off, signed);
        if ordinal < leb_hint.len && leb_hint[ordinal] > n { n = leb_hint[ordinal]; }
        var b: u8[>..] = [];
        leb_bytes(b, v.off, signed, n);
        emit(p, b);
    }
    return err_text("");
}

// check_lebs finds, at the end of the first pass, the size of each value
// it could not know; when one is not the size it had, the assembly is made
// again with it (leb_again).
fn check_lebs(p: Prog&) -> u8[>..] {
    leb_again = false;
    for lb in p.lebs {
        let it = p.items[lb.item];
        let text = rd.store[it.at..it.at + it.len];
        var j = 0;
        while j < text.len && is_name_byte(text[j]) { j += 1; }
        var ops: const u8[:][>..] = [];
        split_operands(text[j..], ops);
        if lb.op >= ops.len { continue; }
        cur_sect = lb.sect;
        cur_pc = lb.loc;
        let v, err = eval_expr(ops[lb.op]);
        if err.len > 0 || v.unknown || !is_abs(v) { continue; }  // the second pass says why
        let n = leb_size(v.off, lb.signed);
        while leb_hint.len <= lb.ordinal { leb_hint.push(1); }
        if n > lb.size {
            leb_hint[lb.ordinal] = n;
            leb_again = true;
        } else if leb_hint[lb.ordinal] < lb.size {
            leb_hint[lb.ordinal] = lb.size;
        }
    }
    return err_text("");
}

// float_value appends a floating-point number, as GNU as reads one (a 0
// and a letter before it skipped, a sign, digits with a point and an
// exponent, or inf, infinity, nan, qnan and snan in any case), in the IEEE
// format of size bytes (2, 4 or 8), little-endian (floats.goose; in a
// Mach-O object rounded as llvm-mc rounds). GNU's NaNs, which llvm-mc
// writes too, have every fraction bit set (snan's top one clear).
fn float_value(out: u8[..16]&, s: const u8[:], size: i64) -> u8[>..] {
    var t = trim(s);
    if t.len >= 2 && t[0] == '0' && ascii::is_alpha(t[1]) { t = trim(t[2..]); }
    var negative = false;
    if t.len > 0 && (t[0] == '-' || t[0] == '+') {
        negative = t[0] == '-';
        t = trim(t[1..]);
    }
    let lw = low(t);
    let ebits = if size == 2 { 5 } else if size == 4 { 8 } else { 11 };
    let mbits = size * 8 - 1 - ebits;
    let expmask: u64 = (((1 as u64) << ebits) - 1) << mbits;
    var bits: u64 = 0;
    if t.len <= 8 && (lw == "inf" || lw == "infinity") {
        bits = expmask;
    } else if t.len <= 4 && (lw == "nan" || lw == "qnan") {
        bits = expmask | (((1 as u64) << mbits) - 1);
    } else if t.len <= 4 && lw == "snan" {
        bits = expmask | (((1 as u64) << (mbits - 1)) - 1);
    } else {
        let b, err = float_bits(t, size, macho_mode);
        if err.len > 0 { return err; }
        bits = b;
    }
    if negative { bits |= (1 as u64) << (size * 8 - 1); }
    for i in size { out.push(((bits >> (8 * i)) & 0xFF) as u8); }
    return err_text("");
}

// floats is .float, .single, .double and .float16: IEEE numbers of size
// bytes.
fn floats(p: Prog&, args: const u8[:], size: i64) -> u8[>..] {
    if is_nobits(p, cur_sect) { return err_text("data in a nobits section"); }
    mapping_state(p, false);
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    for o in ops {
        var b: u8[..16] = [];
        let err = float_value(b, o, size);
        if err.len > 0 {
            emit_fill(p, size, 0);
            return err;
        }
        emit(p, b);
    }
    return err_text("");
}

// align is .align and .p2align (a power of two) and .balign (a number of
// bytes), with a fill byte and a maximum to skip. In a section with code
// and no fill given the padding is nops, after zeros for the part that is
// not a whole word (with $d over them, as GNU as puts it).
fn align(p: Prog&, name: const u8[:], args: const u8[:]) -> u8[>..] {
    var ops: const u8[:][>..] = [];
    split_operands(args, ops);
    if ops.len < 1 || ops.len > 3 { return str("bad ", name, " operands"); }
    let a, ok = parse_imm(ops[0]);
    if !ok { return str("layout: ", name, " needs a number"); }
    var pow = 0;
    if name == ".balign" {
        if a < 1 || (a & (a - 1)) != 0 { return err_text(".balign needs a power of two"); }
        pow = log2_of(a);
    } else {
        if a < 0 || a > 30 { return str(name, " ", a, " is out of range"); }
        pow = a;
    }
    var has_fill = false;
    var f: i64 = 0;
    if ops.len > 1 && trim(ops[1]).len > 0 {
        let fv, ok2 = parse_imm(ops[1]);
        if !ok2 { return str("bad ", name, " fill"); }
        f = fv;
        has_fill = true;
    }
    var max: i64 = -1;
    if ops.len > 2 {
        let mv, ok3 = parse_imm(ops[2]);
        if !ok3 { return str("bad ", name, " maximum"); }
        max = mv;
    }
    if is_text(p, cur_sect) && !has_fill {
        code_align(p, pow, max);
        return err_text("");
    }
    let s .= p.secs[cur_sect];
    let unit: i64 = 1 << pow;
    let npad = (unit - (s.loc & (unit - 1))) & (unit - 1);
    if max >= 0 && npad > max { return err_text(""); }
    if s.align < unit { s.align = unit; }
    // an alignment in a section with code counts as code; in others as data
    mapping_state_2(p, is_text(p, cur_sect), s.loc);
    if is_nobits(p, cur_sect) && f != 0 { return err_text("a non-zero fill in a nobits section"); }
    emit_fill(p, npad, (f & 0xFF) as u8);
    return err_text("");
}

// code_align pads a section with code to 2^pow bytes: zeros for the bytes
// that are not a whole word (under a $d, then $x after them, symbols GNU as
// makes when it writes the object, so after every other), then nops.
fn code_align(p: Prog&, pow: i64, max: i64) {
    let unit: i64 = 1 << pow;
    let loc = p.secs[cur_sect].loc;
    let npad = (unit - (loc & (unit - 1))) & (unit - 1);
    if max >= 0 && npad > max { return; }
    if p.secs[cur_sect].align < unit { p.secs[cur_sect].align = unit; }
    mapping_state_2(p, true, loc);
    let fix = npad & 3;
    if fix > 0 {
        if cur_pass == 1 { late_maps(p, loc, fix); }
        emit_fill(p, fix, 0);
    }
    var n = 0;
    while n < npad - fix {
        emit_word(p, 0xD503201F);
        n += 4;
    }
}

// The mapping symbols GNU as makes as it writes the object (for padding
// that is not whole words), made after all the others: recorded with an
// order above any the first pass gives, and numbered at its end.
var late: MapSym[>..];

fn late_maps(p: Prog&, loc: i64, fix: i64) {
    // the mapping symbol already at loc (the $x of the alignment) goes
    for i in p.maps.len {
        let j = p.maps.len - 1 - i;
        if p.maps[j].sect == cur_sect && !p.maps[j].gone {
            if p.maps[j].off == loc { p.maps[j].gone = true; }
            break;
        }
    }
    late.push(MapSym { sect: cur_sect, off: loc, code: false });
    late.push(MapSym { sect: cur_sect, off: loc + fix, code: true });
}

// finish_maps numbers the late mapping symbols after all others (by
// section, then address, as GNU as writes them) and removes those at the
// end of their section.
fn finish_maps(p: Prog&) {
    for k in p.secs.len {
        for m in late {
            if m.sect == k {
                var mm = m;
                mm.order = next_order();
                // the newer of two at one address stays
                for j in p.maps.len {
                    if p.maps[j].sect == k && p.maps[j].off == mm.off && !p.maps[j].gone { p.maps[j].gone = true; }
                }
                p.maps.push(mm);
            }
        }
    }
    for j in p.maps.len {
        if !p.maps[j].gone && p.maps[j].off >= p.secs[p.maps[j].sect].size { p.maps[j].gone = true; }
    }
}

// assemble_prog assembles src: obj for an ELF object, else a flat image at
// origin. l gets the bytes and spans.
fn assemble_prog(p: Prog&, l: Listing&, src: const u8[:], obj: bool, origin: i64) -> u8[>..] {
    return assemble_prog_in(p, l, src, obj, false, origin, no_file);
}

// first_pass resets the assembly and runs the first pass: the program
// read and laid out, the .set values it could not know found, .lcomm's
// symbols placed, the .uleb128 and .sleb128 values it could not know sized.
fn first_pass<R>(p: Prog&, l: Listing&, src: const u8[:], obj: bool, macho: bool, origin: i64) -> u8[>..] {
    p.items.clear();
    p.secs.clear();
    p.names.clear();
    p.maps.clear();
    p.relocs.clear();
    p.image.clear();
    p.stack.clear();
    p.sets.clear();
    p.spans.clear();
    p.lcomms.clear();
    p.lebs.clear();
    p.files.clear();
    p.groups.clear();
    reset_symbols();
    sect_bits.clear();
    order_next = 0;
    late.clear();
    local_count.clear();
    sect_base.clear();
    obj_mode = obj;
    macho_mode = obj && macho;
    macho_platform = 1;
    macho_minos = 0xB0000;
    macho_sdk = 0;
    macho_subsections = false;
    atom_syms.clear();
    origin_addr = origin;
    cur_obj = obj;
    // GNU as makes .text, .data and .bss first (a Mach-O object's
    // __TEXT,__text, __DATA,__data and __DATA,__bss)
    if macho_mode {
        new_sect(p, "__TEXT,__text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0);
        p.secs[0].mflags = 0x80000000;
        new_sect(p, "__DATA,__data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0);
        new_sect(p, "__DATA,__bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 0);
        p.secs[2].mflags = 1;
    } else {
        new_sect(p, ".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0);
        new_sect(p, ".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0);
        new_sect(p, ".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 0);
    }
    cur_pass = 1;
    start_pass(p);
    let err = read_program(p, l, src, R);
    if err.len > 0 { return err; }
    // the .set and .equ values the pass could not know, in order
    for n in p.sets {
        let it = p.items[n];
        let text = rd.store[it.at..it.at + it.len];
        let serr = run_statement(p, text, n);
        if serr.len > 0 { return item_error(l, it, text, serr); }
    }
    place_lcomms(p);
    return check_lebs(p);
}

// assemble_prog_in is assemble_prog for an object of a kind: macho for a
// Mach-O one (macho.goose), else ELF; .include and .incbin read through R.
fn assemble_prog_in<R>(p: Prog&, l: Listing&, src: const u8[:], obj: bool, macho: bool, origin: i64) -> u8[>..] {
    leb_hint.clear();
    var attempt = 0;
    loop {
        let err = first_pass(p, l, src, obj, macho, origin, R);
        if err.len > 0 { return err; }
        // a .uleb128 or .sleb128 value of another size: again, with it
        if !leb_again || attempt >= 8 { break; }
        attempt += 1;
    }
    for k in p.secs.len { p.secs[k].size = p.secs[k].loc; }
    // the flat image: the progbits sections in order, each at its alignment
    var at: i64 = 0;
    var addr = origin;
    for k in p.secs.len {
        let s .= p.secs[k];
        if s.typ == SHT_NOBITS { continue; }
        if s.size == 0 && !obj { s.base = addr; continue; }
        if !obj {
            let npad = (s.align - (addr & (s.align - 1))) & (s.align - 1);
            addr += npad;
            at += npad;
        }
        s.start = at;
        s.base = addr;
        at += s.size;
        addr += s.size;
    }
    for k in p.secs.len {
        let s .= p.secs[k];
        if s.typ != SHT_NOBITS { continue; }
        let npad = (s.align - (addr & (s.align - 1))) & (s.align - 1);
        addr += npad;
        s.base = addr;
        addr += s.size;
    }
    for k in p.secs.len { sect_base.push(if obj { 0 } else { p.secs[k].base }); }
    p.image.clear();
    for i in at { p.image.push(0); }
    if macho_mode { build_atoms(); }
    debug_reset(dbg_opt_g, dbg_opt_cfi, macho, dbg_opt_name, dbg_opt_dir, dbg_opt_prod);
    cur_pass = 2;
    let err = run_items(p, rd.store, l);
    if err.len > 0 { return err; }
    finish_maps(p);
    if obj {
        let derr = debug_finish(p, dbg_opt_prefix);
        if derr.len > 0 { return derr; }
    }
    if !obj {
        l.bytes.clear();
        l.bytes.append(p.image);
    }
    l.spans.clear();
    for s in p.spans { l.spans.push(s); }
    return err;
}

// assemble_program assembles a program to a flat image at address 0.
fn assemble_program(src: const u8[:]) -> u8[>..], u8[>..] {
    var l = Listing { .. };
    let err = assemble_listing(l, src);
    var out: u8[>..] = [];
    if err.len > 0 { return out, err; }
    out.append(l.bytes);
    return out, err;
}

// assemble_listing assembles a program to a flat image at address 0, with
// a span per statement that made bytes.
fn assemble_listing(l: Listing&, src: const u8[:]) -> u8[>..] {
    return assemble_listing_at(l, src, 0);
}

// assemble_listing_at assembles at a load address: adrp's pages and the
// addresses in data depend on it.
fn assemble_listing_at(l: Listing&, src: const u8[:], origin: i64) -> u8[>..] {
    let opts = Options { origin: origin };
    return assemble_file(l, src, opts, no_file);
}

// Options are what goose-asm-arm64 gives an assembly besides the source:
// the output (format "bin", a flat image at origin; "elf", an ELF64
// object; "macho", a Mach-O object, the global and undefined symbols'
// names after prefix) and the include directories, separated by newlines
// ("inc\nlib"), where .include and .incbin look for a file after its name
// as given, in order.
struct Options {
    format:       const u8[:] = "bin",
    origin:       i64         = 0,
    prefix:       const u8[:] = "",
    include_dirs: const u8[:] = "",
    debug:        bool        = false,
    cfi:          bool        = false,
    name:         const u8[:] = "",
    comp_dir:     const u8[:] = "",
    producer:     const u8[:] = "",
}

// assemble_file assembles a program as goose-asm-arm64 does, reading the
// files .include and .incbin name through R, a function value { path, data
// => … } that appends the file at path to data and returns "" or why it
// cannot. l.bytes is the flat image or the object.
fn assemble_file<R>(l: Listing&, src: const u8[:], opts: const Options&) -> u8[>..] {
    var p = Prog { .. };
    l.bytes.clear();
    l.spans.clear();
    l.err_line = -1;
    l.cfi_why.clear();
    rd.dirs.clear();
    for d in split(opts.include_dirs, '\n') {
        if d.len == 0 { continue; }
        rd.dirs.append(d);
        rd.dirs.push(0);
    }
    let elf = opts.format == "elf" || opts.format == "elf64";
    let macho = opts.format == "macho" || opts.format == "macho64";
    if !elf && !macho && opts.format != "bin" && opts.format.len > 0 {
        return str("unknown output format ", quoted(opts.format), " (bin, elf or macho)");
    }
    debug_options(opts.debug, opts.cfi, opts.name, opts.comp_dir, opts.producer, opts.prefix);
    let err = assemble_prog_in(p, l, src, elf || macho, macho, if elf || macho { 0 } else { opts.origin }, R);
    debug_options(false, false, "", "", "", "");
    l.cfi_why.append(dbg_why);
    if err.len > 0 {
        l.bytes.clear();
        l.spans.clear();
        return err;
    }
    if elf { return write_elf(p, l.bytes); }
    if macho { return write_macho(p, l.bytes, opts.prefix); }
    return err;
}
