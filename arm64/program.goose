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

// An Item is a label or a statement: its kind, its 0-based line, and its
// text in the source (num: N of N:).
struct Item {
    kind: i64 = 0,
    line: i64 = 0,
    at:   i64 = 0,
    len:  i64 = 0,
    num:  i64 = 0,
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
// span per statement that made bytes, and the line of the error, -1 for
// none.
root struct Listing {
    bytes:    u8[>..]       = [],
    spans:    LineSpan[>..] = [],
    err_line: i64           = -1,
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
}

var prev_sect:   i64  = 0;     // the section before the last switch, for .previous
var ended:       bool = false; // .end was seen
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

// split_items reads the source into labels and statements.
fn split_items(p: Prog&, src: const u8[:]) {
    var line = 0;
    var i = 0;
    var start = 0;          // the current statement's start
    var line_start = true;  // nothing but blanks since the line began
    var in_block = false;
    var stmt_line = 0;
    // pieces of the current statement between comments: its text runs from
    // start to i, less comments, which are blanked by recording where they
    // are; a statement with a comment inside is rare, so the statement is
    // cut at its first comment and the rest of the line skipped.
    var cut = -1;
    while i <= src.len {
        let c: u8 = if i < src.len { src[i] } else { '\n' };
        if in_block {
            if c == '*' && i + 1 < src.len && src[i + 1] == '/' { in_block = false; i += 2; continue; }
            if c == '\n' { line += 1; }
            i += 1;
            continue;
        }
        // a ';' in a comment is the comment's
        if c == '\n' || (c == ';' && cut < 0) {
            let end = if cut >= 0 { cut } else { i };
            add_statement(p, src, start, end, stmt_line);
            if c == '\n' { line += 1; line_start = true; }
            i += 1;
            start = i;
            stmt_line = line;
            cut = -1;
            continue;
        }
        if cut >= 0 { i += 1; continue; }
        if c == '"' {
            i += 1;
            while i < src.len && src[i] != '"' && src[i] != '\n' {
                if src[i] == '\\' { i += 1; }
                i += 1;
            }
            i += 1;
            line_start = false;
            continue;
        }
        if c == '\'' {
            // 'c' or GNU's 'c: the character, escaped or not, and a closing quote
            i += 1;
            if i < src.len && src[i] == '\\' { i += 1; }
            i += 1;
            if i < src.len && src[i] == '\'' { i += 1; }
            line_start = false;
            continue;
        }
        if c == '/' && i + 1 < src.len && src[i + 1] == '/' { cut = i; i += 2; continue; }
        if c == '/' && i + 1 < src.len && src[i + 1] == '*' {
            // a block comment: the statement goes on after it
            add_statement(p, src, start, i, stmt_line);
            in_block = true;
            i += 2;
            start = -1;
            // what follows the comment starts a new piece
            while in_block && i < src.len {
                if src[i] == '*' && i + 1 < src.len && src[i + 1] == '/' { in_block = false; i += 2; break; }
                if src[i] == '\n' { line += 1; }
                i += 1;
            }
            start = i;
            stmt_line = line;
            continue;
        }
        if c == '#' && line_start { cut = i; i += 1; continue; }
        if !is_space(c) { line_start = false; }
        i += 1;
    }
}

// add_statement adds the labels and the statement of src[a..b].
fn add_statement(p: Prog&, src: const u8[:], a: i64, b: i64, line: i64) {
    if a < 0 || b <= a { return; }
    var i = a;
    loop {
        while i < b && is_space(src[i]) { i += 1; }
        if i >= b { return; }
        // a label: a name or a number, then ':'
        var j = i;
        if src[j] >= '0' && src[j] <= '9' {
            while j < b && src[j] >= '0' && src[j] <= '9' { j += 1; }
            if j < b && src[j] == ':' {
                let n, ok = parse_int(src[i..j], 10);
                p.items.push(Item { kind: IT_LOCAL, line: line, at: i, len: j - i, num: n });
                i = j + 1;
                continue;
            }
            break;
        }
        if !is_name_start(src[j]) { break; }
        while j < b && is_name_byte(src[j]) { j += 1; }
        if j < b && src[j] == ':' && !(j + 1 < b && src[j + 1] == ':') {
            p.items.push(Item { kind: IT_LABEL, line: line, at: i, len: j - i });
            i = j + 1;
            continue;
        }
        break;
    }
    var e = b;
    while e > i && is_space(src[e - 1]) { e -= 1; }
    if e > i { p.items.push(Item { kind: IT_STMT, line: line, at: i, len: e - i }); }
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

// run_items runs every item: a pass.
fn run_items(p: Prog&, src: const u8[:], l: Listing&) -> u8[>..] {
    ended = false;
    for k in local_count.len { local_count[k] = 0; }
    cur_sect = 0;
    prev_sect = 0;
    p.stack.clear();
    for k in p.secs.len { p.secs[k].loc = 0; }
    for it, n in p.items {
        if ended { break; }
        let text = src[it.at..it.at + it.len];
        if it.kind == IT_LABEL {
            let err = define_label(p, text);
            if err.len > 0 { l.err_line = it.line; return line_error(text, err); }
            continue;
        }
        if it.kind == IT_LOCAL {
            while local_count.len <= it.num { local_count.push(0); }
            local_count[it.num] += 1;
            var name: u8[..48] = [];
            local_name(name, it.num, local_count[it.num]);
            let err = define_label(p, name);
            if err.len > 0 { l.err_line = it.line; return line_error(text, err); }
            continue;
        }
        let before = p.secs[cur_sect].loc;
        let sect0 = cur_sect;
        let err = run_statement(p, text, n);
        if err.len > 0 {
            if cur_pass == 2 || is_fatal_first_pass(err) {
                l.err_line = it.line;
                return line_error(text, err);
            }
        }
        if cur_pass == 2 && cur_sect == sect0 && p.secs[cur_sect].loc > before && !obj_mode {
            p.spans.push(LineSpan { line: it.line, addr: p.secs[cur_sect].base + before, len: p.secs[cur_sect].loc - before });
        } else if cur_pass == 2 && cur_sect == sect0 && p.secs[cur_sect].loc > before {
            p.spans.push(LineSpan { line: it.line, addr: before, len: p.secs[cur_sect].loc - before });
        }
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
    if name == ".text" || name == ".data" || name == ".bss" {
        if args.len > 0 { return err_text("subsections are not supported"); }
        if macho_mode { return macho_section(p, [name][..]); }
        return section(p, name, "", false, "");
    }
    if name == ".section" || name == ".pushsection" {
        var ops: const u8[:][>..] = [];
        split_operands(args, ops);
        if ops.len == 0 || ops[0].len == 0 { return err_text("missing section name"); }
        if name == ".pushsection" { p.stack.push(cur_sect); }
        if macho_mode { return macho_section(p, ops); }
        let flags = if ops.len > 1 { ops[1] } else { "" };
        let typ = if ops.len > 2 { ops[2] } else { "" };
        let ent = if ops.len > 3 { ops[3] } else { "" };
        return section(p, unquote_name(ops[0]), flags, ops.len > 1, if ops.len > 2 { typ } else { ent });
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
    if macho_mode && name == ".subsections_via_symbols" { return err_text(".subsections_via_symbols is not supported"); }
    if name == ".end" { ended = true; return err_text(""); }
    return str("unknown directive ", name);
}

// unquote_name is a section name, its quotes taken off.
fn unquote_name(s: const u8[:]) -> const u8[:] {
    let t = trim(s);
    if t.len >= 2 && t[0] == '"' && t[t.len - 1] == '"' { return t[1..t.len - 1]; }
    return t;
}

// section switches to a section, made if new: by name, with GNU as's flags
// ("awx", M, S, T) and type (@progbits, @nobits, ...) when given, else the
// name's defaults.
fn section(p: Prog&, name: const u8[:], flags: const u8[:], has_flags: bool, typ_or_ent: const u8[:]) -> u8[>..] {
    let k0 = find_sect(p, name);
    var typ, fl = default_attrs(name);
    var entsize: i64 = 0;
    if has_flags {
        let f = unquote_name(flags);
        fl = 0;
        for c in f {
            if c == 'a' { fl |= SHF_ALLOC; }
            else if c == 'w' { fl |= SHF_WRITE; }
            else if c == 'x' { fl |= SHF_EXECINSTR; }
            else if c == 'M' { fl |= SHF_MERGE; }
            else if c == 'S' { fl |= SHF_STRINGS; }
            else if c == 'T' { fl |= SHF_TLS; }
            else { return str("unsupported section flag ", quoted(f)); }
        }
    }
    let t = low(typ_or_ent);
    if t.len > 0 {
        var tt = t;
        if tt[0] == '@' || tt[0] == '%' {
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
        else { return str("unsupported section type ", quoted(typ_or_ent)); }
    }
    if (fl & SHF_MERGE) != 0 { return err_text("mergeable sections (M) are not supported"); }
    if k0 >= 0 {
        switch_to(p, k0);
        return err_text("");
    }
    if cur_pass == 2 { return str("internal error: section ", quoted(name), " made in the second pass"); }
    // the arrays of pointers have 8-byte entries, as GNU as records
    if typ == SHT_INIT_ARRAY || typ == SHT_FINI_ARRAY || typ == SHT_PREINIT_ARRAY { entsize = 8; }
    let k = new_sect(p, name, typ, fl, entsize);
    switch_to(p, k);
    return err_text("");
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
    return assemble_prog_in(p, l, src, obj, false, origin);
}

// assemble_prog_in is assemble_prog for an object of a kind: macho for a
// Mach-O one (macho.goose), else ELF.
fn assemble_prog_in(p: Prog&, l: Listing&, src: const u8[:], obj: bool, macho: bool, origin: i64) -> u8[>..] {
    reset_symbols();
    order_next = 0;
    late.clear();
    local_count.clear();
    sect_base.clear();
    obj_mode = obj;
    macho_mode = obj && macho;
    macho_platform = 1;
    macho_minos = 0xB0000;
    macho_sdk = 0;
    origin_addr = origin;
    cur_obj = obj;
    split_items(p, src);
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
    var err = run_items(p, src, l);
    if err.len > 0 { return err; }
    // the .set and .equ values the pass could not know, in order
    for n in p.sets {
        let it = p.items[n];
        let text = src[it.at..it.at + it.len];
        let serr = run_statement(p, text, n);
        if serr.len > 0 { l.err_line = it.line; return line_error(text, serr); }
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
    cur_pass = 2;
    err = run_items(p, src, l);
    if err.len > 0 { return err; }
    finish_maps(p);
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
    var p = Prog { .. };
    l.bytes.clear();
    l.spans.clear();
    l.err_line = -1;
    let err = assemble_prog(p, l, src, false, origin);
    if err.len > 0 { l.bytes.clear(); l.spans.clear(); }
    return err;
}
