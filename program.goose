// asm.program: whole programs.

namespace asm;

import std;
import dictionary;
import text;
import operands;
import encode;
import expr;
import preproc;

// A LineSpan locates one assembled instruction in the output: its source
// line (0-based), its start address (origin 0), and its byte length. It
// lets tooling map an address back to the source line that produced it.
struct LineSpan {
    line: i64, // 0-based source line index
    addr: i64, // start address from origin 0
    len:  i64, // number of bytes
}

// A Listing is the result of assembling a program with source positions
// retained — for debuggers, run-to-cursor, and other address↔line tooling.
// The caller owns one and passes it in.
root struct Listing {
    bytes: u8[>..]       = [],  // the flat byte stream (== assemble_program's output)
    spans: LineSpan[>..] = [],  // one entry per instruction line that emitted bytes
    entry: i64           = 0,   // offset into bytes where execution starts (see entry_offset)

    // entry_symbol is the label entry came from, empty when execution simply
    // starts at offset 0. It distinguishes a kernel entry (_start) from one
    // that is notionally called (main), which decide different argv layouts.
    entry_symbol: u8[>..] = [],

    // origins says where each line of the preprocessed text came from, for
    // callers that need to map a position back to a file. Spans are already
    // translated; this is for anything else that reports by line. A file
    // number names a file of file_names and file_ends, as in a
    // PreprocessResult (listing_file gives the name).
    origins:    SourceLine[>..] = [],
    file_names: u8[>..]         = [],
    file_ends:  i64[>..]        = [],

    // externs maps each "extern NAME" to the image-relative address of its
    // stub. There is no linker: the addresses are synthetic, and it is the
    // emulator that gives them behaviour by trapping a PC that lands there.
    // Its keys are views of extern_names.
    externs:      SymMap  = SymMap {},
    extern_names: u8[>..] = [],
}

// listing_file is the name of file number k of a listing's origins: "" for
// the buffer itself.
fn listing_file(l: const Listing&, k: i64) -> const u8[:] {
    if k <= 0 || k > l.file_ends.len { return ""; }
    let start = if k == 1 { 0 } else { l.file_ends[k - 2] };
    return l.file_names[start..l.file_ends[k - 1]];
}

// assemble_program assembles a multi-line NASM/Intel program (labels +
// instructions) in 64-bit mode to a flat byte stream, resolving relative
// branches (jmp/call/jcc) to labels: the bytes, and an error or "". Branch
// displacement size (rel8 vs rel32) is chosen to match nasm — short when the
// target fits, near otherwise — settled by a fixed-point pass since each
// size choice shifts later labels.
//
// Origin is 0; labels are simple identifiers; numeric branch targets are
// treated as absolute addresses from that origin.
fn assemble_program(src: const u8[:]) -> u8[>..], u8[>..] {
    var l = Listing { .. };
    let err = assemble_listing(l, src);
    if err.len > 0 { return [], copy(err); }
    return copy(l.bytes), "";
}

// assemble_listing assembles a program like assemble_program, additionally
// recording where each instruction line's bytes landed (address + length).
fn assemble_listing(l: Listing&, src: const u8[:]) -> u8[>..] { assemble_listing_at(l, src, 0) }

// assemble_listing_for assembles for a load address, resolving %include
// through the function value it is given (see preproc.goose).
fn assemble_listing_for<R>(l: Listing&, src: const u8[:], origin: i64) -> u8[>..] {
    var pre = PreprocessResult { .. };
    let perr = preprocess_with(pre, src, R);
    return assemble_preprocessed(l, src, origin, pre, perr);
}

// assemble_listing_at assembles like assemble_listing for an image that will
// be loaded at origin. A bare symbol used as an immediate ("mov rsi, msg")
// then resolves to the address the pointer will really have at run time,
// matching what "lea rsi, [rel msg]" computes. Spans stay image-relative.
fn assemble_listing_at(l: Listing&, src: const u8[:], origin: i64) -> u8[>..] {
    var pre = PreprocessResult { .. };
    let perr = preprocess_into(pre, src);
    return assemble_preprocessed(l, src, origin, pre, perr);
}

// An item is a label definition, an EQU, or an instruction. Its strings are
// views of the preprocessed text; the bytes of an instruction are in the
// pass's buffer, n_bytes long.
struct item {
    label:    const u8[:] = "",  // non-empty for a label definition
    insn:     const u8[:] = "",  // instruction source otherwise
    equ_name: const u8[:] = "",  // non-empty for an EQU: emits nothing, but "$" needs its place
    equ_expr: const u8[:] = "",
    src_line: i64         = 0,   // 0-based source line of an instruction item
    n_bytes:  i64         = 0,   // its length in the last pass
    off:      i64         = 0,   // and where they start in that pass's buffer
}

// assemble_preprocessed is the rest of assembling a listing, after the
// preprocessor has run (perr is its error).
fn assemble_preprocessed(l: Listing&, src0: const u8[:], origin: i64, pre: const PreprocessResult&, perr: const u8[:]) -> u8[>..] {
    let mode = detect_bits(src0);
    if perr.len > 0 { return str("asm: ", perr); }
    let src: const u8[:] = pre.text;
    var items: item[>..] = [];

    for raw, ln in split(src, '\n') {
        var line = trim_space(strip_comment(raw));
        let w, is_bits = bits_width(line);
        if is_bits {
            if w != 32 && w != 64 {
                return str("asm ", quoted(line), ": not supported — only BITS 32 and BITS 64 are implemented, not ", w);
            }
            continue; // the BITS directive selects mode (detect_bits); emits no bytes
        }
        // An EQU defines a constant, not an address, so its name must not
        // enter the label table. It still needs a position, because "$"
        // inside it means the address at that point — "msglen equ $-msg".
        let name, e, is_equ = split_equ(line);
        if is_equ {
            items.push(item { equ_name: name, equ_expr: e, .. });
            continue;
        }
        while line.len > 0 {
            let c = index_byte(line, ':');
            if c < 0 || !is_label_name(line[..c]) { break; }
            items.push(item { label: trim_space(line[..c]), .. });
            line = trim_space(line[c + 1..]);
        }
        let lbl, rest = split_colonless_label(line);
        if lbl.len > 0 {
            items.push(item { label: lbl, .. });
            line = rest;
        }
        if line.len > 0 {
            items.push(item { insn: line, src_line: ln, .. });
        }
    }

    // The pass's bytes come first: the maps below hold views of the text,
    // and must not outlive any storage such a view could point into.
    var buf: u8[>..] = [];  // the bytes of the pass
    var externs = SymMap {};
    extern_stubs(externs, src);
    var labels = SymMap {};
    for pass in 20 {
        labels.clear();
        // Externs are seeded first so a real label of the same name wins.
        externs.each() { n, a => labels.insert(n, a); };
        var equs: equDef[>..] = [];
        var addr = 0;
        for &itm in items {
            if itm.label.len > 0 {
                labels.insert(itm.label, addr);
            } else if itm.equ_name.len > 0 {
                equs.push(equDef { name: itm.equ_name, expr: itm.equ_expr, addr: addr });
            } else {
                addr = wrap_add(addr, itm.n_bytes);
            }
        }
        // Constants are resolved against this pass's label addresses, so an
        // EQU may refer to a label and vice versa. Each pass has its own.
        var const_names: u8[>..] = [];
        var consts = SymMap {};
        resolve_constants(consts, const_names, equs, labels);
        let syms = symbols { labels: labels, constants: consts, .. };
        var changed = false;
        addr = 0;
        buf.clear();
        for &itm in items {
            if itm.label.len > 0 || itm.equ_name.len > 0 { continue; }
            let off = buf.len;
            let err = assemble_insn_to(buf, itm.insn, addr, syms, mode, origin);
            if err.len > 0 { return copy(err); }
            let n = buf.len - off;
            if n != itm.n_bytes { changed = true; }
            itm.n_bytes = n;
            itm.off = off;
            addr = wrap_add(addr, n);
        }
        if !changed { break; }
    }

    var addr = 0;
    for &itm in items {
        if itm.label.len > 0 || itm.equ_name.len > 0 { continue; }
        if itm.n_bytes > 0 {
            // src_line indexes the preprocessed text; report the line of the
            // buffer instead, so an editor highlights what the user can see.
            // An instruction spliced in from an %include has no line there
            // and is reported as -1 rather than pointing at an unrelated one.
            var line = -1;
            let s = itm.src_line;
            if s >= 0 && s < pre.lines.len {
                let o = pre.lines[s];
                if o.file == 0 { line = o.line; } else { line = o.included_at; }
            }
            l.spans.push(LineSpan { line: line, addr: addr, len: itm.n_bytes });
        }
        l.bytes.append(buf[itm.off..itm.off + itm.n_bytes]);
        addr = wrap_add(addr, itm.n_bytes);
    }
    let entry, entry_sym = entry_offset(src, labels);
    l.entry = entry;
    l.entry_symbol.append(entry_sym);
    externs.each() { n, a =>
        let n0 = l.extern_names.len;
        l.extern_names.append(n);
        l.externs.insert(l.extern_names[n0..], a);
    };
    l.origins.append(pre.lines);
    l.file_names.append(pre.file_names);
    l.file_ends.append(pre.file_ends);
    return "";
}

// Symbols is everything a line may refer to — labels, EQU constants and
// extern stubs — gathered from a whole buffer. Its maps' keys are views of
// its own text.
//
// Editor tooling assembles one line at a time and so cannot see the rest of
// the file. Handing it this, rather than a label map it reconstructs a view
// from, is what keeps the per-line path from disagreeing with the
// whole-program one: externs and EQU constants were each reported as
// undefined symbols until they were added to that map by hand, and the next
// kind of name would have been too.
root struct Symbols {
    text:      u8[>..] = [],
    labels:    SymMap  = SymMap {},
    constants: SymMap  = SymMap {},
}

// collect_labels fills s (fresh) with the label names defined in a program,
// each mapped to 0, in s.labels. It lets editor
// tooling assemble individual lines (e.g. for diagnostics) with
// relative-branch targets resolved — the addresses are irrelevant to whether
// a line is valid.
fn collect_labels(s: Symbols&, src: const u8[:]) { collect_symbols(s, src); }

// collect_symbols fills s (fresh) with every name a buffer defines.
// Addresses are nominal — the point is what resolves, not what it resolves
// to, since a single line cannot be placed without assembling the whole
// program.
fn collect_symbols(s: Symbols&, src: const u8[:]) {
    // A malformed conditional is reported when the program is assembled;
    // here the best-effort result is still worth having, since diagnostics
    // on the other lines are more use than none.
    var pre = PreprocessResult { .. };
    let err = preprocess_into(pre, src);
    collect_symbols_from(s, pre.text);
}

// collect_symbols_for gathers names with %include resolved, so a buffer's
// symbols include those its includes define.
fn collect_symbols_for<R>(s: Symbols&, src: const u8[:]) {
    var pre = PreprocessResult { .. };
    let err = preprocess_with(pre, src, R);
    if err.len == 0 {
        collect_symbols_from(s, pre.text);
        return;
    }
    collect_symbols(s, src);
}

fn collect_symbols_from(s: Symbols&, text: const u8[:]) {
    let t0 = s.text.len;
    s.text.append(text);
    let src = s.text[t0..];
    // The externs first, at their stub addresses, then the labels.
    extern_stubs(s.labels, src);
    collect_labels_into(src, s.labels);
    collect_constants(s.constants, s.text, src, s.labels);
}

// collect_labels_into scans definitions into labels. Split out so
// collect_symbols and the program path agree on what counts as a
// definition.
fn collect_labels_into(src: const u8[:], labels: SymMap&) {
    for raw in split(src, '\n') {
        var line = trim_space(strip_comment(raw));
        if is_equ_line(line) { continue; } // a constant, not an address
        while line.len > 0 {
            let c = index_byte(line, ':');
            if c < 0 || !is_label_name(line[..c]) { break; }
            labels.insert(trim_space(line[..c]), 0);
            line = trim_space(line[c + 1..]);
        }
        let lbl, _ = split_colonless_label(line);
        if lbl.len > 0 { labels.insert(lbl, 0); }
    }
}

// assemble_line assembles a single source line in 64-bit mode — see
// assemble_line_mode for an explicit mode.
fn assemble_line(line: const u8[:], labels: SymMap?) -> u8[>..], u8[>..] {
    return assemble_line_mode(line, labels, BITS64);
}

// line_insn strips a line's leading label and comment, leaving what
// assemble_insn assembles ("" for a label-only or blank line).
fn line_insn(line: const u8[:]) -> const u8[:] {
    var s = trim_space(strip_comment(line));
    let c = index_byte(s, ':');
    if c >= 0 && is_label_name(s[..c]) { s = trim_space(s[c + 1..]); }
    let _, rest = split_colonless_label(s);
    if rest != s { s = rest; }
    return s;
}

// assemble_line_with assembles one line against a buffer's full symbol
// table — the form editor tooling should use, so a line sees exactly the
// names the whole program does.
fn assemble_line_with(line: const u8[:], syms: Symbols&, mode: Mode) -> u8[>..], u8[>..] {
    let s = line_insn(line);
    if s.len == 0 { return [], ""; }
    return assemble_insn(s, 0, symbols { labels: syms.labels, constants: syms.constants, .. }, mode, 0);
}

// assemble_line_mode assembles a single source line — stripping any leading
// label and comment — resolving a relative branch against labels (typically
// from collect_labels over the whole buffer; null for none). It is the
// line-level counterpart of assemble_program, for editor tooling. A
// label-only or blank line yields no bytes and no error.
fn assemble_line_mode(line: const u8[:], labels: SymMap?, mode: Mode) -> u8[>..], u8[>..] {
    let s = line_insn(line);
    if s.len == 0 { return [], ""; }
    var const_names: u8[>..] = [];
    var consts = SymMap {};
    collect_constants(consts, const_names, line, labels);
    return assemble_insn(s, 0, symbols { labels: labels, constants: consts, .. }, mode, 0);
}

// bits_width reads the width from a BITS directive, reporting whether the
// line was one. Used to reject widths we do not model rather than defaulting
// to 64 and quietly assembling the wrong thing.
fn bits_width(line0: const u8[:]) -> i64, bool {
    var line = trim_space(strip_comment(line0));
    line = trim_prefix(line, "[");
    line = trim_suffix(line, "]");
    let f = fields(line);
    if f.len != 2 || !equal_fold(f[0], "BITS") { return 0, false; }
    let n, ok = atoi(f[1]);
    if !ok { return 0, true; } // a BITS line with a nonsense width
    return n, true;
}

// is_bits_line reports whether a (comment-stripped, trimmed) line is a BITS
// directive — "BITS 32", "BITS 64", or the bracketed "[BITS 32]" form.
fn is_bits_line(line0: const u8[:]) -> bool {
    var line = trim_prefix(line0, "[");
    line = trim_suffix(line, "]");
    let f = fields(line);
    return f.len == 2 && equal_fold(f[0], "BITS");
}

// detect_bits returns the CPU mode a program targets, read from a NASM
// "BITS 32" / "BITS 64" directive (also the bracketed "[BITS 32]" form).
// Defaults to BITS64 when no directive is present.
fn detect_bits(src: const u8[:]) -> Mode {
    for raw in split(src, '\n') {
        var line = trim_space(strip_comment(raw));
        line = trim_prefix(line, "[");
        line = trim_suffix(line, "]");
        let f = fields(line);
        if f.len == 2 && equal_fold(f[0], "BITS") {
            if f[1] == "32" { return BITS32; }
            if f[1] == "64" { return BITS64; }
        }
    }
    return BITS64;
}

// assemble_insn encodes one instruction at address addr, resolving a
// relative branch or a symbol memory operand against the label table;
// everything else falls to assemble.
fn assemble_insn(src: const u8[:], addr: i64, syms: symbols, mode: Mode, origin: i64) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = assemble_insn_to(out, src, addr, syms, mode, origin);
    if err.len > 0 { return [], copy(err); }
    return out, "";
}

// assemble_insn_to is assemble_insn appending to out, and returning the
// error or ""; on an error, what it appended is not to be used.
recursive fn assemble_insn_to(out: u8[>..]&, src: const u8[:], addr: i64, syms0: symbols, mode: Mode, origin: i64) -> u8[>..] {
    // A rep/lock prefix sits on the same line as the instruction it modifies;
    // emit the prefix byte, then assemble the rest one byte further along
    // (so a RIP-relative operand or branch in the prefixed instruction still
    // resolves against its true address).
    let pfx, rest, has_pfx = split_prefix(src);
    if has_pfx {
        out.push(pfx);
        return assemble_insn_to(out, rest, wrap_add(addr, 1), syms0, mode, origin);
    }
    return assemble_insn_body(out, src, addr, syms0, mode, origin);
}

// assemble_insn_body is the rest of assemble_insn_to, for a line with no
// prefix. It is a function of its own because a recursive function may not
// store references, and its operands hold views of the source.
fn assemble_insn_body(out: u8[>..]&, src: const u8[:], addr: i64, syms0: symbols, mode: Mode, origin: i64) -> u8[>..] {
    var syms = syms0;
    syms.here = addr; // "$" is this line's own address
    let force, mnem, op_strs, perr = split_enc_prefixes(src);
    if perr.len > 0 { return str("asm ", quoted(src), ": ", perr); }
    if mnem.len == 0 { return ""; }
    if is_ignored_directive(mnem) { return ""; }
    if is_equ_line(src) { return ""; } // a constant definition, already collected
    if mnem == "ALIGN" || mnem == "ALIGNB" { return encode_align(out, src, mnem, op_strs, addr, syms); }
    let width = reserve_width(mnem);
    if width != 0 { return encode_reserve(out, src, mnem, op_strs, width, syms); }
    if mnem == "DEFAULT" {
        // "default abs" is what we already do. "default rel" makes every
        // memory reference RIP-relative, which changes the encoding of the
        // whole program — accepting and ignoring it would silently produce
        // absolute addressing instead.
        if op_strs.len == 1 && equal_fold(op_strs[0], "abs") { return ""; }
        return str("asm ", quoted(src), ": not supported — ", quoted(trim_space(src)),
                   " changes how every memory operand is encoded; write [rel sym] explicitly");
    }
    let w, is_bits = bits_width(src);
    if is_bits {
        if w != 32 && w != 64 {
            return str("asm ", quoted(src), ": not supported — only BITS 32 and BITS 64 are implemented, not ", w);
        }
        return ""; // mode is chosen by detect_bits; the line emits nothing
    }
    // A preprocessor directive reaching the assembler is one the
    // preprocessor did not consume. %define, %ifdef and %include are handled
    // there, so anything left is either unimplemented or a line the
    // preprocessor could not reach — naming it beats failing as an
    // unparseable operand.
    if has_prefix(mnem, "%") {
        return str("asm ", quoted(src), ": ", str_lower(mnem),
                   " is not supported (%define, %ifdef/%ifndef/%else/%endif and %include are)");
    }
    // nasm's only comment character is ';'. Without this the line fails as
    // an unparseable operand, which says nothing about the actual mistake.
    let fm = foreign_comment_prefix(mnem);
    if fm.len > 0 {
        return str("asm ", quoted(src), ": ", quoted(fm), " starts a comment in GNU as/C, not in nasm — use ';'");
    }
    let dw = data_width(mnem);
    if dw != 0 { return assemble_data_to(out, dw, op_strs); }
    if op_strs.len == 1 && is_branch(mnem) {
        var opnd = trim_space(op_strs[0]);
        opnd = trim_prefix(opnd, "short ");
        opnd = trim_prefix(opnd, "near ");
        opnd = trim_space(opnd);
        // A register/memory operand is an indirect branch — not relative.
        let _, is_reg = lookup_gpr_lower(opnd);
        if !is_reg && !has_prefix(opnd, "[") {
            let target, ok = resolve_target(opnd, syms.labels);
            if !ok { return str("asm: undefined branch target ", quoted(opnd)); }
            return encode_rel_jump(out, mnem, target, addr, mode);
        }
    }
    var ops: operand[>..] = [];
    var has_sym = false;
    for s in op_strs {
        if attach_rounding(ops, s) { continue; }
        var op, ok = parse_operand(s);
        if !ok {
            // Not a register or memory reference: try it as an expression,
            // which covers "2*4", "end-start" and "(N+1)*2".
            let val, eerr = eval_expr(s, syms);
            if eerr.len == 0 {
                var imm = val.v;
                if val.reloc { imm = wrap_add(imm, origin); }
                ops.push(operand { kind: OP_IMM, imm: imm, .. });
                continue;
            }
            // It parsed as an expression but could not be evaluated — say
            // why, rather than falling back to "cannot parse operand".
            if contains_any(s, "+-*/%&|^~<>()") { return str("asm ", quoted(src), ": ", eerr); }
            let m = foreign_comment_after_code(s);
            if m.len > 0 {
                return str("asm ", quoted(src), ": ", quoted(m), " starts a comment in GNU as/C, not in nasm — use ';'");
            }
            return str("asm ", quoted(src), ": cannot parse operand ", quoted(s));
        }
        // A symbolic or arithmetic immediate is evaluated here rather than in
        // parse_operand, because only the caller knows the symbols for this
        // pass. origin is added only when the result is relocatable: an
        // address moves with the load address, a length must not.
        if op.imm_sym.len > 0 {
            let val, eerr = eval_expr(op.imm_sym, syms);
            if eerr.len > 0 { return str("asm ", quoted(src), ": ", eerr); }
            op.imm = val.v;
            op.imm_sym = "";
            if val.reloc { op.imm = wrap_add(op.imm, origin); }
        }
        ops.push(op);
        if op.mem_sym.len > 0 { has_sym = true; }
    }
    // nasm accepts "imul reg, imm" as shorthand for the three-operand
    // "imul reg, reg, imm". insns.dat carries only the three-operand forms —
    // nasm synthesises the short one — so expand it here before matching.
    if mnem == "IMUL" && ops.len == 2 && ops[0].kind == OP_REG && ops[1].kind == OP_IMM {
        ops.insert_at(1, ops[0]);
    }
    if !has_sym { return encode_ops_to(out, src, mnem, ops, mode, force); }
    let merr = resolve_mem_syms(src, mnem, ops, addr, syms.labels, mode, force);
    if merr.len > 0 { return copy(merr); }
    return encode_ops_to(out, src, mnem, ops, mode, force);
}

// resolve_mem_syms resolves a symbol in a memory operand to a displacement.
// A [rel sym] is RIP-relative (origin-independent — the form that runs
// correctly in the loaded image); a bare [sym] is absolute. At most one
// symbol per instruction (x86 allows a single memory operand).
fn resolve_mem_syms(src: const u8[:], mnem: const u8[:], ops: operand[:], addr: i64, labels: SymMap?, mode: Mode,
                    force: i64) -> u8[>..] {
    var k = -1;
    for &o, i in ops {
        if o.mem_sym.len > 0 {
            k = i;
            break;
        }
    }
    if k < 0 { return ""; }
    let name = ops[k].mem_sym;
    var sym_addr = 0;
    var found = false;
    if labels {
        let a = labels.get(name);
        if a {
            sym_addr = a;
            found = true;
        }
    }
    if !found { return str("asm ", quoted(src), ": undefined symbol ", quoted(name)); }
    ops[k].mem_sym = ""; // resolved; encode from mem_disp/mem_rip below
    if !ops[k].mem_rip {
        ops[k].mem_disp = wrap_add(ops[k].mem_disp, sym_addr); // absolute
        ops[k].mem_has_disp = true;
        return "";
    }
    // RIP-relative: disp = sym − (next-insn address). The displacement is
    // always disp32, so the instruction length is fixed; probe it once with
    // disp 0.
    let base = ops[k].mem_disp;
    ops[k].mem_disp = 0;
    let probe, err = encode_ops(src, mnem, ops, mode, force);
    if err.len > 0 {
        ops[k].mem_sym = name; // restore for a useful error
        return copy(err);
    }
    ops[k].mem_disp = wrap_sub(wrap_add(base, sym_addr), wrap_add(addr, probe.len));
    return "";
}

// encode_rel_jump encodes a relative branch to target from address addr,
// preferring the short (rel8) form when the displacement fits, else near
// (rel32) — matching nasm's branch relaxation.
fn encode_rel_jump(out: u8[>..]&, mnem: const u8[:], target: i64, addr: i64, mode: Mode) -> u8[>..] {
    let short = find_branch_form(mnem, "short");
    if short >= 0 {
        var probe_ops: operand[1] = [operand { kind: OP_TARGET, .. }];
        let probe, err = encode_form(table[short], probe_ops, mode);
        if err.len > 0 { return copy(err); }
        let disp = wrap_sub(target, wrap_add(addr, probe.len));
        if fits_signed(disp, 8) {
            var ops: operand[1] = [operand { kind: OP_TARGET, imm: disp, .. }];
            let b, berr = encode_form(table[short], ops, mode);
            if berr.len > 0 { return copy(berr); }
            out.append(b);
            return "";
        }
    }
    let near = find_branch_form(mnem, "near");
    if near < 0 { return str("asm: ", mnem, " target out of rel8 range and no near form"); }
    var probe_ops: operand[1] = [operand { kind: OP_TARGET, .. }];
    let probe, err = encode_form(table[near], probe_ops, mode);
    if err.len > 0 { return copy(err); }
    let disp = wrap_sub(target, wrap_add(addr, probe.len));
    var ops: operand[1] = [operand { kind: OP_TARGET, imm: disp, .. }];
    let b, berr = encode_form(table[near], ops, mode);
    if berr.len > 0 { return copy(berr); }
    out.append(b);
    return "";
}

// find_branch_form is the table index of mnem's one-operand form whose
// operand is kind ("short" or "near"), or -1.
fn find_branch_form(mnem: const u8[:], kind: const u8[:]) -> i64 {
    var i = first_form(mnem);
    while i >= 0 {
        let f = &table[i];
        if f.operands.len == 1 && f.operands[0] == kind { return i; }
        i = next_form(i);
    }
    return -1;
}

fn is_branch(mnem: const u8[:]) -> bool {
    return find_branch_form(mnem, "short") >= 0 || find_branch_form(mnem, "near") >= 0;
}

// resolve_target resolves a branch operand to an absolute address: a known
// label, or a numeric literal.
fn resolve_target(s: const u8[:], labels: SymMap?) -> i64, bool {
    if labels {
        let a = labels.get(s);
        if a { return a, true; }
    }
    return parse_imm(s);
}

// strip_comment removes a trailing ';' comment, ignoring semicolons inside a
// string literal — "db 'a;b'" is data, not a comment.
fn strip_comment(s: const u8[:]) -> const u8[:] {
    var quote: u8 = 0;
    for c, i in s {
        if quote != 0 {
            if c == quote { quote = 0; }
        } else if c == '\'' || c == '"' {
            quote = c;
        } else if c == ';' {
            return s[..i];
        }
    }
    return s;
}

// encode_reserve emits the space a RESx directive reserves.
//
// The bytes matter even though nothing is stored in them: a label after a
// reservation must sit past it. Emitting nothing would silently overlap two
// buffers and put every later label at the wrong address — a program that
// assembles and then corrupts its own data.
fn encode_reserve(out: u8[>..]&, src: const u8[:], mnem: const u8[:], op_strs: const u8[:][:], width: i64, syms: symbols) -> u8[>..] {
    if op_strs.len != 1 { return str("asm ", quoted(src), ": ", str_lower(mnem), " takes one operand"); }
    let val, err = eval_expr(op_strs[0], syms);
    if err.len > 0 { return str("asm ", quoted(src), ": ", err); }
    if val.v < 0 { return str("asm ", quoted(src), ": cannot reserve a negative count (", val.v, ")"); }
    let n = wrap_mul(val.v, width);
    if n > MAX_RESERVE {
        return str("asm ", quoted(src), ": reserving ", n, " bytes exceeds the ", MAX_RESERVE, "-byte sandbox limit");
    }
    for i in n { out.push(0); } // grows only: resize may shrink, which out's callers forbid
    return "";
}

// MAX_RESERVE bounds a reservation to something the flat sandbox can hold,
// so a typo cannot ask for gigabytes.
let MAX_RESERVE = 1 << 20;

// encode_align pads to the next multiple of its operand: ALIGN fills with
// NOPs because it is padding code, ALIGNB with zeroes because it is padding
// data. Neither emits anything when the address is already aligned.
//
// The padding depends on the current address, which depends on the sizes of
// everything before it — the fixed-point loop that settles branch sizes
// settles this too.
fn encode_align(out: u8[>..]&, src: const u8[:], mnem: const u8[:], op_strs: const u8[:][:], addr: i64, syms: symbols) -> u8[>..] {
    if op_strs.len != 1 {
        // nasm also takes a fill instruction ("align 16, db 0"). Rejecting it
        // beats silently ignoring the operand and emitting the wrong padding.
        return str("asm ", quoted(src), ": ", str_lower(mnem), " takes one operand");
    }
    let val, err = eval_expr(op_strs[0], syms);
    if err.len > 0 { return str("asm ", quoted(src), ": ", err); }
    let n = val.v;
    if n <= 0 || n & (n - 1) != 0 {
        return str("asm ", quoted(src), ": alignment must be a positive power of two, got ", n);
    }
    let npad = wrap_rem(wrap_sub(n, wrap_rem(addr, n)), n);
    if npad == 0 { return ""; }
    let fill: u8 = if mnem == "ALIGNB" { 0x00 } else { 0x90 }; // NOP
    for i in npad { out.push(fill); }
    return "";
}

// EXTERN_STUB_BASE is where synthetic extern addresses start,
// image-relative. It is a fixed offset rather than "just past the code" on
// purpose: the assembler settles instruction sizes by iterating to a fixed
// point, and an extern address that moved with the image size could
// oscillate between passes.
//
// 64 KiB is far past any program this sandbox runs, and the emulator maps
// the region well below its stack.
let EXTERN_STUB_BASE = 0x10000;
let EXTERN_STUB_SIZE = 16;

// extern_stubs fills m (empty) with the names declared by "extern" lines,
// in order, each at a distinct synthetic address; the names go into m as
// views of src.
fn extern_stubs(m: SymMap&, src: const u8[:]) {
    for raw in split(src, '\n') {
        let f = fields(trim_space(strip_comment(raw)));
        if f.len < 2 || !equal_fold(f[0], "extern") { continue; }
        for n0 in f[1..] {
            let n = trim_suffix(trim_space(n0), ",");
            if n.len > 0 && !m.contains(n) { m.insert(n, EXTERN_STUB_BASE + m.count * EXTERN_STUB_SIZE); }
        }
    }
}

// entry_offset picks where execution begins: an explicit "global sym" if it
// names a known label, else the conventional _start or main. A program with
// none of these starts at 0 — which is every program written before
// sections existed, so their behaviour is unchanged.
//
// This matters because a nasm program conventionally puts .data first;
// without an entry point the emulator would execute the string constants as
// code.
fn entry_offset(src: const u8[:], labels: SymMap&) -> i64, const u8[:] {
    let sym = global_symbol(src);
    if sym.len > 0 {
        let a = labels.get(sym);
        if a { return a, sym; }
    }
    let names: const u8[:][2] = ["_start", "main"];
    for name in names {
        let a = labels.get(name);
        if a { return a, name; }
    }
    return 0, "";
}

// global_symbol returns the operand of the first GLOBAL directive, or "".
fn global_symbol(src: const u8[:]) -> const u8[:] {
    for raw in split(src, '\n') {
        let f = fields(trim_space(strip_comment(raw)));
        if f.len >= 2 && equal_fold(f[0], "global") { return trim_suffix(f[1], ":"); }
    }
    return "";
}

// is_ignored_directive: the directives that emit no
// bytes and mean nothing for a flat image loaded at a fixed origin, so they
// are accepted and skipped the way BITS is. EQU and ORG are deliberately
// absent: silently ignoring either would change what the program means, so
// they still report an error until they are implemented.
fn is_ignored_directive(mnem: const u8[:]) -> bool {
    return mnem == "SECTION" || mnem == "SEGMENT" || mnem == "GLOBAL" || mnem == "EXTERN" ||
        mnem == "CPU" || mnem == "USE64";
}

// split_colonless_label splits a nasm definition written without a colon —
// "msg db 'hi'" — into its label and the rest of the line. The following
// token must be a data directive; that requirement is what keeps an ordinary
// instruction ("mov rax, 1") from being read as a label named "mov".
fn split_colonless_label(line: const u8[:]) -> const u8[:], const u8[:] {
    let f = fields(line);
    if f.len < 2 || !is_label_name(f[0]) { return "", line; }
    if !defines_storage(str_upper(f[1])) { return "", line; }
    let i = index_of(line, f[0]) + f[0].len;
    return f[0], trim_space(line[i..]);
}

// reserve_width: the element width of a RESx directive, which like DB
// and friends name a location, but reserve space rather than emitting bytes.
// They are what a .bss section is made of, so a colonless label must be
// recognised before them too. 0 for none.
fn reserve_width(mnem: const u8[:]) -> i64 {
    if mnem == "RESB" { return 1; }
    if mnem == "RESW" { return 2; }
    if mnem == "RESD" { return 4; }
    if mnem == "RESQ" { return 8; }
    if mnem == "REST" { return 10; }
    if mnem == "RESO" { return 16; }
    if mnem == "RESY" { return 32; }
    if mnem == "RESZ" { return 64; }
    return 0;
}

// defines_storage reports whether a directive gives the preceding name a
// location — which is what makes "msg db 1" and "buf resb 8" label
// definitions rather than instructions.
fn defines_storage(mnem: const u8[:]) -> bool { data_width(mnem) != 0 || reserve_width(mnem) != 0 }

// foreign_comment_prefix reports the comment marker s starts with, for
// markers that begin a comment in GNU as or C but not in nasm. No x86
// mnemonic starts with '#' or '/', so a prefix match here is unambiguous.
fn foreign_comment_prefix(s: const u8[:]) -> const u8[:] {
    if has_prefix(s, "//") { return "//"; }
    if has_prefix(s, "/*") { return "/*"; }
    if has_prefix(s, "#") { return "#"; }
    return "";
}

// foreign_comment_after_code reports such a marker appearing after
// whitespace in s, outside any string literal. The leading-whitespace
// requirement keeps nasm's "//" integer-division operator ("10//3") from
// being misreported.
fn foreign_comment_after_code(s: const u8[:]) -> const u8[:] {
    var quote: u8 = 0;
    for c, i in s {
        if quote != 0 {
            if c == quote { quote = 0; }
        } else if c == '\'' || c == '"' {
            quote = c;
        } else if c == ' ' || c == '\t' {
            let m = foreign_comment_prefix(trim_left_set(s[i..], " \t"));
            if m.len > 0 { return m; }
        }
    }
    return "";
}

// is_label_name reports whether s is a plausible NASM label (no spaces;
// starts with a letter, '_', '.', or '$').
fn is_label_name(s0: const u8[:]) -> bool {
    let s = trim_space(s0);
    if s.len == 0 || contains_any(s, " \t") { return false; }
    let c = s[0];
    if !(c == '_' || c == '.' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) { return false; }
    for k in 1..s.len {
        let d = s[k];
        if !(d == '_' || d == '.' || d == '$' || d == '@' || (d >= '0' && d <= '9') ||
             (d >= 'a' && d <= 'z') || (d >= 'A' && d <= 'Z')) {
            return false;
        }
    }
    return true;
}
