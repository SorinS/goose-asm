// Unwind information for --cfi: an ELF64 object's .eh_frame (and, with
// -g, .debug_frame), or a Mach-O object's __TEXT,__eh_frame, for the
// functions whose stack use goose-asm can follow from their instructions,
// and none for the others.
//
// A function is a global label in an executable section, up to the next
// global label there or the section's end. Its instructions (goose-asm's
// bytes, decoded) must keep to this shape, which goose-goose's functions
// have:
//
//   - a prologue: pushes of callee-saved registers (rbx, rbp, r12-r15),
//     then at most one sub rsp, N;
//   - a body that does not write rsp, but for calls;
//   - before each ret an epilogue that undoes the prologue exactly: add
//     rsp, N, then the pops in the reverse order; or the same before a
//     jmp out of the function (a tail call: to an extern, another section,
//     a place outside the function, or its own entry);
//   - a panic path: sub rsp, N in the body, then code that does not write
//     rsp, to a call (which does not return) followed by a label or the
//     function's end; the next label is back in the body's state.
//
// A label inside an epilogue, data among the instructions, a push or pop
// anywhere else, or any other write to rsp, and the function has no unwind
// information. The CFA is rsp plus an offset throughout, the return address
// at CFA-8, each saved register where its push put it. The encoding is
// LLVM's (clang -c of the same .cfi directives gives the same bytes): the
// CIE of every x86-64 object ("zR", pc-relative sdata4 addresses), FDEs
// padded to 4 bytes in .eh_frame, to 8 in .debug_frame (whose CIE has
// version 3, as nasm's DWARF is version 3). In Mach-O, LLVM's too: the CIE
// takes pc-relative 8-byte addresses, each FDE is padded to 8 bytes, and
// its start is the distance to the function in the object, which needs no
// relocation (the linker reads it against the object's sections).

namespace asm;

import std;
import text;

// A function with unwind information: its section and range, and its CFA
// program's bytes in the shared buffer.
struct CfiFn { seg: i64 = 0, start: i64 = 0, end: i64 = 0, ops_at: i64 = 0, ops_end: i64 = 0 }

// A function's start: its section, its place, its symbol.
struct CfiStart { seg: i64 = 0, off: i64 = 0, entry: i64 = 0 }

// One instruction of a function (or a label, at its place): where it is,
// and its text as the disassembler writes it.
// jout: a direct jmp whose target is outside the function, or its entry
// (where the state is the one an epilogue leaves).
struct CfiIns { at: i64 = 0, end: i64 = 0, label: bool = false, jout: bool = false, text: u8[..96] = "" }

let DW_CFA_ADVANCE_LOC = 0x40;
let DW_CFA_OFFSET = 0x80;
let DW_CFA_ADVANCE_LOC1 = 0x02;
let DW_CFA_ADVANCE_LOC2 = 0x03;
let DW_CFA_ADVANCE_LOC4 = 0x04;
let DW_CFA_REMEMBER_STATE = 0x0a;
let DW_CFA_RESTORE_STATE = 0x0b;
let DW_CFA_DEF_CFA_OFFSET = 0x0e;

// cfi_reg is the DWARF number of a callee-saved register (rbx 3, rbp 6,
// r12-r15 12-15), -1 for any other name.
fn cfi_reg(name: const u8[:]) -> i64 {
    if name == "rbx" { return 3; }
    if name == "rbp" { return 6; }
    if name == "r12" { return 12; }
    if name == "r13" { return 13; }
    if name == "r14" { return 14; }
    if name == "r15" { return 15; }
    return -1;
}

// cfi_reg_name is a callee-saved register's name, by its DWARF number.
fn cfi_reg_name(n: i64) -> const u8[:] {
    if n == 3 { return "rbx"; }
    if n == 6 { return "rbp"; }
    if n == 12 { return "r12"; }
    if n == 13 { return "r13"; }
    if n == 14 { return "r14"; }
    return "r15";
}

// cfi_split is an instruction's text as its mnemonic and its operands
// (the text after the mnemonic).
fn cfi_split(t: const u8[:]) -> const u8[:], const u8[:] {
    var i = 0;
    while i < t.len && t[i] != ' ' { i++; }
    return t[..i], if i < t.len { t[i + 1..] } else { "" };
}

// cfi_imm reads "rsp,0x10" style operands: the number after "rsp,", and
// whether they are that.
fn cfi_rsp_imm(ops: const u8[:]) -> i64, bool {
    if ops.len < 7 || ops[..6] != "rsp,0x" { return 0, false; }
    let v, ok = parse_int(ops[6..], 16, 64);
    return v, ok && v > 0 && v < 0x100000000;
}

// cfi_is_ret is a near return without an operand (C3, which the
// disassembler writes retq in 64-bit mode, as ndisasm does).
fn cfi_is_ret(t: const u8[:]) -> bool { t == "retq" || t == "ret" }

// cfi_is_rsp is a register operand of the stack pointer's.
fn cfi_is_rsp(op: const u8[:]) -> bool { op == "rsp" || op == "esp" || op == "sp" || op == "spl" }

// cfi_writes_rsp reports whether an instruction (other than the shapes the
// analysis knows) may change rsp: a push or pop of any kind, enter, leave,
// a return or interrupt return, lss; rsp written as a destination, or an
// operand of an exchange.
fn cfi_writes_rsp(t: const u8[:]) -> bool {
    let m, ops = cfi_split(t);
    if has_prefix(m, "push") || has_prefix(m, "pop") || m == "enter" || m == "leave" || has_prefix(m, "ret") ||
       has_prefix(m, "iret") || m == "lss" || has_prefix(m, "sys") {
        return true;
    }
    // The operands, outside brackets: the first written, all for an
    // exchange.
    var k = 0;
    var depth = 0;
    var start = 0;
    let swap = m == "xchg" || m == "xadd" || has_prefix(m, "cmpxchg");
    for c, i in ops {
        if c == '[' { depth++; }
        else if c == ']' { depth--; }
        if (c == ',' && depth == 0) || i == ops.len - 1 {
            let end = if c == ',' && depth == 0 { i } else { i + 1 };
            let op = trim_space(ops[start..end]);
            if cfi_is_rsp(op) && (k == 0 || swap) { return true; }
            k++;
            start = i + 1;
        }
    }
    return false;
}

// cfi_no_return reports whether execution does not go on after an
// instruction: a call (a panic path's, which does not return), a jump, ud2,
// int3, hlt.
fn cfi_no_fallthrough(t: const u8[:]) -> bool {
    let m, ops = cfi_split(t);
    return m == "call" || m == "jmp" || m == "ud2" || m == "int3" || m == "hlt";
}

// cfi_is_data reports whether a statement is data (db and the rest,
// reservations, incbin) rather than instructions.
fn cfi_is_data(st: const Stmt&) -> bool {
    if st.dsize > 0 || st.bin > 0 || st.res > 0 { return true; }
    // (dz's debug size is 0: by its name.)
    var i = 0;
    let b = st.body;
    while i < b.len {
        while i < b.len && !is_id_char(b[i]) { i++; }
        let s = i;
        while i < b.len && is_id_char(b[i]) { i++; }
        if i - s == 2 && lower_byte(b[s]) == 'd' && lower_byte(b[s + 1]) == 'z' { return true; }
    }
    return false;
}

fn cfi_advance(ops: u8[>..]&, loc: i64&, to: i64) {
    let d = to - loc;
    if d <= 0 { return; }
    if d < 64 { ops.push((DW_CFA_ADVANCE_LOC | d) as! u8); }
    else if d < 256 { ops.push(DW_CFA_ADVANCE_LOC1); ops.push(d as! u8); }
    else if d < 65536 { ops.push(DW_CFA_ADVANCE_LOC2); put16(ops, d); }
    else { ops.push(DW_CFA_ADVANCE_LOC4); put32(ops, d); }
    loc = to;
}

fn cfi_def_offset(ops: u8[>..]&, cfa: i64) {
    ops.push(DW_CFA_DEF_CFA_OFFSET);
    put_uleb(ops, cfa);
}

// cfi_function works out one function's CFA program into ops (appended):
// its end (the last instruction's), or a reason it has none.
fn cfi_function(ops: u8[>..]&, ins: const CfiIns[:], start: i64) -> i64, u8[>..] {
    var saved: i64[>..] = [];      // the callee-saved registers pushed, in order (DWARF numbers)
    var cfa: i64 = 8;
    var frame: i64 = 0;
    var loc = start;
    var k = 0;
    // The prologue.
    while k < ins.len {
        let x = ins[k];
        if x.label {
            if x.at != start { break; }
            k++;
            continue;
        }
        let m, o = cfi_split(x.text);
        let r = cfi_reg(o);
        var again = false;
        for q in saved { if q == r { again = true; } }
        if m == "push" && frame == 0 && r >= 0 && !again {
            cfa += 8;
            saved.push(r);
            cfi_advance(ops, loc, x.end);
            cfi_def_offset(ops, cfa);
            ops.push((DW_CFA_OFFSET | cfi_reg(o)) as! u8);
            put_uleb(ops, cfa / 8);
            k++;
            continue;
        }
        if m == "sub" && frame == 0 {
            let n, ok = cfi_rsp_imm(o);
            if ok && n % 8 == 0 {
                frame = n;
                cfa += n;
                cfi_advance(ops, loc, x.end);
                cfi_def_offset(ops, cfa);
                k++;
            }
        }
        break;
    }
    let body = cfa;
    var tail = false;     // in a panic path, after its sub rsp
    var end = start;
    while k < ins.len {
        let x = ins[k];
        if x.label {
            if tail {
                // The panic path must not run on into the label, which is
                // in the body's state.
                if !cfi_no_fallthrough(ins[k - 1].text) || ins[k - 1].label { return 0, str("a label after a panic path that goes on into it"); }
                tail = false;
                cfa = body;
                cfi_advance(ops, loc, x.at);
                cfi_def_offset(ops, cfa);
            }
            k++;
            continue;
        }
        end = x.end;
        let m, o = cfi_split(x.text);
        let imm, is_imm = cfi_rsp_imm(o);
        let is_epi = (m == "add" && is_imm) || m == "pop" || cfi_is_ret(x.text);
        if is_epi {
            if tail { return 0, str("a panic path's ", quoted(x.text)); }
            // The epilogue: add rsp, N; the pops in reverse; ret (or a jmp
            // out). Instructions that leave rsp and the flow alone may come
            // between; a label may not (a jump into an epilogue).
            var steps: i64[>..] = [];
            let total = (if frame > 0 { 1 } else { 0 }) + saved.len;
            var j = k;
            loop {
                if j >= ins.len || ins[j].label { return 0, str("the epilogue at ", quoted(x.text), " is cut short"); }
                let y = ins[j].text;
                let my, oy = cfi_split(y);
                if steps.len < total {
                    let n2, ok2 = cfi_rsp_imm(oy);
                    let want_add = frame > 0 && steps.len == 0;
                    let want_pop = if want_add { "" } else { cfi_reg_name(saved[saved.len - 1 - (steps.len - (if frame > 0 { 1 } else { 0 }))]) };
                    if (want_add && my == "add" && ok2 && n2 == frame) || (!want_add && my == "pop" && oy == want_pop) {
                        steps.push(j);
                        j++;
                        continue;
                    }
                } else if cfi_is_ret(y) || ins[j].jout {
                    break;
                }
                // Between the steps: not a step, nothing that changes rsp or
                // leaves the epilogue.
                if j == k || cfi_writes_rsp(y) || my[0] == 'j' || my == "call" || has_prefix(my, "loop") {
                    return 0, str("the epilogue at ", quoted(x.text), " does not undo the prologue (", quoted(y), ")");
                }
                j++;
            }
            // Code after it: the body's state again after the ret.
            var more = false;
            for q in j + 1..ins.len { if !ins[q].label { more = true; } }
            let changes = frame > 0 || saved.len > 0;
            if more && changes {
                cfi_advance(ops, loc, ins[k].at);
                ops.push(DW_CFA_REMEMBER_STATE);
            }
            var c = body;
            for q in steps {
                let mq, oq = cfi_split(ins[q].text);
                c -= if mq == "add" { frame } else { 8 };
                cfi_advance(ops, loc, ins[q].end);
                cfi_def_offset(ops, c);
            }
            end = ins[j].end;
            if more && changes {
                cfi_advance(ops, loc, ins[j].end);
                ops.push(DW_CFA_RESTORE_STATE);
            }
            k = j + 1;
            continue;
        }
        if m == "sub" && is_imm && !tail {
            // A panic path: its own frame, to a call that does not return.
            tail = true;
            cfa = body + imm;
            cfi_advance(ops, loc, x.end);
            cfi_def_offset(ops, cfa);
            k++;
            continue;
        }
        if cfi_writes_rsp(x.text) { return 0, str(quoted(x.text), " changes rsp"); }
        k++;
    }
    return end, "";
}

// cfi_analyze finds the functions of a program and works out the unwind
// information of those it can: the functions (fns), their CFA programs
// (ops), and per function refused a line of why (why, for a report). data
// and dstart are the sections' bytes (elf.goose's object_data).
fn cfi_analyze(fns: CfiFn[>..]&, ops: u8[>..]&, why: u8[>..]&, p: const Prog&, o: const Out&, syms: const SymTab&,
               data: const u8[:], dstart: const i64[:]) {
    // A program that leaves 64-bit mode: none.
    for &st in p.stmts {
        if st.kind == ST_DIR && st.dir == D_BITS && trim_space(st.body) != "64" {
            why.append("the program leaves 64-bit mode: no unwind information\n");
            return;
        }
    }
    // The functions: the global labels of executable sections (Mach-O's
    // sections of instructions), in order.
    var starts: CfiStart[>..] = [];
    for &e, i in syms.entries {
        if e.kind != SYM_LABEL || e.global != GL_GLOBAL || e.seg < 0 || e.seg >= p.secs.len { continue; }
        let exec = if p.format == FMT_MACHO64 { p.secs[e.seg].mflags & S_ATTR_SOME_INSTRUCTIONS != 0 }
                   else { p.secs[e.seg].flags & SHF_EXECINSTR != 0 };
        if !exec || p.secs[e.seg].nobits { continue; }
        starts.push(CfiStart { seg: e.seg, off: e.off, entry: i });
    }
    sort(starts) { a, b => if a.seg != b.seg { a.seg < b.seg } else { a.off < b.off } };
    for &f, fi in starts {
        // Two names for one place: one function.
        if fi > 0 && starts[fi - 1].seg == f.seg && starts[fi - 1].off == f.off { continue; }
        var limit = p.secs[f.seg].len;
        for &g in starts { if g.seg == f.seg && g.off > f.off && g.off < limit { limit = g.off; } }
        let name = syms.entries[f.entry].name;
        var ins: CfiIns[>..] = [];
        var bad: u8[>..] = [];
        var last_at: i64 = f.off;
        for &st in p.stmts {
            if st.seg != f.seg || st.off < f.off || st.off > limit || (st.off == limit && st.size > 0) { continue; }
            if st.kind == ST_EQU { continue; }
            if st.off < last_at { bad.append("its statements are not in order"); break; }
            last_at = st.off;
            if st.label.len > 0 && st.off < limit { ins.push(CfiIns { at: st.off, end: st.off, label: true, .. }); }
            if st.size <= 0 { continue; }
            if st.kind != ST_INSN || cfi_is_data(st) { bad.append(str("data among its instructions (", quoted(trim_space(st.text)), ")")); break; }
            // The statement's bytes, decoded: whole instructions only.
            let b = data[dstart[f.seg] + st.off..dstart[f.seg] + st.off + st.size];
            var at = 0;
            while at < b.len {
                let d = disassemble(b[at..], 64, 0);
                if !d.ok || d.len <= 0 || at + d.len > b.len { bad.append(str("bytes that are no instruction at ", st.off + at)); break; }
                var x = CfiIns { at: st.off + at, end: st.off + at + d.len, .. };
                x.text.append(d.text[..if d.text.len > x.text.cap { x.text.cap } else { d.text.len }]);
                if has_prefix(x.text, "jmp ") {
                    // Out of the function: through a relocation, to an
                    // extern or another section or place; else by its
                    // displacement (E9 or EB).
                    var fixed = false;
                    for fi2 in st.fx_at..st.fx_at + st.fx_n {
                        if fi2 < 0 || fi2 >= o.fx.len { continue; }
                        let fx = o.fx[fi2];
                        if fx.fseg != f.seg || fx.soff < x.at || fx.soff >= x.end { continue; }
                        fixed = true;
                        x.jout = fx.seg >= EXTERN_SEG || (fx.seg >= 0 && fx.seg != f.seg) ||
                                 (fx.seg == f.seg && (fx.off <= f.off || fx.off >= limit));
                    }
                    let c = b[at..at + d.len];
                    if !fixed && c.len == 5 && c[0] == 0xE9 {
                        var disp: i64 = 0;
                        for q in 4 { disp |= (c[1 + q] as i64) << (8 * q); }
                        if disp >= 0x80000000 { disp -= 0x100000000; }
                        let t = x.end + disp;
                        x.jout = t <= f.off || t >= limit;
                    } else if !fixed && c.len == 2 && c[0] == 0xEB {
                        let disp = if c[1] >= 0x80 { (c[1] as i64) - 256 } else { c[1] as i64 };
                        let t = x.end + disp;
                        x.jout = t <= f.off || t >= limit;
                    }
                }
                ins.push(x);
                at += d.len;
            }
            if bad.len > 0 { break; }
        }
        if bad.len == 0 {
            let o0 = ops.len;
            let end, reason = cfi_function(ops, ins, f.off);
            if reason.len > 0 {
                while ops.len > o0 { ops.pop(); }
                bad.append(reason);
            } else if end > f.off {
                fns.push(CfiFn { seg: f.seg, start: f.off, end: end, ops_at: o0, ops_end: ops.len });
                continue;
            } else {
                bad.append("no instructions");
            }
        }
        format(why, name, ": no unwind information: ", bad, "\n");
    }
}

// cfi_eh_frame writes .eh_frame for the functions, and its relocations
// (R_X86_64_PC32 from each FDE's start address to its section's symbol;
// sym_of gives a program section's symbol).
fn cfi_eh_frame(out: u8[>..]&, rel: u8[>..]&, fns: const CfiFn[:], ops: const u8[:], sym_of: const i64[:]) {
    // The CIE: "zR", code alignment 1, data alignment -8, the return
    // address in register 16, addresses pc-relative sdata4; the CFA rsp+8,
    // the return address at CFA-8.
    let cie: u8[24] = [0x14, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0];
    out.append(cie);
    for &f in fns {
        let at = out.len;
        var body: u8[>..] = [];
        put32(body, at + 4);             // to the CIE
        put32(body, 0);                  // the start, relocated
        put32(body, f.end - f.start);
        body.push(0);                    // no augmentation data
        body.append(ops[f.ops_at..f.ops_end]);
        while (body.len + 4) % 4 != 0 { body.push(0); }
        put32(out, body.len);
        out.append(body);
        put_rela(rel, at + 8, sym_of[f.seg], R_X86_64_PC32, f.start);
    }
}

// A CfiRow is one rule of a CFA program, at a place (from the function's
// start): the CFA's offset (reg -1), a saved register's slot (its factored
// offset), remember_state (reg -2) or restore_state (reg -3).
struct CfiRow { loc: i64 = 0, reg: i64 = 0, val: i64 = 0 }

// A CfiState is the rules at a place: the CFA's offset, and the saved
// registers' slots in the order they were saved (n of them; the callee-
// saved registers are six).
struct CfiState { cfa: i64 = 8, n: i64 = 0, regs: i64[8] = [0; 8], vals: i64[8] = [0; 8] }

// cfi_rows reads a CFA program cfi_function wrote into its rules.
fn cfi_rows(rows: CfiRow[>..]&, ops: const u8[:]) {
    var loc: i64 = 0;
    var i = 0;
    fn uleb() -> i64 {
        var v: i64 = 0;
        var sh: i64 = 0;
        while i < ops.len {
            let b = ops[i];
            i++;
            v |= ((b & 127) as i64) << sh;
            sh += 7;
            if b & 128 == 0 { break; }
        }
        return v;
    }
    while i < ops.len {
        let op = ops[i];
        i++;
        if op & 0xC0 == DW_CFA_ADVANCE_LOC { loc += op & 0x3F; }
        else if op & 0xC0 == DW_CFA_OFFSET { rows.push(CfiRow { loc: loc, reg: op & 0x3F, val: uleb() }); }
        else if op == DW_CFA_ADVANCE_LOC1 { loc += ops[i]; i++; }
        else if op == DW_CFA_ADVANCE_LOC2 { loc += ops[i] + ((ops[i + 1] as i64) << 8); i += 2; }
        else if op == DW_CFA_ADVANCE_LOC4 {
            loc += ops[i] + ((ops[i + 1] as i64) << 8) + ((ops[i + 2] as i64) << 16) + ((ops[i + 3] as i64) << 24);
            i += 4;
        }
        else if op == DW_CFA_DEF_CFA_OFFSET { rows.push(CfiRow { loc: loc, reg: -1, val: uleb() }); }
        else if op == DW_CFA_REMEMBER_STATE { rows.push(CfiRow { loc: loc, reg: -2 }); }
        else if op == DW_CFA_RESTORE_STATE { rows.push(CfiRow { loc: loc, reg: -3 }); }
        // (cfi_function writes no other op; a padding nop ends the program.)
        else { break; }
    }
}

// cfi_apply applies a rule to a state, with the remembered states.
fn cfi_apply(st: CfiState&, stack: CfiState[>..]&, r: const CfiRow&) {
    if r.reg == -1 { st.cfa = r.val; }
    else if r.reg == -2 { stack.push(st); }
    else if r.reg == -3 { if stack.len > 0 { st = stack[stack.len - 1]; stack.pop(); } }
    else {
        for j in st.n { if st.regs[j] == r.reg { st.vals[j] = r.val; return; } }
        if st.n < 8 {
            st.regs[st.n] = r.reg;
            st.vals[st.n] = r.val;
            st.n++;
        }
    }
}

// cfi_set writes the rules that take a state from, to to.
fn cfi_set(ops: u8[>..]&, from: const CfiState&, to: const CfiState&) {
    if to.cfa != from.cfa { cfi_def_offset(ops, to.cfa); }
    for j in to.n {
        var same = false;
        for k in from.n { if from.regs[k] == to.regs[j] && from.vals[k] == to.vals[j] { same = true; } }
        if same { continue; }
        ops.push((DW_CFA_OFFSET | to.regs[j]) as! u8);
        put_uleb(ops, to.vals[j]);
    }
}

// cfi_split cuts a function's CFA program at places inside it (splits,
// from the function's start, in order), for a linker that gives each
// symbol of a section its own unwind entry: an FDE for each piece, whose
// program first sets the rules in force where the piece starts (the
// remembered states among them), then goes on as the function's.
fn cfi_split(out: CfiFn[>..]&, out_ops: u8[>..]&, f: const CfiFn&, ops: const u8[:], splits: const i64[:]) {
    var rows: CfiRow[>..] = [];
    cfi_rows(rows, ops[f.ops_at..f.ops_end]);
    var cuts: i64[>..] = [];
    cuts.push(0);
    for x in splits { if x > cuts[cuts.len - 1] && x < f.end - f.start { cuts.push(x); } }
    for c, ci in cuts {
        let a = c;
        let b = if ci + 1 < cuts.len { cuts[ci + 1] } else { f.end - f.start };
        let o0 = out_ops.len;
        // The rules in force at a, and the states remembered then that a
        // restore_state in the piece takes back.
        var st = CfiState { .. };
        var stack: CfiState[>..] = [];
        var k = 0;
        if a > 0 {
            while k < rows.len && rows[k].loc <= a {
                cfi_apply(st, stack, rows[k]);
                k++;
            }
            var depth = 0;
            var need = 0;
            for j in k..rows.len {
                if rows[j].loc >= b { break; }
                if rows[j].reg == -2 { depth++; }
                else if rows[j].reg == -3 { if depth > 0 { depth--; } else { need++; } }
            }
            var prev = CfiState { .. };
            for m in stack.len - min(need, stack.len)..stack.len {
                cfi_set(out_ops, prev, stack[m]);
                out_ops.push(DW_CFA_REMEMBER_STATE);
                prev = stack[m];
            }
            cfi_set(out_ops, prev, st);
        }
        var loc = a;
        while k < rows.len && rows[k].loc < b {
            let r = rows[k];
            k++;
            cfi_advance(out_ops, loc, r.loc);
            if r.reg == -1 { cfi_def_offset(out_ops, r.val); }
            else if r.reg == -2 { out_ops.push(DW_CFA_REMEMBER_STATE); }
            else if r.reg == -3 { out_ops.push(DW_CFA_RESTORE_STATE); }
            else {
                out_ops.push((DW_CFA_OFFSET | r.reg) as! u8);
                put_uleb(out_ops, r.val);
            }
        }
        out.push(CfiFn { seg: f.seg, start: f.start + a, end: f.start + b, ops_at: o0, ops_end: out_ops.len });
    }
}

// cfi_eh_frame_macho writes a Mach-O object's __TEXT,__eh_frame for the
// functions, at the address eh_addr in the object, the program's sections
// at the addresses sec_addr: each FDE's start is the distance from its
// field to its function.
fn cfi_eh_frame_macho(out: u8[>..]&, fns: const CfiFn[:], ops: const u8[:], sec_addr: const i64[:], eh_addr: i64) {
    // The CIE: "zR", code alignment 1, data alignment -8, the return
    // address in register 16, addresses pc-relative and 8 bytes; the CFA
    // rsp+8, the return address at CFA-8.
    let cie: u8[24] = [0x14, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x10, 0x0c, 7, 8, 0x90, 1, 0, 0];
    out.append(cie);
    for &f in fns {
        let at = out.len;
        var body: u8[>..] = [];
        put32(body, at + 4);             // to the CIE
        put64(body, sec_addr[f.seg] + f.start - (eh_addr + at + 8));
        put64(body, f.end - f.start);
        body.push(0);                    // no augmentation data
        body.append(ops[f.ops_at..f.ops_end]);
        while (body.len + 4) % 8 != 0 { body.push(0); }
        put32(out, body.len);
        out.append(body);
    }
}

// cfi_debug_frame writes .debug_frame for the functions (with -g), and its
// relocations: each FDE's CIE pointer to .debug_frame's symbol (dframe_sym)
// and its start address to its section's.
fn cfi_debug_frame(out: u8[>..]&, rel: u8[>..]&, fns: const CfiFn[:], ops: const u8[:], sym_of: const i64[:], dframe_sym: i64) {
    // Version 3, no augmentation, the same alignments and initial rules.
    let cie: u8[24] = [0x14, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 3, 0, 1, 0x78, 16, 0x0c, 7, 8, 0x90, 1, 0, 0, 0, 0, 0, 0];
    out.append(cie);
    for &f in fns {
        let at = out.len;
        var body: u8[>..] = [];
        put32(body, 0);                  // the CIE's offset, relocated
        put64(body, 0);                  // the start, relocated
        put64(body, f.end - f.start);
        body.append(ops[f.ops_at..f.ops_end]);
        while (body.len + 4) % 8 != 0 { body.push(0); }
        put32(out, body.len);
        out.append(body);
        put_rela(rel, at + 4, dframe_sym, R_X86_64_32, 0);
        put_rela(rel, at + 8, sym_of[f.seg], R_X86_64_64, f.start);
    }
}
