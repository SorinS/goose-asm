// asm.macros: insns.dat's generator macros, expanded as nasm's preinsns.pl
// expands them.
//
// A line of insns.dat that starts with '$' is a macro. A size macro
// ("$bwdq MOV rm#,reg# [mr: hlexr o# 88# /r] 8086,SM") stands for one line
// per operand size; "$arith", "$shift" and "$eshift" for eight instructions
// made from one template, "$xshift" for the -X shifts of BMI2, "$br" for
// the relative branches at each operand size, "$k" for the mask-register
// instructions and their shorter names, and "$hint_nops" for the 64 hinting
// NOPs. They are expanded here on text, in preinsns.pl's steps and order
// (nasm 3.02), so that the lines they become are nasm's own, flags and all;
// test/table.goose holds the expanded table to the recorded one.
//
// The patterns preinsns.pl matches with regular expressions are matched by
// small functions here, each with its expression in its comment; \b is a
// word boundary and \w a word character, as in perl.

namespace asm;

import std;
import text;

// size_name[i] is the letter of size i in a size macro's name: z (no size:
// the mode's), b, w, d and q.
let size_name: const u8[:][5] = ["z", "b", "w", "d", "q"];

// size_bits returns the operand size in bits for size index i (0 for z).
fn size_bits(i: i64) -> i64 {
    if i == 0 { return 0; }
    return 4 << i; // 8, 16, 32, 64
}

// macro_sizes returns the size indices a size macro's name expands over, in
// order: "$bwdq" is [1, 2, 3, 4], "$zwd" [0, 2, 3].
fn macro_sizes(name: const u8[:]) -> i64[>..] {
    var idxs: i64[>..] = [];
    let mask = size_mask(trim_prefix(name, "$"));
    for i in 5 { if mask & (1 << i) != 0 { idxs.push(i); } }
    return idxs;
}

// size_mask is the set of sizes a size macro's name (without the '$')
// names, a bit per size index, or 0 when it is not one: its letters are
// some of z, b, w, d and q, each once and in that order.
fn size_mask(name: const u8[:]) -> i64 {
    if name.len == 0 { return 0; }
    var mask = 0;
    var next = 0;
    for c in name {
        var k = -1;
        for i in next..5 {
            if size_name[i][0] == c { k = i; break; }
        }
        if k < 0 { return 0; }
        mask |= 1 << k;
        next = k + 1;
    }
    return mask;
}

// A LineBuf holds lines back to back: their text and where each ends.
root struct LineBuf {
    text: u8[>..]  = [],
    ends: i64[>..] = [],
}

fn line_add(b: LineBuf&, s: const u8[:]) {
    b.text.append(s);
    b.ends.push(b.text.len);
}

fn line_at(b: const LineBuf&, k: i64) -> const u8[:] {
    let start = if k == 0 { 0 } else { b.ends[k - 1] };
    return b.text[start..b.ends[k]];
}

// is_wordc is perl's \w.
fn is_wordc(c: u8) -> bool { (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' }

// at_boundary is perl's \b at position i of s.
fn at_boundary(s: const u8[:], i: i64) -> bool {
    let a = i > 0 && i <= s.len && is_wordc(s[i - 1]);
    let b = i >= 0 && i < s.len && is_wordc(s[i]);
    return a != b;
}

fn is_lhex(c: u8) -> bool { (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') }

// has_at reports whether s has w at position i.
fn has_at(s: const u8[:], i: i64, w: const u8[:]) -> bool { i >= 0 && i + w.len <= s.len && s[i..i + w.len] == w }

// has_word reports whether s has w as a whole word: \bw\b.
fn has_word(s: const u8[:], w: const u8[:]) -> bool {
    var i = 0;
    while i + w.len <= s.len {
        if at_boundary(s, i) && has_at(s, i, w) && at_boundary(s, i + w.len) { return true; }
        i++;
    }
    return false;
}

// macro_args splits the text of a macro line after its '$' as preinsns.pl
// does, (?:\[[^\]]*\]|"[^"]*"|[^\[\]"\s])+: a word is a run of [...] groups,
// "..." groups and characters that are neither brackets, quotes nor
// whitespace, and a ']' or a '[' that no ']' closes belongs to none.
fn macro_args(s: const u8[:]) -> const u8[:][>..] {
    var out: const u8[:][>..] = [];
    var i = 0;
    while i < s.len {
        let start = i;
        loop {
            if i >= s.len { break; }
            let c = s[i];
            if c == '[' || c == '"' {
                let e = index_byte(s[i + 1..], if c == '[' { ']' } else { '"' });
                if e < 0 { break; }
                i += e + 2;
            } else if c == ']' || is_ascii_space(c) {
                break;
            } else {
                i++;
            }
        }
        if i > start { out.push(s[start..i]); } else { i++; }
    }
    return out;
}

// ---------------------------------------------------------------------------
// The size macros (func_multisize)
// ---------------------------------------------------------------------------

// resolve_inclusions applies the conditional inclusions of a line for size
// letter sn: each (which:text/which:text/text) is the first text whose
// letters "which" include sn, or the one without a colon. A pattern is
// \(([^\)]+)\): a '(' and up to the next ')', at least one byte between.
fn resolve_inclusions(s0: const u8[:], sn: u8) -> u8[>..] {
    var o: u8[>..] = [];
    var s = s0;
    loop {
        var p = -1;
        var q = -1;
        var j = 0;
        while j < s.len {
            if s[j] == '(' && j + 1 < s.len && s[j + 1] != ')' {
                let rel = index_byte(s[j + 1..], ')');
                if rel > 0 { p = j; q = j + 1 + rel; break; }
            }
            j++;
        }
        if p < 0 { break; }
        o.append(s[..p]);
        for alt in split(s[p + 1..q], '/') {
            let c = index_byte(alt, ':');
            var letters = c > 0;
            if letters { for ch in alt[..c] { if ch < 'a' || ch > 'z' { letters = false; } } }
            if letters {
                if index_byte(alt[..c], sn) >= 0 { o.append(alt[c + 1..]); break; }
            } else {
                o.append(alt);
                break;
            }
        }
        s = s[q + 1..];
    }
    o.append(s);
    return o;
}

// The kinds of placeholder size_token finds.
let ST_HASH = 1;    // (?:PREFIX)?#{1,2}
let ST_GPR64 = 2;   // \b(?:reg|rm)64\b
let ST_NW = 3;      // \b(?:o64)?nw\b
let ST_LONG = 4;    // \b(?:NO)?LONG\w+\b
let ST_PCT = 5;     // %{1,2}
let ST_UPACC = 6;   // [ABCD]X#

// hash_prefix is the length of the prefix before a '#' at s[i], tried as
// preinsns.pl's alternatives are, in order and longest first:
// \b[0-9a-f]{2}(?:\+r)?, \bsbyte, \bimm, \bsel, \bopt\w?, \b[ioa]d?,
// \b(?:reg_)?[abcd]x, \bk?reg, \bk?rm, \bw, \bS\b; 0 for none, when a bare
// '#' may still match.
fn hash_prefix(s: const u8[:], i: i64) -> i64 {
    fn hash_at(k: i64) -> bool { k < s.len && s[k] == '#' }
    if !at_boundary(s, i) { return 0; }
    if i + 1 < s.len && is_lhex(s[i]) && is_lhex(s[i + 1]) {
        if has_at(s, i + 2, "+r") && hash_at(i + 4) { return 4; }
        if hash_at(i + 2) { return 2; }
    }
    if has_at(s, i, "sbyte") && hash_at(i + 5) { return 5; }
    if has_at(s, i, "imm") && hash_at(i + 3) { return 3; }
    if has_at(s, i, "sel") && hash_at(i + 3) { return 3; }
    if has_at(s, i, "opt") {
        if i + 3 < s.len && is_wordc(s[i + 3]) && hash_at(i + 4) { return 4; }
        if hash_at(i + 3) { return 3; }
    }
    if s[i] == 'i' || s[i] == 'o' || s[i] == 'a' {
        if i + 1 < s.len && s[i + 1] == 'd' && hash_at(i + 2) { return 2; }
        if hash_at(i + 1) { return 1; }
    }
    if has_at(s, i, "reg_") && i + 5 < s.len && s[i + 4] >= 'a' && s[i + 4] <= 'd' && s[i + 5] == 'x' && hash_at(i + 6) {
        return 6;
    }
    if i + 1 < s.len && s[i] >= 'a' && s[i] <= 'd' && s[i + 1] == 'x' && hash_at(i + 2) { return 2; }
    if has_at(s, i, "kreg") && hash_at(i + 4) { return 4; }
    if has_at(s, i, "reg") && hash_at(i + 3) { return 3; }
    if has_at(s, i, "krm") && hash_at(i + 3) { return 3; }
    if has_at(s, i, "rm") && hash_at(i + 2) { return 2; }
    if s[i] == 'w' && hash_at(i + 1) { return 1; }
    if s[i] == 'S' && at_boundary(s, i + 1) && hash_at(i + 1) { return 1; }
    return 0;
}

// size_token finds the placeholder that starts at s[i], as preinsns.pl's
// expression tries its alternatives there: its kind and length, or 0, 0.
fn size_token(s: const u8[:], i: i64) -> i64, i64 {
    let c = s[i];
    let p = hash_prefix(s, i);
    if p > 0 || c == '#' {
        let h = i + p;
        return ST_HASH, p + (if h + 1 < s.len && s[h + 1] == '#' { 2 } else { 1 });
    }
    if at_boundary(s, i) {
        if has_at(s, i, "reg64") && at_boundary(s, i + 5) { return ST_GPR64, 5; }
        if has_at(s, i, "rm64") && at_boundary(s, i + 4) { return ST_GPR64, 4; }
        if has_at(s, i, "o64nw") && at_boundary(s, i + 5) { return ST_NW, 5; }
        if has_at(s, i, "nw") && at_boundary(s, i + 2) { return ST_NW, 2; }
        // LONG\w+ after an optional NO, the NO tried first.
        for k in [i + 2, i] {
            if k == i + 2 && !has_at(s, i, "NO") { continue; }
            if has_at(s, k, "LONG") && k + 4 < s.len && is_wordc(s[k + 4]) {
                var e = k + 4;
                while e < s.len && is_wordc(s[e]) { e++; }
                return ST_LONG, e - i;
            }
        }
    }
    if c == '%' { return ST_PCT, if i + 1 < s.len && s[i + 1] == '%' { 2 } else { 1 }; }
    if c >= 'A' && c <= 'D' && i + 2 < s.len && s[i + 1] == 'X' && s[i + 2] == '#' { return ST_UPACC, 3; }
    return 0, 0;
}

let sbyte_names: const u8[:][5] = ["imm8", "imm8", "sbyteword16", "sbytedword32", "sbytedword64"];

// multisize_line appends line ins (a macro's words joined) expanded for
// size index i to o, as func_multisize does: the inclusions resolved, each
// placeholder replaced, and the flags the size implies added (LONG for a
// 64-bit general register, NOLONG or LONG from a NOLONGx or LONGx token
// that names the size, WW for w# at no size, 386 for a 32- or 64-bit form
// of an 8086 to 286 instruction).
fn multisize_line(o: u8[>..]&, ins0: const u8[:], i: i64) {
    let s = size_bits(i);
    let sn = size_name[i][0];
    var long = 0;
    var wwflag = false;
    let ins = resolve_inclusions(ins0, sn);
    fn put_size() { if s > 0 { format(o, s); } }
    var last = 0;
    var j = 0;
    while j < ins.len {
        let kind, n = size_token(ins, j);
        if n == 0 { j++; continue; }
        o.append(ins[last..j]);
        let mw = ins[j..j + n];
        j += n;
        last = j;
        if kind == ST_PCT {
            if n == 1 {
                if i > 0 { o.push(upper_byte(sn)); }
            } else if i >= 2 {
                o.push(upper_byte(size_name[i - 1][0]));
                o.push(upper_byte(sn));
            }
        } else if kind == ST_UPACC {
            acc_name(o, mw[0], true, i);
            if i == 4 { long |= 1; }
        } else if kind == ST_NW {
            o.append(mw);
        } else if kind == ST_LONG {
            let no = has_prefix(mw, "NO");
            let rest = mw[(if no { 6 } else { 4 })..];
            var named = false;
            for ch in rest { if lower_byte(ch) == sn { named = true; } }
            if named { long |= if no { 2 } else { 1 }; }
        } else if kind == ST_GPR64 {
            o.append(mw);
            long |= 1;
        } else {
            // A placeholder ending in '#' or '##'.
            let double = n >= 2 && mw[n - 2] == '#';
            let head = mw[..n - (if double { 2 } else { 1 })];
            if (head.len == 2 || (head.len == 4 && head[2..] == "+r")) && is_lhex(head[0]) && is_lhex(head[1]) {
                // An opcode byte: bit 0 (bit 3 with +r) set for sizes over 8
                // bits, or with '##' over 16.
                let base, _ = parse_uint(head[..2], 16, 8);
                var bit: u64 = 0;
                if (double && s > 16) || (!double && s > 8) { bit = 1; }
                if head.len == 4 { bit <<= 3; }
                o.append(hex2((base | bit) as! i64));
                if head.len == 4 { o.append("+r"); }
            } else if head == "sbyte" && !double {
                o.append(sbyte_names[i]);
            } else if head == "imm" {
                o.append(if !double && s >= 64 { "sdword" } else { "imm" });
                put_size();
            } else if (head == "o" || head == "a" || head == "od" || head == "ad") && !double {
                o.push(head[0]);
                if i == 0 { o.append(if head.len == 2 { "df" } else { "sm" }); } else { put_size(); }
            } else if head == "i" {
                if double {
                    if i == 0 { o.append("iwdq"); } else { o.push('i'); o.push(sn); }
                } else if i == 0 {
                    o.append("iwd");
                } else if s >= 64 {
                    o.append("id,s");
                } else {
                    o.push('i');
                    o.push(sn);
                }
            } else if !double && ((head.len == 2 && head[0] >= 'a' && head[0] <= 'd' && head[1] == 'x') ||
                                  (head.len == 6 && has_prefix(head, "reg_"))) {
                acc_name(o, head[head.len - 2], false, i);
                if i == 4 { long |= 1; }
            } else if head == "sel" && !double {
                if i == 0 { o.append("mem16"); } else { format(o, "reg", s); }
            } else if has_prefix(head, "opt") && !double {
                if i >= 2 {
                    var opt: u8[>..] = [];
                    opt.append("opt");
                    if head.len == 3 { opt.push(sn); } else { opt.push(head[3]); }
                    if !(opt == "optd" && s == 16) && opt != "optq" {
                        o.append(opt);
                        o.push(' ');
                    }
                }
                if s > 0 { format(o, "o", s); }
            } else if head == "reg" || head == "rm" || head == "kreg" || head == "krm" {
                o.append(head);
                if double { format(o, s >> 1); } else { put_size(); }
                let nbits = if double { s >> 1 } else { s };
                if nbits >= 64 && head[0] != 'k' { long |= 1; }
            } else if head == "w" {
                if double {
                    o.append(if (i - 1) & 1 != 0 { "w1" } else { "w0" });
                } else if i == 0 {
                    o.append("ww");
                    wwflag = true;
                } else {
                    o.append(if s >= 64 { "w1" } else { "w0" });
                }
            } else if head == "S" && !double {
                o.push('S');
            } else if head.len == 0 && !double {
                put_size();
            } else {
                o.append(mw); // not a pattern preinsns.pl knows: left visible
            }
        }
    }
    o.append(ins[last..]);
    if wwflag { o.append(",WW"); }
    if long & 1 != 0 { o.append(",LONG"); }
    if long & 2 != 0 { o.append(",NOLONG"); }
    if s >= 32 && !str_contains(o, "!386") && (has_word(o, "8086") || has_word(o, "186") || has_word(o, "286")) {
        o.append(",386");
    }
}

// acc_name appends the accumulator-family register letter c names at size
// index i: reg_al, reg_ax, reg_eax, reg_rax for a lower-case placeholder,
// AL, AX, EAX, RAX for an upper-case one (in a mnemonic).
fn acc_name(o: u8[>..]&, c0: u8, upper: bool, i: i64) {
    let c = if upper { upper_byte(c0) } else { lower_byte(c0) };
    if !upper { o.append("reg_"); }
    if i == 3 { o.push(if upper { 'E' } else { 'e' }); }
    if i == 4 { o.push(if upper { 'R' } else { 'r' }); }
    o.push(c);
    if i == 1 { o.push(if upper { 'L' } else { 'l' }); } else { o.push(if upper { 'X' } else { 'x' }); }
}

// ---------------------------------------------------------------------------
// The other macros
// ---------------------------------------------------------------------------

// word_at reports whether s has one of ws as a whole word at i, and which.
fn word_at(s: const u8[:], i: i64, ws: const u8[:][:]) -> const u8[:] {
    if !at_boundary(s, i) { return ""; }
    for w in ws {
        if has_at(s, i, w) && at_boundary(s, i + w.len) { return w; }
    }
    return "";
}

let os_word: const u8[:][1] = ["os"];
let near_short: const u8[:][2] = ["near", "short"];

// br_lines appends the lines of a $br macro: the branch at each operand
// size, its target an immediate of that size marked near or short, "os" the
// size's nw o16/o32/o64, and the line flagged OSIZE (or SX,ND for the
// 32-bit target in 64-bit mode, nasm's "jmp dword"), and LONG or NOLONG.
fn br_lines(out: LineBuf&, ins: const u8[:]) {
    // The last whole-word near or short: (.*)\b(near|short)\b.
    var what: const u8[:] = "";
    var i = ins.len;
    while i >= 0 && what.len == 0 {
        what = word_at(ins, i, near_short);
        i--;
    }
    let wxs: const i64[8] = [16, 16, 32, 32, 64, 64, 64, 32];
    for k in 4 {
        let w = wxs[2 * k];
        let iw = wxs[2 * k + 1];
        if what == "short" && iw != w { continue; }
        // The first near or short gets the immediate before it, then the
        // first os is the operand size.
        var t: u8[>..] = [];
        t.append(ins);
        for j in ins.len {
            if word_at(ins, j, near_short).len > 0 {
                t = str(ins[..j], "imm", iw, "|", ins[j..]);
                break;
            }
        }
        var line: u8[>..] = [];
        var done = false;
        for j in t.len {
            if !done && word_at(t, j, os_word).len > 0 {
                format(line, t[..j], "nw o", w, t[j + 2..]);
                done = true;
            }
        }
        if !done { line.append(t); }
        line.append(",");
        line.append(if iw != w { ",SX,ND" } else { ",OSIZE" });
        line.append(if w == 64 { ",LONG" } else { ",NOLONG" });
        line_add(out, line);
    }
}

// k_lines appends the lines of a $k macro (the AVX-512 mask instructions):
// the line as written without its first SM flag, the line without its size
// suffix ("KMOV kreg8,krm8"), and when it has two ("KUNPCK%%") without both;
// each of those also without the leading K ("ANDB k1, k2, k3" is KANDB), and
// KSHIFT also as KSH. All but the first are ND, and every one ZU. The lines
// are size macros themselves.
fn k_lines(out: LineBuf&, ins0: const u8[:]) {
    let ins = str(ins0, ",ZU");
    var lines = LineBuf { .. };
    line_add(lines, remove_first_sm(ins));
    let x1 = replace_n(ins, "%", "", 1);
    line_add(lines, x1);
    if str_contains(x1, "%") { line_add(lines, replace_n(x1, "%", "", 1)); }
    let nk = lines.ends.len;
    for i in nk { line_add(lines, remove_first_k(line_at(lines, i))); }
    if str_contains(ins, "SHIFT") {
        let ns = lines.ends.len;
        for i in ns { line_add(lines, replace_n(line_at(lines, i), "SHIFT", "SH", 1)); }
    }
    for i in lines.ends.len {
        if i == 0 { line_add(out, line_at(lines, i)); } else { line_add(out, str(line_at(lines, i), ",ND")); }
    }
}

// remove_first_sm removes the first SM flag that starts a word, with the
// comma after it (s/\bSM[0-9-]*,?//).
fn remove_first_sm(s: const u8[:]) -> u8[>..] {
    var i = 0;
    while i + 1 < s.len {
        if s[i] == 'S' && s[i + 1] == 'M' && at_boundary(s, i) {
            var j = i + 2;
            while j < s.len && ((s[j] >= '0' && s[j] <= '9') || s[j] == '-') { j++; }
            if j < s.len && s[j] == ',' { j++; }
            return str(s[..i], s[j..]);
        }
        i++;
    }
    return str(s);
}

// remove_first_k removes the first K that starts a word (s/\bK//).
fn remove_first_k(s: const u8[:]) -> u8[>..] {
    for c, i in s {
        if c == 'K' && at_boundary(s, i) { return str(s[..i], s[i + 1..]); }
    }
    return str(s);
}

// hint_nop_lines appends the lines of $hint_nops: HINT_NOP0 to HINT_NOP63,
// each a size macro of the r/m form with its opcode and ModRM digit.
fn hint_nop_lines(out: LineBuf&) {
    for i in 64 {
        line_add(out, str("$wdq HINT_NOP", i, "\trm#\t[m: o# 0f ", hex2(0x18 + (i >> 3)), " /", i & 7, "]\tP6,UNDOC,ND"));
    }
}

// xshift_lines appends the lines of $xshift (evex=1 for its APX forms): RORX,
// ROLX (RORX with the count reflected), SHLX, SALX, SARX and SHRX, the shift
// count in a register of any size, and the same without the X, which nasm
// takes only with {nf} (NF!).
fn xshift_lines(out: LineBuf&, evex: bool) {
    let vex = if evex { "evex" } else { "vex" };
    let vfl = if evex { "APX" } else { "" };
    for x in 2 {
        let sfx = if x == 0 { "X" } else { "" };
        var fl: u8[>..] = [];
        fl.append(vfl);
        if x == 1 { fl.append(",ND,NF!,OPT"); }
        for os in [32, 64] {
            let w = if os == 32 { "w0" } else { "w1" };
            let ixor = hex2(os - 1);
            line_add(out, str("ROR", sfx, " reg", os, ",rm", os, ",imm8       [rmi: ", vex, ".lz.f2.0f3a.", w,
                              " f0 /r ib] BMI2,SM0-1,!FL,", fl));
            line_add(out, str("ROL", sfx, " reg", os, ",rm", os, ",imm_known8 [rmi: ", vex, ".lz.f2.0f3a.", w,
                              " f0 /r ib^", ixor, "] BMI2,SM0-1,!FL,", fl));
            for ss in [8, 16, 32, 64] {
                let ops: const u8[:][4] = ["SHL", "SAL", "SAR", "SHR"];
                let pps: const u8[:][4] = ["66", "66", "f3", "f2"];
                for op, k in ops {
                    let nd = if ss == os && op != "SAL" { "" } else { ",ND" };
                    line_add(out, str(op, sfx, " reg", os, ",rm", os, "*,reg", ss, " [rmv: ", vex, ".lz.", pps[k], ".0f38.", w,
                                      " f7 /r] BMI2,SM0-1,!FL,", fl, ",", nd));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The eightfold macros ($arith, $shift, $eshift)
// ---------------------------------------------------------------------------

// A MacroVar is a variable of an eightfold member: its name and value.
struct MacroVar { name: const u8[:], value: const u8[:] }

// An EightMember is one instruction of an eightfold macro: its number (the
// opcode and ModRM digit derive from it) and its variables, op among them.
struct EightMember {
    n:    i64           = 0,
    vars: MacroVar[..8] = [],
}

// eightfold_members reads an eightfold macro's arguments as parse_args
// does: each argument is a comma-separated list of name=value settings,
// +name, -name and !name switches (name, nothing, or ",KILL,"), a "-"
// placeholder that only takes a number, and mnemonics (op), each a member
// with the number of its argument; an argument with settings only sets them
// for the arguments that follow.
fn eightfold_members(args: const u8[:][:]) -> EightMember[>..] {
    var out: EightMember[>..] = [];
    var init: MacroVar[..8] = [];
    var n = 0;
    for a in args {
        var vars: MacroVar[..8] = [];
        vars.append(init);
        var nd = "0";
        var is_op = false;
        for op in split(a, ',') {
            if op.len == 0 { continue; }
            let eq = index_byte(op, '=');
            if eq > 0 {
                set_var(vars, op[..eq], op[eq + 1..]);
                continue;
            }
            if op.len > 1 && (op[0] == '+' || op[0] == '-' || op[0] == '!') {
                set_var(vars, op[1..], if op[0] == '+' { op[1..] } else if op[0] == '!' { ",KILL," } else { "" });
                continue;
            }
            if op == "-" {
                is_op = true;
                continue;
            }
            var m = EightMember { n: n, .. };
            m.vars.append(vars);
            set_var(m.vars, "op", op);
            set_var(m.vars, "nd", nd);
            out.push(m);
            nd = "nd";
            is_op = true;
        }
        if is_op { n++; } else { init.clear(); init.append(vars); }
    }
    return out;
}

fn set_var(vars: MacroVar[..8]&, name: const u8[:], value: const u8[:]) {
    for &v in vars {
        if v.name == name { v.value = value; return; }
    }
    vars.push(MacroVar { name, value });
}

// substitute_vars writes template t with member m's variables substituted,
// as preinsns.pl's substitute with def_eightfold does: $$ is $, $name or
// ${name} is the variable's value, or for an unset one of one or two hex
// digits that byte plus the member's number times 8, else the name itself;
// a value loses its trailing whitespace before whitespace.
fn substitute_vars(o: u8[>..]&, t: const u8[:], m: const EightMember&) {
    var i = 0;
    while i < t.len {
        let c = t[i];
        if c != '$' || i + 1 >= t.len { o.push(c); i++; continue; }
        var name: const u8[:] = "";
        var next = i + 1;
        if t[i + 1] == '$' {
            // $$...: the dollars after the first.
            while next < t.len && t[next] == '$' { o.push('$'); next++; }
            i = next;
            continue;
        } else if t[i + 1] == '{' {
            let close = index_byte(t[i + 2..], '}');
            if close < 0 { o.push(c); i++; continue; }
            name = t[i + 2..i + 2 + close];
            next = i + 3 + close;
        } else {
            var e = i + 1;
            while e < t.len && is_wordc(t[e]) { e++; }
            if e == i + 1 { o.push(c); i++; continue; }
            name = t[i + 1..e];
            next = e;
        }
        var value: u8[>..] = [];
        var found = false;
        for &v in m.vars {
            if v.name == name { value.append(v.value); found = true; }
        }
        if !found {
            var hex = name.len >= 1 && name.len <= 2;
            for ch in name { if !is_lhex(ch) { hex = false; } }
            if hex {
                let b, _ = parse_uint(name, 16, 8);
                value.append(hex2(b as! i64 + (m.n << 3)));
            } else if name == "n" {
                format(value, m.n);
            } else {
                value.append(name);
            }
        }
        if next < t.len && is_ascii_space(t[next]) {
            while value.len > 0 && is_ascii_space(value[value.len - 1]) { value.pop(); }
        }
        o.append(value);
        i = next;
    }
}

// eightfold_lines appends the lines of an eightfold macro: the template,
// with each member's variables, member after member.
fn eightfold_lines(out: LineBuf&, args: const u8[:][:], tmpl: const u8[:][:]) {
    for &m in eightfold_members(args) {
        for t in tmpl {
            var line: u8[>..] = [];
            substitute_vars(line, t, m);
            line_add(out, line);
        }
    }
}

// The eightfold templates, preinsns.pl's text.
let arith_text: const u8[:][17] = [
    "$$bwdq $op\trm#,reg#\t\t\t[mr:\t$hle o# $00# /r\t\t\t\t]\t8086,FL,SM,$lock",
    "$$bwdq $op\treg#,rm#\t\t\t[rm:\to# $02# /r\t\t\t\t]\t8086,FL,SM",
    "$op\t\treg_al,imm8\t\t\t[-i:\to8 $04 ib\t\t\t\t]\t8086,FL,SM",
    "$op\t\trm8,imm8\t\t\t[mi:\t$hle 80 /$n ib\t\t\t\t]\t8086,FL,SM,$lock",
    "$op\t\trm16,sbyteword16\t\t[mi:\t$hle o16 83 /$n ib,s\t\t\t]\t8086,FL,SM,$lock",
    "$op\t\treg_ax,imm16\t\t\t[-i:\to16 $05 iw\t\t\t\t]\t8086,FL,SM",
    "$op\t\trm16,imm16\t\t\t[mi:\t$hle o16 81 /$n iw\t\t\t]\t8086,FL,SM,$lock",
    "$op\t\trm32,sbytedword32\t\t[mi:\t$hle o32 83 /$n ib,s\t\t\t]\t386,FL,SM,$lock,$zu",
    "$op\t\treg_eax,imm32\t\t\t[-i:\to32 $05 id\t\t\t\t]\t386,FL,SM,$zu",
    "$op\t\trm32,imm32\t\t\t[mi:\t$hle o32 81 /$n id\t\t\t]\t386,FL,SM,$lock,$zu",
    "$op\t\trm64,sbytedword64\t\t[mi:\t$hle o64 83 /$n ib,s\t\t\t]\tX86_64,FL,LONG,SM,$lock,$zu",
    "$op\t\treg_rax,sdword64\t\t[-i:\to64 $05 id,s\t\t\t\t]\tX86_64,FL,LONG,SM,$zu",
    "$op\t\trm64,sdword64\t\t\t[mi:\t$hle o64 81 /$n id,s\t\t\t]\tX86_64,FL,LONG,SM,$lock,$zu",
    "$$bwdq $op\treg#?,reg#,rm#\t\t\t[vrm:\tevex.ndx.$nf.l0.m4.o#     $02# /r\t]\t$evex,FL,APX,SM",
    "$$bwdq $op\treg#?,rm#,reg#\t\t\t[vmr:\tevex.ndx.$nf.l0.m4.o#     $00# /r\t]\t$evex,FL,APX,SM",
    "$$wdq  $op\treg#?,rm#,sbyte#\t\t[vmi:\tevex.ndx.$nf.l0.m4.o#     83 /$n ib,s\t]\t$evex,FL,APX,SM",
    "$$bwdq $op\treg#?,rm#,imm#\t\t\t[vmi:\tevex.ndx.$nf.l0.m4.o#     80# /$n i#\t]\t$evex,FL,APX,SM",
];

let shift_text: const u8[:][6] = [
    "$$bwdq $op\trm#,unity\t\t\t[m-:\to# d0# /$n]\t\t\t\t]\t8086,FL",
    "$$bwdq $op\trm#,reg_cl\t\t\t[m-:\to# d2# /$n]\t\t\t\t]\t8086,FL",
    "$$bwdq $op\trm#,reg_cx\t\t\t[m-:\to# d2# /$n]\t\t\t\t]\t8086,FL,ND",
    "$$bwdq $op\trm#,reg_ecx\t\t\t[m-:\to# d2# /$n]\t\t\t\t]\t8086,FL,ND",
    "$$bwdq $op\trm#,reg_rcx\t\t\t[m-:\to# d2# /$n]\t\t\t\t]\t8086,FL,ND",
    "$$bwdq $op\trm#,imm8\t\t\t[mi:\to# c0# /$n ib,u]\t\t\t]\t186,FL",
];

let eshift_text: const u8[:][6] = [
    "$$bwdq $op\treg#?,rm#,unity\t\t\t[vm-:\tevex.ndx.nf.l0.m4.o#  d0# /$n\t\t]\t$apx,FL,SM0-1",
    "$$bwdq $op\treg#?,rm#,reg_cl\t\t[vm-:\tevex.ndx.nf.l0.m4.o#  d2# /$n\t\t]\t$apx,FL,SM0-1",
    "$$bwdq $op\treg#?,rm#,reg_cx\t\t[vm-:\tevex.ndx.nf.l0.m4.o#  d2# /$n\t\t]\t$apx,FL,SM0-1,ND",
    "$$bwdq $op\treg#?,rm#,reg_ecx\t\t[vm-:\tevex.ndx.nf.l0.m4.o#  d2# /$n\t\t]\t$apx,FL,SM0-1,ND",
    "$$bwdq $op\treg#?,rm#,reg_rcx\t\t[vm-:\tevex.ndx.nf.l0.m4.o#  d2# /$n\t\t]\t$apx,FL,SM0-1,ND",
    "$$bwdq $op\treg#?,rm#,imm8\t\t\t[vmi:\tevex.ndx.nf.l0.m4.o#  c0# /$n ib,u\t]\t$apx,FL,SM0-1",
];

// ---------------------------------------------------------------------------
// Expansion
// ---------------------------------------------------------------------------

// expand_macro appends to out the lines a macro line stands for, as
// process_macro does; text is the line after its '$' (without a comment).
// The lines may be macros themselves (a $br line's are size macros). It
// reports false for a macro it does not know, which expands to nothing.
fn expand_macro(out: LineBuf&, text: const u8[:]) -> bool {
    let args = macro_args(text);
    if args.len == 0 { return false; }
    let name = args[0];
    let raw = args[1..];
    let mask = size_mask(name);
    if mask != 0 {
        let ins = join_strs(raw, " ");
        for i in 5 {
            if mask & (1 << i) == 0 { continue; }
            var line: u8[>..] = [];
            multisize_line(line, ins, i);
            line_add(out, line);
        }
        return true;
    }
    if name == "br" { br_lines(out, join_strs(raw, " ")); return true; }
    if name == "k" { k_lines(out, join_strs(raw, " ")); return true; }
    if name == "hint_nops" { hint_nop_lines(out); return true; }
    if name == "xshift" {
        var evex = false;
        for a in raw { if a == "evex=1" { evex = true; } }
        xshift_lines(out, evex);
        return true;
    }
    if name == "arith" { eightfold_lines(out, raw, arith_text); return true; }
    if name == "shift" { eightfold_lines(out, raw, shift_text); return true; }
    if name == "eshift" { eightfold_lines(out, raw, eshift_text); return true; }
    return false;
}

// macro_text is the text of a macro line after its '$', without a trailing
// comment or whitespace, or "" when the line is not a macro
// (^\s*\$(\w+[^;]*?)\s*(;.*)?$).
fn macro_text(line: const u8[:]) -> const u8[:] {
    let t = trim_left_set(line, " \t");
    if t.len < 2 || t[0] != '$' || !is_wordc(t[1]) { return ""; }
    var body = t[1..];
    let semi = index_byte(body, ';');
    if semi >= 0 { body = body[..semi]; }
    return trim_right_set(body, " \t\r");
}

// adjust_long applies preinsns.pl's last adjustments to the flags of a
// form a macro made: they are upper case, as nasm reads them; it reports
// false for a form to drop (flagged KILL, or both NOLONG and LONG), and
// otherwise marks an APX form LONG, a form with a16 or rex.l in its code
// NOLONG, and one with o64, o64nw, a64, rex or rex2 LONG
// (\b(a16|rex\.l)\b, and \b(o64(nw)?\b|rex2?|a64\b)).
fn adjust_long(f: Form&) -> bool {
    for k in f.flags.len { f.flags[k] = upper_byte(f.flags[k]); }
    if flags_have(f.flags, "KILL") { return false; }
    let c: const u8[:] = f.code;
    var nolong = has_word(c, "a16") || has_word(c, "rex.l");
    var long = false;
    if !nolong {
        var i = 0;
        while i < c.len && !long {
            if at_boundary(c, i) {
                if (has_at(c, i, "o64") && (at_boundary(c, i + 3) || (has_at(c, i + 3, "nw") && at_boundary(c, i + 5)))) ||
                   has_at(c, i, "rex") || (has_at(c, i, "a64") && at_boundary(c, i + 3)) {
                    long = true;
                }
            }
            i++;
        }
    }
    if flags_have(f.flags, "APX") { long = true; }
    if nolong && !flags_have(f.flags, "NOLONG") { add_flag(f.flags, "NOLONG"); }
    if long && !flags_have(f.flags, "LONG") { add_flag(f.flags, "LONG"); }
    return !(flags_have(f.flags, "NOLONG") && flags_have(f.flags, "LONG"));
}
