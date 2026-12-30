// arm64.source: a program's statements as GNU as reads them: from the
// source, from the files .include names, and from the expansions of macros
// (.macro), repeats (.rept, .irp, .irpc) and the branches of conditionals
// (.if and its kin) that are taken.
//
// The first pass reads the statements here and runs each as it comes, so
// that a conditional, a repeat's count or a macro's arguments see the
// symbols defined before them, as in GNU as's one pass; it records every
// statement it runs (an Item), and the second pass runs the recorded ones
// again. The texts (the source, the included files, the macros' bodies,
// the expansions) are kept in rd.store, where the items point.
//
// The macros are GNU's: ".macro NAME [PARAM[:req|:vararg][=DEFAULT]]..."
// to ".endm", parameters and arguments separated by commas or blanks,
// keyword arguments ("PARAM=VALUE"), "\PARAM" in the body for an argument,
// "\@" for the number of macros expanded before, "\()" for nothing,
// ".exitm", ".purgem NAME"; a macro is called by its name, in any case. A
// quoted argument loses its quotes; an empty one takes the default.
//
// .include and .incbin look for the file by its name as given, then in
// each include directory in order, as GNU as does; the reading is the
// caller's (a function value, as assemble_file takes one): the assembler
// does no I/O of its own.

namespace arm64;

import std;

let SRC_TOP = 0;   // the program's source
let SRC_FILE = 1;  // a file .include read
let SRC_MACRO = 2; // a macro's expansion
let SRC_REPT = 3;  // a repeat's expansion

// The deepest the expansions and included files nest, and the most a
// .rept repeats.
let MAX_NEST = 100;
let MAX_REPEATS = 1 << 24;

// A Src is a text being read, rd.store[start..end]: where the reading is,
// the line there (0-based in its file), the splitter's state; the line of
// the top source it came from, the file and line an error names (an
// expansion keeps its caller's), its kind, its macro, how many times a
// repeat's body is still to be read, and the conditionals open when it
// began.
struct Src {
    kind:       i64  = 0,
    start:      i64  = 0,
    end:        i64  = 0,
    pos:        i64  = 0,
    line:       i64  = 0,
    line_start: bool = true,
    top_line:   i64  = 0,
    file:       i64  = 0,
    fline:      i64  = 0,
    macro:      i64  = -1,
    repeats:    i64  = 0,
    conds:      i64  = 0,
    body_line:  i64  = -1, // a repeat's: the line of its body's first line in its file (-1 inside a macro)
    body_lines: i64  = 0,  // an .irp's: the lines of one copy of its body (its copies follow each other)
}

// A Param is a macro's parameter: its name and default in rd.store, and
// its qualifier.
struct Param {
    name_at:  i64  = 0,
    name_len: i64  = 0,
    def_at:   i64  = 0,
    def_len:  i64  = 0,
    req:      bool = false,
    vararg:   bool = false,
}

// A Macro is a .macro's definition: its name (in lower case) and body in
// rd.store, its parameters (rd.params[first..first + nparams]), and
// whether .purgem took it away.
struct Macro {
    name_at:  i64  = 0,
    name_len: i64  = 0,
    first:    i64  = 0,
    nparams:  i64  = 0,
    body_at:  i64  = 0,
    body_len: i64  = 0,
    gone:     bool = false,
}

// A Cond is an open conditional: whether its branch is assembled, whether
// one of its branches was, whether .else was seen, whether the lines
// around it are assembled, and its .if's top line and text.
struct Cond {
    active:    bool = false,
    done:      bool = false,
    else_seen: bool = false,
    outer:     bool = false,
    line:      i64  = 0,
    at:        i64  = 0,
    len:       i64  = 0,
}

root struct Reader {
    store:     u8[>..]    = [],
    srcs:      Src[>..]   = [],
    macros:    Macro[>..] = [],
    params:    Param[>..] = [],
    conds:     Cond[>..]  = [],
    names:     u8[>..]    = [], // the included files' paths, back to back
    name_ends: i64[>..]   = [],
    blobs:     u8[>..]    = [], // the bytes of .incbin's files
    blob_at:   i64[>..]   = [],
    blob_len:  i64[>..]   = [],
    count:     i64        = 0,  // the macros expanded so far (\@)
    tmp:       u8[>..]    = [],
    dirs:      u8[>..]    = [], // the include directories, each ended by a NUL
}

var rd = Reader { .. };

fn reset_reader() {
    rd.store.clear();
    rd.srcs.clear();
    rd.macros.clear();
    rd.params.clear();
    rd.conds.clear();
    rd.names.clear();
    rd.name_ends.clear();
    rd.blobs.clear();
    rd.blob_at.clear();
    rd.blob_len.clear();
    rd.count = 0;
}

// file_name is the path of the k'th included file (from 1).
fn file_name(k: i64) -> const u8[:] {
    let start = if k <= 1 { 0 } else { rd.name_ends[k - 2] };
    return rd.names[start..rd.name_ends[k - 1]];
}

// next_piece reads the next statement of a source: where it is in rd.store
// and the line it starts on; false at the source's end. Statements end at a
// newline or a ';'; a comment is // to the end of the line, a '#' first on
// a line, or /* */, which ends the statement before it (a statement with a
// comment inside is rare: the text after a /* */ is the next one).
fn next_piece(s: Src&) -> i64, i64, i64, bool {
    if s.pos > s.end { return 0, 0, 0, false; }
    var i = s.pos;
    let start = i;
    let line = s.line;
    var cut = -1;
    while i <= s.end {
        let c: u8 = if i < s.end { rd.store[i] } else { '\n' };
        // a ';' in a comment is the comment's
        if c == '\n' || (c == ';' && cut < 0) {
            let end = if cut >= 0 { cut } else { i };
            if c == '\n' {
                s.line += 1;
                s.line_start = true;
            }
            s.pos = i + 1;
            return start, end, line, true;
        }
        if cut >= 0 {
            i += 1;
            continue;
        }
        if c == '"' {
            i += 1;
            while i < s.end && rd.store[i] != '"' && rd.store[i] != '\n' {
                if rd.store[i] == '\\' { i += 1; }
                i += 1;
            }
            i += 1;
            s.line_start = false;
            continue;
        }
        if c == '\'' {
            // 'c' or GNU's 'c: the character, escaped or not, and a closing quote
            i += 1;
            if i < s.end && rd.store[i] == '\\' { i += 1; }
            i += 1;
            if i < s.end && rd.store[i] == '\'' { i += 1; }
            s.line_start = false;
            continue;
        }
        if c == '/' && i + 1 < s.end && rd.store[i + 1] == '/' {
            cut = i;
            i += 2;
            continue;
        }
        if c == '/' && i + 1 < s.end && rd.store[i + 1] == '*' {
            // a block comment: the statement before it ends, the next
            // starts after it
            let end = i;
            i += 2;
            var closed = false;
            while i < s.end {
                if rd.store[i] == '*' && i + 1 < s.end && rd.store[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if rd.store[i] == '\n' { s.line += 1; }
                i += 1;
            }
            s.pos = if closed { i } else { s.end + 1 };
            return start, end, line, true;
        }
        if c == '#' && s.line_start {
            cut = i;
            i += 1;
            continue;
        }
        if !is_space(c) { s.line_start = false; }
        i += 1;
    }
    // a string or character constant ran past the end
    s.pos = s.end + 1;
    return start, s.end, line, true;
}

// skip_labels is where a statement starts after the labels before it
// ("name:" and "N:").
fn skip_labels(a: i64, b: i64) -> i64 {
    var i = a;
    loop {
        while i < b && is_space(rd.store[i]) { i += 1; }
        if i >= b { return i; }
        var j = i;
        if rd.store[j] >= '0' && rd.store[j] <= '9' {
            while j < b && rd.store[j] >= '0' && rd.store[j] <= '9' { j += 1; }
            if j < b && rd.store[j] == ':' {
                i = j + 1;
                continue;
            }
            return i;
        }
        if !is_name_start(rd.store[j]) { return i; }
        while j < b && is_name_byte(rd.store[j]) { j += 1; }
        if j < b && rd.store[j] == ':' && !(j + 1 < b && rd.store[j + 1] == ':') {
            i = j + 1;
            continue;
        }
        return i;
    }
}

// dir_word is a statement's directive, in lower case without its dot
// ("macro" for ".macro m"), or "" when it does not start with one; and
// where its operands start.
fn dir_word(a: i64, b: i64) -> u8[..32], i64 {
    var w: u8[..32] = [];
    if a >= b || rd.store[a] != '.' { return w, a; }
    var j = a + 1;
    while j < b && is_name_byte(rd.store[j]) {
        if w.len < 31 { w.push(lower_byte(rd.store[j])); }
        j += 1;
    }
    return w, j;
}

let COND_WORDS: const u8[:][19] = ["if", "ifdef", "ifndef", "ifnotdef", "ifc", "ifnc", "ifeqs", "ifnes", "ifb", "ifnb", "ifeq",
                                    "ifne", "ifge", "ifgt", "ifle", "iflt", "else", "elseif", "endif"];

fn is_cond_word(w: const u8[:]) -> bool {
    for c in COND_WORDS { if c == w { return true; } }
    return false;
}

fn assembling() -> bool { rd.conds.len == 0 || rd.conds[rd.conds.len - 1].active }

// scrub appends s with GNU as's blanks: a run of blanks outside quotes is
// one space between two bytes of names or numbers, and nothing elsewhere;
// the ends trimmed.
fn scrub(out: u8[>..]&, s: const u8[:]) {
    let t = trim(s);
    var i = 0;
    while i < t.len {
        let c = t[i];
        if c == '"' {
            out.push(c);
            i += 1;
            while i < t.len && t[i] != '"' {
                if t[i] == '\\' && i + 1 < t.len {
                    out.push(t[i]);
                    i += 1;
                }
                out.push(t[i]);
                i += 1;
            }
            if i < t.len {
                out.push(t[i]);
                i += 1;
            }
            continue;
        }
        if is_space(c) {
            var j = i;
            while j < t.len && is_space(t[j]) { j += 1; }
            if i > 0 && j < t.len && is_name_byte(t[i - 1]) && is_name_byte(t[j]) { out.push(' '); }
            i = j;
            continue;
        }
        out.push(c);
        i += 1;
    }
}

// MacroArg is an argument of a call as read: its keyword (empty for a
// positional one) and its value, in a buffer; raw is where its text starts
// in the call's operands (a :vararg parameter takes the rest from there).
struct MacroArg {
    key_at:  i64 = 0,
    key_len: i64 = 0,
    val_at:  i64 = 0,
    val_len: i64 = 0,
    raw:     i64 = 0,
}

// is_keyword_at says whether "NAME =" starts at t[j].
fn is_keyword_at(t: const u8[:], j: i64) -> bool {
    if j >= t.len || !is_name_start(t[j]) { return false; }
    var k = j;
    while k < t.len && is_name_byte(t[k]) { k += 1; }
    while k < t.len && is_space(t[k]) { k += 1; }
    return k < t.len && t[k] == '=' && !(k + 1 < t.len && t[k + 1] == '=');
}

// value_end is where the argument value at t[i] ends: at a comma or a run
// of blanks between two names or numbers, outside quotes and parentheses.
fn value_end(t: const u8[:], i0: i64) -> i64 {
    var i = i0;
    var depth = 0;
    while i < t.len {
        let c = t[i];
        if c == '"' {
            i += 1;
            while i < t.len && t[i] != '"' {
                if t[i] == '\\' { i += 1; }
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            i += 1;
            if i < t.len && t[i] == '\\' { i += 1; }
            i += 1;
            if i < t.len && t[i] == '\'' { i += 1; }
            continue;
        }
        if c == '(' { depth += 1; }
        else if c == ')' { depth -= 1; }
        else if c == ',' && depth <= 0 { return i; }
        else if is_space(c) && depth <= 0 {
            var j = i;
            while j < t.len && is_space(t[j]) { j += 1; }
            if j >= t.len || t[j] == ',' { return i; }
            if i > i0 && is_name_byte(t[i - 1]) && (is_name_byte(t[j]) || t[j] == '"') { return i; }
            i = j;
            continue;
        }
        i += 1;
    }
    return t.len;
}

// split_macro_args reads a call's operands (or a .irp's values) into args,
// the keywords and values in buf: separated by commas, or by blanks between
// two names or numbers, not inside quotes or parentheses; a value wholly in
// double quotes loses them. keywords says whether "NAME=VALUE" is one.
fn split_macro_args(t: const u8[:], buf: u8[>..]&, args: MacroArg[>..]&, keywords: bool) {
    var i = 0;
    while i < t.len && is_space(t[i]) { i += 1; }
    if i >= t.len { return; }
    loop {
        while i < t.len && is_space(t[i]) { i += 1; }
        var a = MacroArg { raw: i };
        if keywords && is_keyword_at(t, i) {
            var j = i;
            while j < t.len && is_name_byte(t[j]) { j += 1; }
            a.key_at = buf.len;
            buf.append(t[i..j]);
            a.key_len = j - i;
            while j < t.len && t[j] != '=' { j += 1; }
            i = j + 1;
            while i < t.len && is_space(t[i]) { i += 1; }
        }
        var e = value_end(t, i);
        if e > t.len { e = t.len; }
        var val: u8[>..] = [];
        scrub(val, t[i..e]);
        a.val_at = buf.len;
        if val.len >= 2 && val[0] == '"' && val[val.len - 1] == '"' && closing_quote(val) == val.len - 1 {
            buf.append(val[1..val.len - 1]);
            a.val_len = val.len - 2;
        } else {
            buf.append(val);
            a.val_len = val.len;
        }
        args.push(a);
        i = e;
        while i < t.len && is_space(t[i]) { i += 1; }
        if i >= t.len { return; }
        if t[i] == ',' { i += 1; }
    }
}

// closing_quote is where the string that opens s ends.
fn closing_quote(s: const u8[:]) -> i64 {
    var i = 1;
    while i < s.len && s[i] != '"' {
        if s[i] == '\\' { i += 1; }
        i += 1;
    }
    return i;
}

// find_macro is the macro of that name (any case), or -1.
fn find_macro(name: const u8[:]) -> i64 {
    if name.len == 0 || rd.macros.len == 0 { return -1; }
    for &m, k in rd.macros {
        if m.gone || m.name_len != name.len { continue; }
        var same = true;
        for c, i in name {
            if rd.store[m.name_at + i] != lower_byte(c) {
                same = false;
                break;
            }
        }
        if same { return k; }
    }
    return -1;
}

// substitute appends rd.store[at..at + len] to out with each "\NAME" of a
// parameter replaced by its value (the names in pnames, the values in vals,
// each ended by a NUL), "\@" by count (when count >= 0) and "\()" by
// nothing; a "\NAME" of no parameter stays as it is.
fn substitute(out: u8[>..]&, at: i64, len: i64, pnames: const u8[:], vals: const u8[:], count: i64) {
    var i = at;
    let end = at + len;
    while i < end {
        let c = rd.store[i];
        if c != '\\' || i + 1 >= end {
            out.push(c);
            i += 1;
            continue;
        }
        let d = rd.store[i + 1];
        if d == '@' && count >= 0 {
            format(out, count);
            i += 2;
            continue;
        }
        if d == '(' && i + 2 < end && rd.store[i + 2] == ')' {
            i += 3;
            continue;
        }
        if !is_name_byte(d) {
            out.push(c);
            i += 1;
            continue;
        }
        var j = i + 1;
        while j < end && is_name_byte(rd.store[j]) { j += 1; }
        let n = j - i - 1;
        // the parameter of that name
        var ns = 0;
        var vs = 0;
        var found = false;
        while ns < pnames.len {
            var ne = ns;
            while ne < pnames.len && pnames[ne] != 0 { ne += 1; }
            var ve = vs;
            while ve < vals.len && vals[ve] != 0 { ve += 1; }
            if ne - ns == n {
                var same = true;
                for q in n {
                    if pnames[ns + q] != rd.store[i + 1 + q] {
                        same = false;
                        break;
                    }
                }
                if same {
                    out.append(vals[vs..ve]);
                    found = true;
                    break;
                }
            }
            ns = ne + 1;
            vs = ve + 1;
        }
        if !found {
            for q in i..j { out.push(rd.store[q]); }
        }
        i = j;
    }
}

// collect_body reads a .macro's or a repeat's body from the source si:
// the lines up to the .endm (macro) or the .endr matching it, nesting
// counted, into rd.tmp, a line each. false when the source ends first.
fn collect_body(si: i64, macro: bool) -> bool {
    rd.tmp.clear();
    var depth = 0;
    loop {
        let a, b, line, ok = next_piece(rd.srcs[si]);
        if !ok { return false; }
        let i = skip_labels(a, b);
        let w, wend = dir_word(i, b);
        var opens = false;
        var closes = false;
        if macro {
            opens = w == "macro";
            closes = w == "endm";
        } else {
            opens = w == "rept" || w == "rep" || w == "irp" || w == "irpc";
            closes = w == "endr";
        }
        if opens { depth += 1; }
        if closes {
            if depth == 0 {
                // labels before it stay in the body
                if i > a {
                    for q in a..i { rd.tmp.push(rd.store[q]); }
                    rd.tmp.push('\n');
                }
                return true;
            }
            depth -= 1;
        }
        for q in a..b { rd.tmp.push(rd.store[q]); }
        rd.tmp.push('\n');
    }
}

// push_source makes rd.tmp the next source to read: an expansion or an
// included file.
fn push_source(kind: i64, macro: i64, repeats: i64, top_line: i64, file: i64, fline: i64) -> u8[>..] {
    if rd.srcs.len >= MAX_NEST { return err_text("macros or included files nested too deeply"); }
    let start = rd.store.len;
    rd.store.append(rd.tmp);
    rd.srcs.push(Src { kind: kind, start: start, end: rd.store.len, pos: start, top_line: top_line, file: file, fline: fline,
                       macro: macro, repeats: repeats, conds: rd.conds.len });
    return err_text("");
}

// read_default reads a parameter's default at t[i]: its end, the value in
// buf.
fn read_default(t: const u8[:], i: i64, buf: u8[>..]&) -> i64 {
    var e = value_end(t, i);
    if e > t.len { e = t.len; }
    var val: u8[>..] = [];
    scrub(val, t[i..e]);
    if val.len >= 2 && val[0] == '"' && val[val.len - 1] == '"' && closing_quote(val) == val.len - 1 {
        buf.append(val[1..val.len - 1]);
    } else {
        buf.append(val);
    }
    return e;
}

// define_macro reads a .macro's operands (the name, then the parameters,
// each NAME[:req|:vararg][=DEFAULT], separated by commas or blanks) and
// its body from the source si.
fn define_macro(si: i64, ops: const u8[:]) -> u8[>..] {
    var opbuf: u8[>..] = [];
    opbuf.append(ops);
    let t = trim(opbuf);
    var i = 0;
    while i < t.len && is_name_byte(t[i]) { i += 1; }
    if i == 0 || !is_name_start(t[0]) { return err_text("expected a macro's name after .macro"); }
    let name = t[..i];
    if find_macro(name) >= 0 { return str("macro ", quoted(name), " was already defined"); }
    var m = Macro { name_at: rd.store.len, name_len: name.len, first: rd.params.len };
    for c in name { rd.store.push(lower_byte(c)); }
    while i < t.len && is_space(t[i]) { i += 1; }
    if i < t.len && t[i] == ',' { i += 1; }
    loop {
        while i < t.len && (is_space(t[i]) || t[i] == ',') { i += 1; }
        if i >= t.len { break; }
        if !is_name_start(t[i]) { return str("bad parameter ", quoted(t[i..]), " of macro ", quoted(name)); }
        var j = i;
        while j < t.len && is_name_byte(t[j]) { j += 1; }
        let pname = t[i..j];
        for q in m.nparams {
            let o = rd.params[m.first + q];
            if rd.store[o.name_at..o.name_at + o.name_len] == pname {
                return str("parameter ", quoted(pname), " of macro ", quoted(name), " is given twice");
            }
        }
        var pm = Param { name_at: rd.store.len, name_len: pname.len };
        rd.store.append(pname);
        i = j;
        while i < t.len && is_space(t[i]) { i += 1; }
        if i < t.len && t[i] == ':' {
            i += 1;
            var k = i;
            while k < t.len && is_name_byte(t[k]) { k += 1; }
            let q = t[i..k];
            if q == "req" { pm.req = true; }
            else if q == "vararg" { pm.vararg = true; }
            else { return str("bad qualifier ", quoted(q), " of parameter ", quoted(pname), " of macro ", quoted(name)); }
            i = k;
            while i < t.len && is_space(t[i]) { i += 1; }
        }
        if i < t.len && t[i] == '=' {
            i += 1;
            while i < t.len && is_space(t[i]) { i += 1; }
            var def: u8[>..] = [];
            i = read_default(t, i, def);
            pm.def_at = rd.store.len;
            pm.def_len = def.len;
            rd.store.append(def);
        }
        rd.params.push(pm);
        m.nparams += 1;
        if pm.vararg && trim(t[i..]).len > 0 && trim(t[i..])[0] != ',' {
            return str("the :vararg parameter of macro ", quoted(name), " must be the last");
        }
    }
    if !collect_body(si, true) { return str("unexpected end of file in macro ", quoted(name), " definition"); }
    m.body_at = rd.store.len;
    rd.store.append(rd.tmp);
    m.body_len = rd.tmp.len;
    rd.macros.push(m);
    return err_text("");
}

fn macro_name(m: Macro) -> const u8[:] { rd.store[m.name_at..m.name_at + m.name_len] }

fn param_name(pm: Param) -> const u8[:] { rd.store[pm.name_at..pm.name_at + pm.name_len] }

// expand_macro makes the expansion of a call of macro k, its operands ops,
// the next source.
fn expand_macro(k: i64, ops: const u8[:], top_line: i64, file: i64, fline: i64) -> u8[>..] {
    let m = rd.macros[k];
    var opbuf: u8[>..] = [];
    opbuf.append(ops);
    var buf:  u8[>..]       = [];
    var args: MacroArg[>..] = [];
    split_macro_args(opbuf, buf, args, true);
    // each parameter's value: given, by position or keyword, or its default
    var given:  bool[>..] = [];
    var vstart: i64[>..]  = [];
    var vlen:   i64[>..]  = [];
    for q in m.nparams {
        given.push(false);
        vstart.push(0);
        vlen.push(0);
    }
    var pos = 0;
    var keyed = false;
    var rest: u8[>..] = [];
    var rest_of = -1;
    for &a in args {
        if a.key_len > 0 {
            keyed = true;
            var found = -1;
            for q in m.nparams {
                if param_name(rd.params[m.first + q]) == buf[a.key_at..a.key_at + a.key_len] { found = q; }
            }
            if found < 0 {
                return str("parameter named ", quoted(buf[a.key_at..a.key_at + a.key_len]), " does not exist for macro ", quoted(macro_name(m)));
            }
            given[found] = a.val_len > 0;
            vstart[found] = a.val_at;
            vlen[found] = a.val_len;
            continue;
        }
        if keyed { return err_text("can't mix positional and keyword arguments"); }
        if pos >= m.nparams {
            if a.val_len == 0 { continue; }
            return err_text("too many positional arguments");
        }
        if rd.params[m.first + pos].vararg {
            // the rest, as written
            scrub(rest, opbuf[a.raw..]);
            rest_of = pos;
            given[pos] = rest.len > 0;
            pos = m.nparams;
            break;
        }
        given[pos] = a.val_len > 0;
        vstart[pos] = a.val_at;
        vlen[pos] = a.val_len;
        pos += 1;
    }
    var pnames: u8[>..] = [];
    var vals:   u8[>..] = [];
    for q in m.nparams {
        let pm = rd.params[m.first + q];
        pnames.append(param_name(pm));
        pnames.push(0);
        if q == rest_of && given[q] {
            vals.append(rest);
        } else if given[q] {
            vals.append(buf[vstart[q]..vstart[q] + vlen[q]]);
        } else {
            if pm.req { return str("missing value for required parameter ", quoted(param_name(pm)), " of macro ", quoted(macro_name(m))); }
            for c in pm.def_len { vals.push(rd.store[pm.def_at + c]); }
        }
        vals.push(0);
    }
    rd.tmp.clear();
    substitute(rd.tmp, m.body_at, m.body_len, pnames, vals, rd.count);
    rd.count += 1;
    return push_source(SRC_MACRO, k, 0, top_line, file, fline);
}

// expand_irp makes the expansion of a .irp (or, chars, a .irpc) of the body
// collect_body left in rd.tmp the next source.
fn expand_irp(ops: const u8[:], chars: bool, top_line: i64, file: i64, fline: i64) -> u8[>..] {
    var opbuf: u8[>..] = [];
    opbuf.append(ops);
    let t = trim(opbuf);
    var i = 0;
    while i < t.len && is_name_byte(t[i]) { i += 1; }
    if i == 0 || !is_name_start(t[0]) { return err_text("expected a parameter's name"); }
    var pnames: u8[>..] = [];
    pnames.append(t[..i]);
    pnames.push(0);
    while i < t.len && is_space(t[i]) { i += 1; }
    if i < t.len && t[i] == ',' { i += 1; }
    let at = rd.store.len;
    let n = rd.tmp.len;
    var nlines: i64 = 0;
    for c in rd.tmp { if c == '\n' { nlines += 1; } }
    rd.store.append(rd.tmp);
    var buf:  u8[>..]       = [];
    var args: MacroArg[>..] = [];
    split_macro_args(t[i..], buf, args, false);
    rd.tmp.clear();
    if chars {
        // each character of the value
        if args.len > 1 { return err_text("unexpected text in .irpc"); }
        var v: u8[>..] = [];
        if args.len > 0 { v.append(buf[args[0].val_at..args[0].val_at + args[0].val_len]); }
        if v.len == 0 { substitute(rd.tmp, at, n, pnames, [0], -1); }
        for c in v {
            var one: u8[..2] = [];
            one.push(c);
            one.push(0);
            substitute(rd.tmp, at, n, pnames, one, -1);
        }
    } else if args.len == 0 {
        substitute(rd.tmp, at, n, pnames, [0], -1);
    } else {
        for &a in args {
            var one: u8[>..] = [];
            one.append(buf[a.val_at..a.val_at + a.val_len]);
            one.push(0);
            substitute(rd.tmp, at, n, pnames, one, -1);
        }
    }
    let err = push_source(SRC_REPT, -1, 1, top_line, file, fline);
    if err.len == 0 { rd.srcs[rd.srcs.len - 1].body_lines = nlines; }
    return err;
}

// exit_macro is .exitm: the innermost macro's expansion (and those in it)
// ends, with the conditionals opened in it.
fn exit_macro() -> u8[>..] {
    var k = rd.srcs.len - 1;
    while k >= 0 && rd.srcs[k].kind != SRC_MACRO { k -= 1; }
    if k < 0 { return err_text(".exitm outside a macro"); }
    let conds = rd.srcs[k].conds;
    while rd.srcs.len > k { rd.srcs.pop(); }
    while rd.conds.len > conds { rd.conds.pop(); }
    return err_text("");
}

// open_file reads a file .include or .incbin names, by its name as given,
// then in each include directory, through R (which appends a file's bytes
// and returns "" or why it cannot): into out, and the path it was read
// from.
fn open_file<R>(name: const u8[:], out: u8[>..]&, path: u8[>..]&) -> u8[>..] {
    path.clear();
    path.append(name);
    let e0 = R(name, out);
    if e0.len == 0 { return err_text(""); }
    var start = 0;
    if !(name.len > 0 && name[0] == '/') {
        for c, i in rd.dirs {
            if c != 0 { continue; }
            path.clear();
            path.append(rd.dirs[start..i]);
            if i > start && rd.dirs[i - 1] != '/' { path.push('/'); }
            path.append(name);
            start = i + 1;
            out.clear();
            let e = R(path, out);
            if e.len == 0 { return err_text(""); }
        }
    }
    return str("can't open ", quoted(name), " for reading: ", e0);
}

// file_operand reads a directive's file name in double quotes: the name,
// the text after it, and whether there was one.
fn file_operand(ops: const u8[:]) -> u8[>..], const u8[:], bool {
    var name: u8[>..] = [];
    let t = trim(ops);
    let n, ok = parse_string(t, name);
    if !ok || name.len == 0 { return name, t, false; }
    return name, t[n..], true;
}

// read_program is the first pass: it reads the program's statements from
// src, through the files .include names (read by R), and the expansions,
// and runs each, recording it in p.items for the second.
fn read_program<R>(p: Prog&, l: Listing&, src: const u8[:]) -> u8[>..] {
    reset_reader();
    rd.store.append(src);
    rd.srcs.push(Src { kind: SRC_TOP, start: 0, end: src.len, pos: 0 });
    while rd.srcs.len > 0 && !ended {
        let si = rd.srcs.len - 1;
        let a, b, line, ok = next_piece(rd.srcs[si]);
        if !ok {
            if rd.srcs[si].kind == SRC_REPT && rd.srcs[si].repeats > 1 {
                rd.srcs[si].repeats -= 1;
                rd.srcs[si].pos = rd.srcs[si].start;
                rd.srcs[si].line_start = true;
                rd.srcs[si].line = 0;
                continue;
            }
            rd.srcs.pop();
            continue;
        }
        let err = read_piece(p, l, si, a, b, line, R);
        if err.len > 0 { return err; }
    }
    if rd.conds.len > 0 && !ended {
        let c = rd.conds[0];
        l.err_line = c.line;
        return line_error(rd.store[c.at..c.at + c.len], "end of file inside a conditional");
    }
    return err_text("");
}

// piece_error is the error of a statement the reader runs: its line in the
// listing, and the file and line in it when the statement is in an
// included file.
fn piece_error(l: Listing&, top: i64, file: i64, fline: i64, text: const u8[:], msg: const u8[:]) -> u8[>..] {
    l.err_line = top;
    if file > 0 { return str(file_name(file), ":", fline + 1, ": ", line_error(text, msg)); }
    return line_error(text, msg);
}

// read_piece reads one statement, rd.store[a..b], of the source si (whose
// line it is): its labels, then the directive the reader runs (a macro's
// definition, a repeat, a conditional, .include) or a macro's call, or a
// statement it records and runs; in a conditional's branch not taken,
// only the conditionals.
fn read_piece<R>(p: Prog&, l: Listing&, si: i64, a: i64, b: i64, line: i64) -> u8[>..] {
    let s = rd.srcs[si];
    let top = if s.kind == SRC_TOP { line } else { s.top_line };
    let file = s.file;
    let fline = if s.kind == SRC_TOP || s.kind == SRC_FILE { line } else { s.fline };
    // a repeat's statement keeps its own line in its file, for -g (GNU as's
    // rows; a macro's are on the line that calls it)
    let gline = if s.kind == SRC_REPT && s.body_line >= 0 { s.body_line + (if s.body_lines > 0 { line % s.body_lines } else { line }) } else { -1 };
    // where a repeat begun here has its body
    let body_at = if s.kind == SRC_TOP || s.kind == SRC_FILE { line + 1 } else if gline >= 0 { gline + 1 } else { -1 };
    let i = skip_labels(a, b);
    var e = b;
    while e > i && is_space(rd.store[e - 1]) { e -= 1; }
    let w, wend = dir_word(i, e);
    if !assembling() {
        if is_cond_word(w) {
            let cerr = conditional(p, w, i, wend, e, top, false);
            if cerr.len > 0 { return piece_error(l, top, file, fline, rd.store[i..e], cerr); }
        }
        return err_text("");
    }
    // the labels, then the statement
    var j = a;
    loop {
        while j < i && is_space(rd.store[j]) { j += 1; }
        if j >= i { break; }
        var k = j;
        var item = Item { kind: IT_LABEL, line: top, at: j, file: file, fline: fline };
        if rd.store[k] >= '0' && rd.store[k] <= '9' {
            while k < i && rd.store[k] >= '0' && rd.store[k] <= '9' { k += 1; }
            let n, ok = parse_int(rd.store[j..k], 10);
            item.kind = IT_LOCAL;
            item.num = n;
        } else {
            while k < i && is_name_byte(rd.store[k]) { k += 1; }
        }
        item.len = k - j;
        p.items.push(item);
        let lerr = run_item(p, rd.store, l, p.items.len - 1);
        if lerr.len > 0 { return lerr; }
        j = k + 1;
    }
    if e <= i { return err_text(""); }
    let text = rd.store[i..e];
    var err: u8[>..] = [];
    if w == "macro" {
        err = define_macro(si, rd.store[wend..e]);
    } else if w == "endm" {
        err = err_text(".endm without .macro");
    } else if w == "rept" || w == "rep" {
        cur_pc = p.secs[cur_sect].loc;
        let v, verr = eval_expr(trim(rd.store[wend..e]));
        if verr.len > 0 { err = copy(verr); }
        else if v.unknown || !is_abs(v) { err = err_text(".rept needs a count known where it is"); }
        else if v.off < 0 { err = err_text(".rept with a negative count"); }
        else if v.off > MAX_REPEATS { err = str(".rept with an excessive count, ", v.off); }
        else if !collect_body(si, false) { err = err_text("end of file inside .rept (no .endr)"); }
        else if v.off > 0 && rd.tmp.len > 0 {
            err = push_source(SRC_REPT, -1, v.off, top, file, fline);
            if err.len == 0 { rd.srcs[rd.srcs.len - 1].body_line = body_at; }
        }
    } else if w == "irp" || w == "irpc" {
        var ops: u8[>..] = [];
        ops.append(rd.store[wend..e]);
        if !collect_body(si, false) { err = str("end of file inside .", w, " (no .endr)"); }
        else {
            err = expand_irp(ops, w == "irpc", top, file, fline);
            if err.len == 0 { rd.srcs[rd.srcs.len - 1].body_line = body_at; }
        }
    } else if w == "endr" {
        err = err_text(".endr without .rept, .irp or .irpc");
    } else if w == "exitm" {
        err = exit_macro();
    } else if w == "purgem" {
        let k = find_macro(trim(rd.store[wend..e]));
        if k < 0 { err = str("macro ", quoted(trim(rd.store[wend..e])), " is not defined"); }
        else { rd.macros[k].gone = true; }
    } else if is_cond_word(w) {
        err = conditional(p, w, i, wend, e, top, true);
    } else if w == "include" {
        err = include_file(rd.store[wend..e], top, R);
    } else if w == "err" {
        err = err_text(".err encountered");
    } else if w == "error" {
        var msg: u8[>..] = [];
        let n, ok = parse_string(trim(rd.store[wend..e]), msg);
        err = if ok { copy(msg) } else { err_text(".error encountered") };
    } else {
        // a macro's call, unless the statement is "name = expr"
        var m = i;
        while m < e && !is_space(rd.store[m]) { m += 1; }
        var q = m;
        while q < e && is_space(rd.store[q]) { q += 1; }
        let assigns = q < e && rd.store[q] == '=' && !(q + 1 < e && rd.store[q + 1] == '=');
        let mk = if assigns { -1 } else { find_macro(rd.store[i..m]) };
        if mk >= 0 {
            err = expand_macro(mk, rd.store[m..e], top, file, fline);
        } else {
            var item = Item { kind: IT_STMT, line: top, at: i, len: e - i, file: file, fline: fline, gline: gline };
            if w == "incbin" {
                let berr = read_blob(rd.store[wend..e], R);
                if berr.len > 0 { return piece_error(l, top, file, fline, rd.store[i..e], berr); }
                item.aux = rd.blob_at.len - 1;
            }
            p.items.push(item);
            return run_item(p, rd.store, l, p.items.len - 1);
        }
    }
    if err.len > 0 { return piece_error(l, top, file, fline, rd.store[i..e], err); }
    return err_text("");
}

// conditional runs .if and its kin, .else, .elseif and .endif; run says
// whether the lines around are assembled (else only the nesting counts).
fn conditional(p: Prog&, w: const u8[:], i: i64, wend: i64, e: i64, top: i64, run: bool) -> u8[>..] {
    let ops = trim(rd.store[wend..e]);
    if w == "endif" {
        if rd.conds.len == 0 { return err_text(".endif without .if"); }
        rd.conds.pop();
        return err_text("");
    }
    if w == "else" || w == "elseif" {
        if rd.conds.len == 0 { return str(".", w, " without .if"); }
        let c .= rd.conds[rd.conds.len - 1];
        if c.else_seen { return str(".", w, " after .else"); }
        if w == "else" {
            c.else_seen = true;
            c.active = c.outer && !c.done;
            c.done = true;
            return err_text("");
        }
        if !c.outer || c.done {
            c.active = false;
            return err_text("");
        }
        let t, err = if_value(p, ops);
        if err.len > 0 { return err; }
        c.active = t;
        c.done = t;
        return err_text("");
    }
    if !run {
        rd.conds.push(Cond { active: false, done: true, outer: false, line: top, at: i, len: e - i });
        return err_text("");
    }
    var t = false;
    if w == "if" || w == "ifeq" || w == "ifne" || w == "ifge" || w == "ifgt" || w == "ifle" || w == "iflt" {
        let v, err = if_number(p, ops);
        if err.len > 0 { return err; }
        if w == "if" || w == "ifne" { t = v != 0; }
        else if w == "ifeq" { t = v == 0; }
        else if w == "ifge" { t = v >= 0; }
        else if w == "ifgt" { t = v > 0; }
        else if w == "ifle" { t = v <= 0; }
        else { t = v < 0; }
    } else if w == "ifdef" || w == "ifndef" || w == "ifnotdef" {
        if !is_label_name(ops) { return str("expected a symbol's name after .", w); }
        let k = find_sym(ops);
        let defined = k >= 0 && symtab.syms[k].defined;
        t = if w == "ifdef" { defined } else { !defined };
    } else if w == "ifb" || w == "ifnb" {
        t = (ops.len == 0) == (w == "ifb");
    } else if w == "ifc" || w == "ifnc" {
        // two strings, a comma between them, compared as GNU as's scrubber
        // leaves them
        var k = 0;
        var quote = false;
        while k < ops.len && (quote || ops[k] != ',') {
            if ops[k] == '"' { quote = !quote; }
            k += 1;
        }
        if k >= ops.len { return str("bad format for .", w); }
        var x: u8[>..] = [];
        var y: u8[>..] = [];
        scrub(x, ops[..k]);
        scrub(y, ops[k + 1..]);
        t = (x == y) == (w == "ifc");
    } else {
        // .ifeqs and .ifnes: two strings in double quotes
        var x: u8[>..] = [];
        var y: u8[>..] = [];
        let n1, ok1 = parse_string(ops, x);
        if !ok1 { return str(".", w, " expects two strings in double quotes"); }
        let r = trim(ops[n1..]);
        if r.len == 0 || r[0] != ',' { return str(".", w, " expects two strings in double quotes"); }
        let r2 = trim(r[1..]);
        let n2, ok2 = parse_string(r2, y);
        if !ok2 || n2 != r2.len { return str(".", w, " expects two strings in double quotes"); }
        t = (x == y) == (w == "ifeqs");
    }
    rd.conds.push(Cond { active: t, done: t, outer: true, line: top, at: i, len: e - i });
    return err_text("");
}

// if_number is a conditional's absolute expression, known where it is.
fn if_number(p: Prog&, ops: const u8[:]) -> i64, u8[>..] {
    cur_pc = p.secs[cur_sect].loc;
    let v, err = eval_expr(ops);
    if err.len > 0 { return 0, err; }
    if v.unknown || !is_abs(v) { return 0, err_text("non-constant expression in a conditional"); }
    return v.off, err;
}

fn if_value(p: Prog&, ops: const u8[:]) -> bool, u8[>..] {
    let v, err = if_number(p, ops);
    return v != 0, err;
}

// include_file is .include "FILE": the file is read next.
fn include_file<R>(ops: const u8[:], top: i64) -> u8[>..] {
    let name, rest, ok = file_operand(ops);
    if !ok { return err_text(".include expects a file name in double quotes"); }
    if trim(rest).len > 0 { return str("junk after .include's file name: ", quoted(trim(rest))); }
    rd.tmp.clear();
    var path: u8[>..] = [];
    let err = open_file(name, rd.tmp, path, R);
    if err.len > 0 { return err; }
    rd.names.append(path);
    rd.name_ends.push(rd.names.len);
    return push_source(SRC_FILE, -1, 0, top, rd.name_ends.len, 0);
}

// read_blob reads the file of .incbin "FILE"[, SKIP[, COUNT]] into
// rd.blobs; the statement takes the part it names.
fn read_blob<R>(ops: const u8[:]) -> u8[>..] {
    let name, rest, ok = file_operand(ops);
    if !ok { return err_text(".incbin expects a file name in double quotes"); }
    rd.tmp.clear();
    var path: u8[>..] = [];
    let err = open_file(name, rd.tmp, path, R);
    if err.len > 0 { return err; }
    rd.blob_at.push(rd.blobs.len);
    rd.blob_len.push(rd.tmp.len);
    rd.blobs.append(rd.tmp);
    return err_text("");
}

// no_file stands in for R where there are no files: .include and .incbin
// are refused.
fn no_file(path: const u8[:], data: u8[>..]&) -> u8[>..] { return err_text("no files here (assemble_file reads them)"); }
