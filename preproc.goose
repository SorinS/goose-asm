// asm.preproc: NASM's preprocessor, so far as object-like %define,
// conditionals and %include.
//
// A define is plain textual substitution, so it is applied here — before
// parsing — rather than being modelled as a symbol. That keeps it out of the
// label table, which matters: labels are addresses and get relocated by
// assemble_listing_at's origin, while a %define is just text and must not
// be.
//
// Function-like defines ("%define f(a) …") are not expanded; recording them
// would substitute the name and leave a stray argument list behind, which is
// worse than reporting the line as unassemblable.
//
// %include is resolved by the caller: a function value passed down the
// calls, a named function or a block, as preprocess_with(r, src) { name,
// text => … }. It appends the named file's text to text and returns "" or
// an error. The preprocessor does no I/O of its own.

namespace asm;

import std;
import dictionary;
import text;

let MAX_DEFINE_PASSES = 8; // a define may reference another; bail on a cycle

// is_ident_char reports whether c can appear inside a nasm identifier. Used
// for whole-word matching, so a define named N does not rewrite the N in
// COUNT.
fn is_ident_char(c: u8) -> bool {
    return c == '_' || c == '.' || c == '$' || c == '@' ||
        (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

// split_define parses "%define NAME body". It returns ok=false for anything
// else, including the function-like form, whose name carries a parameter
// list.
fn split_define(line0: const u8[:]) -> const u8[:], const u8[:], bool {
    let line = trim_space(line0);
    // nasm's preprocessor directives are case-insensitive ("%DEFINE" works);
    // the macro name that follows is not.
    if line.len < 7 || !equal_fold(line[..7], "%define") { return "", "", false; }
    let rest0 = line[7..];
    if rest0.len == 0 || (rest0[0] != ' ' && rest0[0] != '\t') { return "", "", false; }
    let rest = trim_space(rest0);
    var i = 0;
    while i < rest.len && is_ident_char(rest[i]) { i++; }
    if i == 0 || (i < rest.len && rest[i] == '(') {
        return "", "", false; // no name, or the function-like form
    }
    return rest[..i], trim_space(rest[i..]), true;
}

// DefMap holds the defines: name to body, both views of the preprocessor's
// own text.
type DefMap = dictionary<const u8[:], const u8[:]>;

// substitute_defines replaces whole-word occurrences of each define in one
// line, leaving string literals alone — "db 'N'" is data, not a macro use.
fn substitute_defines(line: const u8[:], defs: DefMap&) -> u8[>..] {
    var b: u8[>..] = [];
    if defs.count == 0 {
        b.append(line);
        return b;
    }
    var quote: u8 = 0;
    var i = 0;
    while i < line.len {
        let c = line[i];
        if quote != 0 {
            if c == quote { quote = 0; }
            b.push(c);
            i++;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = c;
            b.push(c);
            i++;
            continue;
        }
        if !is_ident_char(c) || (i > 0 && is_ident_char(line[i - 1])) {
            b.push(c);
            i++;
            continue;
        }
        var j = i;
        while j < line.len && is_ident_char(line[j]) { j++; }
        let word = line[i..j];
        let body = defs.get(word);
        if body { b.append(body); } else { b.append(word); }
        i = j;
    }
    return b;
}

// Conditional keywords, as split_conditional finds them.
let KW_IFDEF = 1;
let KW_IFNDEF = 2;
let KW_ELIFDEF = 3;
let KW_ELIFNDEF = 4;
let KW_ELSE = 5;
let KW_ENDIF = 6;

// split_conditional recognises a conditional directive, returning its
// keyword (one of the KW_ constants, 0 for none), the keyword as written,
// and its argument. nasm's preprocessor directives are case-insensitive; the
// macro names they test are not.
fn split_conditional(line: const u8[:]) -> i64, const u8[:], const u8[:] {
    let f = fields(trim_space(strip_comment(line)));
    if f.len == 0 || !has_prefix(f[0], "%") { return 0, "", ""; }
    let w = f[0];
    var kw = 0;
    if equal_fold(w, "%ifdef") { kw = KW_IFDEF; }
    else if equal_fold(w, "%ifndef") { kw = KW_IFNDEF; }
    else if equal_fold(w, "%elifdef") { kw = KW_ELIFDEF; }
    else if equal_fold(w, "%elifndef") { kw = KW_ELIFNDEF; }
    else if equal_fold(w, "%else") { kw = KW_ELSE; }
    else if equal_fold(w, "%endif") { kw = KW_ENDIF; }
    else { return 0, "", ""; }
    if kw <= KW_ELIFNDEF {
        if f.len < 2 { return kw, w, ""; } // malformed; treated as never-defined
        return kw, w, f[1];
    }
    return kw, w, "";
}

// A condFrame is one level of %ifdef nesting.
//
// `taken` records whether any branch at this level has already been used, so
// a later %else or %elifdef cannot re-enable the block — without it, a false
// %ifdef followed by %else followed by %elifdef would emit twice.
struct condFrame {
    active: bool, // is this branch emitting?
    taken:  bool, // has some branch here already been emitted?
    parent: bool, // was the enclosing level emitting?
}

// emitting reports whether the innermost frame is producing output.
fn emitting(stack: const condFrame[:]) -> bool {
    if stack.len == 0 { return true; }
    return stack[stack.len - 1].active;
}

// split_include recognises %include "file". The quoted form is what nasm
// uses; the bare form is accepted too, since it appears in older sources.
fn split_include(line0: const u8[:]) -> const u8[:], bool {
    let line = trim_space(strip_comment(line0));
    if line.len < 8 || !equal_fold(line[..8], "%include") { return "", false; }
    let rest = trim_space(line[8..]);
    if rest.len == 0 { return "", true; } // malformed; reported by the caller
    let c = rest[0];
    if c == '"' || c == '\'' {
        let end = index_byte(rest[1..], c);
        if end >= 0 { return rest[1..1 + end], true; }
        return "", true;
    }
    return fields(rest)[0], true;
}

// A SourceLine says where a line of preprocessed text came from. file is 0
// for the buffer being assembled, else the include's name's number
// in the result's file list (source_file gives the name).
//
// It exists because %include changes the line count: splicing a 20-line
// file at line 3 shifts everything after it, and a diagnostic reported by
// output index would land 20 lines off. Every consumer that reports
// positions maps through this.
struct SourceLine {
    file: i64 = 0,
    line: i64 = 0, // 0-based, within file

    // included_at is the 0-based line of the top-level buffer whose %include
    // pulled this line in, or -1 for a line of the buffer itself. A
    // diagnostic inside an include has no line in the buffer being edited,
    // so it is reported here instead of being dropped.
    included_at: i64 = -1,
}

// A PreprocessResult is preprocessed text together with the origin of each
// line, and the names of the included files its lines came from.
root struct PreprocessResult {
    text:       u8[>..]         = [],
    lines:      SourceLine[>..] = [], // one per line of text
    file_names: u8[>..]         = [], // every include's name, back to back
    file_ends:  i64[>..]        = [], // where each ends in file_names: file k is k-1 here
}

// source_file is the name of file number k of a result: "" for the buffer
// itself.
fn source_file(r: const PreprocessResult&, k: i64) -> const u8[:] {
    if k <= 0 || k > r.file_ends.len { return ""; }
    let start = if k == 1 { 0 } else { r.file_ends[k - 2] };
    return r.file_names[start..r.file_ends[k - 1]];
}

let MAX_INCLUDE_DEPTH = 32;

// The preprocessor carries the state shared across included files. Defines
// and conditionals span includes — a constant defined in one file is visible
// in the next, which is why this is one object rather than a call per file.
// It owns the text the defines and the included files are views of.
root struct preprocessor {
    included_at: i64             = -1, // buffer line of the outermost %include currently open, or -1
    defs:        DefMap          = DefMap {},
    def_text:    u8[>..]         = [], // the defines' names and bodies
    stack:       condFrame[>..<] = [],
    has_resolve: bool            = false, // whether %include has a resolver
    active:      i64[>..<]       = [],    // include stack, for cycle detection: file numbers
    texts:       u8[>..]         = [],    // the included files, back to back
    open_line:   i64             = 0,     // 1-based line of the outermost unterminated conditional
    open_file:   i64             = 0,     // and the file it is in
    err:         u8[>..]         = [],    // the error that stopped run
}

fn emit(r: PreprocessResult&, text: const u8[:], file: i64, line: i64, included_at: i64) {
    if r.lines.len > 0 { r.text.push('\n'); }
    r.text.append(text);
    r.lines.push(SourceLine { file: file, line: line, included_at: included_at });
}

// where_text names a line of a file in an error: "line N" or "FILE line N".
fn where_text(r: const PreprocessResult&, file: i64, i: i64) -> u8[>..] {
    if file == 0 { return str("line ", i + 1); }
    return str(source_file(r, file), " line ", i + 1);
}

// run processes one file's text, recursing into its includes. It returns
// false, with the error in p.err, when it stops.
recursive fn run<R>(p: preprocessor&, r: PreprocessResult&, src: const u8[:], file: i64, depth: i64) -> bool {
    if depth > MAX_INCLUDE_DEPTH {
        format(p.err, "%include nested more than ", MAX_INCLUDE_DEPTH, " deep");
        return false;
    }
    var start = 0;
    var i = 0;
    while start <= src.len {
        var end = start;
        while end < src.len && src[end] != '\n' { end++; }
        let line = src[start..end];
        start = end + 1;
        let ln = i;
        i++;

        let kw, kw_text, arg = split_conditional(line);
        if kw != 0 {
            if !conditional(p, r, kw, kw_text, arg, file, ln) { return false; }
            if p.stack.len == 1 && (kw == KW_IFDEF || kw == KW_IFNDEF) {
                p.open_line = ln + 1;
                p.open_file = file;
            }
            emit(r, "", file, ln, p.included_at);
            continue;
        }
        if !emitting(p.stack) {
            emit(r, "", file, ln, p.included_at);
            continue;
        }
        let name, is_inc = split_include(line);
        if is_inc {
            // Remember the buffer line only for the outermost include, so
            // everything spliced in — however deeply — points at the one line
            // the user can actually see.
            let outer = p.included_at;
            if depth == 0 { p.included_at = ln; }
            let ok = include(p, r, name, file, ln, depth, R);
            p.included_at = outer;
            if !ok { return false; }
            continue;
        }
        let dname, body, is_def = split_define(strip_comment(line));
        if is_def {
            define(p, dname, body);
            emit(r, "", file, ln, p.included_at);
            continue;
        }
        substitute_emit(p, r, line, file, ln);
    }
    return true;
}

// define records %define name body, the body with the defines so far
// substituted, both copied into the preprocessor's own text.
fn define(p: preprocessor&, name: const u8[:], body: const u8[:]) {
    let sub = substitute_defines(body, p.defs);
    let n0 = p.def_text.len;
    p.def_text.append(name);
    let b0 = p.def_text.len;
    p.def_text.append(sub);
    p.defs.insert(p.def_text[n0..b0], p.def_text[b0..]);
}

// substitute_emit emits a line with its defines substituted, to a fixed
// point or MAX_DEFINE_PASSES rounds.
fn substitute_emit(p: preprocessor&, r: PreprocessResult&, line: const u8[:], file: i64, ln: i64) {
    if p.defs.count == 0 {
        emit(r, line, file, ln, p.included_at);
        return;
    }
    var cur: u8[>..] = [];
    cur.append(line);
    for pass in MAX_DEFINE_PASSES {
        let next = substitute_defines(cur, p.defs);
        if next == cur { break; }
        cur.clear();
        cur.append(next);
    }
    emit(r, cur, file, ln, p.included_at);
}

// include splices a file in place of its directive. The %include line
// itself emits nothing, so a file that includes an empty file adds no lines
// at all.
fn include<R>(p: preprocessor&, r: PreprocessResult&, name: const u8[:], file: i64, ln: i64, depth: i64) -> bool {
    if name.len == 0 {
        format(p.err, where_text(r, file, ln), ": %include needs a file name");
        return false;
    }
    if !p.has_resolve {
        format(p.err, where_text(r, file, ln), ": %include is not available here");
        return false;
    }
    for open in p.active {
        if source_file(r, open) == name {
            format(p.err, where_text(r, file, ln), ": %include cycle through ", quoted(name));
            return false;
        }
    }
    let t0 = p.texts.len;
    {
        let rerr = R(name, p.texts);
        if rerr.len > 0 {
            format(p.err, where_text(r, file, ln), ": %include ", quoted(name), ": ", rerr);
            return false;
        }
    }
    // The name joins the result's file list, and this include's number goes
    // on the include stack while its text runs.
    r.file_names.append(name);
    r.file_ends.push(r.file_names.len);
    let k = r.file_ends.len;
    p.active.push(k);
    defer p.active.pop();
    return run(p, r, p.texts[t0..], k, depth + 1, R);
}

fn conditional(p: preprocessor&, r: const PreprocessResult&, kw: i64, kw_text: const u8[:], arg: const u8[:], file: i64, ln: i64) -> bool {
    if kw == KW_IFDEF || kw == KW_IFNDEF {
        let parent = emitting(p.stack);
        var defined = p.defs.contains(arg);
        if kw == KW_IFNDEF { defined = !defined; }
        p.stack.push(condFrame { active: parent && defined, taken: parent && defined, parent: parent });
    } else if kw == KW_ELIFDEF || kw == KW_ELIFNDEF {
        if p.stack.len == 0 {
            format(p.err, where_text(r, file, ln), ": ", str_lower(kw_text), " without %ifdef");
            return false;
        }
        let f .= p.stack[p.stack.len - 1];
        var defined = p.defs.contains(arg);
        if kw == KW_ELIFNDEF { defined = !defined; }
        f.active = f.parent && !f.taken && defined;
        f.taken = f.taken || f.active;
    } else if kw == KW_ELSE {
        if p.stack.len == 0 {
            format(p.err, where_text(r, file, ln), ": %else without %ifdef");
            return false;
        }
        let f .= p.stack[p.stack.len - 1];
        f.active = f.parent && !f.taken;
        f.taken = true;
    } else if kw == KW_ENDIF {
        if p.stack.len == 0 {
            format(p.err, where_text(r, file, ln), ": %endif without %ifdef");
            return false;
        }
        p.stack.pop();
    }
    return true;
}

// no_resolver stands in for no resolver at all: with has_resolve false it
// is never called.
fn no_resolver(name: const u8[:], text: u8[>..]&) -> u8[>..] { return ""; }

// preprocess_with runs the preprocessor into r (empty to start with),
// resolving %include through the function value it is given, and returns an
// error or "". On an error r is left empty.
fn preprocess_with<R>(r: PreprocessResult&, src: const u8[:]) -> u8[>..] {
    var p = preprocessor { has_resolve: true, .. };
    return preprocess_run(p, r, src, R);
}

// preprocess_into is preprocess_with without a resolver, which rejects
// %include rather than ignoring it.
fn preprocess_into(r: PreprocessResult&, src: const u8[:]) -> u8[>..] {
    var p = preprocessor { has_resolve: false, .. };
    return preprocess_run(p, r, src, no_resolver);
}

fn preprocess_run<R>(p: preprocessor&, r: PreprocessResult&, src: const u8[:]) -> u8[>..] {
    if !run(p, r, src, 0, 0, R) {
        clear_result(r);
        return copy(p.err);
    }
    if p.stack.len > 0 {
        var at: u8[>..] = [];
        if p.open_file != 0 {
            format(at, source_file(r, p.open_file), " line ", p.open_line);
        } else {
            format(at, "line ", p.open_line);
        }
        clear_result(r);
        return str(at, ": unterminated %ifdef");
    }
    return "";
}

fn clear_result(r: PreprocessResult&) {
    r.text.clear();
    r.lines.clear();
    r.file_names.clear();
    r.file_ends.clear();
}

// preprocess applies object-like %define substitution to a whole program:
// the text, and an error or "".
//
// Definition lines are replaced with empty lines rather than removed, so line
// numbers are preserved — editor diagnostics are reported per line, and a
// shifted buffer would attach every message to the wrong one.
fn preprocess(src: const u8[:]) -> u8[>..], u8[>..] {
    var r = PreprocessResult { .. };
    let err = preprocess_into(r, src);
    if err.len > 0 { return [], copy(err); }
    return copy(r.text), "";
}
