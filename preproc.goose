// asm.preproc: nasm's preprocessor.
//
// Single-line macros (%define, %xdefine, %idefine, %ixdefine, with or
// without parameters, %undef, %assign, %iassign, %defstr, %deftok,
// %strlen, %substr, %strcat), multi-line macros (%macro, %imacro, %rmacro,
// %irmacro ... %endmacro: parameter counts, ranges, greedy last
// parameters, defaults, overloads by count, %0 %00 %1 ... %{n} %+n %-n
// %? %??, %%local labels, %rotate, %exitmacro, %unmacro), %rep ...
// %endrep with %exitrep, the conditionals (%if with nasm's expressions,
// %ifdef, %ifmacro, %ifctx, %ifidn, %ifidni, %ifid, %ifnum, %ifstr,
// %iftoken, %ifempty, %ifenv, their n forms and their %elif forms, %else,
// %endif), contexts (%push, %pop, %repl and %$local names), %include,
// %error, %fatal and %warning, nasm's predefined macros, and lines joined
// by a backslash at their end.
//
// Each line is read from the source on top of a stack (a file, or a macro
// or %rep expansion), as nasm's istk; a directive acts, and any other line
// has its single-line macros expanded (as nasm does: a macro is not
// expanded inside its own expansion, and a function-like macro takes its
// arguments from the text it is named in), and is then a multi-line
// macro's call or a line for the assembler. Each line the assembler gets
// says where it came from (SourceLine): a directive, or a line a false
// conditional skips, gives an empty line, so that a program with no
// expansions keeps its line numbers.
//
// %include is resolved by the caller: a function value passed down the
// calls, a named function or a block, as preprocess_with(r, src) { name,
// text => … }. It appends the named file's text to text and returns "" or
// an error. The preprocessor does no I/O of its own.

namespace asm;

import std;
import dictionary;
import text;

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

    depth: i64 = 0, // how deep the file is included: 0 for the buffer itself
    level: i64 = 0, // how deep in macro and %rep expansions the line was made: 0 for a line of a file
    event: i64 = -1, // the listed line (PreprocessResult.events) whose data the line's bytes are, -1 for none

    // Where nasm's debug information puts the line (nasm's src_where): a
    // file of the result's debug names (debug_file_name; 0 for none) and a
    // line in it, from 1. A file's line is where it is, as %line has
    // renumbered it; a macro's or a %rep's line is where its body was
    // written, but in a .nolist macro, whose lines are the call's.
    dbg_file: i64 = 0,
    dbg_line: i64 = 0,
    // Where nasm's errors and warnings put it (the top of nasm's location
    // stack): a file's line as %line left it, or the line of the file that
    // called the macro it came from (a %rep's line outside a macro is its
    // own); and the "... from macro" lines nasm writes after one, a macro
    // level each (PreprocessResult.chains[chain_at..chain_at + chain_n]).
    top_file: i64 = 0,
    top_line: i64 = 0,
    chain_at: i64 = 0,
    chain_n:  i64 = 0,
}

// A MacChain is a "... from macro" line nasm writes after an error or a
// warning in a macro's expansion: the macro's name (in chain_names) and
// where in its body the expansion is (a debug file and line).
struct MacChain { name_at: i64 = 0, name_end: i64 = 0, file: i64 = 0, line: i64 = 0 }

// A ListEvent is a line a listing shows, as nasm lists them: every line
// read from a file (skipped ones and directives too), and every line of a
// macro's or a %rep's expansion that is not skipped or .nolist, with its
// number (in its file, or in the file where the macro's body was written),
// its level (includes and expansions deep) and its text (in event_text).
struct ListEvent {
    lineno:   i64 = 0,
    level:    i64 = 0,
    text_at:  i64 = 0,
    text_end: i64 = 0,
}

// A PreprocessResult is preprocessed text together with the origin of each
// line, and the names of the included files its lines came from.
root struct PreprocessResult {
    text:       u8[>..]         = [],
    lines:      SourceLine[>..] = [], // one per line of text
    file_names: u8[>..]         = [], // every include's name, back to back
    file_ends:  i64[>..]        = [], // where each ends in file_names: file k is k-1 here
    events:     ListEvent[>..]  = [], // the lines a listing shows, in order
    event_text: u8[>..]         = [],
    warns:      PreWarn[>..]    = [], // the preprocessor's warnings, in order
    warn_text:  u8[>..]         = [],
    // The files debug information names (SourceLine.dbg_file): the input,
    // each include by the path it was read from, each name a %line gave.
    dbg_names:  u8[>..]         = [],
    dbg_ends:   i64[>..]        = [],
    chains:     MacChain[>..]   = [],
    chain_names: u8[>..]        = [],
    // An error's place as nasm writes it ("x.asm:12"), and its "... from
    // macro" lines, each ended by a newline (empty where it has none); and
    // the error's message alone, as nasm writes it after the place.
    err_at:     u8[>..]         = [],
    err_chain:  u8[>..]         = [],
    err_msg:    u8[>..]         = [],
}

// where_nasm writes a place as nasm writes it: the debug file's name, ':'
// and the line.
fn where_nasm(out: u8[>..]&, r: const PreprocessResult&, file: i64, line: i64) {
    format(out, debug_file_name(r, file), ":", line);
}

// chain_text writes a line's "... from macro" lines, as nasm writes them
// after an error or a warning.
fn chain_text(out: u8[>..]&, r: const PreprocessResult&, at: i64, n: i64) {
    for k in n {
        let c = r.chains[at + k];
        where_nasm(out, r, c.file, c.line);
        format(out, ": ... from macro `", r.chain_names[c.name_at..c.name_end], "' defined here\n");
    }
}

// debug_file_name is debug file k of a result (SourceLine.dbg_file).
fn debug_file_name(r: const PreprocessResult&, k: i64) -> const u8[:] {
    if k <= 0 || k > r.dbg_ends.len { return ""; }
    let start = if k == 1 { 0 } else { r.dbg_ends[k - 2] };
    return r.dbg_names[start..r.dbg_ends[k - 1]];
}

// debug_file_id is the number of a debug file name, added if new.
fn debug_file_id(r: PreprocessResult&, name: const u8[:]) -> i64 {
    for k in r.dbg_ends.len {
        if debug_file_name(r, k + 1) == name { return k + 1; }
    }
    r.dbg_names.append(name);
    r.dbg_ends.push(r.dbg_names.len);
    return r.dbg_ends.len;
}

// A PreWarn is a warning of the preprocessor's: the listing line it
// follows, the line of the text it comes before (where the assembler's
// warnings of that line follow it), its file and line (from 1), and its
// text (in warn_text).
struct PreWarn { event: i64 = 0, line: i64 = 0, file: i64 = 0, lineno: i64 = 0, at: i64 = 0, end: i64 = 0,
                 top_file: i64 = 0, top_line: i64 = 0, chain_at: i64 = 0, chain_n: i64 = 0 }

// source_file is the name of file number k of a result: "" for the buffer
// itself.
fn source_file(r: const PreprocessResult&, k: i64) -> const u8[:] {
    if k <= 0 || k > r.file_ends.len { return ""; }
    let start = if k == 1 { 0 } else { r.file_ends[k - 2] };
    return r.file_names[start..r.file_ends[k - 1]];
}

let MAX_INCLUDE_DEPTH = 32;
let MAX_MACRO_DEPTH = 1000;      // macro and %rep expansions inside each other
let MAX_EXPANDED = 1 << 26;      // bytes of text the lines may make in all
let MAX_SMACRO_STEPS = 100000;   // single-line macro expansions in one line

// ---------------------------------------------------------------------------
// The preprocessor's state
// ---------------------------------------------------------------------------

// An SMac is a single-line macro: its name, its parameters' names
// (comma-separated, nparams of them, -1 for none: an object-like macro),
// whether its last parameter takes the rest of the arguments, its body,
// whether its name is matched in any case, and the next macro of its name
// (another count of parameters), or -1.
struct SMac {
    name:    const u8[:] = "",
    params:  const u8[:] = "",
    nparams: i64         = -1,
    greedy:  bool        = false,
    body:    const u8[:] = "",
    icase:   bool        = false,
    next:    i64         = -1,
    live:    bool        = true,
}

// An MMac is a multi-line macro: its name, whether its name is matched in
// any case, its count of parameters (min to max, max -1 for no limit),
// whether the last parameter takes the rest of the line, whether it may
// call itself (%rmacro), its defaults and body lines (in Pre.views), the
// next macro of its name, and how many expansions of it are running.
struct MMac {
    name:        const u8[:] = "",
    icase:       bool        = false,
    min:         i64         = 0,
    max:         i64         = 0,
    greedy:      bool        = false,
    may_recurse: bool        = false,
    nolist:      bool        = false,
    defaults_at: i64         = 0,
    ndefaults:   i64         = 0,
    body_at:     i64         = 0,
    nbody:       i64         = 0,
    uses_label:  bool        = false, // the body has %00: the call's label is its
    next:        i64         = -1,
    live:        bool        = true,
    running:     i64         = 0,
}

// The kinds of source a line comes from.
let SRC_FILE = 1;
let SRC_MACRO = 2;
let SRC_REP = 3;

// A Src is a source of lines: a file's text, or a macro's or a %rep's
// expansion (its lines in Pre.views). A macro's expansion carries its
// call: the parameters (in Pre.views), their rotation, the number its
// %%local labels get, its label (%00) and names (%? and %??).
struct Src {
    kind:        i64         = SRC_FILE,
    text:        const u8[:] = "",
    pos:         i64         = 0,     // a file: where the next line starts; an expansion: the next line's index
    line:        i64         = 0,     // a file: the next line's number
    file:        i64         = 0,
    included_at: i64         = -1,
    depth:       i64         = 0,
    first:       i64         = 0,     // an expansion: its lines
    count:       i64         = 0,
    reps:        i64         = 0,     // a %rep: the passes left after this one
    params_at:   i64         = 0,
    nparams:     i64         = 0,
    rotate:      i64         = 0,
    unique:      i64         = 0,
    label:       const u8[:] = "",
    mname:       const u8[:] = "",
    mac:         i64         = -1,
    org:         SourceLine  = SourceLine { .. }, // an expansion: the line it was called from
    level:       i64         = 0,
    cond_base:   i64         = 0,     // an expansion: the conditionals open when it began
    nolist:      bool        = false, // an expansion a listing does not show
    noline:      bool        = false, // a .nolist macro's expansion: its lines are where the call is, for debug information
    pre:         bool        = false, // a file included by the predefinitions (-p): its lines are assembled, not listed
    // A file: where nasm's debug information puts its lines (%line can
    // change it): the debug name, the last line's number, the lines a
    // backslash joined to it and the step from one line to the next
    // (nasm's where, lineskip and lineinc).
    vname:       i64         = 0,
    vline:       i64         = 0,
    vskip:       i64         = 0,
    vinc:        i64         = 1,
}

// A Ctx is a context of the context stack (%push): its name and number.
struct Ctx { name: const u8[:] = "", number: i64 = 0 }

// A Cond is an open conditional: its state, and where it opened.
struct Cond { state: i64 = 0, file: i64 = 0, line: i64 = 0, kw: const u8[:] = "" }

// The states of a conditional, as nasm's: taking this branch; not yet,
// another may; after the %else, taking it or not; a branch was taken; and
// inside a conditional that is skipped altogether.
let COND_IF_TRUE = 1;
let COND_IF_FALSE = 2;
let COND_ELSE_TRUE = 3;
let COND_ELSE_FALSE = 4;
let COND_DONE = 5;
let COND_NEVER = 6;

// What the preprocessor is collecting the lines of: nothing, a macro's
// body, a %rep's.
let DEF_NONE = 0;
let DEF_MACRO = 1;
let DEF_REP = 2;

// The preprocessor carries the state shared across included files and
// expansions. It owns the text its macros and included files are views of.
root struct Pre {
    store:      u8[>..]                       = [], // names, bodies, parameters and included files
    views:      const u8[:][>..]              = [], // macro bodies' lines, defaults, call parameters
    view_line:  i64[>..]                      = [], // per view, the number of the line it was written on (-1 for none)
    view_file:  i64[>..]                      = [], // per view, the debug file it was written in (0 for none)
    sm:         SMac[>..]                     = [],
    sm_index:   dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {},
    sm_iindex:  dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {}, // lower-case names of %idefines
    sm_first:   i64[>..]                      = [], // per first byte, how many names start with it
    mm:         MMac[>..]                     = [],
    mm_index:   dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {},
    mm_iindex:  dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {},
    src:        Src[>..<]                     = [],
    ctx:        Ctx[>..<]                     = [],
    cond:       Cond[>..<]                    = [],
    unique:     i64                           = 0,
    // A body being collected: its kind, how deep in nested definitions,
    // the macro, the first line, the count of a %rep and where it opened.
    def_kind:   i64                           = DEF_NONE,
    def_depth:  i64                           = 0,
    def_mac:    i64                           = -1,
    def_first:  i64                           = 0,
    def_reps:   i64                           = 0,
    def_nolist: bool                          = false,
    def_org:    SourceLine                    = SourceLine { .. },
    def_kw:     const u8[:]                   = "",
    has_resolve: bool                         = false,
    silent:     bool                          = false, // the predefinitions: nothing is emitted, but a pre-included file's lines
    cur_pre:    bool                          = false, // the line is a pre-included file's (or of an expansion it began)
    line_flags: i64                           = 0,     // a file's line: LC_PCT if it has a '%', LC_QUOTE if a quote (next_line reads them)
    std_at:     i64                           = 0,     // the text emitted so far whose standard macro calls unique counts (sync_unique)
    bits:       i64                           = 64,
    expanded:   i64                           = 0,     // bytes the lines made
    scratch:    u8[>..]                       = [],    // the current line's expansion work
    cur_mac:    i64                           = -1,    // the innermost macro expansion of the line being read (an index of src)
    cur_file:   bool                          = true,  // whether the line being read is a file's
    cur_lineno: i64                           = 0,     // its number, as a listing shows it (1-based)
    cur_vfile:  i64                           = 0,     // its debug file (SourceLine.dbg_file)
    main_vfile: i64                           = 0,     // the input's debug file: the predefinitions' lines are at its line 0
    err_at:     u8[>..]                       = [],    // an error's place, nasm's way, and its "... from macro" lines
    err_chain:  u8[>..]                       = [],
    err_msg:    u8[>..]                       = [],    // and its message without goose-asm's "line N: "
    event:      i64                           = -1,    // the listed line the emitted lines belong to
    cur_line:   i64                           = 0,     // the line being read's number, for __?LINE?__
    err:        u8[>..]                       = [],
    file_name:  const u8[:]                   = "",
    format:     const u8[:]                   = "bin",
}

// keep copies text into the store: a view of the copy.
fn keep(p: Pre&, s: const u8[:]) -> const u8[:] {
    let n0 = p.store.len;
    p.store.append(s);
    return p.store[n0..];
}

// emit adds a line to the result.
fn emit(r: PreprocessResult&, text: const u8[:], org: const SourceLine&) {
    if r.lines.len > 0 { r.text.push('\n'); }
    r.text.append(text);
    r.lines.push(org);
}

// where_text names a line of a file in an error: "line N" or "FILE line N".
fn where_text(r: const PreprocessResult&, file: i64, i: i64) -> u8[>..] {
    if file == 0 { return str("line ", i + 1); }
    return str(source_file(r, file), " line ", i + 1);
}

// pp_fail records an error at a line and reports false.
// pp_warn records a warning, unless nasm's pp_suppress_error would drop it:
// in a skipped branch, or (precond, for %else and the rest, which belong to
// the branch before) in one skipped to its %endif.
fn pp_warn(p: const Pre&, r: PreprocessResult&, org: const SourceLine&, text: const u8[:], precond: bool) {
    if p.silent && !p.cur_pre { return; }
    if p.cond.len > 0 {
        if precond { if p.cond[p.cond.len - 1].state == COND_NEVER { return; } }
        else if !emitting(p) { return; }
    }
    let a = r.warn_text.len;
    r.warn_text.append(text);
    r.warns.push(PreWarn { event: p.event, line: r.lines.len, file: org.file, lineno: org.line + 1, at: a, end: r.warn_text.len,
                           top_file: org.top_file, top_line: org.top_line, chain_at: org.chain_at, chain_n: org.chain_n });
}

// pragma_line is the assembler's directive a %pragma stands for: the
// symbol prefixes and suffixes, for the output (or its format by name),
// "[gprefix _]"; Mach-O's subsections_via_symbols, no_dead_strip and
// build_version, for the output, macho or macho64 in a Mach-O object; else
// "" (nothing).
fn pragma_line(p: const Pre&, rest0: const u8[:]) -> u8[>..] {
    let rest = trim_space(rest0);
    var i = 0;
    while i < rest.len && rest[i] != ' ' && rest[i] != '\t' { i++; }
    let fac = rest[..i];
    let after = trim_space(rest[i..]);
    var j = 0;
    while j < after.len && after[j] != ' ' && after[j] != '\t' { j++; }
    let dir = after[..j];
    let macho = p.format == "macho64";
    let ok_fac = equal_fold(fac, "output") || equal_fold(fac, p.format) || (p.format == "elf64" && equal_fold(fac, "elf")) ||
                 (macho && equal_fold(fac, "macho"));
    let mangle = equal_fold(dir, "prefix") || equal_fold(dir, "gprefix") || equal_fold(dir, "suffix") ||
                 equal_fold(dir, "gsuffix") || equal_fold(dir, "postfix") || equal_fold(dir, "gpostfix") ||
                 equal_fold(dir, "lprefix") || equal_fold(dir, "lsuffix") || equal_fold(dir, "lpostfix");
    let mdir = macho && (equal_fold(dir, "subsections_via_symbols") || equal_fold(dir, "no_dead_strip") || dir == "build_version");
    if !ok_fac || (!mangle && !mdir) { return str(""); }
    let arg = trim_space(after[j..]);
    if arg.len == 0 { return str("[", dir, "]"); }
    return str("[", dir, " ", arg, "]");
}

// macho_listed_call adds to the listing what nasm lists of a call of
// build_version, Mach-O's one standard macro not .nolist: its line, a
// level down, as nasm keeps it (line 0, as the standard macros have none).
fn macho_listed_call(p: Pre&, r: PreprocessResult&, line: const u8[:], org: const SourceLine&) {
    if p.silent || p.format != "macho64" { return; }
    var i = 0;
    while i < line.len && (line[i] == ' ' || line[i] == '\t') { i++; }
    var e = i;
    while e < line.len && is_id_char(line[e]) { e++; }
    if e - i != 13 || !equal_fold(line[i..e], "build_version") { return; }
    var params: const u8[:][>..] = [];
    mmac_params(strip_pp_comment(line[e..]), params, -1);
    if params.len < 3 { return; }
    var level = org.depth + 1;
    for &s in p.src {
        if s.kind == SRC_FILE { continue; }
        if s.nolist { return; }
        level++;
    }
    let at = r.event_text.len;
    r.event_text.append("%pragma __?OUTPUT_FORMAT?__ %? %1,%2,%3");
    r.events.push(ListEvent { lineno: 0, level: level, text_at: at, text_end: r.event_text.len });
    p.event = r.events.len - 1;
}

// check_open_quote warns of a string a line does not close, as nasm's
// tokenizer does.
fn check_open_quote(p: const Pre&, r: PreprocessResult&, raw: const u8[:], org: const SourceLine&) {
    let q = open_quote(raw);
    if q != 0 { pp_warn(p, r, org, str("unterminated string (missing `", [q][..], "') [-w+pp-open-string]"), false); }
}

// open_quote is the quote that opens a string a line does not close, 0 for
// none.
fn open_quote(s: const u8[:]) -> u8 {
    var i = 0;
    while i < s.len {
        let k, e = pp_token(s, i);
        if k == PT_COMMENT { return 0; }
        if k == PT_STR && quote_end(s, i) >= s.len { return s[i]; }
        if e <= i { return 0; }
        i = e;
    }
    return 0;
}

fn pp_fail(p: Pre&, r: const PreprocessResult&, org: const SourceLine&, msg: const u8[:]) -> bool {
    var m: u8[>..] = [];
    format(m, where_text(r, org.file, org.line), ": ", msg);
    p.err.clear();
    p.err.append(m);
    p.err_at.clear();
    where_nasm(p.err_at, r, org.top_file, org.top_line);
    p.err_chain.clear();
    chain_text(p.err_chain, r, org.chain_at, org.chain_n);
    p.err_msg.clear();
    p.err_msg.append(msg);
    return false;
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

// The kinds of preprocessor token: the end, blanks, a name, a number, a
// string (to the end of the line if unterminated), a comment (to the end
// of the line), a %-token, and anything else (a byte).
let PT_END = 0;
let PT_SPACE = 1;
let PT_ID = 2;
let PT_NUM = 3;
let PT_STR = 4;
let PT_COMMENT = 5;
let PT_PCT = 6;
let PT_OTHER = 7;

fn pp_blank(c: u8) -> bool { c == ' ' || c == '\t' || c == '\r' || c == 12 || c == 11 }

// pp_token is the kind and end of the token at s[i].
fn pp_token(s: const u8[:], i: i64) -> i64, i64 {
    if i >= s.len { return PT_END, i; }
    let c = s[i];
    if pp_blank(c) {
        var j = i + 1;
        while j < s.len && pp_blank(s[j]) { j++; }
        return PT_SPACE, j;
    }
    if c == ';' { return PT_COMMENT, s.len; }
    if c == '\'' || c == '"' || c == '`' {
        let e = quote_end(s, i);
        return PT_STR, if e >= s.len { s.len } else { e + 1 };
    }
    if c == '%' { return PT_PCT, pct_end(s, i); }
    if c == '$' && i + 1 < s.len && is_id_char(s[i + 1]) && !(s[i + 1] >= '0' && s[i + 1] <= '9') {
        // $name: a name, even a keyword's.
        var j = i + 1;
        while j < s.len && is_id_char(s[j]) { j++; }
        return PT_ID, j;
    }
    if is_id_start(c) {
        var j = i + 1;
        while j < s.len && is_id_char(s[j]) { j++; }
        return PT_ID, j;
    }
    if (c >= '0' && c <= '9') || (c == '$' && i + 1 < s.len && s[i + 1] >= '0' && s[i + 1] <= '9') {
        var j = i + 1;
        while j < s.len && (is_num_char(s[j]) || s[j] == '.' ||
              ((s[j] == '+' || s[j] == '-') && (s[j - 1] == 'e' || s[j - 1] == 'E' || s[j - 1] == 'p' || s[j - 1] == 'P'))) {
            j++;
        }
        return PT_NUM, j;
    }
    return PT_OTHER, i + 1;
}

// pct_end is the end of the %-token at s[i]: %name, %%name, %$name,
// %$$name, %1, %+1, %-1, %00, %{...}, %[...], %?, %??, %+, %% or %.
fn pct_end(s: const u8[:], i: i64) -> i64 {
    var j = i + 1;
    if j >= s.len { return j; }
    let c = s[j];
    if c == '{' || c == '[' {
        let close: u8 = if c == '{' { '}' } else { ']' };
        var depth = 0;
        while j < s.len {
            if s[j] == c { depth++; }
            else if s[j] == close {
                depth--;
                if depth == 0 { return j + 1; }
            } else if s[j] == '\'' || s[j] == '"' || s[j] == '`' {
                j = quote_end(s, j);
            }
            j++;
        }
        return s.len;
    }
    if c >= '0' && c <= '9' {
        while j < s.len && s[j] >= '0' && s[j] <= '9' { j++; }
        return j;
    }
    if (c == '+' || c == '-') && j + 1 < s.len && s[j + 1] >= '0' && s[j + 1] <= '9' {
        j++;
        while j < s.len && s[j] >= '0' && s[j] <= '9' { j++; }
        return j;
    }
    if c == '+' { return j + 1; }
    if c == '?' {
        if j + 1 < s.len && s[j + 1] == '?' { return j + 2; }
        return j + 1;
    }
    if c == '%' {
        // %%name: a macro's local label; %% alone: the operator.
        if j + 1 < s.len && is_id_char(s[j + 1]) {
            j += 2;
            while j < s.len && is_id_char(s[j]) { j++; }
        } else {
            j++;
        }
        return j;
    }
    if c == '$' {
        while j < s.len && s[j] == '$' { j++; }
        while j < s.len && is_id_char(s[j]) { j++; }
        return j;
    }
    if c == '!' || c == '*' || is_id_start(c) {
        j++;
        while j < s.len && is_id_char(s[j]) { j++; }
        return j;
    }
    return j;
}

// strip_pp_comment is a line without its comment, and without trailing
// blanks.
fn strip_pp_comment(s: const u8[:]) -> const u8[:] {
    var i = 0;
    while i < s.len {
        let k, e = pp_token(s, i);
        if k == PT_COMMENT { return trim_right_set(s[..i], " \t\r"); }
        i = e;
    }
    return trim_right_set(s, " \t\r");
}

// ---------------------------------------------------------------------------
// Directives
// ---------------------------------------------------------------------------

let PD_NONE = 0;
let PD_DEFINE = 1;
let PD_XDEFINE = 2;
let PD_UNDEF = 3;
let PD_ASSIGN = 4;
let PD_DEFSTR = 5;
let PD_STRLEN = 6;
let PD_SUBSTR = 7;
let PD_STRCAT = 8;
let PD_MACRO = 9;
let PD_ENDMACRO = 10;
let PD_UNMACRO = 11;
let PD_ROTATE = 12;
let PD_EXITMACRO = 13;
let PD_REP = 14;
let PD_ENDREP = 15;
let PD_EXITREP = 16;
let PD_INCLUDE = 17;
let PD_PUSH = 18;
let PD_POP = 19;
let PD_REPL = 20;
let PD_ERROR = 21;
let PD_FATAL = 22;
let PD_WARNING = 23;
let PD_IF = 24;      // the %if family: num holds the test
let PD_ELIF = 25;    // the %elif family
let PD_ELSE = 26;
let PD_ENDIF = 27;
let PD_LINE = 28;    // %line
let PD_PRAGMA = 31;  // %pragma
let PD_UNSUPPORTED = 29;
let PD_DEFTOK = 30;

// The tests of the %if family.
let IF_EXPR = 1;
let IF_DEF = 2;
let IF_MACRO = 3;
let IF_CTX = 4;
let IF_IDN = 5;
let IF_IDNI = 6;
let IF_ID = 7;
let IF_NUM = 8;
let IF_STR = 9;
let IF_TOKEN = 10;
let IF_EMPTY = 11;
let IF_ENV = 12;

struct PpDir { word: const u8[:], d: i64, num: i64 }

// The directives (without their %), each with its kind and a number: for a
// define, whether it is case-insensitive (1); for a macro, 1
// case-insensitive, 2 recursive.
let pp_dirs: const PpDir[45] = [
    PpDir { "define", PD_DEFINE, 0 }, PpDir { "idefine", PD_DEFINE, 1 }, PpDir { "xdefine", PD_XDEFINE, 0 },
    PpDir { "ixdefine", PD_XDEFINE, 1 }, PpDir { "undef", PD_UNDEF, 0 }, PpDir { "assign", PD_ASSIGN, 0 },
    PpDir { "iassign", PD_ASSIGN, 1 }, PpDir { "defstr", PD_DEFSTR, 0 }, PpDir { "idefstr", PD_DEFSTR, 1 },
    PpDir { "deftok", PD_DEFTOK, 0 }, PpDir { "ideftok", PD_DEFTOK, 1 },
    PpDir { "strlen", PD_STRLEN, 0 }, PpDir { "substr", PD_SUBSTR, 0 }, PpDir { "strcat", PD_STRCAT, 0 },
    PpDir { "macro", PD_MACRO, 0 }, PpDir { "imacro", PD_MACRO, 1 }, PpDir { "rmacro", PD_MACRO, 2 },
    PpDir { "irmacro", PD_MACRO, 3 }, PpDir { "endmacro", PD_ENDMACRO, 0 }, PpDir { "endm", PD_ENDMACRO, 0 },
    PpDir { "unmacro", PD_UNMACRO, 0 }, PpDir { "unimacro", PD_UNMACRO, 1 }, PpDir { "rotate", PD_ROTATE, 0 },
    PpDir { "exitmacro", PD_EXITMACRO, 0 }, PpDir { "rep", PD_REP, 0 }, PpDir { "endrep", PD_ENDREP, 0 },
    PpDir { "exitrep", PD_EXITREP, 0 }, PpDir { "include", PD_INCLUDE, 0 }, PpDir { "push", PD_PUSH, 0 },
    PpDir { "pop", PD_POP, 0 }, PpDir { "repl", PD_REPL, 0 }, PpDir { "error", PD_ERROR, 0 },
    PpDir { "fatal", PD_FATAL, 0 }, PpDir { "warning", PD_WARNING, 0 }, PpDir { "else", PD_ELSE, 0 },
    PpDir { "endif", PD_ENDIF, 0 }, PpDir { "line", PD_LINE, 0 }, PpDir { "pragma", PD_PRAGMA, 0 },
    PpDir { "use", PD_UNSUPPORTED, 0 }, PpDir { "local", PD_UNSUPPORTED, 0 }, PpDir { "arg", PD_UNSUPPORTED, 0 },
    PpDir { "stacksize", PD_UNSUPPORTED, 0 }, PpDir { "clear", PD_UNSUPPORTED, 0 },
    PpDir { "defalias", PD_UNSUPPORTED, 0 }, PpDir { "undefalias", PD_UNSUPPORTED, 0 },
];

// The %if family's tests by name (after "if", "ifn", "elif" or "elifn").
struct PpIf { word: const u8[:], test: i64 }

let pp_ifs: const PpIf[12] = [
    PpIf { "", IF_EXPR }, PpIf { "def", IF_DEF }, PpIf { "macro", IF_MACRO }, PpIf { "ctx", IF_CTX },
    PpIf { "idn", IF_IDN }, PpIf { "idni", IF_IDNI }, PpIf { "id", IF_ID }, PpIf { "num", IF_NUM },
    PpIf { "str", IF_STR }, PpIf { "token", IF_TOKEN }, PpIf { "empty", IF_EMPTY }, PpIf { "env", IF_ENV },
];

// if_test is the test an %if or %elif names ("def", "ndef", "num", "nnum",
// ""): positive, negative for an n form, 0 for none.
fn if_test(t: const u8[:]) -> i64 {
    for &f in pp_ifs {
        if f.word == t { return f.test; }
    }
    if t.len > 0 && t[0] == 'n' {
        for &f in pp_ifs {
            if f.word == t[1..] { return -f.test; }
        }
    }
    return 0;
}

// directive_word finds a line's directive: its kind and number (for the %if
// family the test, negated for an n form), the directive as written, and
// the text after it. PD_NONE for a line that is not one.
fn directive_word(line: const u8[:]) -> i64, i64, const u8[:], const u8[:] {
    var i = 0;
    while i < line.len && (line[i] == ' ' || line[i] == '\t') { i++; }
    if i + 1 >= line.len || line[i] != '%' || !is_id_start(line[i + 1]) || line[i + 1] == '?' { return PD_NONE, 0, "", ""; }
    var j = i + 1;
    while j < line.len && is_id_char(line[j]) { j++; }
    let w = line[i + 1..j];
    let kw = line[i..j];
    let rest = line[j..];
    if w.len > 12 { return PD_NONE, 0, "", ""; }
    var low: u8[..12] = [];
    for c in w { low.push(lower_byte(c)); }
    let lw: const u8[:] = low;
    if has_prefix(lw, "elif") {
        let t = if_test(lw[4..]);
        if t != 0 { return PD_ELIF, t, kw, rest; }
        return PD_NONE, 0, "", "";
    }
    if has_prefix(lw, "if") {
        let t = if_test(lw[2..]);
        if t != 0 { return PD_IF, t, kw, rest; }
        return PD_NONE, 0, "", "";
    }
    for &d in pp_dirs {
        if d.word == lw { return d.d, d.num, kw, rest; }
    }
    return PD_NONE, 0, "", "";
}

// ---------------------------------------------------------------------------
// Single-line macros
// ---------------------------------------------------------------------------

// find_smac is the first live definition of a name (exact, then any case),
// or -1.
fn find_smac(p: const Pre&, name: const u8[:]) -> i64 {
    if name.len == 0 || p.sm_first.len == 0 || p.sm_first[name[0] as i64] == 0 { return -1; }
    let k = p.sm_index.get(name);
    if k {
        var i = k;
        while i >= 0 {
            if p.sm[i].live { return i; }
            i = p.sm[i].next;
        }
    }
    if p.sm_iindex.count > 0 && name.len <= 64 {
        var low: u8[..64] = [];
        for c in name { low.push(lower_byte(c)); }
        let k2 = p.sm_iindex.get(low);
        if k2 {
            var i = k2;
            while i >= 0 {
                if p.sm[i].live { return i; }
                i = p.sm[i].next;
            }
        }
    }
    return -1;
}

// define_smac defines a single-line macro, replacing a definition of the
// name with the same count of parameters.
fn define_smac(p: Pre&, name0: const u8[:], params0: const u8[:], nparams: i64, greedy: bool, body0: const u8[:], icase: bool) {
    let name = keep(p, name0);
    let params = keep(p, params0);
    let body = keep(p, body0);
    if p.sm_first.len == 0 { p.sm_first.push_n(0, 256); }
    var key: const u8[:] = name;
    if icase {
        var low: u8[>..] = [];
        for c in name { low.push(lower_byte(c)); }
        key = keep(p, low);
    }
    let head = if icase { p.sm_iindex.get(key) } else { p.sm_index.get(key) };
    var next = -1;
    if head {
        var i = head;
        while i >= 0 {
            let e .= p.sm[i];
            if e.live && e.nparams == nparams {
                e.params = params;
                e.greedy = greedy;
                e.body = body;
                return;
            }
            i = e.next;
        }
        // Another count of parameters: first in the chain.
        next = head;
    }
    p.sm.push(SMac { name: name, params: params, nparams: nparams, greedy: greedy, body: body, icase: icase, next: next, .. });
    let k = p.sm.len - 1;
    if icase { p.sm_iindex.insert(key, k); } else { p.sm_index.insert(key, k); }
    p.sm_first[name[0] as i64] += 1;
    if icase {
        p.sm_first[lower_byte(name[0]) as i64] += 1;
        p.sm_first[upper_byte(name[0]) as i64] += 1;
    }
}

// undef_smac removes every definition of a name.
fn undef_smac(p: Pre&, name: const u8[:]) {
    let k = p.sm_index.get(name);
    if k {
        var i = k;
        while i >= 0 {
            p.sm[i].live = false;
            i = p.sm[i].next;
        }
    }
    if p.sm_iindex.count > 0 && name.len <= 64 {
        var low: u8[..64] = [];
        for c in name { low.push(lower_byte(c)); }
        let k2 = p.sm_iindex.get(low);
        if k2 {
            var i = k2;
            while i >= 0 {
                p.sm[i].live = false;
                i = p.sm[i].next;
            }
        }
    }
}

// smac_defined reports whether a name has a live definition.
fn smac_defined(p: const Pre&, name: const u8[:]) -> bool { find_smac(p, name) >= 0 }

// A Frame is a text being expanded: the line, or a macro's body, and the
// macro whose body it is (not expanded again inside it).
struct Frame { text: const u8[:] = "", pos: i64 = 0, mac: i64 = -1 }

// ctx_name writes the name a %$name (or %$$name ...) stands for in the
// context stack: ..@N.name; false when the stack is not that deep.
fn ctx_name(p: const Pre&, out: u8[>..]&, tok: const u8[:]) -> bool {
    var d = 0;
    var i = 1;
    while i < tok.len && tok[i] == '$' { d++; i++; }
    if d == 0 || d > p.ctx.len { return false; }
    format(out, "..@", p.ctx[p.ctx.len - d].number, ".", tok[i..]);
    return true;
}

// expand_smacs expands the single-line macros of a line into out (which it
// clears), with the context-local names, %+ pastes and %[...] of the line:
// false with p.err on an error (the message only).
fn expand_smacs(p: Pre&, line: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    p.scratch.clear();
    var frames: Frame[>..<] = [];
    frames.push(Frame { text: line, .. });
    var steps = 0;
    var paste = false;   // after %+: blanks are dropped
    while frames.len > 0 {
        let top = frames.len - 1;
        let f = frames[top];
        if f.pos >= f.text.len {
            frames.pop();
            continue;
        }
        let k, e = pp_token(f.text, f.pos);
        let t = f.text[f.pos..e];
        if k == PT_SPACE {
            frames[top].pos = e;
            if !paste { out.append(t); }
            continue;
        }
        paste = false;
        if k == PT_COMMENT {
            frames[top].pos = e;
            out.append(t);
            continue;
        }
        if k == PT_PCT && t == "%+" {
            // Paste: the blanks on either side go.
            frames[top].pos = e;
            while out.len > 0 && (out[out.len - 1] == ' ' || out[out.len - 1] == '\t') { out.pop(); }
            paste = true;
            continue;
        }
        if k == PT_PCT && t.len > 2 && t[1] == '[' {
            // %[...]: its text expanded, pasted where it stands.
            frames[top].pos = e;
            var sub: u8[>..] = [];
            expand_simple(p, t[2..t.len - 1], sub);
            out.append(trim_space(sub));
            continue;
        }
        var mangled: u8[>..] = [];
        let is_ctx = k == PT_PCT && t.len > 2 && t[1] == '$';
        if is_ctx {
            // A context-local name: ..@N.name, which may be a macro's.
            if !ctx_name(p, mangled, t) {
                p.err.clear();
                format(p.err, quoted(t), ": context stack is ", if p.ctx.len == 0 { "empty" } else { "not that deep" });
                return false;
            }
        } else if k != PT_ID {
            frames[top].pos = e;
            out.append(t);
            continue;
        }
        let name: const u8[:] = if is_ctx { mangled[..] } else { t };
        frames[top].pos = e;
        let m = find_smac(p, name);
        if m < 0 && (name == "__LINE__" || name == "__?LINE?__") {
            format(out, p.cur_line + 1);
            continue;
        }
        var disabled = false;
        if m >= 0 {
            for &fr in frames {
                if fr.mac >= 0 && p.sm[fr.mac].name == p.sm[m].name { disabled = true; }
            }
        }
        if m < 0 || disabled {
            out.append(name);
            continue;
        }
        steps++;
        if steps > MAX_SMACRO_STEPS {
            p.err.clear();
            p.err.append("interminable macro recursion");
            return false;
        }
        // A function-like macro takes the arguments that follow its name in
        // this text; without them, the object-like definition (if any).
        var j = e;
        while j < f.text.len && (f.text[j] == ' ' || f.text[j] == '\t') { j++; }
        var chosen = -1;
        if j < f.text.len && f.text[j] == '(' {
            var args: const u8[:][>..] = [];
            let close = smac_args(f.text, j, args);
            if close >= 0 {
                var i = m;
                while i >= 0 {
                    let d = p.sm[i];
                    if d.live && d.nparams >= 0 && (d.nparams == args.len || (d.greedy && args.len >= d.nparams) ||
                       (d.nparams == 0 && args.len == 1 && args[0].len == 0)) {
                        chosen = i;
                        break;
                    }
                    i = d.next;
                }
                if chosen >= 0 {
                    frames[top].pos = close + 1;
                    let body = subst_params(p, chosen, args);
                    frames.push(Frame { text: body, mac: chosen, .. });
                    continue;
                }
            }
        }
        var i = m;
        while i >= 0 {
            if p.sm[i].live && p.sm[i].nparams < 0 {
                chosen = i;
                break;
            }
            i = p.sm[i].next;
        }
        if chosen < 0 {
            out.append(name);
            continue;
        }
        frames.push(Frame { text: p.sm[chosen].body, mac: chosen, .. });
    }
    return true;
}

// expand_simple expands a text's single-line macros, for %[...]: one level
// of it.
fn expand_simple(p: const Pre&, line: const u8[:], out: u8[>..]&) {
    out.clear();
    var i = 0;
    while i < line.len {
        let k, e = pp_token(line, i);
        let t = line[i..e];
        i = e;
        var mangled: u8[>..] = [];
        let is_ctx = k == PT_PCT && t.len > 2 && t[1] == '$';
        if is_ctx {
            if !ctx_name(p, mangled, t) { out.append(t); continue; }
        } else if k != PT_ID {
            out.append(t);
            continue;
        }
        let name: const u8[:] = if is_ctx { mangled[..] } else { t };
        let m = find_smac(p, name);
        if m >= 0 && p.sm[m].nparams < 0 { out.append(p.sm[m].body); } else { out.append(name); }
    }
}

// smac_args reads the arguments of a function-like macro's call, from the
// '(' at s[open]: the index of its ')' (-1 for none), the arguments in
// args (trimmed; braces around one stripped).
fn smac_args(s: const u8[:], open: i64, args: const u8[:][>..]&) -> i64 {
    var depth = 0;
    var start = open + 1;
    var i = open;
    while i < s.len {
        let c = s[i];
        if c == '\'' || c == '"' || c == '`' {
            i = quote_end(s, i) + 1;
            continue;
        }
        if c == '{' && depth == 1 {
            // A braced argument: its commas are its own.
            var bd = 0;
            while i < s.len {
                if s[i] == '{' { bd++; } else if s[i] == '}' { bd--; if bd == 0 { break; } }
                i++;
            }
            i++;
            continue;
        }
        if c == '(' { depth++; }
        else if c == ')' {
            depth--;
            if depth == 0 {
                args.push(unbrace(trim_space(s[start..i])));
                return i;
            }
        } else if c == ',' && depth == 1 {
            args.push(unbrace(trim_space(s[start..i])));
            start = i + 1;
        }
        i++;
    }
    return -1;
}

// unbrace is an argument without the braces around it.
fn unbrace(s: const u8[:]) -> const u8[:] {
    if s.len >= 2 && s[0] == '{' && s[s.len - 1] == '}' { return trim_space(s[1..s.len - 1]); }
    return s;
}

// subst_params is function-like macro m's body with its parameters
// replaced by the arguments, in the line's scratch store.
fn subst_params(p: Pre&, m: i64, args: const u8[:][:]) -> const u8[:] {
    let d = p.sm[m];
    var out: u8[>..] = [];
    var names: const u8[:][>..] = [];
    for part in split(d.params, ',') { names.push(trim_space(part)); }
    var i = 0;
    while i < d.body.len {
        let k, e = pp_token(d.body, i);
        let t = d.body[i..e];
        i = e;
        if k == PT_ID {
            var found = -1;
            for n, x in names { if n == t { found = x; } }
            if found >= 0 {
                if d.greedy && found == names.len - 1 {
                    // The rest of the arguments, with their commas.
                    for a, x in args[min(found, args.len)..] {
                        if x > 0 { out.push(','); }
                        out.append(a);
                    }
                } else if found < args.len {
                    out.append(args[found]);
                }
                continue;
            }
        }
        out.append(t);
    }
    let n0 = p.scratch.len;
    p.scratch.append(out);
    return p.scratch[n0..];
}

// ---------------------------------------------------------------------------
// Multi-line macros
// ---------------------------------------------------------------------------

// find_mmac is the definition of a name that takes n parameters, or -1;
// any count when n is -1.
fn find_mmac(p: const Pre&, name: const u8[:], n: i64) -> i64 {
    if p.mm.len == 0 { return -1; }
    let k = p.mm_index.get(name);
    if k {
        let f = mmac_for(p, k, n);
        if f >= 0 { return f; }
    }
    if p.mm_iindex.count > 0 && name.len <= 64 {
        var low: u8[..64] = [];
        for c in name { low.push(lower_byte(c)); }
        let k2 = p.mm_iindex.get(low);
        if k2 { return mmac_for(p, k2, n); }
    }
    return -1;
}

fn mmac_for(p: const Pre&, head: i64, n: i64) -> i64 {
    var i = head;
    while i >= 0 {
        let m = p.mm[i];
        if m.live && (n < 0 || (n >= m.min && (m.max < 0 || n <= m.max)) || (m.greedy && n >= m.min)) {
            return i;
        }
        i = m.next;
    }
    return -1;
}

// mmac_params splits a macro call's operands into parameters: commas
// separate them, a braced one keeps its commas, and from parameter
// greedy_at on (-1 for none) one parameter takes the rest of the line.
fn mmac_params(s: const u8[:], params: const u8[:][>..]&, greedy_at: i64) {
    let t = trim_space(s);
    if t.len == 0 { return; }
    var start = 0;
    var i = 0;
    loop {
        if greedy_at >= 0 && params.len == greedy_at {
            params.push(trim_space(t[start..]));
            return;
        }
        // A braced parameter.
        var j = start;
        while j < t.len && (t[j] == ' ' || t[j] == '\t') { j++; }
        if j < t.len && t[j] == '{' {
            var bd = 0;
            var k = j;
            while k < t.len {
                if t[k] == '{' { bd++; } else if t[k] == '}' { bd--; if bd == 0 { break; } }
                k++;
            }
            params.push(t[j + 1..min(k, t.len)]);
            k++;
            while k < t.len && t[k] != ',' { k++; }
            if k >= t.len { return; }
            start = k + 1;
            continue;
        }
        // To the next comma outside strings and parentheses.
        i = start;
        var depth = 0;
        while i < t.len {
            let c = t[i];
            if c == '\'' || c == '"' || c == '`' {
                i = quote_end(t, i) + 1;
                continue;
            }
            if c == '(' { depth++; } else if c == ')' { depth--; }
            else if c == ',' && depth <= 0 { break; }
            i++;
        }
        params.push(trim_space(t[start..min(i, t.len)]));
        if i >= t.len { return; }
        start = i + 1;
    }
}

// The condition codes and their inverses, for %+n and %-n.
let cc_names: const u8[:][30] = ["o", "no", "b", "c", "nae", "nb", "nc", "ae", "e", "z", "ne", "nz", "be", "na", "nbe",
    "a", "s", "ns", "p", "pe", "np", "po", "l", "nge", "nl", "ge", "le", "ng", "nle", "g"];
let cc_inverse: const u8[:][30] = ["no", "o", "nb", "nc", "ae", "b", "c", "nae", "ne", "nz", "e", "z", "nbe", "a", "be",
    "na", "ns", "s", "np", "po", "p", "pe", "nl", "ge", "l", "nge", "nle", "g", "le", "ng"];

// mac_param is parameter n (1-based, rotated) of a macro call, "" past the
// last.
fn mac_param(p: const Pre&, s: const Src&, n: i64) -> const u8[:] {
    if n < 1 || n > s.nparams { return ""; }
    let i = (n - 1 + s.rotate) % s.nparams;
    return p.views[s.params_at + i];
}

// expand_mparams writes a macro body's line with the call's parameters in
// it: %1 %{1} %+1 %-1 %0 %00 %%name %? %??.
fn expand_mparams(p: const Pre&, s: const Src&, line: const u8[:], out: u8[>..]&) {
    out.clear();
    var i = 0;
    while i < line.len {
        let k, e = pp_token(line, i);
        let t = line[i..e];
        i = e;
        if k != PT_PCT || t.len < 2 {
            out.append(t);
            continue;
        }
        let c = t[1];
        if c >= '0' && c <= '9' {
            if t == "%00" { out.append(s.label); continue; }
            let n, ok = parse_int(t[1..], 10, 64);
            if !ok { out.append(t); continue; }
            if n == 0 { format(out, s.nparams); continue; }
            out.append(mac_param(p, s, n));
            continue;
        }
        if (c == '+' || c == '-') && t.len > 2 {
            let n, ok = parse_int(t[2..], 10, 64);
            if !ok { out.append(t); continue; }
            let v = mac_param(p, s, n);
            if c == '+' { out.append(v); continue; }
            var found = -1;
            for cn, x in cc_names { if equal_fold(cn, v) { found = x; } }
            if found >= 0 { out.append(cc_inverse[found]); } else { out.append(v); }
            continue;
        }
        if c == '{' && t.len > 3 {
            let inner = trim_space(t[2..t.len - 1]);
            let n, ok = parse_int(inner, 10, 64);
            if ok {
                if n == 0 { format(out, s.nparams); } else if n > 0 { out.append(mac_param(p, s, n)); }
                else { out.append(mac_param(p, s, s.nparams + 1 + n)); }
                continue;
            }
            out.append(t);
            continue;
        }
        if c == '%' && t.len > 2 {
            format(out, "..@", s.unique, ".", t[2..]);
            continue;
        }
        if t == "%?" { out.append(s.mname); continue; }
        if t == "%??" { out.append(if s.mac >= 0 { p.mm[s.mac].name } else { s.mname }); continue; }
        out.append(t);
    }
}

// ---------------------------------------------------------------------------
// The lines
// ---------------------------------------------------------------------------

// emitting reports whether the open conditionals take this line.
fn emitting(p: const Pre&) -> bool {
    for &c in p.cond {
        if c.state != COND_IF_TRUE && c.state != COND_ELSE_TRUE { return false; }
    }
    return true;
}

// line_class sorts the bytes next_line looks for as it reads a file's line:
// its end (a line feed, a carriage return, a NUL or a ^Z, as nasm's
// line_from_file ends a line), '%' and the quotes.
let LC_NL = 1;
let LC_PCT = 2;
let LC_QUOTE = 4;
var line_class: u8[256];
var line_class_ready: bool = false;

// next_line reads the next line into line, and where it came from into
// org: false when every source is done.
fn next_line(p: Pre&, r: PreprocessResult&, line: u8[>..]&, org: SourceLine&) -> bool {
    loop {
        if p.src.len == 0 { return false; }
        let k = p.src.len - 1;
        let kind = p.src[k].kind;
        p.cur_mac = -1;
        if p.silent {
            p.cur_pre = false;
            for &s in p.src { if s.pre { p.cur_pre = true; } }
        }
        if kind == SRC_FILE {
            // The end: past the last line's end (nothing after its
            // terminator, as nasm reads no line where only the file's end
            // is left).
            if p.src[k].pos >= p.src[k].text.len {
                p.src.pop();
                continue;
            }
            let s .= p.src[k];
            line.clear();
            // nasm's line number (where.lineno), which %line may have
            // changed: the line before's, the lines joined to it and the
            // step.
            s.vline = int32(s.vline + s.vskip + s.vinc);
            s.vskip = 0;
            org = SourceLine { file: s.file, line: s.line, included_at: s.included_at, depth: s.depth, level: 0,
                               dbg_file: s.vname, dbg_line: s.vline, .. };
            if p.silent {
                // The predefinitions' lines (and a pre-included file's),
                // which nasm puts at the input's line 0.
                org.dbg_file = p.main_vfile;
                org.dbg_line = 0;
            }
            org.top_file = org.dbg_file;
            org.top_line = org.dbg_line;
            p.cur_file = true;
            p.cur_lineno = s.vline;
            p.cur_vfile = s.vname;
            if !line_class_ready {
                line_class['\n'] = LC_NL;
                line_class['\r'] = LC_NL;
                line_class[0] = LC_NL;
                line_class[0x1A] = LC_NL;
                line_class['%'] = LC_PCT;
                line_class['\''] = LC_QUOTE;
                line_class['"'] = LC_QUOTE;
                line_class['`'] = LC_QUOTE;
                line_class_ready = true;
            }
            var flags: i64 = 0;
            // A line, and the lines a backslash at its end joins to it.
            loop {
                var end = s.pos;
                while end < s.text.len {
                    let c = line_class[s.text[end]];
                    if c != 0 {
                        if c == LC_NL { break; }
                        flags |= c;
                    }
                    end++;
                }
                // The line ends at a line feed, a carriage return (a line
                // feed after it is part of the end), a NUL, a ^Z or the
                // text's end; a backslash just before a carriage return or
                // a line feed joins the next line to it, as nasm's
                // line_from_file reads lines.
                let l = s.text[s.pos..end];
                let term = if end < s.text.len { s.text[end] as i64 } else { -1 };
                var next = end + 1;
                if term == '\r' && next < s.text.len && s.text[next] == '\n' { next++; }
                s.pos = next;
                s.line++;
                if l.len > 0 && l[l.len - 1] == '\\' && (term == '\n' || term == '\r') {
                    line.append(l[..l.len - 1]);
                    s.vskip += s.vinc;
                    continue;
                }
                line.append(l);
                break;
            }
            p.line_flags = flags;
            return true;
        }
        let s = p.src[k];
        if s.pos >= s.count {
            if kind == SRC_REP && s.reps > 0 {
                p.src[k].reps = s.reps - 1;
                p.src[k].pos = 0;
                continue;
            }
            if kind == SRC_MACRO && s.mac >= 0 { p.mm[s.mac].running--; }
            pop_src(p);
            continue;
        }
        let body = p.views[s.first + s.pos];
        p.cur_file = false;
        p.cur_lineno = p.view_line[s.first + s.pos];
        p.src[k].pos = s.pos + 1;
        org = s.org;
        org.level = s.level;
        // Debug information puts the line where its body was written, but
        // in a .nolist macro, where nasm keeps the call's place.
        org.dbg_file = p.view_file[s.first + s.pos];
        org.dbg_line = p.cur_lineno;
        for &q in p.src {
            if q.kind != SRC_FILE && q.noline {
                org.dbg_file = q.org.dbg_file;
                org.dbg_line = q.org.dbg_line;
                break;
            }
        }
        if p.silent {
            org.dbg_file = p.main_vfile;
            org.dbg_line = 0;
        }
        p.cur_vfile = org.dbg_file;
        // nasm's errors put the line where the line of a file that called
        // its macro is (the call's, inherited), or, outside any macro and
        // .nolist, where it is itself (a %rep's body line); and write a
        // "... from macro" line for each macro level, outermost first, at
        // the line of its body the next level (or the line) came from.
        var macros = 0;
        var noline = false;
        for &q in p.src {
            if q.kind == SRC_MACRO && !q.noline { macros++; }
            if q.kind != SRC_FILE && q.noline { noline = true; }
        }
        if macros == 0 && !noline {
            org.top_file = org.dbg_file;
            org.top_line = org.dbg_line;
        }
        org.chain_at = r.chains.len;
        org.chain_n = 0;
        if macros > 0 {
            var last = -1;
            for &q, qi in p.src {
                if q.kind != SRC_MACRO || q.noline { continue; }
                if last >= 0 { pp_chain_push(r, p.src[last].mname, q.org.dbg_file, q.org.dbg_line); }
                last = qi;
            }
            pp_chain_push(r, p.src[last].mname, org.dbg_file, org.dbg_line);
            org.chain_n = r.chains.len - org.chain_at;
        }
        line.clear();
        line.append(body);
        // The macro whose parameters the line may name: the innermost.
        var m = k;
        while m >= 0 && p.src[m].kind == SRC_REP { m--; }
        if m >= 0 && p.src[m].kind == SRC_MACRO { p.cur_mac = m; }
        return true;
    }
}

// pp_chain_push adds a "... from macro" line to a result.
fn pp_chain_push(r: PreprocessResult&, name: const u8[:], file: i64, line: i64) {
    let a = r.chain_names.len;
    r.chain_names.append(name);
    r.chains.push(MacChain { name_at: a, name_end: r.chain_names.len, file: file, line: line });
}

// pop_src ends the expansion on top: the conditionals it left open end
// with it.
fn pop_src(p: Pre&) {
    let s = p.src.pop();
    if s.kind != SRC_FILE && p.cond.len > s.cond_base { p.cond.resize(s.cond_base); }
}

// expansion_level is how deep in expansions the next line is made.
fn expansion_level(p: const Pre&) -> i64 {
    var n = 0;
    for &s in p.src { if s.kind != SRC_FILE { n++; } }
    return n;
}

// run processes every line of the sources: false with p.err on an error.
fn run<R>(p: Pre&, r: PreprocessResult&) -> bool {
    var line: u8[>..] = [];
    var org = SourceLine { .. };
    while next_line(p, r, line, org) {
        if !process_line(p, r, line, org, R) { return false; }
    }
    return true;
}

// put emits a line unless the preprocessor is silent.
fn put(p: Pre&, r: PreprocessResult&, text: const u8[:], org: const SourceLine&) {
    if p.silent {
        // A pre-included file's line is assembled; nasm lists its bytes
        // under a line 0 with no text.
        if !p.cur_pre { return; }
        if r.events.len == 0 {
            r.events.push(ListEvent { lineno: 0, level: 0, text_at: -1, text_end: -1 });
            p.event = 0;
        }
    }
    var o = org;
    o.event = p.event;
    emit(r, text, o);
}

// list_event records the line being read as a listing shows it, when one
// does.
fn list_event(p: Pre&, r: PreprocessResult&, raw: const u8[:], org: const SourceLine&) {
    if p.silent { return; }
    var level = org.depth;
    var listed = true;
    for &s in p.src {
        if s.kind == SRC_FILE { continue; }
        if s.nolist { listed = false; }
        level++;
    }
    if !p.cur_file && !listed {
        // Not shown (.nolist): its bytes go with the last line shown, as
        // nasm's do. (An expansion's line in a false %if is shown.)
        return;
    }
    let at = r.event_text.len;
    if p.cur_file {
        r.event_text.append(raw);
    } else {
        // An expansion's line as nasm keeps it, tokenized: each run of
        // blanks one space.
        var i = 0;
        while i < raw.len {
            let k, e = pp_token(raw, i);
            if k == PT_SPACE { r.event_text.push(' '); } else { r.event_text.append(raw[i..e]); }
            i = e;
        }
    }
    r.events.push(ListEvent { lineno: p.cur_lineno, level: level, text_at: at, text_end: r.event_text.len });
    p.event = r.events.len - 1;
}

// line_directive_of reports whether a line is a line directive as nasm's
// do_directive finds one: a '#' in the first column (a cpp line marker,
// "# 12 \"x.c\""), or %line (in any case) as its first token (so not
// "%line5" or "%line.x", one token in nasm's eyes); with the directive's
// name as written and the text after it.
fn line_directive_of(raw: const u8[:]) -> bool, const u8[:], const u8[:] {
    if raw[0] == '#' { return true, raw[..1], raw[1..]; }
    var i = 0;
    while i < raw.len && pp_space(raw[i]) { i++; }
    if raw.len - i < 5 || raw[i] != '%' || !equal_fold(raw[i + 1..i + 5], "line") { return false, "", ""; }
    if raw.len > i + 5 && is_id_char(raw[i + 5]) { return false, "", ""; }
    return true, raw[i..i + 5], raw[i + 5..];
}

// pp_space is nasm's blank (nasm_isspace): a space, a tab, a vertical tab,
// a form feed or a carriage return.
fn pp_space(c: u8) -> bool { c == ' ' || c == '\t' || c == 0x0B || c == 0x0C || c == '\r' }

// unquote_c appends what a string token stands for as nasm reads a cpp line
// marker's file name (nasm_unquote_anystr with STR_C): "..." with C's
// escapes, ending at the first quote no backslash escapes ("a\"" is
// a"); '...' as it is; `...` not a string at all, the token itself.
fn unquote_c(out: u8[>..]&, tok: const u8[:]) {
    if tok[0] == '`' {
        out.append(tok);
        return;
    }
    if tok[0] != '"' {
        unquote(out, tok);
        return;
    }
    var j = 1;
    while j < tok.len && tok[j] != '"' { j += if tok[j] == '\\' { 2 } else { 1 }; }
    if j > tok.len { j = tok.len; }
    var lit: u8[>..] = [];
    lit.push('`');
    lit.append(tok[1..j]);
    lit.push('`');
    unquote(out, lit);
}

// pp_number_token reads a number token at s[i] (a digit or '$') as nasm's
// tokenizer does: its end, and 1 for a number, 2 for a floating-point one
// ("5.0", "5e3", "5file"), 3 for "$" alone.
fn pp_number_token(s: const u8[:], i: i64) -> i64, i64 {
    var p = i;
    var is_hex = false;
    var is_float = false;
    var has_e = false;
    if s[p] == '$' {
        p++;
        is_hex = true;
    }
    loop {
        if p >= s.len { break; }
        let c = s[p];
        p++;
        if !is_hex && (c == 'e' || c == 'E') {
            has_e = true;
            if p < s.len && (s[p] == '+' || s[p] == '-') {
                p++;
                is_float = true;
            }
        } else if c == 'H' || c == 'h' || c == 'X' || c == 'x' {
            is_hex = true;
        } else if c == 'P' || c == 'p' {
            is_float = true;
            if p < s.len && (s[p] == '+' || s[p] == '-') { p++; }
        } else if is_wordc(c) {
        } else if c == '.' {
            var r = p;
            while r < s.len && s[r] == '_' { r++; }
            let d = if r < s.len { s[r] } else { 0 as u8 };
            let hexd = (d >= '0' && d <= '9') || (d >= 'a' && d <= 'f') || (d >= 'A' && d <= 'F');
            if (d >= '0' && d <= '9') || (is_hex && hexd) || (!is_hex && (d == 'e' || d == 'E')) || d == 'p' || d == 'P' {
                p = r;
                is_float = true;
            } else {
                p--;
                break;
            }
        } else {
            p--;
            break;
        }
    }
    if p == i + 1 && s[i] == '$' { return p, 3; }
    if has_e && !is_hex { is_float = true; }
    return p, if is_float { 2 } else { 1 };
}

// int32 is v wrapped to 32 bits, as nasm keeps line numbers.
fn int32(v: i64) -> i64 {
    let w = v & 0xFFFFFFFF;
    return if w >= 0x80000000 { w - 0x100000000 } else { w };
}

// line_directive renumbers the file being read, as nasm's line_directive
// does: "NUMBER[+STEP|-STEP] [NAME]", NAME a string (anything after it
// ignored) or the rest of the line as its tokens make it; the next line is
// NUMBER + STEP (STEP 1 where none is given, 0 for a run of lines at
// NUMBER). nasm's tokens decide what it takes: a number, then at once (no
// blank) a sign and a number; anything else is an error, as nasm's ("`%line'
// expects a line number", "... a line increment"), and false.
fn line_directive(p: Pre&, r: PreprocessResult&, org: const SourceLine&, dname: const u8[:], args: const u8[:]) -> bool {
    var k = p.src.len - 1;
    while k >= 0 && p.src[k].kind != SRC_FILE { k--; }
    if k < 0 { return true; }
    // (In a skipped branch nasm drops a preprocessor's errors: a line nasm
    // would refuse does nothing there.)
    let quiet = p.cond.len > 0 && !emitting(p);
    let a = strip_pp_comment(args);
    var i = 0;
    while i < a.len && pp_space(a[i]) { i++; }
    if i >= a.len || !((a[i] >= '0' && a[i] <= '9') || a[i] == '$') {
        // (A '#' line that is no line marker, cpp's "#line" aside, is
        // often another assembler's comment: the hint the assembler gives
        // one elsewhere.)
        if quiet { return true; }
        if dname == "#" && !(a.len - i >= 4 && equal_fold(a[i..i + 4], "line")) {
            return pp_fail(p, r, org, "`#' expects a line number (\"#\" starts a comment in GNU as/C, not in nasm — use ';')");
        }
        return pp_fail(p, r, org, str("`", dname, "' expects a line number"));
    }
    let e, kind = pp_number_token(a, i);
    if kind != 1 { return quiet || pp_fail(p, r, org, str("`", dname, "' expects a line number")); }
    let nt = a[i..e];
    if number_overflows(nt) { pp_warn(p, r, org, str("numeric constant ", nt, " does not fit in 64 bits [-w+number-overflow]"), false); }
    let n, nok = read_number(nt);
    var step: i64 = 1;
    var j = e;
    if j < a.len && (a[j] == '+' || a[j] == '-') {
        let minus = a[j] == '-';
        j++;
        if j >= a.len || !((a[j] >= '0' && a[j] <= '9') || a[j] == '$') { return quiet || pp_fail(p, r, org, str("`", dname, "' expects a line increment")); }
        let e2, kind2 = pp_number_token(a, j);
        if kind2 != 1 { return quiet || pp_fail(p, r, org, str("`", dname, "' expects a line increment")); }
        let mt = a[j..e2];
        if number_overflows(mt) { pp_warn(p, r, org, str("numeric constant ", mt, " does not fit in 64 bits [-w+number-overflow]"), false); }
        let m, mok = read_number(mt);
        let mv = if mok { m } else { 0 };
        step = if minus { wrap_neg(mv) } else { mv };
        j = e2;
    }
    var q0 = j;
    while q0 < a.len && pp_space(a[q0]) { q0++; }
    var q1 = a.len;
    while q1 > q0 && pp_space(a[q1 - 1]) { q1--; }
    let rest = a[q0..q1];
    if rest.len > 0 {
        var name: u8[>..] = [];
        let c0 = rest[0];
        if (c0 == '\'' || c0 == '"' || c0 == '`') && quote_end(rest, 0) < rest.len {
            // A string: what it stands for (a cpp line marker's with C's
            // escapes), the rest of the line ignored; a control character
            // other than BEL, BS, TAB and ESC in it is an error, as nasm's
            // (in a skipped branch the name ends before it).
            let tok = rest[..quote_end(rest, 0) + 1];
            if dname == "#" { unquote_c(name, tok); } else { unquote(name, tok); }
            var cut = name.len;
            for c, ci in name {
                if c < 32 && c != 7 && c != 8 && c != 9 && c != 27 {
                    cut = ci;
                    break;
                }
            }
            if cut < name.len {
                if !quiet { return pp_fail(p, r, org, "control character in string not allowed here"); }
                while name.len > cut { name.pop(); }
            }
        } else {
            // The rest's tokens as nasm writes them back: a blank run one
            // space, strings (and an unclosed one) as they are written.
            var q = 0;
            while q < rest.len {
                let c = rest[q];
                if pp_space(c) {
                    while q < rest.len && pp_space(rest[q]) { q++; }
                    name.push(' ');
                    continue;
                }
                if c == '\'' || c == '"' || c == '`' {
                    let e = quote_end(rest, q);
                    let stop = if e < rest.len { e + 1 } else { rest.len };
                    name.append(rest[q..stop]);
                    q = stop;
                    continue;
                }
                name.push(c);
                q++;
            }
        }
        p.src[k].vname = debug_file_id(r, name);
    }
    let s .= p.src[k];
    // (nasm's line numbers are ints.)
    s.vline = int32(if nok { n } else { 0 });
    s.vinc = int32(step);
    return true;
}

// process_line deals with one line.
fn process_line<R>(p: Pre&, r: PreprocessResult&, raw: const u8[:], org: const SourceLine&) -> bool {
    p.cur_line = if p.cur_file { p.cur_lineno - 1 } else { org.line };
    list_event(p, r, raw, org);
    // %line (or a line marker, "# 12 \"x.c\"", in the first column), as
    // nasm takes it: at once, whatever the conditionals say and in a body
    // being collected, which does not keep it; in an expansion it does
    // nothing.
    if raw.len > 0 && (raw[0] == '#' || raw[0] == '%' || raw[0] == ' ' || raw[0] == '\t') {
        let ld, dname, lr = line_directive_of(raw);
        if ld {
            // (nasm's tokenizer warns of a string the line does not close
            // first.)
            if p.cur_file && p.line_flags & LC_QUOTE != 0 { check_open_quote(p, r, raw, org); }
            put(p, r, "", org);
            if p.cur_file { return line_directive(p, r, org, dname, lr); }
            return true;
        }
    }
    // (A line read from a file with a string it does not close: nasm's
    // tokenizer warns, in each of the paths below, first.)
    // A body being collected takes the lines up to its end, as they are.
    let fq = p.cur_file && p.line_flags & LC_QUOTE != 0;
    if p.def_kind != DEF_NONE {
        if fq { check_open_quote(p, r, raw, org); }
        return collect_line(p, r, raw, org);
    }
    // A line of a macro's expansion (or of a %rep inside it) names the
    // macro's parameters: in a skipped branch only a conditional's do.
    var mline: u8[>..] = [];
    if p.cur_mac >= 0 {
        let d0, n0, k0, r0 = directive_word(raw);
        if emitting(p) || d0 == PD_IF || d0 == PD_ELIF || d0 == PD_ELSE || d0 == PD_ENDIF {
            let ms = p.src[p.cur_mac];
            expand_mparams(p, ms, raw, mline);
        } else {
            mline.append(raw);
        }
    } else {
        mline.append(raw);
    }
    let line: const u8[:] = mline;
    let d, num, kw, rest = directive_word(line);
    if d == PD_IF || d == PD_ELIF || d == PD_ELSE || d == PD_ENDIF {
        if fq { check_open_quote(p, r, raw, org); }
        let ok = conditional(p, r, d, num, kw, rest, org);
        put(p, r, "", org);
        return ok;
    }
    if !emitting(p) {
        put(p, r, "", org);
        return true;
    }
    if d != PD_NONE {
        if fq { check_open_quote(p, r, raw, org); }
        return directive(p, r, d, num, kw, rest, org, R);
    }
    // An ordinary line: its single-line macros, then a macro's call or a
    // line for the assembler. Outside a macro, a macro's parameter or local
    // label is an error.
    // (A file's line: next_line saw whether it has a '%'.)
    let pct = if p.cur_file { p.line_flags & LC_PCT != 0 } else { index_byte(line, '%') >= 0 };
    if fq { check_open_quote(p, r, raw, org); }
    if p.cur_mac < 0 && pct {
        let bad = macro_token(line);
        if bad.len > 0 { return pp_fail(p, r, org, str("`", bad, "': not in a macro call")); }
    }
    var out: u8[>..] = [];
    if p.sm.len > 0 || pct {
        if !expand_smacs(p, line, out) {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
    } else {
        out.append(line);
    }
    p.expanded += out.len;
    if p.expanded > MAX_EXPANDED { return pp_fail(p, r, org, "the lines make more text than the limit"); }
    if p.mm.len > 0 {
        let called, ok = try_call(p, r, out, org);
        if !ok { return false; }
        if called { return true; }
    }
    track_bits(p, out);
    put(p, r, out, org);
    macho_listed_call(p, r, out, org);
    return true;
}

// A StdMac is one of nasm's standard macros (standard.mac, and an output
// format's: outbin.mac and the rest), which goose-asm assembles as
// directives: its name, its count of parameters (min, max, -1 for no
// limit), the contexts it pushes, and the format it belongs to ("" for
// every one).
struct StdMac { name: const u8[:], min: i64, max: i64, pushes: i64, format: const u8[:] = "" }

let std_macros: const StdMac[35] = [
    StdMac { "section", 1, -1, 0 }, StdMac { "segment", 1, -1, 0 }, StdMac { "sectalign", 1, -1, 0 },
    StdMac { "absolute", 1, -1, 0 }, StdMac { "struc", 1, 2, 1 }, StdMac { "endstruc", 0, 0, 0 },
    StdMac { "istruc", 1, 1, 1 }, StdMac { "at", 1, -1, 0 }, StdMac { "iend", 0, 0, 0 },
    StdMac { "align", 1, -1, 0 }, StdMac { "alignb", 1, -1, 0 }, StdMac { "bits", 1, -1, 0 },
    StdMac { "use16", 0, 0, 0 }, StdMac { "use32", 0, 0, 0 }, StdMac { "use64", 0, 0, 0 },
    StdMac { "extern", 1, -1, 0 }, StdMac { "static", 1, -1, 0 }, StdMac { "global", 1, -1, 0 },
    StdMac { "required", 1, -1, 0 }, StdMac { "common", 1, -1, 0 }, StdMac { "cpu", 1, -1, 0 },
    StdMac { "float", 1, -1, 0 }, StdMac { "default", 1, -1, 0 }, StdMac { "userel", 0, 0, 0 },
    StdMac { "useabs", 0, 0, 0 }, StdMac { "usebnd", 0, 0, 0 }, StdMac { "usenobnd", 0, 0, 0 },
    StdMac { "incbin", 1, -1, 0 }, StdMac { "org", 1, -1, 0, "bin" }, StdMac { "osabi", 1, -1, 0, "elf64" },
    StdMac { "export", 1, -1, 0, "win" }, StdMac { "safeseh", 1, 1, 0, "win" },
    StdMac { "subsections_via_symbols", 0, 0, 0, "macho64" }, StdMac { "no_dead_strip", 1, -1, 0, "macho64" },
    StdMac { "build_version", 3, -1, 0, "macho64" },
];

// sync_unique counts the standard macro calls in the lines emitted since it
// last ran, before unique is taken: counting them only when a macro's call
// or a %push needs the number keeps the work off every other line.
fn sync_unique(p: Pre&, r: const PreprocessResult&) {
    var i = p.std_at;
    while i < r.text.len {
        var e = i;
        while e < r.text.len && r.text[e] != '\n' { e++; }
        if e > i { count_standard_macro(p, r.text[i..e]); }
        i = e + 1;
    }
    p.std_at = r.text.len;
}

// count_standard_macro counts a line that calls one of nasm's standard
// macros as nasm counts it: each call, and each context it pushes, takes a
// number from the one %%local labels and contexts take theirs from, so
// later ..@N names are nasm's.
fn count_standard_macro(p: Pre&, line: const u8[:]) {
    var i = 0;
    while i < line.len && (line[i] == ' ' || line[i] == '\t') { i++; }
    if i < line.len && is_id_start(line[i]) && line[i] != '$' {
        // A word first (the usual line): a standard macro's name only when
        // its first two letters are one's, and the same for a word after
        // it (a label's), which pp_token reads only then.
        std_init();
        var e = i + 1;
        while e < line.len && is_id_char(line[e]) { e++; }
        if e - i >= 2 && std_pair(line[i], line[i + 1]) {
            let m0 = std_macro_of(line[i..e]);
            if m0 >= 0 {
                count_call(p, m0, line[e..]);
                return;
            }
        }
        var j = e;
        while j < line.len && (line[j] == ' ' || line[j] == '\t') { j++; }
        if j < line.len && line[j] == ':' {
            j++;
            while j < line.len && (line[j] == ' ' || line[j] == '\t') { j++; }
        } else if j == e {
            return;
        }
        if j + 1 >= line.len || !std_pair(line[j], line[j + 1]) { return; }
        let k2, e2 = pp_token(line, j);
        if k2 != PT_ID { return; }
        let m2 = std_macro_of(line[j..e2]);
        if m2 >= 0 { count_call(p, m2, line[e2..]); }
        return;
    }
    let k1, e1 = pp_token(line, i);
    if k1 != PT_ID { return; }
    var name = line[i..e1];
    var rest = line[e1..];
    var m = std_macro_of(name);
    if m < 0 {
        // "label: macro args" or "label macro args".
        var j = e1;
        while j < line.len && (line[j] == ' ' || line[j] == '\t') { j++; }
        if j < line.len && line[j] == ':' {
            j++;
            while j < line.len && (line[j] == ' ' || line[j] == '\t') { j++; }
        } else if j == e1 {
            return;
        }
        // (Only a letter some standard macro's name starts with can start
        // one.)
        if j >= line.len { return; }
        let c2 = lower_byte(line[j]);
        if c2 < 'a' || c2 > 'z' || std_lens[c2 - 'a'] == 0 { return; }
        let k2, e2 = pp_token(line, j);
        if k2 != PT_ID { return; }
        name = line[j..e2];
        rest = line[e2..];
        m = std_macro_of(name);
        if m < 0 { return; }
    }
    count_call(p, m, rest);
}

// count_call counts a call of standard macro m with the parameters rest,
// when their count is one it takes.
fn count_call(p: Pre&, m: i64, rest: const u8[:]) {
    let f = std_macros[m].format;
    if f.len > 0 && !(f == p.format || (f == "win" && (p.format == "win32" || p.format == "win64"))) { return; }
    var params: const u8[:][>..] = [];
    mmac_params(strip_pp_comment(rest), params, -1);
    let n = params.len;
    let sm = std_macros[m];
    if n < sm.min || (sm.max >= 0 && n > sm.max) { return; }
    p.unique += 1 + sm.pushes;
}

// std_lens holds, for each first letter, the lengths of the standard
// macros' names that start with it (bit n for length n), and std_pairs
// their first two letters (bit 26a+b), so that most words are turned away
// at once.
var std_lens: u32[26];
var std_pairs: u64[11];
var std_ready: bool = false;

fn std_init() {
    if std_ready { return; }
    for &s in std_macros {
        let a = (lower_byte(s.name[0]) - 'a') as i64;
        let b = (lower_byte(s.name[1]) - 'a') as i64;
        std_lens[a] |= (1 << s.name.len) as! u32;
        let k = a * 26 + b;
        std_pairs[k >> 6] |= (1 as u64) << ((k & 63) as! u64);
    }
    std_ready = true;
}

fn std_pair(c0: u8, c1: u8) -> bool {
    let a = lower_byte(c0);
    let b = lower_byte(c1);
    if a < 'a' || a > 'z' || b < 'a' || b > 'z' { return false; }
    let k = (a - 'a') as i64 * 26 + (b - 'a');
    return (std_pairs[k >> 6] >> ((k & 63) as! u64)) & 1 != 0;
}

fn std_macro_of(name: const u8[:]) -> i64 {
    if name.len < 2 || name.len > 23 { return -1; }
    std_init();
    let c = lower_byte(name[0]);
    if c < 'a' || c > 'z' || (std_lens[c - 'a'] >> name.len) & 1 == 0 { return -1; }
    for &s, k in std_macros {
        if s.name.len == name.len && equal_fold(s.name, name) { return k; }
    }
    return -1;
}

// collect_line adds a line to the body being collected, or ends it.
fn collect_line(p: Pre&, r: PreprocessResult&, line: const u8[:], org: const SourceLine&) -> bool {
    let d, num, kw, rest = directive_word(line);
    {
        if p.def_kind == DEF_MACRO {
            if d == PD_MACRO { p.def_depth++; }
            else if d == PD_ENDMACRO {
                if p.def_depth == 0 {
                    end_macro(p);
                    put(p, r, "", org);
                    return true;
                }
                p.def_depth--;
            }
        } else {
            if d == PD_REP { p.def_depth++; }
            else if d == PD_ENDREP {
                if p.def_depth == 0 {
                    put(p, r, "", org);
                    return end_rep(p, r, org);
                }
                p.def_depth--;
            }
        }
        let kept = keep(p, strip_pp_comment(line));
        p.views.push(kept);
        p.view_line.push(p.cur_lineno);
        p.view_file.push(p.cur_vfile);
        put(p, r, "", org);
        return true;
    }
}

// macro_token is the first token of a line that only a macro's expansion
// gives a meaning (%1, %+1, %-1, %00, %{1}, %%name, %?), "" for none.
fn macro_token(line: const u8[:]) -> const u8[:] {
    var i = 0;
    while i < line.len {
        let k, e = pp_token(line, i);
        if k == PT_COMMENT { return line[line.len..]; }
        if k == PT_PCT && e - i >= 2 {
            let c = line[i + 1];
            if (c >= '0' && c <= '9') || ((c == '+' || c == '-') && e - i > 2) || c == '{' || c == '?' ||
               (c == '%' && e - i > 2) {
                return line[i..e];
            }
        }
        i = e;
    }
    return line[line.len..];
}

// track_sect follows nasm's section, segment and absolute macros, which
// define __?SECT?__ as the directive they make ("[section .data]"), the
// line that returns to the section (a bracketed directive leaves it).
// (recursive: goose keeps it out of the line's loop.)
recursive fn track_sect(p: Pre&, line: const u8[:]) {
    var i = 0;
    while i < line.len && (line[i] == ' ' || line[i] == '\t') { i++; }
    if i >= line.len { return; }
    let c = lower_byte(line[i]);
    if c != 's' && c != 'a' { return; }
    var e = i + 1;
    while e < line.len && is_id_char(line[e]) { e++; }
    let w = line[i..e];
    let kw: const u8[:] = if equal_fold(w, "section") { "section" } else if equal_fold(w, "segment") { "segment" }
                          else if equal_fold(w, "absolute") { "absolute" } else { "" };
    if kw.len == 0 { return; }
    let args = trim_space(strip_pp_comment(line[e..]));
    if args.len == 0 { return; }
    let v = str("[", kw, " ", args, "]");
    define_smac(p, "__?SECT?__", "", -1, false, v, false);
    define_smac(p, "__SECT__", "", -1, false, v, false);
}

// track_bits follows the BITS directives, for __?BITS?__.
fn track_bits(p: Pre&, line: const u8[:]) {
    var s = trim_space(line);
    if s.len > 0 && s[0] == '[' { s = trim_space(s[1..]); }
    if s.len < 5 { return; }
    let c = lower_byte(s[0]);
    // (A line that may be a section, segment or absolute macro's: those
    // define __?SECT?__, out of the line's loop.)
    if (c == 's' || c == 'a') && s.len >= 9 { track_sect(p, line); return; }
    if c != 'b' && c != 'u' { return; }
    var bits = 0;
    if has_prefix_fold(s, "bits") && (s[4] == ' ' || s[4] == '\t') {
        let n = trim_space(s[4..]);
        if has_prefix(n, "16") { bits = 16; } else if has_prefix(n, "32") { bits = 32; } else if has_prefix(n, "64") { bits = 64; }
    } else if has_prefix_fold(s, "use16") { bits = 16; }
    else if has_prefix_fold(s, "use32") { bits = 32; }
    else if has_prefix_fold(s, "use64") { bits = 64; }
    if bits == 0 || bits == p.bits { return; }
    p.bits = bits;
    let v = str(bits);
    define_smac(p, "__?BITS?__", "", -1, false, v, false);
    define_smac(p, "__BITS__", "", -1, false, v, false);
}

// try_call starts a multi-line macro's expansion when the line calls one
// ("name args", or "label: name args"): whether it did, and false (second)
// on an error.
fn try_call(p: Pre&, r: PreprocessResult&, line: const u8[:], org: const SourceLine&) -> bool, bool {
    if expansion_level(p) >= MAX_MACRO_DEPTH { return false, pp_fail(p, r, org, "macro calls nested too deeply"); }
    var i = 0;
    while i < line.len && (line[i] == ' ' || line[i] == '\t') { i++; }
    let k1, e1 = pp_token(line, i);
    if k1 != PT_ID { return false, true; }
    var label = line[0..0];
    var label_text = line[0..0];
    var label_colon = false;
    var name_at = i;
    var name_end = e1;
    var m = find_mmac(p, line[i..e1], -1);
    if m < 0 {
        // "label: name args" or "label name args".
        var j = e1;
        while j < line.len && (line[j] == ' ' || line[j] == '\t') { j++; }
        var colon = false;
        if j < line.len && line[j] == ':' {
            colon = true;
            j++;
            while j < line.len && (line[j] == ' ' || line[j] == '\t') { j++; }
        }
        if !colon && j == e1 { return false, true; }
        let k2, e2 = pp_token(line, j);
        if k2 != PT_ID { return false, true; }
        m = find_mmac(p, line[j..e2], -1);
        if m < 0 { return false, true; }
        label = line[i..e1];
        label_text = line[i..j];
        label_colon = colon;
        name_at = j;
        name_end = e2;
    }
    let name = line[name_at..name_end];
    // The parameters, then the definition for their count; a greedy one
    // takes its last parameter to the end of the line.
    let args_text = strip_pp_comment(line[name_end..]);
    var params: const u8[:][>..] = [];
    mmac_params(args_text, params, -1);
    var d = find_mmac(p, name, params.len);
    if d < 0 {
        // nasm: a macro of that name but not that count is no call at all:
        // the line goes to the assembler.
        return false, true;
    }
    if p.mm[d].greedy && p.mm[d].max >= 0 && params.len > p.mm[d].max {
        params.clear();
        mmac_params(args_text, params, p.mm[d].max - 1);
    }
    let mac = p.mm[d];
    if mac.running > 0 && !mac.may_recurse { return false, true; }
    // The call's label, as a line of its own unless the body takes it
    // (%00): the expansion's first line, as nasm makes it (its blanks one
    // space, a colon after it when the call had none: "f :"), and listed.
    if label.len > 0 && !mac.uses_label {
        var lt: u8[>..] = [];
        var q = 0;
        while q < label_text.len {
            let kq, eq = pp_token(label_text, q);
            if kq == PT_SPACE { lt.push(' '); } else { lt.append(label_text[q..eq]); }
            q = eq;
        }
        if !label_colon { lt.push(':'); }
        if !p.silent && !mac.nolist {
            var level = org.depth + 1;
            for &s in p.src { if s.kind != SRC_FILE { level++; } }
            let at = r.event_text.len;
            r.event_text.append(lt);
            r.events.push(ListEvent { lineno: p.cur_lineno, level: level, text_at: at, text_end: r.event_text.len });
            p.event = r.events.len - 1;
        }
        put(p, r, lt, org);
    } else {
        put(p, r, "", org);
    }
    // The parameters, defaults filling those not given.
    let at = p.views.len;
    for v in params {
        let kv = keep(p, v);
        p.views.push(kv);
        p.view_line.push(-1);
        p.view_file.push(0);
    }
    var n = params.len;
    while mac.max >= 0 && n < mac.max && n >= mac.min && n - mac.min < mac.ndefaults {
        let dv = p.views[mac.defaults_at + (n - mac.min)];
        p.views.push(dv);
        p.view_line.push(-1);
        p.view_file.push(0);
        n++;
    }
    p.mm[d].running += 1;
    let level = expansion_level(p) + 1;
    let kl = keep(p, label);
    let kn = keep(p, name);
    sync_unique(p, r);
    p.src.push(Src {
        kind: SRC_MACRO, first: mac.body_at, count: mac.nbody, params_at: at, nparams: n, unique: p.unique,
        label: kl, mname: kn, mac: d, org: org, level: level, cond_base: p.cond.len, nolist: mac.nolist,
        noline: mac.nolist, ..
    });
    p.unique++;
    return true, true;
}

// end_macro finishes the definition of a macro.
fn end_macro(p: Pre&) {
    let m .= p.mm[p.def_mac];
    m.body_at = p.def_first;
    m.nbody = p.views.len - p.def_first;
    for i in m.nbody {
        if str_contains(p.views[m.body_at + i], "%00") { m.uses_label = true; }
    }
    p.def_kind = DEF_NONE;
    p.def_mac = -1;
}

// end_rep finishes a %rep's body and starts its expansion.
fn end_rep(p: Pre&, r: const PreprocessResult&, org: const SourceLine&) -> bool {
    p.def_kind = DEF_NONE;
    let count = p.views.len - p.def_first;
    if p.def_reps <= 0 || count == 0 { return true; }
    if expansion_level(p) >= MAX_MACRO_DEPTH { return pp_fail(p, r, org, "%rep nested too deeply"); }
    let level = expansion_level(p) + 1;
    p.src.push(Src { kind: SRC_REP, first: p.def_first, count: count, reps: p.def_reps - 1, org: p.def_org,
                     level: level, cond_base: p.cond.len, nolist: p.def_nolist, .. });
    return true;
}

// ---------------------------------------------------------------------------
// Directives
// ---------------------------------------------------------------------------

// pp_expr evaluates a preprocessor expression (its macros expanded): its
// value, false with p.err on an error.
fn pp_expr(p: Pre&, text: const u8[:]) -> i64, bool {
    var ex: u8[>..] = [];
    if !expand_smacs(p, text, ex) { return 0, false; }
    let s = trim_space(strip_pp_comment(ex));
    if s.len == 0 {
        p.err.clear();
        p.err.append("expression expected");
        return 0, false;
    }
    let ctx = EvalCtx { critical: true, .. };
    let v, fwd, err = eval_text(s, ctx);
    if err.len > 0 {
        p.err.clear();
        p.err.append(err);
        return 0, false;
    }
    if !is_simple(v) {
        p.err.clear();
        p.err.append("non-constant value in a preprocessor expression");
        return 0, false;
    }
    return v.num, true;
}

// tokens_of lists a text's tokens without its blanks and comment.
fn tokens_of(s: const u8[:], out: const u8[:][>..]&) {
    var i = 0;
    while i < s.len {
        let k, e = pp_token(s, i);
        if k == PT_COMMENT { return; }
        if k != PT_SPACE { out.push(s[i..e]); }
        i = e;
    }
}

// cond_test evaluates the test of an %if or %elif: its truth, false
// (second) with p.err on an error.
fn cond_test(p: Pre&, test: i64, arg: const u8[:]) -> bool, bool {
    let t = if test < 0 { -test } else { test };
    var v = false;
    if t == IF_EXPR {
        let n, ok = pp_expr(p, arg);
        if !ok { return false, false; }
        v = n != 0;
    } else if t == IF_DEF || t == IF_MACRO {
        var toks: const u8[:][>..] = [];
        tokens_of(arg, toks);
        if toks.len == 0 && t == IF_MACRO {
            p.err.clear();
            p.err.append("`%ifmacro' expects a macro name");
            return false, false;
        }
        if t == IF_DEF {
            // Names, any of them defined; none is false, as nasm has it.
            for tk in toks {
                let k0, e0 = pp_token(tk, 0);
                if k0 != PT_ID && !(tk.len > 2 && tk[0] == '%' && tk[1] == '$') {
                    p.err.clear();
                    p.err.append("`%ifdef' expects macro identifiers");
                    return false, false;
                }
            }
            for tk in toks {
                var mangled: u8[>..] = [];
                if tk.len > 2 && tk[0] == '%' && tk[1] == '$' {
                    if ctx_name(p, mangled, tk) && smac_defined(p, mangled) { v = true; }
                } else if smac_defined(p, tk) {
                    v = true;
                }
            }
        } else {
            var n = -1;
            if toks.len > 1 {
                let x, ok = parse_int(toks[1], 10, 64);
                if ok { n = x; }
            }
            v = find_mmac(p, toks[0], n) >= 0;
        }
    } else if t == IF_CTX {
        var toks: const u8[:][>..] = [];
        tokens_of(arg, toks);
        if p.ctx.len > 0 {
            for tk in toks { if equal_fold(tk, p.ctx[p.ctx.len - 1].name) { v = true; } }
        }
    } else if t == IF_ENV {
        v = false;
    } else {
        var ex: u8[>..] = [];
        if !expand_smacs(p, arg, ex) { return false, false; }
        let s = strip_pp_comment(ex);
        if t == IF_IDN || t == IF_IDNI {
            // Two texts, a comma between them, the same tokens.
            var comma = -1;
            var i = 0;
            while i < s.len {
                let k, e = pp_token(s, i);
                if k == PT_OTHER && s[i] == ',' && comma < 0 { comma = i; }
                i = e;
            }
            if comma < 0 {
                p.err.clear();
                p.err.append("`%ifidn' expects two comma-separated arguments");
                return false, false;
            }
            var a: const u8[:][>..] = [];
            var b: const u8[:][>..] = [];
            tokens_of(s[..comma], a);
            tokens_of(s[comma + 1..], b);
            v = a.len == b.len;
            if v {
                for x, j in a {
                    if t == IF_IDN { if x != b[j] { v = false; } }
                    else if !equal_fold(x, b[j]) { v = false; }
                }
            }
        } else {
            var kinds: i64[>..] = [];
            var n = 0;
            var i = 0;
            while i < s.len {
                let k, e = pp_token(s, i);
                if k == PT_COMMENT { break; }
                if k != PT_SPACE { kinds.push(k); n++; }
                i = e;
            }
            if t == IF_EMPTY { v = n == 0; }
            else if t == IF_TOKEN { v = n == 1; }
            else if t == IF_ID { v = n == 1 && kinds[0] == PT_ID; }
            else if t == IF_NUM { v = n == 1 && kinds[0] == PT_NUM; }
            else if t == IF_STR { v = n == 1 && kinds[0] == PT_STR; }
        }
    }
    return if test < 0 { !v } else { v }, true;
}

// conditional deals with the %if family, %elif, %else and %endif.
fn conditional(p: Pre&, r: PreprocessResult&, d: i64, test: i64, kw: const u8[:], arg: const u8[:], org: const SourceLine&) -> bool {
    if (d == PD_ELSE || d == PD_ENDIF) && strip_pp_comment(arg).len > 0 {
        pp_warn(p, r, org, str("trailing garbage after `", str_lower(kw), "' ignored [-w+pp-trailing]"), true);
    }
    if d == PD_IF {
        let lk = keep(p, str_lower(kw));
        if !emitting(p) {
            p.cond.push(Cond { state: COND_NEVER, file: org.file, line: org.line, kw: lk });
            return true;
        }
        let v, ok = cond_test(p, test, arg);
        if !ok {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        p.cond.push(Cond { state: if v { COND_IF_TRUE } else { COND_IF_FALSE }, file: org.file, line: org.line, kw: lk });
        return true;
    }
    if p.cond.len == 0 { return pp_fail(p, r, org, str("`", str_lower(kw), "': no matching `%if'")); }
    let top = p.cond.len - 1;
    let state = p.cond[top].state;
    if d == PD_ELIF {
        if state == COND_ELSE_TRUE || state == COND_ELSE_FALSE {
            // nasm warns, and skips to the %endif.
            pp_warn(p, r, org, str("`", str_lower(kw), "' after `%else', ignoring content [-w+pp-else-elif]"), true);
            p.cond[top].state = COND_NEVER;
            return true;
        }
        if state == COND_IF_TRUE { p.cond[top].state = COND_DONE; }
        else if state == COND_IF_FALSE {
            let v, ok = cond_test(p, test, arg);
            if !ok {
                let msg = copy(p.err);
                return pp_fail(p, r, org, msg);
            }
            if v { p.cond[top].state = COND_IF_TRUE; }
        }
        return true;
    }
    if d == PD_ELSE {
        if state == COND_ELSE_TRUE || state == COND_ELSE_FALSE {
            pp_warn(p, r, org, str("`", str_lower(kw), "' after `%else', ignoring content [-w+pp-else-else]"), true);
            p.cond[top].state = COND_NEVER;
            return true;
        }
        if state == COND_IF_FALSE { p.cond[top].state = COND_ELSE_TRUE; }
        else if state != COND_NEVER { p.cond[top].state = COND_ELSE_FALSE; }
        return true;
    }
    p.cond.pop();
    return true;
}

// def_name reads the name a directive defines into out (a name, or a
// %$name, which becomes its context-local name; empty for none): the rest
// of the line.
fn def_name(p: const Pre&, s: const u8[:], out: u8[>..]&) -> const u8[:] {
    var i = 0;
    while i < s.len && (s[i] == ' ' || s[i] == '\t') { i++; }
    let k, e = pp_token(s, i);
    out.clear();
    if k == PT_ID {
        out.append(s[i..e]);
        return s[e..];
    }
    if k == PT_PCT && e - i > 2 && s[i + 1] == '$' {
        if !ctx_name(p, out, s[i..e]) { out.clear(); }
        return s[e..];
    }
    if k == PT_PCT && e - i > 2 && s[i + 1] == '[' {
        var sub: u8[>..] = [];
        expand_simple(p, s[i + 2..e - 1], sub);
        out.append(trim_space(sub));
        return s[e..];
    }
    return s[s.len..];
}

// nasm_quote writes bytes as a nasm string: in single quotes, or in double
// ones if it holds a single quote, or as a backquoted one with escapes.
fn nasm_quote(out: u8[>..]&, b: const u8[:]) {
    var sq = false;
    var dq = false;
    var ctl = false;
    for c in b {
        if c == '\'' { sq = true; }
        if c == '"' { dq = true; }
        if c < 32 || c == 127 { ctl = true; }
    }
    if !sq && !ctl { out.push('\''); out.append(b); out.push('\''); return; }
    if !dq && !ctl { out.push('"'); out.append(b); out.push('"'); return; }
    out.push('`');
    for c in b {
        if c == '`' || c == '\\' { out.push('\\'); out.push(c); }
        else if c < 32 || c == 127 { out.append("\\x"); push_hex(out, c, 2); }
        else { out.push(c); }
    }
    out.push('`');
}

// directive deals with every other directive.
fn directive<R>(p: Pre&, r: PreprocessResult&, d: i64, num: i64, kw: const u8[:], rest0: const u8[:], org: const SourceLine&) -> bool {
    let rest = strip_pp_comment(rest0);
    let lkw = str_lower(kw);
    if d == PD_PRAGMA {
        // %pragma output gprefix _ (or the format's name for output): the
        // assembler's [gprefix _]; any other pragma changes nothing here.
        put(p, r, pragma_line(p, rest), org);
        return true;
    }
    put(p, r, "", org);
    if d == PD_INCLUDE { return include(p, r, rest, org, R); }
    if d == PD_DEFINE || d == PD_XDEFINE {
        var name: u8[>..] = [];
        let after = def_name(p, rest, name);
        if name.len == 0 { return pp_fail(p, r, org, str("`", lkw, "' expects a macro identifier")); }
        var params: u8[>..] = [];
        var nparams = -1;
        var greedy = false;
        var body = after;
        if after.len > 0 && after[0] == '(' {
            let close = index_byte(after, ')');
            if close < 0 { return pp_fail(p, r, org, "parameter list does not end with `)'"); }
            nparams = 0;
            for part0 in split(after[1..close], ',') {
                var part = trim_space(part0);
                if part.len == 0 { continue; }
                if part[part.len - 1] == '+' { greedy = true; part = trim_space(part[..part.len - 1]); }
                if params.len > 0 { params.push(','); }
                params.append(part);
                nparams++;
            }
            body = after[close + 1..];
        }
        var xb: u8[>..] = [];
        if d == PD_XDEFINE {
            if !expand_smacs(p, trim_space(body), xb) {
                let msg = copy(p.err);
                return pp_fail(p, r, org, msg);
            }
        } else {
            xb.append(trim_space(body));
        }
        define_smac(p, name, params, nparams, greedy, trim_space(xb), num == 1);
        return true;
    }
    if d == PD_UNDEF {
        var name: u8[>..] = [];
        let after = def_name(p, rest, name);
        if name.len == 0 { return pp_fail(p, r, org, "`%undef' expects a macro identifier"); }
        undef_smac(p, name);
        return true;
    }
    if d == PD_ASSIGN {
        var name: u8[>..] = [];
        let after = def_name(p, rest, name);
        if name.len == 0 { return pp_fail(p, r, org, str("`", lkw, "' expects a macro identifier")); }
        let v, ok = pp_expr(p, after);
        if !ok {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        define_smac(p, name, "", -1, false, str(v), num == 1);
        return true;
    }
    if d == PD_DEFSTR || d == PD_DEFTOK {
        var name: u8[>..] = [];
        let after = def_name(p, rest, name);
        if name.len == 0 { return pp_fail(p, r, org, str("`", lkw, "' expects a macro identifier")); }
        var ex: u8[>..] = [];
        if !expand_smacs(p, trim_space(after), ex) {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        var body: u8[>..] = [];
        if d == PD_DEFSTR {
            nasm_quote(body, trim_space(ex));
        } else {
            let t = trim_space(ex);
            let k, e = pp_token(t, 0);
            if k != PT_STR || e != t.len { return pp_fail(p, r, org, "`%deftok' requires a string as parameter"); }
            unquote(body, t);
        }
        define_smac(p, name, "", -1, false, body, num == 1);
        return true;
    }
    if d == PD_STRLEN || d == PD_SUBSTR || d == PD_STRCAT { return string_directive(p, r, d, lkw, rest, org); }
    if d == PD_MACRO { return start_macro(p, r, num, lkw, rest, org); }
    if d == PD_ENDMACRO { return pp_fail(p, r, org, str("`", lkw, "': not defining a macro")); }
    if d == PD_UNMACRO {
        var toks: const u8[:][>..] = [];
        tokens_of(rest, toks);
        if toks.len == 0 { return pp_fail(p, r, org, "`%unmacro' expects a macro name"); }
        var lo = 0;
        var hi = 0;
        var greedy = false;
        if toks.len > 1 {
            var spec: u8[>..] = [];
            for t in toks[1..] { spec.append(t); }
            if !macro_count(spec, lo, hi, greedy) { return pp_fail(p, r, org, "`%unmacro' expects a parameter count"); }
        }
        let k = p.mm_index.get(toks[0]);
        if k {
            var i = k;
            while i >= 0 {
                if p.mm[i].live && p.mm[i].min == lo && p.mm[i].max == hi { p.mm[i].live = false; }
                i = p.mm[i].next;
            }
        }
        return true;
    }
    if d == PD_ROTATE {
        var i = p.src.len - 1;
        while i >= 0 && p.src[i].kind != SRC_MACRO { i--; }
        if i < 0 { return pp_fail(p, r, org, "`%rotate' invoked outside a macro call"); }
        let v, ok = pp_expr(p, rest);
        if !ok {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        let n = p.src[i].nparams;
        if n > 0 {
            p.src[i].rotate = ((p.src[i].rotate + v) % n + n) % n;
        }
        return true;
    }
    if d == PD_EXITMACRO {
        var i = p.src.len - 1;
        while i >= 0 && p.src[i].kind != SRC_MACRO { i--; }
        if i < 0 { return pp_fail(p, r, org, "`%exitmacro' not within `%macro' block"); }
        while p.src.len > i {
            let top = p.src[p.src.len - 1];
            if top.kind == SRC_MACRO && top.mac >= 0 { p.mm[top.mac].running--; }
            pop_src(p);
        }
        return true;
    }
    if d == PD_REP {
        var t = trim_space(rest);
        var nolist = false;
        if has_prefix_fold(t, ".nolist") { t = trim_space(t[7..]); nolist = true; }
        let v, ok = pp_expr(p, t);
        if !ok {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        if v > 1000000 { return pp_fail(p, r, org, "`%rep' count exceeds the limit of 1000000"); }
        p.def_kind = DEF_REP;
        p.def_depth = 0;
        p.def_first = p.views.len;
        p.def_reps = v;
        p.def_nolist = nolist;
        p.def_org = org;
        p.def_kw = keep(p, lkw);
        return true;
    }
    if d == PD_ENDREP { return pp_fail(p, r, org, "`%endrep': no matching `%rep'"); }
    if d == PD_EXITREP {
        var i = p.src.len - 1;
        while i >= 0 && p.src[i].kind != SRC_REP { i--; }
        if i < 0 { return pp_fail(p, r, org, "`%exitrep' not within `%rep' block"); }
        while p.src.len > i {
            let top = p.src[p.src.len - 1];
            if top.kind == SRC_MACRO && top.mac >= 0 { p.mm[top.mac].running--; }
            pop_src(p);
        }
        return true;
    }
    if d == PD_PUSH || d == PD_REPL {
        var toks: const u8[:][>..] = [];
        tokens_of(rest, toks);
        let name = keep(p, if toks.len > 0 { toks[0] } else { "" });
        if d == PD_REPL {
            if p.ctx.len == 0 { return pp_fail(p, r, org, "`%repl': context stack is empty"); }
            p.ctx[p.ctx.len - 1].name = name;
            return true;
        }
        sync_unique(p, r);
        p.ctx.push(Ctx { name: name, number: p.unique });
        p.unique++;
        return true;
    }
    if d == PD_POP {
        if p.ctx.len == 0 { return pp_fail(p, r, org, "`%pop': context stack is already empty"); }
        p.ctx.pop();
        return true;
    }
    if d == PD_ERROR || d == PD_FATAL {
        var ex: u8[>..] = [];
        if !expand_smacs(p, trim_space(rest), ex) {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        var msg: u8[>..] = [];
        let t = trim_space(ex);
        let k, e = pp_token(t, 0);
        if k == PT_STR && e == t.len { unquote(msg, t); } else { msg.append(t); }
        return pp_fail(p, r, org, msg);
    }
    if d == PD_WARNING {
        // nasm's user warning: the text, its macros expanded, a string's
        // quotes taken off.
        var ex: u8[>..] = [];
        if !expand_smacs(p, trim_space(rest), ex) {
            let msg = copy(p.err);
            return pp_fail(p, r, org, msg);
        }
        var msg: u8[>..] = [];
        let t = trim_space(ex);
        let k, e = pp_token(t, 0);
        if k == PT_STR && e == t.len { unquote(msg, t); } else { msg.append(t); }
        pp_warn(p, r, org, str(msg, " [-w+user]"), false);
        return true;
    }
    return pp_fail(p, r, org, str("`", lkw, "' is not supported"));
}

// string_directive deals with %strlen, %substr and %strcat.
fn string_directive(p: Pre&, r: const PreprocessResult&, d: i64, lkw: const u8[:], rest: const u8[:], org: const SourceLine&) -> bool {
    var name: u8[>..] = [];
    let after = def_name(p, rest, name);
    if name.len == 0 { return pp_fail(p, r, org, str("`", lkw, "' expects a macro identifier")); }
    var ex: u8[>..] = [];
    if !expand_smacs(p, after, ex) {
        let msg = copy(p.err);
        return pp_fail(p, r, org, msg);
    }
    let s = trim_space(ex);
    var result: u8[>..] = [];
    if d == PD_STRLEN {
        var bytes: u8[>..] = [];
        let k, e = pp_token(s, 0);
        if k != PT_STR || e != s.len { return pp_fail(p, r, org, "`%strlen' requires a string as parameter"); }
        unquote(bytes, s);
        format(result, bytes.len);
    } else if d == PD_STRCAT {
        var bytes: u8[>..] = [];
        var i = 0;
        while i < s.len {
            let k, e = pp_token(s, i);
            if k == PT_STR { unquote(bytes, s[i..e]); }
            else if k != PT_SPACE && !(k == PT_OTHER && s[i] == ',') { return pp_fail(p, r, org, "non-string passed to `%strcat'"); }
            i = e;
        }
        nasm_quote(result, bytes);
    } else {
        // %substr NAME string, start[, length]
        let k, e = pp_token(s, 0);
        if k != PT_STR { return pp_fail(p, r, org, "`%substr' requires a string as its first parameter"); }
        var bytes: u8[>..] = [];
        unquote(bytes, s[..e]);
        var tail = trim_space(s[e..]);
        if tail.len > 0 && tail[0] == ',' { tail = trim_space(tail[1..]); }
        var start = 1;
        var len = 1;
        var parts: const u8[:][>..] = [];
        for x in split(tail, ',') { parts.push(trim_space(x)); }
        if parts.len >= 1 && parts[0].len > 0 {
            let v, ok = pp_expr(p, parts[0]);
            if !ok {
                let msg = copy(p.err);
                return pp_fail(p, r, org, msg);
            }
            start = v;
        }
        if parts.len >= 2 {
            let v, ok = pp_expr(p, parts[1]);
            if !ok {
                let msg = copy(p.err);
                return pp_fail(p, r, org, msg);
            }
            len = v;
        }
        var a = start - 1;
        if a < 0 { a = 0; }
        if a > bytes.len { a = bytes.len; }
        var b = if len < 0 { bytes.len + len + 1 } else { a + len };
        if b > bytes.len { b = bytes.len; }
        if b < a { b = a; }
        nasm_quote(result, bytes[a..b]);
    }
    define_smac(p, name, "", -1, false, result, false);
    return true;
}

// macro_count reads a macro's count of parameters ("2", "1-3", "1-*",
// "0+", "1-2+"): min, max (-1 for *), greedy; false when it is not one.
fn macro_count(s: const u8[:], lo: i64&, hi: i64&, greedy: bool&) -> bool {
    var i = 0;
    var a = 0;
    var digits = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' { a = a * 10 + (s[i] as i64 - '0'); i++; digits++; }
    if digits == 0 { return false; }
    lo = a;
    hi = a;
    if i < s.len && s[i] == '-' {
        i++;
        if i < s.len && s[i] == '*' {
            hi = -1;
            i++;
        } else {
            var b = 0;
            var nd = 0;
            while i < s.len && s[i] >= '0' && s[i] <= '9' { b = b * 10 + (s[i] as i64 - '0'); i++; nd++; }
            if nd == 0 { return false; }
            hi = b;
        }
    }
    if i < s.len && s[i] == '+' { greedy = true; }
    return true;
}

// start_macro opens the definition of a multi-line macro: "%macro name
// count[+][.nolist] [defaults]".
fn start_macro(p: Pre&, r: const PreprocessResult&, num: i64, lkw: const u8[:], rest: const u8[:], org: const SourceLine&) -> bool {
    var i = 0;
    while i < rest.len && (rest[i] == ' ' || rest[i] == '\t') { i++; }
    let k, e = pp_token(rest, i);
    if k != PT_ID { return pp_fail(p, r, org, str("`", lkw, "' expects a macro name")); }
    let name = keep(p, rest[i..e]);
    // The count: up to a blank, a comma or the end.
    var j = e;
    while j < rest.len && (rest[j] == ' ' || rest[j] == '\t') { j++; }
    let c0 = j;
    while j < rest.len && rest[j] != ' ' && rest[j] != '\t' && rest[j] != ',' { j++; }
    var spec = rest[c0..j];
    var nolist = false;
    let dot = index_of(spec, ".nolist");
    if dot >= 0 {
        nolist = true;
        spec = spec[..dot];
    }
    var lo = 0;
    var hi = 0;
    var greedy = false;
    if spec.len > 0 && !macro_count(spec, lo, hi, greedy) { return pp_fail(p, r, org, str("`", lkw, "' expects a parameter count")); }
    // The defaults: the rest, comma-separated.
    let defaults_at = p.views.len;
    var params: const u8[:][>..] = [];
    let drest = trim_space(rest[j..]);
    if drest.len > 0 {
        mmac_params(drest, params, if greedy && hi >= 0 { hi - lo - 1 } else { -1 });
        for v in params {
            let kv = keep(p, v);
            p.views.push(kv);
            p.view_line.push(-1);
            p.view_file.push(0);
        }
    }
    let ndefaults = p.views.len - defaults_at;
    let icase = num & 1 != 0;
    var key: const u8[:] = name;
    if icase { key = keep(p, str_lower(name)); }
    let head = if icase { p.mm_iindex.get(key) } else { p.mm_index.get(key) };
    var next = -1;
    if head {
        // A definition with the same count is replaced.
        var x = head;
        while x >= 0 {
            if p.mm[x].live && p.mm[x].min == lo && p.mm[x].max == hi { p.mm[x].live = false; }
            x = p.mm[x].next;
        }
        next = head;
    }
    p.mm.push(MMac { name: name, icase: icase, min: lo, max: hi, greedy: greedy, may_recurse: num & 2 != 0, nolist: nolist,
                     defaults_at: defaults_at, ndefaults: ndefaults, next: next, .. });
    let mk = p.mm.len - 1;
    if icase { p.mm_iindex.insert(key, mk); } else { p.mm_index.insert(key, mk); }
    p.def_kind = DEF_MACRO;
    p.def_depth = 0;
    p.def_mac = mk;
    p.def_first = p.views.len;
    p.def_org = org;
    p.def_kw = keep(p, lkw);
    return true;
}

// include splices a file in at its directive (whose own line is empty).
fn include<R>(p: Pre&, r: PreprocessResult&, arg: const u8[:], org: const SourceLine&) -> bool {
    var ex: u8[>..] = [];
    if !expand_smacs(p, arg, ex) {
        let msg = copy(p.err);
        return pp_fail(p, r, org, msg);
    }
    let t = trim_space(ex);
    var name: u8[>..] = [];
    let k, e = pp_token(t, 0);
    if k == PT_STR && e == t.len && t.len >= 2 && t[t.len - 1] == t[0] {
        unquote(name, t);
    } else if t.len >= 2 && t[0] == '<' && t[t.len - 1] == '>' {
        name.append(t[1..t.len - 1]);
    } else {
        return pp_fail(p, r, org, "`%include' expects a file name");
    }
    if name.len == 0 { return pp_fail(p, r, org, "`%include' expects a file name"); }
    if !p.has_resolve { return pp_fail(p, r, org, "%include is not available here"); }
    let depth = org.depth + 1;
    if depth > MAX_INCLUDE_DEPTH { return pp_fail(p, r, org, str("%include nested more than ", MAX_INCLUDE_DEPTH, " deep")); }
    let t0 = p.store.len;
    // The path the file was read from, which debug information names: the
    // name, or the path the resolver gives after a NUL ("\0inc/x.inc", for
    // a file it found in an include directory).
    var path: u8[>..] = [];
    path.append(name);
    {
        let rerr = R(name, p.store);
        if rerr.len > 0 && rerr[0] == 0 {
            path.clear();
            path.append(rerr[1..]);
        } else if rerr.len > 0 {
            return pp_fail(p, r, org, str("unable to open include file ", quoted(name), ": ", rerr));
        }
    }
    r.file_names.append(name);
    r.file_ends.push(r.file_names.len);
    let fk = r.file_ends.len;
    // Every line of an include is reported at the outermost %include.
    let at = if org.depth == 0 { org.line } else { org.included_at };
    let vk = debug_file_id(r, path);
    p.src.push(Src { kind: SRC_FILE, text: p.store[t0..], file: fk, included_at: at, depth: depth, pre: p.silent, vname: vk, .. });
    return true;
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

// predefine defines nasm's predefined macros.
fn predefine(p: Pre&) {
    let pairs: const u8[:][18] = [
        "__?NASM_MAJOR?__", "3", "__?NASM_MINOR?__", "2", "__?NASM_SUBMINOR?__", "0", "__?NASM_PATCHLEVEL?__", "0",
        "__?NASM_VERSION_ID?__", "0x03020000", "__?NASM_VER?__", "\"3.02\"", "__?SECT?__", "[section .text]",
        "__?SECTALIGN_ALIGN_UPDATES_SECTION?__", "1", "__?FLOAT_DAZ?__", "nodaz",
    ];
    var i = 0;
    while i < pairs.len {
        define_smac(p, pairs[i], "", -1, false, pairs[i + 1], false);
        // And the name without the question marks (nasm's aliases).
        var alias: u8[>..] = [];
        alias.append("__");
        alias.append(pairs[i][3..pairs[i].len - 3]);
        alias.append("__");
        define_smac(p, alias, "", -1, false, pairs[i + 1], false);
        i += 2;
    }
    define_smac(p, "__?FLOAT_ROUND?__", "", -1, false, "near", false);
    define_smac(p, "__?FLOAT?__", "", -1, false, "__?FLOAT_DAZ?__,__?FLOAT_ROUND?__", false);
    define_smac(p, "__?OUTPUT_FORMAT?__", "", -1, false, p.format, false);
    define_smac(p, "__OUTPUT_FORMAT__", "", -1, false, p.format, false);
    let bits: const u8[:] = if p.format == "win32" { "32" } else { "64" };
    define_smac(p, "__?BITS?__", "", -1, false, bits, false);
    define_smac(p, "__BITS__", "", -1, false, bits, false);
    var fname: u8[>..] = [];
    nasm_quote(fname, p.file_name);
    define_smac(p, "__?FILE?__", "", -1, false, fname, false);
    define_smac(p, "__FILE__", "", -1, false, fname, false);
}

// no_resolver stands in for no resolver at all: with has_resolve false it
// is never called.
fn no_resolver(name: const u8[:], text: u8[>..]&) -> u8[>..] { return ""; }

// preprocess_with runs the preprocessor into r (empty to start with),
// resolving %include through the function value it is given, and returns an
// error or "". On an error r is left empty.
fn preprocess_with<R>(r: PreprocessResult&, src: const u8[:]) -> u8[>..] {
    var p = Pre { has_resolve: true, .. };
    return preprocess_run(p, r, src, "", R);
}

// preprocess_opts is preprocess_with with predefinitions: lines run before
// the source, where directives ("%define NAME VALUE", "%undef NAME", as
// nasm's -d and -u make them) emit nothing and any other line (nasm's
// --before) is assembled as a pre-included file's is; the input's name (for
// __?FILE?__) and the output format's (for __?OUTPUT_FORMAT?__).
fn preprocess_opts<R>(r: PreprocessResult&, src: const u8[:], predefs: const u8[:], file_name: const u8[:],
                      format: const u8[:]) -> u8[>..] {
    var p = Pre { has_resolve: true, file_name: file_name, format: if format.len > 0 { format } else { "bin" }, .. };
    if p.format == "win32" { p.bits = 32; }
    return preprocess_run(p, r, src, predefs, R);
}

// preprocess_into is preprocess_with without a resolver, which rejects
// %include rather than ignoring it.
fn preprocess_into(r: PreprocessResult&, src: const u8[:]) -> u8[>..] {
    var p = Pre { has_resolve: false, .. };
    return preprocess_run(p, r, src, "", no_resolver);
}

fn preprocess_run<R>(p: Pre&, r: PreprocessResult&, src: const u8[:], predefs: const u8[:]) -> u8[>..] {
    predefine(p);
    p.main_vfile = debug_file_id(r, p.file_name);
    if predefs.len > 0 {
        p.silent = true;
        // A line of the predefinitions that isn't a directive (nasm's
        // --before) is assembled as a pre-included file's is.
        p.src.push(Src { kind: SRC_FILE, text: predefs, file: 0, pre: true, .. });
        if !run(p, r, R) {
            clear_result(r);
            r.err_at.append(p.err_at);
            r.err_chain.append(p.err_chain);
            r.err_msg.append(p.err_msg);
            return copy(p.err);
        }
        p.silent = false;
    }
    p.src.push(Src { kind: SRC_FILE, text: src, file: 0, vname: p.main_vfile, .. });
    if !run(p, r, R) {
        clear_result(r);
        r.err_at.append(p.err_at);
        r.err_chain.append(p.err_chain);
        r.err_msg.append(p.err_msg);
        return copy(p.err);
    }
    if p.def_kind != DEF_NONE {
        let at = where_text(r, p.def_org.file, p.def_org.line);
        var nat: u8[>..] = [];
        where_nasm(nat, r, p.def_org.top_file, p.def_org.top_line);
        clear_result(r);
        r.err_at.append(nat);
        format(r.err_msg, "unterminated ", p.def_kw);
        return str(at, ": unterminated ", p.def_kw);
    }
    if p.cond.len > 0 {
        let c = p.cond[0];
        let at = where_text(r, c.file, c.line);
        clear_result(r);
        return str(at, ": unterminated ", c.kw);
    }
    return "";
}

fn clear_result(r: PreprocessResult&) {
    r.text.clear();
    r.lines.clear();
    r.file_names.clear();
    r.file_ends.clear();
    r.events.clear();
    r.event_text.clear();
    r.dbg_names.clear();
    r.dbg_ends.clear();
    r.chains.clear();
    r.chain_names.clear();
    r.err_at.clear();
    r.err_chain.clear();
    r.err_msg.clear();
}

// preprocess runs the preprocessor over a whole program: the text, and an
// error or "".
//
// A directive's line, and a line a false conditional skips, is replaced
// with an empty line rather than removed, so line numbers are preserved
// where nothing expands: editor diagnostics are reported per line, and a
// shifted buffer would attach every message to the wrong one.
fn preprocess(src: const u8[:]) -> u8[>..], u8[>..] {
    var r = PreprocessResult { .. };
    let err = preprocess_into(r, src);
    if err.len > 0 { return [], copy(err); }
    return copy(r.text), "";
}
