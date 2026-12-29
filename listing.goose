// asm.listing: a listing in nasm's format (nasm -l), as its listing.c
// writes it: each line shown with its number (in its file, or where a
// macro's body was written), the offset and bytes it made (eighteen hex
// digits to a line, a "-" where they go on), its level of includes and
// expansions ("<1>"), and its text. A field holding an address is shown in
// brackets, as the address before any origin; TIMES shows its first
// repetition and "<rep Nh>", a reservation "<res Nh>" (or "??" a byte up to
// eight), incbin "<bin Nh>".

namespace asm;

import std;
import text;

let LIST_HEXBIT = 18;

// A ListWriter is the line being written: its number, level and text (when
// it is the first line of a listed line), and the bytes so far; and the
// warnings to write after the next line written (nasm's list_errors), and
// the first warning not yet among them.
struct ListWriter {
    lineno:    i64         = 0,
    level:     i64         = 0,
    text:      const u8[:] = "",
    has_line:  bool        = false,
    data:      u8[..40]    = [],
    offset:    i64         = 0,
    next_warn: i64         = 0,
    pending:   i64[>..]    = [],
}

let hex_digits: const u8[:] = "0123456789ABCDEF";

// list_emit writes the line so far, then the warnings waiting, as nasm's
// list_emit.
fn list_emit(out: u8[>..]&, w: ListWriter&, l: const Listing&) {
    if w.has_line || w.data.len > 0 {
        var num: u8[>..] = [];
        format(num, w.lineno);
        for i in max(0, 6 - num.len) { out.push(' '); }
        out.append(num);
        out.push(' ');
        if w.data.len > 0 {
            for k in 8 { out.push(hex_digits[(w.offset >> (28 - 4 * k)) & 15]); }
            out.push(' ');
            out.append(w.data);
            for i in max(0, LIST_HEXBIT + 1 - w.data.len) { out.push(' '); }
        } else {
            for i in LIST_HEXBIT + 10 { out.push(' '); }
        }
        if w.level > 0 {
            if w.level < 10 { out.push(' '); }
            format(out, "<", w.level, ">");
        } else if w.has_line {
            out.append("    ");
        }
        if w.has_line {
            out.push(' ');
            out.append(w.text);
        }
        out.push('\n');
        w.has_line = false;
        w.data.clear();
    }
    for x in w.pending {
        var num: u8[>..] = [];
        format(num, w.lineno);
        for i in max(0, 6 - num.len) { out.push(' '); }
        out.append(num);
        out.append("          ");
        for i in LIST_HEXBIT { out.push('*'); }
        if w.level > 0 {
            out.push(' ');
            if w.level < 10 { out.push(' '); }
            format(out, "<", w.level, ">");
        } else {
            out.append("     ");
        }
        out.append("  warning: ");
        out.append(l.warn_text[l.warns[x].at..l.warns[x].end]);
        out.push('\n');
    }
    w.pending.clear();
}

// list_out adds a piece of the bytes at an offset, as nasm's list_out.
fn list_out(out: u8[>..]&, w: ListWriter&, l: const Listing&, offset: i64, s: const u8[:]) {
    if w.data.len + s.len > LIST_HEXBIT {
        w.data.push('-');
        list_emit(out, w, l);
    }
    if w.data.len == 0 { w.offset = offset; }
    w.data.append(s);
}

// list_size adds "<tag Nh>".
fn list_size(out: u8[>..]&, w: ListWriter&, l: const Listing&, offset: i64, tag: const u8[:], n: i64) {
    var s: u8[>..] = [];
    format(s, "<", tag, " ");
    var hx: u8[>..] = [];
    var v = n;
    if v == 0 { hx.push('0'); }
    while v > 0 {
        hx.push(hex_digits[v & 15]);
        v >>= 4;
    }
    var i = hx.len - 1;
    while i >= 0 {
        s.push(hx[i]);
        i--;
    }
    s.append("h>");
    list_out(out, w, l, offset, s);
}

// take_warns makes waiting the warnings of the lines before line, and those
// of line at places up to limit (nasm raises a warning before it lists the
// bytes it concerns).
fn take_warns(w: ListWriter&, l: const Listing&, line: i64, limit: i64) {
    while w.next_warn < l.warns.len {
        let x = l.warns[w.next_warn];
        if x.line > line || (x.line == line && x.pos > limit) { break; }
        w.pending.push(w.next_warn);
        w.next_warn++;
    }
}

let ALL_PLACES: i64 = 1 << 62;

// list_item adds a statement's bytes.
fn list_item(out: u8[>..]&, w: ListWriter&, l: const Listing&, it: const ListItem&, fixes: const i64[:]) {
    if it.res > 0 {
        take_warns(w, l, it.line, ALL_PLACES);
        if it.res > 8 {
            list_size(out, w, l, it.addr, "res", it.res);
        } else {
            var q: u8[..16] = [];
            for i in it.res * 2 { q.push('?'); }
            list_out(out, w, l, it.addr, q);
        }
        return;
    }
    if it.bin > 0 {
        take_warns(w, l, it.line, ALL_PLACES);
        list_size(out, w, l, it.addr, "bin", it.bin);
        if it.times > 1 { list_size(out, w, l, w.offset, "rep", it.times); }
        return;
    }
    // The first repetition, byte by byte, an address field as one.
    let start = it.at;
    let end = it.at + it.unit;
    // The first address field at or after the start (fixes is sorted by
    // place).
    var lo = 0;
    var hi = fixes.len;
    while lo < hi {
        let mid = (lo + hi) / 2;
        if l.fixes[fixes[mid]].at < start { lo = mid + 1; } else { hi = mid; }
    }
    var fix_at = lo;
    var i = start;
    while i < end && i >= 0 && i < l.contents.len {
        take_warns(w, l, it.line, i - start);
        if fix_at < fixes.len && l.fixes[fixes[fix_at]].at == i {
            let f = l.fixes[fixes[fix_at]];
            var q: u8[..20] = [];
            q.push(if f.rel { '(' } else { '[' });
            for b in f.size {
                let v = (f.value >> (8 * b)) & 0xFF;
                q.push(hex_digits[v >> 4]);
                q.push(hex_digits[v & 15]);
            }
            q.push(if f.rel { ')' } else { ']' });
            list_out(out, w, l, it.addr + (i - start), q);
            i += f.size;
            fix_at++;
            continue;
        }
        let v = l.contents[i] as i64;
        let q: u8[2] = [hex_digits[v >> 4], hex_digits[v & 15]];
        list_out(out, w, l, it.addr + (i - start), q[..]);
        i++;
    }
    // Then the rest of the repetitions: "<rep Nh>", and their warnings
    // after it.
    if it.times > 1 { list_size(out, w, l, w.offset, "rep", it.times); }
    take_warns(w, l, it.line, ALL_PLACES);
}

// listing_text writes a listing of an assembly (l, from assemble_file) in
// nasm's format.
fn listing_text(out: u8[>..]&, l: const Listing&) {
    var w = ListWriter { .. };
    var item = 0;
    var fixes: i64[>..] = [];
    for f, k in l.fixes { fixes.push(k); }
    sort(fixes) { a, b => l.fixes[a].at < l.fixes[b].at };
    for &e, k in l.events {
        list_emit(out, w, l);
        // (A negative number, which %line can give, leaves the one before,
        // as nasm's list_line does.)
        if e.lineno >= 0 { w.lineno = e.lineno; }
        w.level = e.level;
        // (A pre-included file's bytes come under a line 0 with no text.)
        w.has_line = e.text_at >= 0;
        w.text = if w.has_line { l.event_text[e.text_at..e.text_end] } else { "" };
        // The statements of the lines that belong to this one.
        while item < l.items.len {
            let it = l.items[item];
            let ev = if it.line >= 0 && it.line < l.origins.len { l.origins[it.line].event } else { -1 };
            if ev > k { break; }
            list_item(out, w, l, it, fixes);
            item++;
        }
        // The rest of the warnings of the lines that belong to this one.
        while w.next_warn < l.warns.len && l.warns[w.next_warn].event <= k {
            w.pending.push(w.next_warn);
            w.next_warn++;
        }
    }
    list_emit(out, w, l);
}
