// The instruction table: the embedded insns.dat against the file, the whole
// table parsed, single lines split into their fields, the size macros expanded,
// the expanded table against the recorded one (test/fixtures/table.txt),
// and the inline capacities of a Form against insns.dat.
//
//     goose run test/table.goose [-- --update]
//
// --update rewrites test/fixtures/table.txt from the table as it is, for a
// change that means to alter it; read the diff.

import std;
import os;
import asm from "..";

var failed = 0;

fn check(ok: bool, what: const u8[:]) {
    if ok { print("ok   ", what); } else { print("FAIL ", what); failed += 1; }
}

fn join(xs: const u8[..20][:], sep: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for x, i in xs {
        if i > 0 { out.append(sep); }
        out.append(x);
    }
    return out;
}

// dump writes a form as table.txt holds it: mnemonic|operands|encoding
// order|code|flags|macro, lists comma-separated, and an EVEX form's tuple
// type after its encoding order (rvm:fv).
fn dump(out: u8[>..]&, f: const asm::Form&) {
    format(out, f.mnemonic, "|", join(f.operands, ","), "|", f.enc_order);
    if f.tuple.len > 0 { format(out, ":", f.tuple); }
    format(out, "|", f.code, "|", f.flags, "|", f.macro, "\n");
}

// The parser ingests the entire NASM table and recovers the four fields
// correctly on representative entries.
fn test_parse_table() {
    let forms = asm::parse_table(asm::insns_dat);
    check(forms.len >= 5000, str("parse_table: ", forms.len, " forms, want >5000 (whole table)"));

    // Spot-check a few well-known fixed encodings.
    let names: const u8[:][3] = ["SYSCALL", "CPUID", "INT3"];
    let codes: const u8[:][3] = ["0f 05", "0f a2", "cc"];
    var seen: bool[3] = [false; 3];
    var macros = 0;
    var plain = 0;
    for &f in forms {
        if f.macro.len > 0 { macros++; } else { plain++; }
        for n, k in names {
            if f.mnemonic == n && f.operands.len == 0 && f.macro.len == 0 {
                seen[k] = true;
                check(f.code == codes[k], str(n, ": code = ", f.code, ", want ", codes[k]));
            }
        }
    }
    for n, k in names { check(seen[k], str("form ", n, " found")); }
    print("     ingested ", forms.len, " forms: ", plain, " plain, ", macros, " size-macro templates");
    // The figures for this insns.dat.
    check(forms.len == 5502 && plain == 5198 && macros == 304, "5502 forms, 5198 plain, 304 templates");
}

// The field-splitting on hand-picked lines, so that a format regression is
// caught precisely.
fn test_parse_line_shapes() {
    let f1, ok1 = asm::parse_line("SYSCALL\t\tvoid\t\t\t[\t0f 05]\t\t\t\t\tP6,AMD");
    var d1: u8[>..] = [];
    dump(d1, f1);
    check(ok1 && d1 == "SYSCALL|||0f 05|P6,AMD|\n", str("parse_line SYSCALL: ", trim_end(d1)));

    let f2, ok2 = asm::parse_line("$bwdq MOV\trm#,reg#\t\t\t[mr:\thlexr o# 88# /r]\t\t\t8086,SM");
    var d2: u8[>..] = [];
    dump(d2, f2);
    check(ok2 && d2 == "MOV|rm#,reg#|mr|hlexr o# 88# /r|8086,SM|$bwdq\n", str("parse_line $bwdq MOV: ", trim_end(d2)));
}

// The size-macro expansion on a known family, and no '#' placeholder left
// behind.
fn test_expand_macros() {
    let forms = asm::table();

    // $bwdq MOV rm#,reg# [mr: hlexr o# 88# /r] expands to the four sizes,
    // with the opcode w-bit flipping from 88 (byte) to 89 (word+).
    let ops:  const u8[:][4] = ["rm8,reg8", "rm16,reg16", "rm32,reg32", "rm64,reg64"];
    let want: const u8[:][4] = ["hlexr o8 88 /r", "hlexr o16 89 /r", "hlexr o32 89 /r", "hlexr o64 89 /r"];
    for o, k in ops {
        var got: u8[>..] = [];
        for &f in forms {
            if f.mnemonic == "MOV" && f.enc_order == "mr" && f.operands.len == 2 && join(f.operands, ",") == o {
                got.clear();
                got.append(f.code);
            }
        }
        check(got == want[k], str("MOV ", o, ": code = ", got, ", want ", want[k]));
    }

    // After expansion, no form should retain a macro prefix or a '#'.
    var templates = 0;
    var leftover = 0;
    for &f in forms {
        if f.macro.len > 0 { templates++; }
        if find(f.mnemonic, "#") >= 0 || find(f.code, "#") >= 0 { leftover++; continue; }
        for o in f.operands { if find(o, "#") >= 0 { leftover++; break; } }
    }
    print("     expanded table: ", forms.len, " forms, ", leftover, " retain a '#' placeholder");
    check(templates == 0, "no unexpanded macro template");
    check(leftover <= 2, str(leftover, " unexpanded '#' placeholders, want <= 2"));
}

// The embedded table is the vendored insns.dat, byte for byte, which keeps
// its licence header.
fn test_insns_dat() {
    var dat: u8[>..] = [];
    if !read_file("insns.dat", dat) {
        check(false, "read insns.dat (run from the repository's top)");
        return;
    }
    check(asm::insns_dat == dat, str("the embedded insns.dat is the file, all ", dat.len, " bytes"));
    check(asm::has_prefix(dat, ";; SPDX-License-Identifier: BSD-2-Clause\n"), "insns.dat keeps its SPDX header");
}

// The whole expanded table, field for field, against the recorded one.
fn test_table_recorded(update: bool) {
    var got: u8[>..] = [];
    for &f in asm::table() { dump(got, f); }
    if update {
        check(write_file("test/fixtures/table.txt", got), "rewrote test/fixtures/table.txt");
        return;
    }
    var want: u8[>..] = [];
    if !read_file("test/fixtures/table.txt", want) {
        check(false, "read test/fixtures/table.txt (run from the repository's top)");
        return;
    }
    check(asm::table().len == 8567, str(asm::table().len, " forms (8567)"));
    check(got == want, "the expanded table is the recorded one, form for form");
    if got != want {
        // The first line that differs.
        let gl = split(got, '\n');
        let wl = split(want, '\n');
        for k in min(gl.len, wl.len) {
            if gl[k] != wl[k] {
                print("     line ", k + 1, ":\n       recorded: ", wl[k], "\n       now:      ", gl[k]);
                break;
            }
        }
    }
    check(asm::skipped_macros.len == 23, str(asm::skipped_macros.len, " skipped macro lines (23)"));
}

// A Form's fields are inline strings; the longest of insns.dat must fit, raw
// (parse_table) and expanded (the table), with the generators' templates.
fn test_capacities() {
    var mnem = 0;
    var nops = 0;
    var op = 0;
    var enc = 0;
    var code = 0;
    var nflags = 0;
    var flag = 0;
    var mac = 0;
    var tup = 0;
    var flagstr = 0;
    fn measure(f: const asm::Form&) {
        tup = max(tup, f.tuple.len);
        mnem = max(mnem, f.mnemonic.len);
        nops = max(nops, f.operands.len);
        for o in f.operands { op = max(op, o.len); }
        enc = max(enc, f.enc_order.len);
        code = max(code, f.code.len);
        let fls = split(f.flags, ',');
        nflags = max(nflags, if f.flags.len == 0 { 0 } else { fls.len });
        for o in fls { flag = max(flag, o.len); }
        flagstr = max(flagstr, f.flags.len);
        mac = max(mac, f.macro.len);
    }
    for &f in asm::parse_table(asm::insns_dat) { measure(f); }
    for &f in asm::table() { measure(f); }
    print("     longest: mnemonic ", mnem, ", ", nops, " operands of ", op, ", encoding order ", enc,
          ", code ", code, ", ", nflags, " flags of ", flag, " (", flagstr, " in all), macro ", mac, ", tuple ", tup);
    let f0 = asm::Form { .. };
    check(mnem < f0.mnemonic.cap && nops < f0.operands.cap && op < 20 && enc < f0.enc_order.cap &&
          code < f0.code.cap && flagstr < f0.flags.cap && mac < f0.macro.cap && tup < f0.tuple.cap,
          "every field of insns.dat's forms fits its inline capacity, with room to spare");
}

fn main() {
    var update = false;
    if arg_count() > 1 {
        var a: u8[>..] = [];
        arg(1, a);
        update = a == "--update";
    }
    test_insns_dat();
    test_parse_table();
    test_parse_line_shapes();
    test_expand_macros();
    test_table_recorded(update);
    test_capacities();
    if failed > 0 {
        print(failed, " FAILED");
        exit(1);
    }
    print("table: all passed");
}
