// hello: assemble a small x86-64 program with goose-asm's library, print
// its listing (address, bytes, source line) and check the bytes against
// nasm's (nasm -f bin examples/hello.asm, recorded below).
//
//     goose run examples/hello.goose [-- OUTFILE]
//
// With OUTFILE it also writes the flat binary there: Linux x86-64 code that
// writes "Hello from goose-asm" and exits, loadable at any address since it
// reaches its data RIP-relative.

import std;
import os;
import asm from "..";

let SOURCE = embed_file("hello.asm");

// nasm 3.02's bytes for hello.asm (the same with 2.14.02).
let NASM_HEX = "b801000000bf01000000488d353f000000ba150000000f05e81b0000004883f8157509b83c00000031ff0f05b83c000000bf010000000f0531c0488d0d0f000000803c010a740548ffc0ebee48ffc0c348656c6c6f2066726f6d20676f6f73652d61736d0a";

fn main() {
    var l = asm::Listing { .. };
    let err = asm::assemble_listing(l, SOURCE);
    if err.len > 0 {
        print("error: ", err);
        exit(1);
    }

    // The listing: each span is an instruction line of the source.
    let lines = split(SOURCE, '\n');
    for s in l.spans {
        var row: u8[>..] = [];
        format_int(row, s.addr, 16, 4, '0');
        row.append("  ");
        var bytes: u8[>..] = [];
        for b in l.bytes[s.addr..s.addr + s.len] { format_int(bytes, b, 16, 2, '0'); }
        while bytes.len < 21 { bytes.push(' '); }
        row.append(bytes);
        row.push(' ');
        row.append(trim(lines[s.line]));
        print(row);
    }
    print(l.bytes.len, " bytes; entry ", l.entry, " (", l.entry_symbol, ")");

    // The check: nasm's bytes.
    var got: u8[>..] = [];
    for b in l.bytes { format_int(got, b, 16, 2, '0'); }
    if got != NASM_HEX {
        print("FAIL: the bytes differ from nasm's\n  goose-asm ", got, "\n  nasm      ", NASM_HEX);
        exit(1);
    }
    print("ok: the same bytes as nasm -f bin");

    if arg_count() > 1 {
        var path: u8[>..] = [];
        arg(1, path);
        if !write_file(path, l.bytes) { print("cannot write ", path); exit(1); }
        print("wrote ", path);
    }
}
