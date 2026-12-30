// The Advanced SIMD combinations: every mnemonic of the SIMD tables over
// arrangement, scalar size and element combinations, valid and not, which
// the difftest assembles with goose-asm, llvm-mc and GNU as: goose-asm
// must take every line both take with their word, and take none neither
// takes. The sweep has each form's lines; these have its edges.

namespace a64combos;

import std;

root struct Combos {
    text: u8[>..]  = [],
    ends: i64[>..] = [],
}

fn line(c: Combos&, i: i64) -> const u8[:] { c.text[(if i == 0 { 0 } else { c.ends[i - 1] })..c.ends[i]] }

fn add(c: Combos&, t: const u8[:]) {
    c.text.append(t);
    c.ends.push(c.text.len);
}

let A8:  const u8[:][8]  = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d"];
let W4:  const u8[:][4]  = ["8h", "4s", "2d", "1q"];
let S4:  const u8[:][4]  = ["b", "h", "s", "d"];
let A12: const u8[:][12] = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d", "8h", "4s", "2d", "1q"];

fn build(c: Combos&) {
    let same3: const u8[:][85] = [
        "shadd", "sqadd", "srhadd", "shsub", "sqsub", "cmgt", "cmge", "sshl", "sqshl", "srshl", "sqrshl", "smax", "smin", "sabd",
        "saba", "add", "cmtst", "mla", "mul", "smaxp", "sminp", "sqdmulh", "addp", "uhadd", "uqadd", "urhadd", "uhsub", "uqsub",
        "cmhi", "cmhs", "ushl", "uqshl", "urshl", "uqrshl", "umax", "umin", "uabd", "uaba", "sub", "cmeq", "mls", "pmul", "umaxp",
        "uminp", "sqrdmulh", "and", "bic", "orr", "orn", "eor", "bsl", "bit", "bif", "fmaxnm", "fmla", "fadd", "fmulx", "fcmeq",
        "fmax", "frecps", "fminnm", "fmls", "fsub", "fmin", "frsqrts", "fmaxnmp", "faddp", "fmul", "fcmge", "facge", "fmaxp", "fdiv",
        "fminnmp", "fabd", "fcmgt", "facgt", "fminp", "sqrdmlah", "sqrdmlsh", "sdot", "udot", "usdot", "smmla", "ummla", "usmmla"];
    for m in same3 {
        for t in A8 { add(c, str(m, " v1.", t, ", v2.", t, ", v30.", t)); }
        for z in S4 { add(c, str(m, " ", z, "1, ", z, "2, ", z, "30")); }
    }
    for m in ["fmlal", "fmlsl", "fmlal2", "fmlsl2", "bfdot", "bfmmla", "bfmlalb", "bfmlalt", "sdot", "smmla"] {
        for d in ["2s", "4s"] {
            for n in ["2h", "4h", "8h", "8b", "16b"] { add(c, str(m, " v1.", d, ", v2.", n, ", v31.", n)); }
        }
    }
    for m in ["fcmla", "fcadd"] {
        for t in A8 {
            for r in [0, 90, 180, 270, 45] { add(c, str(m, " v1.", t, ", v2.", t, ", v31.", t, ", #", r)); }
        }
    }
    let diff3: const u8[:][26] = [
        "saddl", "saddw", "ssubl", "ssubw", "addhn", "sabal", "subhn", "sabdl", "smlal", "sqdmlal", "smlsl", "sqdmlsl", "smull",
        "sqdmull", "pmull", "uaddl", "uaddw", "usubl", "usubw", "raddhn", "uabal", "rsubhn", "uabdl", "umlal", "umlsl", "umull"];
    for m0 in diff3 {
        for two in 2 {
            let m = str(m0, if two == 1 { "2" } else { "" });
            for d in W4 {
                for n in A8 {
                    add(c, str(m, " v1.", d, ", v2.", n, ", v31.", n));
                    add(c, str(m, " v1.", d, ", v2.", d, ", v31.", n));
                }
            }
            for d in A8 {
                for n in W4 { add(c, str(m, " v1.", d, ", v2.", n, ", v31.", n)); }
            }
        }
        for d in S4 {
            for n in S4 { add(c, str(m0, " ", d, "1, ", n, "2, ", n, "31")); }
        }
    }
    let misc: const u8[:][71] = [
        "rev64", "rev16", "saddlp", "suqadd", "cls", "cnt", "sadalp", "sqabs", "abs", "xtn", "sqxtn", "fcvtn", "fcvtl", "bfcvtn",
        "frintn", "frintm", "fcvtns", "fcvtms", "fcvtas", "scvtf", "frint32z", "frint64z", "fabs", "frintp", "frintz", "fcvtps",
        "fcvtzs", "urecpe", "frecpe", "frecpx", "rev32", "uaddlp", "usqadd", "clz", "not", "rbit", "uadalp", "sqneg", "neg",
        "sqxtun", "uqxtn", "fcvtxn", "frinta", "frintx", "fcvtnu", "fcvtmu", "fcvtau", "ucvtf", "frint32x", "frint64x", "fneg",
        "frinti", "fcvtpu", "fcvtzu", "ursqrte", "frsqrte", "fsqrt", "shll", "mvn", "saddlv", "uaddlv", "smaxv", "umaxv", "sminv",
        "uminv", "addv", "fmaxnmv", "fminnmv", "fmaxv", "fminv", "sxtl"];
    for m0 in misc {
        for two in 2 {
            let m = str(m0, if two == 1 { "2" } else { "" });
            for d in A12 {
                for n in A12 { add(c, str(m, " v1.", d, ", v31.", n)); }
            }
        }
        for d in S4 {
            for n in S4 { add(c, str(m0, " ", d, "1, ", n, "31")); }
            for n in A8 { add(c, str(m0, " ", d, "1, v31.", n)); }
        }
    }
    for m in ["cmgt", "cmeq", "cmlt", "cmge", "cmle", "fcmgt", "fcmeq", "fcmlt", "fcmge", "fcmle"] {
        for t in A8 {
            add(c, str(m, " v1.", t, ", v31.", t, ", #0"));
            add(c, str(m, " v1.", t, ", v31.", t, ", #0.0"));
        }
        for z in S4 {
            add(c, str(m, " ", z, "1, ", z, "31, #0"));
            add(c, str(m, " ", z, "1, ", z, "31, #0.0"));
        }
    }
    for m in ["shll", "shll2"] {
        for d in W4 {
            for n in A8 {
                for sh in [8, 16, 32] { add(c, str(m, " v1.", d, ", v31.", n, ", #", sh)); }
            }
        }
    }
    for m in ["addp", "faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp"] {
        for z in S4 {
            for n in ["2h", "2s", "4s", "2d", "1d", "4h"] { add(c, str(m, " ", z, "1, v31.", n)); }
        }
    }
    let shifts: const u8[:][30] = [
        "sshr", "ssra", "srshr", "srsra", "shl", "sqshl", "shrn", "rshrn", "sqshrn", "sqrshrn", "sshll", "scvtf", "fcvtzs", "ushr",
        "usra", "urshr", "ursra", "sri", "sli", "sqshlu", "uqshl", "sqshrun", "sqrshrun", "uqshrn", "uqrshrn", "ushll", "ucvtf",
        "fcvtzu", "sxtl", "uxtl"];
    let amounts: const i64[11] = [0, 1, 7, 8, 9, 16, 17, 32, 33, 64, 65];
    for m0 in shifts {
        for two in 2 {
            let m = str(m0, if two == 1 { "2" } else { "" });
            for di in 11 {
                for ni in 11 {
                    let d = A12[di];
                    let n = A12[ni];
                    if !(di == ni || di >= 8 || ni >= 8) { continue; }
                    for sh in amounts { add(c, str(m, " v1.", d, ", v31.", n, ", #", sh)); }
                }
            }
        }
        for d in S4 {
            for n in S4 {
                for sh in [0, 1, 7, 8, 15, 16, 31, 32, 63, 64] { add(c, str(m0, " ", d, "1, ", n, "31, #", sh)); }
            }
        }
    }
    let elems: const u8[:][32] = [
        "mul", "mla", "mls", "sqdmulh", "sqrdmulh", "sqrdmlah", "sqrdmlsh", "smlal", "sqdmlal", "smlsl", "sqdmlsl", "smull", "sqdmull",
        "umlal", "umlsl", "umull", "fmla", "fmls", "fmul", "fmulx", "sdot", "udot", "sudot", "usdot", "bfdot", "bfmlalb", "bfmlalt",
        "fmlal", "fmlsl", "fmlal2", "fmlsl2", "fcmla"];
    let els: const u8[:][15] = ["h[0]", "h[7]", "h[8]", "s[0]", "s[3]", "s[4]", "d[0]", "d[1]", "d[2]", "4b[0]", "4b[3]", "4b[4]",
                                "2h[0]", "2h[3]", "b[0]"];
    for m0 in elems {
        for two in 2 {
            let m = str(m0, if two == 1 { "2" } else { "" });
            for t in A8 {
                for e in els {
                    for rm in [3, 17] { add(c, str(m, " v1.", t, ", v2.", t, ", v", rm, ".", e, if m0 == "fcmla" { ", #90" } else { "" })); }
                }
            }
            for d in ["8h", "4s", "2d"] {
                for n in A8 {
                    for e in ["h[0]", "h[7]", "s[0]", "s[3]", "d[1]"] { add(c, str(m, " v1.", d, ", v2.", n, ", v17.", e)); }
                }
            }
            for d in ["2s", "4s"] {
                for n in ["8b", "16b", "2h", "4h", "8h"] {
                    for e in els { add(c, str(m, " v1.", d, ", v2.", n, ", v17.", e)); }
                }
            }
        }
        for d in S4 {
            for n in S4 {
                for e in ["h[0]", "h[7]", "s[1]", "s[3]", "d[1]"] {
                    for rm in [3, 17] { add(c, str(m0, " ", d, "1, ", n, "2, v", rm, ".", e)); }
                }
            }
        }
    }
    for m in ["movi", "mvni", "orr", "bic"] {
        for t in A8 {
            for imm in ["#0", "#0xff", "#0x1ff", "#0xff00ff00ff00ff00", "#0x5a"] {
                add(c, str(m, " v1.", t, ", ", imm));
                for sh in ["lsl #0", "lsl #8", "lsl #16", "lsl #24", "lsl #4", "msl #8", "msl #16", "msl #0"] { add(c, str(m, " v1.", t, ", ", imm, ", ", sh)); }
            }
        }
        add(c, str(m, " d1, #0xff00ff00ff00ff00"));
        add(c, str(m, " d1, #0x1234"));
    }
    for t in A8 {
        for imm in ["#1.0", "#-2.5", "#31.0", "#0.1", "#0.0", "#0"] { add(c, str("fmov v1.", t, ", ", imm)); }
    }
    for m in ["tbl", "tbx"] {
        for t in ["8b", "16b", "4s"] {
            for n in 1..6 {
                var regs: u8[>..] = [];
                for i in n {
                    if i > 0 { regs.append(", "); }
                    format(regs, "v", (30 + i) % 32, ".16b");
                }
                add(c, str(m, " v1.", t, ", {", regs, "}, v9.", t));
            }
            add(c, str(m, " v1.", t, ", {v2.8b}, v9.", t));
        }
    }
    for z in ["b", "h", "s", "d", "q"] {
        for e in ["b[15]", "h[7]", "s[3]", "d[1]", "b[16]"] {
            add(c, str("dup ", z, "1, v31.", e));
            add(c, str("mov ", z, "1, v31.", e));
        }
    }
}
