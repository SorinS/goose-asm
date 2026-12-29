-- goose-asm's AArch64 check against DeepMind's trusted decoder (in Graken):
-- reads words, one a line in hexadecimal, decodes each with `Arm64.decode`
-- and prints the instruction the model reads, in goose-asm's canonical
-- syntax (never an alias, as the model has none), or `none` when the model
-- does not decode the word. test/arm64_deepmind.goose compares the text
-- with goose-asm's. Built against a Graken checkout by build.sh.
module

import Arm64.Trusted.ISA

open Arm64

/-- `v` in hexadecimal, `0x` first. -/
def hex (v : Nat) : String := "0x" ++ String.ofList (Nat.toDigits 16 v)

def reg (w64 : Bool) : Reg → String
  | .gpr i => (if w64 then "x" else "w") ++ toString i.toNat
  | .sp => if w64 then "sp" else "wsp"
  | .xzr => if w64 then "xzr" else "wzr"

def isW64 : RegWidth → Bool
  | .W64 => true
  | .W32 => false

def condName (c : CondCode) : String :=
  match c with
  | .EQ => "eq" | .NE => "ne" | .CS => "cs" | .CC => "cc" | .MI => "mi" | .PL => "pl"
  | .VS => "vs" | .VC => "vc" | .HI => "hi" | .LS => "ls" | .GE => "ge" | .LT => "lt"
  | .GT => "gt" | .LE => "le" | .AL => "al" | .NV => "nv"

def condBits (b : BitVec 4) : String := condName (CondCode.ofBits b)

def shiftName : ShiftType → String
  | .LSL => "lsl" | .LSR => "lsr" | .ASR => "asr" | .ROR => "ror"

def extName : ExtendType → String
  | .UXTB => "uxtb" | .UXTH => "uxth" | .UXTW => "uxtw" | .UXTX => "uxtx"
  | .SXTB => "sxtb" | .SXTH => "sxth" | .SXTW => "sxtw" | .SXTX => "sxtx"

def addSubName : AddSubOp → String
  | .ADD => "add" | .ADDS => "adds" | .SUB => "sub" | .SUBS => "subs"

def logicalName : LogicalOp → String
  | .AND => "and" | .BIC => "bic" | .ORR => "orr" | .ORN => "orn"
  | .EOR => "eor" | .EON => "eon" | .ANDS => "ands" | .BICS => "bics"

def shifted (r : String) (s : ShiftType) (amt : Nat) : String :=
  if amt == 0 && s == .LSL then r else r ++ ", " ++ shiftName s ++ " #" ++ toString amt

def memWidthSuffix (sz : MemWidth) (signed : Bool) (rt64 : Bool) : String :=
  match sz with
  | .B8 => if signed then "sb" else "b"
  | .H16 => if signed then "sh" else "h"
  | .W32 => if signed && rt64 then "sw" else ""
  | .X64 => ""

def memLog2 (sz : MemWidth) : Nat :=
  match sz with
  | .B8 => 0 | .H16 => 1 | .W32 => 2 | .X64 => 3

def simdLetter : SimdMemSize → String
  | .B8 => "b" | .H16 => "h" | .S32 => "s" | .D64 => "d" | .Q128 => "q"

def simdLog2 : SimdMemSize → Nat
  | .B8 => 0 | .H16 => 1 | .S32 => 2 | .D64 => 3 | .Q128 => 4

def off (o : BitVec 64) : Int := o.toInt

/-- An address: `[base]`, `[base, #o]`, pre- and post-index, a register offset
    (`lsl` for uxtx, the shift shown when the amount is not 0). -/
def addr (a : AddrMode) : String :=
  match a with
  | .Offset b o => if off o == 0 then "[" ++ reg true b ++ "]" else "[" ++ reg true b ++ ", #" ++ toString (off o) ++ "]"
  | .UnscaledOffset b o => if off o == 0 then "[" ++ reg true b ++ "]" else "[" ++ reg true b ++ ", #" ++ toString (off o) ++ "]"
  | .PreIndex b o => "[" ++ reg true b ++ ", #" ++ toString (off o) ++ "]!"
  | .PostIndex b o => "[" ++ reg true b ++ "], #" ++ toString (off o)
  | .RegOffset b i e amt =>
    let x := e == .UXTX || e == .SXTX
    let ix := reg x i
    let tail :=
      if e == .UXTX then (if amt == 0 then "" else ", lsl #" ++ toString amt)
      else ", " ++ extName e ++ (if amt == 0 then "" else " #" ++ toString amt)
    "[" ++ reg true b ++ ", " ++ ix ++ tail ++ "]"

def isUnscaled : AddrMode → Bool
  | .UnscaledOffset _ _ => true
  | _ => false

def vreg (n : VReg) : String := toString n.toNat

def arr (q : Bool) (size : Nat) : String :=
  match size, q with
  | 0, false => "8b" | 0, true => "16b" | 1, false => "4h" | 1, true => "8h"
  | 2, false => "2s" | 2, true => "4s" | 3, false => "1d" | _, _ => "2d"

def vec (n : VReg) (q : Bool) (size : Nat) : String := "v" ++ vreg n ++ "." ++ arr q size

def elem (n : VReg) (sz : Nat) (i : Nat) : String :=
  "v" ++ vreg n ++ "." ++ (match sz with | 0 => "b" | 1 => "h" | 2 => "s" | _ => "d") ++ "[" ++ toString i ++ "]"

def fpWidth (ftype : BitVec 2) : Option String :=
  match ftype.toNat with
  | 0 => some "s" | 1 => some "d" | 3 => some "h" | _ => none

def fp (ftype : BitVec 2) (n : VReg) : String := (fpWidth ftype).getD "?" ++ vreg n

/-- The hint names goose-asm gives (nop is its own constructor). -/
def hintName (n : Nat) : String :=
  match n with
  | 1 => "yield" | 2 => "wfe" | 3 => "wfi" | 4 => "sev" | 5 => "sevl"
  | _ => "hint #" ++ toString n

def barrierOpt (crm : Nat) : String :=
  match crm with
  | 1 => "oshld" | 2 => "oshst" | 3 => "osh" | 5 => "nshld" | 6 => "nshst" | 7 => "nsh"
  | 9 => "ishld" | 10 => "ishst" | 11 => "ish" | 13 => "ld" | 14 => "st" | 15 => "sy"
  | n => "#" ++ toString n

/-- A system register by its encoding: S<op0>_<op1>_C<n>_C<m>_<op2>. -/
def sysregName (s : BitVec 15) : String :=
  let v := s.toNat
  "s" ++ toString (2 + (v >>> 14) % 2) ++ "_" ++ toString ((v >>> 11) % 8) ++ "_c" ++ toString ((v >>> 7) % 16) ++
    "_c" ++ toString ((v >>> 3) % 16) ++ "_" ++ toString (v % 8)

/-- The three-same integer and floating-point instructions goose-asm encodes. -/
def threeSame (q u : Bool) (size : BitVec 2) (rm : VReg) (opcode : BitVec 5) (rn rd : VReg) : String :=
  let o := opcode.toNat
  let s := size.toNat
  let v3 (name : String) (sz : Nat) := name ++ " " ++ vec rd q sz ++ ", " ++ vec rn q sz ++ ", " ++ vec rm q sz
  if o >= 0x18 then
    let a := size.getLsbD 1
    let sz := 2 + (if size.getLsbD 0 then 1 else 0)
    let name := match u, a, o with
      | false, false, 0x1A => "fadd" | false, true, 0x1A => "fsub" | true, false, 0x1B => "fmul"
      | true, false, 0x1F => "fdiv" | false, false, 0x1E => "fmax" | false, true, 0x1E => "fmin"
      | false, false, 0x18 => "fmaxnm" | false, true, 0x18 => "fminnm" | false, false, 0x1C => "fcmeq"
      | true, false, 0x1C => "fcmge" | true, true, 0x1C => "fcmgt" | true, false, 0x1A => "faddp"
      | true, false, 0x1E => "fmaxp" | true, true, 0x1E => "fminp"
      | _, _, _ => "?fp3same"
    v3 name sz
  else if o == 3 then
    let name := if u then (if s == 0 then "eor" else "?logic") else
      match s with | 0 => "and" | 1 => "bic" | 2 => "orr" | _ => "orn"
    v3 name 0
  else
    let name := match u, o with
      | false, 0x10 => "add" | true, 0x10 => "sub" | false, 0x13 => "mul"
      | false, 0x06 => "cmgt" | true, 0x06 => "cmhi" | false, 0x07 => "cmge" | true, 0x07 => "cmhs"
      | false, 0x11 => "cmtst" | true, 0x11 => "cmeq" | false, 0x17 => "addp"
      | false, 0x0C => "smax" | true, 0x0C => "umax" | false, 0x0D => "smin" | true, 0x0D => "umin"
      | false, 0x14 => "smaxp" | true, 0x14 => "umaxp" | false, 0x15 => "sminp" | true, 0x15 => "uminp"
      | _, _ => "?3same"
    v3 name s

def twoRegMisc (q u : Bool) (size : BitVec 2) (opcode : BitVec 5) (rn rd : VReg) : String :=
  let o := opcode.toNat
  let s := size.toNat
  let v2 (name : String) (sz : Nat) := name ++ " " ++ vec rd q sz ++ ", " ++ vec rn q sz
  let fsz := 2 + (if size.getLsbD 0 then 1 else 0)
  match u, o with
  | false, 0x0B => v2 "abs" s
  | true, 0x0B => v2 "neg" s
  | false, 0x05 => if s == 0 then v2 "cnt" 0 else "?misc"
  | true, 0x05 => if s == 0 then v2 "not" 0 else "?misc"
  | false, 0x1D => if size.getLsbD 1 then "?misc" else v2 "scvtf" fsz
  | true, 0x1D => if size.getLsbD 1 then "?misc" else v2 "ucvtf" fsz
  | false, 0x1B => if size.getLsbD 1 then v2 "fcvtzs" fsz else "?misc"
  | true, 0x1B => if size.getLsbD 1 then v2 "fcvtzu" fsz else "?misc"
  | _, _ => "?misc"

def acrossLanes (q u : Bool) (size : BitVec 2) (opcode : BitVec 5) (rn rd : VReg) : String :=
  let s := size.toNat
  let name := match u, opcode.toNat with
    | false, 0x1B => "addv" | false, 0x0A => "smaxv" | true, 0x0A => "umaxv"
    | false, 0x1A => "sminv" | true, 0x1A => "uminv" | _, _ => "?across"
  let d := (match s with | 0 => "b" | 1 => "h" | 2 => "s" | _ => "d") ++ vreg rd
  name ++ " " ++ d ++ ", " ++ vec rn q s

/-- Shifts by an immediate and (immh 0) the modified immediates. -/
def immShift (q op : Bool) (immh : BitVec 4) (immb : BitVec 3) (opcode : BitVec 5) (rn rd : VReg) : String :=
  if immh.toNat == 0 then
    let imm8 := immb.toNat * 32 + rn.toNat
    let cmode := opcode.toNat / 2
    if opcode.toNat % 2 == 1 then "?modimm"
    else if cmode == 14 && op then
      let v := (List.range 8).foldl (fun acc i => if imm8 &&& (1 <<< i) != 0 then acc ||| (0xFF <<< (8 * i)) else acc) 0
      "movi " ++ vec rd q 3 ++ ", #" ++ hex v
    else if cmode == 14 then "movi " ++ vec rd q 0 ++ ", #" ++ hex imm8
    else if cmode &&& 0xD == 8 then
      let sh := (cmode / 2 % 2) * 8
      (if op then "mvni " else "movi ") ++ vec rd q 1 ++ ", #" ++ hex imm8 ++ (if sh == 0 then "" else ", lsl #" ++ toString sh)
    else if cmode &&& 0x9 == 0 then
      let sh := (cmode / 2 % 4) * 8
      (if op then "mvni " else "movi ") ++ vec rd q 2 ++ ", #" ++ hex imm8 ++ (if sh == 0 then "" else ", lsl #" ++ toString sh)
    else "?modimm"
  else
    let h := immh.toNat
    let size := if h >= 8 then 3 else if h >= 4 then 2 else if h >= 2 then 1 else 0
    let esize := 8 <<< size
    let immhb := h * 8 + immb.toNat
    let name := match op, opcode.toNat with
      | false, 0x0A => "shl" | false, 0x00 => "sshr" | true, 0x00 => "ushr"
      | false, 0x02 => "ssra" | true, 0x02 => "usra" | _, _ => "?shift"
    let shift : Int := if opcode.toNat == 0x0A then (immhb : Int) - esize else 2 * (esize : Int) - immhb
    name ++ " " ++ vec rd q size ++ ", " ++ vec rn q size ++ ", #" ++ toString shift

def insDup (q op : Bool) (imm5 : BitVec 5) (imm4 : BitVec 4) (rn rd : VReg) : String :=
  let i5 := imm5.toNat
  let sz := if i5 % 2 == 1 then 0 else if i5 % 4 == 2 then 1 else if i5 % 8 == 4 then 2 else 3
  let idx := i5 >>> (sz + 1)
  if op then "ins " ++ elem rd sz idx ++ ", " ++ elem rn sz (imm4.toNat >>> sz)
  else match imm4.toNat with
    | 0 => "dup " ++ vec rd q sz ++ ", " ++ elem rn sz idx
    | 1 => "dup " ++ vec rd q sz ++ ", " ++ reg (sz == 3) (Reg.fromZRBits rn)
    | 3 => "ins " ++ elem rd sz idx ++ ", " ++ reg (sz == 3) (Reg.fromZRBits rn)
    | 7 => "umov " ++ reg q (Reg.fromZRBits rd) ++ ", " ++ elem rn sz idx
    | 5 => "smov " ++ reg q (Reg.fromZRBits rd) ++ ", " ++ elem rn sz idx
    | _ => "?insdup"

def simdElemText (e : SimdElemInstr) : String :=
  match e with
  | .int false q op is32 index rm rn rd =>
    let name := match op with | .mul => "mul" | .mla => "mla" | .mls => "mls" | _ => "?elem"
    let sz := if is32 then 2 else 1
    name ++ " " ++ vec rd q sz ++ ", " ++ vec rn q sz ++ ", " ++ elem rm sz index.toNat
  | .fp false q op prec index rm rn rd =>
    let name := match op with | .fmul => "fmul" | .fmla => "fmla" | .fmls => "fmls" | _ => "?elem"
    let sz := match prec with | .h => 1 | .s => 2 | .d => 3
    name ++ " " ++ vec rd q sz ++ ", " ++ vec rn q sz ++ ", " ++ elem rm sz index.toNat
  | _ => "?elem"

/-- The text of the instruction the model reads. -/
def text (i : Instr) : String :=
  match i with
  | .adr page rd o => (if page then "adrp " else "adr ") ++ reg true rd ++ ", #" ++ toString (off o)
  | .addSubImm w op rd rn imm sh =>
    addSubName op ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", #" ++ toString imm.toNat ++ (if sh then ", lsl #12" else "")
  | .logicalImm w op rd rn mask =>
    let m := if isW64 w then mask.toNat else mask.toNat % (2 ^ 32)
    logicalName op ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", #" ++ hex m
  | .moveWide w op rd imm hw =>
    let name := match op with | .MOVN => "movn" | .MOVZ => "movz" | .MOVK => "movk"
    name ++ " " ++ reg (isW64 w) rd ++ ", #" ++ hex imm.toNat ++ (if hw == 0 then "" else ", lsl #" ++ toString hw)
  | .bitfield w op rd rn immr imms =>
    let name := match op with | .SBFM => "sbfm" | .BFM => "bfm" | .UBFM => "ubfm"
    name ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", #" ++ toString immr ++ ", #" ++ toString imms
  | .extr w rd rn rm lsb => "extr " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", " ++ reg (isW64 w) rm ++ ", #" ++ toString lsb
  | .b o => "b #" ++ toString (off o)
  | .bl o => "bl #" ++ toString (off o)
  | .bCond c o => "b." ++ condName c ++ " #" ++ toString (off o)
  | .cbz w nz rt o => (if nz then "cbnz " else "cbz ") ++ reg (isW64 w) rt ++ ", #" ++ toString (off o)
  | .tbz _ nz rt bit o => (if nz then "tbnz " else "tbz ") ++ reg (bit >= 32) rt ++ ", #" ++ toString bit ++ ", #" ++ toString (off o)
  | .br rn => "br " ++ reg true rn
  | .blr rn => "blr " ++ reg true rn
  | .ret rn => if rn == .gpr 30 then "ret" else "ret " ++ reg true rn
  | .nop => "nop"
  | .hint imm => hintName imm.toNat
  | .barrier crm op2 =>
    match op2.toNat with
    | 4 => "dsb " ++ barrierOpt crm.toNat
    | 5 => "dmb " ++ barrierOpt crm.toNat
    | 6 => if crm.toNat == 15 then "isb" else "isb #" ++ toString crm.toNat
    | _ => "?barrier"
  | .sysReg isRead s rt => if isRead then "mrs " ++ reg true rt ++ ", " ++ sysregName s else "msr " ++ sysregName s ++ ", " ++ reg true rt
  | .msrDitImm imm => "msr dit, #" ++ toString imm.toNat
  | .system isHalt imm => (if isHalt then "brk #" else "svc #") ++ toString imm.toNat
  | .logicalShift w op rd rn rm s amt =>
    logicalName op ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", " ++ shifted (reg (isW64 w) rm) s amt
  | .addSubShift w op rd rn rm s amt =>
    addSubName op ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", " ++ shifted (reg (isW64 w) rm) s amt
  | .addSubExt w op rd rn rm e amt =>
    let w64 := isW64 w
    let sp := rd == .sp || rn == .sp
    let rmx := w64 && (e == .UXTX || e == .SXTX)
    let ownLsl := e == (if w64 then .UXTX else .UXTW)
    let tail := if sp && ownLsl then (if amt == 0 then "" else ", lsl #" ++ toString amt)
      else ", " ++ extName e ++ (if amt == 0 then "" else " #" ++ toString amt)
    addSubName op ++ " " ++ reg w64 rd ++ ", " ++ reg w64 rn ++ ", " ++ reg rmx rm ++ tail
  | .addSubCarry w op rd rn rm =>
    let name := match op with | .ADD => "adc" | .ADDS => "adcs" | .SUB => "sbc" | .SUBS => "sbcs"
    name ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", " ++ reg (isW64 w) rm
  | .condCompareReg w isSub rn rm nzcv c =>
    (if isSub then "ccmp " else "ccmn ") ++ reg (isW64 w) rn ++ ", " ++ reg (isW64 w) rm ++ ", #" ++ toString nzcv.toNat ++ ", " ++ condName c
  | .condCompareImm w isSub rn imm nzcv c =>
    (if isSub then "ccmp " else "ccmn ") ++ reg (isW64 w) rn ++ ", #" ++ toString imm.toNat ++ ", #" ++ toString nzcv.toNat ++ ", " ++ condName c
  | .condSelect w op rd rn rm c =>
    let name := match op with | .CSEL => "csel" | .CSINC => "csinc" | .CSINV => "csinv" | .CSNEG => "csneg"
    name ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", " ++ reg (isW64 w) rm ++ ", " ++ condName c
  | .dataProc1 w op rd rn =>
    let name := match op with | .RBIT => "rbit" | .REV16 => "rev16" | .REV32 => "rev32" | .REV => "rev" | .CLZ => "clz" | .CLS => "cls"
    name ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn
  | .dataProc2 w op rd rn rm =>
    let name := match op with | .UDIV => "udiv" | .SDIV => "sdiv" | .LSLV => "lslv" | .LSRV => "lsrv" | .ASRV => "asrv" | .RORV => "rorv"
    name ++ " " ++ reg (isW64 w) rd ++ ", " ++ reg (isW64 w) rn ++ ", " ++ reg (isW64 w) rm
  | .dataProc3 w op rd rn rm ra =>
    let w64 := isW64 w
    match op with
    | .MADD => "madd " ++ reg w64 rd ++ ", " ++ reg w64 rn ++ ", " ++ reg w64 rm ++ ", " ++ reg w64 ra
    | .MSUB => "msub " ++ reg w64 rd ++ ", " ++ reg w64 rn ++ ", " ++ reg w64 rm ++ ", " ++ reg w64 ra
    | .SMADDL => "smaddl " ++ reg true rd ++ ", " ++ reg false rn ++ ", " ++ reg false rm ++ ", " ++ reg true ra
    | .SMSUBL => "smsubl " ++ reg true rd ++ ", " ++ reg false rn ++ ", " ++ reg false rm ++ ", " ++ reg true ra
    | .UMADDL => "umaddl " ++ reg true rd ++ ", " ++ reg false rn ++ ", " ++ reg false rm ++ ", " ++ reg true ra
    | .UMSUBL => "umsubl " ++ reg true rd ++ ", " ++ reg false rn ++ ", " ++ reg false rm ++ ", " ++ reg true ra
    | .SMULH => "smulh " ++ reg true rd ++ ", " ++ reg true rn ++ ", " ++ reg true rm
    | .UMULH => "umulh " ++ reg true rd ++ ", " ++ reg true rn ++ ", " ++ reg true rm
  | .ldr w sz signed rt a =>
    let base := if isUnscaled a then "ldur" else "ldr"
    base ++ memWidthSuffix sz signed (isW64 w) ++ " " ++ reg (isW64 w) rt ++ ", " ++ addr a
  | .ldrLit w signed rt o => (if signed then "ldrsw " else "ldr ") ++ reg (isW64 w) rt ++ ", #" ++ toString (off o)
  | .str sz rt a =>
    let base := if isUnscaled a then "stur" else "str"
    base ++ memWidthSuffix sz false false ++ " " ++ reg (sz == .X64) rt ++ ", " ++ addr a
  | .ldp w signed rt1 rt2 a => (if signed then "ldpsw " else "ldp ") ++ reg (isW64 w) rt1 ++ ", " ++ reg (isW64 w) rt2 ++ ", " ++ addr a
  | .stp w rt1 rt2 a => "stp " ++ reg (isW64 w) rt1 ++ ", " ++ reg (isW64 w) rt2 ++ ", " ++ addr a
  | .ldrSimd sz vt a => (if isUnscaled a then "ldur " else "ldr ") ++ simdLetter sz ++ vreg vt ++ ", " ++ addr a
  | .strSimd sz vt a => (if isUnscaled a then "stur " else "str ") ++ simdLetter sz ++ vreg vt ++ ", " ++ addr a
  | .ldrSimdLit sz vt o => "ldr " ++ simdLetter sz ++ vreg vt ++ ", #" ++ toString (off o)
  | .ldpSimd sz vt1 vt2 a => "ldp " ++ simdLetter sz ++ vreg vt1 ++ ", " ++ simdLetter sz ++ vreg vt2 ++ ", " ++ addr a
  | .stpSimd sz vt1 vt2 a => "stp " ++ simdLetter sz ++ vreg vt1 ++ ", " ++ simdLetter sz ++ vreg vt2 ++ ", " ++ addr a
  | .simdLdSt1Multi isLoad q size n rn post rm vt =>
    let regs := (List.range n).map (fun k => vec (vt + BitVec.ofNat 5 k) q size.toNat)
    let list := "{" ++ ", ".intercalate regs ++ "}"
    let tail := if !post then "" else if rm.toNat == 31 then ", #" ++ toString ((8 <<< (if q then 1 else 0)) * n) else ", x" ++ toString rm.toNat
    (if isLoad then "ld1 " else "st1 ") ++ list ++ ", [" ++ reg true rn ++ "]" ++ tail
  | .fmovGprVec sf ftype rmode opcode rn rd =>
    let g (n : VReg) := reg sf (Reg.fromZRBits n)
    match rmode.toNat, opcode.toNat with
    | 0, 7 => "fmov " ++ fp ftype rd ++ ", " ++ g rn
    | 0, 6 => "fmov " ++ g rd ++ ", " ++ fp ftype rn
    | 0, 2 => "scvtf " ++ fp ftype rd ++ ", " ++ g rn
    | 0, 3 => "ucvtf " ++ fp ftype rd ++ ", " ++ g rn
    | 3, 0 => "fcvtzs " ++ g rd ++ ", " ++ fp ftype rn
    | 3, 1 => "fcvtzu " ++ g rd ++ ", " ++ fp ftype rn
    | _, _ => "?fmovgpr"
  | .fpDataProc1 ftype opcode rn rd =>
    let o := opcode.toNat
    if o / 4 == 1 then "fcvt " ++ fp (BitVec.ofNat 2 (o % 4)) rd ++ ", " ++ fp ftype rn
    else
      let name := match o with
        | 0 => "fmov" | 1 => "fabs" | 2 => "fneg" | 3 => "fsqrt" | 8 => "frintn" | 9 => "frintp"
        | 10 => "frintm" | 11 => "frintz" | 12 => "frinta" | 14 => "frintx" | 15 => "frinti" | _ => "?fp1"
      name ++ " " ++ fp ftype rd ++ ", " ++ fp ftype rn
  | .fpDataProc2 ftype rm opcode rn rd =>
    let name := match opcode.toNat with
      | 0 => "fmul" | 1 => "fdiv" | 2 => "fadd" | 3 => "fsub" | 4 => "fmax" | 5 => "fmin"
      | 6 => "fmaxnm" | 7 => "fminnm" | 8 => "fnmul" | _ => "?fp2"
    name ++ " " ++ fp ftype rd ++ ", " ++ fp ftype rn ++ ", " ++ fp ftype rm
  | .fpCompare ftype rm _ rn opcode2 =>
    let o := opcode2.toNat
    (if o &&& 16 != 0 then "fcmpe " else "fcmp ") ++ fp ftype rn ++ (if o &&& 8 != 0 then ", #0.0" else ", " ++ fp ftype rm)
  | .fpCondCompare ftype rm c rn op nzcv =>
    (if op then "fccmpe " else "fccmp ") ++ fp ftype rn ++ ", " ++ fp ftype rm ++ ", #" ++ toString nzcv.toNat ++ ", " ++ condBits c
  | .fpCondSelect ftype rm c rn rd => "fcsel " ++ fp ftype rd ++ ", " ++ fp ftype rn ++ ", " ++ fp ftype rm ++ ", " ++ condBits c
  | .fpDataProc3 ftype o1 rm o0 ra rn rd =>
    let name := match o1, o0 with | false, false => "fmadd" | false, true => "fmsub" | true, false => "fnmadd" | true, true => "fnmsub"
    name ++ " " ++ fp ftype rd ++ ", " ++ fp ftype rn ++ ", " ++ fp ftype rm ++ ", " ++ fp ftype ra
  | .simdImmShift q op immh immb opcode rn rd => immShift q op immh immb opcode rn rd
  | .simdInsDup q op imm5 imm4 rn rd => insDup q op imm5 imm4 rn rd
  | .simdThreeSame q u size rm opcode rn rd => threeSame q u size rm opcode rn rd
  | .simdTwoRegMisc q u size opcode rn rd => twoRegMisc q u size opcode rn rd
  | .simdAcrossLanes q u size opcode rn rd => acrossLanes q u size opcode rn rd
  | .simdPermute q size rm opcode rn rd =>
    let name := match opcode.toNat with
      | 1 => "uzp1" | 2 => "trn1" | 3 => "zip1" | 5 => "uzp2" | 6 => "trn2" | 7 => "zip2" | _ => "?permute"
    name ++ " " ++ vec rd q size.toNat ++ ", " ++ vec rn q size.toNat ++ ", " ++ vec rm q size.toNat
  | .simdExt q rm imm4 rn rd => "ext " ++ vec rd q 0 ++ ", " ++ vec rn q 0 ++ ", " ++ vec rm q 0 ++ ", #" ++ toString imm4.toNat
  | .simdFmulElem2s idx rm rn rd => "fmul " ++ vec rd false 2 ++ ", " ++ vec rn false 2 ++ ", " ++ elem rm 2 idx.toNat
  | .simdElem e => simdElemText e
  | _ => "?" ++ String.ofList ((toString (repr i)).toList.takeWhile (· != ' '))

public def main (args : List String) : IO UInt32 := do
  let some path := args.head?
    | do IO.eprintln "usage: arm64_decode WORDS"; return 2
  let content ← IO.FS.readFile path
  for l in content.splitOn "\n" do
    let cs := l.toList.filter (fun c => !c.isWhitespace)
    if cs.isEmpty then continue
    let v := cs.foldl (fun acc c => acc * 16 + (if c.isDigit then c.toNat - '0'.toNat else c.toLower.toNat - 'a'.toNat + 10)) 0
    let t := String.ofList cs
    match decode (BitVec.ofNat 32 v) with
    | none => IO.println (t ++ "\tnone")
    | some i => IO.println (t ++ "\t" ++ text i)
  return 0
