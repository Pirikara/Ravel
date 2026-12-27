import Std

/- Lexical definitions for the native document. Offsets count bytes. Keep
   number spellings so that 1.0 and 1e0 cannot stand in for an integer. -/
namespace Native

inductive Token where
  | lbrace | rbrace | lbracket | rbracket | colon | comma
  | str (text : String)
  | num (text : String)
  | literal (s : String)

/-- NUL, like EOF, cannot be consumed as a JSON character outside an escape. -/
@[inline] def byte (b : ByteArray) (i : Nat) : Nat :=
  if h : i < b.size then b[i].toNat else 0

def space (x : Nat) : Bool := x == 32 || x == 9 || x == 10 || x == 13
def digit (x : Nat) : Bool := 48 ≤ x && x ≤ 57

def span (b : ByteArray) (p : Nat → Bool) (i : Nat) : Nat :=
  if h : i < b.size then
    if p b[i].toNat then span b p (i+1) else i
  else i
termination_by b.size - i

def hex (x : Nat) : Option Nat :=
  if digit x then some (x-48)
  else if 65 ≤ x ∧ x ≤ 70 then some (x-55)
  else if 97 ≤ x ∧ x ≤ 102 then some (x-87)
  else none

def quad (b : ByteArray) (i : Nat) : Option Nat := do
  let a ← hex (byte b i)
  let c ← hex (byte b (i+1))
  let d ← hex (byte b (i+2))
  let e ← hex (byte b (i+3))
  return ((a*16+c)*16+d)*16+e

def escape (b : ByteArray) (i : Nat) : Option (Char × Nat) := do
  match byte b i with
  | 34 => return ('"', i+1)
  | 47 => return ('/', i+1)
  | 92 => return ('\\', i+1)
  | 98 => return ('\x08', i+1)
  | 102 => return ('\x0c', i+1)
  | 110 => return ('\n', i+1)
  | 114 => return ('\r', i+1)
  | 116 => return ('\t', i+1)
  | 117 =>
    let hi ← quad b (i+1)
    if hi < 0xd800 || hi > 0xdfff then return (Char.ofNat hi, i+5)
    guard (hi < 0xdc00 && byte b (i+5) == 92 && byte b (i+6) == 117)
    let lo ← quad b (i+7)
    guard (0xdc00 ≤ lo && lo ≤ 0xdfff)
    return (Char.ofNat (0x10000 + (hi-0xd800)*1024 + (lo-0xdc00)), i+11)
  | _ => none

def plain (x : Nat) : Bool := x ≥ 32 && x != 34 && x != 92

/-- Decode each maximal unescaped run as UTF-8. Consume escapes before
    comparing keys, including a high/low pair denoting a single scalar. -/
def quoted (b : ByteArray) (i : Nat) (acc : String) : Option (String × Nat) :=
  let j := span b plain i
  match String.fromUTF8? (b.extract i j) with
  | none => none
  | some text =>
    if byte b j = 34 then some (acc ++ text, j+1)
    else if byte b j = 92 then
      match escape b (j+1) with
      | some (c,k) => if k > i ∧ k ≤ b.size then quoted b k ((acc ++ text).push c) else none
      | none => none
    else none
termination_by b.size - i
decreasing_by omega

def digits (b : ByteArray) (i : Nat) : Option Nat :=
  if digit (byte b i) then some (span b digit (i+1)) else none

def number (b : ByteArray) (start : Nat) : Option (Token × Nat) := do
  let i := if byte b start == 45 then start+1 else start
  let j ← if byte b i == 48 then some (i+1) else digits b i
  let k ← if byte b j == 46 then digits b (j+1) else some j
  let stop ← if byte b k == 69 || byte b k == 101 then
      digits b (if byte b (k+1) == 43 || byte b (k+1) == 45 then k+2 else k+1)
    else some k
  let text ← String.fromUTF8? (b.extract start stop)
  return (.num text, stop)

def keyword (b : ByteArray) (i : Nat) (s : String) : Option (Token × Nat) :=
  let j := i+s.utf8ByteSize
  if b.extract i j == s.toUTF8 then some (.literal s,j) else none

def token (b : ByteArray) (i : Nat) : Option (Token × Nat) :=
  match byte b i with
  | 123 => some (.lbrace,i+1)
  | 125 => some (.rbrace,i+1)
  | 91 => some (.lbracket,i+1)
  | 93 => some (.rbracket,i+1)
  | 58 => some (.colon,i+1)
  | 44 => some (.comma,i+1)
  | 34 => (quoted b (i+1) "").map fun (s,j) => (.str s,j)
  | 116 => keyword b i "true"
  | 102 => keyword b i "false"
  | 110 => keyword b i "null"
  | _ => number b i

end Native
