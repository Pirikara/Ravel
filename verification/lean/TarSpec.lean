import Std

namespace Tar

inductive Issue where
  | invalid | unsupported | limit
  deriving Repr

abbrev Check := Except Issue

structure Header where
  tag : UInt8
  name : String
  link : String
  size : Nat

structure Overrides where
  path : Option String := none
  link : Option String := none
  capability : Bool := false

structure Member where
  start : Nat
  header : Nat
  name : String
  kind : String
  link : String
  size : Nat
  deriving Repr

def blockEnd (i n : Nat) := i + 512 + (n + 511) / 512 * 512
def Member.next (m : Member) := blockEnd m.header m.size

def zeros (b : ByteArray) (i j : Nat) : Bool :=
  b.foldl (fun ok x => ok && x == 0) true i j

def text (b : ByteArray) : Check String := do
  let some s := String.fromUTF8? b | throw .unsupported
  if s.any (fun c => c.toNat < 32 || (127 ≤ c.toNat && c.toNat ≤ 159)) then throw .unsupported
  return s

def field (b : ByteArray) (i n : Nat) : Check String := do
  let part := b.extract i (i+n)
  let k := (part.findIdx? (· == 0)).getD n
  if !zeros part k n then throw .unsupported
  text (part.extract 0 k)

def octal (b : ByteArray) (i n : Nat) : Check Nat := do
  if b[i]! >= 128 then throw .unsupported
  let part := b.extract i (i+n)
  let k := (part.findIdx? (· == 0)).getD n
  if !part.foldl (fun ok x => ok && (x == 0 || x == 32)) true k n then throw .invalid
  let s := (← text (part.extract 0 k)).trim
  if s.isEmpty || !s.all (fun c => '0' ≤ c && c ≤ '7') then throw .invalid
  return s.foldl (fun v c => 8*v + (c.toNat-48)) 0

/-- One physical header. Only fields relevant to framing and identity are projected. -/
def headerAt (b : ByteArray) (i : Nat) : Check Header := do
  if i+512 > b.size then throw .invalid
  let magic := b.extract (i+257) (i+265)
  -- Literal bytes keep embedded NULs distinct from the version digits in compiled code.
  let gnu := magic == ⟨#[117,115,116,97,114,32,32,0]⟩
  if !gnu && magic != ⟨#[117,115,116,97,114,0,48,48]⟩ then throw .unsupported
  if !zeros b (i + if gnu then 345 else 500) (i+512) then throw .unsupported
  let add := fun (sum : Nat) (x : UInt8) => sum+x.toNat
  let checksum := b.foldl add 256 i (i+148) + b.foldl add 0 (i+156) (i+512)
  if (← octal b (i+148) 8) != checksum then throw .invalid
  let name ← field b i 100
  let dir ← field b (i+345) 155
  let size ← octal b (i+124) 12
  let link ← field b (i+157) 100
  return ⟨b[i+156]!, if dir.isEmpty then name else dir ++ "/" ++ name, link, size⟩

/-- Parse length-prefixed PAX records as bytes. The capability value is opaque. -/
def extensions (data : ByteArray) : Check Overrides := do
  if data.isEmpty then throw .invalid
  let mut o : Overrides := {}
  let mut i := 0
  for _ in [:3] do
    if i == data.size then return o
    let some sp := data.findIdx? (· == 32) i | throw .invalid
    if sp-i > 5 || data[i]! == 48 then throw .invalid
    let digits ← text (data.extract i sp)
    let some len := digits.toNat? | throw .invalid
    let stop := i+len
    if stop > data.size || stop ≤ sp+3 || data[stop-1]! != 10 then throw .invalid
    let some eq := data.findIdx? (· == 61) (sp+1) | throw .invalid
    if eq ≥ stop-2 then throw .invalid
    let key ← text (data.extract (sp+1) eq)
    let value := data.extract (eq+1) (stop-1)
    if key == "path" && o.path.isNone then
      o := {o with path := some (← text value)}
    else if key == "linkpath" && o.link.isNone then
      o := {o with link := some (← text value)}
    else if key == "SCHILY.xattr.security.capability" && !o.capability then
      o := {o with capability := true}
    else throw .unsupported
    i := stop
  if i != data.size then throw .unsupported
  return o

def safe (s : String) (dir : Bool) : Bool :=
  let p := if dir && s.endsWith "/" then s.dropRight 1 else s
  (dir && p == ".") || (!p.contains '\\' &&
    (p.splitOn "/").all fun t => !t.isEmpty && t != "." && t != "..")

def resolve (o : Overrides) (h : Header) : Check (String × String × String) := do
  let name := o.path.getD h.name
  let link := o.link.getD h.link
  let kind ← match h.tag with
    | 48 | 0 => pure "file"
    | 49 => pure "hardlink"
    | 50 => pure "symlink"
    | 53 => pure "directory"
    | _ => throw .unsupported
  if !safe name (kind == "directory") then throw .unsupported
  if kind != "file" && h.size != 0 then throw .invalid
  let isLink := kind == "hardlink" || kind == "symlink"
  if isLink != !link.isEmpty then throw .invalid
  if kind == "hardlink" && !safe link false then throw .unsupported
  return (name, kind, link)

def member (start pos : Nat) (o : Overrides) (h : Header) : Check Member :=
  match resolve o h with
  | .ok (name,kind,link) => .ok ⟨start, pos, name, kind, link, h.size⟩
  | .error e => .error e

def Fits (b : ByteArray) (i n : Nat) : Prop :=
  blockEnd i n ≤ b.size ∧ zeros b (i+512+n) (blockEnd i n) = true

def Ending (b : ByteArray) (i : Nat) : Prop :=
  zeros b i (i+512) = true ∧ i + 1024 ≤ b.size ∧ b.size % 512 = 0 ∧ zeros b i b.size = true

/-- A logical member spans exactly one ordinary record, optionally preceded
    by one local PAX record whose padded end is the ordinary header offset. -/
inductive Segment (b : ByteArray) (i : Nat) : Member → Prop where
  | plain {h m} : headerAt b i = .ok h → h.tag ≠ 120 → Fits b i h.size →
      member i i {} h = .ok m → Segment b i m
  | extended {x o h m j} : headerAt b i = .ok x → x.tag = 120 → x.size ≤ 16384 →
      Fits b i x.size → extensions (b.extract (i+512) (i+512+x.size)) = .ok o →
      j = blockEnd i x.size → headerAt b j = .ok h → Fits b j h.size →
      member i j o h = .ok m → Segment b i m

/-- No choice of a later header is permitted. The endpoint includes the whole zero tail. -/
inductive Covers (b : ByteArray) : Nat → List Member → Prop where
  | finish {i} : Ending b i → Covers b i []
  | more {i m ms} : zeros b i (i+512) = false → Segment b i m →
      Covers b m.next ms → Covers b i (m :: ms)

end Tar
