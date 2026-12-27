import Npm

/- Bounded Yarn block syntax. Retain the actual first value line of
   each entry, including gaps occupied by comments and blank lines. -/
namespace YarnLock
open Native

structure Line where
  number : Nat
  indent : Nat
  key : String
  rhs : String

structure Entry where
  key : String
  line : Nat
  fields : Fields

def scalar (s : String) : Option String := do
  guard (!s.isEmpty)
  let quoted := s.front == '"' || s.front == '\''
  if quoted then guard (s.length ≥ 2 && s.back == s.front)
  else guard (!"@%&*!|>[{`#".contains s.front && !s.startsWith "- " && !s.startsWith "? ")
  let t := if quoted then (s.drop 1).dropRight 1 else s
  guard (!t.isEmpty && t.all fun c => c.isAlphanum || " .-_/@:+~^*=<>()|#%,&".contains c)
  guard ((t.splitOn ": ").length == 1 && (t.splitOn " #").length == 1 && !t.endsWith ":")
  return t

def parseLine (number : Nat) (s : String) : Option Line := do
  let rest := s.dropWhile (· == ' ')
  let indent := s.length - rest.length
  if rest.endsWith ":" then
    return ⟨number,indent,← scalar (rest.dropRight 1),""⟩
  let [key,rhs] := rest.splitOn ": " | none
  return ⟨number,indent,← scalar key,rhs.toSlice.trimAscii.copy⟩

def groups (indent : Nat) (lines : List Line) : Option (List (Line × List Line)) := do
  let mut out : List (Line × List Line) := []
  for l in lines do
    if l.indent == indent then out := (l,[]) :: out
    else
      guard (l.indent > indent)
      let (parent,children) :: rest := out | none
      out := (parent,l :: children) :: rest
  guard (Dpkg.distinct {} (out.map (·.1.key)))
  return out.map fun (l,children) => (l,children.reverse)

def block : Nat → Nat → List Line → Option Fields
  | 0, _, _ => none
  | depth+1, indent, lines => do
    (← groups indent lines).mapM fun (l,children) => do
      if l.rhs.isEmpty then
        guard (!children.isEmpty)
        return (l.key,.obj (← block depth (indent+2) children))
      guard children.isEmpty
      if l.rhs == "{}" then return (l.key,.obj [])
      return (l.key,.str (← scalar l.rhs))

def decode (b : ByteArray) : Option (List Entry) := do
  let s ← String.fromUTF8? b
  let mut lines := []
  for (row,i) in ((s.replace "\r\n" "\n").splitOn "\n").zipIdx do
    guard (row.all fun c => ' ' ≤ c && c ≤ '~')
    let clean := row.dropRightWhile (· == ' ')
    if clean.isEmpty || (clean.dropWhile (· == ' ')).startsWith "#" then continue
    lines := (← parseLine (i+1) clean) :: lines
  (← groups 0 lines.reverse).mapM fun (l,children) => do
    guard (l.rhs.isEmpty)
    let first :: _ := children | none
    return ⟨l.key,first.number,← block 3 2 children⟩

end YarnLock
