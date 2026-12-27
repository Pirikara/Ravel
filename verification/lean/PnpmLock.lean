import Npm

/- A deliberately small pnpm block syntax. Parse the original bytes without
   a YAML-to-JSON adapter. A rejected line excludes the entire input. -/
namespace PnpmLock
open Native

structure Line where
  indent : Nat
  key : String
  rhs : String

def scalar (s : String) : Option String := do
  guard (!s.isEmpty)
  let quoted := s.front == '\'' || s.front == '"'
  if quoted then guard (s.length ≥ 2 && s.back == s.front)
  else guard (!"@%&*!|>[{`".contains s.front && !s.startsWith "- " && !s.startsWith "? ")
  let t := if quoted then (s.drop 1).dropRight 1 else s
  guard (!t.isEmpty && t.all fun c => c.isAlphanum || " .-_/@:+~^*=<>()|".contains c)
  guard ((t.splitOn ": ").length == 1 && !t.endsWith ":")
  return t

def line (s : String) : Option Line := do
  let rest := s.dropWhile (· == ' ')
  let indent := s.length - rest.length
  let key := rest.takeWhile (· != ':')
  let tail := rest.drop key.length
  guard (tail == ":" || tail.startsWith ": ")
  let k ← scalar key
  guard (!k.contains ' ')
  return ⟨indent, k, (tail.drop 1).toSlice.trimAscii.copy⟩

def inlineValue (s : String) : Option Value := do
  if s == "{}" then return .obj []
  if s.startsWith "{" && s.endsWith "}" then
    let l ← line ((s.drop 1).dropRight 1)
    return .obj [(l.key, .str (← scalar l.rhs))]
  return .str (← scalar s)

/-- Each block consumes all lines at its indentation and the complete
    sub-block of every member. Empty mappings must use explicit braces. -/
def block : Nat → Nat → List Line → Option Fields
  | 0, _, _ => none
  | fuel+1, indent, lines => do
    let mut groups : List (Line × List Line) := []
    for l in lines do
      if l.indent == indent then groups := (l,[]) :: groups
      else
        let (parent,children) :: rest := groups | none
        groups := (parent,l :: children) :: rest
    guard (Dpkg.distinct {} (groups.map (·.1.key)))
    groups.mapM fun (l,children) => do
      if l.rhs == "" then
        guard (!children.isEmpty)
        return (l.key, .obj (← block fuel (indent+2) children.reverse))
      guard children.isEmpty
      return (l.key, ← inlineValue l.rhs)

def decode (b : ByteArray) : Option Fields := do
  let s ← String.fromUTF8? b
  let rows := (s.replace "\r\n" "\n").splitOn "\n"
  guard (rows.all fun row => row.all fun c => ' ' ≤ c && c ≤ '~')
  let lines ← (rows.filter fun row => !row.toSlice.trimAscii.isEmpty).mapM line
  block 7 0 lines

end PnpmLock
