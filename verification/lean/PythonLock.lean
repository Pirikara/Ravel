import Projection

/- Small TOML language for the two lock profiles. Keep table boundaries,
   package order and quoted text. Never recover by skipping a bad line. -/
namespace PythonLock
open Native

inductive Token where
  | word (s : String)
  | quoted (s : String)
  | sym (c : Char)
  deriving DecidableEq

abbrev Line := List Token

private def flush (word : String) (ts : Line) :=
  if word.isEmpty then ts else Token.word word :: ts

private def lex (s : String) : Option (List Line) := do
  let mut quote := none
  let mut escaped := false
  let mut comment := false
  let mut stack : List Char := []
  let mut word := ""
  let mut ts : Line := []
  let mut lines := []
  for c in (s ++ "\n").toList do
    guard (c == '\n' || c == '\t' || (c.toNat ≥ 32 && c.toNat != 127))
    if let some q := quote then
      guard (c != '\n')
      if escaped then
        guard (c == '"' || c == '\\')
        word := word.push c
        escaped := false
      else if c == q then
        ts := .quoted word :: ts
        word := ""
        quote := none
      else if c == '\\' && q == '"' then escaped := true
      else word := word.push c
    else if c == '\n' then
      comment := false
      guard (!stack.contains '}' && (stack.isEmpty || ts.contains (.sym '=')))
      ts := flush word ts
      word := ""
      if stack.isEmpty && !ts.isEmpty then
        lines := ts.reverse :: lines
        ts := []
    else if !comment then
      if c.isAlphanum || c == '-' || c == '_' then word := word.push c
      else
        ts := flush word ts
        word := ""
        if c == '#' then comment := true
        else if c == '"' || c == '\'' then quote := some c
        else if c != ' ' && c != '\t' then
          if c == '[' || c == '{' then
            guard (stack.length < 12)
            stack := (if c == '[' then ']' else '}') :: stack
          else if c == ']' || c == '}' then
            guard (stack.head? == some c)
            stack := stack.drop 1
          else guard (['=', '.', ','].contains c)
          ts := .sym c :: ts
  guard stack.isEmpty
  return lines.reverse

private def key : Token → Option String
  | .word s | .quoted s => if s.isEmpty then none else some s
  | _ => none

private def items (tokens : Line) (close : Char) : Option (List Line) := do
  guard (tokens.getLast? == some (.sym close))
  let mut depth := 0
  let mut part := []
  let mut out := []
  for t in tokens.dropLast do
    if depth == 0 && t == .sym ',' then
      guard (!part.isEmpty)
      out := part.reverse :: out
      part := []
    else
      if t == .sym '[' || t == .sym '{' then depth := depth + 1
      if t == .sym ']' || t == .sym '}' then
        guard (depth > 0)
        depth := depth - 1
      part := t :: part
  guard (depth == 0)
  if part.isEmpty then guard (close == ']' || out.isEmpty)
  else out := part.reverse :: out
  return out.reverse

private def value : Nat → Line → Option Value
  | 0, _ => none
  | _+1, [.quoted s] => some (.str s)
  | _+1, [.word s] => do
    if s == "true" || s == "false" then return .literal s
    guard (s.toNat?.isSome && (s == "0" || !s.startsWith "0"))
    return .num s
  | d+1, .sym '[' :: rest => do
    return .arr (← (← items rest ']').mapM (value d))
  | d+1, .sym '{' :: rest => do
    let fs ← (← items rest '}').mapM fun line => do
      let k :: .sym '=' :: vs := line | none
      return (← key k, ← value d vs)
    guard (Dpkg.distinct {} (fs.map Prod.fst))
    return .obj fs
  | _, _ => none

structure Lock where
  top : Fields
  packages : List Fields
  metadata : Fields

private def put (fs : Fields) (k : String) (v : Value) : Option Fields := do
  guard ((fs.lookup k).isNone)
  return (k,v) :: fs

def decode (b : ByteArray) : Option Lock := do
  let lines ← lex ((← String.fromUTF8? b).replace "\r\n" "\n")
  let mut top := []
  let mut headFields := []
  let mut pkgs : List Fields := []
  let mut tableName := ""
  let mut closed := false
  let mut tables : List String := []
  for line in lines do
    match line with
    | [.sym '[', .sym '[', .word "package", .sym ']', .sym ']'] =>
      guard (!closed)
      pkgs := [] :: pkgs
      tableName := "package"
    | [.sym '[', .word k, .sym ']'] =>
      guard (["metadata","options","manifest","extras"].contains k && !tables.contains k)
      tables := k :: tables
      if k == "metadata" || k == "extras" then closed := true
      else guard (!closed && pkgs.isEmpty)
      tableName := k
    | .sym '[' :: .word "package" :: .sym '.' :: tail =>
      guard (!closed)
      let k ← match tail with
        | [.word k,.sym ']'] => some k
        | [.word "metadata",.sym '.',.word "requires-dev",.sym ']'] => some "metadata.requires-dev"
        | _ => none
      let p :: ps := pkgs | none
      pkgs := (← put p k (.obj [])) :: ps
      tableName := "package." ++ k
    | k :: .sym '=' :: vs =>
      let name ← key k
      let v ← value 13 vs
      if tableName == "" then top ← put top name v
      else if tableName == "metadata" then headFields ← put headFields name v
      else if tableName.startsWith "package" then
        let p :: ps := pkgs | none
        if tableName == "package" then pkgs := (← put p name v) :: ps
        else
          let (k,.obj fs) :: rest := p | none
          pkgs := ((k,.obj (← put fs name v)) :: rest) :: ps
      else
        top ← put top (tableName ++ "." ++ name) v
    | _ => none
  return ⟨top, pkgs.reverse, headFields⟩

end PythonLock
