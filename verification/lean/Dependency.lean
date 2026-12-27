import DependencySpec

namespace Dependency
open Dpkg

def trim (s : String) := (s.dropWhile hspace).dropRightWhile hspace

def atom (s : String) : Option Atom := do
  let left := s.takeWhile (· != '(')
  let (name, arch) ← match (trim left).splitOn ":" with
    | [name] => some (name, "")
    | [name, arch] => if validArch arch && arch != "native" && arch != "all" then
                        some (name, arch) else none
    | _ => none
  guard (validName name)
  if left == s then return ⟨name, arch, "", ""⟩
  let rest := trim (s.drop (left.length+1))
  guard (rest.endsWith ")")
  let op := rest.takeWhile (fun c => "<>=".contains c)
  let version := trim ((rest.dropRight 1).drop op.length)
  guard (["<<","<=","=",">=",">>"].contains op && validVersion version)
  return ⟨name, arch, op, version⟩

/-- Start at the verified first line of an installed stanza. Keep the field
    header location across continuations. Never read through a separator. -/
def fields (lines : Array String) (start : Nat) :
    Option (List (String × Nat × String)) := do
  guard (start > 0 && start ≤ lines.size)
  let mut out := []
  for i in [start-1:lines.size] do
    let line := (lines[i]!).dropRightWhile (· == '\r')
    if blank line then break
    if indent line then
      let (key,n,prev) :: tail := out | none
      if key == "multi-arch" then return ← none
      if ["depends","pre-depends","provides"].contains key then
        out := (key,n,prev ++ " " ++ trim line) :: tail
    else
      let (key,value) ← header line
      out := (key,i+1,value) :: out
  return out

def model (status : ByteArray) (cs : List Component) : Option Model := do
  let lines := ((← String.fromUTF8? status).splitOn "\n").toArray
  let mut offers := []
  let mut groups := []
  for c in cs do
    let fs ← fields lines c.evidence.line
    let multi := ((fs.find? (·.1 == "multi-arch")).map (·.2.2)).getD "no"
    guard (["no","same","foreign","allowed"].contains multi)
    let offer := fun name version => Offer.mk name version c.id c.platform multi
    offers := offer c.name c.version :: offers
    for (key,line,value) in fs do
      if key == "provides" then
        for raw in value.splitOn "," do
          let a ← atom raw
          guard (a.arch.isEmpty && (a.op.isEmpty || a.op == "="))
          offers := offer a.name a.version :: offers
      if key == "depends" || key == "pre-depends" then
        let kind := if key == "depends" then "depends_on" else "pre_depends_on"
        for raw in value.splitOn "," do
          let choices ← (raw.splitOn "|").mapM atom
          groups := Group.mk c kind line (trim raw) choices :: groups
  return ⟨offers, groups⟩

def candidates (m : Model) (g : Group) : List (String × Bool) :=
  g.choices.flatMap fun a =>
    m.offers.filterMap fun o =>
      let eligibleArch := eligible g.owner.platform a.arch o
      if a.name == o.name && meets a o.version && decide (eligibleArch ≠ .excluded)
      then some (o.id, decide (eligibleArch = .possible)) else none

def expected (m : Model) : List Edge :=
  m.groups.flatMap fun g =>
    let matchesFor := candidates m g
    matchesFor.map fun p => arc g p.1 (matchesFor.any fun q => q.1 != p.1 || q.2)

def check (m : Model) (actual : List Edge) : Bool :=
  let want := expected m
  decide actual.Nodup && actual.all (fun e => decide (e ∈ want)) &&
    want.all (fun e => decide (e ∈ actual))

def attributed (item : Native.Value) : Option Edge := do
  let e ← Native.edge item
  let ev ← Native.evidence (← Native.field item "evidence")
  return { e with evidence := some ev }

def observed (v : Native.Value) : Option (List Edge) := do
  let edges ← (← Native.array v "edges").mapM attributed
  return edges.filter (·.kind != "installed")

/-- Prefer the original declaration when an edge was removed or altered.
    A surplus edge may have no corresponding input location. -/
private def missingLine (m : Model) (actual : List Edge) : Nat :=
  match (expected m).find? (fun e => decide (e ∉ actual)) with
  | some e => e.pos
  | none => 0

def graph (b : ByteArray) (v : Native.Value) (d : Candidate) : Except Native.Error Unit :=
  match model b d.components with
  | none => .error (.unsupported "dependency_syntax")
  | some m =>
    match observed v with
    | none => .error (.invalid "invalid_evidence")
    | some es =>
      if check m es then .ok ()
      else .error (.inventory (.mismatch "dependency_edges" (missingLine m es)))

def verify (b j : ByteArray) (src : Source) : Except Native.Error Native.Counts :=
  match Native.parse j with
  | .error code => .error (.invalid code)
  | .ok v =>
    match Native.project v with
    | none => .error (Native.classify v)
    | some d =>
      match Native.checkProjected b src d (Native.bound v d src) with
      | .error e => .error e
      | .ok n =>
        match graph b v d with
        | .error e => .error e
        | .ok _ => .ok n

end Dependency
