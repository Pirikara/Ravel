import OccurrenceGraph
import Npm

namespace NpmGraph
open Native

structure Node where
  path : String
  name : String
  version : String
  app : Bool
  deriving DecidableEq

def Node.row (n : Node) : Npm.Row := ⟨Npm.pointer n.path, n.name, n.version⟩

structure Request where
  owner : String
  top : Bool
  name : String
  kind : String
  accepts : Node → Bool

structure Model where
  nodes : List Node
  slots : List (String × Node)
  requests : List Request

def child (base name : String) :=
  (if base == "" then "" else base ++ "/") ++ "node_modules/" ++ name

/-- Most local first. A node_modules directory never owns a second
    node_modules directory directly below it. -/
def search (r : Request) : List String :=
  let parts := if r.owner.isEmpty then [] else r.owner.splitOn "/"
  (List.range (parts.length + 1)).reverse.filterMap fun i =>
    let base := parts.take i
    if base.getLast? == some "node_modules" then none
    else some (child (String.intercalate "/" base) r.name)

/-- An occupied slot prevents all fallback, even if the target fails
    its version constraint or is an invalid local peer. -/
inductive First (m : Model) : List String → String → Node → Prop where
  | hit : m.slots.lookup k = some n → First m (k :: ks) k n
  | miss : m.slots.lookup k = none → First m ks path n → First m (k :: ks) path n

def Allowed (r : Request) (slot : String) (n : Node) : Prop :=
  r.accepts n ∧ (r.kind = "peer_requirement" → r.top = true ∨ slot ≠ child r.owner r.name)

/-- Endpoints and evidence identify records by lock-relative JSON Pointer. -/
abbrev Arc := OccurrenceGraph.Arc String String

def arc (r : Request) (n : Node) : Arc :=
  let p := Npm.pointer r.owner
  let condition := if ["optional","peer_requirement"].contains r.kind then r.kind else ""
  ⟨p, Npm.pointer n.path, r.kind, condition, p⟩

def Entails (m : Model) (r : Request) (e : Arc) : Prop :=
  ∃ slot n, First m (search r) slot n ∧ Allowed r slot n ∧ e = arc r n

def Required (m : Model) := OccurrenceGraph.Required m.requests (Entails m)
def Exact (m : Model) := OccurrenceGraph.Exact (Required m)

/- Bounded stable SemVer selectors. No floating point conversion. -/
abbrev Version := Nat × Nat × Nat

def cmp (a b : Version) := compare [a.1,a.2.1,a.2.2] [b.1,b.2.1,b.2.2]

def version (s : String) : Option Version := do
  let [a,b,c] := s.splitOn "." | none
  guard (Npm.triple s && [a,b,c].all (·.length ≤ 15))
  return (← a.toNat?, ← b.toNat?, ← c.toNat?)

def selector (raw : String) : Option (Node → Bool) := do
  let s := raw.toSlice.trimAscii.copy
  if s == "*" || s == "" then return fun _ => true
  let op := s.takeWhile (fun c => "^~<>=".contains c)
  guard (["", "=", "^", "~", "<", ">", "<=", ">="].contains op)
  let chunks := ((s.drop op.length).toSlice.trimAscii.copy).splitOn "."
  let parts := if ["*", "x", "X"].contains (chunks.getLast?.getD "") then chunks.dropLast else chunks
  guard (parts.length == chunks.length || (op == "" && chunks.length ≤ 3))
  guard (parts.length == 3 || ["", "^", "~"].contains op)
  let v ← version (String.intercalate "." (parts ++ List.replicate (3-parts.length) "0"))
  let (major,minor,patch) := v
  let aboveMajor := (major+1,0,0)
  let aboveMinor := (major,minor+1,0)
  let endAt := if op == "^" then
                 if major > 0 || parts.length == 1 then aboveMajor
                 else if minor > 0 || parts.length == 2 then aboveMinor
                 else (major,minor,patch+1)
               else if parts.length == 1 then aboveMajor else aboveMinor
  return fun n =>
    match version n.version with
    | none => false
    | some x =>
      match op with
      | ">" => cmp x v == .gt
      | "<" => cmp x v == .lt
      | ">=" => cmp x v != .lt
      | "<=" => cmp x v != .gt
      | _ => if parts.isEmpty then true
             else if op == "^" || op == "~" || parts.length < 3 then cmp x v != .lt && cmp x endAt == .lt
             else x == v

end NpmGraph
