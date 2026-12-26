import Parser
import Candidate

namespace Dpkg

def distinct (seen : Std.HashSet String) : List String → Bool
  | [] => true
  | id :: ids => if seen.contains id then false else distinct (seen.insert id) ids

def validPackage (src : Source) (c : Component) : Bool :=
  c.id != "" && c.id != "root" && c.kind == "package" && c.context == "status=installed" &&
  c.evidence.collector == "dpkg-status" && c.evidence.method == "installed-database" &&
  decide (c.evidence.input = src)

def linked (d : Candidate) : Bool :=
  let ids := Std.HashSet.ofList d.ids
  d.edges.all fun e => e.kind == "installed" || (ids.contains e.src && ids.contains e.dst)

def ordered (key : α → Nat) (xs : List α) := xs.mergeSort (fun a b => decide (key a ≤ key b))
def Component.pos (c : Component) := c.evidence.line
def Edge.pos (e : Edge) := (e.evidence.map Evidence.line).getD 0

inductive Issue where
  | input (reason : Failure)
  | mismatch (dimension : String) (line : Nat := 0)

/-- Find a useful location on failure only. An extra item may have a fabricated location. -/
def difference [DecidableEq α] (key : α → Nat) : List α → List α → Nat
  | [], [] => 0
  | [], a :: _ | a :: _, [] => key a
  | a :: xs, b :: ys => if a = b then difference key xs ys else min (key a) (key b)

def compareRows (src : Source) (d : Candidate) (rows : List Row) : Except Issue Nat :=
  let cs := ordered Component.pos d.components
  let actual := cs.map Component.row
  let expectedEdges := cs.map Component.memberEdge
  let edges := ordered Edge.pos d.members
  if d.source ≠ src.path then .error (.mismatch "source")
  else if !distinct {} d.ids then .error (.mismatch "component_ids")
  else if !d.components.all (validPackage src) then
    let first := d.components.find? (fun c => !validPackage src c)
    .error (.mismatch "component_or_evidence" ((first.map Component.pos).getD 0))
  else if actual ≠ rows then .error (.mismatch "occurrence_or_line" (difference Row.line actual rows))
  else if edges ≠ expectedEdges then
    .error (.mismatch "installed_membership" (difference Edge.pos edges expectedEdges))
  else if !linked d then .error (.mismatch "edge_endpoints")
  else .ok rows.length

def check (bytes : ByteArray) (src : Source) (d : Candidate) : Except Issue Nat :=
  match parse bytes with
  | .ok rows => compareRows src d rows
  | .error reason => .error (.input reason)

end Dpkg
