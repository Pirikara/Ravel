import LockGraph
import YarnLock

namespace YarnGraph

abbrev Arc := LockGraph.Arc

structure Node where
  row : Npm.Row
  line : Nat
  descriptors : List String
  workspace : Bool
  root : Bool

structure Request where
  owner : String
  descriptor : String
  aliasName : String
  optional : Bool

structure Model where
  nodes : List Node
  requests : List Request
  root : String

def seeds (m : Model) := (m.nodes.filter (·.workspace)).map (·.row.pointer)

def escape (s : String) := (s.replace "~" "~0").replace "/" "~1"

def arc (m : Model) (r : Request) (n : Node) : Arc :=
  let ptr := r.owner ++ "/dependencies/" ++ escape r.aliasName
  ⟨r.owner, n.row.pointer, if r.owner == m.root then "direct" else "depends_on",
    if r.optional then "optional" else "", ptr⟩

/-- A selector belongs to the record listing it, even under an alias.
    A peer range alone never gives rise to a request. -/
def Binds (m : Model) (r : Request) (e : Arc) : Prop :=
  ∃ n ∈ m.nodes, r.descriptor ∈ n.descriptors ∧ e = arc m r n

inductive Reach (m : Model) : String → Prop where
  | workspace : p ∈ seeds m → Reach m p
  | step : r ∈ m.requests → Binds m r e → Reach m e.owner → Reach m e.target

def Required (m : Model) (e : Arc) :=
  OccurrenceGraph.Required m.requests (Binds m) e ∧ Reach m e.owner

def Exact (m : Model) := OccurrenceGraph.Exact (Required m)

def view (m : Model) (live : List String) : LockGraph.View :=
  let nodes := m.nodes.filter fun n => !n.root && live.contains n.row.pointer
  { mgr := "yarn", collector := "yarn-berry", root := m.root,
    rows := nodes.map (·.row), apps := seeds m,
    lines := nodes.map fun n => (n.row.pointer,n.line) }

end YarnGraph
