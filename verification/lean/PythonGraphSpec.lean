import LockGraph
import PythonLock

namespace PythonGraph
abbrev Arc := LockGraph.Arc

inductive Manager where
  | uv | poetry
  deriving DecidableEq

abbrev SourceKey := String × String

structure Node where
  row : Npm.Row
  source : Option SourceKey
  app : Bool
  condition : String

inductive Selector where
  | project (ptr : String)
  | uv (version : Option String) (source : Option SourceKey)
  | poetry (clauses : List (String × List Nat))

structure Request where
  owner : String
  kind : String
  name : String
  selector : Selector
  before : List String
  scope : String
  pointer : String

structure Model where
  mgr : Manager
  nodes : List Node
  requests : List Request

def normalize (name : String) :=
  String.intercalate "-" ((((name.toLower.replace "." "-").replace "_" "-").splitOn "-").filter (· != ""))

def release (s : String) : Option (List Nat) :=
  (s.splitOn ".").mapM String.toNat?

def satisfies (vs : List Nat) (clause : String × List Nat) : Bool :=
  let (op,ns) := clause
  let a := vs ++ List.replicate (ns.length - vs.length) 0
  let b := ns ++ List.replicate (vs.length - ns.length) 0
  match op with
  | "^" =>
    let width := min ns.length ((ns.takeWhile (· == 0)).length + 1)
    decide (a ≥ b) && a.take width == b.take width
  | "==" => a == b
  | "!=" => a != b
  | ">=" => decide (a ≥ b)
  | "<=" => decide (a ≤ b)
  | ">" => decide (a > b)
  | "<" => decide (a < b)
  | _ => false

def Matches (r : Request) (n : Node) : Prop :=
  normalize r.name = normalize n.row.name ∧
    match r.selector with
    | .project p => p = n.row.pointer
    | .uv v s => (v = none ∨ v = some n.row.version) ∧ (s = none ∨ s = n.source)
    | .poetry cs => ∃ vs, release n.row.version = some vs ∧ ∀ c ∈ cs, satisfies vs c

def join (parts : List String) := String.intercalate " && " (parts.filter (· != ""))

def arc (m : Model) (r : Request) (n : Node) : Arc :=
  let parts := r.before ++ [n.condition,r.scope]
  ⟨r.owner,n.row.pointer,r.kind,join (if m.mgr == .poetry then parts.eraseDups else parts),r.pointer⟩

/-- Binding requires a unique input occurrence, even for equal coordinates. -/
def Binds (m : Model) (r : Request) (e : Arc) : Prop :=
  ∃ n ∈ m.nodes, Matches r n ∧
    (∀ k ∈ m.nodes, Matches r k → k.row.pointer = n.row.pointer) ∧ e = arc m r n

def Supported (m : Model) := ∀ r ∈ m.requests, ∃ e, Binds m r e
def Required (m : Model) := OccurrenceGraph.Required m.requests (Binds m)
def Exact (m : Model) := OccurrenceGraph.Exact (Required m)

def view (m : Model) : LockGraph.View :=
  { mgr := if m.mgr == .uv then "uv" else "poetry", root := "root",
    rows := m.nodes.map (·.row), apps := (m.nodes.filter (·.app)).map (·.row.pointer) }

end PythonGraph
