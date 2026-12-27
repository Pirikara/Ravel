import LockGraph
import PnpmLock

namespace PnpmGraph
open Native

structure Locator where
  name : String
  version : String
  peers : List String
  deriving DecidableEq

def Locator.base (n : Locator) := n.name ++ "@" ++ n.version
def Locator.key (n : Locator) :=
  n.base ++ String.join (n.peers.map fun p => "(" ++ p ++ ")")

def escape (s : String) := (s.replace "~" "~0").replace "/" "~1"

def Locator.row (n : Locator) : Npm.Row :=
  ⟨"/documents/0/snapshots/" ++ escape n.key, n.name, n.version⟩

inductive Owner where
  | importer (path group aliasName : String)
  | snapshot (node : Locator) (optional : Bool)

structure Request where
  owner : Owner
  target : Locator

structure Model where
  nodes : List Locator
  requests : List Request

def view (m : Model) : LockGraph.View :=
  { mgr := "pnpm", root := "root", rows := m.nodes.map Locator.row }

abbrev Arc := LockGraph.Arc

def arc (owner : Owner) (n : Locator) : Arc :=
  match owner with
  | .snapshot parent optional =>
    ⟨parent.row.pointer, n.row.pointer, "depends_on", if optional then "optional" else "", "/snapshots"⟩
  | .importer path group aliasName =>
    let workspace := if path == "." then [] else ["workspace=" ++ path]
    let scope := match group with
      | "devDependencies" => ["group=dev"]
      | "optionalDependencies" => ["optional"]
      | _ => []
    let ptr := "/documents/0/importers/" ++ escape path ++ "/" ++ group ++ "/" ++ escape aliasName ++ "/version"
    ⟨"root", n.row.pointer, "direct", String.intercalate " && " (workspace ++ scope), ptr⟩

/-- Match the complete locked peer context. Neither peer range satisfaction
    nor installation on a particular host is part of this relation. -/
def Matches (r : Request) (n : Locator) : Prop :=
  n.name = r.target.name ∧ n.version = r.target.version ∧ n.peers = r.target.peers

def Entails (m : Model) (r : Request) (e : Arc) : Prop :=
  ∃ n ∈ m.nodes, Matches r n ∧ e = arc r.owner n

def Required (m : Model) := OccurrenceGraph.Required m.requests (Entails m)
def Exact (m : Model) := OccurrenceGraph.Exact (Required m)

end PnpmGraph
