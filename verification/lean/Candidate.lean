import Spec

namespace Dpkg

/-- Supplied by the caller who read the status bytes, independently of the SBOM. -/
structure Source where
  path : String
  digest : String
  deriving DecidableEq

structure Evidence where
  collector : String
  method : String
  input : Source
  line : Nat
  deriving DecidableEq

structure Component where
  id : String
  kind : String
  context : String
  name : String
  version : String
  platform : String
  evidence : Evidence

structure Edge where
  src : String
  dst : String
  kind : String
  condition : String
  evidence : Option Evidence
  deriving DecidableEq

/-- The decoder supplies the entire lists, never a preselected dpkg subset. -/
structure Candidate where
  source : String
  components : List Component
  edges : List Edge

def Component.row (c : Component) : Row := ⟨c.name, c.version, c.platform, c.evidence.line⟩
def Component.memberEdge (c : Component) : Edge :=
  ⟨"root", c.id, "installed", "", some c.evidence⟩

def Candidate.ids (d : Candidate) := d.components.map Component.id
def Candidate.members (d : Candidate) := d.edges.filter (·.kind == "installed")

def Package (src : Source) (c : Component) : Prop :=
  c.id ≠ "" ∧ c.id ≠ "root" ∧ c.kind = "package" ∧ c.context = "status=installed" ∧
  c.evidence.collector = "dpkg-status" ∧ c.evidence.method = "installed-database" ∧
  c.evidence.input = src

/-- Equality up to permutation preserves multiplicity. All non-membership
    edges must stay between known package IDs. Their meaning is out of scope. -/
structure Corresponds (src : Source) (d : Candidate) (rows : List Row) : Prop where
  path : d.source = src.path
  ids : d.ids.Nodup
  evidence : ∀ c ∈ d.components, Package src c
  inventory : (d.components.map Component.row).Perm rows
  membership : d.members.Perm (d.components.map Component.memberEdge)
  endpoints : ∀ e ∈ d.edges, e.kind ≠ "installed" → e.src ∈ d.ids ∧ e.dst ∈ d.ids

def Correct (bytes : ByteArray) (src : Source) (d : Candidate) : Prop :=
  ∃ rows, Inventory bytes rows ∧ Corresponds src d rows

end Dpkg
