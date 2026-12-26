import Lean.Data.Json

open Lean
namespace Correlation

/-- The input adapters supply final-tree observations and declarations separately.
    The proof fields identify the complete native evidence records. -/
structure Seen where
  eco : String
  name : String
  version : String
  slot : String
  proof : String
  source : String
  sourceProof : String
  fallback : Bool
  deriving FromJson

structure Pin where
  eco : String
  name : String
  version : String
  base : String
  placement : String
  file : String
  proof : String
  source : String
  sourceProof : String
  signature : String
  deriving FromJson

structure Link where
  src : String
  dst : String
  deriving FromJson

abbrev Fact := List String

structure Input where
  seen : List Seen
  pins : List Pin
  links : List Link
  actual : List Fact
  deriving FromJson

def rank (s : Seen) (p : Pin) : Nat :=
  if p.base.isEmpty || s.slot.startsWith (p.base ++ "/") then p.base.length + 1 else 0

def applicable (s : Seen) (p : Pin) : Bool :=
  s.eco == p.eco && s.name == p.name && (p.placement.isEmpty || p.placement == s.slot) &&
    (s.fallback || rank s p > 0)

def compatible (s : Seen) (p : Pin) : Bool :=
  s.version == p.version && (s.source.isEmpty || p.source.isEmpty || s.source == p.source)

/-- Even an incompatible declaration participates in the locality bound. -/
def Eligible (s : Seen) (ps : List Pin) (p : Pin) : Prop :=
  p ∈ ps ∧ applicable s p ∧ compatible s p ∧
    ∀ q ∈ ps, applicable s q → rank s q ≤ rank s p

def Chosen (s : Seen) (ps : List Pin) (p : Pin) : Prop :=
  Eligible s ps p ∧ ∀ q, Eligible s ps q →
    q.signature = p.signature ∧ q.source = p.source ∧ p.file ≤ q.file

def observation (s : Seen) : Fact := ["observed", s.slot, s.eco, s.name, s.version, s.proof]

def recorded (s : Seen) : List Fact :=
  [["member", s.slot, s.proof]] ++ if s.source.isEmpty then [] else
    [["origin", s.slot, "recorded_in_install_metadata", "download_url", s.source, s.sourceProof]]

def attached (s : Seen) (p : Pin) : List Fact :=
  [["correlation", s.slot, p.proof]] ++ if !s.source.isEmpty || p.source.isEmpty then [] else
    [["origin", s.slot, "correlated_from_lockfile",
      if s.eco == "gem" then "declared_registry" else "download_url", p.source, p.sourceProof]]

def dependency (s t : Seen) (l : Link) : Fact :=
  ["edge", s.slot, t.slot, "depends_on", "lockfile_installation=unverified", l.src]

end Correlation
