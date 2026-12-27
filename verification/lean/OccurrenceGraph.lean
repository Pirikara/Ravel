/- A profile chooses how it identifies occurrences and attests a relation.
   In particular, equal package coordinates do not imply equal endpoints. -/
namespace OccurrenceGraph

structure Arc (Occurrence Evidence : Type) where
  owner : Occurrence
  target : Occurrence
  kind : String
  condition : String
  evidence : Evidence
  deriving DecidableEq

variable {O E Request : Type}

/-- The declarative relation is independent of the executable resolver. -/
def Required (requests : List Request) (entails : Request → Arc O E → Prop) (e : Arc O E) :=
  ∃ r ∈ requests, entails r e

/-- Many declarations can justify the same fact. It must appear exactly once
    in the document. Distinct evidence is part of the fact's identity. -/
def Exact (required : Arc O E → Prop) (actual : List (Arc O E)) : Prop :=
  actual.Nodup ∧ ∀ e, e ∈ actual ↔ required e

def expected (requests : List Request) (resolve : Request → List (Arc O E)) :=
  requests.flatMap resolve

variable [DecidableEq O] [DecidableEq E]

def check (want actual : List (Arc O E)) : Bool :=
  decide actual.Nodup && actual.all (fun e => decide (e ∈ want)) &&
    want.all (fun e => decide (e ∈ actual))

end OccurrenceGraph
