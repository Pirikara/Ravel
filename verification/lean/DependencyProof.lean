import OccurrenceGraphProof
import Dependency
import ProjectionProof

namespace Dependency
open Dpkg

theorem candidate_iff (m g id flag) :
    (id, flag) ∈ candidates m g ↔
    ∃ o ∈ m.offers, ∃ a, Fits g a o ∧ o.id = id ∧
      (flag = true ↔ eligible g.owner.platform a.arch o = .possible) := by
  simp [candidates, Fits, List.mem_filterMap]
  grind

theorem conditional_iff (m g id) :
    ((candidates m g).any fun q => q.1 != id || q.2) = true ↔ Conditional m g id := by
  rw [List.any_eq_true]
  constructor
  · rintro ⟨⟨k,b⟩,hk,h⟩
    obtain ⟨o,ho,a,ha,rfl,hb⟩ := (candidate_iff ..).mp hk
    exact ⟨o,ho,a,ha, by simpa [hb] using h⟩
  · rintro ⟨o,ho,a,ha,h⟩
    refine ⟨(o.id, decide (eligible g.owner.platform a.arch o = .possible)),
      (candidate_iff ..).mpr ⟨o,ho,a,ha,rfl,by simp⟩, ?_⟩
    simpa using h

theorem resolve_iff (m g e) : e ∈ resolve m g ↔ Entails m g e := by
  simp only [resolve, List.mem_map]
  constructor
  · rintro ⟨⟨id,flag⟩,hp,rfl⟩
    obtain ⟨o,ho,a,ha,rfl,_⟩ := (candidate_iff ..).mp hp
    exact ⟨o,ho,⟨a,ha⟩,_,conditional_iff ..,rfl⟩
  · rintro ⟨o,ho,⟨a,ha⟩,b,hb,rfl⟩
    refine ⟨(o.id, decide (eligible g.owner.platform a.arch o = .possible)),
      (candidate_iff ..).mpr ⟨o,ho,a,ha,rfl,by simp⟩, ?_⟩
    congr 1
    exact Bool.eq_iff_iff.mpr ((conditional_iff ..).trans hb.symm)

theorem required_iff (m e) : e ∈ expected m ↔ Required m e :=
  OccurrenceGraph.required_iff (resolve_iff m) m.groups e

theorem check_iff (m es) : check m es = true ↔ Exact m es :=
  OccurrenceGraph.check_iff (required_iff m) es

/-- Recover the full native dependency edge, including the mandatory
    evidence. Membership is still checked by the inventory profile. -/
def nativeEdge (e : Arc) : Edge :=
  ⟨e.owner, e.target, e.kind, e.condition, some e.evidence⟩

def Attributed (item : Native.Value) (e : Arc) : Prop :=
  ∃ base ev proof, Native.EdgeAt item base ∧ Native.field item "evidence" = some ev ∧
    Native.EvidenceAt ev proof ∧ nativeEdge e = { base with evidence := some proof }

def Observes (v : Native.Value) (es : List Arc) : Prop :=
  ∃ vs allEdges, Native.field v "edges" = some (.arr vs) ∧
    Native.Each Attributed vs allEdges ∧ es = allEdges.filter (·.kind != "installed")

theorem observed_iff (v es) : observed v = some es ↔ Observes v es := by
  have attr (item e) : attributed item = some e ↔ Attributed item e := by
    cases e
    simp [attributed, Attributed, nativeEdge, bind, pure, Option.bind_eq_some_iff, Native.edge_iff,
      Native.evidence_iff]
    grind
  simp [observed, Observes, bind, pure, Option.bind_eq_some_iff, Native.array_iff,
    Native.each_iff attr]
  grind

def Corresponds (b : ByteArray) (v : Native.Value) (d : Candidate) : Prop :=
  ∃ m es, model b d.components = some m ∧ Observes v es ∧ Exact m es

theorem graph_iff (b v d) : graph b v d = .ok () ↔ Corresponds b v d := by
  simp only [Corresponds, ← observed_iff, ← check_iff]
  unfold graph
  grind

def CorrectDocument (b j : ByteArray) (src : Source) : Prop :=
  Native.CorrectDocument b j src ∧
    ∃ v d, Native.Document j v ∧ Native.Projects v d ∧ Corresponds b v d

theorem verify_iff (b j src) :
    (∃ n, verify b j src = .ok n) ↔ CorrectDocument b j src := by
  simp only [CorrectDocument, ← Native.verify_iff, ← Native.parse_iff,
    ← Native.project_iff, ← graph_iff]
  unfold verify Native.verify
  split <;> grind

end Dependency
