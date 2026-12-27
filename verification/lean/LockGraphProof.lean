import LockGraph
import NpmProof

namespace LockGraph
open Native
open Dpkg (Source)

theorem placements_iff (m os) : placements m os = true ↔
    (os.map Prod.fst).Nodup ∧ (os.map Prod.snd).Perm m.rows := by
  simp [placements, Dpkg.distinct_iff, Npm.sort_iff]

def Occurs (src : Source) (m : View) (v : Value) (o : Npm.Occurrence) : Prop :=
  field v "id" = some (.str o.1) ∧ o.1 ≠ "" ∧ o.1 ≠ "root" ∧
  field v "name" = some (.str o.2.name) ∧ field v "version" = some (.str o.2.version) ∧
  Npm.EvidenceFor m.collector m.lineOf src v o.2.pointer ∧
  field v "kind" = some (.str (if m.apps.contains o.2.pointer
    then "application" else "package"))

theorem occurrence_iff (src m v o) : occurrence src m v = some o ↔ Occurs src m v o := by
  rcases o with ⟨i,p,name,ver⟩
  simp [occurrence, Occurs, ← Npm.evidenceFor_iff, bind, pure, Option.bind_eq_some_iff, text_iff, guard]
  constructor
  · rintro ⟨_,hi,_,hp,⟨hne,hr,hk⟩,_,hn,_,hv,rfl,rfl,rfl,rfl⟩
    exact ⟨hi,hne,hr,hn,hv,hp,hk⟩
  · rintro ⟨hi,hne,hr,hn,hv,hp,hk⟩
    exact ⟨_,hi,_,hp,⟨hne,hr,hk⟩,_,hn,_,hv,rfl,rfl,rfl,rfl⟩

def EdgeAt (src : Source) (m : View) (os : List Npm.Occurrence) (v : Value) (e : Arc) : Prop :=
  (∃ id, field v "from" = some (.str id) ∧ endpoint m os id = some e.owner) ∧
  (∃ id, field v "to" = some (.str id) ∧ endpoint m os id = some e.target) ∧
  field v "kind" = some (.str e.kind) ∧
  ((field v "condition" = none ∧ e.condition = "") ∨ field v "condition" = some (.str e.condition)) ∧
  ∃ ev, field v "evidence" = some ev ∧
    Npm.EvidenceFor m.collector (fun _ => 0) src (.obj [("evidence", .arr [ev])]) e.evidence

theorem edge_iff (src m os v e) : edge src m os v = some e ↔ EdgeAt src m os v e := by
  have cond (c) : condition v = some c ↔
      (field v "condition" = none ∧ c = "") ∨ field v "condition" = some (.str c) := by
    unfold condition
    split <;> grind
  cases e
  simp only [EdgeAt, ← cond, ← Npm.evidenceFor_iff]
  simp [edge, bind, pure, Option.bind_eq_some_iff, text_iff]
  constructor
  · rintro ⟨i,hi,j,hj,v,hv,_,hp,_,hs,_,ht,_,hk,_,hc,rfl,rfl,rfl,rfl,rfl⟩
    exact ⟨⟨i,hi,hs⟩,⟨j,hj,ht⟩,hk,hc,v,hv,hp⟩
  · rintro ⟨⟨i,hi,hs⟩,⟨j,hj,ht⟩,hk,hc,v,hv,hp⟩
    exact ⟨i,hi,j,hj,v,hv,_,hp,_,hs,_,ht,_,hk,_,hc,rfl,rfl,rfl,rfl,rfl⟩

def Correct (required : Arc → Prop) (src : Source) (m : View) (doc : Value) (counts : Nat × Nat) : Prop :=
  Npm.BoundFor m.mgr doc src ∧ ∃ cs os vs es,
    field doc "components" = some (.arr cs) ∧
    Each (Occurs src m) cs os ∧
    ((os.map Prod.fst).Nodup ∧ (os.map Prod.snd).Perm m.rows) ∧
    field doc "edges" = some (.arr vs) ∧
    Each (EdgeAt src m os) vs es ∧
    OccurrenceGraph.Exact required es ∧ counts = (os.length, es.length)

theorem inspect_iff {want : List Arc} {required : Arc → Prop}
    (equiv : ∀ es, OccurrenceGraph.check want es = true ↔ OccurrenceGraph.Exact required es)
    (src m doc counts) :
    inspect want src m doc = .ok counts ↔ Correct required src m doc counts := by
  simp only [Correct, ← Npm.boundFor_iff, ← Native.array_iff, ← equiv, ← placements_iff,
    ← Native.each_iff (occurrence_iff src m), ← Native.each_iff (edge_iff src m _)]
  unfold inspect
  split <;> try grind
  all_goals split <;> grind

end LockGraph
