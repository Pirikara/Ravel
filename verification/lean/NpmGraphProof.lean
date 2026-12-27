import OccurrenceGraphProof
import NpmGraph
import NpmProof

namespace NpmGraph
open Native
open Dpkg (Source)

theorem first_iff (m paths k n) :
    first m paths = some (k,n) ↔ First m paths k n := by
  induction paths with
  | nil =>
    constructor
    · simp [first]
    · intro h; cases h
  | cons p ps ih =>
    unfold first
    split
    next o hit =>
      constructor
      · intro h; cases h; exact .hit hit
      · intro h; cases h <;> grind
    next miss =>
      rw [ih]
      constructor
      · exact First.miss miss
      · intro h; cases h <;> grind

theorem resolve_iff (m r e) : resolve m r = some e ↔
    ∃ slot n, First m (search r) slot n ∧ Allowed r slot n ∧ e = arc r n := by
  simp only [← first_iff, Allowed]
  unfold resolve
  cases h : first m (search r) with
  | none => simp
  | some p =>
    rcases p with ⟨s,n⟩
    simp [bind]
    grind

/-- A nearer local peer prevents falling through to an otherwise valid ancestor. -/
theorem local_peer (m : Model) (r : Request) (n : Node)
    (peer : r.kind = "peer_requirement") (nested : r.top = false)
    (near : First m (search r) (child r.owner r.name) n) :
    resolve m r = none := by
  simp [resolve, (first_iff ..).mpr near, peer, nested]

theorem required_iff (m e) : e ∈ expected m ↔ Required m e := by
  apply OccurrenceGraph.required_iff
  intro r a
  simp only [Option.mem_toList, resolve_iff, Entails]

theorem check_iff (m es) : check m es = true ↔ Exact m es :=
  OccurrenceGraph.check_iff (required_iff m) es

theorem placements_iff (m os) : placements m os = true ↔
    (os.map Prod.fst).Nodup ∧ (os.map Prod.snd).Perm (m.nodes.map Node.row) := by
  simp [placements, Dpkg.distinct_iff, Npm.sort_iff]

def Occurs (src : Source) (m : Model) (v : Value) (o : Npm.Occurrence) : Prop :=
  field v "id" = some (.str o.1) ∧ o.1 ≠ "" ∧ o.1 ≠ "root" ∧
  field v "name" = some (.str o.2.name) ∧ field v "version" = some (.str o.2.version) ∧
  Npm.EvidenceAt src v o.2.pointer ∧
  field v "kind" = some (.str (if m.nodes.any (fun n => n.app && n.row.pointer == o.2.pointer)
    then "application" else "package"))

theorem occurrence_iff (src m v o) : occurrence src m v = some o ↔ Occurs src m v o := by
  rcases o with ⟨i,p,name,ver⟩
  simp [occurrence, Occurs, ← Npm.evidence_iff, bind, pure, Option.bind_eq_some_iff, text_iff, guard]
  constructor
  · rintro ⟨_,hi,_,hp,⟨hne,hr,hk⟩,_,hn,_,hv,rfl,rfl,rfl,rfl⟩
    exact ⟨hi,hne,hr,hn,hv,hp,hk⟩
  · rintro ⟨hi,hne,hr,hn,hv,hp,hk⟩
    exact ⟨_,hi,_,hp,⟨hne,hr,hk⟩,_,hn,_,hv,rfl,rfl,rfl,rfl⟩

def EdgeAt (src : Source) (os : List Npm.Occurrence) (v : Value) (e : Arc) : Prop :=
  (∃ id, field v "from" = some (.str id) ∧ endpoint os id = some e.owner) ∧
  (∃ id, field v "to" = some (.str id) ∧ endpoint os id = some e.target) ∧
  field v "kind" = some (.str e.kind) ∧
  ((field v "condition" = none ∧ e.condition = "") ∨ field v "condition" = some (.str e.condition)) ∧
  ∃ ev, field v "evidence" = some ev ∧
    Npm.EvidenceAt src (.obj [("evidence", .arr [ev])]) e.evidence

theorem edge_iff (src os v e) : edge src os v = some e ↔ EdgeAt src os v e := by
  have cond (c) : condition v = some c ↔
      (field v "condition" = none ∧ c = "") ∨ field v "condition" = some (.str c) := by
    unfold condition
    split <;> grind
  cases e
  simp only [EdgeAt, ← cond, ← Npm.evidence_iff]
  simp [edge, bind, pure, Option.bind_eq_some_iff, text_iff]
  constructor
  · rintro ⟨i,hi,j,hj,v,hv,_,hp,_,hs,_,ht,_,hk,_,hc,rfl,rfl,rfl,rfl,rfl⟩
    exact ⟨⟨i,hi,hs⟩,⟨j,hj,ht⟩,hk,hc,v,hv,hp⟩
  · rintro ⟨⟨i,hi,hs⟩,⟨j,hj,ht⟩,hk,hc,v,hv,hp⟩
    exact ⟨i,hi,j,hj,v,hv,_,hp,_,hs,_,ht,_,hk,_,hc,rfl,rfl,rfl,rfl,rfl⟩

def Correct (src : Source) (m : Model) (doc : Value) (counts : Nat × Nat) : Prop :=
  Npm.Bound doc src ∧ ∃ cs os vs es,
    field doc "components" = some (.arr cs) ∧
    Each (Occurs src m) cs os ∧
    ((os.map Prod.fst).Nodup ∧ (os.map Prod.snd).Perm (m.nodes.map Node.row)) ∧
    field doc "edges" = some (.arr vs) ∧
    Each (EdgeAt src os) vs es ∧
    Exact m es ∧ counts = (os.length, es.length)

theorem inspect_iff (src m doc counts) :
    inspect src m doc = .ok counts ↔ Correct src m doc counts := by
  simp only [Correct, ← Npm.bound_iff, ← Native.array_iff, ← check_iff, ← placements_iff,
    ← Native.each_iff (occurrence_iff src m), ← Native.each_iff (edge_iff src _)]
  unfold inspect
  split <;> try grind
  all_goals split <;> grind

def CorrectDocument (b j : ByteArray) (src : Source) (counts : Nat × Nat) : Prop :=
  ∃ v m doc, Document b v ∧ model v = some m ∧ Document j doc ∧ Correct src m doc counts

theorem verify_iff (b j src counts) :
    verify b j src = .ok counts ↔ CorrectDocument b j src counts := by
  simp only [CorrectDocument, ← Native.parse_iff, ← inspect_iff]
  unfold verify
  split <;> grind

end NpmGraph
