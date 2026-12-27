import LockGraphProof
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

def CorrectDocument (b j : ByteArray) (src : Source) (counts : Nat × Nat) : Prop :=
  ∃ v m doc, Document b v ∧ model v = some m ∧ Document j doc ∧
    LockGraph.Correct (Required m) src (view m) doc counts

theorem verify_iff (b j src counts) :
    verify b j src = .ok counts ↔ CorrectDocument b j src counts := by
  simp only [CorrectDocument, ← Native.parse_iff, ← LockGraph.inspect_iff (check_iff _)]
  unfold verify
  split <;> grind

end NpmGraph
