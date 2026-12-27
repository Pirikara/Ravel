import PnpmGraph
import LockGraphProof
import OccurrenceGraphProof

namespace PnpmGraph
open Native
open Dpkg (Source)

theorem readLock_iff (b m) : readLock b = .ok m ↔
    ∃ fs, PnpmLock.decode b = some fs ∧ text (.obj fs) "lockfileVersion" = some "9.0" ∧
      model fs = some m := by
  unfold readLock
  split <;> grind

theorem matches_iff (r : Request) (n : Locator) : n = r.target ↔ Matches r n := by
  rcases r with ⟨_,⟨_,_,_⟩⟩
  cases n
  simp [Matches]

theorem resolve_iff (m r e) : e ∈ resolve m r ↔ Entails m r e := by
  simp only [resolve, List.mem_map, List.mem_filter, decide_eq_true_eq, matches_iff r, Entails]
  grind

/-- Even a request for an otherwise identical coordinate cannot justify
    an edge to another peer context. -/
theorem peer_separation (m r e) (h : e ∈ resolve m r) :
    e.target = r.target.row.pointer := by
  obtain ⟨n,_,hm,rfl⟩ := (resolve_iff ..).mp h
  have eq := (matches_iff r n).mpr hm
  rw [eq]
  cases r.owner <;> rfl

theorem required_iff (m e) : e ∈ expected m ↔ Required m e :=
  OccurrenceGraph.required_iff (resolve_iff m) m.requests e

theorem check_iff (m es) : check m es = true ↔ Exact m es :=
  OccurrenceGraph.check_iff (required_iff m) es

def CorrectDocument (b j : ByteArray) (src : Source) (counts : Nat × Nat) : Prop :=
  ∃ fs m doc, PnpmLock.decode b = some fs ∧ text (.obj fs) "lockfileVersion" = some "9.0" ∧
    model fs = some m ∧ Document j doc ∧
    LockGraph.Correct (Required m) src (view m) doc counts

theorem verify_iff (b j src counts) :
    verify b j src = .ok counts ↔ CorrectDocument b j src counts := by
  simp only [CorrectDocument, ← Native.parse_iff, ← LockGraph.inspect_iff (check_iff _)]
  unfold verify
  have success := readLock_iff b
  split
  next err h =>
    constructor
    · intro bad; cases bad
    · rintro ⟨fs,m,_,hd,ht,hm,_⟩
      have ok := (success m).mpr ⟨fs,hd,ht,hm⟩
      grind
  next m h =>
    obtain ⟨fs,hd,ht,hm⟩ := (success m).mp h
    split <;> grind

end PnpmGraph
