import Correlation

namespace Correlation

theorem peers_iff (s ps p) : p ∈ peers s ps ↔ Eligible s ps p := by
  simp [peers, Eligible, List.all_eq_true]
  grind

theorem selected_iff (s ps p) : p ∈ selected s ps ↔ Chosen s ps p := by
  simp [selected, Chosen, List.all_eq_true, peers_iff]
  grind

theorem reorder (s ps qs p) (h : List.Perm ps qs) :
    p ∈ selected s ps ↔ p ∈ selected s qs := by
  simp only [selected_iff, Chosen, Eligible, h.mem_iff]

theorem nearer_blocks (s ps p q) (h : q ∈ ps) (a : applicable s q)
    (lt : rank s p < rank s q) : p ∉ selected s ps := by
  intro u
  exact Nat.not_le_of_lt lt (((selected_iff ..).mp u).1.2.2.2 q h a)

theorem conflict_blocks (s ps p q) (h : Eligible s ps q)
    (diff : q.signature ≠ p.signature ∨ q.source ≠ p.source) : p ∉ selected s ps := by
  intro u
  obtain ⟨hs, ho, _⟩ := ((selected_iff ..).mp u).2 q h
  grind

theorem verify_iff (i) : verify i ↔ i.actual.Perm (expected i) := by
  simp [verify]

def inventory (r : Fact) : Bool := r.head? == some "observed"

theorem accepted_inventory (i) (h : verify i) :
    (i.actual.filter inventory).Perm (i.seen.map observation) := by
  have p := ((verify_iff i).mp h).filter inventory
  have keep : (i.seen.map observation).filter inventory = i.seen.map observation := by
    simp [List.filter_eq_self, inventory, observation]
  have skip (s) : (recorded s).filter inventory = [] := by
    unfold recorded
    split <;> rfl
  have skipPin (s p) : (attached s p).filter inventory = [] := by
    unfold attached
    split <;> rfl
  have skipLink (xs l) : (linked xs l).filter inventory = [] := by
    unfold linked
    split <;> try rfl
    split <;> rfl
  have empty {α : Type} (xs : List α) : xs.flatMap (fun _ => ([] : List Fact)) = [] := by
    induction xs <;> simp_all
  simpa [expected, List.filter_append, keep, List.filter_flatMap, skip, skipPin, skipLink, empty] using p

theorem accepted_correlation (i) (h : verify i) (slot key : String) :
    ["correlation", slot, key] ∈ i.actual ↔
      ∃ s ∈ i.seen, ∃ p, Chosen s i.pins p ∧ s.slot = slot ∧ p.proof = key := by
  have noLink (xs l) : ["correlation", slot, key] ∉ linked xs l := by
    unfold linked
    split <;> simp [dependency] <;> split <;> simp [dependency]
  have noRecord (s) : ["correlation", slot, key] ∉ recorded s := by
    unfold recorded
    split <;> simp
  have pin (s p) : ["correlation", slot, key] ∈ attached s p ↔ s.slot = slot ∧ p.proof = key := by
    unfold attached
    split <;> simp <;> grind
  rw [((verify_iff i).mp h).mem_iff]
  simp [expected, observation, noLink, noRecord, pin, assignments, selected_iff]
  grind

theorem accepted_edge (i) (h : verify i) (src dst kind condition key : String)
    (mem : ["edge", src, dst, kind, condition, key] ∈ i.actual) :
    kind = "depends_on" ∧ condition = "lockfile_installation=unverified" ∧
      ∃ l ∈ i.links, ∃ s t, endpoint (assignments i) l.src = some s ∧
        endpoint (assignments i) l.dst = some t ∧ s.slot = src ∧ t.slot = dst ∧
        src ≠ dst ∧ l.src = key := by
  have skip (s) : ["edge", src, dst, kind, condition, key] ∉ recorded s := by
    unfold recorded
    split <;> simp
  have skipPin (s p) : ["edge", src, dst, kind, condition, key] ∉ attached s p := by
    unfold attached
    split <;> simp
  rw [((verify_iff i).mp h).mem_iff] at mem
  simp [expected, observation, skip, skipPin] at mem
  obtain ⟨l, hl, he⟩ := mem
  unfold linked at he
  split at he
  · split at he <;> simp [dependency] at he
    grind
  · simp at he

theorem accepted_origin (i) (h : verify i) (slot status kind url key : String)
    (mem : ["origin", slot, status, kind, url, key] ∈ i.actual) :
    ∃ s ∈ i.seen, s.slot = slot ∧
      ((status = "recorded_in_install_metadata" ∧ s.source = url ∧ s.sourceProof = key) ∨
       (status = "correlated_from_lockfile" ∧ s.source.isEmpty ∧
        ∃ p, Chosen s i.pins p ∧ p.source = url ∧ p.sourceProof = key)) := by
  have skip (xs l) : ["origin", slot, status, kind, url, key] ∉ linked xs l := by
    unfold linked
    split <;> simp [dependency] <;> split <;> simp [dependency]
  rw [((verify_iff i).mp h).mem_iff] at mem
  simp [expected, observation, skip, assignments, selected_iff] at mem
  rcases mem with ⟨s, hs, hr⟩ | ⟨s, p, ⟨hs, hp⟩, ha⟩
  · unfold recorded at hr
    split at hr <;> simp at hr
    grind
  · unfold attached at ha
    split at ha <;> simp at ha
    grind

end Correlation
