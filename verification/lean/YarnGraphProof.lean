import YarnGraph
import LockGraphProof
import OccurrenceGraphProof

namespace YarnGraph
open Native
open Dpkg (Source)

theorem resolve_iff (m r e) : e ∈ resolve m r ↔ Binds m r e := by
  simp only [resolve, List.mem_map, List.mem_filter, List.contains_iff, Binds]
  grind

theorem allEdges_iff (m e) :
    e ∈ allEdges m ↔ OccurrenceGraph.Required m.requests (Binds m) e :=
  OccurrenceGraph.required_iff (resolve_iff m) m.requests e

private theorem walk_spec (m : Model) (fuel : Nat) (edges : List Arc) (seen : List String)
    (budget : edges.length ≤ fuel) (subset : edges ⊆ allEdges m)
    (sound : ∀ p ∈ seen, Reach m p) :
    let result := walk fuel edges seen
    seen ⊆ result ∧ (∀ e ∈ edges, e.owner ∈ result → e.target ∈ result) ∧
      ∀ p ∈ result, Reach m p := by
  induction fuel generalizing edges seen with
  | zero =>
    have : edges = [] := by simpa using budget
    simpa [walk, this] using sound
  | succ fuel ih =>
    let pending := edges.filter fun e => !seen.contains e.owner
    let ready := edges.filter fun e => seen.contains e.owner
    let more := ready.map (·.target) ++ seen
    simp only [walk, beq_iff_eq]
    split
    next done =>
      refine ⟨fun _ h => h, ?_, sound⟩
      intro e he owner
      have miss := List.length_filter_eq_length_iff.mp done e he
      simp [owner] at miss
    next progress =>
      have smaller : pending.length ≤ fuel := by
        have le : pending.length ≤ edges.length := List.length_filter_le _ _
        change pending.length ≠ edges.length at progress
        omega
      have add : ∀ p ∈ more, Reach m p := by
        intro p hp
        rcases List.mem_append.mp hp with h | h
        · obtain ⟨e,he,rfl⟩ := List.mem_map.mp h
          obtain ⟨old,owner⟩ := List.mem_filter.mp he
          obtain ⟨r,hr,bind⟩ := (allEdges_iff m e).mp (subset old)
          exact .step hr bind (sound _ (List.contains_iff.mp owner))
        · exact sound _ h
      obtain ⟨kept,closed,valid⟩ := ih pending more smaller
        (fun _ he => subset (List.mem_filter.mp he).1) add
      refine ⟨fun _ h => kept (List.mem_append_right _ h), ?_, valid⟩
      intro e he owner
      by_cases h : e.owner ∈ seen
      · exact kept (List.mem_append_left _ (List.mem_map.mpr
          ⟨e,List.mem_filter.mpr ⟨he, List.contains_iff.mpr h⟩,rfl⟩))
      · exact closed e (List.mem_filter.mpr ⟨he, by simp [h]⟩) owner

theorem live_iff (m p) : p ∈ live m ↔ Reach m p := by
  obtain ⟨kept,closed,sound⟩ := walk_spec m (allEdges m).length (allEdges m) (seeds m)
    (Nat.le_refl _) (fun _ h => h) (fun _ h => .workspace h)
  refine ⟨sound p, ?_⟩
  intro path
  induction path with
  | workspace h => exact kept h
  | step hr he _ ih => exact closed _ ((allEdges_iff m _).mpr ⟨_,hr,he⟩) ih

theorem required_iff (m e) : e ∈ expected m (live m) ↔ Required m e := by
  simp [expected, Required, allEdges_iff, live_iff]

theorem check_iff (m es) : check m (live m) es = true ↔ Exact m es :=
  OccurrenceGraph.check_iff (required_iff m) es

noncomputable def specification (m : Model) : LockGraph.View := by
  classical
  exact view m ((m.nodes.filter fun n => decide (Reach m n.row.pointer)).map (·.row.pointer))

theorem view_eq (m) : view m (live m) = specification m := by
  classical
  have eq : m.nodes.filter (fun n => !n.root && (live m).contains n.row.pointer) =
      m.nodes.filter (fun n => !n.root &&
        ((m.nodes.filter fun x => decide (Reach m x.row.pointer)).map (·.row.pointer)).contains n.row.pointer) := by
    apply List.filter_congr
    intro n hn
    have hit : n.row.pointer ∈ ((m.nodes.filter fun x => decide (Reach m x.row.pointer)).map (·.row.pointer)) ↔
        Reach m n.row.pointer := by
      simp only [List.mem_map, List.mem_filter, decide_eq_true_eq]
      exact ⟨fun ⟨x,⟨_,h⟩,hp⟩ => hp ▸ h, fun h => ⟨n,⟨hn,h⟩,rfl⟩⟩
    simp [live_iff, hit]
  unfold specification view
  rw [eq]

def CorrectDocument (b j : ByteArray) (src : Source) (counts : Nat × Nat) : Prop :=
  ∃ entries m doc, YarnLock.decode b = some entries ∧ supportedVersion entries ∧
    model entries = some m ∧ Document j doc ∧
    field doc "sources" = none ∧ field doc "root" = none ∧
    LockGraph.Correct (Required m) src (specification m) doc counts

theorem verify_iff (b j src counts) :
    verify b j src = .ok counts ↔ CorrectDocument b j src counts := by
  simp only [CorrectDocument, ← Native.parse_iff, ← view_eq, ← LockGraph.inspect_iff (check_iff _)]
  unfold verify
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all [Option.isSome_iff_ne_none] <;> grind

end YarnGraph
