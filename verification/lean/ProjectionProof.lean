import Projection
import JsonProof

namespace Native
open Dpkg

private theorem text_iff (v key x) :
    text v key = some x ↔ field v key = some (.str x) := by
  unfold text
  split <;> simp_all

private theorem array_iff (v key vs) :
    array v key = some vs ↔ field v key = some (.arr vs) := by
  unfold array
  split <;> simp_all

private theorem five_iff (v) : five v = true ↔ ∃ fs, v = .obj fs ∧ fs.length = 5 := by
  cases v <;> simp [five]

private theorem line_iff (v n) : lineNumber v = some n ↔
    ∃ raw, field v "line" = some (.num raw) ∧ raw.toNat? = some n ∧ 0 < n := by
  unfold lineNumber
  split
  · simp [bind, Option.bind_eq_some_iff]; grind
  · grind

private theorem evidence_iff (v e) : evidence v = some e ↔ EvidenceAt v e := by
  rcases e with ⟨_,_,⟨_,_⟩,_⟩
  simp [evidence, EvidenceAt, bind, pure, Option.bind_eq_some_iff, text_iff, line_iff, ← five_iff]
  grind

private theorem single_iff (v e) : singleEvidence v = some e ↔
    ∃ ev, field v "evidence" = some (.arr [ev]) ∧ EvidenceAt ev e := by
  simp only [← array_iff, ← evidence_iff, singleEvidence]
  split <;> grind

private theorem component_iff (v c) : component v = some c ↔ ComponentAt v c := by
  cases c
  simp [component, ComponentAt, bind, pure, Option.bind_eq_some_iff, text_iff, single_iff]
  grind

private theorem condition_iff (v c) : condition v = some c ↔
    (field v "condition" = none ∧ c = "") ∨ field v "condition" = some (.str c) := by
  unfold condition
  split <;> grind

private theorem edgeEvidence_iff (v k e) : edgeEvidence v k = some e ↔
    if k = "installed" then
      ∃ ev proof, field v "evidence" = some ev ∧ EvidenceAt ev proof ∧ e = some proof
    else e = none := by
  unfold edgeEvidence
  split <;> simp [Option.map_eq_some_iff, Option.bind_eq_some_iff, evidence_iff] <;> grind

private theorem edge_iff (v e) : edge v = some e ↔ EdgeAt v e := by
  cases e
  simp only [EdgeAt, ← condition_iff, ← edgeEvidence_iff]
  simp [edge, bind, pure, Option.bind_eq_some_iff, text_iff]
  grind

private theorem each_iff {f : Value → Option α} {rel : Value → α → Prop}
    (h : ∀ v x, f v = some x ↔ rel v x) (vs xs) :
    vs.mapM f = some xs ↔ Each rel vs xs := by
  induction vs generalizing xs with
  | nil => cases xs <;> simp [Each]
  | cons v vs ih =>
    cases xs <;> simp [Each, List.mapM_cons, bind, pure, Option.bind_eq_some_iff, ih, h]

theorem project_iff (v d) : project v = some d ↔ Projects v d := by
  cases d
  simp [project, Projects, manager, bind, pure, Option.bind_eq_some_iff, text_iff, array_iff,
    each_iff component_iff, each_iff edge_iff]
  grind

private theorem bound_iff (v d src) : bound v d src = true ↔ Bound v d src := by
  unfold bound Bound
  split
  · cases d.components <;> simp_all
  · simp_all [text_iff, and_assoc]
  · grind

theorem verify_iff (b j src) :
    (∃ n, verify b j src = .ok n) ↔ CorrectDocument b j src := by
  simp only [CorrectDocument, ← Native.parse_iff, ← project_iff, ← bound_iff, ← check_iff]
  unfold verify checkProjected
  split <;> try grind
  split <;> try grind
  split <;> try grind
  split <;> grind

end Native
