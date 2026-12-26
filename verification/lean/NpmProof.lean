import Npm
import ProjectionProof

namespace Npm
open Native
open Dpkg (Source)

private theorem not_plain {s : String} (h : s.front = '@') : part s = false := by
  simp [part, h, Char.isDigit, Char.isLower]

private theorem nonempty {xs name} (h : PathAt xs name) : xs.isEmpty = false := by
  cases h <;> rfl

private theorem leaf_sound {xs : List String} {name} (h : leaf xs = some name) :
    PathAt xs name := by
  unfold leaf at h
  split at h
  next a tail =>
    split at h
    next hp =>
      split at h
      next empty =>
        simp at empty
        subst tail
        cases h
        exact .plain hp
      · exact .under hp (leaf_sound h)
    · split at h
      next hs =>
        simp only [Bool.and_eq_true, beq_iff_eq] at hs
        split at h
        next b rest =>
          split at h
          next hb =>
            split at h
            next empty =>
              simp at empty
              subst rest
              cases h
              exact .scoped hs.1 hs.2 hb
            · exact .underScope hs.1 hs.2 hb (leaf_sound h)
          · contradiction
        · contradiction
      · contradiction
  · contradiction
termination_by xs.length
decreasing_by all_goals subst_vars; simp; omega

theorem leaf_iff (xs name) : leaf xs = some name ↔ PathAt xs name := by
  refine ⟨leaf_sound, ?_⟩
  intro h
  induction h with
  | plain hp => simp [leaf, hp]
  | «scoped» ha hs hp => simp [leaf, not_plain ha, ha, hs, hp]
  | under hp tail ih => unfold leaf; simp [hp, nonempty tail, ih]
  | underScope ha hs hp tail ih => unfold leaf; simp [not_plain ha, ha, hs, hp, nonempty tail, ih]

private theorem pairs_iff {f : α → Option β} {rel : α → β → Prop}
    (h : ∀ v x, f v = some x ↔ rel v x) (vs xs) :
    vs.mapM f = some xs ↔ Pairs rel vs xs := by
  induction vs generalizing xs with
  | nil => cases xs <;> simp [Pairs]
  | cons v vs ih =>
    cases xs <;> simp [Pairs, List.mapM_cons, bind, pure, Option.bind_eq_some_iff, ih, h]

private theorem record_iff (kv r) : record kv = some r ↔ RecordAt kv r := by
  cases r
  simp [record, RecordAt, bind, Option.bind_eq_some_iff, leaf_iff, text_iff]
  grind

private theorem version_iff (v) : supportedVersion v = true ↔
    field v "lockfileVersion" = some (.num "2") ∨ field v "lockfileVersion" = some (.num "3") := by
  unfold supportedVersion
  split <;> simp_all <;> grind

theorem inventory_iff (v rows) : inventory v = some rows ↔ Inventory v rows := by
  simp only [Inventory, ← version_iff, ← pairs_iff record_iff, inventory]
  split
  · grind
  split
  · split
    · split <;> simp_all <;> grind
    · grind
  · grind

private theorem sorted (rs) :
    (sortRows rs).Pairwise (fun a b => leRow a b = true) := by
  apply List.sorted_mergeSort
  · simp only [leRow, decide_eq_true_eq]
    exact fun _ _ _ => Std.le_trans
  · intro a b
    simp only [leRow, Bool.or_eq_true, decide_eq_true_eq]
    exact Std.le_total

theorem sort_iff (xs ys) : sortRows xs = sortRows ys ↔ xs.Perm ys := by
  have p : (sortRows xs).Perm xs := List.mergeSort_perm _ _
  have q : (sortRows ys).Perm ys := List.mergeSort_perm _ _
  constructor
  · intro h
    rw [h] at p
    exact p.symm.trans q
  · intro h
    refine List.Perm.eq_of_sorted ?_ (sorted xs) (sorted ys) (p.trans (h.trans q.symm))
    intro a b _ _ hab hba
    simp only [leRow, decide_eq_true_eq] at hab hba
    have eq := Std.le_antisymm hab hba
    cases a; cases b; simp [key] at eq; grind

private theorem singleton_iff (v k fs) :
    singleton v k = some fs ↔ field v k = some (.arr [.obj fs]) := by
  unfold singleton
  split <;> grind

private theorem snapshot_iff (v src) : snapshot v src = true ↔
    ∃ fs, field v "inputSnapshots" = some (.arr [.obj fs]) ∧ fs.length = 3 ∧
      field (.obj fs) "kind" = some (.str "npm-lock-file") ∧
      field (.obj fs) "path" = some (.str src.path) ∧
      field (.obj fs) "digest" = some (.str src.digest) := by
  simp only [← singleton_iff, snapshot]
  split <;> simp_all [text_iff, and_assoc]

private theorem bound_iff (v src) : bound v src = true ↔ Bound v src := by
  simp [bound, Bound, manager, text_iff, Option.bind_eq_some_iff, snapshot_iff, and_assoc]

private theorem zero_iff (v) : zero v = true ↔
    field v "line" = some (.num "0") ∨ field v "line" = some (.num "-0") := by
  unfold zero
  split <;> simp_all <;> grind

private theorem evidence_iff (src v p) : evidence src v = some p ↔
    ∃ fs, field v "evidence" = some (.arr [.obj fs]) ∧ fs.length = 6 ∧
      field (.obj fs) "collector" = some (.str "npm-lock") ∧
      field (.obj fs) "method" = some (.str "lockfile-analysis") ∧
      field (.obj fs) "inputPath" = some (.str src.path) ∧
      field (.obj fs) "inputDigest" = some (.str src.digest) ∧
      field (.obj fs) "pointer" = some (.str p) ∧
      (field (.obj fs) "line" = some (.num "0") ∨ field (.obj fs) "line" = some (.num "-0")) := by
  simp [evidence, bind, Option.bind_eq_some_iff, singleton_iff,
    text_iff, zero_iff]
  grind

theorem component_iff (src v o) : component src v = some o ↔ ComponentAt src v o := by
  rcases o with ⟨i, p, n, ver⟩
  simp only [ComponentAt, ← evidence_iff]
  simp only [← text_iff]
  simp [component, bind, pure, Option.bind_eq_some_iff]
  grind

private theorem check_iff (v src rows n) : check v src rows = .ok n ↔
    ∃ cs os, Bound v src ∧ field v "components" = some (.arr cs) ∧
      Pairs (ComponentAt src) cs os ∧ (os.map Prod.fst).Nodup ∧
      (os.map Prod.snd).Perm rows ∧ rows.length = n := by
  have ids (os : List Occurrence) :
      Dpkg.distinct {} (os.map Prod.fst) = true ↔ (os.map Prod.fst).Nodup := by
    simp [Dpkg.distinct_iff]
  simp only [← bound_iff, ← array_iff, ← pairs_iff (component_iff src), ← ids, ← sort_iff]
  unfold check
  split <;> grind

theorem verify_iff (lock subject src n) :
    verify lock subject src = .ok n ↔ CorrectDocument lock subject src n := by
  simp only [CorrectDocument, ← Native.parse_iff, ← inventory_iff]
  unfold verify
  split <;> try grind
  split <;> try grind
  split <;> try grind
  rw [check_iff]
  grind

end Npm
