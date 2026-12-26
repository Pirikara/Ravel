import Checker
import Proof

namespace Dpkg

private theorem distinct_iff (seen : Std.HashSet String) (ids : List String) :
    distinct seen ids = true ↔ ids.Nodup ∧ ∀ id ∈ ids, id ∉ seen := by
  induction ids generalizing seen with
  | nil => simp [distinct]
  | cons x xs ih =>
    simp only [distinct, List.nodup_cons, List.mem_cons,
      Std.HashSet.contains_iff_mem]
    by_cases hx : x ∈ seen
    · simp [hx]
    · simp [hx, ih]
      grind

private theorem package_iff (src : Source) (c : Component) :
    validPackage src c = true ↔ Package src c := by
  simp [validPackage, Package, and_assoc]

private theorem linked_iff (d : Candidate) : linked d = true ↔
    ∀ e ∈ d.edges, e.kind ≠ "installed" → e.src ∈ d.ids ∧ e.dst ∈ d.ids := by
  simp [linked]
  grind

/-- If the right side has strict positions, a sorted permutation must be identical.
    In particular, a repeated position on the left cannot hide a missing row. -/
private theorem align (key : α → Nat) {xs ys : List α}
    (sorted : xs.Pairwise (fun a b => key a ≤ key b))
    (strict : ys.Pairwise (fun a b => key a < key b))
    (perm : xs.Perm ys) : xs = ys := by
  induction xs generalizing ys with
  | nil => exact perm.nil_eq
  | cons x xs ih =>
    cases ys with
    | nil => exact perm.eq_nil
    | cons y ys =>
      obtain ⟨hx, sx⟩ := List.pairwise_cons.mp sorted
      obtain ⟨hy, sy⟩ := List.pairwise_cons.mp strict
      have same : x = y := by
        apply Classical.byContradiction; intro ne
        have h1 := hx y ((List.mem_cons.mp (perm.mem_iff.mpr (by simp))).resolve_left (Ne.symm ne))
        have h2 := hy x ((List.mem_cons.mp (perm.mem_iff.mp (by simp))).resolve_left ne)
        omega
      subst y
      rw [ih sx sy perm.cons_inv]

private theorem ordered_le (key : α → Nat) (xs : List α) :
    (ordered key xs).Pairwise (fun a b => key a ≤ key b) := by
  have h := List.sorted_mergeSort (le := fun a b => decide (key a ≤ key b))
    (by intros; simp_all; omega) (by intros; simp; omega) xs
  simpa [ordered] using h

private theorem rows_match {d : Candidate} {rows : List Row}
    (strict : rows.Pairwise (fun a b => a.line < b.line)) :
    (ordered Component.pos d.components).map Component.row = rows ↔
      (d.components.map Component.row).Perm rows := by
  have p := (List.mergeSort_perm d.components (fun a b => decide (a.pos ≤ b.pos))).map Component.row
  constructor
  · intro h
    exact h ▸ p.symm
  · intro h
    exact align Row.line (List.pairwise_map.mpr (ordered_le Component.pos _)) strict (p.trans h)

private theorem edges_match {d : Candidate} {rows : List Row}
    (strict : rows.Pairwise (fun a b => a.line < b.line))
    (eq : (ordered Component.pos d.components).map Component.row = rows) :
    ordered Edge.pos d.members = (ordered Component.pos d.components).map Component.memberEdge ↔
      d.members.Perm (d.components.map Component.memberEdge) := by
  have p : (ordered Edge.pos d.members).Perm d.members := List.mergeSort_perm _ _
  have q : ((ordered Component.pos d.components).map Component.memberEdge).Perm
      (d.components.map Component.memberEdge) := (List.mergeSort_perm _ _).map _
  constructor
  · intro h
    rw [h] at p
    exact p.symm.trans q
  · intro h
    rw [← eq] at strict
    exact align Edge.pos (ordered_le _ _) (List.pairwise_map.mpr ((List.pairwise_map (f := Component.row) (R := fun a b => a.line < b.line)).mp strict))
      (p.trans (h.trans q.symm))

private theorem compare_iff (src : Source) (d : Candidate) {rows : List Row}
    (strict : rows.Pairwise (fun a b => a.line < b.line)) :
    (∃ n, compareRows src d rows = .ok n) ↔ Corresponds src d rows := by
  have ids : distinct {} d.ids = true ↔ d.ids.Nodup := by simp [distinct_iff]
  have evidence : d.components.all (validPackage src) = true ↔
      ∀ c ∈ d.components, Package src c := by simp [package_iff]
  constructor
  · rintro ⟨n,h⟩
    unfold compareRows at h
    dsimp only at h
    split at h
    · contradiction
    next path =>
      split at h
      · contradiction
      next unique =>
        split at h
        · contradiction
        next ev =>
          split at h
          · contradiction
          next same =>
            have eq := Classical.byContradiction same
            split at h
            · contradiction
            next mem =>
              split at h
              · contradiction
              next links =>
                exact ⟨Classical.byContradiction path, ids.mp (by simpa using unique),
                  evidence.mp (by simpa using ev), (rows_match strict).mp eq,
                  (edges_match strict eq).mp (Classical.byContradiction mem),
                  (linked_iff d).mp (by simpa using links)⟩
  · intro h
    have eq := (rows_match strict).mpr h.inventory
    have edges := (edges_match strict eq).mpr h.membership
    exact ⟨rows.length, by simp [compareRows, h.path, ids.mpr h.ids, evidence.mpr h.evidence,
      eq, edges, (linked_iff d).mpr h.endpoints]⟩

/-- Every accepted candidate and only a correct candidate for these raw bytes
    and this independently supplied source binding. -/
theorem check_iff (b : ByteArray) (src : Source) (d : Candidate) :
    (∃ n, check b src d = .ok n) ↔ Correct b src d := by
  constructor
  · rintro ⟨n,h⟩
    unfold check at h
    split at h
    next rows parsed =>
      exact ⟨rows, (parse_iff b rows).mp parsed,
             (compare_iff src d (ordered_lines parsed).1).mp ⟨n,h⟩⟩
    · contradiction
  · rintro ⟨rows, inv, corr⟩
    have parsed := (parse_iff b rows).mpr inv
    unfold check
    rw [parsed]
    exact (compare_iff src d (ordered_lines parsed).1).mpr corr

end Dpkg
