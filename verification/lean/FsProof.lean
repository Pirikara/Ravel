import Fs
import TarProof

namespace ImageFS
open Std

private theorem cut_iff (l p) : cuts l p = true ↔ Cut l p := by
  unfold cuts Cut
  cases h : l.writes[p]? with
  | none => simp [HashSet.contains_iff_mem]
  | some n => cases n <;> simp [HashSet.contains_iff_mem]

theorem hidden_iff (l p) : hidden l p = true ↔ Hidden l p := by
  induction p with
  | nil =>
    simp only [hidden, HashSet.contains_iff_mem]
    exact ⟨Hidden.removed, fun h => by cases h; assumption⟩
  | cons x p ih =>
    simp only [hidden, Bool.or_eq_true, HashSet.contains_iff_mem, cut_iff, ih]
    constructor
    · rintro ((h | h) | h)
      · exact .removed h
      · exact .child h
      · exact .deeper h
    · intro h
      cases h <;> grind

theorem overlay_iff (t l p n) : (overlay t l)[p]? = some n ↔
    l.writes[p]? = some n ∨ (l.writes[p]? = none ∧ ¬ Hidden l p ∧ t[p]? = some n) := by
  unfold overlay
  rw [← HashMap.get?_eq_getElem?, HashMap.get?_union, HashMap.get?_eq_getElem?,
      HashMap.get?_eq_getElem?, HashMap.getElem?_filter', ← hidden_iff]
  cases l.writes[p]? <;> cases t[p]? <;> cases hidden l p <;> simp [Option.or]

theorem same_layer {l : Layer} {p : Path} {n : Node} (t) (write : l.writes[p]? = some n) :
    (overlay t l)[p]? = some n := (overlay_iff ..).mpr (.inl write)

theorem deleted {l p} (t) (hide : Hidden l p) (absent : l.writes[p]? = none) :
    (overlay t l)[p]? = none := by
  cases h : (overlay t l)[p]? with
  | none => rfl
  | some n => simp [overlay_iff, absent, hide] at h

theorem subtree {l p} (xs : Path) (h : Hidden l p) : Hidden l (xs ++ p) := by
  induction xs with
  | nil => exact h
  | cons _ _ ih => exact .deeper ih

theorem layer_iff (i b l) : parseLayer i b = .ok l ↔
    ∃ rows, Tar.Covers b 0 rows ∧ rows.length ≤ 16384 ∧ plan i rows = .ok l := by
  unfold parseLayer
  constructor
  · split
    · simp
    next rows eq =>
      obtain ⟨cover,lim⟩ := (Tar.inventory_iff ..).mp eq
      exact fun h => ⟨rows,cover,lim,h⟩
  · rintro ⟨rows,cover,lim,h⟩
    rw [(Tar.inventory_iff ..).mpr ⟨cover,lim⟩]
    exact h

theorem push_iff (t l next) : push t l = .ok next ↔
    next = overlay t l ∧ next.size ≤ maxPaths ∧ compatible t l = true := by
  unfold push; dsimp
  split
  · grind
  · split <;> grind

private def Correct (t : Tree) (past : List Layer) :=
  ∀ p n, t[p]? = some n ↔ Visible p n past

private theorem applied {t past} (h : Correct t past) (l) : Correct (overlay t l) (l :: past) := by
  intro p n
  rw [overlay_iff, h]
  constructor
  · rintro (a|⟨a,b,c⟩)
    · exact .here a
    · exact .earlier a b c
  · intro e
    cases e <;> grind

private theorem assembled {ls : List Layer} {t result past}
    (before : Correct t past) (ok : assemble t ls = .ok result) :
    Correct result (ls.reverse ++ past) := by
  induction ls generalizing past t with
  | nil => simp [assemble] at ok; subst t; exact before
  | cons l ls ih =>
    rw [assemble] at ok
    split at ok
    · contradiction
    next next h =>
      obtain ⟨rfl,_⟩ := (push_iff ..).mp h
      simpa using ih (applied before l) ok

theorem inventory_iff {ls result} (ok : assemble {} ls = .ok result) (p n) :
    (p,n) ∈ result.toList ↔ Visible p n ls.reverse := by
  have empty : Correct {} [] := by
    intro p a
    simp only [HashMap.getElem?_empty]
    constructor <;> intro h <;> cases h
  rw [HashMap.mem_toList_iff_getElem?_eq_some]
  simpa using assembled empty ok p n

theorem hard_iff (t p d) : bindHard t p = some d ↔ Bound t p d := by
  constructor
  · unfold bindHard
    split
    · intro e; cases e; exact .file (by assumption)
    · intro e; cases e; exact .hard (by assumption)
    · simp
  · intro h
    cases h with
    | file a | hard a => simp [bindHard, a]

theorem resolve_iff (t w p) : (∃ fuel, resolve t w fuel = .ok (some p)) ↔ Reaches t w p := by
  constructor
  · rintro ⟨fuel,h⟩
    induction fuel generalizing w with
    | zero => contradiction
    | succ k ih =>
      rw [resolve] at h
      split at h
      · cases h; exact .hit (by assumption)
      · exact .next (by assumption) (ih _ h)
      · cases h
  · intro h
    induction h with
    | hit a => exact ⟨1, by simp [resolve,a]⟩
    | next a _ ih =>
      obtain ⟨k,e⟩ := ih
      exact ⟨k+1, by simp [resolve,a,e]⟩

end ImageFS
