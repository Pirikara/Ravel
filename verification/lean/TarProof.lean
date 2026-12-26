import Tar

namespace Tar

theorem record_iff (b i h) : recordAt b i = .ok h ↔
    headerAt b i = .ok h ∧ Fits b i h.size := by
  unfold recordAt Fits
  split
  · simp_all
  · dsimp
    split <;> simp_all <;> grind

theorem step_iff (b i m) : step b i = .ok m ↔ Segment b i m := by
  constructor
  · unfold step
    split
    · simp
    next h hr =>
      obtain ⟨a,f⟩ := (record_iff ..).mp hr
      split
      · next tag =>
          split
          · next len =>
              split
              · simp
              next o ext =>
                dsimp
                split
                · simp
                next actual hr' =>
                  obtain ⟨a',f'⟩ := (record_iff ..).mp hr'
                  exact fun hm => .extended a tag len f ext rfl a' f' hm
          · simp
      · exact fun hm => .plain a (by assumption) f hm
  · intro s
    cases s with
    | plain a tag f hm =>
      simp [step, (record_iff ..).mpr ⟨a,f⟩, tag, hm]
    | extended a tag len f ext j a' f' hm =>
      subst j
      unfold step
      rw [(record_iff ..).mpr ⟨a,f⟩]
      simp only [tag, ↓reduceIte, len, ext]
      rw [(record_iff ..).mpr ⟨a',f'⟩]
      exact hm

private theorem position {i j o h m} (ok : member i j o h = .ok m) :
    m.start = i ∧ m.header = j ∧ m.size = h.size := by
  unfold member at ok
  split at ok <;> simp_all
  subst_vars
  simp

theorem extent {b i m} (s : Segment b i m) :
    m.start = i ∧ i ≤ m.header ∧ m.header+512+m.size ≤ m.next ∧
    m.next ≤ b.size ∧ zeros b (m.header+512+m.size) m.next = true := by
  unfold Member.next
  cases s with
  | plain a tag f hm =>
    obtain ⟨x,y,z⟩ := position hm
    rw [x,y,z]
    exact ⟨rfl, Nat.le_refl _, by unfold blockEnd; omega, f⟩
  | extended a tag len f ext j a' f' hm =>
    obtain ⟨x,y,z⟩ := position hm
    rw [x,y,z]
    exact ⟨rfl, by rw [j]; unfold blockEnd; omega, by unfold blockEnd; omega, f'⟩

private theorem scan_iff (b fuel i acc rows) : scan b i acc fuel = .ok rows ↔
    ∃ ms, Covers b i ms ∧ ms.length < fuel ∧ rows = acc.reverse ++ ms := by
  induction fuel generalizing i acc with
  | zero => simp [scan]
  | succ n ih =>
    rw [scan]
    constructor
    · split
      · next z =>
        split
        · next h =>
          intro e
          cases e
          exact ⟨[], .finish ⟨z,h⟩, by simp, by simp⟩
        · simp
      · next z =>
        split
        · simp
        next m he =>
          intro e
          obtain ⟨ms,c,l,r⟩ := (ih ..).mp e
          exact ⟨m::ms, .more (by simpa using z) ((step_iff ..).mp he) c, by simpa, by simpa using r⟩
    · rintro ⟨ms,c,l,rfl⟩
      cases c with
      | finish e => simp [e.1, e.2]
      | more z s c =>
        rw [z]
        simp only [Bool.false_eq_true, ↓reduceIte, (step_iff ..).mpr s]
        exact (ih ..).mpr ⟨_,c, by simpa using l, by simp⟩

theorem inventory_iff (b limit rows) : inventory b limit = .ok rows ↔
    Covers b 0 rows ∧ rows.length ≤ limit := by
  simp [inventory, scan_iff, Nat.lt_succ_iff]

/-- A complete inventory has exactly one result regardless of allowed row count. -/
theorem unique {b xs ys} (hx : Covers b 0 xs) (hy : Covers b 0 ys) : xs = ys := by
  have a := (inventory_iff b (xs.length+ys.length) xs).mpr ⟨hx, by omega⟩
  have c := (inventory_iff b (xs.length+ys.length) ys).mpr ⟨hy, by omega⟩
  rw [a] at c
  exact Except.ok.inj c

/-- Every entry starts at the next unused byte. No payload can run into
    a later header. At least two final blocks remain after the last entry. -/
inductive Ordered (size : Nat) : Nat → List Member → Prop where
  | done {i} : i+1024 ≤ size → Ordered size i []
  | cons {i m ms} : m.start = i → i ≤ m.header → m.header + 512 + m.size ≤ m.next →
      Ordered size m.next ms → Ordered size i (m::ms)

theorem ordered {b i ms} (c : Covers b i ms) : Ordered b.size i ms := by
  induction c with
  | finish e => exact .done e.2.1
  | more _ s _ ih =>
    obtain ⟨a,d,l,_⟩ := extent s
    exact .cons a d l ih

end Tar
