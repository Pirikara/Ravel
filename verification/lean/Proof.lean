import Parser

namespace Dpkg

theorem status_iff (fs : Fields) (w : String) :
    statusWord fs = some w ↔ Status fs w := by
  constructor
  · unfold statusWord
    split
    · simp
    next text ht =>
      split
      next a b c hw =>
        split
        next h =>
          intro eq
          cases eq
          exact ⟨text, a, b, ht, hw, h.1, h.2⟩
        · simp
      · simp
  · rintro ⟨text, a, b, ht, hw, ha, hb, trigger⟩
    simp [statusWord, ht, hw, ha, hb, trigger]

theorem identity_iff (s : State) (r : Row) :
    identityRow s = some r ↔ Identity s r := by
  constructor
  · unfold identityRow
    split
    next name version arch hn hv ha =>
      split
      next h =>
        intro eq
        cases eq
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
        exact ⟨hn, hv, ha, rfl, h.1.1.1, h.1.1.2, h.1.2, by simpa using h.2⟩
      · simp
    · simp
  · rintro ⟨hn,hv,ha,hl,hname,hver,harch,hkey⟩
    simp [identityRow, hn, hv, ha, hname, hver, harch, hkey, ← hl]

theorem close_iff (s t : State) (r : Option Row) :
    close s = .ok (t,r) ↔ Close s t r := by
  constructor
  · intro eq
    unfold close at eq
    split at eq
    next empty => cases eq; exact .gap empty
    next nonempty =>
      split at eq
      next small =>
        split at eq
        next w hw =>
          have status := (status_iff _ _).mp hw
          split at eq
          next installed =>
            subst w
            split at eq
            next row hr =>
              cases eq
              exact .keep row nonempty small status ((identity_iff _ _).mp hr)
            · contradiction
          next =>
            split at eq
            next other => cases eq; exact .skip w nonempty small status other
            · contradiction
        · contradiction
      · contradiction
  · intro h
    cases h with
    | gap e => simp [close, e]
    | skip w ne small status other =>
      have nw : w ≠ "installed" := by
        intro e
        subst w
        revert other
        decide
      simp [close, ne, small, (status_iff _ _).mpr status, nw, other]
    | keep row ne small status ident =>
      simp [close, ne, small, (status_iff _ _).mpr status, (identity_iff _ _).mpr ident]

theorem step_iff (s t : State) (n : Nat) (text : String) (r : Option Row) :
    step s n text = .ok (t,r) ↔ Line s n text t r := by
  constructor
  · intro eq
    unfold step at eq
    split at eq
    next sep => exact .separator sep ((close_iff _ _ _).mp eq)
    next notBlank =>
      split at eq
      next ind =>
        split at eq
        next ok => cases eq; exact .continuation notBlank ind ok
        · contradiction
      next noIndent =>
        split at eq
        next f hf =>
          split at eq
          next fresh => cases eq; exact .field f notBlank noIndent hf fresh
          · contradiction
        · contradiction
  · intro h
    cases h with
    | separator sep cl => simp [step, sep, (close_iff _ _ _).mpr cl]
    | continuation nb ind ok => simp [step, nb, ind, ok]
    | field f nb ni hf fresh => simp [step, nb, ni, hf, fresh]

theorem Span.unique {b : ByteArray} {i j k : Nat} (a : Span b i j) (d : Span b i k) : j = k := by
  have := a.ends
  have := d.ends
  by_cases h : j < k
  · exact False.elim (d.body j a.starts h (a.stop (by omega)))
  by_cases h' : k < j
  · exact False.elim (a.body k d.starts h' (d.stop (by omega)))
  omega

theorem push_reverse (acc : List Row) (r : Option Row) :
    (push acc r).reverse = acc.reverse ++ r.toList := by
  cases r <;> simp [push]

theorem run_sound (b : ByteArray) (i n : Nat) (s : State) (acc out : List Row)
    (bound : i ≤ b.size) (ok : run b i n s acc = .ok out) :
    ∃ rows, Reads b i n s rows ∧ out = acc.reverse ++ rows := by
  rw [run] at ok
  split at ok
  next h =>
    cases hs : seek b i (Nat.le_of_lt h) with
    | mk j span =>
      rw [hs] at ok
      dsimp only at ok
      split at ok
      next lim =>
        split at ok
        · contradiction
        next text dec =>
          split at ok
          · contradiction
          next t r line =>
            have progress := span.progress h
            obtain ⟨tail, reads, eq⟩ := run_sound b (after b j) (n+1) t (push acc r) out progress.2 ok
            exact ⟨_, .next h span lim dec ((step_iff _ _ _ _ _).mp line) reads,
              by rw [eq, push_reverse, List.append_assoc]⟩
      · contradiction
  next endOfFile =>
    have e : i = b.size := by omega
    subst i
    split at ok
    · contradiction
    next t r cl =>
      split at ok
      next count =>
        cases ok
        exact ⟨_, .eof ((close_iff _ _ _).mp cl) count, push_reverse acc r⟩
      · contradiction
termination_by b.size - i
decreasing_by omega

theorem run_complete {b : ByteArray} {i n : Nat} {s : State} {rows : List Row}
    (reads : Reads b i n s rows) (acc : List Row) :
    run b i n s acc = .ok (acc.reverse ++ rows) := by
  induction reads generalizing acc with
  | eof cl count =>
    rw [run, dif_neg (Nat.lt_irrefl _), (close_iff _ _ _).mpr cl]
    simp [count, push_reverse]
  | @next i j n s t text r tail h span lim dec line _ ih =>
    have e : seek b i (Nat.le_of_lt h) = ⟨j, span⟩ :=
      Subtype.ext ((seek b i (Nat.le_of_lt h)).property.unique span)
    rw [run, dif_pos h, e]
    simp only [lim, if_true, dec, (step_iff _ _ _ _ _).mpr line]
    rw [ih, push_reverse, List.append_assoc]

/-- Equivalence for the entry point called by the executable, including empty inventories. -/
theorem parse_iff (b : ByteArray) (rows : List Row) :
    parse b = .ok rows ↔ Inventory b rows := by
  unfold parse Inventory
  split
  next small =>
    constructor
    · intro h
      obtain ⟨rs, reads, eq⟩ := run_sound b 0 1 {} [] rows (Nat.zero_le _) h
      simpa [eq] using And.intro small reads
    · intro h
      exact run_complete h.2 []
  next large => simp [large]

def Row.key (r : Row) := (r.name, r.arch)

private def Fresh (s : State) (rows : List Row) : Prop :=
  (rows.map Row.key).Nodup ∧ ∀ k ∈ rows.map Row.key, k ∉ s.keys

private theorem close_fresh {s t r tail} (cl : Close s t r) (h : Fresh t tail) :
    Fresh s (r.toList ++ tail) := by
  cases cl with
  | gap => exact h
  | skip => exact h
  | keep row _ _ _ ident =>
    obtain ⟨_, _, _, _, _, _, _, unused⟩ := ident
    obtain ⟨nd, rest⟩ := h
    simp only [Option.toList_some, List.cons_append, List.nil_append,
      State.record, State.clear, Std.HashSet.mem_insert, beq_iff_eq, not_or] at *
    constructor
    · apply List.nodup_cons.mpr
      exact ⟨fun mem => (rest _ mem).1 rfl, nd⟩
    · intro k hk
      cases List.mem_cons.mp hk with
      | inl e => subst k; exact unused
      | inr m => exact (rest _ m).2

private theorem reads_fresh {b i n s rows} (reads : Reads b i n s rows) : Fresh s rows := by
  induction reads with
  | @eof n s t r cl _ =>
    simpa using close_fresh (tail := []) cl (by simp [Fresh])
  | next _ _ _ _ line _ ih =>
    cases line with
    | separator _ cl => exact close_fresh cl ih
    | continuation => exact ih
    | field => exact ih

theorem unique_keys {b rows} (ok : parse b = .ok rows) : (rows.map Row.key).Nodup :=
  (reads_fresh ((parse_iff b rows).mp ok).2).1

/-- The pending stanza, if any, began before the current line. -/
private def Pending (s : State) (n : Nat) : Prop :=
  s.lastKey = none ∨ (0 < s.firstLine ∧ s.firstLine < n)

private def Positioned (s : State) (n : Nat) (rows : List Row) : Prop :=
  rows.Pairwise (fun x y => x.line < y.line) ∧
    ∀ k, k < n → (s.lastKey = none ∨ k < s.firstLine) → ∀ r ∈ rows, k < r.line

private theorem close_position {s t n r tail}
    (cl : Close s t r) (p : Pending s n)
    (ih : Pending t (n+1) → Positioned t (n+1) tail) :
    Positioned s n (r.toList ++ tail) := by
  cases cl with
  | gap e =>
    obtain ⟨sorted, lower⟩ := ih (.inl e)
    exact ⟨sorted, fun k hk _ => lower k (by omega) (.inl e)⟩
  | skip =>
    obtain ⟨sorted, lower⟩ := ih (.inl rfl)
    exact ⟨sorted, fun k hk _ => lower k (by omega) (.inl rfl)⟩
  | keep row ne _ _ ident =>
    obtain ⟨_,_,_,eq,_⟩ := ident
    obtain ⟨_, before⟩ := Or.resolve_left p ne
    obtain ⟨sorted, lower⟩ := ih (.inl rfl)
    simp only [Positioned, Option.toList_some, List.cons_append, List.nil_append,
      List.pairwise_cons]
    refine ⟨⟨lower row.line (by omega) (.inl rfl), sorted⟩, ?_⟩
    intro k hk prior other mem
    cases List.mem_cons.mp mem with
    | inl e =>
      have := prior.resolve_left ne
      subst other
      omega
    | inr m => exact lower k (by omega) (.inl rfl) _ m

private theorem reads_position {b i n s rows} (reads : Reads b i n s rows)
    (pos : 0 < n) (p : Pending s n) : Positioned s n rows := by
  induction reads with
  | eof cl _ =>
    simpa using close_position (tail := []) cl p (by simp [Positioned])
  | @next i j n s t text r tail _ _ _ _ line _ ih =>
    specialize ih (by omega)
    cases line with
    | separator _ cl => exact close_position cl p ih
    | continuation _ _ _ =>
      obtain ⟨sorted, lower⟩ := ih (by unfold Pending at *; grind)
      exact ⟨sorted, fun k hk prior => lower k (by omega) prior⟩
    | field f _ _ _ _ =>
      cases h : s.lastKey with
      | none =>
        have first : (s.addField n f).firstLine = n := by simp [State.addField, h]
        obtain ⟨sorted, lower⟩ := ih (.inr (by rw [first]; omega))
        exact ⟨sorted, fun k hk _ => lower k (by omega) (.inr (by rw [first]; exact hk))⟩
      | some key =>
        have first : (s.addField n f).firstLine = s.firstLine := by simp [State.addField, h]
        have ne : s.lastKey ≠ none := by simp [h]
        have bounds := Or.resolve_left p ne
        obtain ⟨sorted, lower⟩ := ih (.inr (by rw [first]; omega))
        exact ⟨sorted, fun k hk prior =>
          lower k (by omega) (.inr (by rw [first]; exact prior.resolve_left ne))⟩

theorem ordered_lines {b rows} (ok : parse b = .ok rows) :
    rows.Pairwise (fun x y => x.line < y.line) ∧ ∀ r ∈ rows, 0 < r.line := by
  obtain ⟨sorted, lower⟩ := reads_position ((parse_iff b rows).mp ok).2
    (Nat.zero_lt_succ _) (.inl rfl)
  exact ⟨sorted, lower 0 (Nat.zero_lt_succ _) (.inl rfl)⟩

end Dpkg
