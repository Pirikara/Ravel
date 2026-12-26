import JsonParser
import CheckerProof

namespace Native

/-- A lexical run cannot skip a non-matching delimiter or stop early. -/
theorem maximal (b : ByteArray) (p : Nat → Bool) (i : Nat) (hi : i ≤ b.size) :
    i ≤ span b p i ∧ span b p i ≤ b.size ∧
    (∀ x, i ≤ x → x < span b p i → p (byte b x) = true) ∧
    (span b p i < b.size → p (byte b (span b p i)) = false) := by
  rw [span]
  split
  next h =>
    split
    next yes =>
      obtain ⟨start, finish, body, stop⟩ := maximal b p (i+1) h
      refine ⟨by omega, finish, ?_, stop⟩
      intro x lo lt
      by_cases hx : x = i
      · subst x; simpa [byte, h] using yes
      · exact body x (by omega) lt
    next no => exact ⟨by omega, hi, by intros; omega, by simp [byte, h, no]⟩
  · exact ⟨by omega, hi, by intros; omega, by intros; omega⟩
termination_by b.size - i
decreasing_by omega

theorem unique_iff (xs : Fields) :
    Dpkg.distinct {} (xs.map Prod.fst) = true ↔ (xs.map Prod.fst).Nodup := by
  simp [Dpkg.distinct_iff]

private theorem started {r t s} (h : startValue r t = some s) : Start r t s := by
  cases t <;> simp [startValue, share_eq] at h <;> subst s <;> constructor

theorem advance_iff (s : State) (t : Token) (u : State) :
    advance s t = some u ↔ Move s t u := by
  constructor
  · intro h
    unfold advance at h
    split at h
    · exact .value (started h)
    · cases h; exact .emptyArray
    · exact .first (started h)
    · cases h; exact .emptyObject
    · rw [share_eq] at h; cases h; exact .key
    · cases h; exact .colon
    · cases h; exact .item
    · cases h; exact .array
    · cases h; exact .member
    · dsimp only at h
      split at h
      next distinct => cases h; exact .object ((unique_iff _).mp distinct)
      · contradiction
    · contradiction
  · intro h
    cases h with
    | value hs | first hs => cases hs <;> simp [advance, startValue, share_eq]
    | object hu => simp only [advance, unique_iff, if_pos hu]
    | key => simp [advance, share_eq]
    | _ => simp [advance]

private theorem quoteSound {b : ByteArray} {i acc out j}
    (h : quoted b i acc = some (out,j)) : Quoted b i acc out j := by
  rw [quoted] at h
  split at h
  · contradiction
  next text he =>
    split at h
    next close => cases h; exact .close he close
    · split at h
      next slash =>
        split at h
        next c k esc =>
          split at h
          next progress => exact .next he slash esc progress.1 progress.2 (quoteSound h)
          · contradiction
        · contradiction
      · contradiction
termination_by b.size - i
decreasing_by omega

theorem quoted_iff (b i acc out j) :
    quoted b i acc = some (out,j) ↔ Quoted b i acc out j := by
  refine ⟨quoteSound, ?_⟩
  intro h
  induction h with
  | close he stop => rw [quoted]; simp [he, stop]
  | next he slash esc lt le _ ih =>
    rw [quoted]
    simp [he, slash, esc, lt, le, ih]

theorem token_iff (b i t j) : token b i = some (t,j) ↔ TokenAt b i t j := by
  unfold token TokenAt
  split <;> simp_all [Option.map_eq_some_iff, ← quoted_iff] <;> grind

private theorem atEnd (b : ByteArray) : token b b.size = none := by
  simp [token, number, digits, byte, digit]

private theorem sound {b : ByteArray} {i s v} (h : read b i s = .ok v) : Reads b i s v := by
  rw [read] at h
  split at h
  next stop =>
    unfold finish at h
    split at h
    · cases h; exact .stop stop
    · contradiction
  · split at h
    · contradiction
    next t j ht =>
      split at h
      next progress =>
        split at h
        · contradiction
        next u hu => exact .more ((token_iff _ _ _ _).mp ht) progress.1 progress.2 ((advance_iff _ _ _).mp hu) (sound h)
      · contradiction
termination_by b.size - i
decreasing_by omega

private theorem complete {b : ByteArray} {i s v} (h : Reads b i s v) : read b i s = .ok v := by
  induction h with
  | stop he => rw [read]; simp [he, finish]
  | @more i _ _ _ _ _ ht lt le hm _ ih =>
    rw [← token_iff] at ht
    have ne : span b space i ≠ b.size := by
      intro eq
      rw [eq, atEnd] at ht
      contradiction
    rw [read]
    simp only [if_neg ne, ht, if_pos (And.intro lt le), (advance_iff _ _ _).mpr hm, ih]

theorem parse_iff (b : ByteArray) (v : Value) :
    parse b = .ok v ↔ Document b v := ⟨sound, complete⟩

end Native
