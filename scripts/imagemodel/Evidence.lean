namespace Evidence

-- A valid binary reports a release. A header by itself is insufficient.
def runtime {α : Type} [DecidableEq α] (binary header : Option α) : Option α :=
  match header with
  | none => binary
  | some h => if binary = some h then binary else none

theorem runtime_iff {α : Type} [DecidableEq α] (b h : Option α) (v : α) :
    runtime b h = some v ↔ b = some v ∧ (h = none ∨ h = some v) := by
  cases h with
  | none => simp [runtime]
  | some x =>
    by_cases heq : b = some x
    · subst b
      simp [runtime]
    · simp [runtime, heq]
      intro hv hx
      subst x
      exact heq hv

-- One installed owner, candidate path already checked for applicability.
-- The fingerprint list may be available even without a separate file list.
inductive Ownership where
  | absent | separate | unverified | mismatch | merged
  deriving DecidableEq

def classify {α : Type} [DecidableEq α] (file digest : Option α) (listed : Bool) :=
  match file, digest with
  | none, _ => Ownership.absent
  | some _, none => if listed then Ownership.unverified else Ownership.separate
  | some x, some y => if x = y then Ownership.merged else Ownership.mismatch

theorem merged_iff {α : Type} [DecidableEq α] (f d : Option α) (listed : Bool) :
    classify f d listed = .merged ↔ ∃ x, f = some x ∧ d = some x := by
  cases f <;> cases d <;> cases listed <;> simp [classify, eq_comm]

theorem mismatch_iff {α : Type} [DecidableEq α] (f d : Option α) (listed : Bool) :
    classify f d listed = .mismatch ↔ ∃ x y, f = some x ∧ d = some y ∧ x ≠ y := by
  cases f <;> cases d <;> cases listed <;> simp [classify]

-- Association is by installation occurrence, independent of coordinates.
def lookup {κ α : Type} [DecidableEq κ] (k : κ) (rows : List (κ × α)) :=
  (rows.find? (fun r => decide (r.1 = k))).map Prod.snd

theorem lookup_spec {κ α : Type} [DecidableEq κ] (k : κ) (rows : List (κ × α))
    (src : κ → α) (valid : ∀ p ∈ rows, p.2 = src p.1)
    (present : ∃ p ∈ rows, p.1 = k) : lookup k rows = some (src k) := by
  induction rows with
  | nil => simp at present
  | cons h t ih =>
    by_cases same : h.1 = k
    · have hv := valid h (by simp)
      simp [lookup, List.find?, same, hv]
    · have rest : ∃ p ∈ t, p.1 = k := by
        obtain ⟨p, hp, hk⟩ := present
        rcases List.mem_cons.mp hp with rfl | hpt
        · exact False.elim (same hk)
        · exact ⟨p, hpt, hk⟩
      have ht := ih (fun p hp => valid p (List.mem_cons_of_mem h hp)) rest
      simpa [lookup, List.find?, same] using ht

def source (mask k : Nat) := (mask / (3^k)) % 3

def table (mask : Nat) := (List.range 6).reverse.map (fun k => (k, source mask k))

theorem source_spec (mask k : Nat) (hk : k < 6) :
    lookup k (table mask) = some (source mask k) := by
  apply lookup_spec
  · intro p hp
    obtain ⟨j, _, rfl⟩ := List.mem_map.mp hp
    rfl
  · exact ⟨(k, source mask k), List.mem_map.mpr ⟨k, by simp [hk], rfl⟩, rfl⟩

def observed (n : Nat) : Option Nat := if n = 0 then none else some n

def ownerCode : Ownership → String
  | .absent => "A"
  | .merged => "M"
  | .separate => "S"
  | .unverified => "U"
  | .mismatch => "D"
end Evidence

open Evidence

-- The two high-order factors select the JAR state and platform order.
-- They must not influence runtime or ownership decisions.
def main (args : List String) : IO Unit := do
  match args with
  | ["ownership"] =>
    for n in [:1296] do
      let b := observed (n%3)
      let h := observed ((n/3)%3)
      let f := observed ((n/9)%3)
      let d := observed ((n/27)%3)
      let owner := classify f d (decide ((n/81)%2 = 1))
      IO.println (toString ((runtime b h).getD 0) ++ ownerCode owner)
  | ["sources"] =>
    for mask in [:729] do
      IO.println (String.join ((List.range 6).map fun k => toString ((lookup k (table mask)).getD 9)))
  | _ => throw (IO.userError "expected ownership or sources")
