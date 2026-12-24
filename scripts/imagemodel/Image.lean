-- A slot identifies an occurrence, including the platform, installation
-- root and package family. A parser must independently map paths to slots.
namespace Image

structure Change (α : Type) where
  write : Option α
  hideLower : Bool

def update {α : Type} (old : Option α) (delta : Change α) : Option α :=
  match delta.write with
  | some x => some x
  | none => if delta.hideLower then none else old

-- Query the newest applicable declaration. Stop on an explicit deletion.
def latest {α : Type} : List (Change α) → Option α
  | [] => none
  | ⟨some v, _⟩ :: _ => some v
  | ⟨none, true⟩ :: _ => none
  | ⟨none, false⟩ :: rest => latest rest

theorem materialize_eq_latest {α : Type} (xs : List (Change α)) :
    xs.reverse.foldl update none = latest xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rcases x with ⟨v, b⟩
    cases v <;> cases b <;> simp [List.reverse_cons, update, latest, ih]

abbrev Layer (κ α : Type) := κ → Change α

def materialize {κ α : Type} (xs : List (Layer κ α)) (key : κ) :=
  (xs.map (fun f => f key)).reverse.foldl update none

theorem independent {κ α : Type} (a b : List (Layer κ α)) (key : κ)
    (h : a.map (fun f => f key) = b.map (fun f => f key)) :
    materialize a key = materialize b key := by
  unfold materialize
  rw [h]

theorem irrelevant {κ α : Type} (newer older : List (Layer κ α))
    (layer : Layer κ α) (k : κ) (h : layer k = ⟨none, false⟩) :
    materialize (newer ++ layer :: older) k = materialize (newer ++ older) k := by
  simp [materialize, List.reverse_append, List.foldl_append, h, update]

theorem flattened {κ α : Type} (xs : List (Layer κ α)) :
    materialize [fun k => ⟨materialize xs k, true⟩] = materialize xs := by
  funext k
  change update none ⟨materialize xs k, true⟩ = materialize xs k
  cases materialize xs k <;> rfl

-- 0 absent, 1 original release, 2 updated release.
def history (s : Nat) : List (Change Nat) :=
  let top := match s with
    | 0 => Change.mk none false
    | 1 => Change.mk none true
    | 2 => Change.mk (some 2) false
    | _ => Change.mk (some 2) true
  [top, ⟨some 1, false⟩]

def cell (mask slot : Nat) :=
  let changes := history ((mask / 4^slot) % 4)
  (changes.reverse.foldl update none).getD 0

theorem cell_spec (mask slot : Nat) :
    cell mask slot = (latest (history ((mask / 4^slot) % 4))).getD 0 := by
  simp only [cell, materialize_eq_latest]

end Image

def main : IO Unit := do
  for mask in [:4096] do
    IO.println (String.join ((List.range 6).map fun j => toString (Image.cell mask j)))
