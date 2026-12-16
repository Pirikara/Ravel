import Closure

namespace DependencyGraph

-- A finite set of vertices, packed in vertex order with vertex 0 in the low bit.
def pack : (n : Nat) → (Fin n → Bool) → Nat
  | 0, _ => 0
  | n+1, f => 2 * pack n (fun i => f i.succ) + (if f 0 then 1 else 0)

theorem pack_lt (n : Nat) (f : Fin n → Bool) : pack n f < 2^n := by
  induction n with
  | zero => simp [pack]
  | succ n ih =>
    have h := ih (fun i => f i.succ)
    rw [pack, Nat.pow_succ]
    split <;> omega

theorem pack_bit (n : Nat) (f : Fin n → Bool) (i : Fin n) :
    (pack n f).testBit i.val = f i := by
  induction n with
  | zero => exact Fin.elim0 i
  | succ n ih =>
    rw [pack]
    cases i using Fin.cases with
    | zero =>
      rw [Fin.val_zero, Nat.testBit_zero]
      cases f 0 <;> simp
    | succ i =>
      rw [Fin.val_succ, Nat.testBit_succ, ← ih (fun j => f j.succ) i]
      congr 1
      split <;> omega

abbrev Arc (n : Nat) := Fin n × Fin n

-- The executable oracle enumerates all candidate sets. It never traverses
-- the graph in collector order, and accepts arbitrary cycles and duplicates.
def closedSets {n : Nat} (r : Fin n) (arcs : List (Arc n)) : List Nat :=
  (List.range (2^n)).filter fun s =>
    s.testBit r.val && arcs.all fun (a,b) => !s.testBit a.val || s.testBit b.val

theorem mem_closedSets {n : Nat} (r : Fin n) (arcs : List (Arc n)) (s : Nat) :
    s ∈ closedSets r arcs ↔ s < 2^n ∧ s.testBit r.val = true ∧
      ∀ a b, (a,b) ∈ arcs → s.testBit a.val = true → s.testBit b.val = true := by
  simp [closedSets, List.all_eq_true, Prod.forall]
  intro _ _
  apply forall_congr'
  intro a
  apply forall_congr'
  intro b
  cases s.testBit a.val <;> simp

def reachableBits {n : Nat} (r : Fin n) (arcs : List (Arc n)) : Nat :=
  let sets := closedSets r arcs
  pack n fun i => sets.all fun s => s.testBit i.val

theorem reachableBits_iff {n : Nat} (r : Fin n) (arcs : List (Arc n)) (v : Fin n) :
    (reachableBits r arcs).testBit v.val = true ↔ Reach r (fun a b => (a,b) ∈ arcs) v := by
  rw [← oracle_iff_path]
  unfold reachableBits
  dsimp only
  rw [pack_bit, List.all_eq_true]
  constructor
  · intro h p start step
    classical
    let f (i : Fin n) := decide (p i)
    have member : pack n f ∈ closedSets r arcs := by
      rw [mem_closedSets]
      refine ⟨pack_lt n f, ?_, ?_⟩
      · simpa [pack_bit, f] using start
      · intro a b e
        simp only [pack_bit, f, decide_eq_true_eq]
        exact fun ha => step a b ha e
    simpa [pack_bit, f] using h _ member
  · intro h s member
    obtain ⟨_, start, step⟩ := (mem_closedSets r arcs s).mp member
    exact h (fun i => s.testBit i.val = true) start (fun a b ha e => step a b e ha)

-- Package bit 0 denotes vertex 1. The root is always implicit in the table.
def packageBits {n : Nat} (arcs : List (Arc (n+1))) :=
  reachableBits 0 arcs / 2

theorem packageBits_iff {n : Nat} (arcs : List (Arc (n+1))) (v : Fin n) :
    (packageBits arcs).testBit v.val = true ↔
      Reach 0 (fun a b => (a,b) ∈ arcs) v.succ := by
  rw [packageBits, ← Nat.testBit_succ]
  exact reachableBits_iff 0 arcs v.succ

-- A declaration carries both its endpoints and whether it is conditional.
-- All occurrences with a given pair of endpoints contribute to a single bit.
abbrev Declaration (n : Nat) := Arc n × Bool

def emit {n : Nat} (ds : List (Declaration n)) (pair : Arc n) : Bool :=
  ds.any fun d => decide (d.1 = pair) && !d.2

theorem emit_iff {n : Nat} (ds : List (Declaration n)) (pair : Arc n) :
    emit ds pair = true ↔ (pair, false) ∈ ds := by
  simp [emit, List.any_eq_true, Prod.exists]

def emittedBits {n k : Nat} (ds : List (Declaration n)) (slots : Fin k → Arc n) :=
  pack k fun i => emit ds (slots i)

theorem emittedBits_iff {n k : Nat} (ds : List (Declaration n))
    (slots : Fin k → Arc n) (i : Fin k) :
    (emittedBits ds slots).testBit i.val = true ↔ (slots i, false) ∈ ds := by
  rw [emittedBits, pack_bit, emit_iff]

-- For injective occurrence IDs the output can neither invent a path via a
-- conditional-only pair nor lose a path supported by unconditional evidence.
theorem export_iff_path {n : Nat} (r v : Fin n) (ds : List (Declaration n))
    {W : Type} (key : Fin n → W) (inj : ∀ a b, key a = key b → a = b) :
    Reach (key r) (projected (fun a b => emit ds (a,b) = true) key) (key v) ↔
      Reach r (fun a b => ((a,b), false) ∈ ds) v := by
  rw [projection_iff_path _ _ _ inj]
  simp only [emit_iff]

-- Bit i selects entry i of the very same layout written to the table header.
def selected {α : Type} (layout : List α) (mask : Nat) : List α :=
  layout.zipIdx.filterMap fun (e,i) => if mask.testBit i then some e else none

theorem selected_iff {α : Type} (layout : List α) (mask : Nat) (x : α) :
    x ∈ selected layout mask ↔ ∃ i, layout[i]? = some x ∧ mask.testBit i = true := by
  simp [selected, List.mem_filterMap, Prod.exists, List.mem_zipIdx_iff_getElem?]
  constructor
  · rintro ⟨_, i, h, bit, rfl⟩
    exact ⟨i, h, bit⟩
  · rintro ⟨i, h, bit⟩
    exact ⟨x, i, h, bit, rfl⟩

theorem reach_entry_iff {n : Nat} (layout : List (Arc (n+1))) (mask : Nat) (v : Fin n) :
    (packageBits (selected layout mask)).testBit v.val = true ↔
      Reach 0 (fun a b => ∃ i, layout[i]? = some (a,b) ∧ mask.testBit i = true) v.succ := by
  simp only [packageBits_iff, selected_iff]

theorem export_entry_iff {n k : Nat} (layout : List (Declaration n)) (mask : Nat)
    (slots : Fin k → Arc n) (j : Fin k) :
    (emittedBits (selected layout mask) slots).testBit j.val = true ↔
      ∃ i, layout[i]? = some (slots j, false) ∧ mask.testBit i = true := by
  rw [emittedBits_iff, selected_iff]

end DependencyGraph

open DependencyGraph

def writeTable {n : Nat} (path : System.FilePath) (layout : List (Arc n))
    (bits : Nat) (value : Nat → Nat) : IO Unit := do
  if bits < 6 then throw (IO.userError "expected at least one complete row")
  let header := layout.map fun (u,v) => s!"{u.val}{v.val}"
  let file ← IO.FS.Handle.mk path .write
  file.putStrLn (String.intercalate " " header)
  for row in [:2^bits / 64] do
    let mut line := ""
    for col in [:64] do
      let digit := value (64*row + col)
      if digit ≥ 16 then throw (IO.userError "expected one hex digit")
      line := line ++ String.mk (Nat.toDigits 16 digit)
    file.putStrLn line

def writeReachability (dir : System.FilePath) (n : Nat) : IO Unit := do
  let layout : List (Arc (n+1)) := (List.finRange (n+1)).flatMap fun u =>
    (List.finRange n).filterMap fun i => if u = i.succ then none else some (u, i.succ)
  writeTable (dir / s!"reach{n}.hex") layout layout.length fun mask =>
    packageBits (selected layout mask)

def main (args : List String) : IO Unit := do
  let [out] := args | throw (IO.userError "expected an output directory")
  let dir := System.FilePath.mk out
  writeReachability dir 3
  writeReachability dir 4
  -- Each ordered pair can have two different unconditional roles and an
  -- optional declaration. The optional role sits between the other two.
  let slots : Fin 4 → Arc 3 := fun i =>
    match i with
    | 0 => (0,1)
    | 1 => (0,2)
    | 2 => (1,2)
    | 3 => (2,1)
  let layout := List.ofFn slots
  let declarations := layout.flatMap fun pair => [(pair, false), (pair, true), (pair, false)]
  writeTable (dir / "export2.hex") layout declarations.length fun mask =>
    emittedBits (selected declarations mask) slots
