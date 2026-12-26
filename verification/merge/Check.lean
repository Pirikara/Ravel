import Lean.Data.Json

open Lean
namespace Merge

/-- A proposed correspondence, never an assumption of hash injectivity. -/
structure Binding where
  localId : String
  target : String
  payload : String
  deriving FromJson

/-- A tagged edge, or a self-link carrying an occurrence's attached record. -/
structure Link where
  src : String
  dst : String
  payload : String
  deriving FromJson

structure Input where
  bindings : List Binding
  links : List Link
  nodes : List (List String)
  relations : List (List String)
  deriving FromJson

def resolve (bs : List Binding) (key : String) : String :=
  if key = "root" then "root"
  else ((bs.find? (fun b => b.localId == key)).map Binding.target).getD ""

def node (b : Binding) := [b.target, b.payload]
def relation (bs : List Binding) (l : Link) :=
  [resolve bs l.src, resolve bs l.dst, l.payload]

def ValidIds (xs : List String) : Prop :=
  xs.Nodup ∧ "" ∉ xs ∧ "root" ∉ xs

def Closed (xs : List String) (l : Link) : Prop :=
  l.src ∈ "root" :: xs ∧ l.dst ∈ "root" :: xs

/-- Each scope-qualified input has one distinct output, and vice versa.
    Both collections are bags, including parallel links and repeated records. -/
def Preserved (i : Input) : Prop :=
  ValidIds (i.bindings.map Binding.localId) ∧ ValidIds (i.bindings.map Binding.target) ∧
  (∀ l ∈ i.links, Closed (i.bindings.map Binding.localId) l) ∧
  i.nodes.Perm (i.bindings.map node) ∧ i.relations.Perm (i.links.map (relation i.bindings))

def fresh (xs : List String) : Bool := decide (("" :: "root" :: xs).Nodup)

def verify (i : Input) : Bool :=
  let keys := i.bindings.map Binding.localId
  fresh keys && fresh (i.bindings.map Binding.target) &&
    i.links.all (fun l => ("root" :: keys).contains l.src && ("root" :: keys).contains l.dst) &&
    decide (i.nodes.Perm (i.bindings.map node)) &&
    decide (i.relations.Perm (i.links.map (relation i.bindings)))

theorem fresh_iff (xs) : fresh xs ↔ ValidIds xs := by
  simp [fresh, ValidIds, List.nodup_cons]
  grind

theorem verify_iff (i) : verify i ↔ Preserved i := by
  simp only [verify, Bool.and_eq_true, fresh_iff, List.all_eq_true, List.contains_iff,
    decide_eq_true_eq, Preserved, Closed, and_assoc]

theorem binding_resolved (bs : List Binding) (b : Binding)
    (h : ValidIds (bs.map Binding.localId)) (mem : b ∈ bs) :
    resolve bs b.localId = b.target := by
  have ne : b.localId ≠ "root" := fun e => h.2.2 (e ▸ List.mem_map_of_mem mem)
  simp only [resolve, if_neg ne]
  suffices bs.find? (fun a => a.localId == b.localId) = some b by simp [this]
  clear ne
  induction bs with
  | nil => simp at mem
  | cons a bs ih =>
    simp only [List.map_cons, ValidIds, List.nodup_cons, List.mem_cons] at h
    rcases List.mem_cons.mp mem with rfl | hp
    · simp
    · have neq : a.localId ≠ b.localId := fun e =>
        h.1.1 (e.symm ▸ List.mem_map_of_mem hp)
      simp [neq, ih (by unfold ValidIds; grind) hp]

theorem endpoint (i : Input) (h : verify i) (key : String)
    (mem : key ∈ "root" :: i.bindings.map Binding.localId) :
    resolve i.bindings key = "root" ∨ ∃ p, [resolve i.bindings key, p] ∈ i.nodes := by
  have hp := (verify_iff i).mp h
  rcases List.mem_cons.mp mem with rfl | hm
  · exact .inl (by simp [resolve])
  obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hm
  rw [binding_resolved _ _ hp.1 hb]
  exact .inr ⟨b.payload, hp.2.2.2.1.mem_iff.mpr (List.mem_map_of_mem (f := node) hb)⟩

theorem relation_iff (i : Input) (h : verify i) (r) :
    r ∈ i.relations ↔ ∃ l ∈ i.links, relation i.bindings l = r := by
  rw [((verify_iff i).mp h).2.2.2.2.mem_iff, List.mem_map]

theorem output_closed (i : Input) (h : verify i) (a b payload : String)
    (m : [a,b,payload] ∈ i.relations) :
    (a = "root" ∨ ∃ p, [a,p] ∈ i.nodes) ∧ (b = "root" ∨ ∃ p, [b,p] ∈ i.nodes) := by
  obtain ⟨l, hl, eq⟩ := (relation_iff i h _).mp m
  simp only [relation, List.cons.injEq] at eq
  obtain ⟨rfl, rfl, _⟩ := eq
  have c := ((verify_iff i).mp h).2.2.1 l hl
  exact ⟨endpoint i h _ c.1, endpoint i h _ c.2⟩

theorem unique_outputs (i : Input) (h : verify i) :
    (i.nodes.map (fun row => row.headD "")).Nodup := by
  have p := (verify_iff i).mp h
  have m := p.2.2.2.1.map (fun row => row.headD "")
  rw [m.nodup_iff, List.map_map]
  exact p.2.1.1

end Merge

def main : IO Unit := do
  let raw ← (← IO.getStdin).readToEnd
  let .ok json := Json.parse raw | throw (IO.userError "invalid JSON")
  let .ok inputs := fromJson? (α := Array Merge.Input) json | throw (IO.userError "invalid projection")
  IO.println (toJson (inputs.map Merge.verify)).compress
