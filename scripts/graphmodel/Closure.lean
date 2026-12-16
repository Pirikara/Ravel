-- No graph size bound, decidable equality or external libraries required.
namespace DependencyGraph

variable {V : Type} (root : V) (edge : V → V → Prop)

inductive Reach (root : V) (edge : V → V → Prop) : V → Prop where
  | start : Reach root edge root
  | step {u v} : Reach root edge u → edge u v → Reach root edge v

def expand (s : V → Prop) (v : V) : Prop :=
  v = root ∨ ∃ u, s u ∧ edge u v

-- The oracle intersects all root-containing, successor-closed sets.
def oracle (v : V) : Prop :=
  ∀ s : V → Prop, s root → (∀ u w, s u → edge u w → s w) → s v

theorem oracle_iff_path (v : V) : oracle root edge v ↔ Reach root edge v := by
  constructor
  · intro h
    exact h (Reach root edge) .start (fun _ _ hu e => .step hu e)
  · intro path s start move
    induction path with
    | start => exact start
    | step _ e ih => exact move _ _ ih e

theorem least_fixed_point :
    (∀ v, oracle root edge v ↔ expand root edge (oracle root edge) v) ∧
    (∀ s : V → Prop, (∀ v, s v ↔ expand root edge s v) →
      ∀ v, oracle root edge v → s v) := by
  constructor
  · intro v
    rw [oracle_iff_path]
    constructor
    · intro h
      cases h with
      | start => exact .inl rfl
      | step p e => exact .inr ⟨_, (oracle_iff_path root edge _).mpr p, e⟩
    · rintro (rfl | ⟨u, hu, e⟩)
      · exact .start
      · exact .step ((oracle_iff_path root edge u).mp hu) e
  · intro s fixed v h
    exact h s ((fixed root).mpr (.inl rfl))
      (fun u w hu e => (fixed w).mpr (.inr ⟨u, hu, e⟩))

end DependencyGraph
