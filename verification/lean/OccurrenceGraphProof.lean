import OccurrenceGraph

namespace OccurrenceGraph

variable {O E Request : Type}

/-- Profiles prove the semantics of one request, including a request that
    has no eligible destination. The union is common to all profiles. -/
theorem required_iff {resolve : Request → List (Arc O E)} {entails : Request → Arc O E → Prop}
    (perRequest : ∀ r e, e ∈ resolve r ↔ entails r e) (requests e) :
    e ∈ expected requests resolve ↔ Required requests entails e := by
  simp only [expected, List.mem_flatMap, perRequest, Required]

variable [DecidableEq O] [DecidableEq E]
variable {want actual : List (Arc O E)} {required : Arc O E → Prop}

theorem check_iff (enumerates : ∀ e, e ∈ want ↔ required e) (es) :
    check want es = true ↔ Exact required es := by
  simp [check, Exact, enumerates]
  grind

theorem sound (enumerates : ∀ e, e ∈ want ↔ required e)
    (ok : check want actual = true) (e) (present : e ∈ actual) : required e :=
  (((check_iff enumerates _).mp ok).2 e).mp present

theorem complete (enumerates : ∀ e, e ∈ want ↔ required e)
    (ok : check want actual = true) (e) (needed : required e) : e ∈ actual :=
  (((check_iff enumerates _).mp ok).2 e).mpr needed

/-- The order and multiplicity of justifications cannot affect the answer.
    The document itself may be reordered but must retain multiplicity. -/
theorem invariant {ws es : List (Arc O E)}
    (sameFacts : ∀ e, e ∈ want ↔ e ∈ ws) (perm : actual.Perm es) :
    check want actual = check ws es := by
  apply Bool.eq_iff_iff.mpr
  rw [check_iff sameFacts, check_iff (fun e => Iff.rfl : ∀ e, e ∈ ws ↔ e ∈ ws)]
  simp only [Exact, perm.nodup_iff, perm.mem_iff]

/-- An injective change of representation preserves the entire decision,
    including duplicate rejection. Erasing occurrence IDs or evidence would
    require a separate proof of injectivity. -/
theorem map_check {O' E' : Type} [DecidableEq O'] [DecidableEq E']
    (f : Arc O E → Arc O' E') (inj : ∀ a b, f a = f b → a = b)
    (ws es : List (Arc O E)) :
    check (ws.map f) (es.map f) = check ws es := by
  have mem (e) (xs : List (Arc O E)) : f e ∈ xs.map f ↔ e ∈ xs := by
    simp only [List.mem_map]
    grind
  have nodup : (es.map f).Nodup ↔ es.Nodup := by
    simp only [List.Nodup, List.pairwise_map]
    have ne : (fun x y => f x ≠ f y) = (fun x y => x ≠ y) := by
      funext x y
      apply propext
      grind
    exact ne ▸ Iff.rfl
  apply Bool.eq_iff_iff.mpr
  simp [check, mem, nodup, -List.mem_map]

end OccurrenceGraph
