import PythonGraph
import LockGraphProof
import OccurrenceGraphProof

namespace PythonGraph
open Native
open Dpkg (Source)

theorem accepts_iff (r n) : accepts r n = true ↔ Matches r n := by
  unfold accepts Matches
  cases r.selector <;> simp [Option.isNone_iff_eq_none]
  cases release n.row.version <;> simp

theorem resolve_iff (m r e) : e ∈ resolve m r ↔ Binds m r e := by
  simp only [resolve, List.mem_map, List.mem_filter, List.all_eq_true, accepts_iff, beq_iff_eq, Binds]
  grind

theorem complete_iff (m) : complete m = true ↔ Supported m := by
  simp only [complete, List.all_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
    Supported, ← resolve_iff]
  apply forall_congr'
  intro r
  cases resolve m r <;> simp

theorem required_iff (m e) : e ∈ expected m ↔ Required m e :=
  OccurrenceGraph.required_iff (resolve_iff m) m.requests e

theorem check_iff (m es) : check m es = true ↔ Exact m es :=
  OccurrenceGraph.check_iff (required_iff m) es

def CorrectDocument (mgr : Manager) (b j : ByteArray) (src : Source) (counts : Nat × Nat) : Prop :=
  ∃ lock m doc, PythonLock.decode b = some lock ∧ supportedVersion mgr lock ∧
    model mgr lock = some m ∧ Supported m ∧ Document j doc ∧
    field doc "sources" = none ∧ field doc "root" = none ∧
    LockGraph.Correct (Required m) src (view m) doc counts

theorem verify_iff (mgr b j src counts) :
    verify mgr b j src = .ok counts ↔ CorrectDocument mgr b j src counts := by
  simp only [CorrectDocument, ← Native.parse_iff, ← complete_iff, ← LockGraph.inspect_iff (check_iff _)]
  unfold verify
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all
  split <;> simp_all [Option.isSome_iff_ne_none] <;> grind

end PythonGraph
