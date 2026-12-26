import ImageDpkg
import ProjectionProof
import OciProof
import FsProof

namespace ImageDpkg
open Native Dpkg

theorem contains_iff (b w) : containsStatus b w = true ↔ Contains b w := by
  simp only [Contains, ← Tar.inventory_iff]
  unfold containsStatus
  split
  · grind
  next rows eq => simp [List.any_eq_true, eq, and_assoc]

private theorem primary_iff (v e) : primary v = some e ↔
    ∃ es ev, field v "evidence" = some (.arr es) ∧ es.filter tagged = [ev] ∧ EvidenceAt ev e := by
  simp only [primary, ← array_iff, ← evidence_iff, bind, Option.bind_eq_some_iff]
  cases h : array v "evidence" with
  | none => simp
  | some a =>
    simp only [Option.some.injEq, exists_eq_left', exists_and_left]
    split <;> grind

theorem package_iff (p v c) : package p v = some c ↔ ComponentAt p v c := by
  cases c
  simp [package, ComponentAt, bind, pure, Option.bind_eq_some_iff, text_iff, primary_iff]
  constructor
  · rintro ⟨⟨a,b⟩,_,i,_,k,_,n,_,v,_,p,_,e,rfl,rfl,h,rfl,rfl,rfl,rfl⟩
    exact ⟨a,i,k,h.symm,b,n,v,p,e⟩
  · rintro ⟨a,i,k,h,b,n,v,p,e⟩
    exact ⟨⟨a,b⟩,_,i,_,k,_,n,_,v,_,p,_,e,rfl,rfl,h.symm,rfl,rfl,rfl,rfl⟩

theorem project_iff (w v d) : projectStatus w v = some d ↔ Projects w v d := by
  have ids (cs xs) := each_iff (fun c x => text_iff c "id" x) cs xs
  cases d
  simp [projectStatus, Projects, bind, pure, Option.bind_eq_some_iff, array_iff,
    ids, distinct_iff, each_iff (package_iff _), each_iff edge_iff]
  grind

private theorem owns_iff {ls t} (assembled : ImageFS.assemble {} ls = .ok t) (w) :
    owns t w = true ↔ ImageFS.Visible path (.file w.payload) ls.reverse := by
  rw [← ImageFS.inventory_iff assembled, Std.HashMap.mem_toList_iff_getElem?_eq_some]
  unfold owns
  split <;> grind

theorem verify_iff {ls t} (assembled : ImageFS.assemble {} ls = .ok t) (b j w) :
    (∃ n, verify t (capture b w) j w = .ok n) ↔
    ImageFS.Visible path (.file w.payload) ls.reverse ∧ Contains b w ∧ Correct b j w := by
  simp only [← owns_iff assembled, ← contains_iff, Correct, ← Native.parse_iff,
    ← project_iff, ← Dpkg.check_iff]
  cases h : containsStatus b w with
  | false => simp [verify, capture, h]
  | true =>
    simp only [verify, capture, h, if_true, true_and]
    unfold checkProjected
    split <;> try grind
    split <;> try grind
    split <;> try grind
    split <;> simp <;> grind

/-- I/O binds each measured layer to its expanded bytes, and the file digest
    to its span. Both commands read the same private snapshots. -/
theorem chain_iff (m : Oci.Measurements) (i a c j : ByteArray)
    (layers : List ByteArray) (plans : List ImageFS.Layer) (tree : ImageFS.Tree)
    (w : Witness) (b : ByteArray)
    (assembled : ImageFS.assemble {} plans = .ok tree)
    (selected : layers[w.payload.layer]? = some b)
    (platform : w.platform = Oci.platform m)
    (blob : (m.layers[w.payload.layer]?).map Oci.Layer.blob = some w.blob) :
    (Oci.verify m i a c j = true ∧ layers.length = m.layers.length ∧ plans.length = layers.length ∧
      (∀ k raw, layers[k]? = some raw → ∃ l, plans[k]? = some l ∧ ImageFS.parseLayer k raw = .ok l) ∧
      ∃ n, verify tree (capture b w) j w = .ok n) ↔
    (Oci.CorrectIdentity m i a c j ∧ layers.length = m.layers.length ∧ plans.length = layers.length ∧
      (∀ k raw, layers[k]? = some raw → ∃ l, plans[k]? = some l ∧
        ∃ rows, Tar.Covers raw 0 rows ∧ rows.length ≤ 16384 ∧ ImageFS.plan k rows = .ok l) ∧
      layers[w.payload.layer]? = some b ∧ w.platform = Oci.platform m ∧
      (m.layers[w.payload.layer]?).map Oci.Layer.blob = some w.blob ∧
      ImageFS.Visible path (.file w.payload) plans.reverse ∧ Contains b w ∧ Correct b j w) := by
  simp only [Oci.verify_iff, ImageFS.layer_iff, verify_iff assembled, selected, platform, blob, true_and]

end ImageDpkg
