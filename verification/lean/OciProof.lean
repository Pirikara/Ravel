import Oci
import ProjectionProof

namespace Oci
open Native

private theorem number_iff (v k s) : number v k s = true ↔ field v k = some (.num s) := by
  unfold number
  split <;> simp_all

private theorem desc_iff (v t d s) : desc v t d s = true ↔ Descriptor v t d s := by
  simp [desc, Descriptor, text_iff, number_iff, and_assoc]

private theorem target_iff (m v) : target m v = true ↔ Target m v := by
  simp [target, Target, text_iff, and_assoc]

private theorem eligible_iff (m v) : eligible m v = true ↔ Eligible m v := by
  unfold eligible Eligible
  split <;> simp_all [target_iff]

private theorem one_iff (p ds) : one p ds = true ↔ ∃ d, ds = [d] ∧ p d = true := by
  unfold one
  split <;> grind

theorem selected_iff (m size v) : selected m size v = true ↔ Selected m size v := by
  simp only [selected, Selected, Bool.and_eq_true, number_iff, Option.any_eq_true,
    array_iff, one_iff, List.filter_eq_cons_iff, List.filter_eq_nil_iff, eligible_iff, desc_iff]
  grind

private theorem aligned_iff {p : Value → Layer → Bool} {rel : Value → Layer → Prop}
    (h : ∀ v l, p v l = true ↔ rel v l) (vs ls) :
    aligned p vs ls = true ↔ Each rel vs ls := by
  induction vs generalizing ls with
  | nil => cases ls <;> simp [aligned, Each]
  | cons v vs ih => cases ls <;> simp [aligned, Each, h, ih]

theorem manifest_iff (m size v) : manifest m size v = true ↔ Manifest m size v := by
  simp only [manifest, Manifest, Bool.and_eq_true, number_iff, Option.any_eq_true,
    array_iff, desc_iff, and_assoc]
  exact and_congr_right fun _ => and_congr_right fun _ => exists_congr fun ds =>
    and_congr_right fun _ => aligned_iff (fun d l => desc_iff d l.media l.blob l.size) ds m.layers

private theorem strings_iff (vs ss) : strings vs ss = true ↔ vs = ss.map Value.str := by
  induction vs generalizing ss with
  | nil => cases ss <;> simp [strings]
  | cons v vs ih => cases ss <;> cases v <;> simp [strings, ih]

theorem config_iff (m v) : config m v = true ↔ Config m v := by
  simp [config, Config, target_iff, Option.any_eq_true, text_iff, array_iff, strings_iff,
    Function.comp_def]

private theorem three_iff (v) : three v = true ↔ ∃ fs, v = .obj fs ∧ fs.length = 3 := by
  cases v <;> simp [three]

private theorem snapshot_iff (v k p d) : snapshot v k p d = true ↔ Snapshot v k p d := by
  simp [snapshot, Snapshot, three_iff, text_iff, and_assoc]

private theorem chain_iff (m vs) : chain m vs = true ↔
    ∃ a b ls, vs = a :: b :: ls ∧
      Snapshot a "oci-manifest" "oci:manifest" m.requested ∧
      Snapshot b "oci-config" "oci:config" m.config ∧
      Each (fun s l => Snapshot s "oci-layer" ("oci:" ++ l.blob) l.diff) ls m.layers := by
  cases vs with
  | nil => simp [chain]
  | cons a vs =>
    cases vs with
    | nil => simp [chain]
    | cons b ls =>
      simp [chain, snapshot_iff, and_assoc]
      exact fun _ _ => aligned_iff (fun s l => snapshot_iff s "oci-layer" ("oci:" ++ l.blob) l.diff) ls m.layers

theorem subject_iff (m v) : subject m v = true ↔ Subject m v := by
  simp [subject, Subject, Option.any_eq_true, array_iff, text_iff, strings_iff, chain_iff, and_assoc]
  grind

private theorem accepts_iff (b p) :
    accepts b p = true ↔ ∃ v, Document b v ∧ p v = true := by
  simp only [accepts, ← Native.parse_iff]
  split <;> simp_all

theorem verify_iff (m i a c j) : verify m i a c j = true ↔ CorrectIdentity m i a c j := by
  simp [verify, CorrectIdentity, accepts_iff, selected_iff, manifest_iff, config_iff,
    subject_iff, and_assoc]

end Oci
