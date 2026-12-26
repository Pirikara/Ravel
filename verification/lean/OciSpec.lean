import NativeSpec

namespace Oci
open Native

/- Measured by the launcher, independently of the candidate document.
   Each entry represents a position, even when blob digests repeat. -/
structure Layer where
  media : String
  blob : String
  size : Nat
  diff : String

structure Measurements where
  requested : String
  arch : String
  variant : String
  manifest : String
  config : String
  layers : List Layer

def platform (m : Measurements) :=
  "linux/" ++ m.arch ++ (if m.variant == "" then "" else "/" ++ m.variant)

def Descriptor (v : Value) (media digest : String) (size : Nat) : Prop :=
  field v "mediaType" = some (.str media) ∧ field v "digest" = some (.str digest) ∧
  field v "size" = some (.num (toString size))

def Target (m : Measurements) (v : Value) : Prop :=
  field v "os" = some (.str "linux") ∧ field v "architecture" = some (.str m.arch) ∧
  ((field v "variant" = none ∧ m.variant = "") ∨ field v "variant" = some (.str m.variant))

def manifestType := "application/vnd.oci.image.manifest.v1+json"
def configType := "application/vnd.oci.image.config.v1+json"

/-- Untagged entries also compete for selection. The launcher restricts
    untagged entries to single-manifest indexes. -/
def Eligible (m : Measurements) (v : Value) : Prop :=
  field v "platform" = none ∨ ∃ p, field v "platform" = some p ∧ Target m p

def Selected (m : Measurements) (size : Nat) (index : Value) : Prop :=
  field index "schemaVersion" = some (.num "2") ∧
  ∃ ds d, field index "manifests" = some (.arr ds) ∧
    (∃ before after, ds = before ++ d :: after ∧
      (∀ v ∈ before, ¬Eligible m v) ∧ Eligible m d ∧ (∀ v ∈ after, ¬Eligible m v)) ∧
    Descriptor d manifestType m.requested size

def Manifest (m : Measurements) (size : Nat) (v : Value) : Prop :=
  field v "schemaVersion" = some (.num "2") ∧
  (∃ c, field v "config" = some c ∧ Descriptor c configType m.config size) ∧
  ∃ ds, field v "layers" = some (.arr ds) ∧
    Each (fun d l => Descriptor d l.media l.blob l.size) ds m.layers

def Config (m : Measurements) (v : Value) : Prop :=
  Target m v ∧ ∃ r, field v "rootfs" = some r ∧ field r "type" = some (.str "layers") ∧
    field r "diff_ids" = some (.arr (m.layers.map fun l => .str l.diff))

def Snapshot (v : Value) (kind path digest : String) : Prop :=
  (∃ fs, v = .obj fs ∧ fs.length = 3) ∧ field v "kind" = some (.str kind) ∧
  field v "path" = some (.str path) ∧ field v "digest" = some (.str digest)

def Subject (m : Measurements) (v : Value) : Prop :=
  field v "schemaVersion" = some (.str "0.1") ∧
  (∃ c, field v "coverage" = some c ∧ field c "manager" = some (.str "oci") ∧
    field c "platforms" = some (.arr [.str (platform m)])) ∧
  ∃ a b ls, field v "inputSnapshots" = some (.arr (a :: b :: ls)) ∧
    Snapshot a "oci-manifest" "oci:manifest" m.requested ∧
    Snapshot b "oci-config" "oci:config" m.config ∧
    Each (fun s l => Snapshot s "oci-layer" ("oci:" ++ l.blob) l.diff) ls m.layers

def CorrectIdentity (m : Measurements) (i a c j : ByteArray) : Prop :=
  m.manifest = m.requested ∧
  (∃ v, Document i v ∧ Selected m a.size v) ∧
  (∃ v, Document a v ∧ Manifest m c.size v) ∧
  (∃ v, Document c v ∧ Config m v) ∧
  (∃ v, Document j v ∧ Subject m v)

end Oci
