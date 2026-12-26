import OciSpec
import Projection

namespace Oci
open Native

def number (v : Value) (k s : String) : Bool :=
  match field v k with
  | some (.num n) => n == s
  | _ => false

def desc (v : Value) (media digest : String) (size : Nat) : Bool :=
  text v "mediaType" == some media && text v "digest" == some digest &&
    number v "size" (toString size)

def target (m : Measurements) (v : Value) : Bool :=
  text v "os" == some "linux" && text v "architecture" == some m.arch &&
    ((field v "variant").isNone && m.variant == "" || text v "variant" == some m.variant)

def eligible (m : Measurements) (v : Value) : Bool :=
  match field v "platform" with
  | none => true
  | some p => target m p

def one (p : Value → Bool) (ds : List Value) : Bool :=
  match ds with
  | [d] => p d
  | _ => false

def selected (m : Measurements) (size : Nat) (v : Value) : Bool :=
  number v "schemaVersion" "2" &&
    (array v "manifests").any (fun ds =>
      one (fun d => desc d manifestType m.requested size) (ds.filter (eligible m)))

def aligned (p : Value → Layer → Bool) : List Value → List Layer → Bool
  | [], [] => true
  | v :: vs, l :: ls => p v l && aligned p vs ls
  | _, _ => false

def manifest (m : Measurements) (size : Nat) (v : Value) : Bool :=
  number v "schemaVersion" "2" &&
    (field v "config").any (fun c => desc c configType m.config size) &&
    (array v "layers").any (fun ds => aligned (fun d l => desc d l.media l.blob l.size) ds m.layers)

def strings : List Value → List String → Bool
  | [], [] => true
  | .str s :: vs, a :: xs => s == a && strings vs xs
  | _, _ => false

def config (m : Measurements) (v : Value) : Bool :=
  target m v && (field v "rootfs").any fun r =>
    text r "type" == some "layers" &&
    (array r "diff_ids").any (fun ds => strings ds (m.layers.map Layer.diff))

def three : Value → Bool
  | .obj fs => fs.length == 3
  | _ => false

def snapshot (v : Value) (kind path digest : String) : Bool :=
  three v && text v "kind" == some kind && text v "path" == some path && text v "digest" == some digest

def chain (m : Measurements) : List Value → Bool
  | a :: b :: ls =>
    snapshot a "oci-manifest" "oci:manifest" m.requested &&
    snapshot b "oci-config" "oci:config" m.config &&
    aligned (fun s l => snapshot s "oci-layer" ("oci:" ++ l.blob) l.diff) ls m.layers
  | _ => false

def subject (m : Measurements) (v : Value) : Bool :=
  text v "schemaVersion" == some "0.1" &&
    ((field v "coverage").any fun c =>
      text c "manager" == some "oci" &&
      (array c "platforms").any (fun ps => strings ps [platform m])) &&
    (array v "inputSnapshots").any (chain m)

def accepts (b : ByteArray) (p : Value → Bool) : Bool :=
  match Native.parse b with
  | .ok v => p v
  | .error _ => false

def verify (m : Measurements) (i a c j : ByteArray) : Bool :=
  m.manifest == m.requested && accepts i (selected m a.size) &&
  accepts a (manifest m c.size) && accepts c (config m) && accepts j (subject m)

end Oci
