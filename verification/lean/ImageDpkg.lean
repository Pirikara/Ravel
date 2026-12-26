import ImageDpkgSpec
import Projection
import Tar
import Fs

namespace ImageDpkg
open Native Dpkg

def owns (tree : ImageFS.Tree) (w : Witness) : Bool :=
  match tree[path]? with
  | some (.file p) => decide (p = w.payload)
  | _ => false

def containsStatus (b : ByteArray) (w : Witness) : Bool :=
  match Tar.inventory b 16384 with
  | .error _ => false
  | .ok rows => rows.any fun m => m.name == name && m.kind == "file" &&
      m.header == w.payload.header && m.size == w.size

def primary (v : Value) : Option Evidence := do
  let es ← array v "evidence"
  let [ev] := es.filter tagged | none
  evidence ev

def package (platform : String) (v : Value) : Option Component := do
  if !dpkgID v "id" || text v "context" != some ("status=installed;image=" ++ platform) then none
  else return ⟨← text v "id", ← text v "kind", "status=installed", ← text v "name",
               ← text v "version", ← text v "platform", ← primary v⟩

def projectStatus (w : Witness) (v : Value) : Option Candidate := do
  let cs ← array v "components"
  let ids ← cs.mapM (text · "id")
  if !distinct {} ids then none
  else return ⟨(source w).path, ← (cs.filter inScope).mapM (package w.platform),
               ← ((← array v "edges").filter membership).mapM edge⟩

/-- Keep only the database span from the same read used to build the plan. -/
def capture (b : ByteArray) (w : Witness) : Option ByteArray :=
  if containsStatus b w then some (content b w) else none

def verify (tree : ImageFS.Tree) (db : Option ByteArray) (j : ByteArray) (w : Witness) :
    Except Native.Error Counts :=
  match db with
  | none => .error (.invalid "status_binding")
  | some bytes =>
    if !owns tree w then .error (.invalid "status_binding")
    else match Native.parse j with
    | .error code => .error (.invalid code)
    | .ok v =>
      match projectStatus w v with
      | none => .error (.inventory (.mismatch "dpkg_projection" 0))
      | some d => checkProjected bytes (source w) d true

end ImageDpkg
