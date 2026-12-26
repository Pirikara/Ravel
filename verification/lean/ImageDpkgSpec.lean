import FsSpec
import OciSpec

namespace ImageDpkg
open Native Dpkg

def name := "var/lib/dpkg/status"
def path : ImageFS.Path := ["status", "dpkg", "lib", "var"]

/-- The launcher measures payload digests while checking the tar inventories.
    The reader independently checks which span is still visible. -/
structure Witness where
  payload : ImageFS.Payload
  size : Nat
  digest : String
  blob : String
  platform : String

def source (w : Witness) : Source := ⟨"oci:" ++ w.blob ++ "!/" ++ name, w.digest⟩

def content (b : ByteArray) (w : Witness) :=
  b.extract (w.payload.header + 512) (w.payload.header + 512 + w.size)

def Contains (b : ByteArray) (w : Witness) : Prop :=
  ∃ rows, (Tar.Covers b 0 rows ∧ rows.length ≤ 16384) ∧
    ∃ m ∈ rows, m.name = name ∧ m.kind = "file" ∧
      m.header = w.payload.header ∧ m.size = w.size

/-- Scope is a union. Dropping the collector label alone cannot hide a package. -/
def tagged (v : Value) : Bool :=
  (field v "collector" matches some (.str "dpkg-status")) ||
    match field v "inputPath" with
    | some (.str s) => s.endsWith ("!/" ++ name)
    | _ => false

def dpkgID (v : Value) (key : String) : Bool :=
  match field v key with
  | some (.str s) => s.startsWith "dpkg:"
  | _ => false

def inScope (v : Value) : Bool :=
  dpkgID v "id" || match field v "evidence" with
    | some (.arr es) => es.any tagged
    | _ => false

def membership (v : Value) : Bool :=
  (field v "kind" matches some (.str "installed")) &&
    (dpkgID v "to" || dpkgID v "from" || (field v "evidence").any tagged)

def ComponentAt (platform : String) (v : Value) (c : Component) : Prop :=
  dpkgID v "id" = true ∧ field v "id" = some (.str c.id) ∧
  field v "kind" = some (.str c.kind) ∧ c.context = "status=installed" ∧
  field v "context" = some (.str ("status=installed;image=" ++ platform)) ∧
  field v "name" = some (.str c.name) ∧ field v "version" = some (.str c.version) ∧
  field v "platform" = some (.str c.platform) ∧
  ∃ es ev, field v "evidence" = some (.arr es) ∧ es.filter tagged = [ev] ∧ EvidenceAt ev c.evidence

def Projects (w : Witness) (v : Value) (d : Candidate) : Prop :=
  d.source = (source w).path ∧
  (∃ cs ids, field v "components" = some (.arr cs) ∧
    Each (fun c id => field c "id" = some (.str id)) cs ids ∧ ids.Nodup ∧
    Each (ComponentAt w.platform) (cs.filter inScope) d.components) ∧
  (∃ es, field v "edges" = some (.arr es) ∧ Each EdgeAt (es.filter membership) d.edges)

def Correct (b j : ByteArray) (w : Witness) : Prop :=
  ∃ v d, Document j v ∧ Projects w v d ∧ Dpkg.Correct (content b w) (source w) d

end ImageDpkg
