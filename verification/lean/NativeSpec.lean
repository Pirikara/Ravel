import JsonGrammar
import Candidate

namespace Native
open Dpkg

def field (v : Value) (key : String) : Option Value :=
  match v with
  | .obj fs => fs.lookup key
  | _ => none

def EvidenceAt (v : Value) (e : Evidence) : Prop :=
  (∃ fs, v = .obj fs ∧ fs.length = 5) ∧
  field v "collector" = some (.str e.collector) ∧
  field v "method" = some (.str e.method) ∧
  field v "inputPath" = some (.str e.input.path) ∧
  field v "inputDigest" = some (.str e.input.digest) ∧
  ∃ raw, field v "line" = some (.num raw) ∧ raw.toNat? = some e.line ∧ 0 < e.line

def ComponentAt (v : Value) (c : Component) : Prop :=
  field v "id" = some (.str c.id) ∧ field v "kind" = some (.str c.kind) ∧
  field v "context" = some (.str c.context) ∧ field v "name" = some (.str c.name) ∧
  field v "version" = some (.str c.version) ∧ field v "platform" = some (.str c.platform) ∧
  ∃ ev, field v "evidence" = some (.arr [ev]) ∧ EvidenceAt ev c.evidence

def EdgeAt (v : Value) (e : Edge) : Prop :=
  field v "from" = some (.str e.src) ∧ field v "to" = some (.str e.dst) ∧
  field v "kind" = some (.str e.kind) ∧ e.kind ≠ "" ∧
  ((field v "condition" = none ∧ e.condition = "") ∨ field v "condition" = some (.str e.condition)) ∧
  if e.kind = "installed" then
    ∃ ev proof, field v "evidence" = some ev ∧ EvidenceAt ev proof ∧ e.evidence = some proof
  else e.evidence = none

/-- Element-for-element correspondence. No filtering, truncation or deduplication. -/
def Each (rel : Value → α → Prop) : List Value → List α → Prop
  | [], [] => True
  | v :: vs, a :: xs => rel v a ∧ Each rel vs xs
  | _, _ => False

def Projects (v : Value) (d : Candidate) : Prop :=
  field v "schemaVersion" = some (.str "0.1") ∧
  (∃ coverage, field v "coverage" = some coverage ∧ field coverage "manager" = some (.str "dpkg")) ∧
  field v "source" = some (.str d.source) ∧
  (∃ cs, field v "components" = some (.arr cs) ∧ Each ComponentAt cs d.components) ∧
  (∃ es, field v "edges" = some (.arr es) ∧ Each EdgeAt es d.edges)

/-- Older, nonempty documents already bind every occurrence to the input.
    A present document digest must always match, even for an empty inventory. -/
def Bound (v : Value) (d : Candidate) (src : Source) : Prop :=
  (field v "inputSnapshots" = none ∧ d.components ≠ []) ∨
  ∃ fs, field v "inputSnapshots" = some (.arr [.obj fs]) ∧ fs.length = 3 ∧
    field (.obj fs) "kind" = some (.str "dpkg-status-file") ∧
    field (.obj fs) "path" = some (.str src.path) ∧
    field (.obj fs) "digest" = some (.str src.digest)

def CorrectDocument (status subject : ByteArray) (src : Source) : Prop :=
  ∃ v d, Document subject v ∧ Projects v d ∧ Bound v d src ∧ Correct status src d

end Native
