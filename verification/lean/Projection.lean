import NativeSpec
import JsonParser

namespace Native
open Dpkg

def text (v : Value) (key : String) : Option String :=
  match field v key with
  | some (.str s) => some s
  | _ => none

def array (v : Value) (key : String) : Option (List Value) :=
  match field v key with
  | some (.arr vs) => some vs
  | _ => none

def five : Value → Bool
  | .obj fs => fs.length == 5
  | _ => false

def lineNumber (v : Value) : Option Nat := do
  let some (.num s) := field v "line" | none
  let n ← s.toNat?
  if n > 0 then some n else none

def evidence (v : Value) : Option Evidence := do
  if !five v then none else
    return ⟨← text v "collector", ← text v "method",
      ⟨← text v "inputPath", ← text v "inputDigest"⟩, ← lineNumber v⟩

def singleEvidence (v : Value) : Option Evidence :=
  match array v "evidence" with
  | some [ev] => evidence ev
  | _ => none

def component (v : Value) : Option Component := do
  return ⟨← text v "id", ← text v "kind", ← text v "context", ← text v "name",
          ← text v "version", ← text v "platform", ← singleEvidence v⟩

def condition (v : Value) : Option String :=
  match field v "condition" with
  | none => some ""
  | some (.str s) => some s
  | _ => none

def edgeEvidence (v : Value) (k : String) : Option (Option Evidence) :=
  if k = "installed" then ((field v "evidence").bind evidence).map some else some none

def edge (v : Value) : Option Edge := do
  let k ← text v "kind"
  if k = "" then none else
    return ⟨← text v "from", ← text v "to", k, ← condition v, ← edgeEvidence v k⟩

def manager (v : Value) := (field v "coverage").bind (text · "manager")

def project (v : Value) : Option Candidate := do
  if text v "schemaVersion" != some "0.1" || manager v != some "dpkg" then none else
    return ⟨← text v "source", ← (← array v "components").mapM component,
            ← (← array v "edges").mapM edge⟩

inductive Error where
  | invalid (code : String)
  | unsupported (code : String)
  | inventory (issue : Issue)

/-- Refine diagnostics only after projection failed. This cannot grant acceptance. -/
private def badEvidence (ev : Value) : String :=
  if (lineNumber ev).isNone then "invalid_line" else "invalid_evidence"

private def badComponent (v : Value) : String :=
  match array v "evidence" with
  | some [ev] => if (evidence ev).isNone then badEvidence ev else "invalid_component"
  | some _ => "evidence_count"
  | none => "invalid_evidence"

private def badFields (v : Value) : String :=
  if (text v "source").isNone then "invalid_source" else
  match array v "components", array v "edges" with
  | none, _ => "invalid_components"
  | _, none => "invalid_edges"
  | some cs, some es =>
    match cs.find? (fun c => (component c).isNone) with
    | some c => badComponent c
    | none =>
      match es.find? (fun e => (edge e).isNone) with
      | some e => if text e "kind" == some "installed" && (edgeEvidence e "installed").isNone then
          badEvidence ((field e "evidence").getD (.literal "null"))
        else "invalid_edge"
      | none => "invalid_candidate"

def classify (v : Value) : Error :=
  match text v "schemaVersion", manager v with
  | none, _ => .invalid "invalid_schemaVersion"
  | some s, m =>
    if s ≠ "0.1" then .unsupported "schema_version"
    else if m.isNone then .invalid "invalid_manager"
    else if m != some "dpkg" then .unsupported "manager"
    else .invalid (badFields v)

structure Counts where
  installed : Nat
  components : Nat
  edges : Nat

def bound (v : Value) (d : Candidate) (src : Source) : Bool :=
  match field v "inputSnapshots" with
  | none => !d.components.isEmpty
  | some (.arr [.obj fs]) =>
    fs.length == 3 && text (.obj fs) "kind" == some "dpkg-status-file" &&
      text (.obj fs) "path" == some src.path && text (.obj fs) "digest" == some src.digest
  | _ => false

/-- Release the JSON tree before checking rows, preserving diagnostic order. -/
@[noinline] def checkProjected (status : ByteArray) (src : Source)
    (d : Candidate) (snapshotOK : Bool) : Except Error Counts :=
  match check status src d with
  | .error e => .error (.inventory e)
  | .ok n =>
    if snapshotOK then .ok ⟨n, d.components.length, d.edges.length⟩
    else .error (.inventory (.mismatch "input_snapshot" 0))

def verify (status subject : ByteArray) (src : Source) : Except Error Counts :=
  match Native.parse subject with
  | .error code => .error (.invalid code)
  | .ok v =>
    match project v with
    | none => .error (classify v)
    | some d => checkProjected status src d (bound v d src)

end Native
