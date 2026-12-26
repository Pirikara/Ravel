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

def classify (v : Value) : Error :=
  match text v "schemaVersion", manager v with
  | some s, m =>
    if s ≠ "0.1" then .unsupported "schema_version"
    else if m.isSome && m != some "dpkg" then .unsupported "manager"
    else .invalid "invalid_candidate"
  | _, _ => .invalid "invalid_candidate"

structure Counts where
  installed : Nat
  components : Nat
  edges : Nat

def verify (status subject : ByteArray) (src : Source) : Except Error Counts :=
  match Native.parse subject with
  | none => .error (.invalid "malformed_json")
  | some v =>
    match project v with
    | none => .error (classify v)
    | some d =>
      match check status src d with
      | .error e => .error (.inventory e)
      | .ok n => .ok ⟨n, d.components.length, d.edges.length⟩

end Native
