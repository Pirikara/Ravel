import NpmSpec
import Projection

namespace Npm
open Native
open Dpkg (Source)

def leaf : List String → Option String
  | "node_modules" :: a :: tail =>
    if part a then
      if tail.isEmpty then some a else leaf tail
    else if a.front == '@' && part (a.drop 1) then
      match tail with
      | b :: rest =>
        if part b then
          if rest.isEmpty then some (a ++ "/" ++ b) else leaf rest
        else none
      | [] => none
    else none
  | _ => none

def record (kv : Entry) : Option Row := do
  let name ← leaf (kv.1.splitOn "/")
  let version ← text kv.2 "version"
  let agrees := match field kv.2 "name" with
    | none => true
    | some (.str s) => s == name
    | _ => false
  if triple version && agrees && resolution kv.2 then
    some ⟨pointer kv.1, name, version⟩
  else none

def supportedVersion (v : Value) : Bool :=
  match field v "lockfileVersion" with
  | some (.num n) => n == "2" || n == "3"
  | _ => false

def inventory (v : Value) : Option (List Row) := do
  if !supportedVersion v then none else
    let some (.obj fs) := field v "packages" | none
    let some (.obj _) := fs.lookup "" | none
    if fs.all (fun kv => ordinary kv.2) then
      (fs.filter (·.1 != "")).mapM record
    else none

def singleton (v : Value) (key : String) : Option Fields :=
  match field v key with
  | some (.arr [.obj fs]) => some fs
  | _ => none

def snapshot (mgr : String) (v : Value) (src : Source) : Bool :=
  match singleton v "inputSnapshots" with
  | some fs =>
    fs.length == 3 && text (.obj fs) "kind" == some (mgr ++ "-lock-file") &&
      text (.obj fs) "path" == some src.path && text (.obj fs) "digest" == some src.digest
  | none => false

def boundFor (mgr : String) (v : Value) (src : Source) : Bool :=
  text v "schemaVersion" == some "0.1" && text v "source" == some src.path &&
    manager v == some mgr && snapshot mgr v src

abbrev bound := boundFor "npm"

def lineAt (v : Value) (expected : Nat) : Bool :=
  match field v "line" with
  | some (.num n) => n == toString expected || (expected == 0 && n == "-0")
  | _ => false

def evidenceFor (collector : String) (lineOf : String → Nat) (src : Source) (v : Value) : Option String := do
  let fs ← singleton v "evidence"
  let ev := Value.obj fs
  let p ← text ev "pointer"
  if fs.length == 6 && text ev "collector" == some collector &&
    text ev "method" == some "lockfile-analysis" && text ev "inputPath" == some src.path &&
    text ev "inputDigest" == some src.digest && lineAt ev (lineOf p) then some p
  else none

abbrev evidence := evidenceFor "npm-lock" (fun _ => 0)

def component (src : Source) (v : Value) : Option Occurrence := do
  let id ← text v "id"
  if id == "" || id == "root" || text v "kind" != some "package" then none else
    return (id, ⟨← evidence src v, ← text v "name", ← text v "version"⟩)

/-- Lexicographic sort without concatenating or hashing fields. -/
def key (r : Row) := [r.pointer, r.name, r.version]
def leRow (a b : Row) := decide (key a ≤ key b)
def sortRows (rs : List Row) := rs.mergeSort leRow

inductive Error where
  | invalid (code : String)
  | unsupported (code : String)
  | mismatch (code : String)

/-- Classify a failed projection. No fallback can accept part of a lock. -/
def rejected (v : Value) : Error := Id.run do
  let invalid := Error.invalid "lock_structure"
  let some (.num n) := field v "lockfileVersion" | return invalid
  if !supportedVersion v then
    if (n.dropWhile (· == '-')).isNat then return .unsupported "lockfile_version"
    return invalid
  let some (.obj fs) := field v "packages" | return invalid
  let some (.obj _) := fs.lookup "" | return invalid
  for (k, x) in fs do
    let .obj _ := x | return invalid
    if !declarations x (fun _ => true) then return invalid
    if !ordinary x then return .unsupported "lock_feature"
    if k != "" then
      if (leaf (k.splitOn "/")).isNone then return .unsupported "lock_placement"
      if (text x "version").getD "" == "" then return invalid
  return .unsupported "lock_record"

def wrongHeaderFor (mgr : String) : Value → Error
  | .obj _ => .mismatch (mgr ++ "_source")
  | _ => .invalid "invalid_candidate"

abbrev wrongHeader := wrongHeaderFor "npm"

def check (v : Value) (src : Source) (rows : List Row) : Except Error Nat :=
  if !bound v src then .error (wrongHeader v) else
  match array v "components" with
  | none => .error (.mismatch "npm_components")
  | some cs =>
    match cs.mapM (component src) with
    | none => .error (.mismatch "npm_component_or_evidence")
    | some os =>
      if !Dpkg.distinct {} (os.map Prod.fst) then .error (.mismatch "component_ids")
      else if sortRows (os.map Prod.snd) != sortRows rows then .error (.mismatch "npm_placements")
      else .ok rows.length

def verify (lock subject : ByteArray) (src : Source) : Except Error Nat :=
  match Native.parse lock with
  | .error code => .error (.invalid code)
  | .ok v =>
    match inventory v with
    | none => .error (rejected v)
    | some rows =>
      match Native.parse subject with
      | .error code => .error (.invalid code)
      | .ok doc => check doc src rows

end Npm
