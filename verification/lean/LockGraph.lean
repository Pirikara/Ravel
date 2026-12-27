import OccurrenceGraph
import Npm

/- Native lock graph projection shared by the JavaScript and Python lock profiles. -/
namespace LockGraph
open Native
open Dpkg (Source)

abbrev Arc := OccurrenceGraph.Arc String String

structure View where
  mgr : String
  root : String
  rows : List Npm.Row
  apps : List String := []
  collector : String := mgr ++ "-lock"
  lines : List (String × Nat) := []

def View.lineOf (m : View) (p : String) := (m.lines.lookup p).getD 0

def occurrence (src : Source) (m : View) (c : Value) : Option Npm.Occurrence := do
  let id ← text c "id"
  let ptr ← Npm.evidenceFor m.collector m.lineOf src c
  let app := m.apps.contains ptr
  guard (id != "" && id != "root" && text c "kind" == some (if app then "application" else "package"))
  return (id, ⟨ptr, ← text c "name", ← text c "version"⟩)

def placements (m : View) (os : List Npm.Occurrence) :=
  Dpkg.distinct {} (os.map Prod.fst) &&
    Npm.sortRows (os.map Prod.snd) == Npm.sortRows m.rows

def endpoint (m : View) (os : List Npm.Occurrence) (id : String) : Option String :=
  if id == "root" then some m.root else (os.lookup id).map Npm.Row.pointer

def edge (src : Source) (m : View) (os : List Npm.Occurrence) (v : Value) : Option Arc := do
  let fromId ← text v "from"
  let toId ← text v "to"
  let ev ← field v "evidence"
  let ptr ← Npm.evidenceFor m.collector (fun _ => 0) src (.obj [("evidence",.arr [ev])])
  return ⟨← endpoint m os fromId, ← endpoint m os toId, ← text v "kind", ← condition v, ptr⟩

def inspect (want : List Arc) (src : Source) (m : View) (doc : Value) : Except Npm.Error (Nat × Nat) :=
  if !Npm.boundFor m.mgr doc src then .error (Npm.wrongHeaderFor m.mgr doc) else
  match array doc "components" with
  | none => .error (.mismatch (m.mgr ++ "_components"))
  | some cs =>
    match cs.mapM (occurrence src m) with
    | none => .error (.mismatch (m.mgr ++ "_component_or_evidence"))
    | some os =>
      if !placements m os then .error (.mismatch (m.mgr ++ "_placements")) else
      match array doc "edges" with
      | none => .error (.mismatch "dependency_edges")
      | some vs =>
        match vs.mapM (edge src m os) with
        | none => .error (.mismatch "dependency_edges")
        | some es =>
          if OccurrenceGraph.check want es then .ok (os.length, es.length)
          else .error (.mismatch "dependency_edges")

end LockGraph
