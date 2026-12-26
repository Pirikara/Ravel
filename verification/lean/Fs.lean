import FsSpec
import Tar

namespace ImageFS
open Std

def cuts (l : Layer) (p : Path) : Bool :=
  l.opaqueDirs.contains p || match l.writes[p]? with
    | none | some .directory => false
    | _ => true

def hidden (l : Layer) : Path → Bool
  | [] => l.removed.contains []
  | x :: p => l.removed.contains (x::p) || cuts l p || hidden l p

def overlay (t : Tree) (l : Layer) : Tree :=
  t.filter (fun p _ => !hidden l p) ∪ l.writes

def resolve (fs : Tree) (w : Walk) : Nat → Tar.Check (Option Path)
  | 0 => .error .limit
  | fuel+1 =>
    match move fs w with
    | .found p => .ok (some p)
    | .more v => resolve fs v fuel
    | _ => .ok none

def bindHard (t : Tree) (target : Path) : Option Payload :=
  match t[target]? with
  | some (.file d) | some (.hard _ d) => some d
  | _ => none

def pathOf (name : String) : Path :=
  let s := if name.endsWith "/" then name.dropRight 1 else name
  if s == "." then [] else (s.splitOn "/").reverse

def showPath (p : Path) : String := "/" ++ String.intercalate "/" p.reverse

def maxPaths := 32768

/-- Add missing directories but never traverse a link when writing a layer. -/
def parents (t : Tree) : Path → Tar.Check Tree
  | [] => .ok t
  | x::xs => do
    match t[x::xs]? with
    | some .directory => return t
    | some _ => throw .unsupported
    | none =>
      if t.size >= maxPaths then throw .limit
      parents (t.insert (x::xs) .directory) xs

def plan (index : Nat) (rows : List Tar.Member) : Tar.Check Layer := do
  let mut l : Layer := {}
  for m in rows do
    let name :: parent := pathOf m.name | continue
    if parent.length ≥ 256 then throw .limit
    if parent.any (·.startsWith ".wh.") then throw .unsupported
    l := {l with writes := ← parents l.writes parent}
    if name.startsWith ".wh." then
      if m.kind != "file" || m.size != 0 then throw .invalid
      if name == ".wh..wh..opq" then
        l := {l with opaqueDirs := l.opaqueDirs.insert parent}
      else
        let base := name.drop 4
        if base.isEmpty || base == "." || base == ".." || base.startsWith ".wh." then throw .invalid
        l := {l with removed := l.removed.insert (base::parent)}
    else
      if m.kind == "directory" then
        l := {l with directories := l.directories.insert (name::parent)}
      let node ← match m.kind with
        | "file" => pure (Node.file ⟨index, m.header⟩)
        | "directory" => pure .directory
        | "symlink" => pure (.symbolic m.link)
        | "hardlink" => do
          let some data := bindHard l.writes (pathOf m.link) | throw .unsupported
          pure (.hard m.link data)
        | _ => throw .unsupported
      l := {l with writes := l.writes.insert (name::parent) node}
    if l.writes.size > maxPaths then throw .limit
  return l

def parseLayer (index : Nat) (b : ByteArray) : Tar.Check Layer :=
  match Tar.inventory b 16384 with
  | .error e => .error e
  | .ok rows => plan index rows

/-- An implicit parent must not silently turn a lower symlink or file into a directory. -/
def compatible (t : Tree) (l : Layer) : Bool :=
  l.writes.toList.all fun (p,n) =>
    match n, t[p]? with
    | .directory, some .directory => true
    | .directory, some _ => l.directories.contains p || hidden l p
    | _, _ => true

def push (t : Tree) (l : Layer) : Tar.Check Tree :=
  let next := overlay t l
  if next.size > maxPaths then .error .limit
  else if compatible t l then .ok next else .error .unsupported

def assemble (t : Tree) : List Layer → Tar.Check Tree
  | [] => .ok t
  | l :: ls => match push t l with
    | .error e => .error e
    | .ok next => assemble next ls

end ImageFS
