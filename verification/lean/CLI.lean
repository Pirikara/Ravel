import NpmGraph
import PnpmGraph
import YarnGraph
import PythonGraph
import Dependency
import Correlation
import Npm
import Oci
import ImageDpkg
import Lean.Data.Json

open Dpkg Lean

/-- Bound allocation even if the file changes size between reads. -/
private def readInput (file : System.FilePath) : IO ByteArray :=
  IO.FS.withFile file .read fun h => do
    let capacity := min (← file.metadata).byteSize.toNat sourceLimit
    let mut bytes := ByteArray.emptyWithCapacity capacity
    repeat
      let chunk ← h.read (64 * 1024)
      if chunk.isEmpty then break
      bytes := bytes ++ chunk
      if bytes.size > sourceLimit then break
    return bytes

private def failure (status : String) (line : Nat) : IO UInt32 := do
  IO.println (Json.mkObj [("status", toJson status), ("line", toJson line)]).compress
  return 1

private def diagnostic (status code : String) (line : Nat := 0) : IO UInt32 := do
  IO.println (Json.mkObj [("status", toJson status), ("code", toJson code),
                          ("line", toJson line)]).compress
  return 1

private def inventoryResult (result : Except Native.Error Native.Counts) : IO UInt32 := do
  match result with
  | .error (.invalid code) => diagnostic "invalid_input" code
  | .error (.unsupported code) => diagnostic "unsupported" code
  | .error (.inventory (.input (.limit n))) => failure "inconclusive" n
  | .error (.inventory (.input (.unsupportedVersion n))) => diagnostic "unsupported" "version_syntax" n
  | .error (.inventory (.input (.invalid n))) => diagnostic "invalid_input" "status_grammar" n
  | .error (.inventory (.mismatch code n)) => diagnostic "mismatch" code n
  | .ok counts =>
    IO.println (Json.mkObj [("status", toJson "accepted"), ("installed", toJson counts.installed),
      ("components", toJson counts.components), ("edges", toJson counts.edges)]).compress
    return 0

private def compareFile (dependencies : Bool) (file subject path digest : String) : IO UInt32 := do
  let input ← readInput file
  let data ← readInput subject
  if input.size > sourceLimit || data.size > sourceLimit then
    return ← failure "inconclusive" 0
  let verify := if dependencies then Dependency.verify else Native.verify
  inventoryResult (verify input data ⟨path, digest⟩)

private inductive LockProfile where
  | npm
  | npmGraph
  | pnpmGraph
  | yarnGraph
  | uvGraph
  | poetryGraph
  deriving DecidableEq

private def checkLock (profile : LockProfile) (file subject path digest : String) : IO UInt32 := do
  let input ← readInput file
  let data ← readInput subject
  if input.size > sourceLimit || data.size > sourceLimit then
    return ← failure "inconclusive" 0
  let result := match profile with
    | .uvGraph => PythonGraph.verify .uv input data ⟨path, digest⟩
    | .poetryGraph => PythonGraph.verify .poetry input data ⟨path, digest⟩
    | .yarnGraph => YarnGraph.verify input data ⟨path, digest⟩
    | .pnpmGraph => PnpmGraph.verify input data ⟨path, digest⟩
    | .npmGraph => NpmGraph.verify input data ⟨path, digest⟩
    | .npm => (Npm.verify input data ⟨path, digest⟩).map (·,0)
  match result with
  | .error (.invalid code) => diagnostic "invalid_input" code
  | .error (.unsupported code) => diagnostic "unsupported" code
  | .error (.mismatch code) => diagnostic "mismatch" code
  | .ok (n,edges) =>
    let counts := if profile != .npm then [("edges", toJson edges)] else []
    IO.println (Json.mkObj (("status", toJson "accepted") :: ("placements", toJson n) :: counts)).compress
    return 0

private def layerArgs : List String → Option (List Oci.Layer)
  | [] => some []
  | media :: digest :: size :: diff :: rest => do
    return ⟨media, digest, ← size.toNat?, diff⟩ :: (← layerArgs rest)
  | _ => none

private def tarInventory (file : String) : IO UInt32 := do
  let input ← readInput file
  if input.size > sourceLimit then return ← diagnostic "inconclusive" "tar_limit"
  match Tar.inventory input 16384 with
  | .error .limit => diagnostic "inconclusive" "tar_limit"
  | .error .invalid => diagnostic "invalid_input" "tar_structure"
  | .error .unsupported => diagnostic "unsupported" "tar_feature"
  | .ok rows =>
    let bytes := rows.foldl (fun n m => n + m.name.utf8ByteSize + m.link.utf8ByteSize) 0
    if bytes > 2 * 1024 * 1024 then return ← diagnostic "inconclusive" "tar_limit"
    IO.print "{\"status\":\"accepted\",\"members\":["
    let mut sep := ""
    for row in rows do
      IO.print sep
      IO.print (Json.mkObj [("start", toJson row.start), ("header", toJson row.header),
        ("data", toJson (row.header+512)), ("size", toJson row.size), ("next", toJson row.next),
        ("name", toJson row.name), ("kind", toJson row.kind), ("link", toJson row.link)]).compress
      sep := ","
    IO.println "]}"
    return 0

private def fsError : Tar.Issue → IO UInt32
  | .unsupported => diagnostic "unsupported" "fs_feature"
  | .invalid => diagnostic "invalid_input" "fs_marker"
  | .limit => diagnostic "inconclusive" "fs_limit"

private def fsEntry (tree : ImageFS.Tree) (p : ImageFS.Path) (n : ImageFS.Node) : Tar.Check Json := do
  let ref := fun (x : ImageFS.Payload) =>
    [("layer", toJson x.layer), ("header", toJson x.header)]
  let fields ← match n with
    | .directory => pure [("kind", toJson "directory")]
    | .file d => pure <| ("kind", toJson "file") :: ref d
    | .hard target d => pure <| ("kind", toJson "hardlink") :: ("link", toJson target) :: ref d
    | .symbolic link => do
      let w : ImageFS.Walk := ⟨[],p.reverse,40⟩
      let dest ← ImageFS.resolve tree w 4096
      pure [("kind", toJson "symlink"), ("link", toJson link),
       ("resolved", toJson (dest.map ImageFS.showPath))]
  return Json.mkObj (("path", toJson (ImageFS.showPath p)) :: fields)

private def filesystem (files : List String)
    (request : Option (String × ImageDpkg.Witness) := none) : IO UInt32 := do
  if files.length > 128 then return ← fsError .limit
  let mut plans := #[]
  let mut database := none
  let mut paths := 0
  let mut bytes := 0
  for file in files do
    let b ← readInput file
    bytes := bytes + b.size
    if b.size > sourceLimit || bytes > 512 * 1024 * 1024 then return ← fsError .limit
    if let some (_, w) := request then
      if plans.size == w.payload.layer then database := ImageDpkg.capture b w
    match ImageFS.parseLayer plans.size b with
    | .error e => return ← fsError e
    | .ok l =>
      paths := paths + l.writes.size
      if paths > 65536 then return ← fsError .limit
      plans := plans.push l
  match ImageFS.assemble {} plans.toList with
  | .error e => fsError e
  | .ok tree =>
    if let some (doc, w) := request then
      let j ← readInput doc
      if j.size > sourceLimit then return ← failure "inconclusive" 0
      return ← inventoryResult (ImageDpkg.verify tree database j w)
    let mut entries := #[]
    let mut size := 0
    for (p,n) in tree.toList do
      let row ← match fsEntry tree p n with
        | .ok value => pure value.compress
        | .error e => return ← fsError e
      size := size + row.utf8ByteSize
      if size > 8 * 1024 * 1024 then return ← fsError .limit
      entries := entries.push row
    IO.println ("{\"status\":\"accepted\",\"entries\":[" ++ String.intercalate "," entries.toList ++ "]}")
    return 0

def main (args : List String) : IO UInt32 := do
  if let ["--check-correlation", path] := args then
    let some raw := String.fromUTF8? (← readInput path) | return 2
    let .ok json := Json.parse raw | return 2
    let .ok i := fromJson? (α := Correlation.Input) json | return 2
    unless Correlation.verify i do return ← diagnostic "mismatch" "lock_correlation"
    IO.println (Json.mkObj [("status", toJson "accepted"), ("observations", toJson i.seen.length),
      ("declarations", toJson i.pins.length), ("correlations", toJson (Correlation.assignments i).length)]).compress
    return 0
  if let "--filesystem-dpkg" :: doc :: platform :: blob :: digest :: idx :: pos :: len :: files := args then
    let some layer := idx.toNat? | return 2
    let some header := pos.toNat? | return 2
    let some size := len.toNat? | return 2
    return ← filesystem files (some (doc, ⟨⟨layer, header⟩, size, digest, blob, platform⟩))
  if let "--filesystem" :: files := args then return ← filesystem files
  if let ["--tar-inventory", file] := args then return ← tarInventory file
  if let "--check-oci" :: idx :: man :: cfg :: doc :: pin :: arch :: variant :: md :: cd :: rest := args then
    let some layers := layerArgs rest | return 2
    let i ← readInput idx
    let a ← readInput man
    let c ← readInput cfg
    let j ← readInput doc
    if [i,a,c,j].any (fun b => b.size > sourceLimit) then return ← failure "inconclusive" 0
    if !Oci.verify ⟨pin, arch, variant, md, cd, layers⟩ i a c j then
      if let .error code := Native.parse j then return ← diagnostic "invalid_input" code
      return ← diagnostic "mismatch" "oci_identity"
    IO.println (Json.mkObj [("status", toJson "accepted"), ("layers", toJson layers.length)]).compress
    return 0
  if let ["--check-npm", file, subject, path, digest] := args then
    return ← checkLock .npm file subject path digest
  if let ["--check-npm-graph", file, subject, path, digest] := args then
    return ← checkLock .npmGraph file subject path digest
  if let ["--check-uv-graph", file, subject, path, digest] := args then
    return ← checkLock .uvGraph file subject path digest
  if let ["--check-poetry-graph", file, subject, path, digest] := args then
    return ← checkLock .poetryGraph file subject path digest
  if let ["--check-yarn-graph", file, subject, path, digest] := args then
    return ← checkLock .yarnGraph file subject path digest
  if let ["--check-pnpm-graph", file, subject, path, digest] := args then
    return ← checkLock .pnpmGraph file subject path digest
  if let ["--check", file, subject, path, digest] := args then
    return ← compareFile false file subject path digest
  if let ["--check-dependencies", file, subject, path, digest] := args then
    return ← compareFile true file subject path digest
  let [file] := args | do
    IO.eprintln "usage: dpkg-reader STATUS"
    return 2
  let input ← try readInput file catch _ => return ← failure "inconclusive" 0
  match Dpkg.parse input with
  | .error (.limit n) => failure "inconclusive" n
  | .error (.unsupportedVersion n) => failure "unsupported" n
  | .error (.invalid n) => failure "invalid_input" n
  | .ok rows =>
    -- Stream only after the whole input has been accepted.
    IO.print "{\"status\":\"parsed\",\"rows\":["
    let mut sep := ""
    for row in rows do
      IO.print sep
      IO.print (Json.mkObj [("name", toJson row.name), ("version", toJson row.version),
                            ("arch", toJson row.arch), ("line", toJson row.line)]).compress
      sep := ","
    IO.println "]}"
    return 0
