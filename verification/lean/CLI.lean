import Npm
import Oci
import Tar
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

private def compareFile (file subject path digest : String) : IO UInt32 := do
  let input ← readInput file
  let data ← readInput subject
  if input.size > sourceLimit || data.size > sourceLimit then
    return ← failure "inconclusive" 0
  match Native.verify input data ⟨path, digest⟩ with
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

private def checkLock (file subject path digest : String) : IO UInt32 := do
  let input ← readInput file
  let data ← readInput subject
  if input.size > sourceLimit || data.size > sourceLimit then
    return ← failure "inconclusive" 0
  match Npm.verify input data ⟨path, digest⟩ with
  | .error (.invalid code) => diagnostic "invalid_input" code
  | .error (.unsupported code) => diagnostic "unsupported" code
  | .error (.mismatch code) => diagnostic "mismatch" code
  | .ok n =>
    IO.println (Json.mkObj [("status", toJson "accepted"), ("placements", toJson n)]).compress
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

def main (args : List String) : IO UInt32 := do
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
    return ← checkLock file subject path digest
  if let ["--check", file, subject, path, digest] := args then
    return ← compareFile file subject path digest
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
