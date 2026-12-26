import Checker
import Lean.Data.Json

open Dpkg Lean

/-- Bound allocation even if the file changes size between reads. -/
private def readInput (file : System.FilePath) : IO ByteArray :=
  IO.FS.withFile file .read fun h => do
    let mut bytes := ByteArray.empty
    repeat
      let chunk ← h.read (64 * 1024)
      if chunk.isEmpty then break
      bytes := bytes ++ chunk
      if bytes.size > sourceLimit then break
    return bytes

private def failure (status : String) (line : Nat) : IO UInt32 := do
  IO.println (Json.mkObj [("status", toJson status), ("line", toJson line)]).compress
  return 1

-- Internal transport from the strict decoder. This is never the user's report.
deriving instance FromJson for Source, Evidence, Component, Edge, Candidate

private def compareFile (file projected path digest : String) : IO UInt32 := do
  let input ← readInput file
  let data ← IO.FS.readFile projected
  match Json.parse data >>= (fromJson? (α := Candidate)) with
  | .error _ => failure "inconclusive" 0
  | .ok doc =>
    match Dpkg.check input ⟨path, digest⟩ doc with
    | .error (.input (.limit n)) => failure "inconclusive" n
    | .error (.input (.invalid n)) => failure "invalid_input" n
    | .error (.mismatch code n) =>
      IO.println (Json.mkObj [("status", toJson "mismatch"), ("code", toJson code),
                              ("line", toJson n)]).compress
      return 1
    | .ok count =>
      IO.println (Json.mkObj [("status", toJson "accepted"), ("count", toJson count)]).compress
      return 0

def main (args : List String) : IO UInt32 := do
  if let ["--check", file, projected, path, digest] := args then
    return ← compareFile file projected path digest
  let [file] := args | do
    IO.eprintln "usage: dpkg-reader STATUS"
    return 2
  let input ← try readInput file catch _ => return ← failure "inconclusive" 0
  match Dpkg.parse input with
  | .error (.limit n) => failure "inconclusive" n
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
