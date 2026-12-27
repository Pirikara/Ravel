import PnpmGraphSpec

namespace PnpmGraph
open Native
open Dpkg (Source)

/-- Package and snapshot keys use the same stable coordinate grammar. -/
def validName (s : String) := match s.splitOn "/" with
  | [n] => Npm.part n
  | [scope,n] => scope.startsWith "@" && Npm.part (scope.drop 1) && Npm.part n
  | _ => false

def coordinate (s : String) : Option (String × String) := do
  let [ver,name] := (s.dropWhile (· == '@') |>.splitOn "@").reverse | none
  let name := if s.startsWith "@" then "@" ++ name else name
  guard (validName name && Npm.triple ver && name ++ "@" ++ ver == s)
  return (name,ver)

def locator (s : String) : Option Locator := do
  let base :: tail := s.splitOn "(" | none
  let (name,ver) ← coordinate base
  let peers ← tail.mapM fun p => do
    let peer := p.dropRight 1
    guard (p.endsWith ")" && (coordinate peer).isSome)
    return peer
  guard (Dpkg.distinct {} peers)
  return ⟨name,ver,peers⟩

def target (aliasName ref : String) : Option Locator := do
  guard (validName aliasName)
  if ref.startsWith "npm:" then locator (ref.drop 4)
  else if Npm.triple ((ref.splitOn "(").headD "") then locator (aliasName ++ "@" ++ ref)
  else locator ref

def object (fs : Fields) (k : String) : Option Fields :=
  match fs.lookup k with
  | none => some []
  | some (.obj items) => some items
  | _ => none

def only (fs : Fields) (keys : List String) := fs.all fun kv => keys.contains kv.1

def strings (fs : Fields) := fs.all fun
  | (_, .str _) => true
  | _ => false

def metadata (v : Value) : Option Unit := do
  let .obj fs := v | none
  guard (only fs ["resolution","peerDependencies","engines","hasBin"])
  let res ← object fs "resolution"
  guard (only res ["tarball","integrity"] && strings res)
  guard (strings (← object fs "peerDependencies") && strings (← object fs "engines"))
  if (fs.lookup "hasBin").isSome then guard (text v "hasBin").isSome

def importer (path : String) (v : Value) : Option (List Request) := do
  guard (path == "." || (path.splitOn "/").all Npm.part)
  let .obj groups := v | none
  let mut out := []
  for (group,items) in groups do
    guard (["dependencies","devDependencies","optionalDependencies"].contains group)
    let .obj deps := items | none
    for (name,entry) in deps do
      let .obj fields := entry | none
      guard (only fields ["specifier","version"] && (text entry "specifier").isSome)
      let n ← target name (← text entry "version")
      out := Request.mk (.importer path group name) n :: out
  return out

def snapshot (parent : Locator) (v : Value) : Option (List Request) := do
  let .obj groups := v | none
  let mut out := []
  for (group,items) in groups do
    guard (["dependencies","optionalDependencies"].contains group)
    let .obj deps := items | none
    for (name,entry) in deps do
      let .str ref := entry | none
      let owner := Owner.snapshot parent (group == "optionalDependencies")
      out := Request.mk owner (← target name ref) :: out
  return out

/-- Accept only closed graphs. Never turn a missing peer-specific reference
    into an empty edge set or guess another snapshot with the same base. -/
def model (fs : Fields) : Option Model := do
  guard (only fs ["lockfileVersion","settings","overrides","importers","packages","snapshots"])
  guard (strings (← object fs "settings") && strings (← object fs "overrides"))
  let some (.obj roots) := fs.lookup "importers" | none
  guard (!roots.isEmpty)
  let packages ← object fs "packages"
  let snaps ← object fs "snapshots"
  let mut requests := []
  for (path,v) in roots do requests := (← importer path v) ++ requests
  let mut nodes := []
  for (key,v) in snaps do
    let n ← locator key
    guard ((packages.lookup n.base).isSome)
    nodes := n :: nodes
    requests := (← snapshot n v) ++ requests
  for (key,v) in packages do
    guard (nodes.any fun n => n.base == key)
    metadata v
  guard (requests.all fun r => decide (r.target ∈ nodes))
  return ⟨nodes,requests⟩

def readLock (b : ByteArray) : Except Npm.Error Model :=
  match PnpmLock.decode b with
  | none => .error (.unsupported "lock_feature")
  | some fs =>
    match text (.obj fs) "lockfileVersion" with
    | none => .error (.invalid "lock_structure")
    | some rev =>
      if rev ≠ "9.0" then .error (.unsupported "lockfile_version") else
      match model fs with
      | none => .error (.unsupported "lock_record")
      | some m => .ok m

def resolve (m : Model) (r : Request) :=
  (m.nodes.filter (fun n => decide (n = r.target))).map (arc r.owner)

def expected (m : Model) := OccurrenceGraph.expected m.requests (resolve m)
def check (m : Model) := OccurrenceGraph.check (expected m)

def verify (b j : ByteArray) (src : Source) : Except Npm.Error (Nat × Nat) :=
  match readLock b with
  | .error err => .error err
  | .ok m =>
    match Native.parse j with
    | .error code => .error (.invalid code)
    | .ok doc => LockGraph.inspect (expected m) src (view m) doc

end PnpmGraph
