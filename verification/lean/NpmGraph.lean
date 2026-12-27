import LockGraph
import NpmGraphSpec

namespace NpmGraph
open Native
open Dpkg (Source)

def first (m : Model) : List String → Option (String × Node)
  | [] => none
  | k :: ks =>
    match m.slots.lookup k with
    | some n => some (k,n)
    | none => first m ks

def resolve (m : Model) (r : Request) : Option Arc := do
  let (slot, n) ← first m (search r)
  if r.kind == "peer_requirement" && !r.top && slot == child r.owner r.name then none
  else if r.accepts n then some (arc r n) else none

def expected (m : Model) :=
  OccurrenceGraph.expected m.requests fun r => (resolve m r).toList

def check (m : Model) := OccurrenceGraph.check (expected m)

def projectPath (s : String) :=
  (s.splitOn "/").all fun p => Npm.part p && p != "node_modules"

def workspace (patterns : List String) (s : String) :=
  projectPath s && patterns.any fun pattern =>
    pattern == s || (pattern == "*" && !s.contains '/') ||
      (pattern.endsWith "/*" && s.contains '/' &&
      (s.dropRightWhile (· != '/')).dropRight 1 == pattern.dropRight 2)

def workspaces (root : Value) : Option (List String) := do
  match field root "workspaces" with
  | none => return []
  | some (.arr vs) => vs.mapM fun
      | .str s => if s == "*" || projectPath s || (s.endsWith "/*" && projectPath (s.dropRight 2))
                  then some s else none
      | _ => none
  | _ => none

def validName (s : String) := Npm.leaf ("node_modules" :: s.splitOn "/") == some s

def node (patterns : List String) (path : String) (v : Value) : Option Node := do
  let ver ← text v "version"
  guard (version ver).isSome
  if workspace patterns path then
    let name ← text v "name"
    guard (validName name && (field v "resolved").isNone)
    return ⟨path,name,ver,true⟩
  let steps := path.splitOn "/"
  let base := steps.takeWhile (· != "node_modules")
  let suffix := steps.drop base.length
  guard (base.isEmpty || workspace patterns (String.intercalate "/" base))
  let name ← Npm.leaf suffix
  guard (Npm.resolution v && ((field v "name").isNone || text v "name" == some name))
  return ⟨path,name,ver,false⟩

def specs (v : Value) (fieldName : String) : Option (List (String × String)) := do
  match field v fieldName with
  | none => return []
  | some (.obj fs) => fs.mapM fun
      | (name, .str s) => if validName name then some (name,s) else none
      | _ => none
  | _ => none

def requests (path : String) (top : Bool) (v : Value) : Option (List Request) := do
  let mut out := []
  let optional ← specs v "optionalDependencies"
  for key in Npm.groups do
    if key == "devDependencies" && !top then continue
    let kind := match key with
      | "devDependencies" => "direct_dev"
      | "peerDependencies" => "peer_requirement"
      | "optionalDependencies" => "optional"
      | _ => if path.isEmpty then "direct" else "depends_on"
    for (name,s) in ← specs v key do
      if key == "dependencies" && (optional.lookup name).isSome then continue
      guard (!out.any fun (r : Request) => r.name == name)
      let accepts ← selector s
      out := Request.mk path top name kind accepts :: out
  return out

/-- Workspaces contribute an application at the target. The root link
    redirects lookup without introducing another occurrence or an edge. -/
def model (v : Value) : Option Model := do
  guard (Npm.supportedVersion v && (field v "overrides").isNone)
  let some (.obj fs) := field v "packages" | none
  let some (.obj root) := fs.lookup "" | none
  let patterns ← workspaces (.obj root)
  let mut nodes := []
  let mut links := []
  let mut reqs := []
  for (path, recd) in fs do
    let .obj fields := recd | none
    guard (["inBundle","patched","overrides"].all fun key => (field recd key).isNone)
    guard (path.isEmpty || (field recd "workspaces").isNone)
    if let some l := field recd "link" then
      let .literal "true" := l | none
      guard (fields.length == 2)
      let target ← text recd "resolved"
      guard (workspace patterns target)
      links := (path,target) :: links
    else
      let top := path.isEmpty || workspace patterns path
      if !path.isEmpty then nodes := (← node patterns path recd) :: nodes
      reqs := (← requests path top recd) ++ reqs
  let mut slots := []
  for n in nodes do
    if n.app then
      let slot := child "" n.name
      guard (links.lookup slot == some n.path)
      slots := (slot,n) :: slots
    else
      let base := (n.path.splitOn "/").takeWhile (· != "node_modules")
      guard (base.isEmpty || (fs.lookup (String.intercalate "/" base)).isSome)
      slots := (n.path,n) :: slots
  guard (links.length == (nodes.filter (·.app)).length)
  return ⟨nodes,slots,reqs⟩

def view (m : Model) : LockGraph.View :=
  { mgr := "npm", root := Npm.pointer "", rows := m.nodes.map Node.row,
    apps := (m.nodes.filter (·.app)).map (·.row.pointer) }

def verify (b j : ByteArray) (src : Source) : Except Npm.Error (Nat × Nat) :=
  match Native.parse b with
  | .error code => .error (.invalid code)
  | .ok v =>
    match model v with
    | none => .error (Npm.rejected v)
    | some m =>
      match Native.parse j with
      | .error code => .error (.invalid code)
      | .ok doc => LockGraph.inspect (expected m) src (view m) doc

end NpmGraph
