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

def check (m : Model) (es : List Arc) : Bool :=
  let want := m.requests.filterMap (resolve m)
  decide es.Nodup && es.all (fun e => decide (e ∈ want)) && want.all (fun e => decide (e ∈ es))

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

def occurrence (src : Source) (m : Model) (c : Value) : Option Npm.Occurrence := do
  let id ← text c "id"
  let ptr ← Npm.evidence src c
  let app := m.nodes.any fun n => n.app && n.row.pointer == ptr
  guard (id != "" && id != "root" && text c "kind" == some (if app then "application" else "package"))
  return (id, ⟨ptr, ← text c "name", ← text c "version"⟩)

def placements (m : Model) (os : List Npm.Occurrence) :=
  Dpkg.distinct {} (os.map Prod.fst) &&
    Npm.sortRows (os.map Prod.snd) == Npm.sortRows (m.nodes.map Node.row)

def endpoint (os : List Npm.Occurrence) (id : String) : Option String :=
  if id == "root" then some (Npm.pointer "") else (os.lookup id).map Npm.Row.pointer

def edge (src : Source) (os : List Npm.Occurrence) (v : Value) : Option Arc := do
  let fromId ← text v "from"
  let toId ← text v "to"
  let ev ← field v "evidence"
  let ptr ← Npm.evidence src (.obj [("evidence",.arr [ev])])
  return ⟨← endpoint os fromId, ← endpoint os toId, ← text v "kind", ← condition v, ptr⟩

def inspect (src : Source) (m : Model) (doc : Value) : Except Npm.Error (Nat × Nat) :=
  if !Npm.bound doc src then .error (Npm.wrongHeader doc) else
  match array doc "components" with
  | none => .error (.mismatch "npm_components")
  | some cs =>
    match cs.mapM (occurrence src m) with
    | none => .error (.mismatch "npm_component_or_evidence")
    | some os =>
      if !placements m os then .error (.mismatch "npm_placements") else
      match array doc "edges" with
      | none => .error (.mismatch "dependency_edges")
      | some vs =>
        match vs.mapM (edge src os) with
        | none => .error (.mismatch "dependency_edges")
        | some es =>
          if check m es then .ok (os.length, es.length)
          else .error (.mismatch "dependency_edges")

def verify (b j : ByteArray) (src : Source) : Except Npm.Error (Nat × Nat) :=
  match Native.parse b with
  | .error code => .error (.invalid code)
  | .ok v =>
    match model v with
    | none => .error (Npm.rejected v)
    | some m =>
      match Native.parse j with
      | .error code => .error (.invalid code)
      | .ok doc => inspect src m doc

end NpmGraph
