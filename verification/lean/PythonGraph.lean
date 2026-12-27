import PythonGraphSpec

namespace PythonGraph
open Native
open Dpkg (Source)

private def known (fs : Fields) (keys : List String) := fs.all fun f => keys.contains f.1

private def optionalText (v : Value) (k : String) : Option String := do
  if (field v k).isNone then return ""
  let s ← text v k
  guard (!s.isEmpty)
  return s

private def strings (v : Value) (k : String) : Option (List String) := do
  if (field v k).isNone then return []
  (← array v k).mapM fun x => do
    let .str s := x | none
    guard (!s.isEmpty)
    return s

private def object (v : Value) (k : String) : Option Fields := do
  if (field v k).isNone then return []
  let some (.obj fs) := field v k | none
  return fs

private def validName (s : String) :=
  s.toList.head?.any Char.isAlphanum && s.toList.getLast?.any Char.isAlphanum &&
    s.toList.all (fun c => c.isAlphanum || ['-','_','.'].contains c)

private def sourceKey (v : Value) : Option SourceKey := do
  let [(k,.str s)] ← object v "source" | none
  guard (["git","registry","url","virtual","editable","directory","path"].contains k && !s.isEmpty)
  return (k,s)

private def resolution (v : Value) (label : String) : Option String := do
  let ms ← strings v "resolution-markers"
  return if ms.isEmpty then "" else label ++ "=(" ++ String.intercalate " || " ms ++ ")"

private def optional (v : Value) : Option String :=
  match field v "optional" with
  | none | some (.literal "false") => some ""
  | some (.literal "true") => some "optional"
  | _ => none

private def poetryCondition (v : Value) : Option String := do
  let groups ← strings v "groups"
  let label := if groups.contains "main" || groups.isEmpty then "" else "group=" ++ String.intercalate "|" groups
  let markers ← match field v "markers" with
    | some (.obj fs) => do
      guard (!fs.isEmpty)
      let clauses ← (fs.mergeSort (fun a b => decide (a.1 ≤ b.1))).mapM fun (g,x) => do
        let .str s := x | none
        guard (!s.isEmpty)
        return "(group=" ++ g ++ " && (" ++ s ++ "))"
      pure ("(" ++ String.intercalate " || " clauses ++ ")")
    | _ => optionalText v "markers"
  return join [← optional v,label,markers]

private def node (mgr : Manager) (i : Nat) (fs : Fields) : Option Node := do
  let v := Value.obj fs
  let name ← text v "name"
  let version ← text v "version"
  guard (validName name && !version.isEmpty)
  let row : Npm.Row := ⟨"/package/" ++ toString i,name,version⟩
  if mgr == .poetry then
    guard (known fs ["name","version","description","python-versions","files","source","optional",
      "groups","markers","dependencies","extras","develop"] && (release version).isSome)
    return ⟨row,none,false,← poetryCondition v⟩
  guard (known fs ["name","version","source","marker","resolution-markers","dependencies",
    "optional-dependencies","dependency-groups","dev-dependencies","sdist","wheels","metadata",
    "metadata.requires-dev"])
  let src ← sourceKey v
  let app := ["editable","virtual"].contains src.1 && src.2 == "."
  return ⟨row,some src,app,join [← optionalText v "marker",← resolution v "resolution-package"]⟩

private def uvRequests (n : Node) (v : Value) (global : String) : Option (List Request) := do
  let mut out := []
  if n.app then
    out := [⟨"root","project",n.row.name,.project n.row.pointer,[],"",n.row.pointer⟩]
  let mut batches := []
  if let some ds := field v "dependencies" then batches := [("",ds)]
  for (k,label) in [("optional-dependencies","extra="),("dev-dependencies","group="),
                    ("dependency-groups","group=")] do
    for (g,ds) in ← object v k do
      batches := (label ++ g,ds) :: batches
  for (scope,x) in batches do
    let .arr ds := x | none
    for d in ds do
      let .obj fs := d | none
      guard (known fs ["name","version","source","marker","extra"])
      let name ← text d "name"
      guard (validName name)
      let pin ← optionalText d "version"
      let src ← if (field d "source").isSome then some <$> sourceKey d else pure none
      let sel := Selector.uv (if pin.isEmpty then none else some pin) src
      out := ⟨n.row.pointer,if n.app then "direct" else "depends_on",name,sel,
        [global,n.condition,← optionalText d "marker"],scope,"/packages/dependencies/" ++ name⟩ :: out
  return out

private def constraint (s : String) : Option Selector := do
  if s == "*" then return .poetry []
  let clauses ← (s.splitOn ",").mapM fun part => do
    let str := part.toSlice.trimAscii.copy
    let op := (["==","!=",">=","<=",">","<","=","^"].find? (str.startsWith ·)).getD ""
    let vs ← release (str.toSlice.drop op.length).trimAscii.copy
    guard (op != "^" || vs.length ≤ 3)
    return (if op == "" || op == "=" then "==" else op,vs)
  return .poetry clauses

private def poetryRequests (n : Node) (v : Value) : Option (List Request) := do
  let mut out := []
  for (name,decl) in ← object v "dependencies" do
    guard (validName name)
    let variants := match decl with | .arr vs => vs | _ => [decl]
    guard (!variants.isEmpty)
    for d in variants do
      let (version,cond) ← match d with
        | .str s => pure (s,"")
        | .obj fs => do
          guard (known fs ["version","optional","markers","extras"])
          pure (← text d "version",join [← optional d,← optionalText d "markers"])
        | _ => none
      out := ⟨n.row.pointer,"depends_on",name,← constraint version,
        [n.condition,cond],"","/package/dependencies/" ++ name⟩ :: out
  return out

def supportedVersion (mgr : Manager) (lock : PythonLock.Lock) : Bool :=
  match mgr with
  | .uv => match lock.top.lookup "version" with | some (.num "1") => true | _ => false
  | .poetry => text (.obj lock.metadata) "lock-version" == some "2.1"

def model (mgr : Manager) (lock : PythonLock.Lock) : Option Model := do
  if mgr == .uv then
    guard (!lock.packages.isEmpty && lock.metadata.isEmpty && lock.top.all fun (k,_) =>
      k.startsWith "options." || ["version","revision","requires-python","resolution-markers"].contains k)
  else
    guard (lock.top.all fun (k,_) => k.startsWith "extras." || k == "package")
    if let some x := lock.top.lookup "package" then
      let .arr [] := x | none
      guard lock.packages.isEmpty
    else guard (!lock.packages.isEmpty)
  let global ← resolution (.obj lock.top) "resolution"
  let mut nodes := []
  let mut requests := []
  for (fs,i) in lock.packages.zipIdx do
    let n ← node mgr i fs
    nodes := n :: nodes
    let rs ← if mgr == .uv then uvRequests n (.obj fs) global else poetryRequests n (.obj fs)
    requests := rs ++ requests
  guard ((nodes.filter (·.app)).length ≤ 1)
  return ⟨mgr,nodes,requests⟩

def accepts (r : Request) (n : Node) : Bool :=
  normalize r.name == normalize n.row.name &&
    match r.selector with
    | .project ptr => ptr == n.row.pointer
    | .uv v s => (v.isNone || v == some n.row.version) && (s.isNone || s == n.source)
    | .poetry cs => (release n.row.version).any fun vs => cs.all (satisfies vs)

def resolve (m : Model) (r : Request) :=
  let ns := m.nodes.filter (accepts r)
  (ns.filter fun n => ns.all (fun k => k.row.pointer == n.row.pointer)).map (arc m r)

def complete (m : Model) := m.requests.all fun r => !(resolve m r).isEmpty
def expected (m : Model) := OccurrenceGraph.expected m.requests (resolve m)
def check (m : Model) := OccurrenceGraph.check (expected m)

def verify (mgr : Manager) (b j : ByteArray) (src : Source) : Except Npm.Error (Nat × Nat) :=
  match PythonLock.decode b with
  | none => .error (.unsupported "lock_feature")
  | some lock =>
    if !supportedVersion mgr lock then .error (.unsupported "lockfile_version") else
    match model mgr lock with
    | none => .error (.unsupported "lock_record")
    | some m =>
      if !complete m then .error (.unsupported "lock_record") else
      match Native.parse j with
      | .error code => .error (.invalid code)
      | .ok doc =>
        if (field doc "sources").isSome || (field doc "root").isSome then .error (.unsupported "lock_feature")
        else LockGraph.inspect (expected m) src (view m) doc

end PythonGraph
