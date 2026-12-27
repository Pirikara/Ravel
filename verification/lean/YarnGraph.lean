import YarnGraphSpec

namespace YarnGraph
open Native
open Dpkg (Source)

def validName (s : String) := match s.splitOn "/" with
  | [n] => Npm.part n
  | [scope,n] => scope.startsWith "@" && Npm.part (scope.drop 1) && Npm.part n
  | _ => false

def split (s : String) : Option (String × String) := do
  let head := if s.startsWith "@" then "@" else ""
  let name := head ++ (s.drop head.length).takeWhile (· != '@')
  let ref := s.drop (name.length + 1)
  guard (validName name && !ref.isEmpty)
  return (name,ref)

def workspace (ref : String) :=
  ref.startsWith "workspace:" && (ref == "workspace:." ||
    ((ref.drop 10).splitOn "/").all Npm.part)

/-- The profile requires an addressable key. Admit only plain HTTPS
    archive paths, conservatively excluding words that may cause the
    collector to emit a digest in place of a pointer. Decide this from
    the lock itself, never by trusting the candidate's choice of pointer. -/
def archive (ref : String) := Id.run do
  if !Npm.tarball ref then return false
  let host :: path := (ref.drop 8).splitOn "/" | return false
  if !host.all (fun c => c.isAlphanum || ".-".contains c) then return false
  return path.all fun part =>
    part.all (fun c => c.isAlphanum || "._~-".contains c) &&
      ["token","apikey","api_key","password"].all fun term =>
        (part.toLower.splitOn term).length == 1

def patch (ref : String) := Id.run do
  let [base,path] := ref.splitOn "#" | return false
  if !base.startsWith "patch:" then return false
  let some (_,ver) := split (base.drop 6) | return false
  let file := (path.splitOn "::").headD ""
  return ver.startsWith "npm%3A" && Npm.triple (ver.drop 6) &&
    (file.startsWith "./" || file.startsWith "../") && file.endsWith ".patch" &&
    file.all (fun c => c.isAlphanum || "._~/-".contains c)

def virtualRef (ref : String) := Id.run do
  let [context,base] := ref.splitOn "#" | return false
  return context.startsWith "virtual:" && context.length > 8 &&
    (context.drop 8).all Char.isAlphanum && base.startsWith "npm:" && Npm.triple (base.drop 4)

def supported (ref : String) :=
  (ref.startsWith "npm:" && ref.length > 4 && !(ref.drop 4).any (fun c => ":%".contains c)) ||
    workspace ref || ["workspace:*","workspace:^","workspace:~"].contains ref || archive ref || patch ref || virtualRef ref

def descriptor (locator name raw : String) : Option String := do
  guard (validName name)
  let ref := if raw.contains ':' then raw else "npm:" ++ raw
  guard (supported ref)
  let key := name ++ "@" ++ ref
  if !patch ref then return key
  guard ((ref.splitOn "::").length == 1)
  -- A relative patch is scoped to the requesting workspace.
  let some (_,path) := split locator | none
  guard (workspace path)
  let encoded := (((locator.replace "@" "%40").replace ":" "%3A").replace "/" "%2F")
  return key ++ "::locator=" ++ encoded

/-- Compare the source coordinate and parent binding. The patch hash is
    opaque here. Computing it would require the patch bytes. -/
def samePatch (name version sel ref : String) := Id.run do
  let [base,binding] := sel.splitOn "::" | return false
  let [resolved,params] := ref.splitOn "::" | return false
  if base != resolved || !base.startsWith ("patch:" ++ name ++ "@npm%3A" ++ version ++ "#") ||
     !binding.startsWith "locator=" || binding.length ≤ 8 then return false
  match params.splitOn "&" with
  | [v,hash,parent] => return v == "version=" ++ version && parent == binding && hash.startsWith "hash=" && hash.length > 5
  | [v,parent] => return v == "version=" ++ version && parent == binding
  | _ => return false

def agrees (name version ref requested sel : String) : Bool := Id.run do
  if patch ref then return requested == name && samePatch name version sel ref
  if archive ref || virtualRef ref then return requested == name && sel == ref
  if workspace ref && sel.startsWith "workspace:" then
    return requested == name && (sel == ref || ["workspace:*","workspace:^","workspace:~"].contains sel)
  if !sel.startsWith "npm:" then return false
  let spec := sel.drop 4
  if !spec.contains '@' then return requested == name
  let some (original,_) := split spec | return false
  return original == name

def fields (fs : Fields) (k : String) : Option Fields :=
  match fs.lookup k with
  | none => some []
  | some (.obj items) => some items
  | _ => none

def strings (items : Fields) := items.all fun
  | (_, .str _) => true
  | _ => false

def optionalNames (fs : Fields) : Option (List String) := do
  let mut names := []
  for (k,v) in ← fields fs "dependenciesMeta" do
    let .obj [("optional",.str flag)] := v | none
    guard (validName k && ["true","false"].contains flag)
    if flag == "true" then names := k :: names
  return names

def record (entry : YarnLock.Entry) : Option (Node × List Request) := do
  let fs := entry.fields
  let v := Value.obj fs
  let locator ← text v "resolution"
  let (name,ref) ← split locator
  let version ← text v "version"
  let localNode := workspace ref
  guard (supported ref && (!ref.startsWith "workspace:" || localNode))
  guard (text v "linkType" == some (if localNode then "soft" else "hard"))
  if localNode then guard (version == "0.0.0-use.local")
  else
    guard (Npm.triple version)
    if ref.startsWith "npm:" then guard (ref == "npm:" ++ version)
    if virtualRef ref then guard (ref.endsWith ("#npm:" ++ version))
  let descriptors := entry.key.splitOn ", "
  for d in descriptors do
    let (requested,sel) ← split d
    guard (supported sel && agrees name version ref requested sel)
  for (k,val) in fs do
    match k with
    | "dependencies" | "dependenciesMeta" => pure ()
    | "peerDependencies" | "bin" => guard (strings (← fields fs k))
    | "languageName" | "linkType" | "resolution" | "version" | "checksum" =>
      let .str _ := val | none
    | _ => none
  let ptr := "/" ++ escape entry.key
  let row : Npm.Row := ⟨ptr,name,if localNode then "" else version⟩
  let optional ← optionalNames fs
  let deps ← fields fs "dependencies"
  guard (optional.all fun k => (deps.lookup k).isSome)
  let requests ← deps.mapM fun (aliasName,val) => do
    let .str raw := val | none
    return Request.mk ptr (← descriptor locator aliasName raw) aliasName (optional.contains aliasName)
  return (⟨row,entry.line,descriptors,localNode,ref == "workspace:."⟩,requests)

def model (entries : List YarnLock.Entry) : Option Model := do
  let records ← (entries.filter (·.key != "__metadata")).mapM record
  let nodes := records.map Prod.fst
  let [root] := nodes.filter (·.root) | none
  let keys := nodes.flatMap (·.descriptors)
  guard (Dpkg.distinct {} keys)
  let requests := records.flatMap Prod.snd
  guard (requests.all fun r => keys.contains r.descriptor)
  return ⟨nodes,requests,root.row.pointer⟩

def resolve (m : Model) (r : Request) :=
  (m.nodes.filter (fun n => n.descriptors.contains r.descriptor)).map (arc m r)

def allEdges (m : Model) := OccurrenceGraph.expected m.requests (resolve m)

/-- Retire each reachable edge once. Every nonterminal pass strictly
    decreases the number of pending edges, even on cycles. -/
def walk : Nat → List Arc → List String → List String
  | 0, _, seen => seen
  | fuel+1, edges, seen =>
    let pending := edges.filter fun e => !seen.contains e.owner
    if pending.length == edges.length then seen else
    let ready := edges.filter fun e => seen.contains e.owner
    walk fuel pending (ready.map (·.target) ++ seen)

def live (m : Model) :=
  let edges := allEdges m
  walk edges.length edges (seeds m)

def expected (m : Model) (ps : List String) :=
  (allEdges m).filter fun e => ps.contains e.owner

def check (m : Model) (ps : List String) := OccurrenceGraph.check (expected m ps)

def supportedVersion (es : List YarnLock.Entry) :=
  es.any fun e => e.key == "__metadata" && strings e.fields &&
    ["8","10"].contains ((text (.obj e.fields) "version").getD "")

def verify (b j : ByteArray) (src : Source) : Except Npm.Error (Nat × Nat) :=
  match YarnLock.decode b with
  | none => .error (.unsupported "lock_feature")
  | some es =>
    if !supportedVersion es then .error (.unsupported "lockfile_version") else
    match model es with
    | none => .error (.unsupported "lock_record")
    | some m =>
      let ps := live m
      match Native.parse j with
      | .error code => .error (.invalid code)
      | .ok doc =>
        if (field doc "sources").isSome || (field doc "root").isSome then .error (.unsupported "lock_feature")
        else LockGraph.inspect (expected m ps) src (view m ps) doc

end YarnGraph
