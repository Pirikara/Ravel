import NativeSpec

/- The lock is authoritative for logical placements only. No external
   manifests, filesystem walk or resolution occurs in this profile. -/
namespace Npm
open Native
open Dpkg (Source)

structure Row where
  pointer : String
  name : String
  version : String
  deriving DecidableEq

abbrev Entry := String × Value
abbrev Occurrence := String × Row

def part (s : String) : Bool :=
  let initial := fun c : Char => c.isLower || c.isDigit
  !s.isEmpty && initial s.front && s.all (fun c => initial c || "._~-".contains c)

def triple (s : String) : Bool :=
  let ns := s.splitOn "."
  ns.length == 3 && ns.all fun n =>
    !n.isEmpty && (n == "0" || n.front != '0') && n.all Char.isDigit

/-- Same whitespace set as the independent Python oracle. -/
def white (c : Char) : Bool :=
  let n := c.toNat
  (9 ≤ n && n ≤ 13) || (28 ≤ n && n ≤ 32) || (8192 ≤ n && n ≤ 8202) ||
    [133,160,5760,8232,8233,8239,8287,12288].contains n

def tarball (s : String) : Bool :=
  let rest := s.drop 8
  let path := rest.dropWhile (· != '/')
  s.startsWith "https://" && !s.any white && !rest.startsWith "/" &&
    path.length > 5 && path.endsWith ".tgz"

def groups := ["dependencies", "optionalDependencies", "devDependencies", "peerDependencies"]

def declarations (record : Value) (allowed : String → Bool) : Bool :=
  groups.all fun key =>
    match field record key with
    | none => true
    | some (.obj fs) => fs.all fun
      | (_, .str selector) => allowed selector
      | _ => false
    | _ => false

/-- Local directories and tarballs may have no protocol or slash. -/
def ordinarySelector (s : String) : Bool :=
  let t := s.toSlice.trimAscii.copy
  let lower := t.toLower
  !t.contains ':' && !t.contains '/' && !t.contains '\\' &&
    !t.startsWith "git@" && !t.startsWith "." &&
    ![".tgz", ".tar", ".tar.gz"].any (fun suffix => lower.endsWith suffix)

def ordinary (v : Value) : Bool :=
  ["link", "workspaces", "patched", "inBundle"].all (fun k => (field v k).isNone) &&
    declarations v ordinarySelector

def resolution (v : Value) : Bool :=
  match field v "resolved" with
  | none => true
  | some (.str s) => tarball s
  | _ => false

def pointer (key : String) := "/packages/" ++ ((key.replace "~" "~0").replace "/" "~1")

/-- A path is a nonempty sequence of ordinary or scoped placements.
    The terminal step alone determines the package's name. -/
inductive PathAt : List String → String → Prop where
  | plain : part a → PathAt ["node_modules", a] a
  | scoped : scope.front = '@' → part (scope.drop 1) → part a →
      PathAt ["node_modules", scope, a] (scope ++ "/" ++ a)
  | under : part a → PathAt rest name → PathAt ("node_modules" :: a :: rest) name
  | underScope : scope.front = '@' → part (scope.drop 1) → part a →
      PathAt rest name → PathAt ("node_modules" :: scope :: a :: rest) name

def RecordAt (kv : Entry) (r : Row) : Prop :=
  PathAt (kv.1.splitOn "/") r.name ∧ r.pointer = pointer kv.1 ∧
  field kv.2 "version" = some (.str r.version) ∧ triple r.version ∧
  (field kv.2 "name" = none ∨ field kv.2 "name" = some (.str r.name)) ∧ resolution kv.2

def Pairs (rel : α → β → Prop) : List α → List β → Prop
  | [], [] => True
  | a :: as, b :: bs => rel a b ∧ Pairs rel as bs
  | _, _ => False

def Inventory (v : Value) (rows : List Row) : Prop :=
  (field v "lockfileVersion" = some (.num "2") ∨ field v "lockfileVersion" = some (.num "3")) ∧
  ∃ fs root, field v "packages" = some (.obj fs) ∧ fs.lookup "" = some (.obj root) ∧
    (∀ kv ∈ fs, ordinary kv.2) ∧ Pairs RecordAt (fs.filter (·.1 != "")) rows

def BoundFor (mgr : String) (v : Value) (src : Source) : Prop :=
  field v "schemaVersion" = some (.str "0.1") ∧ field v "source" = some (.str src.path) ∧
  (∃ c, field v "coverage" = some c ∧ field c "manager" = some (.str mgr)) ∧
  ∃ fs, field v "inputSnapshots" = some (.arr [.obj fs]) ∧ fs.length = 3 ∧
    field (.obj fs) "kind" = some (.str (mgr ++ "-lock-file")) ∧
    field (.obj fs) "path" = some (.str src.path) ∧
    field (.obj fs) "digest" = some (.str src.digest)

abbrev Bound := BoundFor "npm"

def EvidenceFor (collector : String) (lineOf : String → Nat) (src : Source) (v : Value) (p : String) : Prop :=
  ∃ fs, field v "evidence" = some (.arr [.obj fs]) ∧ fs.length = 6 ∧
    field (.obj fs) "collector" = some (.str collector) ∧
    field (.obj fs) "method" = some (.str "lockfile-analysis") ∧
    field (.obj fs) "inputPath" = some (.str src.path) ∧
    field (.obj fs) "inputDigest" = some (.str src.digest) ∧
    field (.obj fs) "pointer" = some (.str p) ∧
    (field (.obj fs) "line" = some (.num (toString (lineOf p))) ∨
      (lineOf p = 0 ∧ field (.obj fs) "line" = some (.num "-0")))

abbrev EvidenceAt := EvidenceFor "npm-lock" (fun _ => 0)

def ComponentAt (src : Source) (v : Value) (o : Occurrence) : Prop :=
  field v "id" = some (.str o.1) ∧ o.1 ≠ "" ∧ o.1 ≠ "root" ∧
  field v "kind" = some (.str "package") ∧
  field v "name" = some (.str o.2.name) ∧ field v "version" = some (.str o.2.version) ∧
  EvidenceAt src v o.2.pointer

def CorrectDocument (lock subject : ByteArray) (src : Source) (n : Nat) : Prop :=
  ∃ v rows doc cs os, Document lock v ∧ Inventory v rows ∧ Document subject doc ∧
    Bound doc src ∧ field doc "components" = some (.arr cs) ∧
    Pairs (ComponentAt src) cs os ∧ (os.map Prod.fst).Nodup ∧
    (os.map Prod.snd).Perm rows ∧ rows.length = n

end Npm
