import JsonGrammar
import Checker

namespace Native

/-- Reuse common field names and enum values without retaining arbitrary input in a global pool. -/
private def names : Std.HashSet String := Std.HashSet.ofList
  ["id", "kind", "name", "version", "context", "platform", "evidence", "collector",
   "inputPath", "inputDigest", "method", "line", "from", "to", "condition", "sourcePackage",
   "package", "dpkg-status", "installed-database", "status=installed", "root", "installed"]

def share (s : String) := names.getD s s

theorem share_eq (s : String) : share s = s := by
  unfold share
  by_cases h : s ∈ names
  · rw [Std.HashSet.getD_eq_getD_get?, Std.HashSet.get?_eq_some h]; rfl
  · exact Std.HashSet.getD_eq_fallback h

def startValue (r : Stack) : Token → Option State
  | .lbrace => some (.key r [] true)
  | .lbracket => some (.first r)
  | .str s => some (.done r (.str (share s)))
  | .num s => some (.done r (.num s))
  | .literal s => some (.done r (.literal s))
  | _ => none

def advance : State → Token → Option State
  | .value r, t => startValue r t
  | .first r, .rbracket => some (.done r (.arr []))
  | .first r, t => startValue (.items [] :: r) t
  | .key r [] true, .rbrace => some (.done r (.obj []))
  | .key r xs _, .str k => some (.colon r xs (share k))
  | .colon r xs k, .colon => some (.value (.member xs k :: r))
  | .done (.items xs :: r) v, .comma => some (.value (.items (v :: xs) :: r))
  | .done (.items xs :: r) v, .rbracket => some (.done r (.arr (v :: xs).reverse))
  | .done (.member xs k :: r) v, .comma => some (.key r ((k,v) :: xs) false)
  | .done (.member xs k :: r) v, .rbrace =>
    let fields := (k,v) :: xs
    if Dpkg.distinct {} (fields.map Prod.fst) then some (.done r (.obj fields.reverse)) else none
  | _, _ => none

def syntaxError (s : State) (t : Token) : String :=
  match s, t with
  | .done (.member _ _ :: _) _, .rbrace => "duplicate_key"
  | _, _ => "malformed_json"

def lexicalError (b : ByteArray) (i : Nat) : String :=
  if ["NaN", "Infinity", "-Infinity"].any (fun n => (keyword b i n).isSome)
  then "non_json_number" else "malformed_json"

def finish : State → Except String Value
  | .done [] v => .ok v
  | _ => .error "malformed_json"

def read (b : ByteArray) (i : Nat) (s : State) : Except String Value :=
  let pos := span b space i
  if pos = b.size then finish s
  else
    match token b pos with
    | none => .error (lexicalError b pos)
    | some (t,j) =>
      if i < j ∧ j ≤ b.size then
        match advance s t with
        | none => .error (syntaxError s t)
        | some u => read b j u
      else .error "malformed_json"
termination_by b.size - i
decreasing_by omega

def parse (b : ByteArray) := read b 0 (.value [])

end Native
