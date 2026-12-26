import TarSpec

namespace ImageFS
open Std

/-- Leaf first. Ancestors are tails, never byte prefixes of a filename. -/
abbrev Path := List String

structure Payload where
  layer : Nat
  header : Nat
  deriving Repr, DecidableEq

inductive Node where
  | directory
  | file (data : Payload)
  | hard (link : String) (data : Payload)
  | symbolic (link : String)
  deriving Repr

abbrev Tree := HashMap Path Node

structure Layer where
  writes : Tree := {}
  removed : HashSet Path := {}
  opaqueDirs : HashSet Path := {}
  directories : HashSet Path := {}

/-- A removed root includes itself. Opacity and non-directory writes
    affect only strict descendants. Same-layer writes always have priority. -/
def Cut (l : Layer) (p : Path) : Prop :=
  p ∈ l.opaqueDirs ∨ ∃ n, l.writes[p]? = some n ∧ n ≠ .directory

inductive Hidden (l : Layer) : Path → Prop where
  | removed {p} : p ∈ l.removed → Hidden l p
  | child {p x} : Cut l p → Hidden l (x :: p)
  | deeper {p x} : Hidden l p → Hidden l (x :: p)

/-- Query the newest layer first. The implementation instead accumulates
    whole directory trees from the base up. -/
inductive Visible (p : Path) (n : Node) : List Layer → Prop where
  | here {l ls} : l.writes[p]? = some n → Visible p n (l :: ls)
  | earlier {l ls} : l.writes[p]? = none → ¬ Hidden l p →
      Visible p n ls → Visible p n (l :: ls)

structure Walk where
  parent : Path
  rest : List String
  hops : Nat
  deriving Repr

inductive Move where
  | found (p : Path)
  | more (w : Walk)
  | missing
  | limit

/-- Resolve one path component at a time in the image namespace. A file
    followed by slash, dot or dot-dot is not a traversable directory. -/
def move (fs : Tree) (w : Walk) : Move :=
  match w.rest with
  | [] => .found w.parent
  | "" :: xs | "." :: xs => .more {w with rest := xs}
  | ".." :: xs => .more ⟨w.parent.drop 1, xs, w.hops⟩
  | name :: xs =>
    let p := name :: w.parent
    match fs[p]? with
    | none => .missing
    | some .directory => .more ⟨p, xs, w.hops⟩
    | some (.symbolic dest) =>
      if w.hops = 0 then .limit
      else .more ⟨if dest.startsWith "/" then [] else w.parent,
                  dest.splitOn "/" ++ xs, w.hops-1⟩
    | some _ => if xs.isEmpty then .found p else .missing

inductive Reaches (fs : Tree) : Walk → Path → Prop where
  | hit {w p} : move fs w = .found p → Reaches fs w p
  | next {w v p} : move fs w = .more v → Reaches fs v p → Reaches fs w p

/-- A hard link keeps the payload of a preceding regular file in its own
    layer, even if a subsequent layer replaces the original name. -/
inductive Bound (t : Tree) (target : Path) : Payload → Prop where
  | file {d} : t[target]? = some (.file d) → Bound t target d
  | hard {s d} : t[target]? = some (.hard s d) → Bound t target d

end ImageFS
