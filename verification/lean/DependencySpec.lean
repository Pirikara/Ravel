import OccurrenceGraph
import Projection

/- The graph profile reuses the installed inventory. IDs are labels supplied
   by the checked bijection. Only the database supplies relationship fields. -/
namespace Dependency
open Dpkg

structure Atom where
  name : String
  arch : String
  op : String
  version : String

structure Offer where
  name : String
  version : String
  id : String
  arch : String
  multi : String

structure Group where
  owner : Component
  kind : String
  line : Nat
  raw : String
  choices : List Atom

structure Model where
  offers : List Offer
  groups : List Group

/-- Rank the end of a nonnumeric segment between tilde and letters. -/
def rank : List Char → Nat
  | [] => 1
  | c :: _ => if c == '~' then 0 else if c.isDigit then 1
              else if c.isAlpha then c.toNat else c.toNat + 256

def number (cs : List Char) :=
  ((cs.takeWhile Char.isDigit).dropWhile (· == '0'))

/-- Each continuation consumes a character or a whole digit run.
    Significant lengths avoid integer conversion of large version parts. -/
def part : Nat → List Char → List Char → Ordering
  | 0, _, _ => .eq
  | fuel+1, xs, ys =>
    if rank xs != rank ys then compare (rank xs) (rank ys)
    else if rank xs != 1 then part fuel xs.tail ys.tail
    else if xs.isEmpty && ys.isEmpty then .eq
    else
      let a := number xs
      let b := number ys
      if a.length != b.length then compare a.length b.length
      else if a != b then compare a b
      else part fuel (xs.dropWhile Char.isDigit) (ys.dropWhile Char.isDigit)

def pieces (v : String) : Nat × String × String :=
  let e := v.takeWhile (· != ':')
  let body := if e == v then v else (v.drop (e.length+1))
  let revision := body.takeRightWhile (· != '-')
  let epoch := if e == v then 0 else (e.dropWhile (· == '0')).toNat?.getD 0
  if revision == body then (epoch, body, "0")
  else (epoch, (body.dropRight (revision.length+1)), revision)

def ordering (x y : String) : Ordering :=
  let (a,b,c) := pieces x
  let (d,e,f) := pieces y
  let fuel := x.length + y.length + 3
  if a != d then compare a d else
    match part fuel b.toList e.toList with
    | .eq => part fuel c.toList f.toList
    | other => other

def meets (a : Atom) (v : String) : Bool :=
  if a.op.isEmpty then true else if v.isEmpty then false else
    let ord := ordering v a.version
    match a.op with
    | "<<" => ord == .lt
    | "<=" => ord != .gt
    | "=" => ord == .eq
    | ">=" => ord != .lt
    | ">>" => ord == .gt
    | _ => false

/-- "all" does not tell us the host's native architecture. -/
inductive Eligibility where
  | definite | possible | excluded
  deriving DecidableEq

def eligible (source request : String) (o : Offer) : Eligibility :=
  if request == "any" then if o.multi == "allowed" then .definite else .excluded
  else if request.isEmpty && o.multi == "foreign" then .definite
  else
    let arch := if request.isEmpty then source else request
    if arch == o.arch then .definite
    else if arch == "all" || o.arch == "all" then .possible
    else .excluded

def Fits (g : Group) (a : Atom) (o : Offer) : Prop :=
  a ∈ g.choices ∧ a.name = o.name ∧ meets a o.version ∧
    eligible g.owner.platform a.arch o ≠ .excluded

def Conditional (m : Model) (g : Group) (id : String) : Prop :=
  ∃ o ∈ m.offers, ∃ a, Fits g a o ∧
    (o.id ≠ id ∨ eligible g.owner.platform a.arch o = .possible)

/-- A dependency always carries the declaring field's full evidence. -/
abbrev Arc := OccurrenceGraph.Arc String Evidence

def arc (g : Group) (id : String) (conditional : Bool) : Arc :=
  ⟨g.owner.id, id, g.kind, if conditional then "alternative=" ++ g.raw else "",
   { g.owner.evidence with line := g.line }⟩

/-- A package ID may satisfy several alternatives, or several occurrences of
    one field may imply the same edge. Each distinct fact appears once. -/
def Entails (m : Model) (g : Group) (e : Arc) : Prop :=
  ∃ o ∈ m.offers, (∃ a, Fits g a o) ∧
    ∃ b, (b = true ↔ Conditional m g o.id) ∧ e = arc g o.id b

def Required (m : Model) := OccurrenceGraph.Required m.groups (Entails m)
def Exact (m : Model) := OccurrenceGraph.Exact (Required m)

end Dependency
