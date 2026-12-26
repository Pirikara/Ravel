import CorrelationSpec

namespace Correlation

def peers (s : Seen) (ps : List Pin) : List Pin :=
  ps.filter fun p => applicable s p && compatible s p &&
    ps.all fun q => !(applicable s q) || decide (rank s q ≤ rank s p)

def selected (s : Seen) (ps : List Pin) : List Pin :=
  let ys := peers s ps
  ys.filter fun p => ys.all fun q =>
    q.signature == p.signature && q.source == p.source && decide (p.file ≤ q.file)

def endpoint (xs : List (Seen × Pin)) (key : String) : Option Seen :=
  match xs.filter (fun x => x.2.proof == key) with
  | [(s, _)] => some s
  | _ => none

/-- Links in this profile are between siblings in a single npm lock. -/
def linked (xs : List (Seen × Pin)) (l : Link) : List Fact :=
  match endpoint xs l.src, endpoint xs l.dst with
  | some s, some t => if s.slot == t.slot then [] else [dependency s t l]
  | _, _ => []

def assignments (i : Input) := i.seen.flatMap fun s => (selected s i.pins).map (s, ·)

def expected (i : Input) : List Fact :=
  let xs := assignments i
  i.seen.map observation ++ i.seen.flatMap recorded ++
    xs.flatMap (fun x => attached x.1 x.2) ++ i.links.flatMap (linked xs)

def verify (i : Input) : Bool := decide (i.actual.Perm (expected i))

end Correlation
