import Spec

namespace Dpkg

inductive Failure where
  | invalid (line : Nat)
  | unsupportedVersion (line : Nat)
  | limit (line : Nat)
  deriving Repr

abbrev Result := Except Failure
abbrev Step := State × Option Row

def statusWord (fs : Fields) : Option String :=
  match fs["status"]? with
  | none => none
  | some value =>
    match words value with
    | [a,b,c] => if a ∈ selections ∧ b ∈ flags ∧ triggerPresent fs c then some c else none
    | _ => none

def identityRow (s : State) : Option Row :=
  match s.fields["package"]?, s.fields["version"]?, s.fields["architecture"]? with
  | some name, some version, some arch =>
    if validName name && validVersion version && validArch arch &&
       !s.keys.contains (name, arch) then
      some ⟨name, version, arch, s.firstLine⟩
    else none
  | _, _, _ => none

def close (s : State) : Result Step :=
  if s.lastKey = none then .ok (s, none)
  else if s.count < stanzaLimit then
    match statusWord s.fields with
    | some w =>
      if w = "installed" then
        match identityRow s with
        | some r => .ok (s.record r, some r)
        | none =>
          let reason := if versionStatus (s.fields["version"]?.getD "") = .unsupported then
            Failure.unsupportedVersion s.firstLine else .invalid s.firstLine
          .error reason
      else if w ∈ absent then .ok (s.clear, none)
      else .error (.invalid s.firstLine)
    | none => .error (.invalid s.firstLine)
  else .error (.limit s.firstLine)

def step (s : State) (n : Nat) (text : String) : Result Step :=
  if blank text then close s
  else if indent text then
    if continuable s.lastKey then .ok (s, none) else .error (.invalid n)
  else
    match header text with
    | some f => if s.fields[f.1]? = none then .ok (s.addField n f, none)
                else .error (.invalid n)
    | none => .error (.invalid n)

/-- Linear byte scan. The returned offset comes with a proof of minimality. -/
def seek (b : ByteArray) (i : Nat) (hi : i ≤ b.size) : {j // Span b i j} :=
  if h : i < b.size then
    if lf : b[i] = 10 then
      ⟨i, Nat.le_refl i, hi, by intros; omega, by intro; exact lf⟩
    else
      let ⟨j, span⟩ := seek b (i+1) h
      ⟨j, by
        refine ⟨Nat.le_trans (Nat.le_succ _) span.starts, span.ends, ?_, span.stop⟩
        intro k hk hkj
        by_cases eq : i = k
        · subst k; exact lf
        · exact span.body k (by omega) hkj⟩
  else
    ⟨i, Nat.le_refl i, hi, by intros; omega, by intros; omega⟩
termination_by b.size - i

theorem Span.progress {b : ByteArray} {i j} (sp : Span b i j) (h : i < b.size) :
    i < after b j ∧ after b j ≤ b.size := by
  have := sp.starts
  have := sp.ends
  unfold after
  split <;> omega

def push (acc : List Row) : Option Row → List Row
  | none => acc
  | some r => r :: acc

def run (b : ByteArray) (i n : Nat) (s : State) (acc : List Row) : Result (List Row) :=
  if h : i < b.size then
    let ⟨j, _sp⟩ := seek b i (Nat.le_of_lt h)
    if after b j - i < lineLimit then
      match decode b i j with
      | none => .error (.invalid n)
      | some text =>
        match step s n text with
        | .error e => .error e
        | .ok (t,r) => run b (after b j) (n+1) t (push acc r)
    else .error (.limit n)
  else
    match close s with
    | .error e => .error e
    | .ok (t,r) =>
      if t.count > 0 then .ok (push acc r).reverse else .error (.invalid n)
termination_by b.size - i
decreasing_by
  have := _sp.progress h
  omega

def parse (b : ByteArray) : Result (List Row) :=
  if b.size ≤ sourceLimit then run b 0 1 {} [] else .error (.limit 0)

end Dpkg
