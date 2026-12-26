import Std

/- The lexical predicates and relational grammar are independent of the scanner.
   Offsets are byte offsets. Only line numbers are one-based. -/
namespace Dpkg

structure Row where
  name : String
  version : String
  arch : String
  line : Nat
  deriving Repr, DecidableEq

def sourceLimit := 128 * 1024 * 1024
def lineLimit := 2 * 1024 * 1024
def stanzaLimit := 200000

/-- A physical line stops at the *first* LF or at the end of the input. -/
structure Span (b : ByteArray) (i j : Nat) : Prop where
  starts : i ≤ j
  ends : j ≤ b.size
  body : ∀ k, i ≤ k → (h : k < j) → b[k]'(by omega) ≠ 10
  stop : ∀ h : j < b.size, b[j]'h = 10

def after (b : ByteArray) (j : Nat) := if j < b.size then j+1 else j

def decode (b : ByteArray) (i j : Nat) : Option String := do
  let crlf := j < b.size && i < j && b[j-1]? == some 13
  let s ← String.fromUTF8? (b.extract i (if crlf then j-1 else j))
  guard (!(i == 0 && s.startsWith "\uFEFF") && !s.contains '\r' && !s.contains '\x00')
  return s

def hspace (c : Char) := c == ' ' || c == '\t'
def blank (s : String) := s.all hspace
def indent (s : String) := hspace s.front
def lowerDigit (c : Char) := c.isLower || c.isDigit

def validName (s : String) := s.length ≥ 2 && lowerDigit s.front &&
  s.all (fun c => lowerDigit c || "+.-".contains c)

def validArch (s : String) := lowerDigit s.front && s.all (fun c => lowerDigit c || c == '-')

inductive VersionStatus where
  | invalid
  | unsupported
  | valid
  deriving DecidableEq

/-- Split the epoch at the first colon, then the revision at the last dash.
    Keep warning-only spellings outside the verified subset. -/
def versionStatus (v : String) : VersionStatus := Id.run do
  let epoch := v.takeWhile (· != ':')
  let hasEpoch := epoch != v
  if hasEpoch then
    if epoch.isEmpty || !epoch.all Char.isDigit then return .invalid
    -- Bound the significant digits before converting a potentially long field.
    let digits := epoch.dropWhile (· == '0')
    if digits.length > 10 || digits.toNat?.getD 0 > 2147483647 then return .invalid
  let rest := if hasEpoch then v.drop (epoch.length+1) else v
  if rest.isEmpty || rest.any hspace then return .invalid
  let rev := rest.takeRightWhile (· != '-')
  let plain := fun (c : Char) => c.isAlphanum || ".+~".contains c
  -- Only the last hyphen separates a revision. In "--1" the upstream
  -- is "-" (a warning), whereas in "-1" it is empty (a parse error).
  if rev.isEmpty || (rest.front == '-' && rest == "-" ++ rev) then return .invalid
  if rev != rest && !rev.all plain then return .unsupported
  if !rest.front.isDigit || !rest.all (fun c => plain c || c == '-' || (hasEpoch && c == ':')) then
    return .unsupported
  return .valid

def validVersion (v : String) := decide (versionStatus v = .valid)

abbrev Fields := Std.HashMap String String

def header (s : String) : Option (String × String) := do
  let key := s.takeWhile (· != ':')
  guard (!key.isEmpty && key != s && key.front != '#' && key.front != '-' &&
    key.all (fun c => '!' ≤ c && c ≤ '~'))
  let value := (s.drop (key.length+1)).dropWhile hspace |>.dropRightWhile hspace
  return (key.toLower, value)

def continuable : Option String → Bool
  | none => false
  | some key => !["package", "architecture", "version", "status"].contains key

def words (s : String) := (s.splitToList hspace).filter (!·.isEmpty)
def selections := ["unknown", "install", "hold", "deinstall", "purge"]
def flags := ["ok", "reinstreq"]
def absent := ["not-installed", "config-files", "half-installed", "unpacked",
               "half-configured", "triggers-awaited", "triggers-pending"]

structure State where
  fields : Fields := {}
  lastKey : Option String := none
  firstLine : Nat := 0
  count : Nat := 0
  keys : Std.HashSet (String × String) := {}

def State.addField (s : State) (n : Nat) (entry : String × String) : State :=
  { s with fields := s.fields.insert entry.1 entry.2, lastKey := some entry.1,
           firstLine := if s.lastKey.isNone then n else s.firstLine }

def State.clear (s : State) : State := { count := s.count+1, keys := s.keys }
def State.record (s : State) (r : Row) : State :=
  { s.clear with keys := s.keys.insert (r.name, r.arch) }

def triggerPresent (fs : Fields) (state : String) : Bool :=
  if state == "triggers-awaited" || state == "triggers-pending" then
    !(fs[state]?.getD "").isEmpty
  else true

def Status (fs : Fields) (current : String) : Prop :=
  ∃ text a b, fs["status"]? = some text ∧ words text = [a,b,current] ∧
    a ∈ selections ∧ b ∈ flags ∧ triggerPresent fs current

def Identity (s : State) (r : Row) : Prop :=
  s.fields["package"]? = some r.name ∧ s.fields["version"]? = some r.version ∧
  s.fields["architecture"]? = some r.arch ∧ r.line = s.firstLine ∧
  validName r.name ∧ validVersion r.version ∧ validArch r.arch ∧
  (r.name, r.arch) ∉ s.keys

/-- Exactly one row for an installed stanza. No rule for a malformed stanza. -/
inductive Close (s : State) : State → Option Row → Prop where
  | gap : s.lastKey = none → Close s s none
  | skip (w) : s.lastKey ≠ none → s.count < stanzaLimit →
      Status s.fields w → w ∈ absent → Close s s.clear none
  | keep (r) : s.lastKey ≠ none → s.count < stanzaLimit →
      Status s.fields "installed" → Identity s r → Close s (s.record r) (some r)

inductive Line (s : State) (n : Nat) (text : String) : State → Option Row → Prop where
  | separator {t r} : blank text → Close s t r → Line s n text t r
  | continuation : ¬blank text → indent text → continuable s.lastKey → Line s n text s none
  | field (f) : ¬blank text → ¬indent text → header text = some f →
      s.fields[f.1]? = none → Line s n text (s.addField n f) none

/-- Rows are in source order, with multiplicity. A derivation cannot end on a prefix. -/
inductive Reads (b : ByteArray) : Nat → Nat → State → List Row → Prop where
  | eof {n s t r} : Close s t r → t.count > 0 → Reads b b.size n s r.toList
  | next {i j n s t text r tail} : i < b.size → Span b i j →
      after b j - i < lineLimit → decode b i j = some text →
      Line s n text t r → Reads b (after b j) (n+1) t tail →
      Reads b i n s (r.toList ++ tail)

def Inventory (b : ByteArray) (rows : List Row) : Prop :=
  b.size ≤ sourceLimit ∧ Reads b 0 1 {} rows

end Dpkg
