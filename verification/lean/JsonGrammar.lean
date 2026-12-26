import JsonLex

/- A pushdown grammar over byte offsets. Retain every field and array
   element. Only null and boolean literals are indistinguishable to this
   profile, which never accepts either in a required string or number. -/
namespace Native

inductive Value where
  | str (s : String)
  | num (s : String)
  | literal
  | arr (items : List Value)
  | obj (fields : List (String × Value))

abbrev Fields := List (String × Value)
inductive Frame where
  | items (rev : List Value)
  | member (rev : Fields) (key : String)

abbrev Stack := List Frame
inductive State where
  | value (rest : Stack)
  | first (rest : Stack)
  | key (rest : Stack) (rev : Fields) (initial : Bool)
  | colon (rest : Stack) (rev : Fields) (name : String)
  | done (rest : Stack) (v : Value)

inductive Start (r : Stack) : Token → State → Prop where
  | str : Start r (.str s) (.done r (.str s))
  | num : Start r (.num s) (.done r (.num s))
  | literal : Start r .literal (.done r .literal)
  | array : Start r .lbracket (.first r)
  | object : Start r .lbrace (.key r [] true)

/-- Closing an object requires pairwise distinct decoded keys, even for
    metadata the inventory projection will not inspect. -/
inductive Move : State → Token → State → Prop where
  | value : Start r t s → Move (.value r) t s
  | first : Start (.items [] :: r) t s → Move (.first r) t s
  | emptyArray : Move (.first r) .rbracket (.done r (.arr []))
  | emptyObject : Move (.key r [] true) .rbrace (.done r (.obj []))
  | key : Move (.key r xs initial) (.str k) (.colon r xs k)
  | colon : Move (.colon r xs k) .colon (.value (.member xs k :: r))
  | item : Move (.done (.items xs :: r) v) .comma (.value (.items (v :: xs) :: r))
  | array : Move (.done (.items xs :: r) v) .rbracket (.done r (.arr (v :: xs).reverse))
  | member : Move (.done (.member xs k :: r) v) .comma (.key r ((k,v) :: xs) false)
  | object : (((k,v) :: xs).map Prod.fst).Nodup →
      Move (.done (.member xs k :: r) v) .rbrace (.done r (.obj ((k,v) :: xs).reverse))

/-- The first delimiter after a maximal run of unescaped UTF-8 either
    terminates the string or introduces one decoded scalar. -/
inductive Quoted (b : ByteArray) : Nat → String → String → Nat → Prop where
  | close : String.fromUTF8? (b.extract i (span b plain i)) = some text →
      byte b (span b plain i) = 34 →
      Quoted b i acc (acc ++ text) (span b plain i + 1)
  | next : String.fromUTF8? (b.extract i (span b plain i)) = some text →
      byte b (span b plain i) = 92 → escape b (span b plain i + 1) = some (c,k) →
      i < k → k ≤ b.size → Quoted b k ((acc ++ text).push c) out j →
      Quoted b i acc out j

def TokenAt (b : ByteArray) (i : Nat) (t : Token) (j : Nat) : Prop :=
  let x := byte b i
  if x = 34 then ∃ s, t = .str s ∧ Quoted b (i+1) "" s j
  else if x = 123 then t = .lbrace ∧ j = i+1
  else if x = 125 then t = .rbrace ∧ j = i+1
  else if x = 91 then t = .lbracket ∧ j = i+1
  else if x = 93 then t = .rbracket ∧ j = i+1
  else if x = 58 then t = .colon ∧ j = i+1
  else if x = 44 then t = .comma ∧ j = i+1
  else if x = 116 then keyword b i "true" = some (t,j)
  else if x = 102 then keyword b i "false" = some (t,j)
  else if x = 110 then keyword b i "null" = some (t,j)
  else number b i = some (t,j)

inductive Reads (b : ByteArray) : Nat → State → Value → Prop where
  | stop : span b space i = b.size → Reads b i (.done [] v) v
  | more : TokenAt b (span b space i) t j → i < j → j ≤ b.size →
      Move s t u → Reads b j u v → Reads b i s v

def Document (b : ByteArray) (v : Value) : Prop := Reads b 0 (.value []) v

end Native
