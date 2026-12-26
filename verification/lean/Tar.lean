import TarSpec

namespace Tar

def recordAt (b : ByteArray) (i : Nat) : Check Header :=
  match headerAt b i with
  | .error e => .error e
  | .ok h =>
    let stop := blockEnd i h.size
    if stop ≤ b.size ∧ zeros b (i+512+h.size) stop = true then .ok h else .error .invalid

def step (b : ByteArray) (i : Nat) : Check Member :=
  match recordAt b i with
  | .error e => .error e
  | .ok h =>
    if h.tag = 120 then
      if h.size ≤ 16384 then
        match extensions (b.extract (i+512) (i+512+h.size)) with
        | .error e => .error e
        | .ok o =>
          let j := blockEnd i h.size
          match recordAt b j with
          | .error e => .error e
          | .ok actual => member i j o actual
      else .error .limit
    else member i i {} h

def scan (b : ByteArray) (i : Nat) (acc : List Member) : Nat → Check (List Member)
  | 0 => .error .limit
  | fuel+1 =>
    if zeros b i (i+512) then
      if i+1024 ≤ b.size ∧ b.size % 512 = 0 ∧ zeros b i b.size = true then .ok acc.reverse
      else .error .invalid
    else
      match step b i with
      | .error e => .error e
      | .ok m => scan b m.next (m::acc) fuel

def inventory (b : ByteArray) (limit : Nat) := scan b 0 [] (limit+1)
end Tar
