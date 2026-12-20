/-!
# Keccak-f[1600] as specified in FIPS 202

A transcription of section 3 of FIPS 202 (SHA-3 Standard), for the lane size `w = 64`. Nothing here
is written with an implementation in mind: every step mapping is the formula of the standard, the
rotation offsets of `rho` are computed by the walk of Algorithm 2, and the round constants by the
linear feedback shift register of Algorithm 5.

This file is what the proofs are relative to, so it is what a reader has to check against the
standard.
-/

namespace Keccak.Spec

/-- A lane: the `w = 64` bits `A[x, y, 0..63]`, with bit `z` at bit `z` of the word. -/
abbrev Lane := BitVec 64

/-- A state array: lane `(x, y)` is stored at index `x + 5 y`, the order in which FIPS 202
(section 3.1.2) lays the lanes out in a string. -/
abbrev State := Fin 25 → Lane

/-- The lane `A[x, y]`, with both coordinates taken modulo 5. -/
def lane (a : State) (x y : Nat) : Lane :=
  a ⟨x % 5 + 5 * (y % 5), by omega⟩

/-- The state whose lane `(x, y)` is `f x y`. -/
def mk (f : Nat → Nat → Lane) : State :=
  fun i => f (i.val % 5) (i.val / 5)

/-- `theta` (Algorithm 1): `C[x] = A[x, 0] ⊕ … ⊕ A[x, 4]`,
`D[x] = C[x - 1] ⊕ rot(C[x + 1], 1)` and `A'[x, y] = A[x, y] ⊕ D[x]`. A rotation of a lane by one
towards higher `z` is what moves bit `z - 1` to bit `z`. -/
def theta (a : State) : State :=
  let c (x : Nat) : Lane := lane a x 0 ^^^ lane a x 1 ^^^ lane a x 2 ^^^ lane a x 3 ^^^ lane a x 4
  -- `x - 1` modulo 5 is `x + 4`.
  let d (x : Nat) : Lane := c (x + 4) ^^^ (c (x + 1)).rotateLeft 1
  mk fun x y => lane a x y ^^^ d x

/-- The walk of Algorithm 2: the position `(x, y)` reached after `t` steps from `(1, 0)`, each
step taking `(x, y)` to `(y, (2x + 3y) mod 5)`. -/
def rhoPosition : Nat → Nat × Nat
  | 0 => (1, 0)
  | t + 1 => let (x, y) := rhoPosition t; (y, (2 * x + 3 * y) % 5)

/-- The rotation offset of lane `(x, y)` in `rho` (Algorithm 2): `(t + 1)(t + 2) / 2` for the
step `t` of the walk that is at `(x, y)`, and 0 for the lane `(0, 0)`, which the walk never
reaches. -/
def rhoOffset (x y : Nat) : Nat :=
  (List.range 24).foldl (fun offset t => if rhoPosition t = (x, y) then (t + 1) * (t + 2) / 2 else offset) 0

/-- `rho` (Algorithm 2): every lane is rotated by its offset, modulo the lane size. -/
def rho (a : State) : State :=
  mk fun x y => (lane a x y).rotateLeft (rhoOffset x y % 64)

/-- `pi` (Algorithm 3): `A'[x, y] = A[(x + 3y) mod 5, x]`. -/
def pi (a : State) : State :=
  mk fun x y => lane a (x + 3 * y) x

/-- `chi` (Algorithm 4): `A'[x, y] = A[x, y] ⊕ ((A[x + 1, y] ⊕ 1) · A[x + 2, y])`. -/
def chi (a : State) : State :=
  mk fun x y => lane a x y ^^^ ((lane a (x + 1) y ^^^ BitVec.allOnes 64) &&& lane a (x + 2) y)

/-- One step of the shift register of Algorithm 5 on `R[0..7]`: `R = 0 || R`, then `R[8]` is
added to `R[0]`, `R[4]`, `R[5]` and `R[6]`, and `R` is truncated to eight bits. -/
def lfsrStep (r : List Bool) : List Bool :=
  let r := false :: r
  let r8 := r.getD 8 false
  (r.take 8).mapIdx fun i bit => if i = 0 ∨ i = 4 ∨ i = 5 ∨ i = 6 then bit ^^ r8 else bit

/-- `rc(t)` (Algorithm 5): bit 0 of the register after `t mod 255` steps from `10000000`. -/
def rc (t : Nat) : Bool :=
  (Nat.repeat lfsrStep (t % 255) [true, false, false, false, false, false, false, false]).getD 0 false

/-- The round constant of round `ir` (Algorithm 6): bit `2^j - 1` is `rc(j + 7 ir)` for `j` from
0 to 6, and the other bits are zero. -/
def roundConstant (ir : Nat) : Lane :=
  (List.range 7).foldl (fun acc j => acc ||| (if rc (j + 7 * ir) then 1#64 <<< (2 ^ j - 1) else 0#64)) 0#64

/-- `iota` (Algorithm 6) with the round constant given: it is added to the lane `(0, 0)`. -/
def iota (a : State) (constant : Lane) : State :=
  fun i => if i.val = 0 then a i ^^^ constant else a i

/-- A round with the round constant given: `iota(chi(pi(rho(theta(A)))))`. -/
def roundWith (a : State) (constant : Lane) : State :=
  iota (chi (pi (rho (theta a)))) constant

/-- `Rnd(A, ir)`. -/
def round (a : State) (ir : Nat) : State :=
  roundWith a (roundConstant ir)

/-- Keccak-f[1600] (Algorithm 7 with `nr = 24`): the rounds 0 to 23, in order. -/
def keccakF (a : State) : State :=
  (List.range 24).foldl round a

end Keccak.Spec
