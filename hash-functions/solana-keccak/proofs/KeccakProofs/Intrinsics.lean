import KeccakProofs.Spec

/-!
# The vector instructions the round functions use, on one lane

Every instruction below acts on each 64-bit lane of its operands independently, so a round built
from them permutes each state in a register on its own: its effect on a register of `k` states is
its effect on one lane, `k` times. These definitions give that effect on one lane, following the
Arm and Intel reference descriptions. They are assumptions of the proofs: nothing here checks
them against a processor.

The names are those of the Rust intrinsics, so that the round functions translate word for word.
Immediate operands, which Rust writes as const generics, come first.
-/

namespace Keccak.Intrinsics

open Keccak.Spec (Lane)

/-! ## AArch64, Armv8.2 SHA-3 extension -/

/-- `EOR`: exclusive or. -/
def veorq_u64 (a b : Lane) : Lane := a ^^^ b

/-- `EOR3`: three-way exclusive or. -/
def veor3q_u64 (a b c : Lane) : Lane := a ^^^ b ^^^ c

/-- `RAX1`: `a ⊕ rol(b, 1)`. -/
def vrax1q_u64 (a b : Lane) : Lane := a ^^^ b.rotateLeft 1

/-- `XAR`: `ror(a ⊕ b, imm)`. -/
def vxarq_u64 (imm : Nat) (a b : Lane) : Lane := (a ^^^ b).rotateRight imm

/-- `BCAX`: `a ⊕ (b ∧ ¬c)`. -/
def vbcaxq_u64 (a b c : Lane) : Lane := a ^^^ (b &&& ~~~c)

/-! ## x86-64, AVX2 -/

/-- `VPXOR`. -/
def _mm256_xor_si256 (a b : Lane) : Lane := a ^^^ b

/-- `VPOR`. -/
def _mm256_or_si256 (a b : Lane) : Lane := a ||| b

/-- `VPANDN`: `¬a ∧ b`. The first operand is the one that is inverted. -/
def _mm256_andnot_si256 (a b : Lane) : Lane := ~~~a &&& b

/-- `VPSLLQ` by an immediate below 64. -/
def _mm256_slli_epi64 (imm : Nat) (a : Lane) : Lane := a <<< imm

/-- `VPSRLQ` by an immediate below 64. -/
def _mm256_srli_epi64 (imm : Nat) (a : Lane) : Lane := a >>> imm

/-! ## x86-64, AVX-512F and AVX-512VL -/

/-- `VPTERNLOGQ`: bit `i` of the result is bit `4 a[i] + 2 b[i] + c[i]` of the immediate. Written
as the disjunction, over the eight combinations of three bits, of those the immediate selects. -/
def ternarylogic (imm : Nat) (a b c : Lane) : Lane :=
  let pick (v : Lane) (bit : Bool) : Lane := if bit then v else ~~~v
  (List.range 8).foldl
    (fun acc k =>
      if imm.testBit k then acc ||| (pick a (k.testBit 2) &&& pick b (k.testBit 1) &&& pick c (k.testBit 0))
      else acc)
    0#64

/-- `VPXORQ`. -/
def _mm512_xor_si512 (a b : Lane) : Lane := a ^^^ b

/-- `VPROLQ`: rotation to the left by an immediate. -/
def _mm512_rol_epi64 (imm : Nat) (a : Lane) : Lane := a.rotateLeft imm

/-- `VPTERNLOGQ` on 512-bit registers. -/
def _mm512_ternarylogic_epi64 (imm : Nat) (a b c : Lane) : Lane := ternarylogic imm a b c

/-- `VPROLQ` on 256-bit registers. -/
def _mm256_rol_epi64 (imm : Nat) (a : Lane) : Lane := a.rotateLeft imm

/-- `VPTERNLOGQ` on 256-bit registers. -/
def _mm256_ternarylogic_epi64 (imm : Nat) (a b c : Lane) : Lane := ternarylogic imm a b c

end Keccak.Intrinsics
