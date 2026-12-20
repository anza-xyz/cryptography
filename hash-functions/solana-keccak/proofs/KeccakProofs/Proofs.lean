import Std.Tactic.BVDecide
import KeccakProofs.Generated.Neon
import KeccakProofs.Generated.X86
import KeccakProofs.Portable

namespace Keccak.Proofs

open Keccak.Spec

/-- The state array whose lanes are the first 25 elements of `l`. -/
def ofList (l : List Lane) : State := fun i => l.getD i.val 0

/-- The 25 lanes of a state array, in order. -/
def toList (a : State) : List Lane := (List.range 25).map fun i => a (Fin.ofNat 25 i)

theorem rhoOffset_table : ∀ x < 5, ∀ y < 5,
    rhoOffset x y % 64 = ((Keccak.Generated.Tables.ROT.getD x []).getD y 0) % 64 := by decide

/-- A rotation by an offset of the specification is the rotation the Rust table names. -/
theorem rotateLeft_rhoOffset (v : Lane) (x y : Nat) (hx : x < 5) (hy : y < 5) :
    v.rotateLeft (rhoOffset x y) = v.rotateLeft ((Keccak.Generated.Tables.ROT.getD x []).getD y 0) := by
  rw [← BitVec.rotateLeft_mod_eq_rotateLeft, rhoOffset_table x hx y hy, BitVec.rotateLeft_mod_eq_rotateLeft]

/-- The immediate of the AVX-512 rounds that takes the exclusive or of three lanes. -/
theorem ternarylogic_xor3 (a b c : Lane) : Keccak.Intrinsics.ternarylogic 0x96 a b c = a ^^^ b ^^^ c := by
  simp (decide := true) [Keccak.Intrinsics.ternarylogic, List.range, List.range.loop]
  bv_decide

/-- The immediate of the AVX-512 rounds that computes one lane of chi. -/
theorem ternarylogic_chi (a b c : Lane) :
    Keccak.Intrinsics.ternarylogic 0xD2 a b c = a ^^^ (~~~b &&& c) := by
  simp (decide := true) [Keccak.Intrinsics.ternarylogic, List.range, List.range.loop]
  bv_decide

/-- Unfolds the specification and the intrinsics, then decides what is left bit by bit. -/
macro "round_eq" defn:ident : tactic =>
  `(tactic| (
    simp [$defn:ident, Keccak.Intrinsics.veorq_u64, Keccak.Intrinsics.veor3q_u64,
      Keccak.Intrinsics.vrax1q_u64, Keccak.Intrinsics.vxarq_u64, Keccak.Intrinsics.vbcaxq_u64,
      Keccak.Intrinsics._mm256_xor_si256, Keccak.Intrinsics._mm256_or_si256,
      Keccak.Intrinsics._mm256_andnot_si256, Keccak.Intrinsics._mm256_slli_epi64,
      Keccak.Intrinsics._mm256_srli_epi64, ternarylogic_xor3, ternarylogic_chi,
      Keccak.Intrinsics._mm512_xor_si512, Keccak.Intrinsics._mm512_rol_epi64,
      Keccak.Intrinsics._mm512_ternarylogic_epi64, Keccak.Intrinsics._mm256_rol_epi64,
      Keccak.Intrinsics._mm256_ternarylogic_epi64, Keccak.Portable.five,
      toList, ofList, roundWith, iota, chi, pi, rho, theta, lane, mk, rotateLeft_rhoOffset,
      Keccak.Generated.Tables.ROT, List.range, List.range.loop]
    all_goals bv_decide))

set_option maxRecDepth 100000
set_option maxHeartbeats 4000000
set_option linter.unusedSimpArgs false

/-- The AArch64 SHA-3 round is the round of FIPS 202. -/
theorem neon_round (l : List Lane) (rc : Lane) :
    Keccak.Generated.Neon.keccak_round l rc = toList (roundWith (ofList l) rc) := by
  round_eq Keccak.Generated.Neon.keccak_round

/-- The AVX2 round is the round of FIPS 202. -/
theorem avx2_round (l : List Lane) (rc : Lane) :
    Keccak.Generated.X86.keccak_round_avx2 l rc = toList (roundWith (ofList l) rc) := by
  round_eq Keccak.Generated.X86.keccak_round_avx2

/-- The AVX-512 round is the round of FIPS 202. -/
theorem avx512_round (l : List Lane) (rc : Lane) :
    Keccak.Generated.X86.keccak_round_avx512 l rc = toList (roundWith (ofList l) rc) := by
  round_eq Keccak.Generated.X86.keccak_round_avx512

/-- The AVX-512VL round is the round of FIPS 202. -/
theorem avx512vl_round (l : List Lane) (rc : Lane) :
    Keccak.Generated.X86.keccak_round_avx512vl l rc = toList (roundWith (ofList l) rc) := by
  round_eq Keccak.Generated.X86.keccak_round_avx512vl

/-- Every round function of the generated sources is the round of FIPS 202: a round added to
them has to be proved here before this file builds again. -/
theorem generated_rounds :
    ∀ round ∈ Keccak.Generated.Neon.rounds ++ Keccak.Generated.X86.rounds,
      ∀ l rc, round l rc = toList (roundWith (ofList l) rc) := by
  intro round h
  simp only [Keccak.Generated.Neon.rounds, Keccak.Generated.X86.rounds, List.cons_append, List.nil_append,
    List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl | rfl | rfl
  · exact neon_round
  · exact avx2_round
  · exact avx512_round
  · exact avx512vl_round

theorem ofList_toList (a : State) : ofList (toList a) = a := by
  funext ⟨i, hi⟩
  simp [ofList, toList, hi, Fin.ofNat, Nat.mod_eq_of_lt hi]

/-- The portable round is the round of FIPS 202. It works on an array of 25 lanes in place, so
it is stated for the 25 lanes of a state array. -/
theorem portable_round (l : List Lane) (rc : Lane) :
    Keccak.Portable.round (toList (ofList l)) rc = toList (roundWith (ofList l) rc) := by
  round_eq Keccak.Portable.round

/-- The round constants of the Rust table are those of FIPS 202. -/
theorem round_constants : Keccak.Generated.Tables.RC = (List.range 24).map roundConstant := by
  decide

/-- Twenty-four rounds: a round function that is the round of FIPS 202, applied once for each
entry of the Rust table of round constants, is Keccak-f[1600]. -/
theorem permutation (round : List Lane → Lane → List Lane)
    (h : ∀ a rc, round (toList a) rc = toList (roundWith a rc)) (a : State) :
    Keccak.Generated.Tables.RC.foldl round (toList a) = toList (keccakF a) := by
  rw [round_constants, keccakF, List.foldl_map]
  generalize List.range 24 = rounds
  induction rounds generalizing a with
  | nil => rfl
  | cons ir rest ih => simp only [List.foldl_cons, h, ih, Keccak.Spec.round]

/-- The portable permutation, `for rc in RC { round(a, rc) }`, is Keccak-f[1600]. -/
theorem portable_permutation (a : State) :
    Keccak.Generated.Tables.RC.foldl Keccak.Portable.round (toList a) = toList (keccakF a) :=
  permutation _ (fun a rc => by simpa only [ofList_toList] using portable_round (toList a) rc) a

/-- The AArch64 SHA-3 round, applied for each round constant, is Keccak-f[1600]. -/
theorem neon_permutation (a : State) :
    Keccak.Generated.Tables.RC.foldl Keccak.Generated.Neon.keccak_round (toList a) = toList (keccakF a) :=
  permutation _ (fun a rc => by rw [neon_round, ofList_toList]) a

/-- The AVX2 round, applied for each round constant, is Keccak-f[1600]. -/
theorem avx2_permutation (a : State) :
    Keccak.Generated.Tables.RC.foldl Keccak.Generated.X86.keccak_round_avx2 (toList a) = toList (keccakF a) :=
  permutation _ (fun a rc => by rw [avx2_round, ofList_toList]) a

/-- The AVX-512 round, applied for each round constant, is Keccak-f[1600]. -/
theorem avx512_permutation (a : State) :
    Keccak.Generated.Tables.RC.foldl Keccak.Generated.X86.keccak_round_avx512 (toList a) = toList (keccakF a) :=
  permutation _ (fun a rc => by rw [avx512_round, ofList_toList]) a

/-- The AVX-512VL round, applied for each round constant, is Keccak-f[1600]. -/
theorem avx512vl_permutation (a : State) :
    Keccak.Generated.Tables.RC.foldl Keccak.Generated.X86.keccak_round_avx512vl (toList a) = toList (keccakF a) :=
  permutation _ (fun a rc => by rw [avx512vl_round, ofList_toList]) a

end Keccak.Proofs

-- A known answer, as a check on the specification itself: the permutation of the all-zero
-- state begins with the bytes `E7 DD E1 40 79 8F 25 F1 8A 47 C0 33 F9 CC D5 84`. It is computed
-- with the portable round, which is the round of the specification by `portable_permutation`.
#guard (Keccak.Generated.Tables.RC.foldl Keccak.Portable.round (List.replicate 25 0#64)).take 2
  == [0xF1258F7940E1DDE7#64, 0x84D5CCF933C0478A#64]
