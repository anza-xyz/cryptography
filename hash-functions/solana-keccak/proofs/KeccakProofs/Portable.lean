import KeccakProofs.Generated.Tables

/-!
# The portable round of src/portable.rs

Unlike the vector rounds, which are straight-line code and are translated by a script, the
portable round is written with loops and is transcribed here by hand, statement by statement.
That this transcription is faithful is an assumption of the proofs. The tables it reads are the
ones generated from the Rust source.
-/

namespace Keccak.Portable

open Keccak.Spec (Lane)
open Keccak.Generated.Tables (ROT)

/-- `0..5`, the range of every loop of the round. -/
def five : List Nat := [0, 1, 2, 3, 4]

/-- `round(a, rc)`. -/
def round (a : List Lane) (rc : Lane) : List Lane :=
  let get (l : List Lane) (i : Nat) : Lane := l.getD i 0
  -- for x in 0..5 { c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]; }
  let c := five.map fun x => get a x ^^^ get a (x + 5) ^^^ get a (x + 10) ^^^ get a (x + 15) ^^^ get a (x + 20)
  -- for x in 0..5 {
  --     let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
  --     for y in 0..5 { a[x + 5 * y] ^= d; }
  -- }
  let a := five.foldl
    (fun a x =>
      let d := get c ((x + 4) % 5) ^^^ (get c ((x + 1) % 5)).rotateLeft 1
      five.foldl (fun a y => a.set (x + 5 * y) (get a (x + 5 * y) ^^^ d)) a)
    a
  -- for x in 0..5 { for y in 0..5 {
  --     b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x][y]);
  -- } }
  let b := five.foldl
    (fun b x =>
      five.foldl
        (fun b y => b.set (y + 5 * ((2 * x + 3 * y) % 5)) ((get a (x + 5 * y)).rotateLeft ((ROT.getD x []).getD y 0)))
        b)
    (List.replicate 25 0#64)
  -- for y in 0..5 { for x in 0..5 {
  --     a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
  -- } }
  let a := five.foldl
    (fun a y =>
      five.foldl
        (fun a x =>
          a.set (x + 5 * y) (get b (x + 5 * y) ^^^ (~~~get b ((x + 1) % 5 + 5 * y) &&& get b ((x + 2) % 5 + 5 * y))))
        a)
    a
  -- a[0] ^= rc;
  a.set 0 (get a 0 ^^^ rc)

end Keccak.Portable
