# Ed25519 Proof of Knowledge of Seed (POKOS)

This crate is an experimental implementation testing (post-quantum) Proof of Knowledge (PoK) on an Ed25519 seed (see https://eprint.iacr.org/2025/1368). It constructs a zero-knowledge proof that a prover knows a seed from which an Ed25519 public key derives—without revealing the seed or the secret key.

This mechanism is useful for seamless blockchain migration, specifically on networks like Solana that natively rely on Ed25519 for account authentication. Because accounts are intrinsically tied to these public keys, a traditional transition to post-quantum signatures would require users to transfer assets and state to entirely new addresses. However, because EdDSA keys are deterministically derived from a seed (per RFC 8032), that seed can act as a reusable witness in a Post-Quantum Non-Interactive Zero-Knowledge (PQ-NIZK) proof. This allows a user to authorize a new quantum-safe key under their original on-chain identity, protecting dormant accounts and avoiding the friction of a network-wide asset migration even if the legacy public key has already been exposed.

The goal is not simply to prove knowledge of an Ed25519 secret key. The seed, or a commitment to it, is intended to be reused in a separate protocol that derives post-quantum keys from the same root. Consequently, the proof must constrain the entire seed derivation path, rather than merely validating the final Ed25519 key material.

## Protocol shape

The public statement is `(commit_of_seed, public_key, context)`.  The prover
holds the secret `seed` and proves the following derivation chain in zero knowledge:

```
commit_of_seed = SHA512("ed25519-pokos/commit/v1" || seed)
scalar         = clamp(SHA512(seed)[0..32])
public_key     = scalar · B
```

The domain label is zero-padded to 32 bytes, then concatenated with the
32-byte seed to form a single 64-byte message hashed in one SHA-512 block.
The last two lines are Ed25519 key generation as RFC 8032 defines it, so `seed`
is the 32-byte secret key of an ordinary Ed25519 key pair, and the proof works
for an account that already exists.

A single Plonky3 STARK proves the whole chain: two SHA-512 compressions, then
the scalar multiplication on the Ed25519 curve.  The statement is end to end:
the proof itself binds the seed commitment to the public key, and nothing else
authenticates it.  A verifier supplies the `public_key` it cares about as a
public input, through `verify_pokos`.

## Context binding

A proof is bound to a 32-byte `context`.  The context seeds the Fiat-Shamir
transcript, so every challenge depends on it, and a proof made for one context
does not verify under another.  The derivation chain does not use it.

The context says what the proof authorizes.  Without it, anyone who sees a
proof could replay it for a purpose of their own.  It is a placeholder for now:
the crate treats the bytes as opaque.  It is meant to hold a hash of the
post-quantum public key that takes over the account.  The caller passes the
expected context to `verify_pokos`, which rejects a proof bound to any other
context with `ContextMismatch`.

## Proving the public key

The scalar multiplication is the expensive part: Ed25519 lives in a 255-bit
field, and the proof works in a 31-bit one.  The AIR keeps it affordable in
three ways.

- **Fixed base.**  The scalar is read four bits at a time, and each of the 64
  windows adds one point of a public table of base-point multiples to an affine
  accumulator.  There are no doublings.  The table is a set of periodic columns,
  so it is never committed, and it has Ed25519's clamping folded in.
- **Complete addition.**  A step uses the complete twisted Edwards addition law,
  so it has no special cases.  It proves four multiplications modulo
  `2²⁵⁵ − 19`.
- **Shared columns.**  A multiplication is checked as an integer equation, with
  one operand as bits, the other as four-bit digits, and the quotient and
  carries as bits.  These rows reuse the columns of the SHA-512 rows, so the
  trace grows in height, from 256 to 1024 rows, and by only 5 columns in width.

The final accumulator is shown to be reduced modulo `2²⁵⁵ − 19`, so only the
canonical encoding of the public key verifies.

## Zero knowledge

The STARK runs in Plonky3's zero-knowledge mode: `HidingFriPcs` over a salted
`MerkleTreeHidingMmcs`.  Every private commitment carries random codewords and
salted leaves, the trace is randomized before the quotient is computed, and the
prover draws all of this from operating-system entropy, so two proofs of the
same seed differ.  Nothing public is committed: the round constants, the fixed
message words, the base-point table and the row selectors are periodic columns,
which the prover and the verifier each evaluate from the AIR.

## Secret handling

`gen_pokos` borrows the seed, so the caller keeps the only long-lived copy and
decides when to wipe it.  The secret values the crate derives are wiped when
they go out of scope: the padded blocks, the SHA-512 witness of each segment,
the payload words, the scalar and its windows.

Two things are out of the crate's reach and are **not** wiped:

- The witness arithmetic of the scalar multiplication uses `num-bigint`, whose
  integers free their memory without clearing it.  It is not constant time
  either.
- The trace is handed to the Plonky3 prover, which copies and extends it.
  Those buffers, several gigabytes of values derived from the seed, are freed
  as they are.

A process that proves should therefore be short-lived and should not share its
address space with untrusted code.

## Crate layout

```
src/
  lib.rs            — public types, errors, and re-exports
  prover.rs         — statement assembly, proof generation
  verifier.rs       — proof verification, wire format
  segments.rs       — the SHA-512 blocks of the chain
  curve.rs          — reference Ed25519 arithmetic and the base-point table
  stark/            — the STARK that proves the chain
    proof.rs        — runs the Plonky3 prover and verifier
    config.rs       — STARK configuration and FRI settings
    encoding.rs     — wire types and byte encoding of a proof
    sha512/         — reference SHA-512 compression, the witness of a segment
    air.rs          — SeedChainAir (implements the Plonky3 Air trait), trace size
    air/            — columns, constraints and trace of the SHA-512 rounds
    air/scalar_mul*.rs — rows, constraints and trace of the scalar multiplication
```

The public API is what `lib.rs` re-exports: the statement and envelope types,
`gen_pokos`, `verify_pokos`, and the wire format.  Everything else is private
to the crate.

## Wire format

`serialize_proof` / `deserialize_proof` produce a versioned byte sequence:

```
[magic: 8 bytes "EPKOS001"]
[commit_of_seed: 64 bytes]
[public_key: 32 bytes]
[context: 32 bytes]
[proof_len: 8 bytes big-endian u64] [proof: N bytes]
```

The proof bytes are the `wincode` encoding of the wire types in
`stark/encoding.rs`, which spell the format out: every field element is its
canonical little-endian `u32`, and every Merkle digest is 32 bytes.  A value
that is not canonical is rejected, so a proof has one encoding.  The decoder
takes at most 1 MiB and rejects trailing bytes.

## Usage

```rust
use ed25519_pokos::{Context, Seed, gen_pokos, public_key, verify_pokos, serialize_proof, deserialize_proof};

// ── Prover ──────────────────────────────────────────────────────────────────
let seed: Seed = [7_u8; 32];
// What the proof authorizes, e.g. a hash of the post-quantum public key.
let context: Context = [0_u8; 32];
let expected_key = public_key(&seed); // in practice, known to the verifier already
let proof = gen_pokos(&seed, context)?;

// Inspect the public statement without running the verifier:
println!("commit_of_seed: {:02x?}", proof.statement.commit_of_seed);
println!("public_key:     {:02x?}", proof.statement.public_key);

// Serialize for transport:
let proof_bytes = serialize_proof(&proof);

// ── Verifier (can run in a separate process / binary) ─────────────────────
let proof = deserialize_proof(&proof_bytes)?;
// Checks the proof, and that it is for the public key and the context you expect:
verify_pokos(&proof, &expected_key, &context)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Run the bundled example:

```bash
cargo run --release -p ed25519-pokos --example gen_verify_pokos
```

Sample output (fixed seed `[7u8; 32]`, all-zero context, timings vary by machine):

```
commit_of_seed: [01, ff, 79, 8a, 05, 6f, b4, a4, 25, 13, 16, d5, 9e, a3, fe, 21, e9, 1e, 56, dd, 6b, cb, 69, db, 03, dd, 27, f2, 06, 8d, 9a, a2, ca, c0, cc, f2, 6f, d3, 9f, 4c, cb, ac, 00, 8a, d8, c1, c0, 70, f8, 51, d2, c4, 64, b0, e7, bb, de, 4f, 86, bb, 0e, 2f, e1, dc]
public_key: [ea, 4a, 6c, 63, e2, 9c, 52, 0a, be, f5, 50, 7b, 13, 2e, c5, f9, 95, 47, 76, ae, be, be, 7b, 92, 42, 1e, ea, 69, 14, 46, d2, 2c]
context: [00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00]
proving_time_ms: 1906
verification_time_ms: 79
air_trace_rows: 1024
air_trace_cols: 457
proof_bytes: 66405
verification: ok
```

The trace shape is stable unless the AIR changes.  The proof size varies by a
kilobyte or so from run to run, because the proof is randomized.

## Proof size and prover cost

The built-in `ProofSettings` reach 100 bits of conjectured security, as
Plonky3's estimator computes it (a unit test checks this).  Every FRI query
opens a full row of the 457-column trace, so the proof grows with the query
count, and a larger blowup buys queries down at the price of prover memory.
Grinding is capped at 12 bits per site, so it adds only milliseconds:

| log blowup | Queries | Proof size | Prover peak memory | Proving time |
|---|---|---|---|---|
| 9 | 10 | ~69 KB | ~2.9 GB | ~1.5 s |
| **10 (default)** | **9** | **~66 KB** | **~5.6 GB** | **~1.8 s** |
| 12 | 8 | ~62 KB | ~22 GB | ~4.3 s |

Prover memory doubles with each step of blowup.  Measured on an Apple
M-series laptop.  The verifier commits to nothing, but it evaluates the
base-point table and the multiplication constraints, and takes about 75 ms.

## Current implementation status

- The STARK proves the two SHA-512 relations and the scalar multiplication in
  a single proof, with `public_key` as a public input.
- The reference arithmetic that builds the witness and the base-point table is
  not constant time, and the prover's working memory is not wiped (see
  "Secret handling").
- The proof settings (`ProofSettings`) are fixed by the crate.  A proof does
  not carry them, and one made under other settings does not verify.
- The construction is experimental and unaudited.
