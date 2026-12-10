# Security notes

**This is an unaudited research implementation.** Use it to evaluate the scheme, not to protect assets without an independent review.

## What is guaranteed

- Signatures are standard FIPS 204 signatures. `combine` verifies the candidate with RustCrypto `ml-dsa` and never returns anything that verifier rejects.
- Each signing session's nonces live in a state value that is moved from round to round, so the type system prevents reusing a nonce set.
- Nonces, partial secrets, DKG seeds and key-share serializations are wiped on drop where the crate controls the memory.
  `Debug` output of `KeyShare` and DKG private messages is redacted.
- Every decoder and every protocol step validates peer input (lengths, ranges, canonical residues, signer ids, commitments) and returns
  an `Error` naming the offending party instead of panicking.

## Security model

The scheme is proven (in the paper) statically secure in the random oracle model against up to `T - 1` corrupted parties, assuming ML-DSA unforgeability
and MLWE-style assumptions on the response distributions, plus a heuristic norm bound. The proof allows at most about `2^50` signing queries, below the
`2^64` budget used for ML-DSA categories. There is no robustness: one misbehaving signer can make an execution fail,
and `combine` does not identify who.

## What the integrator must provide

- **Reliable broadcast.** Commitments and reveals must reach every signer identically. If a coordinator can show different commitment sets to
  different signers, signers sign different challenges; no nonce is reused, but the session fails.
- **Confidential, authenticated channels** for the DKG's round-1 private messages, and authenticated delivery everywhere else.
- **Distinct sessions.** Never feed a state to more than one execution (the API prevents this in-process). If a signer crashes between rounds 1 and 3,
  it must discard the session; persisting and replaying nonce state is unsafe.
- **Long-term identity keys** known to all parties before the DKG (`Authenticator`). The DKG signature binds the signer and the full transcript but not an
  external session identifier; use a fresh set of channels or add your own session binding per DKG run.
- **Storage of key shares.** `KeyShare::to_bytes` is plaintext secret material. Encrypt it at rest.
- **Retry policy.** About half of the executions return `Error::NoValidAttempt`. Retrying is safe; each attempt uses fresh randomness.

## Known limitations

1. **Constant-time scope.** What is made constant time, and what is not:
   - *Constant time by construction:* modular reduction, the NTT, matrix-vector products and ternary products (`solana_mldsa_ring::ct`, Barrett reduction with masks, no division
     instructions); hyperball sampling of the signing randomness (`ct_float`: fixed-sequence `ln`, `sqrt`, `sin`, `cos`, `exp` and rounding, no system math library, no
     branches or divisions on secret values); the rejection test (integer arithmetic; its outcome is public by design); SHAKE (from the `sha3` crate).
   - *Not constant time:* the rejection loops of the FIPS 204 secret samplers (`RejBoundedPoly`) that expand secret seeds into short secrets. Their running time reveals how many
     discarded bytes occurred, which is independent of the accepted values; the FIPS 204 reference implementations behave the same way. The long-term identity signatures
     are made by the `ml-dsa` crate, whose constant-time behaviour is that crate's.
   - *Verification:* `examples/timing.rs` is a dudect-style statistical test (Welch t-test between input classes, with a random-vs-random control). On the development machine
     (Apple M-series) every realistic class pair is indistinguishable from the control. The one exception is the degenerate all-zero vector, which runs about 4 percent faster
     (and the all-zero RNG stream 0.3 percent); a plain hardware effect for zero operands that no real key triggers. Disassembly of the release binary shows no division
     instructions in the secret-handling code. These are evidence, not proofs: re-run the test on your target hardware, and prefer CPUs with a data-independent-timing mode.
   - *Hardware:* constant-time source does not protect against microarchitectural effects such as subnormal operands (the sampler's values stay far from that range) or
     multipliers with data-dependent latency on some older CPUs.
2. **Floating-point sampling.** The security argument assumes an ideal continuous hyperball; the implementation samples with doubles through the branch-free routines above (accurate to about `1e-14`). Its effect on the
   proof's `epsilon` has not been quantified.
3. **The group secret is not a normal ML-DSA key.** `s = sum_I s_I` has coefficients beyond `[-eta, eta]`. Outputs are indistinguishable by design of the scheme, but this is an
   assumption inherited from the paper.
4. **`N <= 6` for tabulated parameters.** Larger `N` needs your own `(K, nu, r, r')`; `MAX_PARTIES` is 16 and share counts grow as `C(N, T-1)`.
5. **DKG needs all `N` parties** and has no complaint or blame round: any inconsistency aborts with an error naming a party, and honest parties cannot prove it to others.
   The last party to reveal in the common-randomness step can abort after seeing `R`.
6. **No pre-hash mode.** Only pure ML-DSA with a context is supported (no HashML-DSA, no external `mu`).
7. **No resharing, key refresh, or sharing of an existing ML-DSA key** (the paper's a-posteriori sharing costs 7 to 12 bits of security and is not implemented).
8. **Some paper rows succeed a bit less than half the time** (see [design.md](design.md#parameters-and-success-rate)). This costs retries, not security.
9. **`ml-dsa` is a pre-1.0 dependency.** Its verifier is the compatibility oracle; track its releases.

## Reporting

Report vulnerabilities privately to the repository maintainers rather than in a public issue.
