# Design

This document describes how the threshold scheme works and how the code is organised. It follows
Celi, del Pino, Espitau, Niot and Prest, *Efficient Threshold ML-DSA*, ePrint 2026/013 (the "paper"); figure numbers refer to it.

## Why threshold ML-DSA is hard

ML-DSA signs with rejection sampling: a candidate `z = y + c*s` is discarded unless it is short enough, and the discard
decision depends on the secret key. Linear secret sharing (Shamir) makes the shares of `s` large, which breaks the norm bounds,
and a rejected attempt must not leak anything about `s`. The scheme here avoids both problems with short shares and
rejection sampling done *per party* with a distribution that hides the secret.

## The scheme

### Key shares: short replicated secret sharing

For `(T, N)` there is one short secret `s_I = (s1_I, s2_I)`, coefficients uniform in `[-eta, eta]`, for every set `I` of
`N - T + 1` parties. A party holds `s_I` for every `I` that contains it, so any `T` parties jointly hold all of them
(any `T` parties intersect every such set). The public key is
`t = A * sum_I s1_I + sum_I s2_I`, rounded with Power2Round, i.e. a normal ML-DSA verifying key `(rho, t1)`.
The sum `s = sum_I s_I` is **not** a short vector, and nobody ever needs it: only partial sums enter the signature.

For a signer set, each `s_I` is assigned to exactly one signer ([`rss::assign`](../solana-mldsa-frost/src/rss.rs), a balanced
bipartite matching), so that each signer's partial secret is as small as possible.

### Signing: three rounds, `K` repetitions

Signing runs `K` independent repetitions in parallel.

1. **Round 1.** Each signer samples `K` randomness vectors `r_{i,j}` uniformly from a hyperball and broadcasts a hash commitment to
   `w_{i,j} = [A | I] * r_{i,j}` (an MLWE sample, which hides `r`).
2. **Round 2.** Signers reveal the `w_{i,j}`. Everyone checks the openings. Repetition `j` has `w_j = sum_i w_{i,j}`,
   challenge `c_j = SampleInBall(H(mu || HighBits(w_j)))`.
3. **Round 3.** Signer `i` computes `z_{i,j} = c_j * s_i + r_{i,j}` with `s_i` its assigned partial secret. It answers repetition `j`
   only if `z_{i,j}` lies in the target hyperball (`HRej`); otherwise it sends nothing for `j`.
4. **Combine** (public, no secrets). For the first repetition where every signer answered, sum the responses and check the ML-DSA
   conditions: `||z1||_inf < gamma1 - beta`, the hint `h = MakeHint` is computed from `w - (A z1 - c t1 2^d)` with weight at most `omega`,
   and `||.||_inf <= gamma2`. The output is `(c_tilde, z1, h)`, a standard signature. If no repetition qualifies the execution
   returns `NoValidAttempt` and the caller starts a new one.

Signers see only the public inputs of a repetition after committing, so the rejection decision reveals nothing beyond what the
final signature does. `mu = H(H(pk) || 0x00 || |ctx| || ctx || message)` follows FIPS 204 for pure signatures with context.

### Hyperball rejection

Each party's randomness is uniform in a ball of radius `r'`, and a response is accepted if it lies within radius `r`,
measured in the norm `||(z1 / nu, z2)||_2`. The factor `nu` weights the two parts so that the `s1` side is balanced against the
public-key rounding noise. A single party accepts with probability `1 / M`, `M = (r'/r)^{n(k+l)}`. Sampling the ball uses
floating point (through branch-free routines, see [security.md](security.md#known-limitations)); the acceptance test itself is exact integer arithmetic.

### Parameters and success rate

[`ThresholdParams`](../solana-mldsa-frost/src/params.rs) holds `(level, T, N, K, nu, r, r')`.
`ThresholdParams::preset` returns the paper's Appendix A tables (Figs. 9 to 11) unchanged, for every level and `2 <= T <= N <= 6`.

The paper picks `K` to make an execution succeed with probability about 1/2, estimating the global combiner checks by a small Monte Carlo
run. Measured here: `(2,2)` 59 %, `(3,5)` about 50 %, `(3,4)` at level 65 about 50 %, `(2,3)` at level 87 55 %,
`(4,6)` at level 44 between 42 % and 48 %, i.e. a few points under the paper's target for that row. Per-party acceptance matches `1/M`
to three digits; the shortfall is in the combiner's global checks. [`solana_mldsa_frost::model`](../solana-mldsa-frost/src/model.rs)
estimates the global pass rate and the smallest `K` for a target (for `(4,6)` at level 44 it suggests `K = 88` instead of 74), which is the
tool for choosing `K` in `ThresholdParams::custom`. Because an execution can fail, callers retry; the expected number of executions is
about two.

Measured cost of one execution, all parties on one thread, ML-DSA-44: `(2,2)` 0.6 ms, `(3,5)` 4 ms, `(4,6)` 30 ms.
Message sizes per signer per execution are `K * k * 256 * 3` bytes for the reveal and at most `K * (1 + l * 256 * 3)` bytes for the response.

## Key generation

**Dealer** ([`dealer_keygen`](../solana-mldsa-frost/src/keys.rs), Fig. 5): one party samples every `s_I` and `rho`, computes the public key and
distributes the shares. The dealer learns the whole key.

**DKG** ([`dkg`](../solana-mldsa-frost/src/dkg/mod.rs), Appendix D, Fig. 13): no party learns more than its shares.
The lowest-indexed member (the *leader*) of each set `S` samples a seed `K_S` and sends it privately to the other members.
Every party commits to and then reveals a random `r_i`; `R = r_1 || ... || r_N` fixes `rho = H(R)` and the secrets
`s_S = H(S, K_S, R)`. Each leader commits to and then reveals `t_S = [A | I] s_S`; members re-derive `t_S` and check the commitment.
Everyone signs the transcript with a long-term key and `t = sum_S t_S` gives the public key. The DKG needs all `N` parties and aborts on any
inconsistency. Round-1 private messages must be encrypted and authenticated by the caller's channel; party authentication is the
[`Authenticator`](../solana-mldsa-frost/src/auth.rs) trait, with `MlDsaAuth` (ML-DSA-65 identities) provided.

## Module map

| Module | Contents |
|---|---|
| `solana-mldsa-frost::scheme` | `MlDsaFrost` (the `ThresholdScheme` impl), `Commit`, `Reveal`, `Response`, `Signature` and their encodings. |
| `solana-mldsa-frost::keys` | `PublicKey`, `KeyShare` (with storage format), `dealer_keygen`. |
| `solana-mldsa-frost::dkg` | DKG state machine `start -> Dkg1 -> Dkg2 -> Dkg3 -> Dkg4 -> (PublicKey, KeyShare)` and message types. |
| `solana-mldsa-frost::rss` | Share sets, leaders, balanced assignment. |
| `solana-mldsa-frost::hyperball`, `ct_float` | Ball sampling and the rejection test; branch-free `ln`, `sqrt`, `sin`, `cos`, `exp`, rounding. |
| `solana-mldsa-frost::params`, `presets`, `model` | Parameters, paper tables, success-rate model. |
| `solana-mldsa-frost::verify` | Verification through RustCrypto `ml-dsa`. |
| `solana-mldsa-ring` | `Poly`, `PolyVec`, `Matrix`, NTT, constant-time reduction (`ct`), samplers, rounding, FIPS 204 encodings, `mu` and `tr`. |
| `solana-tsig-core` | `ThresholdScheme`, `PartyId`, `Error`, `run_local`. |

## Wire formats

All values have strict decoders (`from_bytes`) that reject truncated input, trailing bytes, unreduced coefficients and out-of-range
values; encoders are `to_bytes`. Polynomial coefficients are 3 bytes little endian (residues in `[0, q)` or signed 24-bit).
Decoding a message needs the `ThresholdParams` it was produced under. `KeyShare::to_bytes` starts with a format version byte and
returns a zeroizing buffer. Public keys and signatures use the FIPS 204 encodings.

## Extending

A second threshold scheme (for example Schnorr-based FROST) implements `solana_tsig_core::ThresholdScheme`: commit, reveal, respond, combine, verify,
with per-party state moved between rounds. Schemes with fewer rounds use `()` for unused messages.
