# User guide for people who know FROST

This guide is for readers who have used elliptic-curve FROST (RFC 9591 or the `frost-*` crates) and want to use threshold ML-DSA.
The shape of the protocol is familiar: a group key, secret shares, nonce commitments, signature shares and an aggregator.
The differences below are the ones that change how you build a system around it.

Read this together with [security.md](security.md) (what you must provide) and [design.md](design.md) (how it works).
A runnable version of the signing flow is in [`examples/networked_signing.rs`](../solana-mldsa-frost/examples/networked_signing.rs).

## At a glance

| | EC FROST | ML-DSA-Frost |
|---|---|---|
| Output | Schnorr signature (e.g. Ed25519) | Standard FIPS 204 ML-DSA signature (2420 bytes at ML-DSA-44) |
| Verifier | Standard Schnorr verifier | Any ML-DSA verifier, unchanged |
| Signing rounds | 2 (commit, sign) | 3 (commit, reveal, respond) |
| Success of an execution | Always | About half; otherwise `NoValidAttempt`, start again |
| Signers per signature | Any number `>= T` | Exactly `T` |
| Secret share | One scalar | A set of short vectors, one per share set the party belongs to |
| Share size | 32 bytes | About 5 to 22 kB for tabulated `(T, N)` at ML-DSA-44 |
| Message size per signer | 64 bytes | 9 to 230 kB (depends on `K`) |
| Group size | Any `T <= N` | Tabulated for `N <= 6`; larger needs your own parameters |
| Identify a bad signer | Yes (signature share verification) | No |
| Key generation | Dealer or FROST DKG | Dealer or a 4-round DKG that needs all `N` parties |
| Quantum resistant | No | Yes (ML-DSA, module lattices) |

## Concept map

| FROST | Here |
|---|---|
| Ciphersuite | [`Level`](../solana-mldsa-ring/src/params.rs) (ML-DSA-44, -65, -87) plus [`ThresholdParams`](../solana-mldsa-frost/src/params.rs) |
| Group public key | [`PublicKey`](../solana-mldsa-frost/src/keys.rs); `as_bytes()` is a FIPS 204 verifying key |
| Secret share | [`KeyShare`](../solana-mldsa-frost/src/keys.rs) |
| Nonce pair and commitments `(D_i, E_i)` | `K` nonce vectors per signer; first a hash [`Commit`](../solana-mldsa-frost/src/scheme/messages.rs), then the opened [`Reveal`](../solana-mldsa-frost/src/scheme/messages.rs) |
| Binding factor | Replaced by the commit-then-reveal round |
| Signature share `z_i` | [`Response`](../solana-mldsa-frost/src/scheme/messages.rs): up to `K` partial responses, one per repetition |
| Aggregate | `MlDsaFrost::combine`: public, needs no secrets |
| Verify a signature share | Not available |
| Signing package | Signer list, message, all commits and all reveals |
| Participant identifier (1-based) | `PartyId(u16)`, 0-based, `0..N` |
| Application context / domain separation | FIPS 204 context string (up to 255 bytes) in [`Message::with_context`](../solana-mldsa-frost/src/message.rs) |

## The differences that matter

### 1. An execution can fail, and you simply run it again

EC FROST always produces a signature. ML-DSA signing uses rejection sampling, and the threshold version does too: every signer
rejects some of its responses to keep its secret hidden, and the combiner needs a repetition in which nobody rejected and the sum satisfies the ML-DSA bounds.
Each execution tries `K` repetitions in parallel; the parameters are chosen so that an execution succeeds about half of the time.

When it does not, `combine` returns `Error::NoValidAttempt`. Nothing is wrong and no state is damaged. Start a new execution **from round 1**
with fresh nonces (the old ones are gone, and must never be reused). Plan for about two executions per signature on average, and put a retry loop
with an upper bound (for example 20) around signing. The expected latency is two times the cost of the three rounds.

### 2. Three rounds, with an explicit reveal

FROST sends nonce commitments in round 1 and signature shares in round 2. Binding factors stop an adversary from mixing sessions.
Lattice commitments cannot be combined that way, so here each signer first sends a hash of its commitments (`Commit`), then, once everyone's hashes are in, opens them (`Reveal`),
and only then answers (`Response`). Commit before reveal is what prevents an adversary from steering the challenge.

Consequences:

- Everyone must see the same set of commits before anyone reveals, so you need a reliable broadcast (or a coordinator everyone trusts for delivery, though not for secrecy).
- Round 1 does not depend on the message or on the signer set. In principle it could be precomputed like FROST's preprocessing. The state it creates is not serializable in this crate,
  so today round 1 runs online. Do not try to persist or clone it yourself: reusing a round-1 state would reuse nonces.

### 3. Exactly `T` signers

FROST accepts any signer set of size at least `T`. Here the signer set must have exactly `T` members, sorted by id and without duplicates
([`validate_signers`](../solana-tsig-core/src/lib.rs)). The balanced split of the shares among signers depends on exactly which `T` parties sign, so every participant must use the same list.
The list is a round-2 input; it can be chosen after round 1, but must be identical for everyone.

### 4. Shares are bigger, and `(T, N)` is fixed at key generation

A FROST share is one scalar. Here the key is split by *replicated secret sharing*: there is one short secret for every set of `N - T + 1` parties, and a party
stores one for every set it belongs to, which is `C(N-1, T-1)` of them. At ML-DSA-44 each secret is 2 kB.

| `(T, N)` | Secrets per party | Stored key share | `K` | Reveal | Response (max) |
|---|---|---|---|---|---|
| (2, 3) | 2 | 5.4 kB | 3 | 9.2 kB | 9.2 kB |
| (3, 5) | 6 | 13.6 kB | 14 | 43 kB | 43 kB |
| (4, 6) | 10 | 21.8 kB | 74 | 227 kB | 227 kB |

The number of secrets grows combinatorially, which is why the supported groups are small: parameters are tabulated for `2 <= T <= N <= 6` and levels 44, 65 and 87.
For anything else you must derive your own `(K, nu, r, r')` with the success-rate model in [`solana_mldsa_frost::model`](../solana-mldsa-frost/src/model.rs).
Shares are not refreshable and the group cannot be resized: changing `T` or `N` means generating a new key (and a new public key).

### 5. There is no signature-share verification

In FROST you can check each `z_i` against the signer's public verification share and name a misbehaving signer. Here the combiner only sees the aggregate effect:
a signer that sends a wrong but well-formed response makes every repetition fail, which looks the same as ordinary rejection. Gross errors (wrong lengths, out-of-range
values, an opening that does not match its commitment) are reported with the party's id (`MalformedMessage`, `CommitmentMismatch`).

What to do about it:

- Authenticate the transport, so a bad message can be attributed to its sender.
- If executions keep failing far more often than half of the time, suspect a faulty or malicious signer. Retry with a different signer set and compare.
- Treat signing as non-robust: one bad signer can deny service for the sets that include it.

### 6. Key generation

- **Dealer** (`dealer_keygen`): the same trust model as FROST with a trusted dealer. The dealer sees everything and must securely hand each party its `KeyShare`
  (use `to_bytes` and encrypt in transit).
- **DKG** ([`dkg`](../solana-mldsa-frost/src/dkg/mod.rs)): no one sees the whole key. It differs from the FROST DKG in three ways: it takes four rounds, it needs *all* `N` parties (an absent
  party aborts it), and it needs long-term identity keys, because parties sign the transcript. The first round carries secrets, so it needs confidential channels as well as authentication.
  You supply identities through the [`Authenticator`](../solana-mldsa-frost/src/auth.rs) trait; `MlDsaAuth` is a ready implementation using ML-DSA-65.

### 7. Verification is the easy part

`PublicKey::as_bytes()` is a standard ML-DSA verifying key and the signature is a standard ML-DSA signature. Verify with any FIPS 204 implementation.
The signature is on the message under the context you chose in `Message::with_context`; the verifier must be given the same context (use an empty context if you used `Message::new`).
`MlDsaFrost::verify` is a convenience wrapper around RustCrypto's `ml-dsa`.

## Walkthrough

The code below is the shape of [`networked_signing.rs`](../solana-mldsa-frost/examples/networked_signing.rs); the example is compiled and run in CI, so prefer it as the reference.

### Setup

```rust
use solana_mldsa_frost::{KeyShare, Message, MlDsaFrost, ThresholdParams, dealer_keygen};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Broadcast, Error, PartyId, ThresholdScheme};

let params = ThresholdParams::preset(Level::MlDsa44, 2, 3)?;     // 2-of-3 at ML-DSA-44
let (pk, shares) = dealer_keygen(&params, &mut rng)?;            // or the DKG
let stored = shares[0].to_bytes();                               // encrypt at rest; restore with KeyShare::from_bytes
```

All parties must construct identical `ThresholdParams`. They are public, and they are bound into the commitments, so a mismatch is detected as a `CommitmentMismatch`.

### One signing execution, party by party

```rust
// Round 1 (each signer): sample nonces, broadcast the commitment hash.
let (state1, commit) = MlDsaFrost::round1(&params, &my_share, &mut rng)?;
send_to_everyone(commit.to_bytes());

// Round 2 (each signer): everyone's commits are in; fix signer list and message, reveal.
let signers = [PartyId(0), PartyId(2)];                          // exactly T, sorted, same for all
let message = Message::with_context(&b"my-app"[..], &payload[..])?;
let (state2, reveal) = MlDsaFrost::round2(state1, &signers, &message, &commits)?;
send_to_everyone(reveal.to_bytes());

// Round 3 (each signer): everyone's reveals are in; answer. Send the response to the combiner.
let response = MlDsaFrost::round3(state2, &reveals)?;
send_to_combiner(response.to_bytes());

// Combine (anyone, no secrets).
let signature = MlDsaFrost::combine(&params, &pk, &signers, &message, &reveals, &responses)?;
```

Incoming bytes are decoded with `Commit::from_bytes(&params, bytes)`, `Reveal::from_bytes(&params, bytes)` and `Response::from_bytes(&params, bytes)`,
which validate lengths and value ranges; map them into `Broadcast<_>` (a `BTreeMap<PartyId, _>`) keyed by the *authenticated* sender.
`state1` and `state2` are moved into the next call, which is what guarantees a nonce set is used once. If a signer fails or restarts between rounds, drop its state and start a new execution.

### Retry loop

```rust
let signature = (0..20)
    .find_map(|_| match run_execution() {
        Ok(sig) => Some(Ok(sig)),
        Err(Error::NoValidAttempt) => None,            // ordinary: try again from round 1
        Err(e) => Some(Err(e)),                        // a real error: stop
    })
    .ok_or("no signature after 20 executions")??;
```

### Verifying

```rust
MlDsaFrost::verify(&pk, &message, &signature)?;
// or hand pk.as_bytes(), signature.0 and the context to any ML-DSA verifier.
```

## What to do with each error

| Error | Meaning | Action |
|---|---|---|
| `NoValidAttempt` | No repetition qualified | Normal. Start a new execution from round 1 |
| `MissingMessage(id)` | A message from `id` did not arrive | Wait, or drop that signer and choose another set |
| `CommitmentMismatch(id)` | `id`'s reveal does not match its commit, or parameters differ | Treat as misbehaviour or misconfiguration; check `ThresholdParams` first |
| `MalformedMessage(id)` | Wrong shape or out-of-range values from `id` | Treat as misbehaviour; do not retry with the same signer blindly |
| `MalformedEncoding(why)` | Bytes could not be parsed | Reject the message |
| `InvalidSigners(why)` | Wrong size, unsorted, duplicates or out of range | Fix the signer list (exactly `T`, sorted) |
| `InvalidParameters(why)` | Bad configuration, or a key share from different parameters | Fix configuration |
| `InvalidContribution(id)`, `InvalidTranscriptSignature(id)` | DKG: `id` was inconsistent or signed something else | Abort the DKG and investigate `id` |
| `InvalidSignature` | Verification failed or inputs malformed | The signature is not valid |

## Choosing parameters and expectations

- **Level.** ML-DSA-44, -65 or -87 as for single-key ML-DSA. Higher levels have larger messages and shares.
- **`ThresholdParams::preset(level, t, n)`** returns the paper's tables for `N <= 6`. Use them unless you have a reason not to.
- **Cost.** Measured at ML-DSA-44 for one execution with all parties on one thread: `(2,2)` 0.6 ms, `(3,5)` 4 ms, `(4,6)` 30 ms; expect about two executions per signature.
  Network time (three sequential rounds) usually dominates. Per-party bandwidth is the `Reveal` size from the table above, to every other signer, plus the `Response` to the combiner.
- **Success rate.** Some table rows are slightly below one half (level 44 `(4,6)` is about 42 to 48 percent). The model in `solana_mldsa_frost::model` estimates it and the `K` that gives a target.

## Operational checklist

- [ ] Reliable broadcast of commits and reveals; authenticated senders for every message.
- [ ] Confidential channel for DKG round 1 (if you use the DKG).
- [ ] Key shares encrypted at rest; `KeyShare::to_bytes` is plaintext secret material.
- [ ] A retry loop around `NoValidAttempt` with a bounded number of attempts.
- [ ] Round states are never persisted, cloned or reused; a crashed signer starts a new execution.
- [ ] All parties use identical `ThresholdParams` and the same sorted signer list.
- [ ] Exactly `T` signers per execution.
- [ ] You have read the limitations in [security.md](security.md), in particular: unaudited, no identifiable aborts, timing behaviour is statistical evidence only.

## FAQ

**Can more than `T` parties sign together?** No. A signature needs exactly `T` participants. If you have more available, pick any `T` of them.

**Can I turn an existing ML-DSA key into a threshold key?** Not yet. Keys come from `dealer_keygen` or the DKG. Sharing an existing key (the paper's "a-posteriori" sharing) is not implemented.

**Can I change the threshold or add a party later?** No: that requires a new key. There is no resharing or refresh.

**Why do I have to send so much data?** Each signer commits to `K` lattice vectors, and `K` is what makes the success probability about one half. Larger groups need larger `K`.

**Do I have to run the three rounds with a central coordinator?** No. Rounds 1 and 2 are broadcasts, so a peer-to-peer mesh works; the only role is whoever runs `combine`, and that step is public.

**How do I know a signature is a threshold signature?** You cannot, and that is the point: it is indistinguishable from a signature by a single ML-DSA key.

**Is this a drop-in for the `frost-*` crates?** No. The shared [`ThresholdScheme`](../solana-tsig-core/src/lib.rs) trait gives a common round-by-round shape, but the message types, the retry behaviour and the exact-`T` rule differ.
