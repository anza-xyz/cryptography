# ML-DSA-Frost

Threshold signatures that verify under an **unmodified FIPS 204 (ML-DSA) verifier**. Any `T` of `N` parties
produce a signature that is indistinguishable from one made by a single ML-DSA key holder; verifiers need no changes.

The scheme is the one of Celi, del Pino, Espitau, Niot and Prest,
[*Efficient Threshold ML-DSA*](https://eprint.iacr.org/2026/013) (ePrint 2026/013): short replicated secret sharing,
three signing rounds, per-party hyperball rejection sampling and a public combiner. No trusted hardware is involved.

> **Status: unaudited research implementation.** Secret-dependent arithmetic and sampling are constant time (details and exceptions in
> [docs/security.md](docs/security.md)), but it has not been reviewed by third parties.


## Features

- ML-DSA-44, -65 and -87; signatures are standard FIPS 204 signatures, including contexts of up to 255 bytes.
- Parameter tables from the paper for `2 <= T <= N <= 6`, or fully custom parameters.
- Key generation by a trusted dealer, or a dealer-free DKG (Appendix D of the paper) with pluggable party authentication.
- A sans-I/O API: per-party state machines that consume and produce plain messages, so any transport can be used.
- Strict byte encodings for keys, key shares and every protocol message.
- A scheme-agnostic trait (`solana-tsig-core`) so other threshold signatures can share the same interface.

## Crates

| Crate | Role |
|---|---|
| `solana-tsig-core` | `ThresholdScheme` trait, party ids, errors and an in-process driver (`run_local`). |
| `solana-mldsa-ring` | Ring arithmetic, NTT, FIPS 204 samplers, rounding and hints, byte encodings. RustCrypto's `ml-dsa` keeps these private; here they are tested against it. |
| `solana-mldsa-frost` | The threshold scheme: parameters, replicated secret sharing, hyperball sampling, key generation, signing, combiner. |

RustCrypto's [`ml-dsa`](https://crates.io/crates/ml-dsa) is the verification oracle. `combine` only returns a signature that it accepts,
and the test suite checks key derivation, `mu` and signatures against it at all three security levels.

## Quick start

```rust
use solana_mldsa_frost::{Message, MlDsaFrost, ThresholdParams, dealer_keygen};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Error, PartyId, ThresholdScheme, run_local};

let params = ThresholdParams::preset(Level::MlDsa44, 2, 3)?;
let (pk, shares) = dealer_keygen(&params, &mut rng)?;               // or dkg::run_local / the dkg state machine

let message = Message::with_context(&b"my-app"[..], &b"payload"[..])?; // Message::new(..) for the empty context
let signers = [(PartyId(0), &shares[0]), (PartyId(2), &shares[2])];
let signature = loop {
    match run_local::<MlDsaFrost>(&params, &pk, &signers, &message, &mut rng) {
        Ok(sig) => break sig,
        Err(Error::NoValidAttempt) => continue, // about half of the executions abort; retry with fresh sessions
        Err(e) => return Err(e),
    }
};
MlDsaFrost::verify(&pk, &message, &signature)?;
// `pk.as_bytes()` and `signature.0` are a standard FIPS 204 verifying key and signature.
```

A complete program with the DKG is in [`examples/threshold_sign.rs`](solana-mldsa-frost/examples/threshold_sign.rs).
`run_local` runs every party in one process. A deployment drives the same rounds per party:
`round1` → broadcast commitments → `round2` → broadcast reveals → `round3` → send responses to the combiner → `combine`.
Each round consumes the previous round's state, so a nonce set can never be used twice.

## Documentation

- [docs/user-guide.md](docs/user-guide.md): for people who know EC-based FROST: what is the same, what is different, how to run it.
- [docs/design.md](docs/design.md): how the scheme works, parameters and success rates, module map, wire formats.
- [docs/security.md](docs/security.md): security model, what the integrator must provide, known limitations.

## Development

```
cargo fmt --all --check
cargo clippy --release --workspace --all-targets -- -D warnings
cargo test --release --workspace
cargo run --release -p solana-mldsa-frost --example rate -- 44 3 5 1000     # success rate and timing
cargo run --release -p solana-mldsa-frost --example diagnose -- 44 4 6      # where an execution loses probability
cargo run --release -p solana-mldsa-frost --example timing                  # statistical timing test of secret-handling code
```

Tests include differential tests against `ml-dsa`, every signer subset for several `(T, N)`, protocol-error and malformed-input tests,
and DKG misbehaviour tests.

## License

Apache-2.0, see [LICENSE](LICENSE).
