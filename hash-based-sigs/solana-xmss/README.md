# solana-xmss

XMSS-style stateful hash-based signatures, generic over the hash function.

The crate implements the generalized XMSS construction of Drake, Khovratovich,
Kudinov and Wagner,
["Hash-Based Multi-Signatures for Post-Quantum Ethereum"](https://eprint.iacr.org/2025/055).
A scheme is assembled from a tweakable hash function and an encoding of message
hashes:

- `hash::DigestHash` builds the tweakable hash from any `digest::Digest`.
  Other hash functions implement `hash::TweakableHash` directly.
- `encoding::Checksum` is the classic Winternitz encoding and
  `encoding::TargetSum` is the target sum variant, which has no checksum chains
  and a fixed verification cost.

Two schemes are built from these:

- `xmss` is the classic scheme. A signing key uses its one-time keys in order.
- `ax` is Ax, the scheme of Section 5.2 of the Alpenglow paper. A validator has
  a fixed set of one-time keys per slot and signatures normally travel without
  an authentication path.

## Status

These are stateful schemes. A one-time key that signs two different messages
lets anyone forge signatures under it. The signing keys in this crate track the
one-time keys they have used while they are in memory. Keeping that state
across restarts is up to the caller.

The crate does not interoperate with RFC 8391 or NIST SP 800-208.

The Alpenglow paper fixes the sizes and the structure of Ax but not its byte
formats. The formats here are documented in the `ax` module and are not final.

## Ax

```rust
use solana_xmss::ax::{Layout, w32};

// Two slots with two signature keys and one commitment each. The layout of
// the Alpenglow paper is `Layout::ALPENGLOW`.
let layout = Layout::new(2, 2, 1).unwrap();
let parameter = [1; 24];
let seed = [2; 24];

let mut secret_key = w32::SecretKey::new(layout, parameter, seed);

// Other validators receive the one-time public keys ahead of the epoch and
// check them against the root, which is the public key on chain.
let one_time_keys = secret_key.one_time_keys();
let ax = w32::Ax::new(layout, parameter);
assert_eq!(ax.root(&one_time_keys).unwrap(), *secret_key.root());

let signature = secret_key.sign(1, 0, b"message").unwrap();
ax.verify(&one_time_keys, 1, 0, b"message", &signature).unwrap();

let value = secret_key.reveal(1, 0).unwrap();
ax.verify_commitment(&one_time_keys, 1, 0, &value).unwrap();

// A verifier that only has the root also needs the authentication path.
let path = secret_key.signature_path(1, 0).unwrap();
ax.verify_with_path(secret_key.root(), 1, 0, b"message", &signature, &path)
    .unwrap();
```

## XMSS

```rust
use sha2::Sha256;
use solana_xmss::{encoding::Checksum, hash::DigestHash, xmss::SigningKey};

// SHA-256 with 32-byte hashes, 67 chains of length 16, and 2^4 one-time keys.
type Key = SigningKey<DigestHash<Sha256, 32, 32>, Checksum<16>, 32, 67, 32, 4>;

let mut key = Key::new([1; 32], [2; 32]);
let signature = key.sign(b"message").unwrap();
key.public_key().verify(b"message", &signature).unwrap();
```
