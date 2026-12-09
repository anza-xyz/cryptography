//! Tweakable hash functions.
//!
//! Every hash call of a scheme goes through [`TweakableHash`]. A call takes
//! the public parameter of the key and a tweak that identifies its position in
//! the key. This separates the calls of a key from each other and from the
//! calls of other keys.

use core::marker::PhantomData;
use digest::{Digest, Output, typenum::Unsigned};
use sha2::{Sha256, block_api::compress256};

/// Position of a hash chain step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainTweak {
    /// Index of the one-time key in the Merkle tree.
    pub leaf: u32,
    /// Index of the chain within the one-time key.
    pub chain: u8,
    /// Position in the chain that the step produces. The secret start of a
    /// chain is at position 0.
    pub step: u8,
}

/// Position of a Merkle tree node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeTweak {
    /// Level of the node. One-time public keys are at level 0.
    pub level: u8,
    /// Index of the node within its level.
    pub index: u32,
}

/// A tweakable hash function with `N`-byte outputs.
///
/// There is one method per role that a hash plays in a scheme, so that an
/// implementation can treat the roles differently. RFC 8391, for example,
/// compresses a one-time public key with an L-tree where [`DigestHash`] makes
/// a single call.
pub trait TweakableHash<const N: usize> {
    /// Public parameter that is fixed for the lifetime of a key.
    type Parameter;

    /// Advances a hash chain by one step.
    fn chain(parameter: &Self::Parameter, tweak: ChainTweak, value: &[u8; N]) -> [u8; N];

    /// Compresses the chain ends of one-time key `index` into its public key,
    /// which is the node at level 0 of the Merkle tree.
    fn leaf(parameter: &Self::Parameter, index: u32, chain_ends: &[[u8; N]]) -> [u8; N];

    /// Hashes two sibling nodes into their parent, which is at `tweak`.
    fn node(
        parameter: &Self::Parameter,
        tweak: TreeTweak,
        left: &[u8; N],
        right: &[u8; N],
    ) -> [u8; N];

    /// Hashes a message for one-time key `leaf` into digits.
    ///
    /// Every digit must be less than `chain_len`, which is a power of two
    /// between 2 and 256.
    fn message(
        parameter: &Self::Parameter,
        leaf: u32,
        randomness: &[u8],
        message: &[u8],
        chain_len: usize,
        digits: &mut [u8],
    );

    /// Derives the secret start of a hash chain of one-time key `leaf`.
    fn chain_secret(parameter: &Self::Parameter, seed: &[u8; N], leaf: u32, chain: u8) -> [u8; N];

    /// Derives the signing randomness for the first attempt at encoding
    /// `message`. Every further attempt adds one to it.
    fn randomness(
        parameter: &Self::Parameter,
        seed: &[u8; N],
        leaf: u32,
        message: &[u8],
        randomness: &mut [u8],
    );
}

const CHAIN: u8 = 0;
const TREE: u8 = 1;
const MESSAGE: u8 = 2;
const CHAIN_SECRET: u8 = 3;
const RANDOMNESS: u8 = 4;

fn chain_prefix(tweak: ChainTweak) -> [u8; 7] {
    let mut prefix = [CHAIN, 0, 0, 0, 0, tweak.chain, tweak.step];
    prefix[1..5].copy_from_slice(&tweak.leaf.to_be_bytes());
    prefix
}

fn message_prefix(leaf: u32) -> [u8; 5] {
    let mut prefix = [MESSAGE, 0, 0, 0, 0];
    prefix[1..].copy_from_slice(&leaf.to_be_bytes());
    prefix
}

/// The tweakable hash of Drake et al., Section 7, over any [`Digest`].
///
/// Outputs are the first `N` bytes of a digest and the public parameter is `P`
/// bytes. The inputs to the digest are the following, where numbers are single
/// bytes and fields with a length in parentheses are big-endian integers of
/// that many bytes:
///
/// ```text
/// chain         parameter || 0 || leaf (4) || chain (1) || step (1) || value
/// leaf          parameter || 1 || 0 || index (4) || chain_ends
/// node          parameter || 1 || level (1) || index (4) || left || right
/// message       randomness || parameter || 2 || leaf (4) || message
/// chain_secret  parameter || 3 || leaf (4) || chain (1) || seed
/// randomness    parameter || 4 || leaf (4) || seed || message
/// ```
///
/// The first four rows follow the paper. It leaves key derivation open, so the
/// last two are specific to this crate and only the signer evaluates them.
///
/// Message digits are consecutive groups of `log2(chain_len)` bits of the
/// digest, most significant bit first.
pub struct DigestHash<D, const N: usize, const P: usize>(PhantomData<D>);

impl<D: Digest, const N: usize, const P: usize> DigestHash<D, N, P> {
    const CHECK: () = assert!(N <= <D::OutputSize as Unsigned>::USIZE);

    fn truncate(digest: Output<D>) -> [u8; N] {
        let () = Self::CHECK;
        let mut output = [0; N];
        output.copy_from_slice(&digest[..N]);
        output
    }
}

impl<D: Digest, const N: usize, const P: usize> TweakableHash<N> for DigestHash<D, N, P> {
    type Parameter = [u8; P];

    fn chain(parameter: &[u8; P], tweak: ChainTweak, value: &[u8; N]) -> [u8; N] {
        let digest = D::new()
            .chain_update(parameter)
            .chain_update(chain_prefix(tweak))
            .chain_update(value);
        Self::truncate(digest.finalize())
    }

    fn leaf(parameter: &[u8; P], index: u32, chain_ends: &[[u8; N]]) -> [u8; N] {
        let mut prefix = [TREE, 0, 0, 0, 0, 0];
        prefix[2..].copy_from_slice(&index.to_be_bytes());
        let digest = D::new()
            .chain_update(parameter)
            .chain_update(prefix)
            .chain_update(chain_ends.as_flattened());
        Self::truncate(digest.finalize())
    }

    fn node(parameter: &[u8; P], tweak: TreeTweak, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut prefix = [TREE, tweak.level, 0, 0, 0, 0];
        prefix[2..].copy_from_slice(&tweak.index.to_be_bytes());
        let digest = D::new()
            .chain_update(parameter)
            .chain_update(prefix)
            .chain_update(left)
            .chain_update(right);
        Self::truncate(digest.finalize())
    }

    // Inlined so that the digits are split with a constant chain length.
    #[inline(always)]
    fn message(
        parameter: &[u8; P],
        leaf: u32,
        randomness: &[u8],
        message: &[u8],
        chain_len: usize,
        digits: &mut [u8],
    ) {
        let digest = D::new()
            .chain_update(randomness)
            .chain_update(parameter)
            .chain_update(message_prefix(leaf))
            .chain_update(message);
        split_digits(&digest.finalize(), chain_len, digits);
    }

    fn chain_secret(parameter: &[u8; P], seed: &[u8; N], leaf: u32, chain: u8) -> [u8; N] {
        let mut prefix = [CHAIN_SECRET, 0, 0, 0, 0, chain];
        prefix[1..5].copy_from_slice(&leaf.to_be_bytes());
        let digest = D::new()
            .chain_update(parameter)
            .chain_update(prefix)
            .chain_update(seed);
        Self::truncate(digest.finalize())
    }

    fn randomness(
        parameter: &[u8; P],
        seed: &[u8; N],
        leaf: u32,
        message: &[u8],
        randomness: &mut [u8],
    ) {
        let mut prefix = [RANDOMNESS, 0, 0, 0, 0];
        prefix[1..].copy_from_slice(&leaf.to_be_bytes());
        let digest = D::new()
            .chain_update(parameter)
            .chain_update(prefix)
            .chain_update(seed)
            .chain_update(message)
            .finalize();
        randomness.copy_from_slice(&digest[..randomness.len()]);
    }
}

/// [`DigestHash`] over SHA-256 for parameters where a chain step is a single
/// block.
///
/// The outputs are those of `DigestHash<Sha256, N, P>`. Chain steps and
/// message hashes of at most two blocks are padded in place and passed to the
/// compression function, which costs less per hash than the buffering of
/// [`Digest`]. Signing and verification consist almost entirely of these two
/// calls.
pub struct Sha256Hash<const N: usize, const P: usize>;

impl<const N: usize, const P: usize> Sha256Hash<N, P> {
    const CHECK: () = assert!(N <= 32 && P + 7 + N + PADDING_LEN <= 64);
}

impl<const N: usize, const P: usize> TweakableHash<N> for Sha256Hash<N, P> {
    type Parameter = [u8; P];

    fn chain(parameter: &[u8; P], tweak: ChainTweak, value: &[u8; N]) -> [u8; N] {
        let () = Self::CHECK;
        let mut block = [[0; 64]];
        block[0][..P].copy_from_slice(parameter);
        block[0][P..P + 7].copy_from_slice(&chain_prefix(tweak));
        block[0][P + 7..P + 7 + N].copy_from_slice(value);
        let mut output = [0; N];
        output.copy_from_slice(&sha256_in_place(&mut block, P + 7 + N)[..N]);
        output
    }

    fn leaf(parameter: &[u8; P], index: u32, chain_ends: &[[u8; N]]) -> [u8; N] {
        DigestHash::<Sha256, N, P>::leaf(parameter, index, chain_ends)
    }

    fn node(parameter: &[u8; P], tweak: TreeTweak, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        DigestHash::<Sha256, N, P>::node(parameter, tweak, left, right)
    }

    // Inlined so that the digits are split with a constant chain length.
    #[inline(always)]
    fn message(
        parameter: &[u8; P],
        leaf: u32,
        randomness: &[u8],
        message: &[u8],
        chain_len: usize,
        digits: &mut [u8],
    ) {
        let len = randomness.len() + P + 5 + message.len();
        if len + PADDING_LEN > 2 * 64 {
            return DigestHash::<Sha256, N, P>::message(
                parameter, leaf, randomness, message, chain_len, digits,
            );
        }
        let mut blocks = [[0; 64]; 2];
        let mut offset = 0;
        for part in [randomness, parameter, &message_prefix(leaf), message] {
            blocks.as_flattened_mut()[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        let blocks = if len + PADDING_LEN <= 64 {
            &mut blocks[..1]
        } else {
            &mut blocks[..]
        };
        split_digits(&sha256_in_place(blocks, len), chain_len, digits);
    }

    fn chain_secret(parameter: &[u8; P], seed: &[u8; N], leaf: u32, chain: u8) -> [u8; N] {
        DigestHash::<Sha256, N, P>::chain_secret(parameter, seed, leaf, chain)
    }

    fn randomness(
        parameter: &[u8; P],
        seed: &[u8; N],
        leaf: u32,
        message: &[u8],
        randomness: &mut [u8],
    ) {
        DigestHash::<Sha256, N, P>::randomness(parameter, seed, leaf, message, randomness);
    }
}

/// SHA-256 pads its input with a byte and the 8-byte length of the input.
const PADDING_LEN: usize = 9;

/// Computes SHA-256 of the first `len` bytes of `blocks`. The other bytes
/// must be zero and have room for the padding.
fn sha256_in_place(blocks: &mut [[u8; 64]], len: usize) -> [u8; 32] {
    let bytes = blocks.as_flattened_mut();
    let end = bytes.len();
    bytes[len] = 0x80;
    bytes[end - 8..].copy_from_slice(&(8 * len as u64).to_be_bytes());

    let mut state = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    compress256(&mut state, blocks);
    let mut digest = [0; 32];
    for (bytes, word) in digest.as_chunks_mut().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    digest
}

/// Splits the leading bits of `bytes` into digits of `log2(chain_len)` bits.
///
/// Signing calls this on every attempt, where it costs about as much as the
/// hash itself unless the chain length is a constant. The digits are read
/// independently of each other for the same reason.
#[inline(always)]
fn split_digits(bytes: &[u8], chain_len: usize, digits: &mut [u8]) {
    let bits = chain_len.trailing_zeros() as usize;
    assert!(
        digits.len() * bits <= bytes.len() * 8,
        "digest is too short for the message digits"
    );
    for (index, digit) in digits.iter_mut().enumerate() {
        let (byte, bit) = (index * bits / 8, index * bits % 8);
        let next = bytes.get(byte + 1).copied().unwrap_or(0);
        let window = u16::from_be_bytes([bytes[byte], next]);
        *digit = (window >> (16 - bits - bit)) as u8 & (chain_len - 1) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::vec::Vec;

    type Hash = DigestHash<Sha256, 24, 24>;

    const PARAMETER: [u8; 24] = [0x11; 24];

    fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut digest = Sha256::new();
        for part in parts {
            digest.update(part);
        }
        digest.finalize().into()
    }

    #[test]
    fn digits_are_big_endian_bit_groups() {
        let bytes = [0b1010_0101, 0b1100_0011, 0b1111_0000];

        let mut digits = [0; 6];
        split_digits(&bytes, 16, &mut digits);
        assert_eq!(digits, [0xa, 0x5, 0xc, 0x3, 0xf, 0x0]);

        let mut digits = [0; 4];
        split_digits(&bytes, 32, &mut digits);
        assert_eq!(digits, [0b10100, 0b10111, 0b00001, 0b11111]);

        let mut digits = [0; 3];
        split_digits(&bytes, 256, &mut digits);
        assert_eq!(digits, bytes);
    }

    #[test]
    #[should_panic(expected = "digest is too short")]
    fn digits_need_enough_bits() {
        split_digits(&[0; 3], 32, &mut [0; 5]);
    }

    #[test]
    fn inputs_follow_the_documented_layout() {
        let value = [0x22; 24];
        let other = [0x33; 24];
        let leaf = 0x0102_0304;

        let tweak = ChainTweak {
            leaf,
            chain: 5,
            step: 6,
        };
        let expected = sha256(&[&PARAMETER, &[0, 1, 2, 3, 4, 5, 6], &value]);
        assert_eq!(Hash::chain(&PARAMETER, tweak, &value), expected[..24]);

        let expected = sha256(&[&PARAMETER, &[1, 0, 1, 2, 3, 4], &value, &other]);
        assert_eq!(
            Hash::leaf(&PARAMETER, leaf, &[value, other]),
            expected[..24]
        );

        let tweak = TreeTweak {
            level: 7,
            index: leaf,
        };
        let expected = sha256(&[&PARAMETER, &[1, 7, 1, 2, 3, 4], &value, &other]);
        assert_eq!(
            Hash::node(&PARAMETER, tweak, &value, &other),
            expected[..24]
        );

        let expected = sha256(&[&[0x44; 16], &PARAMETER, &[2, 1, 2, 3, 4], b"message"]);
        let mut digits = [0; 32];
        Hash::message(&PARAMETER, leaf, &[0x44; 16], b"message", 256, &mut digits);
        assert_eq!(digits, expected);

        let expected = sha256(&[&PARAMETER, &[3, 1, 2, 3, 4, 5], &value]);
        assert_eq!(
            Hash::chain_secret(&PARAMETER, &value, leaf, 5),
            expected[..24]
        );

        let expected = sha256(&[&PARAMETER, &[4, 1, 2, 3, 4], &value, b"message"]);
        let mut randomness = [0; 16];
        Hash::randomness(&PARAMETER, &value, leaf, b"message", &mut randomness);
        assert_eq!(randomness, expected[..16]);
    }

    proptest! {
        #[test]
        fn sha256_hash_matches_digest_hash(
            parameter: [u8; 24],
            value: [u8; 24],
            leaf: u32,
            chain: u8,
            step: u8,
            // Covers message hashes of one block, of two blocks, and those
            // that are left to `DigestHash`.
            randomness in prop::collection::vec(any::<u8>(), 0..=32),
            message in prop::collection::vec(any::<u8>(), 0..=120),
            chain_len in prop::sample::select(Vec::from([2usize, 16, 32, 256])),
        ) {
            let tweak = ChainTweak { leaf, chain, step };
            prop_assert_eq!(
                Sha256Hash::<24, 24>::chain(&parameter, tweak, &value),
                Hash::chain(&parameter, tweak, &value)
            );

            let mut expected = [0; 32];
            let mut digits = [0; 32];
            Hash::message(&parameter, leaf, &randomness, &message, chain_len, &mut expected);
            Sha256Hash::<24, 24>::message(
                &parameter, leaf, &randomness, &message, chain_len, &mut digits,
            );
            prop_assert_eq!(digits, expected);
        }

        #[test]
        fn sha256_hash_matches_digest_hash_with_full_outputs(
            parameter: [u8; 16],
            value: [u8; 32],
            leaf: u32,
            chain: u8,
            step: u8,
        ) {
            let tweak = ChainTweak { leaf, chain, step };
            prop_assert_eq!(
                Sha256Hash::<32, 16>::chain(&parameter, tweak, &value),
                DigestHash::<Sha256, 32, 16>::chain(&parameter, tweak, &value)
            );
        }
    }
}
