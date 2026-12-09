//! Winternitz one-time signatures.
//!
//! The functions here take the index of the one-time key as an argument and
//! keep no state. A one-time key that signs two different messages lets
//! anyone forge signatures under it, so callers must track which keys have
//! signed. [`xmss`](crate::xmss) and [`ax`](crate::ax) do that.

use crate::{
    Error,
    encoding::Encoding,
    hash::{ChainTweak, TweakableHash},
};
use core::marker::PhantomData;

/// A one-time signature: the signing randomness and one value from each chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature<const N: usize, const V: usize, const R: usize> {
    pub randomness: [u8; R],
    pub chains: [[u8; N]; V],
}

impl<const N: usize, const V: usize, const R: usize> Signature<N, V, R> {
    /// Length of the encoding: the randomness followed by the chain values.
    pub const LEN: usize = R + N * V;

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (randomness, chains) = bytes.split_at(R);
        let mut signature = Self {
            randomness: [0; R],
            chains: [[0; N]; V],
        };
        signature.randomness.copy_from_slice(randomness);
        signature.chains.as_flattened_mut().copy_from_slice(chains);
        Ok(signature)
    }

    /// Writes the encoding to `bytes`, which must be [`Self::LEN`] long.
    pub fn to_bytes(&self, bytes: &mut [u8]) -> Result<(), Error> {
        if bytes.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (randomness, chains) = bytes.split_at_mut(R);
        randomness.copy_from_slice(&self.randomness);
        chains.copy_from_slice(self.chains.as_flattened());
        Ok(())
    }
}

/// The one-time signature scheme with `V` chains of `N`-byte values and `R`
/// bytes of signing randomness.
pub struct Wots<H, E, const N: usize, const V: usize, const R: usize>(PhantomData<(H, E)>);

impl<H: TweakableHash<N>, E: Encoding<V>, const N: usize, const V: usize, const R: usize>
    Wots<H, E, N, V, R>
{
    const CHECK: () = {
        // Chain indices and digits are bytes.
        assert!(V >= 1 && V <= 256);
        assert!(E::CHAIN_LEN.is_power_of_two() && E::CHAIN_LEN >= 2 && E::CHAIN_LEN <= 256);
        assert!(E::MESSAGE_DIGITS <= V);
        // The attempts at signing must not run out of randomness values.
        assert!(R >= 4 || E::MAX_ATTEMPTS as u64 <= 1 << (8 * R));
    };

    /// The position of the end of every chain.
    const LAST: [u8; V] = [(E::CHAIN_LEN - 1) as u8; V];

    /// Computes the public key of one-time key `leaf`.
    pub fn public_key(parameter: &H::Parameter, seed: &[u8; N], leaf: u32) -> [u8; N] {
        let () = Self::CHECK;
        let mut ends = Self::secrets(parameter, seed, leaf);
        Self::walk(parameter, leaf, &[0; V], &Self::LAST, &mut ends);
        H::leaf(parameter, leaf, &ends)
    }

    /// Signs `message` with one-time key `leaf`.
    ///
    /// Signing is deterministic, so signing the same message again gives the
    /// same signature. The key must never sign a different message.
    pub fn sign(
        parameter: &H::Parameter,
        seed: &[u8; N],
        leaf: u32,
        message: &[u8],
    ) -> Result<Signature<N, V, R>, Error> {
        let () = Self::CHECK;
        let mut randomness = [0; R];
        H::randomness(parameter, seed, leaf, message, &mut randomness);
        for _ in 0..E::MAX_ATTEMPTS {
            let Some(codeword) = Self::codeword(parameter, leaf, &randomness, message) else {
                increment(&mut randomness);
                continue;
            };
            let mut chains = Self::secrets(parameter, seed, leaf);
            Self::walk(parameter, leaf, &[0; V], &codeword, &mut chains);
            return Ok(Signature { randomness, chains });
        }
        Err(Error::EncodingFailed)
    }

    /// Computes the public key that `signature` is valid under as a signature
    /// of `message` by one-time key `leaf`. The signature is valid if this is
    /// the public key of that one-time key.
    pub fn public_key_from_signature(
        parameter: &H::Parameter,
        leaf: u32,
        message: &[u8],
        signature: &Signature<N, V, R>,
    ) -> Result<[u8; N], Error> {
        let () = Self::CHECK;
        let codeword = Self::codeword(parameter, leaf, &signature.randomness, message)
            .ok_or(Error::InvalidSignature)?;
        let mut ends = signature.chains;
        Self::walk(parameter, leaf, &codeword, &Self::LAST, &mut ends);
        Ok(H::leaf(parameter, leaf, &ends))
    }

    fn codeword(
        parameter: &H::Parameter,
        leaf: u32,
        randomness: &[u8; R],
        message: &[u8],
    ) -> Option<[u8; V]> {
        let mut codeword = [0; V];
        H::message(
            parameter,
            leaf,
            randomness,
            message,
            E::CHAIN_LEN,
            &mut codeword[..E::MESSAGE_DIGITS],
        );
        debug_assert!(
            codeword
                .iter()
                .all(|&digit| usize::from(digit) < E::CHAIN_LEN)
        );
        E::encode(&mut codeword).then_some(codeword)
    }

    fn secrets(parameter: &H::Parameter, seed: &[u8; N], leaf: u32) -> [[u8; N]; V] {
        core::array::from_fn(|chain| H::chain_secret(parameter, seed, leaf, chain as u8))
    }

    /// Advances the value of every chain from its position in `from` to its
    /// position in `to`.
    ///
    /// The chains take turns to advance by one step. Consecutive hashes then
    /// belong to different chains and do not depend on each other, so the
    /// processor can work on several at once. Finishing one chain before the
    /// next takes about twice as long.
    fn walk(
        parameter: &H::Parameter,
        leaf: u32,
        from: &[u8; V],
        to: &[u8; V],
        values: &mut [[u8; N]; V],
    ) {
        for round in 1..E::CHAIN_LEN {
            for (chain, value) in values.iter_mut().enumerate() {
                let step = usize::from(from[chain]) + round;
                if step <= usize::from(to[chain]) {
                    let tweak = ChainTweak {
                        leaf,
                        chain: chain as u8,
                        step: step as u8,
                    };
                    *value = H::chain(parameter, tweak, value);
                }
            }
        }
    }
}

/// Adds one to a big-endian integer, wrapping around at its maximum.
fn increment(integer: &mut [u8]) {
    for byte in integer.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        encoding::{Checksum, TargetSum},
        hash::DigestHash,
    };
    use proptest::prelude::*;
    use sha2::Sha256;
    use std::vec::Vec;

    type Hash = DigestHash<Sha256, 24, 24>;
    type Classic = Wots<DigestHash<Sha256, 16, 16>, Checksum<16>, 16, 35, 16>;

    const PARAMETER: [u8; 24] = [1; 24];
    const SEED: [u8; 24] = [2; 24];

    fn round_trip<const W: usize, const T: usize, const V: usize>() {
        type Scheme<const W: usize, const T: usize, const V: usize> =
            Wots<Hash, TargetSum<W, T>, 24, V, 16>;

        let public_key = Scheme::<W, T, V>::public_key(&PARAMETER, &SEED, 7);
        let signature = Scheme::<W, T, V>::sign(&PARAMETER, &SEED, 7, b"message").unwrap();

        let recovered = |leaf, message: &[u8], signature| {
            Scheme::<W, T, V>::public_key_from_signature(&PARAMETER, leaf, message, signature)
        };
        assert_eq!(recovered(7, b"message", &signature), Ok(public_key));
        assert_ne!(recovered(8, b"message", &signature), Ok(public_key));
        assert_ne!(recovered(7, b"massage", &signature), Ok(public_key));

        let mut tampered = signature.clone();
        tampered.chains[V - 1][0] ^= 1;
        assert_ne!(recovered(7, b"message", &tampered), Ok(public_key));
    }

    // The parameterizations of Table 13 of the Alpenglow paper.
    #[test]
    fn target_sum_round_trips() {
        round_trip::<16, 360, 48>();
        round_trip::<32, 604, 39>();
        round_trip::<32, 781, 39>();
        round_trip::<64, 1008, 32>();
        round_trip::<128, 1778, 28>();
        round_trip::<256, 3060, 24>();
        round_trip::<256, 3931, 24>();
    }

    #[test]
    fn signature_sizes_match_the_alpenglow_paper() {
        assert_eq!(Signature::<24, 48, 16>::LEN, 1168);
        assert_eq!(Signature::<24, 39, 16>::LEN, 952);
        assert_eq!(Signature::<24, 32, 16>::LEN, 784);
        assert_eq!(Signature::<24, 28, 16>::LEN, 688);
        assert_eq!(Signature::<24, 24, 16>::LEN, 592);
    }

    #[test]
    fn signature_encoding_round_trips() {
        let signature = Classic::sign(&[1; 16], &[2; 16], 0, b"message").unwrap();
        let mut bytes = [0; Signature::<16, 35, 16>::LEN];
        signature.to_bytes(&mut bytes).unwrap();
        assert_eq!(bytes[..16], signature.randomness);
        assert_eq!(bytes[16..32], signature.chains[0]);
        assert_eq!(Signature::from_bytes(&bytes), Ok(signature.clone()));

        assert_eq!(
            signature.to_bytes(&mut bytes[1..]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Signature::<16, 35, 16>::from_bytes(&bytes[1..]),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn unreachable_target_sum_fails() {
        // The digits of a message hash almost never sum to 1.
        type Scheme = Wots<Hash, TargetSum<32, 1>, 24, 39, 16>;
        assert_eq!(
            Scheme::sign(&PARAMETER, &SEED, 0, b"message"),
            Err(Error::EncodingFailed)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn classic_round_trips(
            parameter: [u8; 16],
            seed: [u8; 16],
            leaf: u32,
            message: Vec<u8>,
            other: Vec<u8>,
        ) {
            prop_assume!(message != other);
            let public_key = Classic::public_key(&parameter, &seed, leaf);
            let signature = Classic::sign(&parameter, &seed, leaf, &message).unwrap();
            prop_assert_eq!(
                Classic::public_key_from_signature(&parameter, leaf, &message, &signature),
                Ok(public_key)
            );
            prop_assert_ne!(
                Classic::public_key_from_signature(&parameter, leaf, &other, &signature),
                Ok(public_key)
            );
        }
    }
}
