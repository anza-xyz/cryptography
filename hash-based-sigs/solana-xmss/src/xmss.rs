//! The classic stateful scheme.
//!
//! A key holds `2^HEIGHT` one-time keys under one Merkle root and uses them in
//! order. A signature carries the index of its one-time key and the
//! authentication path of that key.

use crate::{
    Error,
    encoding::Encoding,
    hash::TweakableHash,
    merkle,
    wots::{self, Wots},
};
use core::marker::PhantomData;

#[cfg(feature = "alloc")]
use crate::merkle::MerkleTree;
#[cfg(feature = "alloc")]
use zeroize::Zeroizing;

/// A signature: the index of the one-time key, its signature, and its
/// authentication path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature<const N: usize, const V: usize, const R: usize, const HEIGHT: usize> {
    pub leaf: u32,
    pub one_time: wots::Signature<N, V, R>,
    pub path: [[u8; N]; HEIGHT],
}

impl<const N: usize, const V: usize, const R: usize, const HEIGHT: usize>
    Signature<N, V, R, HEIGHT>
{
    /// Length of the encoding: the big-endian leaf index, the one-time
    /// signature, and the path from level 0 up.
    pub const LEN: usize = 4 + wots::Signature::<N, V, R>::LEN + N * HEIGHT;

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (leaf, bytes) = bytes.split_at(4);
        let (one_time, path) = bytes.split_at(wots::Signature::<N, V, R>::LEN);
        let mut signature = Self {
            leaf: u32::from_be_bytes([leaf[0], leaf[1], leaf[2], leaf[3]]),
            one_time: wots::Signature::from_bytes(one_time)?,
            path: [[0; N]; HEIGHT],
        };
        signature.path.as_flattened_mut().copy_from_slice(path);
        Ok(signature)
    }

    /// Writes the encoding to `bytes`, which must be [`Self::LEN`] long.
    pub fn to_bytes(&self, bytes: &mut [u8]) -> Result<(), Error> {
        if bytes.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (leaf, bytes) = bytes.split_at_mut(4);
        let (one_time, path) = bytes.split_at_mut(wots::Signature::<N, V, R>::LEN);
        leaf.copy_from_slice(&self.leaf.to_be_bytes());
        self.one_time.to_bytes(one_time)?;
        path.copy_from_slice(self.path.as_flattened());
        Ok(())
    }
}

/// A public key: the public parameter and the Merkle root.
pub struct PublicKey<
    H: TweakableHash<N>,
    E,
    const N: usize,
    const V: usize,
    const R: usize,
    const HEIGHT: usize,
> {
    parameter: H::Parameter,
    root: [u8; N],
    _encoding: PhantomData<E>,
}

impl<
    H: TweakableHash<N>,
    E: Encoding<V>,
    const N: usize,
    const V: usize,
    const R: usize,
    const HEIGHT: usize,
> PublicKey<H, E, N, V, R, HEIGHT>
{
    const CHECK: () = assert!(HEIGHT <= merkle::MAX_HEIGHT as usize);

    pub fn new(parameter: H::Parameter, root: [u8; N]) -> Self {
        let () = Self::CHECK;
        Self {
            parameter,
            root,
            _encoding: PhantomData,
        }
    }

    pub fn parameter(&self) -> &H::Parameter {
        &self.parameter
    }

    pub fn root(&self) -> &[u8; N] {
        &self.root
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &Signature<N, V, R, HEIGHT>,
    ) -> Result<(), Error> {
        if u64::from(signature.leaf) >> HEIGHT != 0 {
            return Err(Error::InvalidSignature);
        }
        let one_time_key = Wots::<H, E, N, V, R>::public_key_from_signature(
            &self.parameter,
            signature.leaf,
            message,
            &signature.one_time,
        )?;
        let root = merkle::root_from_path::<H, N>(
            &self.parameter,
            signature.leaf,
            &one_time_key,
            &signature.path,
        );
        if root == self.root {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// A signing key.
///
/// The key is only secure while every one-time key signs at most one message.
/// [`sign`](Self::sign) moves to the next one-time key on every call, but the
/// key itself is not persistent: a caller that keeps a key across restarts
/// must store [`next_leaf`](Self::next_leaf) durably before it releases a
/// signature, and must never [`resume`](Self::resume) from an older value.
#[cfg(feature = "alloc")]
pub struct SigningKey<
    H: TweakableHash<N>,
    E,
    const N: usize,
    const V: usize,
    const R: usize,
    const HEIGHT: usize,
> {
    public_key: PublicKey<H, E, N, V, R, HEIGHT>,
    seed: Zeroizing<[u8; N]>,
    tree: MerkleTree<N>,
    next_leaf: u64,
}

#[cfg(feature = "alloc")]
impl<
    H: TweakableHash<N>,
    E: Encoding<V>,
    const N: usize,
    const V: usize,
    const R: usize,
    const HEIGHT: usize,
> SigningKey<H, E, N, V, R, HEIGHT>
{
    /// Derives the key of a public parameter and a secret seed. This computes
    /// every one-time public key.
    pub fn new(parameter: H::Parameter, seed: [u8; N]) -> Self {
        Self::resume(parameter, seed, 0)
    }

    /// Derives the key like [`new`](Self::new) and continues from one-time
    /// key `next_leaf`.
    pub fn resume(parameter: H::Parameter, seed: [u8; N], next_leaf: u64) -> Self {
        let seed = Zeroizing::new(seed);
        let tree = MerkleTree::new::<H>(&parameter, HEIGHT as u32, |leaf| {
            Wots::<H, E, N, V, R>::public_key(&parameter, &seed, leaf)
        });
        Self {
            public_key: PublicKey::new(parameter, *tree.root()),
            seed,
            tree,
            next_leaf,
        }
    }

    pub fn public_key(&self) -> &PublicKey<H, E, N, V, R, HEIGHT> {
        &self.public_key
    }

    /// Index of the one-time key that the next signature uses.
    pub fn next_leaf(&self) -> u64 {
        self.next_leaf
    }

    pub fn sign(&mut self, message: &[u8]) -> Result<Signature<N, V, R, HEIGHT>, Error> {
        if self.next_leaf >> HEIGHT != 0 {
            return Err(Error::KeyExhausted);
        }
        let leaf = self.next_leaf as u32;
        let one_time =
            Wots::<H, E, N, V, R>::sign(&self.public_key.parameter, &self.seed, leaf, message)?;
        let mut path = [[0; N]; HEIGHT];
        for (node, sibling) in path.iter_mut().zip(self.tree.path(leaf)) {
            *node = sibling;
        }
        self.next_leaf += 1;
        Ok(Signature {
            leaf,
            one_time,
            path,
        })
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{encoding::Checksum, hash::DigestHash};
    use sha2::Sha256;

    type Hash = DigestHash<Sha256, 32, 32>;
    type Key = SigningKey<Hash, Checksum<16>, 32, 67, 32, 3>;
    type Sig = Signature<32, 67, 32, 3>;

    const PARAMETER: [u8; 32] = [1; 32];
    const SEED: [u8; 32] = [2; 32];

    #[test]
    fn signs_with_every_one_time_key_once() {
        let mut key = Key::new(PARAMETER, SEED);
        for leaf in 0..8 {
            assert_eq!(key.next_leaf(), leaf);
            let message = [leaf as u8];
            let signature = key.sign(&message).unwrap();
            assert_eq!(u64::from(signature.leaf), leaf);
            assert_eq!(key.public_key().verify(&message, &signature), Ok(()));
        }
        assert_eq!(key.sign(b"message"), Err(Error::KeyExhausted));
        assert_eq!(key.next_leaf(), 8);
    }

    #[test]
    fn rejects_modified_signatures() {
        let mut key = Key::new(PARAMETER, SEED);
        key.sign(b"first").unwrap();
        let signature = key.sign(b"message").unwrap();
        let verify = |message, signature| key.public_key().verify(message, signature);
        assert_eq!(verify(b"message", &signature), Ok(()));
        assert_eq!(verify(b"massage", &signature), Err(Error::InvalidSignature));

        let mut modified = signature.clone();
        modified.leaf = 0;
        assert_eq!(verify(b"message", &modified), Err(Error::InvalidSignature));

        let mut modified = signature.clone();
        modified.leaf += 8;
        assert_eq!(verify(b"message", &modified), Err(Error::InvalidSignature));

        let mut modified = signature.clone();
        modified.path[2][0] ^= 1;
        assert_eq!(verify(b"message", &modified), Err(Error::InvalidSignature));

        let mut modified = signature.clone();
        modified.one_time.randomness[0] ^= 1;
        assert_eq!(verify(b"message", &modified), Err(Error::InvalidSignature));

        let other =
            PublicKey::<Hash, Checksum<16>, 32, 67, 32, 3>::new([3; 32], *key.public_key().root());
        assert_eq!(
            other.verify(b"message", &signature),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn resumes_from_a_stored_index() {
        let mut key = Key::new(PARAMETER, SEED);
        key.sign(b"first").unwrap();
        let expected = key.sign(b"second").unwrap();

        let mut resumed = Key::resume(PARAMETER, SEED, 1);
        assert_eq!(resumed.public_key().root(), key.public_key().root());
        assert_eq!(resumed.sign(b"second"), Ok(expected));

        let mut exhausted = Key::resume(PARAMETER, SEED, 8);
        assert_eq!(exhausted.sign(b"message"), Err(Error::KeyExhausted));
    }

    #[test]
    fn signature_encoding_round_trips() {
        let mut key = Key::new(PARAMETER, SEED);
        key.sign(b"first").unwrap();
        let signature = key.sign(b"message").unwrap();

        assert_eq!(Sig::LEN, 4 + 32 + 67 * 32 + 3 * 32);
        let mut bytes = [0; Sig::LEN];
        signature.to_bytes(&mut bytes).unwrap();
        assert_eq!(bytes[..4], [0, 0, 0, 1]);
        assert_eq!(bytes[Sig::LEN - 32..], signature.path[2]);
        assert_eq!(Sig::from_bytes(&bytes), Ok(signature.clone()));

        assert_eq!(
            signature.to_bytes(&mut bytes[1..]),
            Err(Error::InvalidLength)
        );
        assert_eq!(Sig::from_bytes(&bytes[1..]), Err(Error::InvalidLength));
    }
}
