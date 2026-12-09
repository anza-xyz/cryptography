//! Ax, the signature scheme of the Alpenglow paper (Section 5.2).
//!
//! A validator has one key per epoch. Every slot of the epoch has a fixed
//! number of one-time keys of two kinds:
//!
//! - signature keys, which each sign one message, and
//! - commitments, which are the hash of a secret value. Revealing the value
//!   signs the one message that the commitment stands for.
//!
//! The one-time public keys of a slot are consecutive leaves of a Merkle
//! tree, and the root of the tree is the public key of the validator for the
//! epoch. Validators exchange their one-time public keys before the epoch
//! starts, so a signature normally travels without an authentication path and
//! is checked against the one-time key directly. A verifier that only knows
//! the root needs the path as well.
//!
//! # State
//!
//! Signing a second message with a signature key breaks that key.
//! [`SecretKey::sign`] refuses to do so, but it only remembers the keys it
//! has used while it is in memory. A validator must make sure through its own
//! records that it never signs two messages for the same slot and index, also
//! across restarts.
//!
//! # Format
//!
//! The paper fixes the sizes and the structure of the scheme. The following
//! are choices of this crate and may change:
//!
//! - The hash is SHA-256 truncated to 24 bytes, with the inputs of
//!   [`DigestHash`](crate::hash::DigestHash).
//! - The public parameter is 24 bytes and is not part of the public key. It
//!   should be unique to the key, for example by deriving it from the
//!   identity of the validator and the epoch.
//! - A slot takes `2^k` leaves, where `k` is the smallest value that fits its
//!   one-time keys. The signature keys come first, then the commitments.
//! - Leaves without a one-time key are zero.
//! - A commitment is one step of chain 0 of its leaf.

use crate::{
    Error,
    encoding::{Encoding, TargetSum},
    hash::{ChainTweak, Sha256Hash, TweakableHash},
    merkle::{self, MAX_HEIGHT},
    wots::{self, Wots},
};
use core::marker::PhantomData;

#[cfg(feature = "alloc")]
use crate::merkle::MerkleTree;
#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
#[cfg(feature = "alloc")]
use zeroize::Zeroizing;

/// SHA-256 truncated to 192 bits with a 192-bit public parameter. A chain
/// step is a single SHA-256 block.
pub type Sha256_192 = Sha256Hash<24, 24>;

/// Ax with chains of length 32, which has 952-byte signatures.
pub mod w32 {
    use super::{Sha256_192, TargetSum};

    pub type Ax = super::Ax<Sha256_192, TargetSum<32, 781>, 24, 39, 16>;
    #[cfg(feature = "alloc")]
    pub type SecretKey = super::SecretKey<Sha256_192, TargetSum<32, 781>, 24, 39, 16>;
    pub type Signature = crate::wots::Signature<24, 39, 16>;
}

/// Ax with chains of length 256, which has 592-byte signatures.
pub mod w256 {
    use super::{Sha256_192, TargetSum};

    pub type Ax = super::Ax<Sha256_192, TargetSum<256, 3931>, 24, 24, 16>;
    #[cfg(feature = "alloc")]
    pub type SecretKey = super::SecretKey<Sha256_192, TargetSum<256, 3931>, 24, 24, 16>;
    pub type Signature = crate::wots::Signature<24, 24, 16>;
}

/// The one-time keys of an epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    slots: u32,
    signatures_per_slot: u8,
    commitments_per_slot: u8,
}

impl Layout {
    /// The layout of the Alpenglow paper: 18,000 slots with 9 signature keys
    /// and 4 commitments each, in a tree of height 19.
    pub const ALPENGLOW: Self = Self {
        slots: 18_000,
        signatures_per_slot: 9,
        commitments_per_slot: 4,
    };

    pub const fn new(
        slots: u32,
        signatures_per_slot: u8,
        commitments_per_slot: u8,
    ) -> Result<Self, Error> {
        let layout = Self {
            slots,
            signatures_per_slot,
            commitments_per_slot,
        };
        if slots == 0
            || layout.keys_per_slot() == 0
            || layout.slot_height() + ceil_log2(slots) > MAX_HEIGHT
        {
            return Err(Error::InvalidLayout);
        }
        Ok(layout)
    }

    /// Height of the Merkle tree.
    pub const fn height(&self) -> u32 {
        self.slot_height() + ceil_log2(self.slots)
    }

    /// Number of one-time keys.
    pub const fn keys(&self) -> usize {
        self.slots as usize * self.keys_per_slot() as usize
    }

    /// Leaf of a signature key.
    pub const fn signature_leaf(&self, slot: u32, index: u8) -> Result<u32, Error> {
        if slot >= self.slots || index >= self.signatures_per_slot {
            return Err(Error::InvalidIndex);
        }
        Ok(slot << self.slot_height() | index as u32)
    }

    /// Leaf of a commitment.
    pub const fn commitment_leaf(&self, slot: u32, index: u8) -> Result<u32, Error> {
        if slot >= self.slots || index >= self.commitments_per_slot {
            return Err(Error::InvalidIndex);
        }
        Ok(slot << self.slot_height() | (self.signatures_per_slot as u32 + index as u32))
    }

    const fn keys_per_slot(&self) -> u32 {
        self.signatures_per_slot as u32 + self.commitments_per_slot as u32
    }

    const fn slot_height(&self) -> u32 {
        ceil_log2(self.keys_per_slot())
    }

    /// Slot of the one-time key at `leaf` and its position within the slot,
    /// if the leaf has a one-time key.
    const fn locate(&self, leaf: u32) -> Option<(u32, u32)> {
        let slot = leaf >> self.slot_height();
        let position = leaf & ((1 << self.slot_height()) - 1);
        if slot < self.slots && position < self.keys_per_slot() {
            Some((slot, position))
        } else {
            None
        }
    }

    /// Position of the one-time key at `leaf` in the list of one-time keys.
    const fn key_index(&self, leaf: u32) -> Option<usize> {
        match self.locate(leaf) {
            Some((slot, position)) => {
                Some(slot as usize * self.keys_per_slot() as usize + position as usize)
            }
            None => None,
        }
    }
}

const fn ceil_log2(x: u32) -> u32 {
    u32::BITS - (x - 1).leading_zeros()
}

/// The public part of a key that is known before the key is generated: its
/// layout and its public parameter. This is what verification needs next to
/// the one-time public keys or the root.
///
/// The list of one-time public keys that the methods take is the one that
/// [`SecretKey::one_time_keys`] returns: slot by slot, with the signature
/// keys of a slot followed by its commitments.
pub struct Ax<H: TweakableHash<N>, E, const N: usize, const V: usize, const R: usize> {
    layout: Layout,
    parameter: H::Parameter,
    _encoding: PhantomData<E>,
}

impl<H: TweakableHash<N>, E: Encoding<V>, const N: usize, const V: usize, const R: usize>
    Ax<H, E, N, V, R>
{
    pub fn new(layout: Layout, parameter: H::Parameter) -> Self {
        Self {
            layout,
            parameter,
            _encoding: PhantomData,
        }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn parameter(&self) -> &H::Parameter {
        &self.parameter
    }

    /// Computes the root that a list of one-time public keys belongs to.
    pub fn root(&self, one_time_keys: &[[u8; N]]) -> Result<[u8; N], Error> {
        if one_time_keys.len() != self.layout.keys() {
            return Err(Error::InvalidLength);
        }
        let leaf = |leaf| match self.layout.key_index(leaf) {
            Some(index) => one_time_keys[index],
            None => [0; N],
        };
        Ok(merkle::root::<H, N>(
            &self.parameter,
            self.layout.height(),
            leaf,
        ))
    }

    /// Verifies a signature against the one-time public keys.
    pub fn verify(
        &self,
        one_time_keys: &[[u8; N]],
        slot: u32,
        index: u8,
        message: &[u8],
        signature: &wots::Signature<N, V, R>,
    ) -> Result<(), Error> {
        let leaf = self.layout.signature_leaf(slot, index)?;
        let one_time_key = self.signature_key(leaf, message, signature)?;
        self.check_key(one_time_keys, leaf, &one_time_key)
    }

    /// Verifies the revealed value of a commitment against the one-time
    /// public keys.
    pub fn verify_commitment(
        &self,
        one_time_keys: &[[u8; N]],
        slot: u32,
        index: u8,
        value: &[u8; N],
    ) -> Result<(), Error> {
        let leaf = self.layout.commitment_leaf(slot, index)?;
        self.check_key(one_time_keys, leaf, &self.commitment(leaf, value))
    }

    /// Verifies a signature and the authentication path of its one-time key
    /// against the root.
    pub fn verify_with_path(
        &self,
        root: &[u8; N],
        slot: u32,
        index: u8,
        message: &[u8],
        signature: &wots::Signature<N, V, R>,
        path: &[[u8; N]],
    ) -> Result<(), Error> {
        let leaf = self.layout.signature_leaf(slot, index)?;
        let one_time_key = self.signature_key(leaf, message, signature)?;
        self.check_path(root, leaf, &one_time_key, path)
    }

    /// Verifies the revealed value of a commitment and the authentication
    /// path of the commitment against the root.
    pub fn verify_commitment_with_path(
        &self,
        root: &[u8; N],
        slot: u32,
        index: u8,
        value: &[u8; N],
        path: &[[u8; N]],
    ) -> Result<(), Error> {
        let leaf = self.layout.commitment_leaf(slot, index)?;
        self.check_path(root, leaf, &self.commitment(leaf, value), path)
    }

    fn signature_key(
        &self,
        leaf: u32,
        message: &[u8],
        signature: &wots::Signature<N, V, R>,
    ) -> Result<[u8; N], Error> {
        Wots::<H, E, N, V, R>::public_key_from_signature(&self.parameter, leaf, message, signature)
    }

    fn commitment(&self, leaf: u32, value: &[u8; N]) -> [u8; N] {
        let tweak = ChainTweak {
            leaf,
            chain: 0,
            step: 1,
        };
        H::chain(&self.parameter, tweak, value)
    }

    fn check_key(
        &self,
        one_time_keys: &[[u8; N]],
        leaf: u32,
        one_time_key: &[u8; N],
    ) -> Result<(), Error> {
        if one_time_keys.len() != self.layout.keys() {
            return Err(Error::InvalidLength);
        }
        let index = self.layout.key_index(leaf).ok_or(Error::InvalidIndex)?;
        if one_time_keys[index] == *one_time_key {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    fn check_path(
        &self,
        root: &[u8; N],
        leaf: u32,
        one_time_key: &[u8; N],
        path: &[[u8; N]],
    ) -> Result<(), Error> {
        if path.len() != self.layout.height() as usize {
            return Err(Error::InvalidLength);
        }
        if merkle::root_from_path::<H, N>(&self.parameter, leaf, one_time_key, path) == *root {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// The secret key of a validator for an epoch.
#[cfg(feature = "alloc")]
pub struct SecretKey<H: TweakableHash<N>, E, const N: usize, const V: usize, const R: usize> {
    ax: Ax<H, E, N, V, R>,
    seed: Zeroizing<[u8; N]>,
    tree: MerkleTree<N>,
    /// One bit per leaf, set once the signature key at the leaf has signed.
    signed: Vec<u64>,
}

#[cfg(feature = "alloc")]
impl<H: TweakableHash<N>, E: Encoding<V>, const N: usize, const V: usize, const R: usize>
    SecretKey<H, E, N, V, R>
{
    /// Derives the key of a public parameter and a secret seed. This computes
    /// every one-time public key.
    pub fn new(layout: Layout, parameter: H::Parameter, seed: [u8; N]) -> Self {
        let ax = Ax::new(layout, parameter);
        let seed = Zeroizing::new(seed);
        let tree = MerkleTree::new::<H>(&ax.parameter, layout.height(), |leaf| {
            match layout.locate(leaf) {
                Some((_, position)) if position < layout.signatures_per_slot.into() => {
                    Wots::<H, E, N, V, R>::public_key(&ax.parameter, &seed, leaf)
                }
                Some(_) => ax.commitment(leaf, &H::chain_secret(&ax.parameter, &seed, leaf, 0)),
                None => [0; N],
            }
        });
        let signed = vec![0; (1usize << layout.height()).div_ceil(64)];
        Self {
            ax,
            seed,
            tree,
            signed,
        }
    }

    pub fn ax(&self) -> &Ax<H, E, N, V, R> {
        &self.ax
    }

    pub fn root(&self) -> &[u8; N] {
        self.tree.root()
    }

    /// The one-time public keys, which other validators need to verify
    /// signatures without authentication paths.
    pub fn one_time_keys(&self) -> Vec<[u8; N]> {
        (0u32..)
            .zip(self.tree.leaves())
            .filter(|&(leaf, _)| self.ax.layout.locate(leaf).is_some())
            .map(|(_, one_time_key)| *one_time_key)
            .collect()
    }

    /// Signs a message with a signature key that has not signed before.
    pub fn sign(
        &mut self,
        slot: u32,
        index: u8,
        message: &[u8],
    ) -> Result<wots::Signature<N, V, R>, Error> {
        let leaf = self.ax.layout.signature_leaf(slot, index)?;
        let (word, bit) = (leaf as usize / 64, 1 << (leaf % 64));
        if self.signed[word] & bit != 0 {
            return Err(Error::KeyReused);
        }
        let signature = Wots::<H, E, N, V, R>::sign(&self.ax.parameter, &self.seed, leaf, message)?;
        self.signed[word] |= bit;
        Ok(signature)
    }

    /// Reveals the value of a commitment.
    pub fn reveal(&self, slot: u32, index: u8) -> Result<[u8; N], Error> {
        let leaf = self.ax.layout.commitment_leaf(slot, index)?;
        Ok(H::chain_secret(&self.ax.parameter, &self.seed, leaf, 0))
    }

    /// The authentication path of a signature key.
    pub fn signature_path(&self, slot: u32, index: u8) -> Result<Vec<[u8; N]>, Error> {
        let leaf = self.ax.layout.signature_leaf(slot, index)?;
        Ok(self.tree.path(leaf).collect())
    }

    /// The authentication path of a commitment.
    pub fn commitment_path(&self, slot: u32, index: u8) -> Result<Vec<[u8; N]>, Error> {
        let leaf = self.ax.layout.commitment_leaf(slot, index)?;
        Ok(self.tree.path(leaf).collect())
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use digest::Digest;
    use hex_literal::hex;
    use sha2::Sha256;

    const PARAMETER: [u8; 24] = [1; 24];
    const SEED: [u8; 24] = [2; 24];

    /// Three slots with two signature keys and one commitment each.
    fn layout() -> Layout {
        Layout::new(3, 2, 1).unwrap()
    }

    #[test]
    fn alpenglow_layout_matches_the_paper() {
        assert_eq!(Layout::new(18_000, 9, 4), Ok(Layout::ALPENGLOW));
        assert_eq!(Layout::ALPENGLOW.height(), 19);
        assert_eq!(Layout::ALPENGLOW.keys(), 13 * 18_000);
        assert_eq!(w32::Signature::LEN, 952);
        assert_eq!(w256::Signature::LEN, 592);
    }

    #[test]
    fn layout_places_slots_in_subtrees() {
        let layout = Layout::ALPENGLOW;
        assert_eq!(layout.signature_leaf(0, 0), Ok(0));
        assert_eq!(layout.signature_leaf(2, 8), Ok(2 * 16 + 8));
        assert_eq!(layout.commitment_leaf(2, 0), Ok(2 * 16 + 9));
        assert_eq!(layout.commitment_leaf(17_999, 3), Ok(17_999 * 16 + 12));

        assert_eq!(layout.signature_leaf(18_000, 0), Err(Error::InvalidIndex));
        assert_eq!(layout.signature_leaf(0, 9), Err(Error::InvalidIndex));
        assert_eq!(layout.commitment_leaf(18_000, 0), Err(Error::InvalidIndex));
        assert_eq!(layout.commitment_leaf(0, 4), Err(Error::InvalidIndex));

        assert_eq!(layout.key_index(2 * 16 + 9), Some(2 * 13 + 9));
        assert_eq!(layout.key_index(2 * 16 + 12), Some(2 * 13 + 12));
        assert_eq!(layout.key_index(2 * 16 + 13), None);
        assert_eq!(layout.key_index(18_000 * 16), None);
    }

    #[test]
    fn layout_rejects_empty_and_oversized_trees() {
        assert_eq!(Layout::new(0, 9, 4), Err(Error::InvalidLayout));
        assert_eq!(Layout::new(1, 0, 0), Err(Error::InvalidLayout));
        assert_eq!(Layout::new(u32::MAX, 1, 1), Err(Error::InvalidLayout));

        let layout = Layout::new(u32::MAX, 1, 0).unwrap();
        assert_eq!(layout.height(), 32);
        assert_eq!(layout.signature_leaf(u32::MAX - 1, 0), Ok(u32::MAX - 1));
        assert_eq!(Layout::new(1, 0, 1).unwrap().height(), 0);
    }

    #[test]
    fn signatures_verify_against_one_time_keys() {
        let mut secret_key = w32::SecretKey::new(layout(), PARAMETER, SEED);
        let ax = w32::Ax::new(layout(), PARAMETER);
        let keys = secret_key.one_time_keys();
        assert_eq!(keys.len(), 9);
        assert_eq!(ax.root(&keys).as_ref(), Ok(secret_key.root()));

        let signature = secret_key.sign(1, 1, b"message").unwrap();
        assert_eq!(ax.verify(&keys, 1, 1, b"message", &signature), Ok(()));
        assert_eq!(
            ax.verify(&keys, 1, 1, b"massage", &signature),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify(&keys, 1, 0, b"message", &signature),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify(&keys, 2, 1, b"message", &signature),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify(&keys, 1, 2, b"message", &signature),
            Err(Error::InvalidIndex)
        );
        assert_eq!(
            ax.verify(&keys[1..], 1, 1, b"message", &signature),
            Err(Error::InvalidLength)
        );
        assert_eq!(ax.root(&keys[1..]), Err(Error::InvalidLength));

        let other = w32::Ax::new(layout(), [3; 24]);
        assert_eq!(
            other.verify(&keys, 1, 1, b"message", &signature),
            Err(Error::InvalidSignature)
        );
        assert_ne!(other.root(&keys).as_ref(), Ok(secret_key.root()));
    }

    #[test]
    fn commitments_verify_against_one_time_keys() {
        let secret_key = w32::SecretKey::new(layout(), PARAMETER, SEED);
        let keys = secret_key.one_time_keys();
        let ax = secret_key.ax();

        let value = secret_key.reveal(2, 0).unwrap();
        assert_eq!(secret_key.reveal(2, 0), Ok(value));
        assert_eq!(ax.verify_commitment(&keys, 2, 0, &value), Ok(()));
        assert_eq!(
            ax.verify_commitment(&keys, 1, 0, &value),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify_commitment(&keys, 2, 0, &[0; 24]),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify_commitment(&keys, 2, 1, &value),
            Err(Error::InvalidIndex)
        );
        assert_eq!(secret_key.reveal(3, 0), Err(Error::InvalidIndex));
    }

    #[test]
    fn signatures_and_commitments_verify_against_the_root() {
        let mut secret_key = w256::SecretKey::new(layout(), PARAMETER, SEED);
        let ax = w256::Ax::new(layout(), PARAMETER);
        let root = *secret_key.root();

        let signature = secret_key.sign(2, 0, b"message").unwrap();
        let path = secret_key.signature_path(2, 0).unwrap();
        assert_eq!(path.len(), 4);
        assert_eq!(
            ax.verify_with_path(&root, 2, 0, b"message", &signature, &path),
            Ok(())
        );
        assert_eq!(
            ax.verify_with_path(&root, 2, 0, b"massage", &signature, &path),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify_with_path(&root, 2, 1, b"message", &signature, &path),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify_with_path(&root, 2, 0, b"message", &signature, &path[1..]),
            Err(Error::InvalidLength)
        );

        let value = secret_key.reveal(0, 0).unwrap();
        let path = secret_key.commitment_path(0, 0).unwrap();
        assert_eq!(
            ax.verify_commitment_with_path(&root, 0, 0, &value, &path),
            Ok(())
        );
        assert_eq!(
            ax.verify_commitment_with_path(&root, 1, 0, &value, &path),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ax.verify_commitment_with_path(&[0; 24], 0, 0, &value, &path),
            Err(Error::InvalidSignature)
        );
        assert_eq!(secret_key.signature_path(0, 2), Err(Error::InvalidIndex));
        assert_eq!(secret_key.commitment_path(0, 1), Err(Error::InvalidIndex));
    }

    #[test]
    fn signature_keys_sign_once() {
        let mut secret_key = w32::SecretKey::new(layout(), PARAMETER, SEED);
        assert_eq!(secret_key.sign(3, 0, b"message"), Err(Error::InvalidIndex));
        secret_key.sign(0, 1, b"message").unwrap();
        assert_eq!(secret_key.sign(0, 1, b"message"), Err(Error::KeyReused));
        assert_eq!(secret_key.sign(0, 1, b"other"), Err(Error::KeyReused));
        secret_key.sign(0, 0, b"other").unwrap();
        secret_key.sign(1, 1, b"other").unwrap();
    }

    #[test]
    fn unused_leaves_are_zero() {
        let secret_key = w32::SecretKey::new(layout(), PARAMETER, SEED);
        let leaves = secret_key.tree.leaves();
        assert_eq!(leaves.len(), 16);
        for (leaf, one_time_key) in leaves.iter().enumerate() {
            assert_eq!(*one_time_key == [0; 24], leaf % 4 == 3 || leaf >= 12);
        }
    }

    // The formats behind these values are not final. See the module
    // documentation.
    #[test]
    fn known_answers() {
        let mut secret_key = w32::SecretKey::new(layout(), PARAMETER, SEED);
        assert_eq!(
            secret_key.root(),
            &hex!("87845cc41ef7c8d5b1bcddde504f88f9f115dd0f534f6b93")
        );
        assert_eq!(
            secret_key.reveal(1, 0).unwrap(),
            hex!("9d3e3c54ddaa6667ad25a496aeb244f57fd2feef1bdb9ca0")
        );

        let signature = secret_key.sign(1, 0, b"message").unwrap();
        let mut bytes = [0; w32::Signature::LEN];
        signature.to_bytes(&mut bytes).unwrap();
        assert_eq!(
            Sha256::digest(bytes)[..],
            hex!("8d30f7f9d278186f036a6da330f42a33b0396486363e29ce9868240d9e0b4276")
        );
    }
}
