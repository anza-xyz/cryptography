//! The SHA-512 segments of the seed chain: what each one hashes.
//!
//! The first two steps of the chain are SHA-512 evaluations, each a single block:
//!
//! ```text
//! Segment 0 (Commit):  SHA512(COMMIT_OF_SEED_DOMAIN || seed)  → commit_of_seed
//! Segment 1 (Expand):  SHA512(seed)                           → the Ed25519 scalar, before clamping
//! ```
//!
//! The commit message is 32 bytes of domain label followed by the 32 bytes of the seed.
//! The key-expansion message is the seed alone, as RFC 8032 prescribes.  The scalar
//! multiplication that turns the scalar into the public key follows the segments.
//!
//! This module works on bytes and words.  The AIR in [`crate::stark`] lays them out as a
//! trace.

use zeroize::Zeroizing;

use crate::{ED25519_SEED_LEN, Seed};

/// Number of SHA-512 segments in the seed chain (commit, expand).
pub(crate) const SEGMENT_COUNT: usize = 2;

/// Byte length of one SHA-512 block.
pub(crate) const BLOCK_LEN: usize = 128;

/// Number of 64-bit words in one SHA-512 block.
pub(crate) const BLOCK_WORDS: usize = BLOCK_LEN / 8;

/// Number of 64-bit words of the 32-byte seed, the private payload of a block.
pub(crate) const PAYLOAD_WORDS: usize = ED25519_SEED_LEN / 8;

/// Byte length of the domain label that opens the commit message.
const DOMAIN_LEN: usize = 32;

/// Domain label of the seed commitment, zero-padded to [`DOMAIN_LEN`] bytes.
const COMMIT_OF_SEED_DOMAIN: [u8; DOMAIN_LEN] = domain(b"ed25519-pokos/commit/v1");

/// Zero-pads `label` to a domain label.  Fails at compile time if the label is too long.
const fn domain(label: &[u8]) -> [u8; DOMAIN_LEN] {
    let mut out = [0_u8; DOMAIN_LEN];
    let mut i = 0;
    while i < label.len() {
        out[i] = label[i];
        i += 1;
    }
    out
}

/// One of the two SHA-512 segments of the seed chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SegmentKind {
    /// The commit segment: `SHA512(COMMIT_OF_SEED_DOMAIN || seed)`.
    Commit,
    /// The key-expansion segment: `SHA512(seed)`.
    Expand,
}

impl SegmentKind {
    /// Word index within the segment's block where the seed begins.
    ///
    /// The seed follows the domain label where there is one, and opens the block where
    /// there is none.
    pub(crate) const fn payload_word_start(self) -> usize {
        match self {
            Self::Commit => DOMAIN_LEN / 8,
            Self::Expand => 0,
        }
    }
}

/// The message whose SHA-512 digest is the seed commitment: the domain label, then the seed.
pub(crate) fn commit_message(seed: &Seed) -> Zeroizing<[u8; DOMAIN_LEN + ED25519_SEED_LEN]> {
    let mut message = Zeroizing::new([0_u8; DOMAIN_LEN + ED25519_SEED_LEN]);
    message[..DOMAIN_LEN].copy_from_slice(&COMMIT_OF_SEED_DOMAIN);
    message[DOMAIN_LEN..].copy_from_slice(seed);
    message
}

/// The single padded SHA-512 block that a segment hashes for `seed`.
///
/// The message of either segment fits one block with its padding, which is the
/// structural invariant the AIR relies on.
pub(crate) fn segment_block(kind: SegmentKind, seed: &Seed) -> Zeroizing<[u8; BLOCK_LEN]> {
    match kind {
        SegmentKind::Commit => single_block(commit_message(seed).as_slice()),
        SegmentKind::Expand => single_block(seed),
    }
}

/// Pads `message` to one SHA-512 block: the message, a `0x80` byte, zeros, and the bit
/// length of the message in the last 8 bytes.
fn single_block(message: &[u8]) -> Zeroizing<[u8; BLOCK_LEN]> {
    // The padding takes at least 17 bytes: the marker and a 128-bit length.
    assert!(
        message.len() <= BLOCK_LEN - 17,
        "message does not fit one block"
    );
    let mut block = Zeroizing::new([0_u8; BLOCK_LEN]);
    block[..message.len()].copy_from_slice(message);
    block[message.len()] = 0x80;
    block[BLOCK_LEN - 8..].copy_from_slice(&(message.len() as u64 * 8).to_be_bytes());
    block
}

/// Parses a SHA-512 block into its 16 big-endian 64-bit words.
pub(crate) fn block_words(block: &[u8; BLOCK_LEN]) -> [u64; BLOCK_WORDS] {
    let mut words = [0_u64; BLOCK_WORDS];
    for (word, chunk) in words.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    words
}

/// The seed as four big-endian 64-bit words: the words the AIR treats as the private
/// payload of a block.
pub(crate) fn payload_words(seed: &Seed) -> Zeroizing<[u64; PAYLOAD_WORDS]> {
    let mut words = Zeroizing::new([0_u64; PAYLOAD_WORDS]);
    for (word, chunk) in words.iter_mut().zip(seed.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: Seed = [7_u8; ED25519_SEED_LEN];

    #[test]
    fn every_block_holds_the_seed_at_its_payload_words() {
        for kind in [SegmentKind::Commit, SegmentKind::Expand] {
            let words = block_words(&segment_block(kind, &SEED));
            let start = kind.payload_word_start();

            assert_eq!(words[start..start + PAYLOAD_WORDS], *payload_words(&SEED));
        }
    }

    #[test]
    fn every_block_is_padded_after_its_message() {
        for (kind, message_words) in [(SegmentKind::Commit, 8), (SegmentKind::Expand, 4)] {
            let words = block_words(&segment_block(kind, &SEED));

            assert_eq!(words[message_words], 0x8000_0000_0000_0000);
            assert!(
                words[message_words + 1..BLOCK_WORDS - 1]
                    .iter()
                    .all(|w| *w == 0)
            );
            assert_eq!(words[BLOCK_WORDS - 1], 64 * message_words as u64);
        }
    }

    #[test]
    fn commit_block_opens_with_the_domain_label() {
        let block = segment_block(SegmentKind::Commit, &SEED);

        assert_eq!(block[..DOMAIN_LEN], COMMIT_OF_SEED_DOMAIN);
        assert!(COMMIT_OF_SEED_DOMAIN.starts_with(b"ed25519-pokos/commit/v1\0"));
    }
}
