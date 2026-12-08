//! Public types and helpers describing the SHA-512 segments of the seed chain.
//!
//! The seed chain is the computation proved by the STARK.  Its first two steps are
//! SHA-512 evaluations, each a single block:
//!
//! ```text
//! Segment 0 (Commit):  SHA512(COMMIT_OF_SEED_DOMAIN || seed)  → commit_of_seed
//! Segment 1 (Expand):  SHA512(seed)                           → the Ed25519 scalar, before clamping
//! ```
//!
//! The commit block is 32 bytes of domain label followed by the 32 bytes of the seed.
//! The key-expansion block is the seed alone, as RFC 8032 prescribes.  The scalar
//! multiplication that turns the scalar into the public key follows the segments.
//!
//! The types in this module describe this layout at the *witness* level (before the
//! STARK circuit is involved).

use crate::{
    COMMIT_OF_SEED_DOMAIN, Context, DigestBytes, FIXED_BLOCK_WORDS, PAYLOAD_WORD_COUNT,
    PublicKeyBytes, Seed, block_words, fixed_single_block, key_expansion_block,
};

/// Number of SHA-512 segments in the seed chain (commit, expand).
pub const ACTIVE_SEGMENT_COUNT: usize = 2;

/// Total number of AIR trace rows: the two segments, then the scalar multiplication,
/// padded to a power of two.
pub const ACTIVE_AIR_TRACE_ROWS: usize = (ACTIVE_SEGMENT_COUNT * crate::sha512::SEGMENT_ROWS
    + crate::sha512::SCALAR_MUL_ROWS)
    .next_power_of_two();

/// Number of columns in the AIR trace.
pub const ACTIVE_AIR_TRACE_COLS: usize = crate::sha512::AIR_WIDTH;

/// Identifies which of the two seed-chain segments a layout or constraint belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentKind {
    /// The commit segment: `SHA512(COMMIT_OF_SEED_DOMAIN || seed)`.
    Commit,
    /// The key-expansion segment: `SHA512(seed)`.
    Expand,
}

impl SegmentKind {
    /// Word index within the segment's block where the 32-byte payload begins.
    ///
    /// The payload follows the domain label where there is one, and opens the block
    /// where there is none.
    pub const fn payload_word_start(self) -> usize {
        match self {
            Self::Commit => 4,
            Self::Expand => 0,
        }
    }
}

/// The public outputs of the seed chain, visible to the verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateSeedChainPublic {
    /// `SHA512(COMMIT_OF_SEED_DOMAIN || seed)`.
    pub commit_of_seed: DigestBytes,
    /// The Ed25519 public key whose secret key is the seed.
    pub public_key: PublicKeyBytes,
    /// What the proof is bound to.
    pub context: Context,
}

/// The fully expanded block layout for a single seed-chain segment.
///
/// This captures the concrete word decomposition used by the AIR trace builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedSegmentLayout {
    /// Which segment this layout corresponds to.
    pub kind: SegmentKind,
    /// The four 64-bit words of the 32-byte payload.
    pub payload_words: [u64; PAYLOAD_WORD_COUNT],
    /// All 16 big-endian 64-bit words of the full padded 128-byte block.
    pub block_words: [u64; FIXED_BLOCK_WORDS],
}

/// Builds the single padded 128-byte SHA-512 block for a segment payload.
///
/// This is the exact fixed-layout block consumed by the SHA-512 AIR: the
/// domain label where the segment has one, the 32 bytes of payload, then
/// standard single-block SHA-512 padding out to 128 bytes.
pub fn segment_block(kind: SegmentKind, payload: Seed) -> [u8; 128] {
    match kind {
        SegmentKind::Commit => fixed_single_block(&COMMIT_OF_SEED_DOMAIN, &payload),
        SegmentKind::Expand => key_expansion_block(&payload),
    }
}

/// Builds the full [`FixedSegmentLayout`] for a given segment kind and payload.
///
/// Computes the padded 128-byte block, then extracts the 16 block words and
/// the 4 payload words from it.
pub fn segment_layout(kind: SegmentKind, payload: Seed) -> FixedSegmentLayout {
    let block_words = block_words(segment_block(kind, payload));
    let payload_words = core::array::from_fn(|i| block_words[kind.payload_word_start() + i]);
    FixedSegmentLayout {
        kind,
        payload_words,
        block_words,
    }
}

/// Encodes a 32-byte `payload` as four 64-bit big-endian words: the words the
/// AIR treats as the private payload of a block.
pub fn payload_words(payload: Seed) -> [u64; PAYLOAD_WORD_COUNT] {
    core::array::from_fn(|i| {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&payload[i * 8..(i + 1) * 8]);
        u64::from_be_bytes(bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ED25519_SEED_LEN, LENGTH_WORD_INDEX};

    fn sample_seed() -> Seed {
        [7_u8; ED25519_SEED_LEN]
    }

    #[test]
    fn segment_layout_payload_words_are_stable() {
        let seed = sample_seed();
        for kind in [SegmentKind::Commit, SegmentKind::Expand] {
            assert_eq!(
                segment_layout(kind, seed).payload_words,
                payload_words(seed)
            );
        }
    }

    #[test]
    fn every_block_is_padded_after_its_message() {
        for (kind, message_words) in [(SegmentKind::Commit, 8), (SegmentKind::Expand, 4)] {
            let words = segment_layout(kind, sample_seed()).block_words;
            assert_eq!(words[message_words], 0x8000_0000_0000_0000);
            assert_eq!(words[LENGTH_WORD_INDEX], 64 * message_words as u64);
        }
    }
}
