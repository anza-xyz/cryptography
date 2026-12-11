//! Reference SHA-512 compression.  It computes the witness that the AIR lays out.

pub(crate) mod constants;
pub(crate) mod ops;

pub(crate) use constants::INITIAL_STATE;

use constants::K;
use ops::{big_sigma0, big_sigma1, ch, maj, small_sigma0, small_sigma1};
use zeroize::Zeroize;

/// Every intermediate value of one SHA-512 block compression: the witness of a segment.
///
/// [`compress_block`] produces it, and the AIR trace builder lays it out as columns: bit
/// decompositions, limbs, the schedule pipeline and carry bits.
pub(crate) struct BlockTrace {
    /// The expanded message schedule `W[0..79]`.
    ///
    /// * `W[0..15]` — parsed directly from the 128-byte block (big-endian, 8 bytes per word).
    /// * `W[16..79]` — derived via the recurrence
    ///   `W[i] = σ1(W[i−2]) + W[i−7] + σ0(W[i−15]) + W[i−16]` (mod 2⁶⁴).
    pub(crate) words: [u64; 80],

    /// Working state snapshots at every round boundary, indexed 0 through 80.
    ///
    /// * `round_states[0]` equals the input chaining state (the state before any rounds).
    /// * `round_states[i+1]` is the state immediately after applying round `i`.
    /// * `round_states[80]` is the working state after all 80 rounds, **before**
    ///   the feed-forward addition.
    ///
    /// For the commit segment, the AIR binds `round_states[80]` to public values, and
    /// the verifier reconstructs the digest as `initial_state + round_states[80]`
    /// (component-wise, mod 2⁶⁴).
    pub(crate) round_states: [[u64; 8]; 81],
}

/// The trace of a segment holds the seed and everything derived from it, so it is wiped
/// when dropped, and it has no `Debug` or `Clone`.
impl Drop for BlockTrace {
    fn drop(&mut self) {
        self.words.zeroize();
        self.round_states.zeroize();
    }
}

/// Runs one SHA-512 block compression and records every intermediate value.
///
/// Given an 8-word chaining `state` and a 128-byte `block`, this function:
///
/// 1. Parses `block` into 16 big-endian 64-bit words `W[0..15]`.
/// 2. Expands the message schedule to `W[0..79]` using the σ0/σ1 recurrence.
/// 3. Executes 80 rounds of the SHA-512 compression function, recording the
///    working state `[a,b,c,d,e,f,g,h]` after each round.
///
/// It does not apply the feed-forward addition: the output of the block is
/// `state[i] + round_states[80][i]` (mod 2⁶⁴).
pub(crate) fn compress_block(state: &[u64; 8], block: &[u8; 128]) -> BlockTrace {
    // The trace is filled in place, so no copy of it outlives the one that wipes itself.
    let mut trace = BlockTrace {
        words: [0; 80],
        round_states: [[0; 8]; 81],
    };
    let BlockTrace {
        words,
        round_states,
    } = &mut trace;

    for (word, chunk) in words.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        words[i] = small_sigma1(words[i - 2])
            .wrapping_add(words[i - 7])
            .wrapping_add(small_sigma0(words[i - 15]))
            .wrapping_add(words[i - 16]);
    }

    round_states[0] = *state;
    for i in 0..80 {
        let [a, b, c, d, e, f, g, h] = round_states[i];
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(K[i])
            .wrapping_add(words[i]);
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));

        round_states[i + 1] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }

    trace
}
