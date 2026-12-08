//! Column index constants and helper functions for the SHA-512 AIR trace.
//!
//! The main AIR trace has `AIR_WIDTH` columns per row.  A proof opens every column at
//! every query, so the layout is as narrow as the two-row constraint window allows: a
//! word appears as bits only where a bitwise function reads it, and as 16-bit limbs
//! everywhere else.
//!
//! ## Column layout (in order)
//!
//! ```text
//! ┌─ Bit decompositions ────────────────────────────────────────────────────────────────┐
//! │  64 bits × {a, b, e, f, W} = 320 columns                                            │
//! ├─ Limbs ─────────────────────────────────────────────────────────────────────────────┤
//! │  4 limbs (16-bit each) × {c, d, g, h, Maj, Ch} = 24 columns                         │
//! ├─ Schedule pipeline ─────────────────────────────────────────────────────────────────┤
//! │  15 stages × 4 limbs = 60 columns: the partial sums of the message schedule         │
//! ├─ Carry bits ────────────────────────────────────────────────────────────────────────┤
//! │  4 limbs × (3 bits for a, 3 bits for e, 2 bits for the schedule) = 32 columns       │
//! ├─ Private payload ───────────────────────────────────────────────────────────────────┤
//! │  4 words × 4 limbs = 16 columns: the seed, then sk_seed, then the scalar            │
//! ├─ Scalar multiplication ─────────────────────────────────────────────────────────────┤
//! │  5 columns that only the scalar-multiplication rows use                             │
//! └─────────────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! The rows after the three SHA-512 segments prove the scalar multiplication.  They give
//! these columns other roles, described in the `scalar_mul` module.
//!
//! A row holds the working state `a..h` before its round.  `b` and `f` are the previous
//! row's `a` and `e`, so a two-row window sees three consecutive values of each chain as
//! bits: enough to compute the next row's `Maj(a, b, c)` and `Ch(e, f, g)` one row early
//! and carry them as limbs, which is why `c` and `g` need no bit columns.
//!
//! Everything public that varies by row — the round constants, the fixed message words
//! and the selectors — lives in the periodic columns listed at the end of this module.
//! They are never committed: the prover and the verifier both compute them from the AIR.

// ─── Trace dimensions ────────────────────────────────────────────────────────

/// Number of SHA-512 compression rounds.
pub(super) const ROUNDS: usize = 80;

/// Number of trace rows a segment takes: one per round, then one for the final state.
///
/// Segments follow one another without gaps.  The rows after the last segment, up to the
/// power-of-two trace height, are padding: no selector is set there, so they carry no
/// computation.
pub(crate) const SEGMENT_ROWS: usize = ROUNDS + 1;

/// Number of bits in a SHA-512 word.
pub(super) const WORD_BITS: usize = 64;

/// Number of bits in a limb.
pub(super) const LIMB_BITS: usize = 16;

/// Number of 16-bit limbs per 64-bit word.
pub(crate) const LIMBS_PER_WORD: usize = WORD_BITS / LIMB_BITS;

// ─── Bit-decomposition columns ────────────────────────────────────────────────

/// First bit column of working variable `a` (bit 0 is the least significant).
pub(super) const BIT_A_BASE: usize = 0;
/// First bit column of working variable `b`, the previous row's `a`.
pub(super) const BIT_B_BASE: usize = BIT_A_BASE + WORD_BITS;
/// First bit column of working variable `e`.
pub(super) const BIT_E_BASE: usize = BIT_B_BASE + WORD_BITS;
/// First bit column of working variable `f`, the previous row's `e`.
pub(super) const BIT_F_BASE: usize = BIT_E_BASE + WORD_BITS;
/// First bit column of the message schedule word W[i].
pub(super) const BIT_W_BASE: usize = BIT_F_BASE + WORD_BITS;

// ─── Limb columns ────────────────────────────────────────────────────────────

/// First column of the limb section; see [`limb_col`].
pub(super) const LIMB_BASE: usize = BIT_W_BASE + WORD_BITS;

/// Limb word id for working variable `c`.
pub(super) const LIMB_C: usize = 0;
/// Limb word id for working variable `d`.
pub(super) const LIMB_D: usize = 1;
/// Limb word id for working variable `g`.
pub(super) const LIMB_G: usize = 2;
/// Limb word id for working variable `h`.
pub(super) const LIMB_H: usize = 3;
/// Limb word id for `Maj(a, b, c)` of this row's state.
pub(super) const LIMB_MAJ: usize = 4;
/// Limb word id for `Ch(e, f, g)` of this row's state.
pub(super) const LIMB_CH: usize = 5;
/// Number of words stored as limbs.
pub(super) const LIMB_WORD_COUNT: usize = 6;

/// Where a working variable `a..h` lives in a row.
#[derive(Clone, Copy)]
pub(super) enum StateWord {
    /// As 64 bit columns starting at this column.
    Bits(usize),
    /// As the limb word with this id.
    Limbs(usize),
}

/// The working variables `a..h` in order.
pub(super) const STATE_WORDS: [StateWord; 8] = [
    StateWord::Bits(BIT_A_BASE),
    StateWord::Bits(BIT_B_BASE),
    StateWord::Limbs(LIMB_C),
    StateWord::Limbs(LIMB_D),
    StateWord::Bits(BIT_E_BASE),
    StateWord::Bits(BIT_F_BASE),
    StateWord::Limbs(LIMB_G),
    StateWord::Limbs(LIMB_H),
];

// ─── Schedule pipeline columns ───────────────────────────────────────────────

/// Number of pipeline stages that build a schedule word.
///
/// The recurrence `W[i] = W[i−16] + σ0(W[i−15]) + W[i−7] + σ1(W[i−2])` reads words up to
/// 16 rows back.  Instead of remembering 16 words, each row starts a sum for the word due
/// 16 rows later and moves it one stage forward per row, adding a term whenever the word
/// that term reads is the current row's `W`:
///
/// ```text
///     stage 0  at row i−15 :  W[i−16]
///     stage 1  at row i−14 :  + σ0(W[i−15])
///     stage 9  at row i−6  :  + W[i−7]
///     stage 14 at row i−1  :  + σ1(W[i−2])     reduced modulo 2⁶⁴ into W[i]
/// ```
///
/// The sums are kept unreduced, limb by limb: four 16-bit terms fit a field element.
pub(super) const SCHED_STAGES: usize = 15;

/// Stage that receives `σ0` of the previous row's `W`.
pub(super) const SCHED_STAGE_SMALL_SIGMA0: usize = 1;
/// Stage that receives the previous row's `W`.
pub(super) const SCHED_STAGE_WORD: usize = 9;
/// Stage that receives `σ1` of the previous row's `W`; the last one.
pub(super) const SCHED_STAGE_SMALL_SIGMA1: usize = SCHED_STAGES - 1;

/// First column of the schedule pipeline; see [`sched_col`].
pub(super) const SCHED_BASE: usize = LIMB_BASE + LIMB_WORD_COUNT * LIMBS_PER_WORD;

// ─── Carry-bit columns ───────────────────────────────────────────────────────

/// Bits per limb carry of the additions that produce the next `a` and the next `e`.
///
/// They add up to seven 16-bit terms and a carry, so the carry out is at most 6.
pub(super) const ROUND_CARRY_BITS: usize = 3;

/// Bits per limb carry of the schedule reduction: four 16-bit terms carry at most 3.
pub(super) const SCHED_CARRY_BITS: usize = 2;

/// First carry-bit column; every column from here to [`PAYLOAD_BASE`] is a carry bit.
pub(super) const CARRY_BIT_BASE: usize = SCHED_BASE + SCHED_STAGES * LIMBS_PER_WORD;

/// First carry-bit column of the addition that produces the next `a`.
pub(super) const CARRY_A_BIT_BASE: usize = CARRY_BIT_BASE;
/// First carry-bit column of the addition that produces the next `e`.
pub(super) const CARRY_E_BIT_BASE: usize = CARRY_A_BIT_BASE + LIMBS_PER_WORD * ROUND_CARRY_BITS;
/// First carry-bit column of the schedule reduction.
pub(super) const CARRY_SCHED_BIT_BASE: usize = CARRY_E_BIT_BASE + LIMBS_PER_WORD * ROUND_CARRY_BITS;

// ─── Private payload columns ─────────────────────────────────────────────────

/// Number of 64-bit words in the 32-byte private payload of a segment.
pub(super) const PAYLOAD_WORDS: usize = 4;

/// First column of the private payload register; see [`payload_col`].
///
/// The register holds the seed through the commit and derive segments, where the four
/// payload rows read their `W` from it.  After the derive segment it is reloaded with
/// `sk_seed`, which the key-expansion segment reads the same way.  After that segment it is
/// reloaded with the first half of its digest, the scalar, which the scalar multiplication
/// consumes limb by limb.
pub(super) const PAYLOAD_BASE: usize = CARRY_SCHED_BIT_BASE + LIMBS_PER_WORD * SCHED_CARRY_BITS;

/// First of the columns that only the scalar multiplication uses.
pub(super) const SCALAR_MUL_EXTRA_BASE: usize = PAYLOAD_BASE + PAYLOAD_WORDS * LIMBS_PER_WORD;

/// Number of columns that only the scalar multiplication uses: its registers need this
/// many more than the SHA-512 rows leave free.
pub(super) const SCALAR_MUL_EXTRA_COLS: usize = 5;

/// Total number of columns in the AIR trace.
pub(crate) const AIR_WIDTH: usize = SCALAR_MUL_EXTRA_BASE + SCALAR_MUL_EXTRA_COLS;

// ─── Periodic columns ────────────────────────────────────────────────────────

/// First periodic column of the round constant `K[i]` limbs: `K[i]` on round rows, 0 elsewhere.
pub(super) const PERIODIC_K_BASE: usize = 0;

/// First periodic column of the fixed message word limbs: `W[i]` on the rows selected by
/// [`PERIODIC_FIXED_INIT_W_SELECTOR`], 0 elsewhere.
pub(super) const PERIODIC_W_BASE: usize = PERIODIC_K_BASE + LIMBS_PER_WORD;

/// 1 on the first row of each real block segment, 0 elsewhere.
pub(super) const PERIODIC_BLOCK_START_SELECTOR: usize = PERIODIC_W_BASE + LIMBS_PER_WORD;

/// 1 on rows 0..79 of each real segment (active SHA-512 rounds), 0 elsewhere.
///
/// These are the rows whose `next` row continues the same computation.
pub(super) const PERIODIC_ROUND_SELECTOR: usize = PERIODIC_BLOCK_START_SELECTOR + 1;

/// 1 on rows 0..15 of each real segment except its four payload rows, 0 elsewhere.
pub(super) const PERIODIC_FIXED_INIT_W_SELECTOR: usize = PERIODIC_ROUND_SELECTOR + 1;

/// 1 on rows 15..78 of each real segment, whose `next` row takes its `W` from the
/// schedule recurrence.
pub(super) const PERIODIC_SCHEDULE_SELECTOR: usize = PERIODIC_FIXED_INIT_W_SELECTOR + 1;

/// First of four selectors, one per payload word: selector `i` is 1 only on the row of each
/// real segment where `W` carries word `i` of the private payload.
pub(super) const PERIODIC_PAYLOAD_WORD0_SELECTOR: usize = PERIODIC_SCHEDULE_SELECTOR + 1;

/// 1 on row 80 of the commit segment, 0 elsewhere.
pub(super) const PERIODIC_COMMIT_FINAL_SELECTOR: usize =
    PERIODIC_PAYLOAD_WORD0_SELECTOR + PAYLOAD_WORDS;

/// 1 on row 80 of the derive segment, 0 elsewhere.
pub(super) const PERIODIC_DERIVE_FINAL_SELECTOR: usize = PERIODIC_COMMIT_FINAL_SELECTOR + 1;

/// 1 on row 80 of the key-expansion segment, 0 elsewhere.
pub(super) const PERIODIC_EXPAND_FINAL_SELECTOR: usize = PERIODIC_DERIVE_FINAL_SELECTOR + 1;

/// 1 on every row of the three SHA-512 segments, 0 elsewhere.
pub(super) const PERIODIC_SHA_ROW_SELECTOR: usize = PERIODIC_EXPAND_FINAL_SELECTOR + 1;

/// Number of periodic columns the SHA-512 rows use.  Those of the scalar multiplication
/// follow; see the `scalar_mul` module.
pub(super) const PERIODIC_SHA_WIDTH: usize = PERIODIC_SHA_ROW_SELECTOR + 1;

// ─── Index accessor functions ─────────────────────────────────────────────────

/// Returns the column index for `limb` (0–3, least significant first) of limb word `word`.
pub(super) fn limb_col(word: usize, limb: usize) -> usize {
    LIMB_BASE + word * LIMBS_PER_WORD + limb
}

/// Returns the column index for `limb` (0–3) of schedule pipeline stage `stage`.
pub(super) fn sched_col(stage: usize, limb: usize) -> usize {
    SCHED_BASE + stage * LIMBS_PER_WORD + limb
}

/// Returns the column index for `limb` (0–3) of payload word `word` (0–3).
pub(super) fn payload_col(word: usize, limb: usize) -> usize {
    PAYLOAD_BASE + word * LIMBS_PER_WORD + limb
}

/// Returns the column of the carry bit that the final row of the derive and key-expansion
/// segments uses for `limb` of the feed-forward addition into payload word `word`.
///
/// That row runs no round, so its round carry bits are free; the feed-forward carries are
/// single bits and take the first [`PAYLOAD_WORDS`] × [`LIMBS_PER_WORD`] of them.
pub(super) fn feed_forward_carry_col(word: usize, limb: usize) -> usize {
    CARRY_BIT_BASE + word * LIMBS_PER_WORD + limb
}
