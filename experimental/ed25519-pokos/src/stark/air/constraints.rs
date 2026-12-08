//! Expressions the AIR constraints are built from.
//!
//! Every function here returns the 16-bit limb of some word as a polynomial in the trace
//! cells of one row.  A limb read from bit columns is a linear combination of them; a limb
//! of a bitwise function is a combination of degree-2 or degree-3 products.  None of them
//! needs a range check of its own: the bit columns are constrained to be bits, so each
//! expression is a 16-bit integer by construction.

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use super::columns::{LIMB_BITS, STATE_WORDS, StateWord, WORD_BITS, limb_col};

/// One of the three words a SHA-512 sigma function XORs together.
#[derive(Clone, Copy)]
pub(super) enum SigmaTerm {
    /// The input rotated right by this many bits.
    Rotr(usize),
    /// The input shifted right by this many bits.
    Shr(usize),
}

/// Σ0(x) = ROTR²⁸(x) ⊕ ROTR³⁴(x) ⊕ ROTR³⁹(x).
pub(super) const BIG_SIGMA0: [SigmaTerm; 3] = [
    SigmaTerm::Rotr(28),
    SigmaTerm::Rotr(34),
    SigmaTerm::Rotr(39),
];

/// Σ1(x) = ROTR¹⁴(x) ⊕ ROTR¹⁸(x) ⊕ ROTR⁴¹(x).
pub(super) const BIG_SIGMA1: [SigmaTerm; 3] = [
    SigmaTerm::Rotr(14),
    SigmaTerm::Rotr(18),
    SigmaTerm::Rotr(41),
];

/// σ0(x) = ROTR¹(x) ⊕ ROTR⁸(x) ⊕ SHR⁷(x).
pub(super) const SMALL_SIGMA0: [SigmaTerm; 3] =
    [SigmaTerm::Rotr(1), SigmaTerm::Rotr(8), SigmaTerm::Shr(7)];

/// σ1(x) = ROTR¹⁹(x) ⊕ ROTR⁶¹(x) ⊕ SHR⁶(x).
pub(super) const SMALL_SIGMA1: [SigmaTerm; 3] =
    [SigmaTerm::Rotr(19), SigmaTerm::Rotr(61), SigmaTerm::Shr(6)];

/// The value `2¹⁶`, the weight of a limb's carry.
pub(super) fn limb_modulus() -> KoalaBear {
    KoalaBear::from_u32(1 << LIMB_BITS)
}

/// Sums `bit(i) * 2^i` over the bits of a limb.
fn pack_limb<AB: AirBuilder<F = KoalaBear>>(bit: impl Fn(usize) -> AB::Expr) -> AB::Expr {
    let mut limb = AB::Expr::ZERO;
    for i in 0..LIMB_BITS {
        limb += bit(i) * KoalaBear::from_u32(1 << i);
    }
    limb
}

/// Limb `limb` of the word whose 64 bit columns start at `bit_base`.
pub(super) fn limb_from_bits<AB: AirBuilder<F = KoalaBear>>(
    row: &[AB::Var],
    bit_base: usize,
    limb: usize,
) -> AB::Expr {
    pack_limb::<AB>(|i| row[bit_base + limb * LIMB_BITS + i].into())
}

/// Limb `limb` of working variable `word` (0 = `a` … 7 = `h`).
pub(super) fn state_limb<AB: AirBuilder<F = KoalaBear>>(
    row: &[AB::Var],
    word: usize,
    limb: usize,
) -> AB::Expr {
    match STATE_WORDS[word] {
        StateWord::Bits(bit_base) => limb_from_bits::<AB>(row, bit_base, limb),
        StateWord::Limbs(limb_word) => row[limb_col(limb_word, limb)].into(),
    }
}

/// Limb `limb` of a sigma function of the word whose bit columns start at `bit_base`.
pub(super) fn sigma_limb<AB: AirBuilder<F = KoalaBear>>(
    row: &[AB::Var],
    bit_base: usize,
    terms: [SigmaTerm; 3],
    limb: usize,
) -> AB::Expr {
    pack_limb::<AB>(|i| {
        let bit = limb * LIMB_BITS + i;
        let [x, y, z] = terms.map(|term| match term {
            SigmaTerm::Rotr(n) => row[bit_base + (bit + n) % WORD_BITS].into(),
            SigmaTerm::Shr(n) if bit + n < WORD_BITS => row[bit_base + bit + n].into(),
            SigmaTerm::Shr(_) => AB::Expr::ZERO,
        });
        xor(xor(x, y), z)
    })
}

/// Limb `limb` of `Maj(a, b, c)`, where each word is given as a row and its first bit column.
pub(super) fn maj_limb<AB: AirBuilder<F = KoalaBear>>(
    [a, b, c]: [(&[AB::Var], usize); 3],
    limb: usize,
) -> AB::Expr {
    pack_limb::<AB>(|i| {
        let bit = limb * LIMB_BITS + i;
        let [a, b, c] = [a, b, c].map(|(row, bit_base)| row[bit_base + bit]);
        a * b + a * c + b * c - a * b * c * KoalaBear::TWO
    })
}

/// Limb `limb` of `Ch(e, f, g)`, where each word is given as a row and its first bit column.
pub(super) fn ch_limb<AB: AirBuilder<F = KoalaBear>>(
    [e, f, g]: [(&[AB::Var], usize); 3],
    limb: usize,
) -> AB::Expr {
    pack_limb::<AB>(|i| {
        let bit = limb * LIMB_BITS + i;
        let [e, f, g] = [e, f, g].map(|(row, bit_base)| row[bit_base + bit]);
        e * f + (AB::Expr::ONE - e) * g
    })
}

/// The carry out of limb `limb`, read from `width` carry-bit columns per limb.
pub(super) fn carry<AB: AirBuilder<F = KoalaBear>>(
    row: &[AB::Var],
    carry_bit_base: usize,
    width: usize,
    limb: usize,
) -> AB::Expr {
    let mut carry = AB::Expr::ZERO;
    for i in 0..width {
        carry += row[carry_bit_base + limb * width + i] * KoalaBear::from_u32(1 << i);
    }
    carry
}

/// `x ⊕ y` for expressions that are bits.
fn xor<E: PrimeCharacteristicRing>(x: E, y: E) -> E {
    x.clone() + y.clone() - (x * y).double()
}
