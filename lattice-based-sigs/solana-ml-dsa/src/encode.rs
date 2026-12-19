//! Bit packing of polynomials and hints (FIPS 204 section 7.1 and 7.2).
//!
//! Packing and unpacking of polynomials run in time independent of the coefficient values.

use crate::{
    field::D,
    params::ParameterSet,
    poly::{Poly, N},
};

/// Bytes of a polynomial packed with `bits` bits per coefficient.
pub const fn packed_len(bits: u32) -> usize {
    N * bits as usize / 8
}

/// Coefficients handled per step: the fewest (of 4 or 8) whose bits fill whole bytes.
const fn group(bits: u32) -> usize {
    if bits.is_multiple_of(2) {
        4
    } else {
        8
    }
}

/// Writes the low `bits` bits of `f(coefficient)` for every coefficient, little-endian.
///
/// Always inlined so that `bits` is a constant in the loop.
#[inline(always)]
fn pack(out: &mut [u8], a: &Poly, bits: u32, f: impl Fn(i32) -> i32) {
    debug_assert_eq!(out.len(), packed_len(bits));
    let group = group(bits);
    let bytes = group * bits as usize / 8;
    for (coeffs, out) in a.0.chunks_exact(group).zip(out.chunks_exact_mut(bytes)) {
        let mut acc = 0u128;
        for (i, &x) in coeffs.iter().enumerate() {
            acc |= (f(x) as u32 as u128) << (i as u32 * bits);
        }
        out.copy_from_slice(&acc.to_le_bytes()[..bytes]);
    }
}

/// Inverse of [`pack`]: every coefficient becomes `f(its bits)`.
#[inline(always)]
fn unpack(a: &mut Poly, input: &[u8], bits: u32, f: impl Fn(i32) -> i32) {
    debug_assert_eq!(input.len(), packed_len(bits));
    let group = group(bits);
    let bytes = group * bits as usize / 8;
    for (coeffs, input) in a.0.chunks_exact_mut(group).zip(input.chunks_exact(bytes)) {
        let mut buf = [0u8; 16];
        buf[..bytes].copy_from_slice(input);
        let acc = u128::from_le_bytes(buf);
        for (i, x) in coeffs.iter_mut().enumerate() {
            *x = f(((acc >> (i as u32 * bits)) as u32 & ((1 << bits) - 1)) as i32);
        }
    }
}

/// Bits per coefficient of `t1`.
pub const T1_BITS: u32 = 23 - D;

pub fn pack_t1(out: &mut [u8], a: &Poly) {
    pack(out, a, T1_BITS, |x| x);
}

pub fn unpack_t1(a: &mut Poly, input: &[u8]) {
    unpack(a, input, T1_BITS, |x| x);
}

pub fn pack_t0(out: &mut [u8], a: &Poly) {
    pack(out, a, D, |x| (1 << (D - 1)) - x);
}

pub fn unpack_t0(a: &mut Poly, input: &[u8]) {
    unpack(a, input, D, |x| (1 << (D - 1)) - x);
}

/// Bits per coefficient of `s1` and `s2`.
pub const fn eta_bits<P: ParameterSet>() -> u32 {
    if P::ETA == 2 {
        3
    } else {
        4
    }
}

pub fn pack_eta<P: ParameterSet>(out: &mut [u8], a: &Poly) {
    pack(out, a, eta_bits::<P>(), |x| P::ETA - x);
}

/// Returns whether every coefficient is in `[-ETA, ETA]`.
pub fn unpack_eta<P: ParameterSet>(a: &mut Poly, input: &[u8]) -> bool {
    unpack(a, input, eta_bits::<P>(), |x| P::ETA - x);
    a.0.iter().fold(0, |bad, &x| bad | (x + P::ETA)) >= 0
}

/// Bits per coefficient of `z`.
pub const fn z_bits<P: ParameterSet>() -> u32 {
    P::GAMMA1_BITS + 1
}

pub fn pack_z<P: ParameterSet>(out: &mut [u8], a: &Poly) {
    pack(out, a, z_bits::<P>(), |x| P::GAMMA1 - x);
}

pub fn unpack_z<P: ParameterSet>(a: &mut Poly, input: &[u8]) {
    unpack(a, input, z_bits::<P>(), |x| P::GAMMA1 - x);
}

/// Bits per coefficient of `w1`.
pub const fn w1_bits<P: ParameterSet>() -> u32 {
    if P::GAMMA2 == (crate::field::Q - 1) / 32 {
        4
    } else {
        6
    }
}

pub fn pack_w1<P: ParameterSet>(out: &mut [u8], a: &Poly) {
    pack(out, a, w1_bits::<P>(), |x| x);
}

/// `HintBitPack` (Algorithm 20). `out` has `OMEGA + K` bytes; the hint has at most `OMEGA` ones.
pub fn pack_hint<P: ParameterSet>(out: &mut [u8], hint: &[Poly]) {
    out.fill(0);
    let mut count = 0;
    for (i, h) in hint.iter().enumerate() {
        for (j, &bit) in h.0.iter().enumerate() {
            if bit != 0 {
                out[count] = j as u8;
                count += 1;
            }
        }
        out[P::OMEGA + i] = count as u8;
    }
}

/// `HintBitUnpack` (Algorithm 21). Returns `false` for a malformed encoding.
pub fn unpack_hint<P: ParameterSet>(hint: &mut [Poly], input: &[u8]) -> bool {
    let mut count = 0;
    for (i, h) in hint.iter_mut().enumerate() {
        *h = Poly::ZERO;
        let end = input[P::OMEGA + i] as usize;
        if end < count || end > P::OMEGA {
            return false;
        }
        for pos in count..end {
            if pos > count && input[pos - 1] >= input[pos] {
                return false;
            }
            h.0[input[pos] as usize] = 1;
        }
        count = end;
    }
    input[count..P::OMEGA].iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::params::{MlDsa44, MlDsa65},
    };

    #[test]
    fn pack_round_trips() {
        let mut a = Poly::ZERO;
        for (i, x) in a.0.iter_mut().enumerate() {
            *x = (i as i32 * 7919) % (1 << 13) - (1 << 12) + 1;
        }
        let mut buf = [0u8; packed_len(D)];
        pack_t0(&mut buf, &a);
        let mut b = Poly::ZERO;
        unpack_t0(&mut b, &buf);
        assert_eq!(a.0, b.0);

        for (i, x) in a.0.iter_mut().enumerate() {
            *x = (i as i32 * 104729) % (1 << 20) - (1 << 19) + 1;
        }
        let mut buf = [0u8; packed_len(20)];
        pack_z::<MlDsa65>(&mut buf, &a);
        unpack_z::<MlDsa65>(&mut b, &buf);
        assert_eq!(a.0, b.0);
    }

    #[test]
    fn eta_range_is_checked() {
        let mut a = Poly::ZERO;
        assert!(unpack_eta::<MlDsa44>(&mut a, &[0u8; 96]));
        // 3-bit value 5 is 2 - 5 = -3, outside [-2, 2].
        let mut bad = [0u8; 96];
        bad[0] = 5;
        assert!(!unpack_eta::<MlDsa44>(&mut a, &bad));
        // 4-bit value 9 is 4 - 9 = -5, outside [-4, 4].
        let mut bad = [0u8; 128];
        bad[127] = 9 << 4;
        assert!(!unpack_eta::<MlDsa65>(&mut a, &bad));
        bad[127] = 8 << 4;
        assert!(unpack_eta::<MlDsa65>(&mut a, &bad));
    }

    #[test]
    fn hint_round_trips_and_rejects_malformed() {
        type P = MlDsa44;
        let mut hint = [Poly::ZERO; 4];
        hint[0].0[3] = 1;
        hint[0].0[250] = 1;
        hint[2].0[0] = 1;
        let mut buf = [0u8; 84];
        pack_hint::<P>(&mut buf, &hint);
        let mut back = [Poly::ZERO; 4];
        assert!(unpack_hint::<P>(&mut back, &buf));
        assert!(hint.iter().zip(&back).all(|(a, b)| a.0 == b.0));

        let mut unsorted = buf;
        unsorted.swap(0, 1);
        assert!(!unpack_hint::<P>(&mut back, &unsorted));
        let mut repeated = buf;
        repeated[1] = repeated[0];
        assert!(!unpack_hint::<P>(&mut back, &repeated));
        let mut trailing = buf;
        trailing[10] = 1;
        assert!(!unpack_hint::<P>(&mut back, &trailing));
        let mut decreasing = buf;
        decreasing[80 + 3] = 2;
        assert!(!unpack_hint::<P>(&mut back, &decreasing));
        let mut too_many = buf;
        too_many[80 + 3] = 81;
        assert!(!unpack_hint::<P>(&mut back, &too_many));
    }
}
