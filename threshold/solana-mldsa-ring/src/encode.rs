//! FIPS 204 byte encodings (Algs. 16-28, restricted to what threshold signing needs).

use crate::params::{MlDsaParams, N};
use crate::poly::{Poly, PolyVec};

/// Pack the low `bits` bits of each value, little-endian bit order.
fn pack_bits(values: impl Iterator<Item = u32>, bits: usize, out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut have = 0;
    for v in values {
        debug_assert!(
            u64::from(v) < 1 << bits,
            "value does not fit in {bits} bits"
        );
        acc |= u64::from(v) << have;
        have += bits;
        while have >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            have -= 8;
        }
    }
    debug_assert_eq!(have, 0, "bit count must be a multiple of 8");
}

/// `pkEncode`: `rho || SimpleBitPack(t1, 10 bits)`.
pub fn encode_vk(rho: &[u8; 32], t1: &PolyVec) -> Vec<u8> {
    let mut out = rho.to_vec();
    for p in &t1.0 {
        pack_bits(p.0.iter().map(|&c| c as u32), 10, &mut out);
    }
    out
}

/// Inverse of [`encode_vk`]: `None` unless `bytes` has exactly the length of a verifying key for `p`.
pub fn decode_vk(bytes: &[u8], p: &MlDsaParams) -> Option<([u8; 32], PolyVec)> {
    if bytes.len() != p.vk_len() {
        return None;
    }
    let (rho, body) = bytes.split_at(32);
    let t1 = body
        .as_chunks::<{ N * 10 / 8 }>()
        .0
        .iter()
        .map(|chunk| {
            let mut coeffs = [0i32; N];
            for (i, c) in coeffs.iter_mut().enumerate() {
                let bit = i * 10;
                let (byte, shift) = (bit / 8, bit % 8);
                let window = u32::from(chunk[byte]) | u32::from(chunk[byte + 1]) << 8;
                *c = ((window >> shift) & 0x3ff) as i32;
            }
            Poly(coeffs)
        })
        .collect();
    Some((rho.try_into().expect("32 bytes"), PolyVec(t1)))
}

/// `w1Encode`: pack the high bits of `w`.
pub fn encode_w1(w1: &PolyVec, p: &MlDsaParams) -> Vec<u8> {
    let mut out = Vec::new();
    for poly in &w1.0 {
        pack_bits(poly.0.iter().map(|&c| c as u32), p.w1_bits(), &mut out);
    }
    out
}

/// `sigEncode`: `c_tilde || BitPack(z) || HintBitPack(h)`.
///
/// `z` holds centered integers with `|z| <= gamma1`; `hint[i][j]` marks a one.
pub fn encode_sig(c_tilde: &[u8], z: &PolyVec, hint: &[[bool; N]], p: &MlDsaParams) -> Vec<u8> {
    assert_eq!(c_tilde.len(), p.c_tilde_len);
    assert_eq!(z.len(), p.l);
    assert_eq!(hint.len(), p.k);
    let mut out = c_tilde.to_vec();
    for poly in &z.0 {
        pack_bits(
            poly.0.iter().map(|&c| (p.gamma1 - c) as u32),
            p.z_bits(),
            &mut out,
        );
    }
    let mut y = vec![0u8; p.omega + p.k];
    let mut idx = 0;
    for (i, row) in hint.iter().enumerate() {
        for (j, &bit) in row.iter().enumerate() {
            if bit {
                assert!(idx < p.omega, "hint weight exceeds omega");
                y[idx] = j as u8;
                idx += 1;
            }
        }
        y[p.omega + i] = idx as u8;
    }
    out.extend_from_slice(&y);
    out
}
