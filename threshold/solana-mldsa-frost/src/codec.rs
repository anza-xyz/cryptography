//! Canonical byte encodings of protocol values, shared by the signing protocol, the DKG and key storage.
//!
//! Every decoder is strict: it rejects truncated input, trailing bytes and out-of-range values,
//! and never allocates more than the input it was given justifies.

use solana_mldsa_ring::{Level, N, Poly, PolyVec, Q};
use solana_tsig_core::{Error, Result};

const COEFF_BYTES: usize = 3;

/// The NIST category number used to identify a parameter set on the wire.
pub(crate) fn level_byte(level: Level) -> u8 {
    match level {
        Level::MlDsa44 => 44,
        Level::MlDsa65 => 65,
        Level::MlDsa87 => 87,
    }
}

pub(crate) fn level_from_byte(b: u8) -> Result<Level> {
    match b {
        44 => Ok(Level::MlDsa44),
        65 => Ok(Level::MlDsa65),
        87 => Ok(Level::MlDsa87),
        _ => Err(Error::MalformedEncoding("unknown security level")),
    }
}

/// 3 little-endian bytes per coefficient (residues below `q < 2^23`), polynomial by polynomial.
pub(crate) fn residue_bytes<'a>(vecs: impl IntoIterator<Item = &'a PolyVec>) -> Vec<u8> {
    let mut out = Vec::new();
    for v in vecs {
        put_residues(&mut out, v);
    }
    out
}

/// A vector of exactly `len` polynomials whose coefficients are canonical residues in `[0, q)`.
pub(crate) fn is_canonical(v: &PolyVec, len: usize) -> bool {
    v.len() == len && v.0.iter().all(|p| p.0.iter().all(|&c| (0..Q).contains(&c)))
}

/// Encoded size of a vector of `len` polynomials.
pub(crate) const fn polyvec_len(len: usize) -> usize {
    len * N * COEFF_BYTES
}

pub(crate) fn put_residues(out: &mut Vec<u8>, v: &PolyVec) {
    for poly in &v.0 {
        for &c in &poly.0 {
            out.extend_from_slice(&(c as u32).to_le_bytes()[..COEFF_BYTES]);
        }
    }
}

/// Signed coefficients as 24-bit two's complement; callers guarantee `|c| < 2^23`.
pub(crate) fn put_signed(out: &mut Vec<u8>, v: &PolyVec) {
    for poly in &v.0 {
        for &c in &poly.0 {
            debug_assert!(c.unsigned_abs() < 1 << 23);
            out.extend_from_slice(&c.to_le_bytes()[..COEFF_BYTES]);
        }
    }
}

/// Sequential reader over an input slice.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(Error::MalformedEncoding("truncated input"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn array<const L: usize>(&mut self) -> Result<[u8; L]> {
        Ok(self.take(L)?.try_into().expect("length checked"))
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// `len` polynomials of canonical residues.
    pub(crate) fn residues(&mut self, len: usize) -> Result<PolyVec> {
        self.polyvec(len, |raw| {
            let c = raw as i32;
            (0..Q).contains(&c).then_some(c)
        })
        .ok_or(Error::MalformedEncoding("coefficient not reduced mod q"))
    }

    /// `len` polynomials of signed 24-bit coefficients.
    pub(crate) fn signed(&mut self, len: usize) -> Result<PolyVec> {
        self.polyvec(len, |raw| Some(((raw << 8) as i32) >> 8))
            .ok_or(Error::MalformedEncoding("coefficient out of range"))
    }

    fn polyvec(&mut self, len: usize, conv: impl Fn(u32) -> Option<i32>) -> Option<PolyVec> {
        let bytes = self.take(polyvec_len(len)).ok()?;
        let mut polys = Vec::with_capacity(len);
        for chunk in bytes.as_chunks::<{ N * COEFF_BYTES }>().0 {
            let mut coeffs = [0i32; N];
            for (c, raw) in coeffs.iter_mut().zip(chunk.as_chunks::<COEFF_BYTES>().0) {
                *c = conv(u32::from_le_bytes([raw[0], raw[1], raw[2], 0]))?;
            }
            polys.push(Poly(coeffs));
        }
        Some(PolyVec(polys))
    }

    /// Fail unless every byte has been consumed.
    pub(crate) fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::MalformedEncoding("trailing bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(len: usize, f: impl Fn(usize) -> i32) -> PolyVec {
        PolyVec(
            (0..len)
                .map(|i| Poly(std::array::from_fn(|j| f(i * N + j))))
                .collect(),
        )
    }

    #[test]
    fn residues_round_trip_and_reject_unreduced_values() {
        let v = sample(2, |i| (i as i32 * 7919) % Q);
        let mut bytes = Vec::new();
        put_residues(&mut bytes, &v);
        assert_eq!(bytes.len(), polyvec_len(2));
        assert_eq!(Reader::new(&bytes).residues(2).unwrap(), v);
        bytes[..3].copy_from_slice(&(Q as u32).to_le_bytes()[..3]);
        assert!(Reader::new(&bytes).residues(2).is_err());
    }

    #[test]
    fn signed_values_round_trip() {
        let v = sample(1, |i| i as i32 * 1000 - 128_000);
        let mut bytes = Vec::new();
        put_signed(&mut bytes, &v);
        assert_eq!(Reader::new(&bytes).signed(1).unwrap(), v);
    }

    #[test]
    fn reader_rejects_truncation_and_trailing_bytes() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16().unwrap(), 0x0201);
        assert!(r.u16().is_err());
        assert!(r.finish().is_err());
        let mut r = Reader::new(&[1, 0]);
        r.u16().unwrap();
        assert!(r.finish().is_ok());
    }
}
